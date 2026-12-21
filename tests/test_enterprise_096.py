import csv
import gzip
import json
import stat
import tempfile
import threading
import unittest
import zipfile
from pathlib import Path
from urllib.request import Request, urlopen
from urllib.error import HTTPError

from chronoforge.pipeline import build, verify, inspect_inputs, sha256
from chronoforge.investigation import CaseView
from chronoforge.storage import iter_events
from chronoforge.traffic import analyze
from chronoforge.multisource import correlate
from chronoforge.workspace import make_server
from chronoforge.enterprise import transform
from validation.reconcile_csv import reconcile

ROOT = Path(__file__).resolve().parents[1]
UDM = ROOT / "examples/udm-search/search.csv"
ARC = ROOT / "examples/enterprise/arcsight-csv.csv"

class Enterprise096Tests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def jsonl(self, name, rows):
        p = self.root / name
        p.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
        return p

    def request(self, timestamp, **kwargs):
        return {"timestamp":timestamp,"method":"GET","status":200,"action":"ALLOW",
                "path":"https://example.test/a","src_ip":"192.0.2.1","dst_ip":"198.51.100.1",
                "host":"example.test","request_id":"fictional-id",**kwargs}

    def test_traffic_untimed_roles_and_distinct_actions(self):
        case = self.root / "case"
        build([UDM], case, source_config={"input1/search.csv":{"adapter":"chronicle-udm"}})
        d = analyze(case)
        self.assertEqual(d["coverage"]["http_observations"], 5)
        self.assertEqual(d["coverage"]["undated"],4)
        self.assertTrue(d["coverage"]["scan_complete"])
        self.assertEqual(analyze(case,{"action":"block"})["coverage"]["http_observations"],1)
        self.assertEqual(analyze(case,{"ip":"192.0.2.1","role":"principal"})["coverage"]["http_observations"],2)
        self.assertEqual(analyze(case,{"ip":"192.0.2.1","role":"src_asset"})["coverage"]["http_observations"],1)
        self.assertFalse(analyze(case,max_scan=1)["coverage"]["scan_complete"])
        self.assertEqual(d["volume_candidate_count"],0)
        self.assertEqual(verify(case),[])
        with self.assertRaises(ValueError):analyze(case,{"role":"principal"})

    def test_volume_candidate_and_shared_signature(self):
        rows = [self.request(f"2026-01-02T10:{i:02}:00Z") for i in range(10) for _ in range(30 if i==8 else 2)]
        a = self.jsonl("edge.jsonl", rows)
        b = self.jsonl("origin.jsonl", [self.request("2026-01-02T10:08:00Z",status=403,action="BLOCK")])
        case = self.root/"case"
        cfg={"input1/edge.jsonl":{"adapter":"web-access-json"},"input2/origin.jsonl":{"adapter":"web-access-json"}}
        build([a,b],case,source_config=cfg)
        d=analyze(case)
        self.assertEqual(d["coverage"]["http_observations"],len(rows)+1)
        self.assertEqual(d["volume_candidate_count"],1)
        self.assertEqual(d["volume_review_candidates"][0]["count"],31)
        self.assertEqual(d["repeated_signature_count"],1)
        self.assertEqual(d["repeated_cross_origin_signatures"][0]["count"],len(rows)+1)
        self.assertEqual(analyze(case,max_scan=10)["volume_candidate_count"],0)

    def test_zip_gzip_and_auto_detection(self):
        zip_path=self.root/"logs.zip"
        gz_path=self.root/"search.csv.gz"
        with zipfile.ZipFile(zip_path,"w",compression=zipfile.ZIP_DEFLATED) as z:
            z.writestr("folder/edge.csv",ARC.read_bytes())
        with gzip.open(gz_path,"wb") as f:f.write(UDM.read_bytes())
        report=inspect_inputs([zip_path,gz_path])
        self.assertEqual([x["recommended_adapter"] for x in report["sources"]],["arcsight-csv","chronicle-udm"])
        case=self.root/"case"
        s=build([zip_path,gz_path],case,auto_detect=True,compact=True)
        self.assertEqual((s["event_count"],s["undated_observation_count"],s["rejection_count"]),(2,4,0))
        self.assertEqual(verify(case),[])
        manifest=CaseView(case).manifest
        sources={s["path"]:s for s in manifest["inputs"]}
        for k,archive,original in [("input1/logs.zip!folder/edge.csv",zip_path,ARC),("input2/search.csv.gz!search.csv",gz_path,UDM)]:
            self.assertEqual(sources[k]["archive"]["sha256"],sha256(archive))
            self.assertEqual(sources[k]["sha256"],sha256(original))
            self.assertEqual(reconcile(case,original,k)["status"],"complete")

    def test_archive_rejects_traversal_links_duplicates_nested(self):
        for i,name in enumerate(("../escape.csv","/absolute.csv","x/../../a.csv","x.zip","C:/evil.csv","x\\y.csv")):
            p=self.root/f"bad{i}.zip"
            # ZipInfo normalizes backslashes on Windows before writing. Write
            # equal-length safe bytes, then patch both on-disk ZIP name fields.
            with zipfile.ZipFile(p,"w") as z:z.writestr(name.replace("\\","/"),"data")
            if "\\" in name:
                data=p.read_bytes();safe=name.replace("\\","/").encode()
                self.assertEqual(data.count(safe),2)
                p.write_bytes(data.replace(safe,name.encode()))
            with self.assertRaises(ValueError):build([p],self.root/f"case{i}")
        p=self.root/"link.zip"
        with zipfile.ZipFile(p,"w") as z:
            info=zipfile.ZipInfo("link.csv");info.create_system=3;info.external_attr=(stat.S_IFLNK|0o777)<<16
            z.writestr(info,"target")
        with self.assertRaises(ValueError):build([p],self.root/"link-case")
        p=self.root/"dup.zip"
        with zipfile.ZipFile(p,"w") as z:z.writestr("A.csv","a");z.writestr("a.csv","b")
        with self.assertRaises(ValueError):build([p],self.root/"dup-case")
        self.assertFalse((self.root/"escape.csv").exists())

    def test_arcsight_explicit_timestamp_and_collector(self):
        row={"Device Vendor":"Example","Device Product":"WAF","Start Time":"01/02/2026 10:00:00","Source Address":"192.0.2.1"}
        with self.assertRaises(ValueError):transform("arcsight-csv",row)
        out=transform("arcsight-csv",row,{"timestamp_format":"dmy"})
        self.assertEqual(out["timestamp"],"2026-02-01T10:00:00")
        self.assertEqual(out["_enterprise_original"],row)
        out=transform("arcsight-csv",{"Device Vendor":"Example","Device Product":"WAF","Manager Receipt Time":"1767350000000"})
        self.assertEqual(out["_time_semantics"],"collector_time")
        p=self.root/"arc.csv"
        with p.open("w",newline="") as f:
            w=csv.DictWriter(f,fieldnames=row.keys());w.writeheader();w.writerow(row)
        s=build([p],self.root/"arc-case",source_config={"input1/arc.csv":{"adapter":"arcsight-csv","timezone":"UTC","adapter_options":{"timestamp_format":"dmy"}}})
        self.assertEqual(s["event_count"],1)
        with CaseView(self.root/"arc-case").open() as db:
            event=next(iter_events(db))
            self.assertEqual(event["time_basis"],"assumed:UTC")

    def test_multisource_policy_and_time_bounds(self):
        a=self.jsonl("edge.jsonl",[self.request("2026-01-02T10:00:00Z")])
        b=self.jsonl("origin.jsonl",[self.request("2026-01-02T10:00:02Z",status=403,action="BLOCK"),
                                      self.request("2026-01-02T10:10:00Z",status=200)])
        case=self.root/"case"
        policy={"request_namespace":"fictional-trace","request_id_field":"request_id","asset_namespace":"fictional-assets"}
        cfg={"input1/edge.jsonl":{"adapter":"web-access-json","correlation":{**policy,"layer":"edge"}},
             "input2/origin.jsonl":{"adapter":"web-access-json","correlation":{**policy,"layer":"origin"}}}
        build([a,b],case,source_config=cfg)
        d=correlate(case,window_seconds=5)
        self.assertEqual(d["coverage"]["candidate_pairs"],1)
        match=d["candidates"][0]
        self.assertEqual(match["assessment"],"shared_request_id_and_http_signature")
        self.assertEqual(match["elapsed_ms"],2000)
        self.assertIn("status",match["different_recorded_fields"])
        self.assertIn("scoped_asset",match["basis"])
        self.assertTrue(match["explicit_offsets"])
        no_policy=correlate(case,policy={},window_seconds=5)
        self.assertEqual(no_policy["candidates"][0]["assessment"],"shared_http_signature")
        with self.assertRaises(ValueError):correlate(case,policy={"input1/edge.jsonl":{"request_id_field":"request_id"}})
        self.assertEqual(verify(case),[])

    def test_identical_copies_and_untimed_not_correlated(self):
        a=self.jsonl("a.jsonl",[self.request("2026-01-02T10:00:00Z")])
        b=self.root/"b.jsonl";b.write_bytes(a.read_bytes())
        case=self.root/"case"
        cfg={"input1/a.jsonl":{"adapter":"web-access-json"},"input2/b.jsonl":{"adapter":"web-access-json"},"input3/search.csv":{"adapter":"chronicle-udm"}}
        build([a,b,UDM],case,source_config=cfg)
        d=correlate(case)
        self.assertEqual(d["coverage"]["candidate_pairs"],0)
        self.assertEqual(d["coverage"]["undated_excluded_casewide"],4)

    def test_archive_ratio_guard_and_corrupt_file(self):
        p=self.root/"ratio.zip"
        with zipfile.ZipFile(p,"w",compression=zipfile.ZIP_DEFLATED) as z:
            z.writestr("a.csv", b"a"*1000000)
        with self.assertRaises(ValueError):build([p],self.root/"ratio-case")
        p=self.root/"broken.gz";p.write_bytes(b"not gzip")
        with self.assertRaises(ValueError):build([p],self.root/"broken-case")

    def test_ambiguous_signature_requires_review(self):
        p=self.root/"ambiguous.csv"
        p.write_text("Event Time,Computer Name,Machine Id,Action Type,Data Type,udm.metadata.log_type,udm.principal.ip\n",encoding="utf-8")
        self.assertEqual(inspect_inputs([p])["sources"][0]["detected_candidates"],["chronicle-udm","mde-timeline"])
        with self.assertRaises(ValueError):build([p],self.root/"case",auto_detect=True)

    def test_dense_multisource_bounds_and_collector_exclusion(self):
        a=self.jsonl("edge.jsonl",[self.request("2026-01-02T10:00:00Z",request_id=f"x{i}") for i in range(30)])
        b=self.jsonl("origin.jsonl",[self.request("2026-01-02T10:00:01Z")])
        case=self.root/"case"
        build([a,b],case,source_config={"input1/edge.jsonl":{"adapter":"web-access-json"},"input2/origin.jsonl":{"adapter":"web-access-json"}})
        d=correlate(case)
        self.assertFalse(d["coverage"]["bounded_join_complete"])
        self.assertGreater(d["coverage"]["counters"]["active_membership_evictions"],0)
        self.assertTrue(all(c["multiple_prior_candidates"] for c in d["candidates"]))
        self.assertLessEqual(len(d["candidates"]),100)

    def test_loopback_endpoints_token(self):
        case=self.root/"case"
        build([UDM],case,source_config={"input1/search.csv":{"adapter":"chronicle-udm"}})
        server=make_server(case,token="test-token")
        if isinstance(server,tuple):server=server[0]
        t=threading.Thread(target=server.serve_forever,daemon=True);t.start()
        self.addCleanup(server.server_close);self.addCleanup(server.shutdown)
        for endpoint,key in (("traffic","http_observations"),("multisource","candidate_pairs")):
            url=f"http://127.0.0.1:{server.server_port}/api/{endpoint}"
            with self.assertRaises(HTTPError) as denied:urlopen(url)
            self.assertEqual(denied.exception.code,403)
            with urlopen(Request(url,headers={"X-ChronoForge-Token":"test-token"})) as f:d=json.load(f)
            self.assertIn(key,d["coverage"])
