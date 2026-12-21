import csv,json,tempfile,threading,unittest
from pathlib import Path
from urllib.request import Request,urlopen
from urllib.error import HTTPError
from chronoforge.pipeline import build,verify
from chronoforge.investigation import CaseView
from chronoforge.storage import iter_events
from chronoforge.udm_search import query,parse_ips
from chronoforge.workspace import make_server
from validation.reconcile_csv import reconcile

ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/"examples/udm-search/search.csv"
CONFIG={"input1/search.csv":{"adapter":"chronicle-udm"}}

class UDMSearchTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.case=Path(self.temp.name)/"case"

    def test_roundtrip_roles_actions_and_temporal_separation(self):
        s=build([SOURCE],self.case,source_config=CONFIG,compact=True)
        self.assertEqual((s["event_count"],s["undated_observation_count"],s["accepted_record_count"],s["rejection_count"]),(1,4,5,0))
        self.assertEqual(s["status"],"review_required")
        self.assertEqual(verify(self.case),[])
        v=CaseView(self.case)
        self.assertEqual(v.info()["undated_observation_count"],4)
        self.assertEqual(s["undated_summary"]["action_classes"],{"block":1,"failure":1,"mixed":1,"unknown":1})
        self.assertEqual(s["sources"][0]["undated"],4)
        with v.open() as db:
            events=list(iter_events(db))
            self.assertEqual(events[0]["timestamp_precise_utc"],"2026-01-02T10:00:00.123456789Z")
            self.assertEqual(events[0]["event_type"],"udm_http_observation")
            d=query(db,{"ip":"192.0.2.1"})
            self.assertEqual(d["total"],2)
            self.assertEqual(query(db,{"ip":"192.0.2.1","role":"src_asset"})["total"],1)
            self.assertEqual(query(db,{"ip":"2001:db8:0::1"})["total"],1)
            self.assertEqual(query(db,{"action_class":"block","code":"403"})["total"],1)
            self.assertEqual(query(db,{"action_class":"failure"})["total"],1)
            self.assertEqual(query(db,{"method":"GET"},1,1)["total"],3)
            row=d["observations"][0]
            self.assertIsNone(row["timestamp_utc"])
            self.assertTrue(row["citation_id"].startswith("CFO:"))
            self.assertEqual(row["raw"]["_enterprise"]["actions"],["BLOCK"])
            self.assertEqual(query(db,{"uid":row["observation_uid"]})["total"],1)
            for params in ({"ip":"invalid"},{"role":"target"},{"code":"0"},{"unknown":"x"}):
                with self.assertRaises(ValueError):query(db,params)
        self.assertEqual(reconcile(self.case,SOURCE,"input1/search.csv")["status"],"complete")
        self.assertEqual(parse_ips("192.0.2.1,not-an-ip"),(["192.0.2.1"],1))

    def test_invalid_nonempty_timestamp_rejected(self):
        p=Path(self.temp.name)/"search.csv"
        with SOURCE.open(newline="") as f:
            reader=csv.DictReader(f);rows=list(reader);headers=reader.fieldnames
        rows[0]["udm.metadata.event_timestamp"]="not-a-time"
        with p.open("w",newline="") as f:
            w=csv.DictWriter(f,fieldnames=headers);w.writeheader();w.writerows(rows)
        s=build([p],self.case,source_config=CONFIG)
        self.assertEqual((s["event_count"],s["undated_observation_count"],s["rejection_count"]),(1,3,1))

    def test_authenticated_observations_api(self):
        build([SOURCE],self.case,source_config=CONFIG)
        server=make_server(self.case,token="test-token")
        # make_server returns (server, token).
        if isinstance(server,tuple):server=server[0]
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        self.addCleanup(server.server_close);self.addCleanup(server.shutdown)
        url=f"http://127.0.0.1:{server.server_port}/api/observations?code=403&limit=1"
        with self.assertRaises(HTTPError) as denied:urlopen(url)
        self.assertEqual(denied.exception.code,403)
        with urlopen(Request(url,headers={"X-ChronoForge-Token":"test-token"})) as f:d=json.load(f)
        self.assertEqual(d["total"],1)
        self.assertIsNone(d["observations"][0]["timestamp_utc"])

if __name__=="__main__":unittest.main()
