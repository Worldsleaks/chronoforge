import json,tempfile,threading,unittest,importlib.util
from pathlib import Path
from urllib.request import Request,urlopen
from urllib.error import HTTPError
from chronoforge.pipeline import build,verify
from chronoforge.hunting import hunt,prepare,compile_query,glob_tokens,glob_match,indicator
from chronoforge.review import save_hunt,list_hunts,get_hunt,save_profile
from chronoforge.sigma_subset import load_rule
from chronoforge.workspace import make_server

ROOT=Path(__file__).resolve().parents[1]
UDM=ROOT/"examples/udm-search/search.csv"

class HuntingTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)

    def jsonl(self,name,records):
        p=self.root/name
        p.write_text("".join(json.dumps(r)+"\n" for r in records),encoding="utf-8")
        return p

    def mixed(self):
        case=self.root/"mixed"
        build([UDM],case,source_config={"input1/search.csv":{"adapter":"chronicle-udm"}})
        return case

    def traffic_case(self):
        case=self.root/"web"
        req={"timestamp":"2026-01-02T10:00:00Z","method":"GET","status":403,"action":"BLOCK",
             "path":"https://sub.example.test/api","src_ip":"192.0.2.1","dst_ip":"198.51.100.1","host":"example.test"}
        a=self.jsonl("web.jsonl",[req,{**req,"status":200},{**req,"status":None,"method":"GET"},
                                    {**req,"method":"POST","status":403}])
        build([a],case,source_config={"input1/web.jsonl":{"adapter":"web-access-json"}})
        return case

    def test_bulk_ioc_timed_and_undated_roles(self):
        case=self.mixed()
        spec={"mode":"ioc","indicators":[{"type":"ip","value":"192.0.2.1"},{"type":"cidr","value":"192.0.2.0/24"},
                                      {"type":"ip","value":"2001:db8:0::1"},{"type":"ip","value":"192.0.2.1"}]}
        d=hunt(case,spec)
        self.assertEqual(len(d["indicators"]),3)
        counts={(i["type"],i["value"]):i["matched_rows"] for i in d["indicators"]}
        self.assertEqual(counts[("ip","192.0.2.1")],3) # 2 principal, 1 src_asset
        self.assertEqual(counts[("cidr","192.0.2.0/24")],5)
        self.assertEqual(counts[("ip","2001:db8::1")],1)
        self.assertEqual(d["coverage"]["timed_matches"],1)
        self.assertEqual(d["coverage"]["undated_matches"],4)
        self.assertTrue(any(x["citation"].startswith("CFO:") for x in d["samples"]))
        self.assertFalse(hunt(case,spec,max_scan=1)["coverage"]["scan_complete"])
        self.assertEqual(verify(case),[])
        for bad in [{"type":"cidr","value":"192.0.2.1/24"},{"type":"domain","value":"*.example.test"},{"type":"sha256","value":"a"}]:
            with self.assertRaises(ValueError):indicator(bad)

    def test_ioc_exact_url_domain_suffix_and_hash(self):
        case=self.traffic_case()
        d=hunt(case,{"mode":"ioc","indicators":[{"type":"domain","value":"sub.example.test"},
                                               {"type":"domain_suffix","value":"EXAMPLE.TEST."},
                                               {"type":"domain_suffix","value":"ample.test"},
                                               {"type":"url","value":"https://sub.example.test/api"}]})
        counts={(x["type"],x["value"]):x["matched_rows"] for x in d["indicators"]}
        self.assertEqual(counts[("domain","sub.example.test")],4)
        self.assertEqual(counts[("domain_suffix","example.test")],4)
        self.assertEqual(counts[("domain_suffix","ample.test")],0)
        self.assertEqual(counts[("url","https://sub.example.test/api")],4)
        sha="a"*64;md5="b"*32
        a=self.jsonl("hash.jsonl",[{"timestamp":"2026-01-02T10:00:00Z","sha256":sha,"MD5":md5},
                                 {"timestamp":"2026-01-02T10:00:01Z","message":sha+" "+md5}])
        c=self.root/"hash";build([a],c)
        d=hunt(c,{"mode":"ioc","indicators":[{"type":"sha256","value":sha.upper()},{"type":"md5","value":md5}]})
        self.assertEqual(d["coverage"]["matched_rows"],1)

    def test_query_boolean_missing_and_scope(self):
        case=self.traffic_case()
        spec={"mode":"query","query":{"all":[{"field":"http_method","op":"eq","value":"GET"},
              {"not":{"field":"http_status","op":"eq","value":200}}]}}
        d=hunt(case,spec)
        self.assertEqual(d["coverage"]["matched_rows"],1)
        self.assertEqual(d["coverage"]["unknown_predicate_rows"],1)
        d=hunt(case,{"mode":"query","query":{"field":"http_status","op":"exists","value":False}})
        self.assertEqual(d["coverage"]["matched_rows"],1)
        case2=self.mixed()
        d=hunt(case2,{"mode":"query","scope":{"time":"undated"},"query":{"field":"original:udm.network.http.method","op":"eq","value":"GET"}})
        self.assertEqual(d["coverage"]["matched_rows"],3)
        with self.assertRaises(ValueError):prepare({"mode":"query","query":{"field":"process","op":"regex","value":"evil"}})
        with self.assertRaises(ValueError):prepare({"mode":"query","scope":{"time":"undated","start":"2026-01-02T00:00:00Z"},"query":{"field":"host","op":"exists","value":True}})

    def test_globs_and_literal_escape(self):
        self.assertTrue(glob_match(glob_tokens(r"C:\Windows\\*\example.exe"),r"C:\Windows\System32\example.exe"))
        self.assertTrue(glob_match(glob_tokens(r"file\*.txt"),"file*.txt"))
        self.assertFalse(glob_match(glob_tokens(r"file\*.txt"),"file123.txt"))
        self.assertTrue(glob_match(glob_tokens("a?c*"),"abc-def"))
        self.assertFalse(glob_match(glob_tokens("a?c*"),"ac-def"))
        fn=compile_query({"field":"process","op":"contains","value":"TEST","nocase":True})
        self.assertTrue(fn({"process":"my-test.exe"},{}))
        self.assertIsNone(fn({"process":"a"*17000},{}))

    def test_sigma_mapping_condition_and_missing(self):
        case=self.traffic_case()
        rule={"title":"Fictional traffic","logsource":{"category":"webserver"},
              "detection":{"selection_a":{"Method":"get","URL|contains":"EXAMPLE.TEST"},
                           "selection_b":{"Method":"POST"},
                           "filter":{"Status":200},"condition":"(1 of selection*) and not filter"}}
        spec={"mode":"sigma","scope":{"adapter":"web-access-json"},"logsource_confirmed":True,
              "field_map":{"Method":"http_method","URL":"url","Status":"http_status"},"rule":rule}
        d=hunt(case,spec)
        self.assertEqual(d["coverage"]["matched_rows"],2)
        self.assertEqual(d["coverage"]["unknown_predicate_rows"],1)
        for override in [{"logsource_confirmed":False},{"scope":{}},{"field_map":{}}]:
            with self.assertRaises(ValueError):prepare({**spec,**override})
        bad={**rule,"detection":{"selection":{"URL|re":"x"},"condition":"selection"}}
        with self.assertRaises(ValueError):prepare({**spec,"rule":bad})
        bad={**rule,"detection":{**rule["detection"],"condition":"selection_a | count() > 2"}}
        with self.assertRaises(ValueError):prepare({**spec,"rule":bad})

    @unittest.skipUnless(importlib.util.find_spec("yaml"),"optional YAML extra unavailable")
    def test_yaml_rule_and_rejections(self):
        case=self.traffic_case()
        rule=(ROOT/"examples/hunting/traffic-rule.yml").read_text(encoding="utf-8")
        d=hunt(case,{"mode":"sigma","scope":{"adapter":"web-access-json"},"logsource_confirmed":True,"rule":rule})
        self.assertEqual(d["coverage"]["matched_rows"],1)
        for text in ["title: first\ntitle: second","a: &x [1]\nb: *x","x: !!python/object:os.system {}"]:
            with self.assertRaises(ValueError):load_rule(text)

    def test_case_bound_saved_hunt(self):
        case=self.mixed();save_profile(case,"existing",{})
        self.assertEqual(list_hunts(case),[])
        spec={"mode":"ioc","indicators":[{"type":"ip","value":"192.0.2.1"}]}
        save_hunt(case,"ioc-test",spec)
        self.assertEqual(list_hunts(case),[{"name":"ioc-test","mode":"ioc"}])
        self.assertEqual(get_hunt(case,"ioc-test"),spec)
        self.assertEqual(hunt(case,get_hunt(case,"ioc-test"))["coverage"]["matched_rows"],3)
        self.assertEqual(verify(case),[])

    def test_hunt_loopback_authorization_and_save(self):
        case=self.mixed();server,token=make_server(case,token="test-token")
        t=threading.Thread(target=server.serve_forever,daemon=True);t.start()
        self.addCleanup(server.server_close);self.addCleanup(server.shutdown)
        base=f"http://127.0.0.1:{server.server_port}"
        spec={"mode":"ioc","indicators":[{"type":"ip","value":"192.0.2.1"}]}
        data=json.dumps({"spec":spec}).encode()
        with self.assertRaises(HTTPError) as denied:urlopen(Request(base+"/api/hunt",data=data))
        self.assertEqual(denied.exception.code,403)
        headers={"X-ChronoForge-Token":token,"Origin":base,"Content-Type":"application/json"}
        with urlopen(Request(base+"/api/hunt",data=data,headers=headers)) as f:d=json.load(f)
        self.assertEqual(d["coverage"]["matched_rows"],3)
        with urlopen(Request(base+"/api/hunt-profiles",data=json.dumps({"name":"example","spec":spec}).encode(),headers=headers)) as f:
            self.assertEqual(json.load(f)["name"],"example")
        with urlopen(Request(base+"/api/hunt-profiles?name=example",headers=headers)) as f:
            self.assertEqual(json.load(f)["spec"],spec)
