import json,tempfile,threading,unittest,urllib.request,urllib.error
from pathlib import Path
from chronoforge.pipeline import build,verify
from chronoforge.graph import reconstruct
from chronoforge.reports import graph_report,verify_derivative
from chronoforge.investigation import CaseView,investigate
from chronoforge.workspace import make_server

ROOT=Path(__file__).resolve().parents[1]/"examples"
class GraphTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.root=Path(self.temp.name)
        self.case=self.root/"case";build([ROOT/"enterprise"],self.case,source_config=json.loads((ROOT/"enterprise-sources.json").read_text(encoding="utf-8")))
    def tearDown(self):self.temp.cleanup()
    def test_graph_exact_refs_and_candidates(self):
        d=reconstruct(self.case)
        self.assertEqual(d["status"],"complete")
        self.assertEqual((len(d["nodes"]),len(d["edges"])),(28,36))
        self.assertEqual(d,reconstruct(self.case))
        self.assertEqual(len(d["remote_access_candidates"]),1)
        route=d["remote_access_candidates"][0]
        self.assertEqual(route["source_host"],"fictional-endpoint.example")
        self.assertEqual(route["target_host"],"fictional-server.example")
        self.assertEqual(route["technique_id"],"T1021.001")
        self.assertEqual(len({r["event_uid"] for r in route["evidence"]}),3)
        with CaseView(self.case).open() as db:
            for x in d["edges"]:
                for r in x["evidence"]:
                    self.assertTrue(db.execute("SELECT 1 FROM events WHERE uid=?",(r["event_uid"],)).fetchone())
        node_ids={n["id"] for n in d["nodes"]}
        self.assertTrue(all(x["source"] in node_ids and x["target"] in node_ids for x in d["edges"]))
    def test_caps_and_scope_no_false_path(self):
        d=reconstruct(self.case,max_nodes=3,max_edges=1,max_events=5)
        self.assertEqual(d["status"],"review_required")
        self.assertLessEqual(len(d["nodes"]),3);self.assertLessEqual(len(d["edges"]),1)
        self.assertEqual(d["coverage"]["omitted_events"],14)
        self.assertFalse(reconstruct(self.case,{"host":"fictional-endpoint.example"})["remote_access_candidates"])
        with self.assertRaises(ValueError):reconstruct(self.case,max_nodes=5001)
    def test_binding_conflict_and_no_independent_target(self):
        files={}
        for name in ("mde-network","mde-logon","chronicle-udm"):
            files[name]=json.loads((ROOT/"enterprise"/(name+".jsonl")).read_text(encoding="utf-8"))
        # UDM-only target role in the same flow is insufficient as a separate corroborating observation.
        udm={"metadata":{"event_timestamp":"2026-01-02T10:00:01Z","event_type":"NETWORK_CONNECTION"},
             "principal":{"hostname":"fictional-endpoint.example","ip":["192.0.2.10"]},"target":{"hostname":"fictional-server.example","ip":["192.0.2.20"]}}
        p=self.root/"chronicle-udm.jsonl";p.write_text(json.dumps(udm)+"\n",encoding="utf-8")
        q=self.root/"mde-logon.jsonl";q.write_text(json.dumps(files["mde-logon"])+"\n",encoding="utf-8")
        case=self.root/"only-same-flow";build([p,q],case,source_config={"input1/chronicle-udm.jsonl":{"adapter":"chronicle-udm"},"input2/mde-logon.jsonl":{"adapter":"mde-logon"}})
        self.assertFalse(reconstruct(case)["remote_access_candidates"])
        extra={**files["chronicle-udm"],"principal":{"hostname":"conflicting.example","ip":["192.0.2.20"]}}
        p.write_text(json.dumps(files["chronicle-udm"])+"\n"+json.dumps(extra)+"\n",encoding="utf-8")
        r=self.root/"mde-network.jsonl";r.write_text(json.dumps(files["mde-network"])+"\n",encoding="utf-8")
        case=self.root/"conflict";build([p,q,r],case,source_config={"input1/chronicle-udm.jsonl":{"adapter":"chronicle-udm"},"input2/mde-logon.jsonl":{"adapter":"mde-logon"},"input3/mde-network.jsonl":{"adapter":"mde-network"}})
        d=reconstruct(case)
        self.assertEqual(d["coverage"]["route_review"]["scoped_conflicting_ip_bindings"],1)
        self.assertFalse(d["remote_access_candidates"])
    def test_graph_report_and_endpoint(self):
        output=self.root/"graph-report";graph_report(self.case,output)
        self.assertEqual(verify_derivative(output),[])
        self.assertEqual(verify(self.case),[])
        self.assertIn("Corroboration",(output/"graph.html").read_text(encoding="utf-8").title())
        server,token=make_server(self.case);t=threading.Thread(target=server.serve_forever,daemon=True);t.start()
        try:
            url=f"http://127.0.0.1:{server.server_port}/api/graph"
            with self.assertRaises(urllib.error.HTTPError):urllib.request.urlopen(url,timeout=10)
            req=urllib.request.Request(url,headers={"X-ChronoForge-Token":token})
            with urllib.request.urlopen(req,timeout=10) as f:d=json.load(f)
            self.assertEqual(len(d["remote_access_candidates"]),1)
        finally:server.shutdown();server.server_close();t.join()
    def test_more_attack_mapping_requires_provider_and_process_kind(self):
        p=self.root/"windows.jsonl"
        rows=[
            {"timestamp":"2026-01-01T00:00:00Z","event_type":"process_start","process":"python3.11"},
            {"timestamp":"2026-01-01T00:00:01Z","event_type":"process_start","process":"notpython.exe"},
            {"timestamp":"2026-01-01T00:00:02Z","event_code":"4720","provider":"Microsoft-Windows-Security-Auditing"},
            {"timestamp":"2026-01-01T00:00:03Z","event_code":"4732","provider":"Microsoft-Windows-Security-Auditing"},
            {"timestamp":"2026-01-01T00:00:04Z","event_code":"4732","provider":"other"},
        ]
        p.write_text("".join(json.dumps(r)+"\n" for r in rows),encoding="utf-8")
        case=self.root/"windows";build([p],case)
        self.assertEqual([x["technique_id"] for x in investigate(case)["attack_candidates"]],["T1059.006","T1136","T1098"])
