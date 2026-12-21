"""Synthetic equivalents of large-export failure modes; no real records."""
import csv,json,tempfile,unittest,urllib.request,threading,importlib.util
from pathlib import Path
from chronoforge.pipeline import build,verify
from chronoforge.investigation import CaseView,investigate
from chronoforge.graph import reconstruct
from chronoforge.storage import query_events
from chronoforge.mde_context import context
from chronoforge.workspace import make_server

class MDEHotfixTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.root=Path(self.temp.name)
        self.p=self.root/"telemetry.csv";self.case=self.root/"case"
        common={"Computer Name":"fictional.test","Machine Id":"synthetic-machine","Data Type":"Events"}
        def row(at,action,**kw):
            return dict(common,**{"Event Time":"2026-01-02T10:00:"+at,"Action Type":action},**kw)
        def creation(at,pid,**kw):
            return row(at,"ProcessCreated",**{"Process Id":pid,"Process Creation Time":"2026-01-02T10:00:"+at,"File Name":"bash"},**kw)
        def observation(at,pid,started,**kw):
            return row(at,"ConnectionSuccess",**{"Initiating Process Id":pid,"Initiating Process Creation Time":"2026-01-02T10:00:"+started,"Initiating Process File Name":"bash"},**kw)
        rows=[creation("00.000","10"),creation("01.000","10"), # PID reuse
              creation("02.000","20"),creation("02.000","20"), # ambiguous copies
              observation("03.000","10","01.000",**{"Alert Ids":"fictional-explicit-id"}),
              observation("04.000","20","02.000",**{"Alert Ids":"fictional-explicit-id"}),
              observation("04.500","10","08.000"), # future
              observation("04.600","10","00.000",**{"Machine Id override":"ignored"}), # exact earlier creation
              row("05.000","Alert",**{"Categories":"Execution (alertCategory)"}),
              row("05.001","AntivirusDetection",**{"Additional Fields":'{"ThreatName":"Synthetic:Test","WasRemediated":true}'}),
              observation("05.002","99","01.000",**{"Alert Ids":"id-a/id-b"}), # do not split
              observation("05.003","10","01.000",**{"Alert Ids":"fictional-explicit-id"})]
        rows[-1]["Machine Id"]="another-device" # same token must not link across devices
        columns=list(dict.fromkeys(k for r in rows for k in r))
        with self.p.open("w",encoding="utf-8",newline="") as f:
            w=csv.DictWriter(f,fieldnames=columns);w.writeheader();w.writerows(rows)
        self.cfg={"input1/telemetry.csv":{"adapter":"mde-timeline","timezone":"UTC"}}
        self.summary=build([self.p],self.case,source_config=self.cfg,compact=True)
    def tearDown(self):self.temp.cleanup()
    def test_compact_exact_fields_and_integrity(self):
        self.assertEqual(self.summary["event_count"],12)
        self.assertEqual(self.summary["layout"],"compact-indexed")
        self.assertEqual(verify(self.case),[])
        self.assertFalse((self.case/"timeline.jsonl").exists())
        self.assertFalse((self.case/"timeline.csv").exists())
        with self.p.open(newline="",encoding="utf-8") as f:
            expected=list(csv.DictReader(f))
        with CaseView(self.case).open() as db:
            actual=[json.loads(r[0]) for r in db.execute("SELECT payload FROM events ORDER BY rowid")]
        self.assertEqual([x["raw"]["_enterprise_original"] for x in actual],expected)
        self.assertTrue(all(x["process_guid"] is None for x in actual))
        spec=importlib.util.spec_from_file_location("reconcile_csv",Path(__file__).resolve().parents[1]/"validation/reconcile_csv.py")
        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        result=module.reconcile(self.case,self.p,"input1/telemetry.csv")
        self.assertEqual(result["status"],"complete")
        self.assertEqual(result["records_reconciled"],12)
        # Layout cannot accidentally allow omitted output in a full case.
        manifest=self.case/"manifest.json";d=json.loads(manifest.read_text());d["layout"]="full";manifest.write_text(json.dumps(d))
        with self.assertRaises(ValueError):verify(self.case)
    def test_scoped_exact_candidates_and_alert_context(self):
        view=CaseView(self.case)
        with view.open() as db:
            rows=[json.loads(r[0]) for r in db.execute("SELECT payload FROM events ORDER BY rowid")]
            links={r["child_event_uid"]:r for r in (json.loads(x[0]) for x in db.execute("SELECT payload FROM links"))}
            matching=query_events(db,{"alert_id":"fictional-explicit-id"})
        self.assertEqual(matching["total"],3) # query only; context is device scoped
        self.assertEqual(links[rows[4]["event_uid"]]["parent_event_uid"],rows[1]["event_uid"])
        self.assertEqual(links[rows[4]["event_uid"]]["status"],"candidate")
        self.assertEqual(links[rows[5]["event_uid"]]["status"],"ambiguous")
        self.assertNotIn(rows[6]["event_uid"],links)
        self.assertEqual(links[rows[7]["event_uid"]]["parent_event_uid"],rows[0]["event_uid"])
        self.assertNotIn(rows[-1]["event_uid"],links)
        exact=context(view,rows[4]["event_uid"])
        self.assertEqual(exact["exact_count"],1)
        self.assertEqual(exact["exact"][0]["event_uid"],rows[5]["event_uid"])
        marker=context(view,rows[8]["event_uid"])
        self.assertEqual(marker["exact_count"],0)
        self.assertTrue(any(x["event_uid"]==rows[9]["event_uid"] for x in marker["nearby"]))
        self.assertTrue(all(x["relationship"]=="temporal_context_only" for x in marker["nearby"]))
        self.assertIsNone(rows[10]["raw"]["_enterprise"]["alert_id_exact"])
        self.assertEqual(self.summary["derivation"]["mde_alert_linked_rows"],3)
    def test_routine_aggregation_and_graph(self):
        d=investigate(self.case)
        interpreter=[x for x in d["attack_candidates"] if x["rule_id"]=="interpreter-execution"]
        self.assertEqual(len(interpreter),1)
        self.assertEqual(interpreter[0]["observation_count"],4)
        self.assertEqual(d["coverage"]["mde_repeated_interpreter_observations_aggregated"],3)
        g=reconstruct(self.case)
        self.assertTrue(any(n["kind"]=="process_candidate" for n in g["nodes"]))
        self.assertTrue(any(n["kind"]=="process_label" for n in g["nodes"]))
    def test_workspace_alert_context(self):
        view=CaseView(self.case)
        with view.open() as db:uid=query_events(db,{"kind":"mde_alert"})["events"][0]["event_uid"]
        server,token=make_server(self.case);t=threading.Thread(target=server.serve_forever,daemon=True);t.start()
        try:
            url=f"http://127.0.0.1:{server.server_port}/api/mde-context?uid={uid}"
            with urllib.request.urlopen(urllib.request.Request(url,headers={"X-ChronoForge-Token":token}),timeout=10) as f:d=json.load(f)
            self.assertEqual(d["exact_count"],0);self.assertGreater(d["nearby_count"],0)
        finally:server.shutdown();server.server_close();t.join()

if __name__=="__main__":unittest.main()
