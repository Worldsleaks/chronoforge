import json,tempfile,threading,unittest,urllib.request,urllib.error
from pathlib import Path
from chronoforge.pipeline import build,verify
from chronoforge.storage import connect,query_events
from chronoforge.workspace import make_server,annotate,notes
EXAMPLES=Path(__file__).resolve().parents[1]/"examples/synthetic"
class IndexedTests(unittest.TestCase):
 def setUp(self):
    self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name)
 def tearDown(self): self.tmp.cleanup()
 def test_query_and_notes(self):
    case=self.root/"case";build([EXAMPLES],case)
    db=connect(case/"case.sqlite3",True)
    try:
        results=query_events(db,{"host":"lab-ws01"},2)
        self.assertEqual(len(results["events"]),2);self.assertGreater(results["total"],2)
        uid=results["events"][0]["event_uid"]
        self.assertEqual(query_events(db,{"uid":uid})["total"],1)
        self.assertGreater(query_events(db,{"ip":"192.0.2.10"})["total"],0)
    finally:db.close()
    annotate(case,uid,"review",True);self.assertEqual(notes(case)[0]["note"],"review");self.assertEqual(verify(case),[])
 def test_loopback_token(self):
    case=self.root/"case";build([EXAMPLES],case)
    server,token=make_server(case);t=threading.Thread(target=server.serve_forever,daemon=True);t.start()
    base=f"http://127.0.0.1:{server.server_port}"
    try:
        with self.assertRaises(urllib.error.HTTPError) as x:urllib.request.urlopen(base+"/api/events")
        self.assertEqual(x.exception.code,403)
        req=urllib.request.Request(base+"/api/events?limit=1",headers={"X-ChronoForge-Token":token})
        with urllib.request.urlopen(req) as f:d=json.load(f)
        self.assertEqual(d["total"],12);self.assertEqual(len(d["events"]),1)
    finally:server.shutdown();server.server_close();t.join()
 def test_resume_contract(self):
    p=self.root/"a.jsonl";p.write_text('{"timestamp":"2026-01-01T00:00:00Z"}\n{"timestamp":"2026-01-01T00:00:01Z"}\n')
    case=self.root/"case"
    with self.assertRaises(RuntimeError):build([p],case,max_records=1)
    with self.assertRaises(ValueError):build([p],case,max_records=2,resume=True)
    self.assertFalse(case.exists())
 def test_large_preview_is_bounded(self):
    p=self.root/"a.jsonl"
    with p.open("w") as f:
        for i in range(1600): f.write(json.dumps({"timestamp":"2026-01-01T00:00:00Z","host":"lab"})+"\n")
    case=self.root/"case";s=build([p],case)
    self.assertEqual(s["event_count"],1600);self.assertEqual(s["preview"]["events"],1500)
    self.assertEqual(verify(case),[])
