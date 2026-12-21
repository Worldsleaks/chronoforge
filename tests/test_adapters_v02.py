import json, tempfile, unittest, sqlite3
from pathlib import Path
from chronoforge.pipeline import build
from chronoforge.normalize import normalize
from chronoforge.artifact_adapters import records
class Adapters02(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name)
    def tearDown(self): self.tmp.cleanup()
    def test_artifacthog_upstream_reference(self):
        p=self.root/"a.jsonl"
        p.write_text('\n'.join(json.dumps(x) for x in [
            {"schema":"artifacthog.ai_ready/1","record_kind":"chunk_context","host":"host-demo"},
            {"schema":"artifacthog.ai_ready/1","record_kind":"event","event_id":"a-demo:2","timestamp_utc":"2026-01-01T10:00:00Z","time_basis":"collector_end_observation","event_type":"process_start","fields":{"pid":10,"image":"demo"},"evidence":{"sha256":"a"*64,"record":2,"artifact_id":"a-demo"}}]))
        s=build([p],self.root/"o",source_config={"input1/a.jsonl":{"adapter":"artifacthog"}})
        e=json.loads((self.root/"o/timeline.jsonl").read_text())
        self.assertEqual(s["event_count"],1);self.assertEqual(e["upstream_reference"]["sha256"],"a"*64)
        self.assertEqual(e["time_semantics"],"upstream:collector_end_observation")
    def test_precision_and_multiple_ips(self):
        e=normalize({"timestamp":"2026-01-01T00:00:00.123456789Z","source_ip":["192.0.2.1","192.0.2.2"]},{"path":"a","sha256":"a"*64,"adapter":"jsonl"},"1",clock_offset=1)
        self.assertEqual(e["timestamp_precise_utc"],"2026-01-01T00:00:01.123456789Z")
        self.assertEqual(e["source_ips"],["192.0.2.1","192.0.2.2"]);self.assertIsNone(e["source_ip"])
    def test_journal(self):
        p=self.root/"journal.jsonl";p.write_text('{"__REALTIME_TIMESTAMP":"1000001","_HOSTNAME":"lab","MESSAGE":"demo"}')
        row=list(records(p,"journal"))[0][1]
        self.assertEqual(row["timestamp"],"1970-01-01T00:00:01.000001Z")
        self.assertEqual(row["_time_semantics"],"journal_reception")
    def test_mft_prefetch(self):
        p=self.root/"mft.csv";p.write_text("FileName,ParentPath,Created0x10,LastModified0x10\na,c:/lab,2026-01-01T00:00:00Z,2026-01-01T00:00:01Z\n")
        rows=list(records(p,"mft-csv"));self.assertEqual(len(rows),2);self.assertNotEqual(rows[0][0],rows[1][0])
        p=self.root/"pf.csv";p.write_text("Executable,LastRun,PreviousRun0\na.exe,2026-01-01T00:00:00Z,2025-01-01T00:00:00Z\n")
        self.assertEqual(len(list(records(p,"prefetch-csv"))),2)
    def test_plaso_explicit_epoch(self):
        p=self.root/"plaso.jsonl";p.write_text('{"timestamp":1000001,"data_type":"demo","timestamp_desc":"Creation Time"}')
        self.assertEqual(list(records(p,"plaso"))[0][1]["timestamp"],"1970-01-01T00:00:01.000001Z")
    def test_browser_history(self):
        p=self.root/"history";db=sqlite3.connect(p)
        db.executescript("CREATE TABLE urls(id INTEGER,url TEXT,title TEXT);CREATE TABLE visits(id INTEGER,url INTEGER,visit_time INTEGER);INSERT INTO urls VALUES(1,'https://example.test','demo');INSERT INTO visits VALUES(1,1,11644473600000000);")
        db.close();row=list(records(p,"chrome-history"))[0][1]
        self.assertEqual(row["timestamp"],"1970-01-01T00:00:00.000000Z")
        Path(str(p)+"-wal").touch()
        with self.assertRaises(ValueError):list(records(p,"chrome-history"))
