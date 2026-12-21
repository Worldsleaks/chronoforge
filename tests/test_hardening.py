import contextlib,io,json,tempfile,unittest
from pathlib import Path
from chronoforge.pipeline import build,verify
from chronoforge.investigation import CaseView,investigate
from chronoforge.cli import main
from chronoforge.adapters import strict_json
from chronoforge.normalize import normalize

class HardeningTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.root=Path(self.temp.name)
        self.input=self.root/"source.jsonl";self.case=self.root/"case"
    def tearDown(self):self.temp.cleanup()
    def make(self,rows):
        self.input.write_text("".join(json.dumps(x)+"\n" for x in rows),encoding="utf-8")
        build([self.input],self.case)
    def test_duplicates_not_attempts(self):
        row={"timestamp":"2026-01-02T10:00:00Z","host":"test","user":"demo","event_type":"ssh_auth_failure","source_ip":"192.0.2.123"}
        self.make([row]*8)
        d=investigate(self.case)
        self.assertEqual(d["coverage"]["same_time_failure_observations_not_counted"],7)
        self.assertFalse(d["attack_candidates"])
    def test_query_and_export_refuse_tampering(self):
        self.make([{"timestamp":"2026-01-01T00:00:00Z"}])
        dest=self.root/"export.jsonl"
        with contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main(["export",str(self.case),"-o",str(dest)]),0)
            self.assertEqual(main(["export",str(self.case),"-o",str(dest)]),1)
            (self.case/"summary.json").write_text("{}",encoding="utf-8")
            self.assertEqual(main(["query",str(self.case)]),1)
            self.assertEqual(main(["export",str(self.case),"-o",str(self.root/"bad.jsonl")]),1)
        self.assertFalse((self.root/"bad.jsonl").exists())
    def test_manifest_validation(self):
        self.make([{"timestamp":"2026-01-01T00:00:00Z"}])
        p=self.case/"manifest.json";d=json.loads(p.read_text(encoding="utf-8"))
        d["outputs"]["summary.json"]["size_bytes"]=True
        p.write_text(json.dumps(d),encoding="utf-8")
        with self.assertRaises(ValueError):verify(self.case)
        with self.assertRaises(ValueError):strict_json('['*2000+'0'+']'*2000)
    def test_case_insensitive_conflicting_field(self):
        self.make([{"timestamp":"2026-01-01T00:00:00Z","HOST":"one","host":"two"}])
        self.assertEqual(CaseView(self.case).summary["rejection_count"],1)
