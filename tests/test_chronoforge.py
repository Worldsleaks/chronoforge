import csv
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from chronoforge.normalize import parse_timestamp
from chronoforge.pipeline import build, verify
from chronoforge.cli import main

EXAMPLES = Path(__file__).resolve().parents[1] / "examples" / "synthetic"

def lines(path):
    return [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines()]

class TimeTests(unittest.TestCase):
    def test_explicit_offset_equivalent(self):
        self.assertEqual(parse_timestamp("2026-12-20T09:00:00+01:00")[0],
                         parse_timestamp("2026-12-20T08:00:00Z")[0])

    def test_naive_requires_timezone(self):
        with self.assertRaises(ValueError):
            parse_timestamp("2026-12-20T09:00:00")
        self.assertEqual(parse_timestamp("2026-12-20T09:00:00", "Europe/Madrid"),
                         ("2026-12-20T08:00:00.000000Z", "assumed:Europe/Madrid"))

    def test_dst_rejects_ambiguous_and_nonexistent(self):
        for stamp in ("2026-10-25T02:30:00", "2026-03-29T02:30:00"):
            with self.subTest(stamp=stamp), self.assertRaises(ValueError):
                parse_timestamp(stamp, "Europe/Madrid")

    def test_precision(self):
        self.assertEqual(parse_timestamp("2026-12-20T08:00:00.1234560Z")[0],
                         "2026-12-20T08:00:00.123456Z")
        with self.assertRaises(ValueError):
            parse_timestamp("2026-12-20T08:00:00.1234567Z")

class IntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_full_demo_and_deterministic_outputs(self):
        first, second = self.root / "one", self.root / "two"
        summary = build([EXAMPLES], first, case_id="demo")
        build([EXAMPLES], second, case_id="demo")
        self.assertEqual(summary["event_count"], 12)
        self.assertEqual(summary["source_count"], 4)
        self.assertEqual(summary["correlation_count"], 5)
        self.assertEqual(summary["process_link_count"], 1)
        self.assertEqual(summary["rejection_count"], 0)
        self.assertEqual(verify(first), [])
        events = lines(first / "timeline.jsonl")
        self.assertEqual(events, lines(second / "timeline.jsonl"))
        self.assertEqual(events, sorted(events, key=lambda x:(x["timestamp_utc"], x["event_uid"])))
        ids = {e["event_uid"] for e in events}
        self.assertEqual(len(ids), 12)
        for group in lines(first / "correlations.jsonl"):
            self.assertTrue(set(group["event_uids"]).issubset(ids))
        self.assertEqual((first / "manifest.json").read_bytes(), (second / "manifest.json").read_bytes())
        self.assertIn("2026-12-20T08:02:10.0000000Z", {e["timestamp_original"] for e in events})

    def test_mapping_clock_provenance(self):
        p = self.root / "data.jsonl"
        p.write_text(json.dumps({"when":"2026-12-20T08:00:00Z","device":{"name":"LAB"}})+"\n")
        out = self.root / "out"
        build([p], out, mapping={"timestamp":"when","host":"device.name"},
              clock_corrections={"input1/data.jsonl": 8})
        event = lines(out / "timeline.jsonl")[0]
        self.assertEqual(event["host"], "LAB")
        self.assertEqual(event["observed_utc"], "2026-12-20T08:00:00.000000Z")
        self.assertEqual(event["timestamp_utc"], "2026-12-20T08:00:08.000000Z")
        self.assertEqual(event["provenance"]["sha256"], hashlib.sha256(p.read_bytes()).hexdigest())

    def test_rejects_malformed_and_duplicate_keys(self):
        p = self.root / "data.jsonl"
        p.write_text('{"timestamp":"2026-12-20T08:00:00Z"}\n{bad}\n{"timestamp":"2026-12-20T08:00:00Z","x":1,"x":2}\n{"timestamp":"2026-12-20T08:00:00"}\n')
        out = self.root / "out"
        self.assertEqual(main(["build",str(p),"-o",str(out)]), 2)
        self.assertEqual(len(lines(out / "timeline.jsonl")), 1)
        self.assertEqual(len(lines(out / "rejected.jsonl")), 3)
        self.assertEqual(verify(out), [])

    def test_manifest_tamper(self):
        out = self.root / "out"
        build([EXAMPLES], out)
        with (out / "timeline.jsonl").open("a") as f:
            f.write("{}\n")
        self.assertTrue(any("timeline.jsonl" in s for s in verify(out)))

    def test_overwrite_refused(self):
        out = self.root / "out"
        out.mkdir()
        (out / "keep").write_text("unchanged")
        with self.assertRaises(ValueError):
            build([EXAMPLES], out)
        self.assertEqual((out / "keep").read_text(), "unchanged")

    def test_payload_and_csv_injection(self):
        p = self.root / "data.jsonl"
        malicious = "</script><script>alert(1)</script>"
        p.write_text(json.dumps({"timestamp":"2026-12-20T08:00:00Z","message":malicious,"user":"=1+1"})+"\n")
        out = self.root / "out"
        build([p], out)
        self.assertNotIn(malicious, (out / "report.html").read_text(encoding="utf-8"))
        self.assertEqual(lines(out / "timeline.jsonl")[0]["message"], malicious)
        with (out / "timeline.csv").open(newline="", encoding="utf-8") as f:
            self.assertEqual(next(csv.DictReader(f))["user"], "'=1+1")

    def test_dtd_rejected(self):
        p = self.root / "data.xml"
        p.write_text('<!DOCTYPE Event [<!ENTITY x "x">]><Event>&x;</Event>')
        summary = build([p], self.root / "out")
        self.assertEqual(summary["rejection_count"], 1)
        self.assertEqual(summary["event_count"], 0)

    def test_record_limit_atomic(self):
        out = self.root / "out"
        with self.assertRaises(RuntimeError):
            build([EXAMPLES], out, max_records=1)
        self.assertFalse(out.exists())

    def test_correlation_fixed_window(self):
        p = self.root / "data.jsonl"
        with p.open("w") as f:
            for stamp in ("08:00:00", "08:04:00", "08:08:00"):
                f.write(json.dumps({"timestamp":f"2026-12-20T{stamp}Z","source_ip":"192.0.2.1"})+"\n")
        out = self.root / "out"
        build([p], out, window=300)
        groups = lines(out / "correlations.jsonl")
        self.assertEqual(len(groups),1)
        self.assertEqual(groups[0]["event_count"],2)

    def test_yearless_syslog(self):
        p = self.root / "auth.log"
        p.write_text("Dec 20 09:00:00 lab sshd[100]: Accepted publickey for demo from 192.0.2.1 port 1234 ssh2\n")
        out = self.root / "out"
        build([p], out, tz_name="Europe/Madrid", year=2026)
        event = lines(out / "timeline.jsonl")[0]
        self.assertEqual(event["timestamp_utc"],"2026-12-20T08:00:00.000000Z")
        self.assertEqual(event["event_type"],"ssh_auth_success")

    def test_skipped_format_requires_review(self):
        p = self.root / "inputs"
        p.mkdir()
        (p / "a.jsonl").write_text('{"timestamp":"2026-12-20T08:00:00Z"}\n')
        (p / "raw.bin").write_bytes(b"not an XML export")
        out = self.root / "out"
        summary = build([p], out)
        self.assertEqual(summary["skipped_count"], 1)
        self.assertEqual(summary["status"], "review_required")

if __name__ == "__main__":
    unittest.main()
