import json
import sqlite3
import tempfile
import threading
from urllib.request import Request,urlopen
from urllib.error import HTTPError
import unittest
from pathlib import Path
from unittest.mock import patch

from chronoforge.hunting import hunt
from chronoforge.investigation import CaseView
from chronoforge.pipeline import build, verify
from chronoforge.workspace import make_server

ROOT=Path(__file__).resolve().parents[1]
UDM=ROOT/"examples/udm-search/search.csv"

class ExactIndexTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.spec={"mode":"ioc","indicators":[{"type":"ip","value":"192.0.2.1"},
                   {"type":"ip","value":"2001:0db8::1"},{"type":"ip","value":"203.0.113.99"},
                   {"type":"sha256","value":"a"*64},{"type":"domain","value":"test.example"},
                   {"type":"url","value":"https://test.example/path"}]}

    def fixture(self,index=True):
        p=self.root/"sample.jsonl"
        events=[{"timestamp":"2026-01-03T01:00:00Z","source_ip":"192.0.2.1","host":"test.example","sha256":"a"*64,"url":"https://test.example/path"},
                {"timestamp":"2026-01-01T01:00:00Z","destination_ip":"192.0.2.1"},
                {"timestamp":"2026-01-02T01:00:00Z","message":"192.0.2.1"},
                {"timestamp":"2026-01-02T03:00:00Z","url":"https://example.test/"+("x"*4100)},
                {"timestamp":"invalid"}]
        p.write_text("".join(json.dumps(e)+"\n" for e in events),encoding="utf-8")
        case=self.root/"case"
        build([p,UDM],case,source_config={"input2/search.csv":{"adapter":"chronicle-udm"}},compact=True,ioc_index=index)
        return case

    def test_exact_parity_and_seal(self):
        case=self.fixture()
        view=CaseView(case)
        summary=view.summary
        self.assertTrue(summary["hunt_index"]["complete"])
        self.assertEqual(summary["hunt_index"]["limited_projection_rows"],1)
        self.assertEqual(summary["hunt_index"]["accepted_records"],summary["accepted_record_count"])
        before=hunt(view,self.spec,limit=500)
        after=hunt(view,self.spec,limit=500,indexed_full=True)
        for key in ("samples","indicators","spec_sha256"):
            self.assertEqual(before[key],after[key],key)
        for key in before["coverage"]:
            if key!="payload_rows_read":self.assertEqual(before["coverage"][key],after["coverage"][key],key)
        self.assertEqual(sorted(before["origins"],key=lambda x:x["source"]),sorted(after["origins"],key=lambda x:x["source"]))
        self.assertEqual(after["coverage"]["payload_rows_read"],len(after["samples"]))
        result=hunt(view,self.spec,max_scan=1,limit=2,indexed_full=True)
        self.assertEqual(result["samples"],before["samples"][:2])
        self.assertTrue(result["coverage"]["scan_complete"])
        self.assertFalse(hunt(view,self.spec,max_scan=1)["coverage"]["scan_complete"])
        self.assertEqual(verify(case),[])
        with sqlite3.connect(case/"case.sqlite3") as db:
            db.execute("DELETE FROM hunt_memberships")
        with self.assertRaises(ValueError):hunt(view,self.spec,indexed_full=True)

    def test_incompatible_scope_type_and_legacy(self):
        case=self.fixture(False)
        self.assertRaises(ValueError,hunt,case,self.spec,indexed_full=True)
        self.assertTrue(hunt(case,self.spec)["coverage"]["scan_complete"])
        for spec in ({"mode":"ioc","indicators":[{"type":"cidr","value":"192.0.2.0/24"}]},
                     {**self.spec,"scope":{"time":"timed"}}, {"mode":"query","query":{"field":"host","op":"exists","value":True}}):
            self.assertRaises(ValueError,hunt,case,spec,indexed_full=True)

    def test_index_failure_is_atomic_and_resume(self):
        p=self.root/"small.jsonl"
        p.write_text('{"timestamp":"2026-01-01T00:00:00Z","source_ip":"192.0.2.1"}\n',encoding="utf-8")
        c=self.root/"resume"
        from chronoforge import hunting
        with patch.object(hunting,"projection",side_effect=RuntimeError("test interruption")):
            with self.assertRaises(RuntimeError):build([p],c,compact=True,ioc_index=True)
        self.assertFalse(c.exists())
        dbpath=c.parent/("."+c.name+".chronoforge-work")/"case.sqlite3"
        with sqlite3.connect(dbpath) as db:
            self.assertFalse(db.execute("SELECT 1 FROM sqlite_master WHERE name='hunt_index_meta'").fetchone())
            self.assertEqual(db.execute("SELECT count(*) FROM events").fetchone()[0],1)
        with self.assertRaises(ValueError):build([p],c,compact=True,resume=True)
        build([p],c,compact=True,ioc_index=True,resume=True)
        self.assertEqual(hunt(c,self.spec,indexed_full=True)["coverage"]["matched_rows"],1)
        self.assertEqual(verify(c),[])

    def test_empty_and_many_indicators(self):
        case=self.fixture()
        d=hunt(case,{"mode":"ioc","indicators":[{"type":"ip","value":"203.0.113.254"}]},indexed_full=True)
        self.assertEqual(d["coverage"]["matched_rows"],0)
        self.assertEqual(d["coverage"]["payload_rows_read"],0)
        spec={"mode":"ioc","indicators":[{"type":"ip","value":f"2001:db8::{i:x}"} for i in range(1,1001)]}
        self.assertEqual(hunt(case,spec,indexed_full=True)["indicators"],hunt(case,spec)["indicators"])

    def test_many_present_indicators_and_api(self):
        p=self.root/"many.jsonl"
        events=[{"timestamp":"2026-01-01T00:00:00Z","source_ip":f"2001:db8::{i:x}"} for i in range(1,1001)]
        p.write_text("".join(json.dumps(e)+"\n" for e in events),encoding="utf-8")
        case=self.root/"many"
        build([p],case,compact=True,ioc_index=True)
        spec={"mode":"ioc","indicators":[{"type":"ip","value":e["source_ip"]} for e in events]}
        view=CaseView(case)
        d=hunt(view,spec,limit=1,indexed_full=True)
        self.assertEqual(d["coverage"]["matched_rows"],1000)
        self.assertEqual(d["coverage"]["payload_rows_read"],1)
        self.assertEqual(d["indicators"],hunt(view,spec,limit=1)["indicators"])
        server,token=make_server(case,token="test-index-token")
        t=threading.Thread(target=server.serve_forever,daemon=True);t.start()
        self.addCleanup(server.server_close);self.addCleanup(server.shutdown)
        base=f"http://127.0.0.1:{server.server_port}"
        data=json.dumps({"spec":spec,"indexed_full":True,"limit":1}).encode()
        with self.assertRaises(HTTPError) as denied:urlopen(Request(base+"/api/hunt",data=data))
        self.assertEqual(denied.exception.code,403)
        headers={"X-ChronoForge-Token":token,"Origin":base,"Content-Type":"application/json"}
        with urlopen(Request(base+"/api/hunt",data=data,headers=headers)) as f:actual=json.load(f)
        self.assertEqual(actual["coverage"]["matched_rows"],1000)
        self.assertEqual(actual["strategy"],"sealed_exact_index")
