import json,tempfile,unittest,threading,urllib.request
from pathlib import Path
from chronoforge.pipeline import build,verify
from chronoforge.hypothesis import proposals,validate_claim,related_evidence
from chronoforge.workspace import make_server
ROOT=Path(__file__).resolve().parents[1]/"examples"

class HypothesisTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.root=Path(self.temp.name)
        self.case=self.root/"case";build([ROOT/"enterprise"],self.case,source_config=json.loads((ROOT/"enterprise-sources.json").read_text(encoding="utf-8")))
        self.data=proposals(self.case)
        self.claim=next(p["claim"] for p in self.data["proposals"] if p["claim"]["type"]=="remote_access")
    def tearDown(self):self.temp.cleanup()
    def test_proposal_and_deterministic_check(self):
        self.assertEqual(self.data,proposals(self.case))
        self.assertEqual(validate_claim(self.case,self.claim)["status"],"consistent_with_predicate")
        bad={**self.claim,"logon":self.claim["flow"],"flow":self.claim["logon"]}
        self.assertEqual(validate_claim(self.case,bad)["status"],"inconsistent")
        absent={**self.claim,"corroboration":"CF:"+"a"*64}
        self.assertEqual(validate_claim(self.case,absent)["status"],"inconclusive")
        self.assertEqual(validate_claim(self.case,self.claim,max_events=1)["status"],"inconclusive")
    def test_exact_field_and_sequence_checks(self):
        claim={"type":"event_fields","citation":self.claim["flow"],"expected":{"source_ip":"192.0.2.10","destination_ip":"192.0.2.20"}}
        self.assertEqual(validate_claim(self.case,claim)["status"],"consistent_with_predicate")
        claim["expected"]["source_ip"]="192.0.2.20"
        self.assertEqual(validate_claim(self.case,claim)["status"],"inconsistent")
        seq={"type":"sequence","citations":[self.claim["flow"],self.claim["logon"]],"requirements":{"same_host":True}}
        self.assertEqual(validate_claim(self.case,seq)["status"],"inconsistent")
        with self.assertRaises(ValueError):validate_claim(self.case,{"type":"sql","statement":"SELECT *"})
        with self.assertRaises(ValueError):validate_claim(self.case,{"type":"event_fields","citation":self.claim["flow"],"expected":{"raw":"anything"}})
    def test_related_and_privacy_boundary(self):
        d=related_evidence(self.case,self.claim["flow"])
        self.assertEqual(d["matched"],1);self.assertEqual(d["events"][0]["event_type"],"process_start")
        self.assertNotIn("command_line",json.dumps(d))
        self.assertEqual(related_evidence(self.case,self.claim["flow"],0,0)["matched"],0)
        with self.assertRaises(ValueError):related_evidence(self.case,self.claim["flow"],before_seconds=3601)
        self.assertEqual(verify(self.case),[])
    def test_loopback_review(self):
        server,token=make_server(self.case);t=threading.Thread(target=server.serve_forever,daemon=True);t.start()
        base=f"http://127.0.0.1:{server.server_port}"
        try:
            headers={"X-ChronoForge-Token":token}
            with urllib.request.urlopen(urllib.request.Request(base+"/api/proposals",headers=headers),timeout=10) as f:d=json.load(f)
            self.assertTrue(d["proposals"])
            req=urllib.request.Request(base+"/api/claim-check",data=json.dumps({"claim":self.claim}).encode(),headers={**headers,"Origin":base,"Content-Type":"application/json"})
            with urllib.request.urlopen(req,timeout=10) as f:d=json.load(f)
            self.assertEqual(d["status"],"consistent_with_predicate")
        finally:server.shutdown();server.server_close();t.join()
