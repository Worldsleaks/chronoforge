import importlib.util,json,sqlite3,tempfile,threading,unittest,urllib.request
from pathlib import Path
from contextlib import closing
from chronoforge.pipeline import build,verify
from chronoforge.investigation import CaseView
from chronoforge import custody
from chronoforge.reports import verify_derivative
from chronoforge.workspace import make_server

@unittest.skipUnless(importlib.util.find_spec("cryptography"),"optional Ed25519 dependency not installed")
class CustodyTests(unittest.TestCase):
    def setUp(self):
        from cryptography.hazmat.primitives import serialization as s
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        self.temp=tempfile.TemporaryDirectory();self.root=Path(self.temp.name)
        p=self.root/"source.jsonl";p.write_text('{"timestamp":"2026-01-01T00:00:00Z","host":"test"}\n',encoding="utf-8")
        self.case=self.root/"case";build([p],self.case)
        with CaseView(self.case).open() as db:self.ref="CF:"+db.execute("SELECT uid FROM events").fetchone()[0]
        self.keys=[];self.pub=[]
        for i in range(2):
            k=Ed25519PrivateKey.generate()
            priv=self.root/f"{i}.pem";pub=self.root/f"{i}.pub.pem"
            priv.write_bytes(k.private_bytes(s.Encoding.PEM,s.PrivateFormat.PKCS8,s.NoEncryption()))
            pub.write_bytes(k.public_key().public_bytes(s.Encoding.PEM,s.PublicFormat.SubjectPublicKeyInfo))
            self.keys.append(priv);self.pub.append(pub)
        self.ledger=self.root/"ledger.sqlite3";self.cp=self.root/"checkpoint.json"
    def tearDown(self):self.temp.cleanup()
    def append(self,i=0):
        return custody.append(self.case,self.ledger,self.keys[i],self.pub,"analyst-"+str(i),"annotation","Synthetic review",[self.ref])
    def test_multi_signer_checkpoint_and_package(self):
        a=self.append();b=self.append(1)
        self.assertEqual(b["body"]["previous_hash"],a["entry_hash"])
        custody.checkpoint(self.case,self.ledger,self.cp,self.keys[1],self.pub)
        verified=custody.verify(self.case,self.ledger,self.pub,self.cp,True)["verification"]
        self.assertEqual((verified["entry_count"],verified["anchored_prefix_entries"],len(verified["signer_key_ids"])),(2,2,2))
        d=self.root/"package";custody.package(self.case,self.ledger,d,self.pub,self.cp)
        self.assertEqual(verify_derivative(d),[])
        self.assertEqual(custody.verify_package(self.case,d,self.pub,True,self.cp)["entry_count"],2)
        with self.assertRaises(ValueError):custody.verify_package(self.case,d,self.pub,True)
        self.assertEqual(verify(self.case),[])
        self.append()
        v=custody.verify(self.case,self.ledger,self.pub,self.cp)["verification"]
        self.assertEqual(v["unanchored_suffix_entries"],1)
        with self.assertRaises(ValueError):custody.verify(self.case,self.ledger,self.pub,self.cp,True)
    def test_reject_tampering_truncation_wrong_key(self):
        self.append();self.append(1);custody.checkpoint(self.case,self.ledger,self.cp,self.keys[0],self.pub)
        with self.assertRaises(ValueError):custody.verify(self.case,self.ledger,[self.pub[0]])
        with closing(sqlite3.connect(self.ledger)) as db, db:
            db.execute("DELETE FROM ledger WHERE seq=2")
        self.assertEqual(custody.verify(self.case,self.ledger,self.pub)["verification"]["unanchored_suffix_entries"],1)
        with self.assertRaises(ValueError):custody.verify(self.case,self.ledger,self.pub,self.cp)
        with closing(sqlite3.connect(self.ledger)) as db, db:
            x=json.loads(db.execute("SELECT payload FROM ledger WHERE seq=1").fetchone()[0]);x["body"]["note"]="changed"
            db.execute("UPDATE ledger SET payload=? WHERE seq=1",(json.dumps(x),))
        with self.assertRaises(ValueError):custody.verify(self.case,self.ledger,self.pub)
    def test_bad_reference_and_sealed_case(self):
        with self.assertRaises(ValueError):custody.append(self.case,self.case/"ledger.sqlite3",self.keys[0],self.pub,"analyst","review")
        with self.assertRaises(ValueError):custody.append(self.case,self.ledger,self.keys[0],self.pub,"analyst","review",citations=["f"*64])
        self.assertEqual(verify(self.case),[])
        self.assertEqual(custody.catalog([self.case,self.case])["unique_case_manifests"],1)
    def test_read_only_workspace(self):
        self.append();server,token=make_server(self.case,custody_ledger=self.ledger,trusted_keys=self.pub)
        t=threading.Thread(target=server.serve_forever,daemon=True);t.start()
        try:
            url=f"http://127.0.0.1:{server.server_port}/api/custody"
            with urllib.request.urlopen(urllib.request.Request(url,headers={"X-ChronoForge-Token":token}),timeout=10) as f:d=json.load(f)
            self.assertEqual(d["verification"]["entry_count"],1)
            self.assertEqual(d["entries"][0]["body"]["citations"],[self.ref])
        finally:server.shutdown();server.server_close();t.join()
