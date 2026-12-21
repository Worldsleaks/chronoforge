import struct,tempfile,unittest
from pathlib import Path
from chronoforge.native import mft_records,prefetch_records,filetime
class NativeTests(unittest.TestCase):
 def setUp(self):self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name)
 def tearDown(self):self.tmp.cleanup()
 def test_prefetch(self):
    p=self.root/"a.pf";b=bytearray(304)
    struct.pack_into("<I",b,0,26);b[4:8]=b"SCCA";struct.pack_into("<I",b,12,len(b))
    name="DEMO.EXE".encode("utf-16-le");b[16:16+len(name)]=name
    struct.pack_into("<I",b,84,304);struct.pack_into("<Q",b,128,116444736000000001);struct.pack_into("<I",b,208,2)
    p.write_bytes(b);r=list(prefetch_records(p))
    self.assertEqual(r[0][1]["timestamp"],"1970-01-01T00:00:00.0000001Z")
    p.write_bytes(b"MAM\x04"+b"\x00"*80)
    with self.assertRaises(ValueError):list(prefetch_records(p))
 def test_mft(self):
    p=self.root/"$MFT";b=bytearray(1024);b[:4]=b"FILE"
    struct.pack_into("<HH",b,4,48,3);struct.pack_into("<HHHHI",b,16,1,1,56,1,132)
    b[48:54]=b"\xaa\xbb\x00\x00\x00\x00";b[510:512]=b"\xaa\xbb";b[1022:1024]=b"\xaa\xbb"
    struct.pack_into("<II",b,56,0x10,72);struct.pack_into("<IHH",b,72,48,24,0)
    struct.pack_into("<Q",b,80,116444736000000001);struct.pack_into("<I",b,128,0xffffffff)
    p.write_bytes(b);r=list(mft_records(p));self.assertEqual(r[0][1]["event_type"],"mft_si_created")
    b[510]=0;p.write_bytes(b);self.assertIn("fix-up",list(mft_records(p))[0][2])
