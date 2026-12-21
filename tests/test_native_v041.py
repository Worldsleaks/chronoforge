"""Original adversarial synthetic tests, no real evidence in repository."""
import struct
import tempfile
import unittest
from pathlib import Path
from chronoforge.native import mft_records,prefetch_records
from chronoforge.xpress import decompress,unpack_mam,MAX_SIZE

STAMP=116444736000000001

def _resident(typ,value,attr_id):
    size=(24+len(value)+7)&~7
    a=bytearray(size)
    struct.pack_into("<II",a,0,typ,size)
    struct.pack_into("<H",a,14,attr_id)
    struct.pack_into("<IH",a,16,len(value),24)
    a[24:24+len(value)]=value
    return a

def _fn(name,parent,seq,ns=1):
    named=name.encode("utf-16-le")
    val=bytearray(66+len(named))
    struct.pack_into("<QQQQQ",val,0,parent|(seq<<48),STAMP,STAMP,STAMP,STAMP)
    val[64:66]=bytes([len(named)//2,ns]);val[66:]=named
    return val

def _record(seq,flags,names,base=0):
    b=bytearray(1024)
    b[:4]=b"FILE";struct.pack_into("<HH",b,4,48,3)
    struct.pack_into("<HHHH",b,16,seq,1,56,flags)
    struct.pack_into("<I",b,28,1024)
    struct.pack_into("<Q",b,32,base)
    parts=[_resident(0x10,struct.pack("<QQQQ",STAMP,STAMP,STAMP,STAMP)+bytes(16),1)]
    parts.extend(_resident(0x30,_fn(*n),i+2) for i,n in enumerate(names))
    attrs=b"".join(parts)+b"\xff"*4
    b[56:56+len(attrs)]=attrs
    struct.pack_into("<I",b,24,56+len(attrs))
    b[48:54]=b"\xaa\xbb"+b[510:512]+b[1022:1024]
    b[510:512]=b"\xaa\xbb";b[1022:]=b"\xaa\xbb"
    return b

def _literal_compress(data):
    # All 256 literal symbols have an 8-bit canonical code. Each
    # pair of bytes becomes one little-endian input word; zero guard word.
    stream=bytearray(b"\x88"*128+b"\0"*128)
    if len(data)%2:data+=b"\0"
    for i in range(0,len(data),2):
        stream.extend(data[i:i+2][::-1])
    stream.extend(b"\0\0")
    return bytes(stream)

class Native041Tests(unittest.TestCase):
    def test_literal_mam_prefetch(self):
        raw=bytearray(304)
        struct.pack_into("<I4sII",raw,0,26,b"SCCA",0,len(raw))
        name="LAB.EXE".encode("utf-16-le");raw[16:16+len(name)]=name
        struct.pack_into("<I",raw,84,304);struct.pack_into("<Q",raw,128,STAMP)
        packed=b"MAM\x04"+struct.pack("<I",len(raw))+_literal_compress(bytes(raw))
        self.assertEqual(unpack_mam(packed),raw)
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"lab.pf";p.write_bytes(packed)
            row=list(prefetch_records(p))[0][1]
            self.assertEqual(row["process"],"LAB.EXE")
            self.assertEqual(row["offset_space"],"decompressed_scca")
            self.assertEqual(row["timestamp"],"1970-01-01T00:00:00.0000001Z")

    def test_xpress_rejects_bad_inputs(self):
        good=_literal_compress(b"abcde")
        self.assertEqual(decompress(good,5),b"abcde")
        for payload,size in [(b"",5),(good[:256],5),(bytes(260),5),(good,MAX_SIZE+1),
                             (good+b"extra",5),(good[:-2],5)]:
            with self.subTest(size=size,length=len(payload)):
                with self.assertRaises(ValueError):decompress(payload,size)
        with self.assertRaises(ValueError):unpack_mam(b"MAM\x84"+bytes(500))
        # Two one-bit symbols, literal 65 and match 256; initial bit 1
        # requests a back-reference before any output exists.
        header=bytearray(256);header[65//2]=0x10;header[128]=1
        with self.assertRaisesRegex(ValueError,"match exceeds"):
            decompress(bytes(header)+b"\x00\x80\x00\x00",4)

    def test_paths_sequence_hardlinks_and_cycles(self):
        rec=[bytes(1024)]*13
        rec[5]=_record(5,3,[(".",5,5,1)])
        rec[6]=_record(8,3,[("Cases",5,5,1),("CASES~1",5,5,2)])
        rec[7]=_record(2,1,[("timeline.json",6,8,1),("other.json",5,5,1)])
        rec[8]=_record(2,1,[("stale",6,7,1)])
        rec[9]=_record(1,3,[("loop",10,1,1)])
        rec[10]=_record(1,3,[("loop",9,1,1)])
        rec[11]=_record(3,0,[("deleted.txt",6,8,1)])
        rec[12]=_record(4,1,[("extension",6,8,1)],base=(2<<48)|7)
        with tempfile.TemporaryDirectory() as d:
            source=Path(d)/"$MFT";source.write_bytes(b"".join(rec))
            rows=[r for _,r,err in mft_records(source) if not err]
            def find(i,kind="si"):
                return next(r for r in rows if r["mft_record_index"]==i and r["event_type"]=="mft_"+kind+"_created")
            self.assertEqual(find(7)["path_candidates"],["\\Cases\\timeline.json","\\other.json"])
            self.assertEqual(find(7)["path_resolution"],"ambiguous")
            self.assertIsNone(find(7)["file_path"])
            self.assertEqual(find(7,"fn")["file_path"],"\\Cases\\timeline.json")
            self.assertEqual(find(8)["path_issues"],["stale_parent_sequence"])
            self.assertIn("cycle",find(9)["path_issues"])
            self.assertEqual(find(11)["path_resolution"],"deleted_candidate")
            self.assertIn("extension_record",find(12)["path_issues"])
            self.assertEqual(find(5)["file_path"],"\\")


    def test_sealed_mft_ai_context_is_minimized(self):
        import json
        from chronoforge.pipeline import build,verify
        from chronoforge.interoperability import ai_export
        rec=[bytes(1024)]*7
        rec[5]=_record(5,3,[(".",5,5,1)])
        rec[6]=_record(2,1,[("private-name.txt",5,5,1)])
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);source=root/"$MFT";source.write_bytes(b"".join(rec))
            summary=build([source],root/"case")
            self.assertEqual(summary["event_count"],16)
            self.assertFalse(verify(root/"case"))
            ai_export(root/"case",root/"ai")
            chunks=list((root/"ai").glob("events_*.jsonl"))
            all_text="".join(p.read_text(encoding="utf-8") for p in chunks)
            self.assertNotIn("private-name",all_text)
            rows=[json.loads(line) for line in all_text.splitlines()]
            events=[r for r in rows if r["record_kind"]=="event"]
            self.assertEqual(len(events),16)
            self.assertTrue(all(r["artifact_context"]["path_resolution"]=="resolved" for r in events))
