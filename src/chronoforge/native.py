"""Native artifact timestamps; no disk acquisition or carving."""
from datetime import datetime,timedelta,timezone
import struct,subprocess,sys,tempfile
from pathlib import Path
UTC=timezone.utc

def u16(b,o):return struct.unpack_from("<H",b,o)[0]
def u32(b,o):return struct.unpack_from("<I",b,o)[0]
def u64(b,o):return struct.unpack_from("<Q",b,o)[0]
def filetime(v):
    if not v:raise ValueError("unset FILETIME")
    micros,remainder=divmod(v,10)
    d=datetime(1601,1,1,tzinfo=UTC)+timedelta(microseconds=micros)
    return d.isoformat(timespec="microseconds").replace("+00:00","")+str(remainder)+"Z"

# NTFS record parsing and path reconstruction are separate from Prefetch.
from .ntfs import mft_records

def prefetch_records(path):
    from .xpress import MAX_SIZE
    with path.open("rb") as f:
        b=f.read(MAX_SIZE+1)
    if len(b)>MAX_SIZE:raise ValueError("prefetch file exceeds 64 MiB")
    compression="none"
    if b.startswith(b"MAM"):
        # No shell; verify a bounded derivative before reading it. Original
        # source digest is preserved by the case builder.
        with tempfile.TemporaryDirectory(prefix="chronoforge-pf-") as tmp:
            out=Path(tmp)/"scca.bin"
            try:
                result=subprocess.run([sys.executable,"-m","chronoforge.prefetch_worker",str(path),str(out)],
                    capture_output=True,timeout=60)
            except subprocess.TimeoutExpired as exc:
                raise ValueError("MAM decompression timed out") from exc
            if result.returncode:
                raise ValueError("MAM worker: "+result.stderr.decode("utf-8","replace")[-350:])
            with out.open("rb") as f:
                decoded=f.read(MAX_SIZE+1)
            if len(decoded)>MAX_SIZE or len(b)<8 or len(decoded)!=u32(b,4):
                raise ValueError("invalid MAM derivative size")
            b=decoded
        compression="xpress-huffman"
    if len(b)<84 or b[4:8]!=b"SCCA":raise ValueError("invalid SCCA signature")
    version=u32(b,0);declared=u32(b,12)
    if declared!=len(b):raise ValueError("SCCA declared size mismatch")
    layouts={17:(152,120,1,144),23:(240,128,1,152),26:(304,128,8,208),30:(None,128,8,None),31:(296,128,8,200)}
    if version not in layouts:raise ValueError("unsupported Prefetch version")
    info,offset,count,run_offset=layouts[version]
    metric_offset=u32(b,84) if len(b)>=88 else 0
    if version==30:
        if metric_offset not in (296,304):raise ValueError("unrecognized SCCA v30 layout")
        info=metric_offset;run_offset=200 if info==296 else 208
    if len(b)<info or offset+count*8>info or run_offset+4>info or metric_offset!=info:
        raise ValueError("invalid Prefetch information boundaries")
    name=b[16:76].decode("utf-16-le","strict").split("\0",1)[0]
    if not name:raise ValueError("empty executable name")
    emitted=False
    for i in range(count):
        stamp=u64(b,offset+8*i)
        if not stamp:continue
        try:
            emitted=True
            yield f"run:{i};offset:{offset+8*i}",{"timestamp":filetime(stamp),"event_type":"prefetch_last_run" if i==0 else f"prefetch_previous_run_{i-1}","process":name,"provider":"windows-prefetch","_time_semantics":"artifact_timestamp","scca_version":version,"prefetch_compression":compression,"offset_space":"decompressed_scca" if compression!="none" else "raw_file","prefetch_hash":f"{u32(b,76):08x}","run_count":u32(b,run_offset),"filetime_100ns":stamp},None
        except (ValueError,OverflowError) as e:yield str(i),None,str(e)
    if not emitted:yield "run-times",None,"no populated run timestamps"
