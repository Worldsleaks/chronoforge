"""Conservative NTFS FILE-record and uncompressed SCCA timestamp readers.

No data-run traversal, attribute-list resolution, carving or path reconstruction.
"""
from datetime import datetime,timedelta,timezone
import struct
UTC=timezone.utc

def u16(b,o):return struct.unpack_from("<H",b,o)[0]
def u32(b,o):return struct.unpack_from("<I",b,o)[0]
def u64(b,o):return struct.unpack_from("<Q",b,o)[0]
def filetime(v):
    if not v:raise ValueError("unset FILETIME")
    micros,remainder=divmod(v,10)
    d=datetime(1601,1,1,tzinfo=UTC)+timedelta(microseconds=micros)
    return d.isoformat(timespec="microseconds").replace("+00:00","")+str(remainder)+"Z"

def mft_records(path,record_size=1024,sector_size=512):
    if record_size not in (512,1024,2048,4096,8192,16384) or sector_size not in (512,4096) or record_size%sector_size:raise ValueError("invalid NTFS record/sector size")
    with path.open("rb") as f:
        n=0
        while raw:=f.read(record_size):
            loc=f"record:{n};offset:{n*record_size}";n+=1
            if len(raw)!=record_size:
                yield loc,None,"truncated FILE record";break
            if not any(raw):continue
            try:
                b=bytearray(raw)
                if b[:4]!=b"FILE":raise ValueError("not a FILE record")
                usa,number=u16(b,4),u16(b,6)
                sectors=record_size//sector_size
                if number!=sectors+1 or usa<8 or usa+2*number>record_size:raise ValueError("invalid update sequence array")
                marker=b[usa:usa+2]
                for i in range(1,number):
                    off=i*sector_size-2
                    if b[off:off+2]!=marker:raise ValueError("FILE record fix-up mismatch")
                    b[off:off+2]=b[usa+2*i:usa+2*i+2]
                pos=u16(b,20);used=u32(b,24);flags=u16(b,22);seq=u16(b,16)
                if not 24<=pos<used<=record_size:raise ValueError("invalid FILE attribute boundaries")
                attrs=[];ordinal=0;names=[];end_seen=False
                while pos+4<=used:
                    typ=u32(b,pos)
                    if typ==0xffffffff:end_seen=True;break
                    if pos+24>used:raise ValueError("short attribute header")
                    length=u32(b,pos+4);ordinal+=1
                    if length<24 or pos+length>used:raise ValueError("invalid attribute length")
                    if typ in (0x10,0x30):
                        if b[pos+8]!=0:raise ValueError("unsupported non-resident timestamp attribute")
                        vlen=u32(b,pos+16);voff=u16(b,pos+20)
                        if voff<24 or voff+vlen>length:raise ValueError("invalid resident value bounds")
                        value=b[pos+voff:pos+voff+vlen]
                        if typ==0x10:
                            if len(value)<48:raise ValueError("short STANDARD_INFORMATION attribute")
                            attrs.append((ordinal,"si",None,None,[u64(value,i*8) for i in range(4)]))
                        else:
                            if len(value)<66 or 66+value[64]*2>len(value):raise ValueError("short FILE_NAME attribute")
                            name=bytes(value[66:66+value[64]*2]).decode("utf-16-le","strict")
                            parent=u64(value,0);names.append(name)
                            attrs.append((ordinal,"fn",name,parent,[u64(value,8+i*8) for i in range(4)]))
                    elif typ==0x20:
                        # Omitted extension records are explicitly accounted for.
                        yield loc+f";attribute:{ordinal}",None,"ATTRIBUTE_LIST present; extension attributes not resolved"
                    pos+=length
                if not end_seen:raise ValueError("missing attribute terminator")
                for ordinal,kind,name,parent,stamps in attrs:
                    for idx,stamp in enumerate(stamps):
                        if not stamp:continue
                        field=("created","modified","record_changed","accessed")[idx]
                        locator=loc+f";attribute:{ordinal};{kind}:{field}"
                        try:
                            yield locator,{"timestamp":filetime(stamp),"event_type":"mft_"+kind+"_"+field,"file_path":name,"provider":"ntfs-mft","_time_semantics":"artifact_timestamp","mft_record_index":n-1,"sequence_number":seq,"in_use":bool(flags&1),"directory":bool(flags&2),"attribute":kind,"filename_candidates":names,"parent_reference":parent,"filetime_100ns":stamp},None
                        except (ValueError,OverflowError) as e:yield locator,None,str(e)
            except (ValueError,struct.error,UnicodeError) as e:yield loc,None,str(e)

def prefetch_records(path):
    if path.stat().st_size>64*1024*1024:raise ValueError("prefetch file exceeds 64 MiB")
    b=path.read_bytes()
    if b.startswith(b"MAM"):raise ValueError("compressed MAM Prefetch requires trusted decompression or CSV export")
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
            yield f"run:{i};offset:{offset+8*i}",{"timestamp":filetime(stamp),"event_type":"prefetch_last_run" if i==0 else f"prefetch_previous_run_{i-1}","process":name,"provider":"windows-prefetch","_time_semantics":"artifact_timestamp","scca_version":version,"prefetch_hash":f"{u32(b,76):08x}","run_count":u32(b,run_offset),"filetime_100ns":stamp},None
        except (ValueError,OverflowError) as e:yield str(i),None,str(e)
    if not emitted:yield "run-times",None,"no populated run timestamps"
