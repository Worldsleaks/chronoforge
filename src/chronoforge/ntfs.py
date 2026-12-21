"""NTFS FILE records and conservative volume-relative filename reconstruction.

Only validated base-record FILE_NAME references are used for path candidates.
The temporary SQLite index keeps name reconstruction separate from evidence
output and bounds Python memory even for large extracted MFT files.
"""
import sqlite3
from contextlib import closing
import struct
import tempfile
from pathlib import Path

REF_MASK = (1 << 48) - 1
MAX_DEPTH = 64
MAX_CANDIDATES = 32


def _u16(b, o): return struct.unpack_from("<H", b, o)[0]
def _u32(b, o): return struct.unpack_from("<I", b, o)[0]
def _u64(b, o): return struct.unpack_from("<Q", b, o)[0]


def _parse(raw, sector_size):
    b = bytearray(raw)
    if b[:4] != b"FILE":
        raise ValueError("not a FILE record")
    usa, number = _u16(b, 4), _u16(b, 6)
    if number != len(b)//sector_size + 1 or usa < 8 or usa+2*number > len(b):
        raise ValueError("invalid update sequence array")
    marker = b[usa:usa+2]
    for i in range(1, number):
        off = i*sector_size-2
        if b[off:off+2] != marker:
            raise ValueError("FILE record fix-up mismatch")
        b[off:off+2] = b[usa+2*i:usa+2*i+2]
    pos, used, flags, seq = _u16(b,20), _u32(b,24), _u16(b,22), _u16(b,16)
    if not 42 <= pos < used <= len(b) or usa+2*number > pos:
        raise ValueError("invalid FILE attribute boundaries")
    base = _u64(b,32)
    attrs, notes = [], []
    ordinal = 0
    while pos+4 <= used:
        typ = _u32(b,pos)
        if typ == 0xffffffff:
            return seq,flags,base,attrs,notes
        if pos+24 > used:
            raise ValueError("short attribute header")
        length = _u32(b,pos+4)
        ordinal += 1
        if length < 24 or pos+length > used or length%8:
            raise ValueError("invalid attribute length")
        if typ in (0x10,0x30):
            if b[pos+8] != 0:
                raise ValueError("unsupported non-resident timestamp attribute")
            vlen,voff = _u32(b,pos+16),_u16(b,pos+20)
            if voff < 24 or voff+vlen > length:
                raise ValueError("invalid resident value bounds")
            value = b[pos+voff:pos+voff+vlen]
            if typ == 0x10:
                if len(value)<48:
                    raise ValueError("short STANDARD_INFORMATION attribute")
                attrs.append((ordinal,"si",None,None,None,[_u64(value,i*8) for i in range(4)]))
            else:
                if len(value)<66 or 66+value[64]*2>len(value):
                    raise ValueError("short FILE_NAME attribute")
                name=bytes(value[66:66+value[64]*2]).decode("utf-16-le","strict")
                namespace=value[65]
                if namespace > 3 or not name or "\x00" in name:
                    raise ValueError("invalid FILE_NAME namespace/name")
                attrs.append((ordinal,"fn",name,_u64(value,0),namespace,[_u64(value,8+i*8) for i in range(4)]))
        elif typ == 0x20:
            notes.append((ordinal,"ATTRIBUTE_LIST present; extension attributes not resolved"))
        pos+=length
    raise ValueError("missing attribute terminator")


def _records(path,record_size,sector_size):
    with path.open("rb") as f:
        n=0
        while raw:=f.read(record_size):
            loc=f"record:{n};offset:{n*record_size}"
            i=n;n+=1
            if len(raw)!=record_size:
                yield i,loc,None,"truncated FILE record"
                break
            if not any(raw):
                continue
            try:
                yield i,loc,_parse(raw,sector_size),None
            except (ValueError,struct.error,UnicodeError) as e:
                yield i,loc,None,str(e)


class _Paths:
    def __init__(self,db):
        self.db=db
        self.db.executescript("""
        CREATE TABLE records (id INTEGER PRIMARY KEY, seq INTEGER, flags INTEGER);
        CREATE TABLE names (id INTEGER, ordinal INTEGER, name TEXT, parent INTEGER, parent_seq INTEGER, namespace INTEGER);
        CREATE INDEX names_record ON names(id);
        """)
    def add(self,i,parsed):
        seq,flags,base,attrs,_=parsed
        if base:
            return
        self.db.execute("INSERT INTO records VALUES (?,?,?)",(i,seq,flags))
        self.db.executemany("INSERT INTO names VALUES (?,?,?,?,?,?)",
            [(i,ordinal,name,parent & REF_MASK,parent >> 48,ns)
             for ordinal,kind,name,parent,ns,_ in attrs if kind=="fn"])
    def _walk(self,i,seq,seen,budget):
        # budget guards against exponential branching even when duplicate
        # directory entries collapse to one path.
        budget[0]-=1
        if budget[0]<0 or len(seen)>=MAX_DEPTH:
            return [],{"limit"}
        if i in seen:
            return [],{"cycle"}
        row=self.db.execute("SELECT seq,flags FROM records WHERE id=?",(i,)).fetchone()
        if row is None:
            return [],{"missing_parent"}
        if seq==0 or row[0]!=seq:
            return [],{"stale_parent_sequence"}
        if not row[1]&1 or not row[1]&2:
            return [],{"parent_not_live_directory"}
        if i==5:
            return ["\\"],set()
        rows=self.db.execute("SELECT name,parent,parent_seq,namespace FROM names WHERE id=? ORDER BY namespace,ordinal LIMIT ?",(i,MAX_CANDIDATES+1)).fetchall()
        # Prefer long names for parent directories; preserve DOS-only names
        # when no longer spelling is available on that directory.
        long_names=[r for r in rows if r[3]!=2]
        paths,issues=set(),set()
        if len(rows)>MAX_CANDIDATES:
            issues.add("limit")
        chosen=long_names or rows
        for name,parent,pseq,_ in chosen[:MAX_CANDIDATES]:
            if "\\" in name or "/" in name or name in (".",".."):
                issues.add("invalid_component");continue
            prefixes,why=self._walk(parent,pseq,seen|{i},budget)
            issues.update(why)
            for prefix in prefixes:
                if len(paths)>=MAX_CANDIDATES:
                    issues.add("limit");break
                paths.add(prefix.rstrip("\\")+"\\"+name)
        if not rows:
            issues.add("missing_parent_name")
        return sorted(paths),issues
    def resolve(self,i,seq,base,name,parent,flags):
        if base:
            return [],{"extension_record"}
        if name is None or parent is None:
            return [],{"missing_filename"}
        if i==5 and flags&3==3 and seq and name=="." and parent & REF_MASK==5 and parent>>48==seq:
            return ["\\"],set()
        if "\\" in name or "/" in name or name in (".",".."):
            return [],{"invalid_component"}
        prefixes,issues=self._walk(parent & REF_MASK,parent>>48,{i},[256])
        return [s.rstrip("\\")+"\\"+name for s in prefixes],issues


def mft_records(path,record_size=1024,sector_size=512):
    from .native import filetime
    if record_size not in (512,1024,2048,4096,8192,16384) or sector_size not in (512,4096) or record_size%sector_size:
        raise ValueError("invalid NTFS record/sector size")
    # Same immutable extracted file is scanned twice; the outer case builder
    # hashes input before/after parsing to detect modifications.
    with tempfile.TemporaryDirectory(prefix="chronoforge-mft-") as tmp:
        with closing(sqlite3.connect(Path(tmp)/"names.sqlite")) as db:
            resolver=_Paths(db)
            db.execute("PRAGMA cache_size=-8192")
            for i,_,parsed,err in _records(path,record_size,sector_size):
                if not err:
                    resolver.add(i,parsed)
            db.commit()
            for i,loc,parsed,err in _records(path,record_size,sector_size):
                if err:
                    yield loc,None,err;continue
                seq,flags,base,attrs,notes=parsed
                for ordinal,note in notes:
                    yield loc+f";attribute:{ordinal}",None,note
                fn=[a for a in attrs if a[1]=="fn"]
                names=[a[2] for a in fn]
                resolved={a[0]:resolver.resolve(i,seq,base,a[2],a[3],flags) for a in fn}
                preferred=[a for a in fn if a[4]!=2] or fn
                all_paths=set();all_issues=set()
                for a in preferred:
                    paths,issues=resolved[a[0]]
                    all_paths.update(paths);all_issues.update(issues)
                if len(all_paths)>MAX_CANDIDATES:
                    all_paths=set(sorted(all_paths)[:MAX_CANDIDATES]);all_issues.add("limit")
                if not fn:all_issues.add("missing_filename" if not base else "extension_record")
                for ordinal,kind,name,parent,ns,stamps in attrs:
                    paths,issues=resolved[ordinal] if kind=="fn" else (sorted(all_paths),all_issues)
                    status=("unresolved" if not paths else "partial" if issues else "ambiguous" if len(paths)>1 else "resolved")
                    # Paths for deleted records are candidates, not a claim
                    # that a file currently exists at that location.
                    if paths and not flags&1:
                        status="deleted_candidate" if status=="resolved" else status
                    full_path=paths[0] if len(paths)==1 and not issues else None
                    for idx,stamp in enumerate(stamps):
                        if not stamp:continue
                        field=("created","modified","record_changed","accessed")[idx]
                        locator=loc+f";attribute:{ordinal};{kind}:{field}"
                        try:
                            yield locator,{"timestamp":filetime(stamp),"event_type":"mft_"+kind+"_"+field,
                                "file_path":full_path or name,"provider":"ntfs-mft","_time_semantics":"artifact_timestamp",
                                "mft_record_index":i,"sequence_number":seq,"in_use":bool(flags&1),
                                "directory":bool(flags&2),"attribute":kind,"filename_candidates":names,
                                "filename_namespace":ns,"parent_reference":parent,
                                "parent_record_index":(parent&REF_MASK) if parent is not None else None,
                                "parent_sequence":(parent>>48) if parent is not None else None,
                                "base_record_reference":base or None,"path_candidates":paths,
                                "path_resolution":status,"path_issues":sorted(issues),
                                "path_is_volume_relative":bool(full_path),"filetime_100ns":stamp},None
                        except (ValueError,OverflowError) as e:
                            yield locator,None,str(e)
