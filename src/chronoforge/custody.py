"""Case-bound signed journal and independently retained checkpoints.

The ledger is external to sealed evidence. A valid signature authenticates a
statement relative to a supplied public key, not the truth of that statement,
a person, wall clock, legal custody or physical acquisition.
"""
import json,re,sqlite3,os,hashlib,tempfile
from pathlib import Path
from datetime import datetime,timezone
from contextlib import closing
from .investigation import case_view,digest
from .normalize import canonical_json,precise_timestamp
from .adapters import strict_json
from .hypothesis import citation,uid
from .reports import _publish,verify_derivative

MAX_ENTRIES=10000
MAX_ENTRY_BYTES=20000
ACTIONS={"annotation","review","verification","transfer","derivative","case_note"}
ZERO="0"*64
NOTICE="Signed analyst statements and hash-linked records, not certified chain of custody or independently verified acquisition. Retain the trusted keys and checkpoint outside the ledger; an unanchored suffix may be removed or replaced."

def now():return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00","Z")
def _keys():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey
    return serialization,Ed25519PrivateKey,Ed25519PublicKey
def keyid(public):
    ser,_,_=_keys()
    return hashlib.sha256(public.public_bytes(ser.Encoding.Raw,ser.PublicFormat.Raw)).hexdigest()
def _key_bytes(path):
    p=Path(path)
    if not p.is_file() or p.stat().st_size>65536:raise ValueError("invalid PEM key file")
    return p.read_bytes()
def private_key(path):
    ser,private,_=_keys()
    k=ser.load_pem_private_key(_key_bytes(path),password=None)
    if not isinstance(k,private):raise ValueError("Ed25519 private PEM key required")
    return k
def keyring(paths):
    if not 1<=len(paths)<=32:raise ValueError("provide one to 32 independently trusted Ed25519 public PEM keys")
    ser,_,public=_keys();out={}
    for path in paths:
        k=ser.load_pem_public_key(_key_bytes(path))
        if not isinstance(k,public):raise ValueError("Ed25519 public PEM key required")
        out[keyid(k)]=k
    return out
def _signature(domain,body,key):
    return key.sign((domain+"\0"+canonical_json(body)).encode()).hex()
def _verify(domain,body,sig,ring):
    from cryptography.exceptions import InvalidSignature
    if not isinstance(sig,str) or not re.fullmatch(r"[a-f0-9]{128}",sig):raise ValueError("invalid signature encoding")
    k=ring.get(body.get("signer_key_id"))
    if k is None:raise ValueError("untrusted signer key")
    try:k.verify(bytes.fromhex(sig),(domain+"\0"+canonical_json(body)).encode())
    except InvalidSignature as exc:raise ValueError("invalid Ed25519 signature") from exc
def _outside(view,path):
    p=Path(path).absolute()
    if p.is_symlink() or p.resolve().is_relative_to(view.path):raise ValueError("ledger/checkpoint must be outside sealed case and not a symlink")
    return p
def _connect(path,write=False):
    if path.is_symlink() or not path.is_file():raise ValueError("ledger must be a regular file")
    db=sqlite3.connect(path if write else path.resolve().as_uri()+"?mode=ro",uri=not write,timeout=10)
    db.execute("PRAGMA trusted_schema=OFF")
    if not write:db.execute("PRAGMA query_only=ON")
    return db
def _read(db):
    objects=db.execute("SELECT type,name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY name").fetchall()
    if objects!=[("table","ledger")]:raise ValueError("unexpected ledger database schema objects")
    if [(r[1],r[2],r[5]) for r in db.execute("PRAGMA table_info(ledger)")]!=[("seq","INTEGER",1),("payload","TEXT",0)]:
        raise ValueError("invalid ledger database schema")
    count=db.execute("SELECT count(*) FROM ledger").fetchone()[0]
    if count>MAX_ENTRIES:raise ValueError("ledger entry cap exceeded")
    entries=[]
    for seq,payload in db.execute("SELECT seq,payload FROM ledger ORDER BY seq"):
        if not isinstance(payload,str) or len(payload.encode())>MAX_ENTRY_BYTES:raise ValueError("invalid ledger payload size")
        entries.append((seq,strict_json(payload)))
    return entries
def _body_fields(body):
    fields={"schema","sequence","previous_hash","case_manifest_sha256","created_utc","signer_key_id","analyst","action","citations","note"}
    if not isinstance(body,dict) or set(body)!=fields or body["schema"]!="chronoforge.custody-entry/1":raise ValueError("invalid entry body")
    if type(body["sequence"]) is not int or body["sequence"]<1:raise ValueError("invalid entry sequence")
    for k in ("previous_hash","case_manifest_sha256","signer_key_id"):
        if not isinstance(body[k],str) or not re.fullmatch(r"[a-f0-9]{64}",body[k]):raise ValueError("invalid entry hash/id")
    precise_timestamp(body["created_utc"])
    if not isinstance(body["analyst"],str) or not 1<=len(body["analyst"])<=120 or not isinstance(body["note"],str) or len(body["note"])>4000 or body["action"] not in ACTIONS:
        raise ValueError("invalid statement fields")
    refs=body["citations"]
    if not isinstance(refs,list) or len(refs)>100 or refs!=sorted(set(citation(v) for v in refs)):raise ValueError("invalid or noncanonical citations")
def _verify_entries(view,entries,ring,allow_empty=False):
    if len(entries)>MAX_ENTRIES or (not entries and not allow_empty):raise ValueError("empty or oversized ledger")
    prev=ZERO;out=[];signers=set()
    with view.open() as db:
        for i,(seq,entry) in enumerate(entries,1):
            if seq!=i or not isinstance(entry,dict) or set(entry)!={"body","signature","entry_hash"}:raise ValueError("ledger sequence/entry malformed")
            body=entry["body"];_body_fields(body)
            if body["sequence"]!=i or body["previous_hash"]!=prev or body["case_manifest_sha256"]!=view.manifest_sha256:raise ValueError("ledger chain or case binding mismatch")
            _verify("chronoforge.custody-entry/1",body,entry["signature"],ring)
            h=digest({"body":body,"signature":entry["signature"]})
            if entry["entry_hash"]!=h:raise ValueError("entry digest mismatch")
            for ref in body["citations"]:
                if not db.execute("SELECT 1 FROM events WHERE uid=?",(uid(ref),)).fetchone():raise ValueError("signed citation does not resolve in case")
            prev=h;out.append(entry);signers.add(body["signer_key_id"])
    return out,{"case_manifest_sha256":view.manifest_sha256,"entry_count":len(out),"head_hash":prev,"signer_key_ids":sorted(signers)}
def append(case,ledger,key,trusted_keys,analyst,action,note="",citations=None):
    view=case_view(case);path=_outside(view,ledger);ring=keyring(trusted_keys);k=private_key(key);signer=keyid(k.public_key())
    if signer not in ring:raise ValueError("signing key's public key must be independently supplied in trusted keys")
    refs=sorted(set(citation(v) for v in (citations or [])))
    if len(refs)>100:raise ValueError("too many citations")
    if not path.exists():
        try:os.close(os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600))
        except FileExistsError:pass
    with closing(_connect(path,True)) as db:
        db.execute("PRAGMA journal_mode=DELETE")
        db.execute("PRAGMA synchronous=FULL")
        db.execute("BEGIN IMMEDIATE")
        try:
            db.execute("CREATE TABLE IF NOT EXISTS ledger(seq INTEGER PRIMARY KEY,payload TEXT NOT NULL)")
            existing,info=_verify_entries(view,_read(db),ring,allow_empty=True)
            if len(existing)>=MAX_ENTRIES:raise ValueError("ledger entry cap exceeded")
            body={"schema":"chronoforge.custody-entry/1","sequence":len(existing)+1,"previous_hash":info["head_hash"],
                "case_manifest_sha256":view.manifest_sha256,"created_utc":now(),"signer_key_id":signer,"analyst":analyst,"action":action,"citations":refs,"note":note}
            _body_fields(body)
            with view.open() as evidence:
                for ref in refs:
                    if not evidence.execute("SELECT 1 FROM events WHERE uid=?",(uid(ref),)).fetchone():raise ValueError("unknown signed citation")
            sig=_signature("chronoforge.custody-entry/1",body,k)
            entry={"body":body,"signature":sig,"entry_hash":digest({"body":body,"signature":sig})}
            if len(canonical_json(entry).encode())>MAX_ENTRY_BYTES:raise ValueError("signed entry exceeds bound")
            db.execute("INSERT INTO ledger VALUES(?,?)",(body["sequence"],canonical_json(entry)))
            view.assert_current();db.commit();return entry
        except BaseException:db.rollback();raise
def _load(view,ledger,ring):
    path=_outside(view,ledger)
    with closing(_connect(path)) as db:
        db.execute("BEGIN")
        entries,info=_verify_entries(view,_read(db),ring)
    return entries,info
def _read_checkpoint(path):
    p=Path(path)
    if p.is_symlink() or not p.is_file() or p.stat().st_size>MAX_ENTRY_BYTES:raise ValueError("invalid checkpoint file")
    return strict_json(p.read_text(encoding="utf-8"))
def _anchor(view,entries,info,ring,checkpoint=None,require_current=False):
    n=0
    if checkpoint is not None:
        if not isinstance(checkpoint,dict) or set(checkpoint)!={"body","signature"}:raise ValueError("invalid checkpoint")
        b=checkpoint["body"]
        if not isinstance(b,dict) or set(b)!={"schema","case_manifest_sha256","entry_count","head_hash","created_utc","signer_key_id"} or b["schema"]!="chronoforge.custody-checkpoint/1":raise ValueError("invalid checkpoint body")
        if b["case_manifest_sha256"]!=view.manifest_sha256 or type(b["entry_count"]) is not int or not 1<=b["entry_count"]<=len(entries):raise ValueError("checkpoint case mismatch or ledger truncated")
        precise_timestamp(b["created_utc"]);_verify("chronoforge.custody-checkpoint/1",b,checkpoint["signature"],ring)
        n=b["entry_count"]
        if b["head_hash"]!=entries[n-1]["entry_hash"]:raise ValueError("checkpoint head mismatch")
    if require_current and n!=len(entries):raise ValueError("ledger head is not anchored by supplied checkpoint")
    return {**info,"anchored_prefix_entries":n,"unanchored_suffix_entries":len(entries)-n,"checkpoint_supplied":checkpoint is not None,"notice":NOTICE}
def verify(case,ledger,trusted_keys,checkpoint=None,require_current=False):
    view=case_view(case);ring=keyring(trusted_keys);entries,info=_load(view,ledger,ring)
    local=_read_checkpoint(checkpoint) if checkpoint else None
    status=_anchor(view,entries,info,ring,local,require_current)
    return {"schema_version":"chronoforge.custody/1","verification":status,"entries":entries}
def checkpoint(case,ledger,output,key,trusted_keys):
    view=case_view(case);ring=keyring(trusted_keys);entries,info=_load(view,ledger,ring);k=private_key(key);signer=keyid(k.public_key())
    if signer not in ring:raise ValueError("checkpoint signer must be independently trusted")
    body={"schema":"chronoforge.custody-checkpoint/1","case_manifest_sha256":view.manifest_sha256,
          "entry_count":info["entry_count"],"head_hash":info["head_hash"],"created_utc":now(),"signer_key_id":signer}
    result={"body":body,"signature":_signature("chronoforge.custody-checkpoint/1",body,k)}
    target=_outside(view,output);view.assert_current()
    # Exclusive publication, never overwriting an earlier anchor.
    if target.exists() or target.is_symlink():raise ValueError("checkpoint output exists")
    fd,temp=tempfile.mkstemp(prefix=".chronoforge-checkpoint-",dir=target.parent)
    try:
        with os.fdopen(fd,"w",encoding="utf-8",newline="\n") as f:f.write(canonical_json(result)+"\n")
        view.assert_current();os.link(temp,target)
    finally:Path(temp).unlink(missing_ok=True)
    return result
def package(case,ledger,output,trusted_keys,checkpoint_path=None):
    view=case_view(case);ring=keyring(trusted_keys);entries,info=_load(view,ledger,ring)
    cp=_read_checkpoint(checkpoint_path) if checkpoint_path else None
    report={"schema_version":"chronoforge.custody/1","verification":_anchor(view,entries,info,ring,cp),"entries":entries}
    _publish(output,[view],{"custody.json":json.dumps(report,indent=2,ensure_ascii=True)+"\n",
       "case-manifest.json":json.dumps(view.manifest,indent=2,ensure_ascii=True)+"\n","checkpoint.json":json.dumps(cp,indent=2,ensure_ascii=True)+"\n"},"custody")
    return report["verification"]
def verify_package(case,output,trusted_keys,require_current=False,external_checkpoint=None):
    view=case_view(case);p=Path(output)
    if verify_derivative(p):raise ValueError("custody derivative integrity failure")
    meta=strict_json((p/"manifest.json").read_text(encoding="utf-8"))
    if meta.get("kind")!="custody" or meta.get("source_manifests")!=[view.manifest_sha256]:raise ValueError("not a custody package bound to this manifest")
    if strict_json((p/"case-manifest.json").read_text(encoding="utf-8"))!=view.manifest:raise ValueError("packaged source manifest differs")
    if (p/"custody.json").stat().st_size>MAX_ENTRIES*(MAX_ENTRY_BYTES+2048):raise ValueError("oversized custody package")
    ring=keyring(trusted_keys);report=strict_json((p/"custody.json").read_text(encoding="utf-8"))
    if not isinstance(report,dict) or report.get("schema_version")!="chronoforge.custody/1" or not isinstance(report.get("entries"),list):raise ValueError("invalid custody package")
    entries,info=_verify_entries(view,list(enumerate(report["entries"],1)),ring)
    cp=strict_json((p/"checkpoint.json").read_text(encoding="utf-8"))
    bundled=_anchor(view,entries,info,ring,cp)
    if require_current and not external_checkpoint:raise ValueError("current package verification requires an independently retained external checkpoint")
    selected=_anchor(view,entries,info,ring,_read_checkpoint(external_checkpoint),require_current) if external_checkpoint else bundled
    return {**selected,"bundled_checkpoint_verified":cp is not None,"external_checkpoint_supplied":external_checkpoint is not None}

def catalog(paths):
    if not 1<=len(paths)<=50:raise ValueError("catalog requires one to 50 explicit case paths")
    data=[];seen=set()
    for path in paths:
        v=case_view(path);info=v.info();digest_value=info["manifest_sha256"]
        data.append({"path":str(v.path),**info,"duplicate_manifest":digest_value in seen});seen.add(digest_value)
    return {"schema_version":"chronoforge.catalog/1","cases":data,"unique_case_manifests":len(seen)}
