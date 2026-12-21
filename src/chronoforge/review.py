"""Case-bound analyst sidecar. Editable local metadata, not sealed evidence."""
from contextlib import contextmanager,closing
from pathlib import Path
from datetime import datetime,timezone
import os,json,re,sqlite3
from .investigation import case_view,validate_scope,digest
from .normalize import canonical_json

@contextmanager
def _review(case,write=False):
    view=case_view(case)
    path=view.path.with_name(view.path.name+".review.sqlite3")
    if path.is_symlink():raise ValueError("review sidecar symlink")
    if not path.exists():
        if not write:
            yield None;return
        try:os.close(os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600))
        except FileExistsError:pass
    if path.is_symlink():raise ValueError("review sidecar symlink")
    with closing(sqlite3.connect(path if write else path.as_uri()+"?mode=ro",uri=not write)) as db,db:
        if write:
            db.execute("CREATE TABLE IF NOT EXISTS metadata (manifest TEXT PRIMARY KEY)")
            db.execute("INSERT INTO metadata SELECT ? WHERE NOT EXISTS (SELECT 1 FROM metadata)",(view.manifest_sha256,))
            db.execute("CREATE TABLE IF NOT EXISTS profiles (name TEXT PRIMARY KEY, scope TEXT NOT NULL)")
            db.execute("CREATE TABLE IF NOT EXISTS hypotheses (id TEXT PRIMARY KEY, payload TEXT NOT NULL)")
        if db.execute("SELECT manifest FROM metadata").fetchall()!=[(view.manifest_sha256,)]:
            raise ValueError("review sidecar belongs to a different case manifest")
        yield db
        view.assert_current()

def save_profile(case,name,scope):
    if not re.fullmatch(r"[a-zA-Z0-9._-]{1,64}",name):raise ValueError("invalid profile name")
    scope=validate_scope(scope)
    with _review(case,True) as db:
        db.execute("INSERT INTO profiles VALUES(?,?) ON CONFLICT(name) DO UPDATE SET scope=excluded.scope",(name,canonical_json(scope)))
    return {"name":name,"scope":scope}

def list_profiles(case):
    with _review(case) as db:
        return [] if db is None else [{"name":n,"scope":json.loads(s)} for n,s in db.execute("SELECT name,scope FROM profiles ORDER BY name LIMIT 1000")]

def get_profile(case,name):
    with _review(case) as db:
        row=None if db is None else db.execute("SELECT scope FROM profiles WHERE name=?",(name,)).fetchone()
        if row is None:raise ValueError("unknown query profile")
        return validate_scope(json.loads(row[0]))

def add_hypothesis(case,title,analyst,status,support,contradict,note=""):
    if not isinstance(title,str) or not 1<=len(title)<=250 or not isinstance(analyst,str) or not 1<=len(analyst)<=120 or not isinstance(note,str) or len(note)>4000:raise ValueError("invalid hypothesis text")
    if status not in {"open","supported","contradicted","inconclusive"}:raise ValueError("invalid status")
    if len(support)+len(contradict)>100:raise ValueError("too many evidence references")
    def uids(values):
        out=sorted(set(v.removeprefix("CF:") for v in values))
        if any(not re.fullmatch(r"[a-f0-9]{64}",v) for v in out):raise ValueError("invalid evidence reference")
        return out
    support,contradict=uids(support),uids(contradict)
    if set(support)&set(contradict):raise ValueError("overlapping evidence references")
    if (status=="supported" and not support) or (status=="contradicted" and not contradict):raise ValueError("review status requires evidence")
    view=case_view(case)
    with view.open() as db:
        for uid in support+contradict:
            if not db.execute("SELECT 1 FROM events WHERE uid=?",(uid,)).fetchone():raise ValueError("unknown evidence reference")
    payload={"title":title,"analyst":analyst,"status":status,"support":["CF:"+u for u in support],"contradict":["CF:"+u for u in contradict],"note":note,"created_utc":datetime.now(timezone.utc).isoformat(),"manifest_sha256":view.manifest_sha256}
    payload["id"]=digest(payload)
    with _review(view,True) as db:
        db.execute("INSERT INTO hypotheses VALUES(?,?)",(payload["id"],canonical_json(payload)))
    return payload

def list_hypotheses(case):
    with _review(case) as db:
        return [] if db is None else [json.loads(p) for (p,) in db.execute("SELECT payload FROM hypotheses ORDER BY rowid DESC LIMIT 1000")]

def save_hunt(case,name,spec):
    from .hunting import prepare
    if not isinstance(name,str) or not re.fullmatch(r"[a-zA-Z0-9._-]{1,64}",name):raise ValueError("invalid hunt name")
    prepare(spec)
    with _review(case,True) as db:
        db.execute("CREATE TABLE IF NOT EXISTS hunts (name TEXT PRIMARY KEY, spec TEXT NOT NULL)")
        if not db.execute("SELECT 1 FROM hunts WHERE name=?",(name,)).fetchone() and db.execute("SELECT count(*) FROM hunts").fetchone()[0]>=1000:
            raise ValueError("saved hunt count exceeds policy")
        db.execute("INSERT INTO hunts VALUES(?,?) ON CONFLICT(name) DO UPDATE SET spec=excluded.spec",(name,canonical_json(spec)))
    return {"name":name,"spec":spec}

def list_hunts(case):
    with _review(case) as db:
        if db is None or not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='hunts'").fetchone():return []
        return [{"name":n,"mode":json.loads(s).get("mode")} for n,s in db.execute("SELECT name,spec FROM hunts ORDER BY name LIMIT 1000")]

def get_hunt(case,name):
    from .hunting import prepare
    with _review(case) as db:
        if db is None or not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='hunts'").fetchone():raise ValueError("unknown saved hunt")
        row=db.execute("SELECT spec FROM hunts WHERE name=?",(name,)).fetchone()
        if row is None:raise ValueError("unknown saved hunt")
        spec=json.loads(row[0]);prepare(spec);return spec
