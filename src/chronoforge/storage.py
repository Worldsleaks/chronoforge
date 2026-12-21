"""SQLite case store: bounded ingestion, indexed queries, resumable source transactions."""
from collections import Counter
import csv, hashlib, json, sqlite3
from datetime import datetime
from pathlib import Path
from .normalize import canonical_json

SCHEMA="""
CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
CREATE TABLE sources(path TEXT PRIMARY KEY,payload TEXT NOT NULL,record_count INTEGER NOT NULL);
CREATE TABLE events(uid TEXT PRIMARY KEY, ts TEXT NOT NULL, host TEXT, user TEXT, kind TEXT, provider TEXT, payload TEXT NOT NULL);
CREATE INDEX events_time ON events(ts,uid);
CREATE INDEX events_host_time ON events(host,ts,uid);
CREATE INDEX events_kind_time ON events(kind,ts,uid);
CREATE TABLE entities(kind TEXT NOT NULL,value TEXT NOT NULL,ts TEXT NOT NULL,uid TEXT NOT NULL,PRIMARY KEY(kind,value,ts,uid)) WITHOUT ROWID;
CREATE INDEX entity_uid ON entities(uid);
CREATE TABLE rejects(id INTEGER PRIMARY KEY,payload TEXT NOT NULL);
CREATE TABLE groups(uid TEXT PRIMARY KEY,ts TEXT NOT NULL,payload TEXT NOT NULL);
CREATE INDEX groups_time ON groups(ts,uid);
CREATE TABLE links(uid TEXT PRIMARY KEY,payload TEXT NOT NULL);
CREATE TABLE process_refs(host TEXT NOT NULL,guid TEXT NOT NULL,ts TEXT NOT NULL,uid TEXT NOT NULL,is_creation INTEGER NOT NULL,PRIMARY KEY(host,guid,ts,uid)) WITHOUT ROWID;
CREATE TABLE children(uid TEXT PRIMARY KEY,host TEXT NOT NULL,parent_guid TEXT NOT NULL,ts TEXT NOT NULL);
"""
def connect(path,readonly=False):
    path=Path(path)
    if readonly:
        if path.is_symlink() or not path.is_file(): raise ValueError("case database missing or symlink")
        db=sqlite3.connect(path.resolve().as_uri()+"?mode=ro&immutable=1",uri=True)
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA trusted_schema=OFF")
    else:
        db=sqlite3.connect(path)
        db.execute("PRAGMA journal_mode=DELETE")
        db.execute("PRAGMA synchronous=FULL")
    return db

def payloads(cursor):
    for (p,) in cursor: yield json.loads(p)

def event_keys(e):
    host=e.get("host")
    if host and e.get("user"): yield ("host_user",host.casefold()+"|"+e["user"])
    if host and e.get("process_guid"): yield ("host_process_guid",host.casefold()+"|"+e["process_guid"].casefold())
    for ip in sorted(set(e.get("source_ips",[])+e.get("destination_ips",[])) | ({e.get("source_ip"),e.get("destination_ip")}-{None})):
        yield ("ip",ip)
    if e.get("sha256"):yield ("sha256",e["sha256"])
    if e.get("upstream_export_id"):
        for value in e.get("upstream_network_tokens",[]):yield ("upstream_ip_token",e["upstream_export_id"]+"|"+value)

def insert_event(db,e):
    uid=e["event_uid"];ts=e.get("timestamp_precise_utc",e["timestamp_utc"])
    kind=e.get("event_type") or e.get("event_code") or "unclassified"
    db.execute("INSERT INTO events VALUES(?,?,?,?,?,?,?)",(uid,ts,e.get("host"),e.get("user"),kind,e.get("provider"),canonical_json(e)))
    db.executemany("INSERT INTO entities VALUES(?,?,?,?)",[(k,v,ts,uid) for k,v in event_keys(e)])
    if e.get("host") and e.get("process_guid"):
        creation=int(kind in {"process_start","process_create","process_creation"} or (e.get("event_code")=="1" and "sysmon" in (e.get("provider") or "").lower()))
        db.execute("INSERT INTO process_refs VALUES(?,?,?,?,?)",(e["host"].casefold(),e["process_guid"].casefold(),ts,uid,creation))
    if e.get("host") and e.get("parent_process_guid") and (e.get("process_guid") or "").casefold()!=e["parent_process_guid"].casefold():
        db.execute("INSERT INTO children VALUES(?,?,?,?)",(uid,e["host"].casefold(),e["parent_process_guid"].casefold(),ts))

def ns_interval(a,b):
    # fixed UTC 9 digits; no floating point timestamps
    def split(t):
        base,frac=t[:-1].split(".");return datetime.fromisoformat(base),int(frac.ljust(9,"0"))
    x,xn=split(a);y,yn=split(b);d=y-x
    return (d.days*86400+d.seconds)*1_000_000_000+yn-xn

def derive(db,window):
    with db:
        db.execute("DELETE FROM groups");db.execute("DELETE FROM links")
        # A group is fixed-window and bounded at 2,000 observations. Splits are explicit.
        active=None;bucket=[];part=1
        def flush():
            if len(bucket)<2:return
            kind,key=active
            ids=[row[1] for row in bucket]
            cid=hashlib.sha256((kind+"\0"+key+"\0"+"\0".join(ids)).encode()).hexdigest()
            source_count=len({row[2] for row in bucket})
            item={"correlation_uid":cid,"kind":kind,"value":key,"start_utc":bucket[0][0],"end_utc":bucket[-1][0],"event_count":len(ids),"event_uids":ids,"source_count":source_count,"segment":part,"max_segment_records":2000,"assessment":"shared identifier in a fixed time window; investigative lead only; large windows may be split"}
            db.execute("INSERT INTO groups VALUES(?,?,?)",(cid,bucket[0][0],canonical_json(item)))
        query="SELECT x.kind,x.value,x.ts,x.uid,e.payload FROM entities x JOIN events e ON e.uid=x.uid ORDER BY x.kind,x.value,x.ts,x.uid"
        for kind,key,ts,uid,payload in db.execute(query):
            if active!=(kind,key) or (bucket and ns_interval(bucket[0][0],ts)>window*1_000_000_000):
                flush();active=(kind,key);bucket=[];part=1
            if len(bucket)>=2000:
                flush();bucket=[];part+=1
            bucket.append((ts,uid,json.loads(payload)["provenance"]["path"]))
        flush()
        for uid,host,guid,ts in db.execute("SELECT uid,host,parent_guid,ts FROM children ORDER BY uid"):
            candidate=db.execute("SELECT uid,is_creation FROM process_refs WHERE host=? AND guid=? AND ts<=? AND uid<>? ORDER BY is_creation DESC,ts,uid LIMIT 3",(host,guid,ts,uid)).fetchall()
            if not candidate:continue
            preferred=[x[0] for x in candidate if x[1]==candidate[0][1]]
            if len(preferred)==1:
                link={"parent_event_uid":preferred[0],"child_event_uid":uid,"basis":"same-host GUID "+("creation reference" if candidate[0][1] else "observed reference")+"; not proof of causal action","status":"matched"}
            else:
                link={"parent_event_uid":None,"child_event_uid":uid,"candidate_event_uids":preferred,"basis":"multiple same-host GUID candidates; not resolved","status":"ambiguous","candidate_list_bounded":True}
            db.execute("INSERT INTO links VALUES(?,?)",(uid,canonical_json(link)))

def filters(params):
    conditions=[];values=[]
    for field,col in (("host","host"),("kind","kind"),("user","user"),("provider","provider")):
        if params.get(field):conditions.append(col+"=?");values.append(params[field])
    for key,op in (("start",">="),("end","<=")):
        if params.get(key):
            from .normalize import precise_timestamp
            _,precise,_,_=precise_timestamp(params[key])
            conditions.append("ts"+op+"?");values.append(precise)
    if params.get("ip"):
        import ipaddress
        ip=str(ipaddress.ip_address(params["ip"]))
        conditions.append("uid IN (SELECT uid FROM entities WHERE kind='ip' AND value=?)");values.append(ip)
    if params.get("uid"):conditions.append("uid=?");values.append(params["uid"])
    if params.get("group"):
        # group membership is bounded, validated at caller; use JSON membership via exact UID.
        conditions.append("uid IN (SELECT json_each.value FROM groups,json_each(groups.payload,'$.event_uids') WHERE groups.uid=?)")
        values.append(params["group"])
    if params.get("q"):
        conditions.append("instr(lower(payload),lower(?))>0");values.append(params["q"][:512])
    return (" WHERE "+" AND ".join(conditions) if conditions else ""),values

def query_events(db,params,limit=100,offset=0):
    if not 1<=limit<=1000 or offset<0:raise ValueError("invalid pagination")
    where,args=filters(params)
    total=db.execute("SELECT count(*) FROM events"+where,args).fetchone()[0]
    rows=list(payloads(db.execute("SELECT payload FROM events"+where+" ORDER BY ts,uid LIMIT ? OFFSET ?",[*args,limit,offset])))
    return {"total":total,"events":rows,"offset":offset,"limit":limit}

def iter_events(db,params=None):
    where,args=filters(params or {})
    yield from payloads(db.execute("SELECT payload FROM events"+where+" ORDER BY ts,uid",args))
