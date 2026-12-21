"""Loss-aware handling of flattened Chronicle UDM search CSV observations.

The search-result export can omit event timestamps, IDs and UDM event types.
Missing dates are never inferred from export time, row order or search bounds.
"""
import hashlib,ipaddress,re,json
from .normalize import canonical_json,scalar

ADAPTER="chronicle-udm"

def parse_ips(value):
    """Known comma-separated scalar projection; never conflate UDM roles."""
    if not value:return [],0
    tokens=value.split(",");ips=set();invalid=0
    if len(tokens)>1024:raise ValueError("too many IP tokens in UDM projection")
    for token in tokens:
        try:ips.add(str(ipaddress.ip_address(token.strip())))
        except ValueError:invalid+=1
    return sorted(ips),invalid

def transform(row):
    # Explicit profile signature; not a heuristic for arbitrary CSVs.
    if "udm.metadata.log_type" not in row or not any(k in row for k in ("udm.principal.ip","udm.metadata.product_name","udm.metadata.event_type")):
        raise ValueError("UDM search CSV requires flattened udm.* columns and log type")
    def v(k):return scalar(row.get("udm."+k))
    roles={};invalid={}
    for role,field in (("principal","principal.ip"),("principal_asset","principal.asset.ip"),("src_asset","src.asset.ip"),("target","target.ip"),("target_asset","target.asset.ip"),("observer","observer.ip"),("intermediary","intermediary.ip")):
        roles[role],n=parse_ips(v(field))
        if n:invalid[role]=n
    action_raw=v("security_result.action");actions=[]
    if action_raw:
        actions=[t.strip() for t in action_raw.split(",")]
    distinct=sorted(set(actions))
    action_class=({"ALLOW":"allow","BLOCK":"block","FAIL":"failure"}.get(distinct[0],"other") if len(distinct)==1 else "mixed" if distinct else "unknown")
    code_raw=v("network.http.response_code")
    code=int(code_raw) if code_raw and re.fullmatch(r"[1-5][0-9]{2}",code_raw) else None
    method=v("network.http.method");ts=v("metadata.event_timestamp")
    if row.get("udm.metadata.eventTimestamp"):
        alternate=v("metadata.eventTimestamp")
        if ts and ts!=alternate:raise ValueError("conflicting UDM event timestamps")
        ts=ts or alternate
    event_type=v("metadata.event_type")
    kind="udm_http_observation" if method or code is not None or event_type=="NETWORK_HTTP" else "udm_search_observation"
    meta={"adapter":ADAPTER,"profile":"search_csv","log_type":v("metadata.log_type"),"product":v("metadata.product_name"),
          "vendor":v("metadata.vendor_name"),"record_id":v("metadata.id"),"udm_event_type":event_type,
          "product_event_type":v("metadata.product_event_type"),"source_host":v("principal.hostname"),"target_host":v("target.hostname"),
          "target_asset_hostname":v("target.asset.hostname"),"ip_roles":roles,"invalid_ip_tokens":invalid,
          "action_raw":action_raw,"actions":distinct,"action_class":action_class,
          "http_method":method,"http_response_code":code,"http_response_code_raw":code_raw,"resource":v("target.url"),
          "target_application":v("target.application"),"session_id":v("src.network.session_id"),
          "severity_raw":v("extracted.severity"),"principal_port_raw":v("principal.port"),"target_port_raw":v("target.port")}
    return {"timestamp":ts,"event_type":kind,"provider":"Google SecOps UDM search CSV","host":v("principal.hostname"),"user":v("principal.user.userid"),
            "source_ip":roles["principal"],"destination_ip":roles["target"],"message":v("metadata.description"),
            "_time_semantics":"source_record_time" if ts else "undated_source_observation","_enterprise":meta,"_enterprise_original":row}

def is_undated(record,adapter):
    return adapter==ADAPTER and isinstance(record,dict) and record.get("_enterprise",{}).get("profile")=="search_csv" and record.get("timestamp") is None

def undated(record,source,locator):
    identity={"path":source["path"],"sha256":source["sha256"],"locator":locator}
    uid=hashlib.sha256(canonical_json(identity).encode()).hexdigest()
    return {"schema_version":"chronoforge.observation/1","observation_uid":uid,"citation_id":"CFO:"+uid,"timestamp_utc":None,
            "time_semantics":"undated_source_observation","event_type":record["event_type"],"provider":record["provider"],
            "provenance":{**identity,"adapter":source["adapter"]},"raw":record}

SCHEMA="""
CREATE TABLE udm_undated(uid TEXT PRIMARY KEY,log_type TEXT,method TEXT,code INTEGER,action_class TEXT,payload TEXT NOT NULL);
CREATE INDEX udm_undated_log_type ON udm_undated(log_type,uid);
CREATE INDEX udm_undated_code ON udm_undated(code,uid);
CREATE INDEX udm_undated_method ON udm_undated(method,uid);
CREATE INDEX udm_undated_action ON udm_undated(action_class,uid);
CREATE TABLE udm_undated_ip(role TEXT NOT NULL,ip TEXT NOT NULL,uid TEXT NOT NULL,PRIMARY KEY(role,ip,uid)) WITHOUT ROWID;
"""
def insert(db,obs):
    m=obs["raw"]["_enterprise"];uid=obs["observation_uid"]
    db.execute("INSERT INTO udm_undated VALUES(?,?,?,?,?,?)",(uid,m["log_type"],m["http_method"],m["http_response_code"],m["action_class"],canonical_json(obs)))
    db.executemany("INSERT INTO udm_undated_ip VALUES(?,?,?)",[(role,ip,uid) for role,ips in m["ip_roles"].items() for ip in ips])

def exists(db):
    return bool(db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='udm_undated'").fetchone())

def stats(db):
    if not exists(db):return {"count":0}
    out={"count":db.execute("SELECT count(*) FROM udm_undated").fetchone()[0]}
    for k,col in (("log_types","log_type"),("http_methods","method"),("http_statuses","code"),("action_classes","action_class")):
        out[k]={str(v) if v is not None else "missing":n for v,n in db.execute(f"SELECT {col},count(*) FROM udm_undated GROUP BY {col} ORDER BY count(*) DESC,{col} LIMIT 100")}
    return out

def query(db,params=None,limit=100,offset=0):
    params=params or {}
    if set(params)-{"log_type","method","code","action_class","ip","role","uid"}:raise ValueError("unsupported undated observation filter")
    if type(limit) is not int or not 1<=limit<=1000 or type(offset) is not int or offset<0:raise ValueError("invalid pagination")
    if any(not isinstance(v,str) or not v or len(v)>512 for v in params.values()):raise ValueError("invalid observation filter value")
    if params.get("role") and params["role"] not in {"principal","principal_asset","src_asset","target","target_asset","observer","intermediary"}:raise ValueError("invalid IP role")
    if params.get("role") and not params.get("ip"):raise ValueError("role requires IP")
    conditions=[];args=[]
    for field in ("log_type","method","action_class","uid"):
        if params.get(field):conditions.append(field+"=?");args.append(params[field])
    if params.get("code"):
        if not re.fullmatch(r"[1-5][0-9]{2}",params["code"]):raise ValueError("invalid HTTP status")
        conditions.append("code=?");args.append(int(params["code"]))
    if params.get("ip"):
        ip=str(ipaddress.ip_address(params["ip"]));role=params.get("role","principal")
        conditions.append("uid IN (SELECT uid FROM udm_undated_ip WHERE role=? AND ip=?)");args.extend([role,ip])
    if not exists(db):return {"total":0,"observations":[],"offset":offset,"limit":limit}
    where=" WHERE "+" AND ".join(conditions) if conditions else ""
    total=db.execute("SELECT count(*) FROM udm_undated"+where,args).fetchone()[0]
    observations=[json.loads(r[0]) for r in db.execute("SELECT payload FROM udm_undated"+where+" ORDER BY rowid LIMIT ? OFFSET ?",[*args,limit,offset])]
    return {"total":total,"observations":observations,"offset":offset,"limit":limit}
