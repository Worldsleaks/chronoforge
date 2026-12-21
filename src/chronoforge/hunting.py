"""Offline bounded IOC and structured single-record hunting. No raw regex/SQL."""
from collections import Counter, defaultdict
from itertools import islice
import hashlib
import ipaddress
import re
from urllib.parse import urlsplit
from .investigation import case_view
from .normalize import canonical_json, precise_timestamp
from .traffic import rows, valid_status

MAX_SCAN=1000000
MAX_INDICATORS=1000
MAX_RESULT=500
MAX_SPEC_BYTES=65536
MAX_FIELD=16384
MAX_VALUES=1024
MISSING=object()
UNKNOWN=object()
HASHES={"md5":32,"sha1":40,"sha256":64}
IOC_TYPES={"ip","cidr","domain","domain_suffix","url",*HASHES}
SCOPE_FIELDS={"source","adapter","product","provider","log_type","kind","host","time","start","end"}
FIELDS={"source","adapter","provider","product","log_type","kind","host","user","process","command_line",
        "event_code","message","file_path","sha256","sha1","md5","source_ip","destination_ip","ip","domain",
        "url","http_method","http_status","action","time","timestamp","target_host"}
NOTICE="Matches are recorded indicators or rule conditions, not confirmed compromise. No network lookups; undated evidence remains untimed."

def text_value(v, cap=MAX_FIELD):
    return v if isinstance(v,str) and v and len(v)<=cap else None

def exact_original(original,key):
    # Literal flattened column name, or explicit JSON pointer for nested originals.
    if not isinstance(original,dict):return MISSING
    if key.startswith("/"):
        value=original
        for part in key[1:].split("/"):
            part=part.replace("~1","/").replace("~0","~")
            if not isinstance(value,dict) or part not in value:return MISSING
            value=value[part]
        return value
    return original.get(key,MISSING)

def domain(value):
    if not isinstance(value,str) or not value or len(value)>253:return None
    try:
        if ipaddress.ip_address(value.rstrip(".")):return None
    except ValueError:pass
    try:s=value.rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError:return None
    if "." not in s or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",p) for p in s.split(".")):return None
    return s

def url_host(value):
    try:
        u=urlsplit(value)
        if u.scheme.lower() not in {"http","https","ftp"} or not u.hostname:return None
        return u.hostname
    except (ValueError,UnicodeError):return None

def valid_url(value):
    if not text_value(value,4096) or any(c.isspace() or ord(c)<32 for c in value):return False
    try:
        u=urlsplit(value)
        return bool(u.scheme.lower() in {"http","https","ftp"} and u.hostname)
    except (ValueError,UnicodeError):return False

def norm_hash(kind,value):
    return value.lower() if isinstance(value,str) and re.fullmatch(r"[a-fA-F0-9]{"+str(HASHES[kind])+"}",value) else None

def projection(row):
    raw=row.get("raw") or {}
    from .enterprise import ADAPTERS as ENTERPRISE_ADAPTERS
    prov=row["provenance"]
    stamp=row.get("timestamp_precise_utc")
    if not stamp and row.get("timestamp_utc"):stamp=precise_timestamp(row["timestamp_utc"])[1]
    timed=bool(stamp)
    is_enterprise=prov["adapter"] in ENTERPRISE_ADAPTERS
    meta=raw.get("_enterprise") if is_enterprise else {}
    if not isinstance(meta,dict):meta={}
    original=raw.get("_enterprise_original",raw) if is_enterprise else raw.get("_artifact_original",raw)
    if not isinstance(original,dict):original=raw
    def get(k):
        return row.get(k,raw.get(k))
    p={"source":prov["path"],"adapter":prov["adapter"],"provider":get("provider"),
       "product":text_value(meta.get("product"),512),"log_type":text_value(meta.get("log_type"),512),"kind":row.get("event_type"),
       "time":"timed" if timed else "undated","timestamp":stamp,
       "http_method":meta.get("http_method") or meta.get("method"),
       "http_status":valid_status(meta.get("http_response_code") if "http_response_code" in meta else meta.get("status")),
       "action":meta.get("action_class") or meta.get("action"),"target_host":meta.get("target_host")}
    for k in ("host","user","process","command_line","event_code","message","file_path"):
        p[k]=get(k)
    observed=defaultdict(set)
    limited=False
    def add(kind,value,field):
        if kind=="ip":
            if not isinstance(value,str):return
            try:value=str(ipaddress.ip_address(value))
            except (TypeError,ValueError):return
        elif kind in HASHES:value=norm_hash(kind,value)
        elif kind=="domain":value=domain(value)
        elif kind=="url":value=value if valid_url(value) else None
        if value is not None:observed[(kind,value)].add(field)
    def add_many(kind,value,field):
        nonlocal limited
        if isinstance(value,list):
            if len(value)>MAX_VALUES:limited=True
            for item in value[:MAX_VALUES]:add(kind,item,field)
        else:add(kind,value,field)
    source_ips=row.get("source_ips",raw.get("source_ip",[]))
    destination_ips=row.get("destination_ips",raw.get("destination_ip",[]))
    add_many("ip",source_ips,"source_ip");add_many("ip",destination_ips,"destination_ip")
    p["source_ip"]=source_ips;p["destination_ip"]=destination_ips
    if isinstance(meta.get("ip_roles"),dict):
        for role,ips in meta["ip_roles"].items():add_many("ip",ips,"udm."+role)
    for k in ("local_ips","remote_ips","target_ips"):add_many("ip",meta.get(k),k)
    for k in ("host","target_host"):add("domain",p.get(k),k)
    for k in ("source_host","target_asset_hostname"):add("domain",meta.get(k),k)
    # Exact, semantically named original fields; never mine arbitrary text.
    for field in ("udm.principal.hostname","udm.target.hostname","udm.target.asset.hostname","udm.network.dns.questions.name",
                  "principal.hostname","target.hostname","dns.question.name","RemoteUrl","Remote URL","domain","dns_query","url","request_url","/principal/hostname","/target/hostname","/target/url"):
        val=exact_original(original,field)
        if isinstance(val,str):
            if len(val)>4096:limited=True
            if valid_url(val):
                add("url",val,field);add("domain",url_host(val),field+".hostname");add("ip",url_host(val),field+".hostname")
            else:add("domain",val,field)
    res=meta.get("resource")
    if isinstance(res,str) and len(res)>4096:limited=True
    if valid_url(res):
        add("url",res,"resource");add("domain",url_host(res),"resource.hostname");add("ip",url_host(res),"resource.hostname")
    for kind in HASHES:
        explicit=get(kind)
        add(kind,explicit,kind)
        for key in (kind.upper(),kind,"InitiatingProcess"+kind.upper(),"Initiating Process "+kind.upper(),
                    "udm.principal.process.file."+kind,"udm.target.process.file."+kind):
            add(kind,exact_original(original,key),key)
        if kind=="sha256":add(kind,meta.get("target_sha256"),"target_sha256")
    for kind in ("ip","domain","url",*HASHES):
        p[kind]=sorted(v for (k,v) in observed if k==kind)
    return p,original,observed,limited

def validate_scope(scope=None):
    if scope is None:scope={}
    if not isinstance(scope,dict) or set(scope)-SCOPE_FIELDS or any(not text_value(v,1024) for v in scope.values()):
        raise ValueError("invalid hunt scope")
    if scope.get("time","all") not in {"all","timed","undated"}:raise ValueError("invalid time scope")
    scope=dict(scope)
    for k in ("start","end"):
        if k in scope:scope[k]=precise_timestamp(scope[k])[1]
    if scope.get("start") and scope.get("end") and scope["start"]>scope["end"]:raise ValueError("start after end")
    if scope.get("time")=="undated" and ("start" in scope or "end" in scope):raise ValueError("undated observations cannot have date bounds")
    return scope

def scoped(p,scope):
    for k,v in scope.items():
        if k=="time":
            if v!="all" and p["time"]!=v:return False
        elif k=="start":
            if not p["timestamp"] or p["timestamp"]<v:return False
        elif k=="end":
            if not p["timestamp"] or p["timestamp"]>v:return False
        elif p.get(k)!=v:return False
    return True

def indicator(item):
    if not isinstance(item,dict) or set(item)!={"type","value"}:raise ValueError("IOC requires type and value")
    k=item["type"];v=item["value"]
    if k not in IOC_TYPES or not text_value(v,4096) or v!=v.strip():raise ValueError("invalid IOC")
    if k=="ip":v=str(ipaddress.ip_address(v))
    elif k=="cidr":v=str(ipaddress.ip_network(v,strict=True))
    elif k in {"domain","domain_suffix"}:v=domain(v)
    elif k=="url":v=v if valid_url(v) else None
    else:v=norm_hash(k,v)
    if not v:raise ValueError("invalid IOC value")
    return k,v

class IOCMatcher:
    def __init__(self,items):
        if not isinstance(items,list) or not 1<=len(items)<=MAX_INDICATORS:raise ValueError("IOC list outside policy")
        self.indicators=sorted(set(indicator(x) for x in items))
        self.exact=set(self.indicators);self.nets=defaultdict(dict)
        for k,v in self.indicators:
            if k=="cidr":
                n=ipaddress.ip_network(v);self.nets[(n.version,n.prefixlen)][int(n.network_address)]=(k,v)
    def match(self,observed):
        found=defaultdict(set)
        for (k,v),roles in observed.items():
            if (k,v) in self.exact:found[(k,v)].update(roles)
            if k=="domain":
                parts=v.split(".")
                for i in range(len(parts)-1):
                    key=("domain_suffix",".".join(parts[i:]))
                    if key in self.exact:found[key].update(roles)
            if k=="ip":
                ip=ipaddress.ip_address(v);n=int(ip)
                for (version,prefix),values in self.nets.items():
                    if version==ip.version:
                        shift=ip.max_prefixlen-prefix;key=values.get((n>>shift)<<shift)
                        if key:found[key].update(roles)
        return found

def valid_field(name):
    if not isinstance(name,str) or not (name in FIELDS or (name.startswith("original:") and 10<=len(name)<=256)):
        raise ValueError("unknown field: use canonical field or explicit original:column")
    return name

def field_value(p,original,name):
    value=exact_original(original,name[9:]) if name.startswith("original:") else p.get(name,MISSING)
    if value is None or value is MISSING or value=="" or value==[]:return MISSING
    vals=value if isinstance(value,list) else [value]
    if len(vals)>MAX_VALUES or any(type(v) not in {str,int,float,bool} or (isinstance(v,str) and len(v)>MAX_FIELD) for v in vals):
        return UNKNOWN
    return vals

def glob_tokens(pattern):
    out=[];i=0
    while i<len(pattern):
        c=pattern[i]
        if c=="\\" and i+1<len(pattern) and pattern[i+1] in "*?\\":
            out.append(("literal",pattern[i+1]));i+=2;continue
        if c=="*":
            if not out or out[-1][0]!="star":out.append(("star",""))
        elif c=="?":out.append(("any",""))
        else:out.append(("literal",c))
        i+=1
    if sum(t[0]!="literal" for t in out)>16:raise ValueError("too many wildcard operators")
    return out

def glob_match(tokens,value):
    # Greedy wildcard matcher, no evaluation or uncontrolled regex backtracking.
    i=j=0;star=-1;restart=0;steps=0
    while i<len(value):
        steps+=1
        if steps>131072:return None
        if j<len(tokens) and (tokens[j][0]=="any" or tokens[j]==("literal",value[i])):
            i+=1;j+=1
        elif j<len(tokens) and tokens[j][0]=="star":
            star=j;j+=1;restart=i
        elif star!=-1:
            restart+=1;i=restart;j=star+1
        else:return False
    return all(t[0]=="star" for t in tokens[j:])

def bool_all(values):
    unknown=False
    for v in values:
        if v is False:return False
        if v is None:unknown=True
    return None if unknown else True

def bool_any(values):
    unknown=False
    for v in values:
        if v is True:return True
        if v is None:unknown=True
    return None if unknown else False

def compile_query(node,depth=0,counter=None):
    if counter is None:counter=[0]
    counter[0]+=1
    if counter[0]>256 or depth>16 or not isinstance(node,dict):raise ValueError("query complexity outside policy")
    for op in ("all","any","not"):
        if op in node:
            if set(node)!={op}:raise ValueError("invalid boolean node")
            if op=="not":
                fn=compile_query(node[op],depth+1,counter)
                def neg(p,o):
                    r=fn(p,o);return None if r is None else not r
                return neg
            values=node[op]
            if not isinstance(values,list) or not 1<=len(values)<=128:raise ValueError("invalid boolean group")
            fns=[compile_query(x,depth+1,counter) for x in values]
            reduce=bool_all if op=="all" else bool_any
            return lambda p,o:reduce(f(p,o) for f in fns)
    if set(node)-{"field","op","value","nocase"} or not {"field","op","value"}<=set(node):raise ValueError("invalid query predicate")
    field=valid_field(node["field"]);op=node["op"];val=node["value"];nocase=node.get("nocase",False)
    if type(nocase) is not bool:raise ValueError("invalid case policy")
    if op=="exists":
        if type(val) is not bool:raise ValueError("exists requires boolean")
        return lambda p,o:(field_value(p,o,field) is not MISSING)==val
    if op not in {"eq","contains","startswith","endswith","glob","cidr"}:raise ValueError("unsupported operation")
    if type(val) not in {str,int,float,bool} or (isinstance(val,str) and not text_value(val,512)):raise ValueError("invalid bounded predicate value")
    if (op!="eq" or nocase) and not isinstance(val,str):raise ValueError("string operation requires text")
    if isinstance(val,str) and nocase:val=val.casefold()
    tokens=glob_tokens(val) if op=="glob" else None
    network=ipaddress.ip_network(val,strict=True) if op=="cidr" else None
    def check(v):
        if op=="eq":
            if type(v) is not type(val):return False
            return (v.casefold() if nocase and isinstance(v,str) else v)==val
        if not isinstance(v,str):return False
        if nocase:v=v.casefold()
        if op=="contains":return val in v
        if op=="startswith":return v.startswith(val)
        if op=="endswith":return v.endswith(val)
        if op=="glob":return glob_match(tokens,v)
        if op=="cidr":
            try:return ipaddress.ip_address(v) in network
            except ValueError:return False
    def evaluate(p,o):
        v=field_value(p,o,field)
        if v is MISSING or v is UNKNOWN:return None
        return bool_any(check(x) for x in v)
    return evaluate

def prepare(spec):
    if not isinstance(spec,dict):raise ValueError("hunt specification must be an object")
    if len(canonical_json(spec).encode())>MAX_SPEC_BYTES:raise ValueError("hunt specification exceeds size policy")
    mode=spec.get("mode");scope=validate_scope(spec.get("scope"))
    if mode=="ioc":
        if set(spec)-{"mode","scope","indicators"}:raise ValueError("invalid IOC specification")
        return mode,scope,IOCMatcher(spec.get("indicators")),None
    if mode=="query":
        if set(spec)-{"mode","scope","query"}:raise ValueError("invalid query specification")
        return mode,scope,compile_query(spec.get("query")),None
    if mode=="sigma":
        from .sigma_subset import compile_sigma
        if set(spec)-{"mode","scope","rule","field_map","logsource_confirmed"}:raise ValueError("invalid Sigma specification")
        query,rule=compile_sigma(spec,scope)
        return mode,scope,compile_query(query),rule
    raise ValueError("mode must be ioc, query or sigma")

def origin_for(p):
    return p["source"],p["product"] or text_value(p["provider"],512) or p["adapter"]

def evidence_sample(record,p,found,origin):
    associated=[{"type":k,"value":v,"fields":sorted(fields)} for (k,v),fields in sorted(found.items())] if isinstance(found,dict) else []
    return {"citation":record.get("citation_id") or "CF:"+record["event_uid"],
            "timestamp_utc":p["timestamp"],"source":p["source"],"product":str(origin[1])[:512],
            "kind":p["kind"],"host":text_value(p["host"],512),"loc":record["provenance"]["locator"],
            "matches":associated[:32],"indicator_matches_omitted":max(0,len(associated)-32)}

def hunt(case,spec,max_scan=100000,limit=100,indexed_full=False):
    if type(max_scan) is not int or not 1<=max_scan<=MAX_SCAN or type(limit) is not int or not 1<=limit<=MAX_RESULT:
        raise ValueError("hunt limits outside policy")
    mode,scope,matcher,rule=prepare(spec)
    view=case_view(case)
    if type(indexed_full) is not bool:raise ValueError("invalid indexed search policy")
    if indexed_full:
        if mode!="ioc":raise ValueError("full exact index supports IOC mode only")
        from .ioc_index import search
        return search(view,spec,matcher,scope,limit)
    total=view.summary.get("accepted_record_count",view.summary["event_count"])
    scanned=eligible=matched=unknown=timed=undated=limited_rows=0
    samples=[];hits=Counter();origin_counts=Counter();omitted_origins=0
    with view.open() as db:
        for record in islice(rows(db),max_scan):
            scanned+=1
            p,original,observed,limited=projection(record)
            if not scoped(p,scope):continue
            eligible+=1
            limited_rows+=limited
            found=matcher.match(observed) if mode=="ioc" else matcher(p,original)
            if found is None:unknown+=1;continue
            if not found:continue
            matched+=1;timed+=p["time"]=="timed";undated+=p["time"]=="undated"
            origin=origin_for(p)
            if origin in origin_counts or len(origin_counts)<2000:origin_counts[origin]+=1
            else:omitted_origins+=1
            if mode=="ioc":
                hits.update(found.keys())
            if len(samples)<limit:
                samples.append(evidence_sample(record,p,found,origin))
    out={"schema":"chronoforge.hunt/1","case":view.info(),"mode":mode,"scope":scope,
         "spec_sha256":hashlib.sha256(canonical_json(spec).encode()).hexdigest(),"notice":NOTICE,
         "strategy":"bounded_scan",
         "coverage":{"payload_rows_read":scanned,"accepted_records":total,"scanned":scanned,"scan_complete":scanned==total,"eligible":eligible,
                     "unknown_predicate_rows":unknown,"limited_projection_rows":limited_rows,"matched_rows":matched,"timed_matches":timed,"undated_matches":undated,
                     "sample_rows":len(samples),"omitted_match_rows":matched-len(samples),"unrepresented_origin_rows":omitted_origins},
         "origins":[{"source":k[0],"product":k[1],"count":n} for k,n in origin_counts.most_common(100)],"samples":samples}
    if mode=="ioc":
        out["indicators"]=[{"type":k,"value":v,"matched_rows":hits[(k,v)]} for k,v in matcher.indicators]
    if rule:out["rule"]=rule
    return out
