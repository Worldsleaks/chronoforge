"""Bounded read-only advanced investigation over verified indexed cases.

All matches are observations/candidates, never attribution or proof of causation.
No arbitrary queries, executable rules, network services or evidence mutation.
"""
from collections import Counter, defaultdict, deque
from contextlib import contextmanager, closing
from bisect import bisect_right
from dataclasses import dataclass
from datetime import datetime
import hashlib, json, re
from pathlib import Path
from .pipeline import verify, sha256
from .normalize import canonical_json
from .storage import connect, filters, payloads, ns_interval

MAX_EVENTS=100000
MAX_RESULTS=1000
MAX_IDENT=512
MAX_IPS=16
MAX_GROUP=100
MAX_ACTIVE_IDENTIFIERS=100000
MAX_MEMBERSHIPS=500000
NOTICE="Candidate observations only; temporal order/shared identifiers do not establish compromise, causality or attribution."
TECHNIQUES={
 "T1110":("Brute Force","Credential Access"),
 "T1059.006":("Python","Execution"),
 "T1136":("Create Account","Persistence"),
 "T1098":("Account Manipulation","Persistence / Privilege Escalation"),
 "T1021.004":("SSH","Lateral Movement"),
 "T1021.001":("Remote Desktop Protocol","Lateral Movement"),
 "T1059.001":("PowerShell","Execution"),
 "T1059.003":("Windows Command Shell","Execution"),
 "T1059.004":("Unix Shell","Execution"),
 "T1053.005":("Scheduled Task","Execution / Persistence / Privilege Escalation"),
 "T1543.003":("Windows Service","Persistence / Privilege Escalation"),
 "T1547.001":("Registry Run Keys / Startup Folder","Persistence / Privilege Escalation"),
 "T1070.001":("Clear Windows Event Logs","Defense Evasion"),
}
RULESET="chronoforge-advanced/3"
SCOPES={"host","kind","user","provider","ip","start","end","q","uid","group","alert_id"}
PROCESS_KINDS={"process_start","process_create","process_creation"}
NETWORK_KINDS={"network_connection","network_connect"}
SECURITY="microsoft-windows-security-auditing"
SYSMON="microsoft-windows-sysmon"

def digest(value):
    return hashlib.sha256(canonical_json(value).encode()).hexdigest()

def validate_scope(scope=None):
    if scope is None:return {}
    if not isinstance(scope,dict) or set(scope)-SCOPES:raise ValueError("invalid scope fields")
    if any(not isinstance(v,str) or not v or len(v)>MAX_IDENT for v in scope.values()):
        raise ValueError("scope values must be nonempty bounded strings")
    filters(scope)  # validates dates and IPs
    if scope.get("start") and scope.get("end"):
        from .normalize import precise_timestamp
        if precise_timestamp(scope["start"])[1]>precise_timestamp(scope["end"])[1]:raise ValueError("start after end")
    return dict(scope)

def bounds(max_events,limit,window_seconds=300,chain_seconds=900):
    if (type(max_events) is not int or not 1<=max_events<=MAX_EVENTS or
        type(limit) is not int or not 1<=limit<=MAX_RESULTS or
        type(window_seconds) is not int or not 1<=window_seconds<=86400 or
        type(chain_seconds) is not int or not 1<=chain_seconds<=86400):
        raise ValueError("investigation limits outside policy")

class CaseView:
    """Verify once, then fail closed on changed files for the local session.

    Stat checks are not a substitute for rehashing against a trusted manifest.
    The local operator must keep the evidence directory immutable.
    """
    def __init__(self,path):
        p=Path(path)
        if p.is_symlink():raise ValueError("case root must not be a symlink")
        self.path=p.resolve()
        before=self._snapshot()
        problems=verify(self.path)
        if problems:raise ValueError("case verification failed: "+"; ".join(problems))
        self.manifest=json.loads((self.path/"manifest.json").read_text(encoding="utf-8"))
        if "case.sqlite3" not in self.manifest["outputs"]:raise ValueError("indexed case required")
        self.manifest_sha256=sha256(self.path/"manifest.json")
        self.summary=json.loads((self.path/"summary.json").read_text(encoding="utf-8"))
        self.snapshot=self._snapshot()
        if before!=self.snapshot:raise ValueError("case changed during verification")

    def _snapshot(self):
        names={}
        for p in self.path.iterdir():
            if p.is_symlink() or not p.is_file():raise ValueError("unexpected case entry")
            st=p.stat()
            names[p.name]=(st.st_size,st.st_mtime_ns,st.st_ctime_ns,st.st_ino,st.st_dev)
        return names

    def assert_current(self):
        if self.snapshot!=self._snapshot():raise ValueError("verified case changed; reopen and reverify")

    @contextmanager
    def open(self):
        self.assert_current()
        try:
            with closing(connect(self.path/"case.sqlite3",True)) as db:
                yield db
        finally:
            self.assert_current()

    def info(self):
        return {"case_id":self.summary["case_id"],"manifest_sha256":self.manifest_sha256,
                "event_count":self.summary["event_count"],"status":self.summary["status"],
                "undated_observation_count":self.summary.get("undated_observation_count",0),
                "accepted_record_count":self.summary.get("accepted_record_count",self.summary["event_count"]),
                "rejection_count":self.summary["rejection_count"],"skipped_count":self.summary["skipped_count"],
                "source_count":self.summary["source_count"]}

def case_view(case):
    return case if isinstance(case,CaseView) else CaseView(case)

def _bounded(value,counters):
    if value is None:return None
    if not isinstance(value,str) or not value or len(value)>MAX_IDENT:
        counters["oversized_or_invalid_identifiers"]+=1
        return None
    return value

@dataclass(frozen=True)
class Event:
    uid:str
    ts:str
    host:str|None
    user:str|None
    kind:str|None
    code:str|None
    provider:str|None
    process:str|None
    guid:str|None
    src:tuple
    dst:tuple
    sha:str|None
    upstream:tuple
    source_path:str|None
    time_semantics:str|None
    time_basis:str|None
    correction:int
    logon_type:str|None
    target_object:str|None
    adapter:str|None

    @property
    def host_key(self):return self.host.casefold() if self.host else None
    @property
    def guid_key(self):return self.guid.casefold() if self.guid else None
    @property
    def chronological(self):
        # Exclude artifact and reception/collector observations from
        # multi-stage chronology; interpretation remains a candidate.
        return self.time_semantics in {"source_record_time","occurrence"}

    def reference(self):
        return {"citation_id":"CF:"+self.uid,"event_uid":self.uid,"timestamp_utc":self.ts,
                "host":self.host,"event_type":self.kind,"event_code":self.code,
                "time_semantics":self.time_semantics,"time_basis":self.time_basis,
                "clock_correction_seconds":self.correction,"source_path":self.source_path}

def feature(row,counters):
    def val(k):return _bounded(row.get(k),counters)
    def ips(k):
        a=row.get(k,[])
        if not isinstance(a,list):return ()
        if len(a)>MAX_IPS:counters["omitted_ip_values"]+=len(a)-MAX_IPS
        return tuple(v for v in (_bounded(x,counters) for x in a[:MAX_IPS]) if v)
    raw=row.get("raw") or {}
    if not isinstance(raw,dict):raw={}
    prov=row["provenance"]
    upstream_id=val("upstream_export_id")
    upstream_values=row.get("upstream_network_tokens",[])
    if not isinstance(upstream_values,list):upstream_values=[]
    if len(upstream_values)>MAX_IPS:counters["omitted_upstream_values"]+=len(upstream_values)-MAX_IPS
    upstream=tuple((upstream_id,v) for v in upstream_values[:MAX_IPS]
                   if upstream_id and isinstance(v,str) and re.fullmatch(r"ip-[a-f0-9]{20}",v))
    return Event(row["event_uid"],row["timestamp_precise_utc"],val("host"),val("user"),val("event_type"),
                 val("event_code"),val("provider"),val("process"),val("process_guid"),ips("source_ips"),
                 ips("destination_ips"),val("sha256"),upstream,_bounded(prov.get("path"),counters),
                 val("time_semantics"),val("time_basis"),row.get("clock_correction_seconds",0),
                 _bounded(str(raw["LogonType"]) if isinstance(raw.get("LogonType"),(str,int)) and not isinstance(raw.get("LogonType"),bool) else None,counters),
                 _bounded(raw.get("TargetObject"),counters),_bounded(prov.get("adapter"),counters))

def load_features(case,scope,max_events):
    where,args=filters(scope)
    counters=Counter()
    with case.open() as db:
        total=db.execute("SELECT count(*) FROM events"+where,args).fetchone()[0]
        events=[feature(row,counters) for row in payloads(db.execute(
            "SELECT payload FROM events"+where+" ORDER BY ts,uid LIMIT ?",[*args,max_events]))]
    return events,{"matched_events":total,"scanned_events":len(events),"omitted_events":total-len(events),
                   "scope":scope,**dict(counters)}

class Results:
    def __init__(self,limit):
        self.limit=limit;self.rows=[];self.total=0
    def add(self,value):
        self.total+=1
        if len(self.rows)<self.limit:self.rows.append(value)
    def coverage(self):return {"candidates":self.total,"returned":len(self.rows),"omitted":self.total-len(self.rows)}

def _inside(a,b,window):
    return 0<ns_interval(a.ts,b.ts)<=window*1_000_000_000

def _process(e):
    return e.kind in PROCESS_KINDS or (e.provider or "").casefold()==SYSMON and e.code=="1" or (e.provider or "").casefold()==SECURITY and e.code=="4688"

def _network(e):
    return e.kind in NETWORK_KINDS or ((e.provider or "").casefold()==SYSMON and e.code=="3")

def _remote(e):
    if not e.chronological:return None
    if e.kind=="ssh_auth_success":return "T1021.004"
    if e.adapter=="mde-logon" and e.kind=="rdp_auth_success":return "T1021.001"
    if (e.provider or "").casefold()==SECURITY and e.code=="4624" and e.logon_type=="10":
        return "T1021.001"
    return None

def _failure(e):
    return e.chronological and (e.kind=="ssh_auth_failure" or (e.adapter=="mde-logon" and e.kind=="rdp_auth_failure") or ((e.provider or "").casefold()==SECURITY and e.code=="4625"))

def _mapped(tech,rule,reason,refs):
    name,tactic=TECHNIQUES[tech]
    path=tech.replace(".","/")
    return {"candidate_id":digest([rule,tech,[x.uid for x in refs]]),"rule_id":rule,"technique_id":tech,
            "technique":name,"tactic":tactic,"reference_url":"https://attack.mitre.org/techniques/"+path+"/",
            "assessment":"observable behavior; not a malicious-use determination","basis":reason,
            "evidence":[x.reference() for x in refs]}

def direct_mappings(e):
    if not e.chronological:return
    provider=(e.provider or "").casefold()
    remote=_remote(e)
    if remote:
        yield _mapped(remote,"remote-logon","Recorded successful remote logon; authorized administration is possible.",[e])
    if _process(e) and e.process:
        name=e.process.replace("\\","/").rsplit("/",1)[-1].casefold()
        shell={"powershell.exe":"T1059.001","pwsh.exe":"T1059.001","pwsh":"T1059.001",
               "cmd.exe":"T1059.003","bash":"T1059.004","sh":"T1059.004","zsh":"T1059.004",
               "dash":"T1059.004","ksh":"T1059.004"}.get(name)
        if not shell and re.fullmatch(r"python(?:3(?:\.\d+)?)?(?:\.exe)?",name):shell="T1059.006"
        if shell:yield _mapped(shell,"interpreter-execution","Process creation of an identified shell/interpreter, not malicious execution.",[e])
    if provider==SECURITY and e.code=="4720":
        yield _mapped("T1136","account-created","Windows Security user account creation; authorized provisioning is possible.",[e])
    if provider==SECURITY and e.code in {"4728","4732","4756"}:
        yield _mapped("T1098","security-group-membership-added","Windows Security member added to a security-enabled group; privileges and intent are not inferred.",[e])
    if provider==SECURITY and e.code=="4698":
        yield _mapped("T1053.005","scheduled-task-created","Windows Security scheduled-task creation observation.",[e])
    if provider=="service control manager" and e.code=="7045":
        yield _mapped("T1543.003","service-installed","Windows Service Control Manager service-installation observation.",[e])
    if provider==SECURITY and e.code=="1102":
        yield _mapped("T1070.001","security-log-cleared","Windows Security audit-log clear observation; administrative explanations possible.",[e])
    if provider==SYSMON and e.code=="13" and e.target_object:
        obj=e.target_object.casefold().replace("/","\\")
        if re.search(r"\\software\\microsoft\\windows\\currentversion\\(?:run|runonce)\\[^\\]+$",obj):
            yield _mapped("T1547.001","run-key-value-set","Sysmon registry value set under a specific Run/RunOnce key.",[e])

def _entities(e):
    for ip in sorted(set(e.src)|set(e.dst)):
        yield "ip",ip,"source+destination" if ip in e.src and ip in e.dst else "source" if ip in e.src else "destination"
    if e.sha:yield "sha256",e.sha,"file hash"
    for namespace,value in e.upstream:yield "upstream_ip_token",namespace+"|"+value,"upstream pseudonym"

def multihost(events,window,limit):
    # All features already bounded; each identifier group is limited to 100
    # references. Do not retain oversized buckets or perform O(n^2) pairing.
    result=Results(limit);active={}
    def flush(key,bucket):
        hosts=sorted({e.host_key for e,_ in bucket})
        if len(hosts)<2:return
        typ,value=key
        refs=[{**e.reference(),"identifier_role":role} for e,role in bucket]
        result.add({"lead_id":digest([typ,value,[e.uid for e,_ in bucket]]),"kind":typ,"value":value,
                    "host_count":len(hosts),"hosts":sorted({e.host for e,_ in bucket}),
                    "start_utc":bucket[0][0].ts,"end_utc":bucket[-1][0].ts,
                    "event_count":len(bucket),"evidence":refs,
                    "assessment":"Shared identifier across different recorded hosts; NAT, shared infrastructure, common files or clock differences may explain this."})
    splits=0;memberships=0;omitted_memberships=0
    for e in events:
        if not e.host_key:continue
        for kind,value,role in _entities(e):
            key=(kind,value)
            if memberships>=MAX_MEMBERSHIPS or (key not in active and len(active)>=MAX_ACTIVE_IDENTIFIERS):
                omitted_memberships+=1;continue
            memberships+=1;bucket=active.setdefault(key,[])
            if bucket and (ns_interval(bucket[0][0].ts,e.ts)>window*1_000_000_000 or len(bucket)>=MAX_GROUP):
                if len(bucket)>=MAX_GROUP:splits+=1
                flush(key,bucket);bucket=[];active[key]=bucket
            bucket.append((e,role))
    for key,bucket in sorted(active.items()):flush(key,bucket)
    return result,splits,omitted_memberships

def _chain(rule,steps,basis):
    # Each step owns one or more exact evidence references; step order is
    # observed time order. Never attach inferred attacker intent or verdict.
    return {"chain_id":digest([rule,[[x.uid for x in refs] for _,refs in steps]]),
            "rule_id":rule,"assessment":"unconfirmed hypothesis","basis":basis,
            "steps":[{"label":label,"evidence":[e.reference() for e in refs]} for label,refs in steps]}

def sequence_candidates(events,window,chain_window,limit,mapping):
    chains=Results(limit);fails=defaultdict(deque);execs=defaultdict(list);network=defaultdict(list);creations=defaultdict(list)
    for e in events:
        if not e.chronological:continue
        if e.host_key and _process(e):
            if e.user:execs[(e.host_key,e.user)].append(e)
            if e.guid_key:creations[(e.host_key,e.guid_key)].append(e)
        if e.host_key and e.guid_key and _network(e):network[(e.host_key,e.guid_key)].append(e)
    # Precompute timestamps for bisect; do not repeatedly walk large lists.
    def indexed(groups):return {k:([e.ts for e in v],v) for k,v in groups.items()}
    exec_ix=indexed(execs);net_ix=indexed(network);create_ix=indexed(creations)
    ambiguous=0;failure_truncations=0;duplicate_failures=0
    routine={};routine_repeated=0
    def later(ix,key,e):
        stamps,rows=ix.get(key,([],[]));i=bisect_right(stamps,e.ts)
        if i>=len(rows) or not _inside(e,rows[i],chain_window):return None
        # Equal-time alternative earliest observations are ambiguous.
        if i+1<len(rows) and rows[i+1].ts==rows[i].ts:return None
        return rows[i]
    def network_after(p):
        if not p.guid_key:return None
        key=(p.host_key,p.guid_key)
        n=later(net_ix,key,p)
        if n is None:return None
        stamps,rows=create_ix[key]
        i=bisect_right(stamps,n.ts)
        if i!=1 or rows[0].uid!=p.uid:return None
        return n
    for e in events:
        if not e.chronological:continue
        for m in direct_mappings(e):
            if e.adapter=="mde-timeline" and m["rule_id"]=="interpreter-execution":
                key=(e.source_path,e.host_key,m["technique_id"])
                if key in routine:
                    previous=routine[key];previous["observation_count"]+=1;routine_repeated+=1
                    if len(previous["evidence"])<5:previous["evidence"].extend(m["evidence"])
                    continue
                m["observation_count"]=1;m["basis"]+=" Scoped repeated observations aggregated; exact evidence sample capped at five."
                routine[key]=m
            mapping.add(m)
        if not e.host_key or not e.user:continue
        # Source MUST be singular, exact, and present. No matching by
        # username alone across systems or by source/destination confusion.
        auth_type="ssh" if e.kind in {"ssh_auth_success","ssh_auth_failure"} else "mde-rdp" if e.adapter=="mde-logon" and e.kind in {"rdp_auth_success","rdp_auth_failure"} else "windows-rdp" if e.logon_type=="10" else "windows-other"
        key=(e.host_key,e.user,e.src[0],auth_type) if len(e.src)==1 else None
        remote=_remote(e)
        failure_list=[]
        if key and (_failure(e) or remote):
            recent=fails[key]
            while recent and ns_interval(recent[0].ts,e.ts)>window*1_000_000_000:recent.popleft()
            if _failure(e):
                # Multiple exports/records with the same timestamp are
                # not independently counted as five distinct attempts.
                if recent and recent[-1].ts==e.ts:
                    duplicate_failures+=1;continue
                if len(recent)>=MAX_GROUP:
                    recent.popleft();failure_truncations+=1
                recent.append(e)
                if len(recent)==5:
                    mapping.add(_mapped("T1110","repeated-auth-failures","Five distinct observed timestamps for same-host/account/source authentication failures in the configured time window; misconfiguration remains possible.",list(recent)))
                continue
            failure_list=[f for f in recent if _inside(f,e,window)]
            if len(failure_list)>=5:recent.clear()
        if not remote:continue
        process=later(exec_ix,(e.host_key,e.user),e)
        if len(failure_list)<5 and process is None:continue
        steps=[]
        if len(failure_list)>=5:steps.append(("Repeated authentication failures",failure_list))
        steps.append(("Successful remote login",[e]))
        if process:
            steps.append(("Nearest subsequent same-account process creation",[process]))
            n=network_after(process)
            if n:steps.append(("Subsequent network observation with same host and unique process GUID",[n]))
        chains.add(_chain("remote-access-sequence",steps,"Exact observed account/host, exact source for authentication failures, strict temporal order; process selection is the nearest later matching observation. No session or attacker attribution."))
    for key,(stamps,rows) in net_ix.items():
        starts,ps=create_ix.get(key,([],[]))
        for n in rows:
            i=bisect_right(starts,n.ts)
            if i>1:ambiguous+=1
            if i!=1 or not _inside(ps[0],n,chain_window):continue
            chains.add(_chain("process-network-sequence",[("Recorded process creation",[ps[0]]),("Network observation with same host and unique process GUID",[n])],
                "Same recorded host and GUID, strictly ordered observations. PID-only matches are excluded."))
    return chains,ambiguous,failure_truncations,duplicate_failures,routine_repeated

def investigate(case,scope=None,max_events=50000,limit=200,window_seconds=300,chain_seconds=900):
    bounds(max_events,limit,window_seconds,chain_seconds)
    view=case_view(case);scope=validate_scope(scope)
    events,coverage=load_features(view,scope,max_events)
    leads,splits,omitted_memberships=multihost(events,window_seconds,limit)
    mapping=Results(limit)
    chains,ambiguity,failure_truncations,duplicate_failures,routine_repeated=sequence_candidates(events,window_seconds,chain_seconds,limit,mapping)
    # Cross-host observations are ordered anchors, not a lateral-movement
    # finding. Do not assert order when first timestamps are identical.
    for lead in leads.rows:
        by_host={}
        for ref in lead["evidence"]:
            if ref["time_semantics"] not in {"source_record_time","occurrence"}:continue
            by_host.setdefault(ref["host"].casefold(),ref)
        anchors=sorted(by_host.values(),key=lambda r:(r["timestamp_utc"],r["event_uid"]))
        if len(anchors)<2 or len({r["timestamp_utc"] for r in anchors})!=len(anchors):continue
        chains.add({"chain_id":digest(["multihost-observations",lead["lead_id"]]),"rule_id":"multihost-observations",
            "assessment":"unconfirmed hypothesis","basis":"Earliest selected observation per recorded host with shared identifier; not a proven path or direction of lateral movement.",
            "lead_id":lead["lead_id"],"steps":[{"label":"Observation on recorded host","evidence":[ref]} for ref in anchors]})
    coverage.update({"multihost":leads.coverage(),"chains":chains.coverage(),"attack":mapping.coverage(),
        "split_identifier_buckets":splits,"omitted_identifier_memberships":omitted_memberships,"ambiguous_process_guid_observations":ambiguity,
        "authentication_history_truncations":failure_truncations,"same_time_failure_observations_not_counted":duplicate_failures,"mde_repeated_interpreter_observations_aggregated":routine_repeated,"events_without_host":sum(not e.host for e in events),
        "non_occurrence_observations":sum(not e.chronological for e in events)})
    partial=bool(coverage["omitted_events"] or leads.coverage()["omitted"] or chains.coverage()["omitted"] or mapping.coverage()["omitted"] or splits or omitted_memberships or failure_truncations or
        any(coverage.get(k) for k in ("oversized_or_invalid_identifiers","omitted_ip_values","omitted_upstream_values")) or view.summary["status"]!="complete")
    view.assert_current()
    return {"schema_version":"chronoforge.investigation/1","ruleset":RULESET,"case":view.info(),
            "policy":{"max_events":max_events,"limit_per_category":limit,"window_seconds":window_seconds,"chain_seconds":chain_seconds,"max_identifier_bucket":MAX_GROUP,"max_identifier_memberships":MAX_MEMBERSHIPS,"max_active_identifiers":MAX_ACTIVE_IDENTIFIERS},
            "status":"review_required" if partial else "complete","notice":NOTICE,"coverage":coverage,
            "multihost_leads":leads.rows,"chains":chains.rows,"attack_candidates":mapping.rows}
