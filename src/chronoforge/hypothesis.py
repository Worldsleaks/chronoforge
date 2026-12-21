"""Structured, deterministic hypothesis checks for analysts and AI hosts.

No model calls, natural-language inference, executable expressions or raw
prompt content. A consistent structural predicate is not a true attack claim.
"""
from datetime import datetime,timedelta
from .investigation import case_view,validate_scope,investigate,feature,digest,bounds
from .graph import reconstruct
from .normalize import canonical_json,address,precise_timestamp
from .storage import ns_interval,query_events,payloads
from collections import Counter
import re

NOTICE="Only the specified structured predicate is checked. Consistency does not prove maliciousness, causality, intent or the whole hypothesis. Absence of evidence is not evidence of absence."
UID=re.compile(r"^[a-f0-9]{64}$")
MATCH_FIELDS={"event_type","event_code","provider","host","user","process","source_ip","destination_ip","sha256","time_semantics"}
SEQUENCE_FIELDS={"same_host","same_user","same_process","max_gap_seconds"}

def uid(value):
    if not isinstance(value,str) or not UID.fullmatch(value.removeprefix("CF:")):
        raise ValueError("invalid citation")
    return value.removeprefix("CF:")
def citation(value):return "CF:"+uid(value)
def check(name,result,detail):return {"check":name,"result":result,"detail":detail}

def _fetch(view,citations):
    ids=[uid(v) for v in citations]
    if len(set(ids))!=len(ids):raise ValueError("claim requires distinct evidence references")
    with view.open() as db:
        return [next(payloads(db.execute("SELECT payload FROM events WHERE uid=?",(v,))),None) for v in ids]

def validate_claim(case,claim,max_events=50000,scope=None):
    if not isinstance(claim,dict) or len(canonical_json(claim))>16384:raise ValueError("invalid claim")
    view=case_view(case);scope=validate_scope(scope);bounds(max_events,100)
    typ=claim.get("type");checks=[];coverage=None
    if typ=="event_fields":
        if set(claim)!={"type","citation","expected"} or not isinstance(claim["expected"],dict) or not claim["expected"] or set(claim["expected"])-MATCH_FIELDS:
            raise ValueError("invalid event_fields claim")
        citations=[citation(claim["citation"])]
        expected=claim["expected"]
        if any(not isinstance(v,str) or not v or len(v)>512 for v in expected.values()):raise ValueError("expected values must be bounded strings")
        if any(k in {"source_ip","destination_ip"} and address(v) is None for k,v in expected.items()):raise ValueError("invalid expected IP")
        row=_fetch(view,citations)[0]
        if row is None:checks.append(check("citation_exists","unknown","No matching citation in the authorized case."))
        else:
            for k,v in sorted(expected.items()):
                actual=row.get(k+"s") if k in {"source_ip","destination_ip"} else row.get(k)
                if actual is None or actual==[]:
                    checks.append(check(k,"unknown","Requested normalized field is absent."));continue
                matched=address(v) in actual if k in {"source_ip","destination_ip"} else actual==v
                checks.append(check(k,"matched" if matched else "contradicted","Recorded normalized value matches." if matched else "Recorded normalized value differs."))
    elif typ=="sequence":
        req=claim.get("requirements",{})
        if set(claim)-{"type","citations","requirements"} or not isinstance(claim.get("citations"),list) or not 2<=len(claim["citations"])<=8 or not isinstance(req,dict) or set(req)-SEQUENCE_FIELDS:
            raise ValueError("invalid sequence claim")
        if any(type(req[k]) is not bool for k in ("same_host","same_user","same_process") if k in req):raise ValueError("sequence flags must be booleans")
        gap=req.get("max_gap_seconds",900)
        if type(gap) is not int or not 1<=gap<=86400:raise ValueError("invalid max gap")
        citations=[citation(v) for v in claim["citations"]];rows=_fetch(view,citations)
        if any(r is None for r in rows):checks.append(check("citations_exist","unknown","One or more exact citations are absent."))
        else:
            events=[feature(r,Counter()) for r in rows]
            if not all(e.chronological for e in events):checks.append(check("strict_occurrence_order","unknown","One or more timestamps are not eligible occurrence/source-record anchors."))
            else:
                gaps=[ns_interval(a.ts,b.ts) for a,b in zip(events,events[1:])]
                checks.append(check("strict_occurrence_order","matched" if all(n>0 for n in gaps) else "contradicted","Strict positive recorded order required."))
                checks.append(check("bounded_gap","matched" if all(0<n<=gap*1000000000 for n in gaps) else "contradicted","Each adjacent event must be strictly later within max gap."))
            for k,values in (("same_host",[e.host_key for e in events]),("same_user",[e.user for e in events]),("same_process",[(e.host_key,e.guid_key) if e.host_key and e.guid_key else None for e in events])):
                if req.get(k):
                    state="unknown" if any(v is None for v in values) else "matched" if len(set(values))==1 else "contradicted"
                    checks.append(check(k,state,"Exact recorded scoped identifier equality; no inferred identity."))
    elif typ=="remote_access":
        if set(claim)!={"type","flow","logon","corroboration"}:raise ValueError("invalid remote_access claim")
        citations=[citation(claim[k]) for k in ("flow","logon","corroboration")]
        rows=_fetch(view,citations)
        if any(r is None for r in rows):
            checks.append(check("citations_exist","unknown","One or more exact citations are absent."))
        else:
            a,b=(feature(r,Counter()) for r in rows[:2])
            if not a.chronological or not b.chronological:
                checks.append(check("strict_occurrence_order","unknown","Ineligible time semantics."))
            elif ns_interval(a.ts,b.ts)<=0:
                checks.append(check("strict_occurrence_order","contradicted","Flow must precede remote logon."))
            else:
                d=reconstruct(view,scope,max_events=max_events,max_nodes=100,max_edges=100,limit=1000)
                c=d["coverage"];coverage={k:c[k] for k in ("matched_events","scanned_events","omitted_events","route_review")}
                found=any([r["citation_id"] for r in x["evidence"]]==citations for x in d["remote_access_candidates"])
                checks.append(check("corroborated_route","matched" if found else "unknown","Exact rule candidate found in selected scope." if found else "No exact returned route; inspect scope, ambiguity and missing address bindings."))
    else:raise ValueError("unknown claim type")
    view.assert_current()
    values={x["result"] for x in checks}
    status="inconsistent" if "contradicted" in values else "inconclusive" if "unknown" in values else "consistent_with_predicate"
    return {"schema_version":"chronoforge.claim-check/1","claim_type":typ,"status":status,"citations":citations,
        "checks":checks,"coverage":coverage,"notice":NOTICE}

def proposals(case,scope=None,max_events=50000,limit=30):
    bounds(max_events,limit);view=case_view(case);scope=validate_scope(scope)
    d=investigate(view,scope,max_events,limit)
    g=reconstruct(view,scope,max_events,100,100,limit)
    out=[]
    for r in g["remote_access_candidates"]:
        c=[x["citation_id"] for x in r["evidence"]]
        claim={"type":"remote_access","flow":c[0],"logon":c[1],"corroboration":c[2]}
        out.append({"id":digest(claim),"title":"Review corroborated remote-access candidate","claim":claim,
           "next_steps":["Review recorded remote login result and source role.","Seek independent endpoint/session telemetry and alternate benign explanations."],"assessment":"unconfirmed"})
    for r in d["chains"]:
        if len(out)>=limit:break
        # The first anchor in each stage is a bounded claim, not a check of
        # all supporting references in that stage or the attack narrative.
        c=[s["evidence"][0]["citation_id"] for s in r["steps"]]
        req={"max_gap_seconds":900}
        if r["rule_id"] in {"remote-access-sequence","process-network-sequence"}:req["same_host"]=True
        if r["rule_id"]=="process-network-sequence":req["same_process"]=True
        if r["rule_id"]=="remote-access-sequence":
            # Use these anchors only; the rule does not assert session identity.
            req["same_user"]=True
        claim={"type":"sequence","citations":c,"requirements":req}
        out.append({"id":digest(claim),"title":"Review candidate sequence: "+r["rule_id"],"claim":claim,
                    "next_steps":["Resolve the exact stage anchor citations.","Review clock semantics, omitted evidence and competing observations."],"assessment":"unconfirmed"})
    view.assert_current()
    return {"schema_version":"chronoforge.proposals/1","notice":NOTICE,"proposals":out[:limit],
       "coverage":{"investigation_status":d["status"],"matched_events":d["coverage"]["matched_events"],"scanned_events":d["coverage"]["scanned_events"],
        "route_review":g["coverage"]["route_review"],"returned_proposals":min(limit,len(out)),
        "proposal_limit":limit,"source_chain_count":d["coverage"]["chains"]["candidates"],"known_omitted_proposals":max(0,d["coverage"]["chains"]["candidates"]+g["coverage"]["route_review"]["candidate_count"]-min(limit,len(out)))}}

def related_evidence(case,anchor,before_seconds=300,after_seconds=300,limit=30):
    if (type(before_seconds) is not int or not 0<=before_seconds<=3600 or type(after_seconds) is not int or not 0<=after_seconds<=3600
        or type(limit) is not int or not 1<=limit<=50):raise ValueError("related evidence bounds violated")
    view=case_view(case);c=citation(anchor);r=_fetch(view,[c])[0]
    if r is None:return {"anchor":c,"events":[],"matched":0,"notice":"Citation not found."}
    e=feature(r,Counter())
    if not e.host or not (e.guid_key or e.user):
        return {"anchor":c,"events":[],"matched":0,"notice":"No suitable recorded same-host process/account pivot; use a separate analyst scope."}
    # Preserve the fractional nanoseconds; convert only whole seconds.
    base,frac=e.ts[:-1].split(".");dt=datetime.fromisoformat(base)
    before=(dt-timedelta(seconds=before_seconds)).isoformat(timespec="seconds")+"."+frac+"Z"
    after=(dt+timedelta(seconds=after_seconds)).isoformat(timespec="seconds")+"."+frac+"Z"
    with view.open() as db:
        if e.guid_key:
            sql="SELECT e.payload FROM entities x JOIN events e ON e.uid=x.uid WHERE x.kind='host_process_guid' AND x.value=? AND x.ts>=? AND x.ts<=? AND e.uid<>? AND e.host=? AND json_extract(e.payload,'$.process_guid')=?"
            args=[e.host_key+"|"+e.guid_key,before,after,e.uid,e.host,e.guid];reason="same exact recorded host and process identity"
        else:
            sql="SELECT payload FROM events WHERE host=? AND user=? AND ts>=? AND ts<=? AND uid<>?"
            args=[e.host,e.user,before,after,e.uid];reason="same recorded host and account"
        count=db.execute("SELECT count(*) FROM ("+sql+")",args).fetchone()[0]
        # Fixed query with bound values; never accept arbitrary SQL.
        sort="x.ts,e.uid" if e.guid_key else "ts,uid"
        rows=list(payloads(db.execute(sql+" ORDER BY "+sort+" LIMIT ?",[*args,limit])))
    refs=[{**feature(x,Counter()).reference(),"relationship":reason} for x in rows]
    return {"anchor":c,"matched":count,"omitted":count-len(refs),"events":refs,
            "notice":"Additional scoped observations only; review contradictory and benign evidence. Relationships do not establish session causality."}
