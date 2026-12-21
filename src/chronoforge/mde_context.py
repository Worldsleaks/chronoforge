"""Conservative, source/device-scoped Defender timeline identity and alert pivots.

A PID + timestamp is a reported candidate, never a vendor ProcessUniqueId.
Do not infer alert linkage for rows without a source-recorded identifier.
"""
import hashlib,re
from datetime import datetime,timedelta
from .normalize import canonical_json,precise_timestamp
from .storage import ns_interval

def hash_key(values):
    return hashlib.sha256(canonical_json(values).encode()).hexdigest()

def alert_id(raw):
    # Only a single opaque token is known from the validated export.
    # Preserve other representations in raw; do not guess separators.
    if isinstance(raw,str) and re.fullmatch(r"[A-Za-z0-9._:-]{1,256}",raw):
        return raw
    return None

def enrich(event,tz_name):
    if event["provenance"]["adapter"]!="mde-timeline":return
    raw=event["raw"];m=raw["_enterprise"];original=raw["_enterprise_original"]
    scope=hash_key([event["provenance"]["path"],event["provenance"]["sha256"],m["device_id"]])
    m["device_source_scope"]=scope
    m["alert_id_exact"]=alert_id(original.get("Alert Ids"))
    def identity(pid,stamp):
        if not isinstance(pid,str) or not re.fullmatch(r"[0-9]{1,20}",pid) or not 0<int(pid)<=2**64-1 or not stamp:return None
        try:_,ts,_,digits=precise_timestamp(stamp,tz_name)
        except (ValueError,TypeError,OverflowError):return None
        # Coarse or future timestamps are not sufficiently specific.
        if digits<3 or ts>event["observed_precise_utc"]:return None
        return {"key":hash_key([scope,str(int(pid)),ts]),"pid":str(int(pid)),"creation_utc":ts}
    subject=identity(original.get("Process Id"),original.get("Process Creation Time")) if event["event_type"]=="process_start" else None
    initiator=identity(original.get("Initiating Process Id"),original.get("Initiating Process Creation Time"))
    m["process_candidate"]=subject if event["event_type"]=="process_start" else initiator
    # In a process-creation row, do not treat a later starting or identical
    # reported actor as a parent; same PID across times is also ambiguous.
    if event["event_type"]=="process_start" and (not subject or (initiator and (initiator["pid"]==subject["pid"] or initiator["creation_utc"]>subject["creation_utc"]))):
        initiator=None
    m["initiator_candidate"]=initiator

def context(case,uid,window_seconds=5,limit=50):
    from .investigation import case_view
    if not isinstance(uid,str) or not re.fullmatch(r"[a-f0-9]{64}",uid):raise ValueError("invalid event UID")
    if type(window_seconds) is not int or not 1<=window_seconds<=300 or type(limit) is not int or not 1<=limit<=100:
        raise ValueError("invalid context bounds")
    view=case_view(case)
    with view.open() as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='mde_alert_observations'").fetchone():
            raise ValueError("MDE alert context requires a new 0.9.2 case; original case remains unchanged")
        anchor=db.execute("SELECT scope,ts,alert_id FROM mde_alert_observations WHERE uid=?",(uid,)).fetchone()
        if not anchor:raise ValueError("event is not an indexed MDE alert/detection/linked record")
        scope,ts,aid=anchor
        # Fixed nanosecond UTC timestamps: preserve fractional portion while shifting seconds.
        def shift(n):
            date,frac=ts[:-1].split(".");dt=datetime.fromisoformat(date)+timedelta(seconds=n)
            return dt.isoformat(timespec="seconds")+"."+frac+"Z"
        def pack(row,relationship):
            ident,stamp,kind,a=row
            return {"event_uid":ident,"citation_id":"CF:"+ident,"timestamp_utc":stamp,"event_type":kind,
                    "alert_id":a,"relationship":relationship,"delta_ns":ns_interval(ts,stamp)}
        exact_count=0;exact=[]
        if aid:
            where="scope=? AND alert_id=? AND uid<>?"
            args=(scope,aid,uid)
            exact_count=db.execute("SELECT count(*) FROM mde_alert_observations WHERE "+where,args).fetchone()[0]
            exact=[pack(r,"explicit_same_alert_id") for r in db.execute("SELECT uid,ts,kind,alert_id FROM mde_alert_observations WHERE "+where+" ORDER BY ts,uid LIMIT ?",(*args,limit))]
        where="scope=? AND ts BETWEEN ? AND ? AND uid<>?"+(" AND (alert_id IS NULL OR alert_id<>?)" if aid else "")
        args=(scope,shift(-window_seconds),shift(window_seconds),uid,*([aid] if aid else []))
        nearby_count=db.execute("SELECT count(*) FROM mde_alert_observations WHERE "+where,args).fetchone()[0]
        # Bound both sides; no unbounded sorting in memory.
        nearby=[pack(r,"temporal_context_only") for r in db.execute("SELECT uid,ts,kind,alert_id FROM mde_alert_observations WHERE "+where+" ORDER BY ts,uid LIMIT ?",(*args,limit))]
    return {"anchor_uid":uid,"alert_id":aid,"exact":exact,"exact_count":exact_count,"nearby":nearby,"nearby_count":nearby_count,
            "window_seconds":window_seconds,"notice":"Same-source/device recorded identifier equality is explicit linkage, not proof of incident or causality. Nearby observations are context only."}
