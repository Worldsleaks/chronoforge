"""Case-to-case comparison: exact provenance IDs and normalized observations."""
from collections import Counter,defaultdict
from .investigation import case_view,validate_scope,bounds,digest,NOTICE
from .storage import filters,payloads

# No raw source data is output. The fingerprint includes the selected fields,
# but deliberately ignores raw, parser metadata, locator and case-specific
# provenance. Upstream pseudonyms are included with their export namespace.
# It is not a cryptographic source identity.
FIELDS=("timestamp_precise_utc","observed_precise_utc","time_semantics","time_basis",
        "clock_correction_seconds","host","user","event_type","event_code","provider",
        "source_ips","destination_ips","process","pid","parent_pid","process_guid",
        "parent_process_guid","command_line","file_path","sha256","message",
        "upstream_export_id","upstream_network_tokens")

def _label(v):
    return v if len(v)<=512 else "[oversized:"+digest(v)+"]"

def _read(case,scope,cap):
    counts=Counter();examples=defaultdict(list);uids=set();by_host=Counter();by_kind=Counter()
    where,args=filters(scope)
    with case.open() as db:
        total=db.execute("SELECT count(*) FROM events"+where,args).fetchone()[0]
        for row in payloads(db.execute("SELECT payload FROM events"+where+" ORDER BY ts,uid LIMIT ?",[*args,cap])):
            fp=digest({k:row.get(k) for k in FIELDS})
            counts[fp]+=1;uids.add(row["event_uid"])
            by_host[_label(row.get("host") or "(unrecorded)")]+=1
            by_kind[_label(row.get("event_type") or row.get("event_code") or "(unclassified)")]+=1
            if len(examples[fp])<3:
                examples[fp].append({"citation_id":"CF:"+row["event_uid"],"event_uid":row["event_uid"],
                     "timestamp_utc":row["timestamp_precise_utc"],"host":(row.get("host") or "")[:512] or None,
                     "event_type":(row.get("event_type") or row.get("event_code") or "")[:512] or None})
    return counts,examples,uids,by_host,by_kind,total

def compare(left,right,scope=None,max_events=50000,limit=200):
    bounds(max_events,limit);scope=validate_scope(scope)
    left,right=case_view(left),case_view(right)
    lc,le,lu,lh,lk,lt=_read(left,scope,max_events)
    rc,re,ru,rh,rk,rt=_read(right,scope,max_events)
    common=lc&rc;removed=lc-rc;added=rc-lc
    def rows(delta,examples):
        return [{"fingerprint":key,"count_difference":delta[key],"sample_evidence":examples[key]}
                for key in sorted(delta)[:limit]]
    def delta_counts(a,b):
        # bounded, explicitly capped aggregate presentation
        keys=sorted(set(a)|set(b),key=lambda k:(-abs(b[k]-a[k]),k))
        return {"rows":[{"value":k,"left":a[k],"right":b[k],"delta":b[k]-a[k]} for k in keys[:limit]],
                "total_values":len(keys),"omitted_values":max(0,len(keys)-limit)}
    left.assert_current();right.assert_current()
    partial=(lt>len(lu) or rt>len(ru) or len(removed)>limit or len(added)>limit or
             left.summary["status"]!="complete" or right.summary["status"]!="complete")
    hosts=delta_counts(lh,rh);kinds=delta_counts(lk,rk)
    partial=partial or hosts["omitted_values"] or kinds["omitted_values"]
    return {"schema_version":"chronoforge.comparison/1","left":left.info(),"right":right.info(),
        "status":"review_required" if partial else "complete",
        "notice":NOTICE+" Differences are between selected case records, not changes in the real environment.",
        "fingerprint_fields":list(FIELDS),
        "coverage":{"scope":scope,"max_events_per_case":max_events,"limit_per_category":limit,
          "left_matched":lt,"right_matched":rt,"left_scanned":len(lu),"right_scanned":len(ru),
          "left_omitted_events":lt-len(lu),"right_omitted_events":rt-len(ru),
          "left_only_fingerprints":len(removed),"right_only_fingerprints":len(added),
          "left_omitted_fingerprints":max(0,len(removed)-limit),"right_omitted_fingerprints":max(0,len(added)-limit)},
        "counts":{"shared_exact_event_uids":len(lu&ru),"left_only_exact_uids":len(lu-ru),"right_only_exact_uids":len(ru-lu),
                  "shared_normalized_observations":sum(common.values()),"left_only_observations":sum(removed.values()),
                  "right_only_observations":sum(added.values())},
        "host_distribution":hosts,"event_type_distribution":kinds,
        "left_only":rows(removed,le),"right_only":rows(added,re)}
