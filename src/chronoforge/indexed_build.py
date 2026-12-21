"""Build case bundles without materializing the event population in memory."""
import csv,json,hashlib,shutil
from collections import Counter
from pathlib import Path
from importlib.resources import files
import xml.etree.ElementTree as ET
from . import __version__
from .normalize import normalize,canonical_json
from .artifact_adapters import records
from .storage import connect,SCHEMA,insert_event,derive,iter_events,payloads,ns_interval
from .mde_context import enrich
from . import udm_search
from .pipeline import sha256,dump,jsonl,spreadsheet_safe,COMPACT_OUTPUTS

OUTPUTS={"timeline.jsonl","timeline.csv","correlations.jsonl","process_links.jsonl","rejected.jsonl","summary.json","report.html","case.sqlite3"}
def bounded(rows,limit=1500,byte_limit=12*1024*1024):
    result=[];size=0
    for row in rows:
        n=len(canonical_json(row));size+=n
        if len(result)>=limit or size>byte_limit:break
        result.append(row)
    return result

def build_indexed(selected,skipped,output,case_id,tz_name,year,mapping,corrections,window,max_records,source_config,resume,upstream_metadata=None,compact=False,archive_sources=None,auto_detect=False,ioc_index=False):
    output.parent.mkdir(parents=True,exist_ok=True)
    stage=output.parent/("."+output.name+".chronoforge-work")
    if stage.is_symlink():raise ValueError("work directory is a symlink")
    if stage.exists() and not resume:raise ValueError("incomplete work directory exists; use --resume or choose a new output")
    fresh=not stage.exists()
    if fresh:stage.mkdir(mode=0o700)
    dbpath=stage/"case.sqlite3"
    if dbpath.is_symlink() or any(p.is_symlink() for p in stage.iterdir()):raise ValueError("work directory contains a symlink")
    archive_sources=archive_sources or {}
    # Include source file digests and settings in the resume contract.
    inventory=[{"path":label,"sha256":sha256(p),"size_bytes":p.stat().st_size,"adapter":adapter,**({"archive":archive_sources[label][1]} if label in archive_sources else {})} for p,label,adapter in selected]
    contract={"version":__version__,"case_id":case_id,"inventory":inventory,"timezone":tz_name,"year":year,"mapping":mapping,"corrections":corrections,"window":window,"max_records":max_records,"source_config":source_config,"skipped":skipped,"upstream_metadata":upstream_metadata,"compact":bool(compact),"auto_detect":auto_detect,"ioc_index":bool(ioc_index)}
    db=connect(dbpath)
    published=False
    try:
        if fresh:
            db.executescript(SCHEMA+udm_search.SCHEMA)
            with db:db.execute("INSERT INTO meta VALUES('contract',?)",(canonical_json(contract),))
        else:
            previous=db.execute("SELECT value FROM meta WHERE key='contract'").fetchone()
            if not previous or previous[0]!=canonical_json(contract):raise ValueError("resume contract differs: inputs or settings changed")
        count=db.execute("SELECT coalesce(sum(record_count),0) FROM sources").fetchone()[0]
        for (path,label,adapter),source in zip(selected,inventory):
            if db.execute("SELECT 1 FROM sources WHERE path=?",(label,)).fetchone():
                continue
            config=source_config.get(label,{})
            source={**source,"accepted":0,"timed":0,"undated":0,"rejected":0,"status":"complete"}
            start_count=count
            with db:
                def reject(locator,scope,reason):
                    source["rejected"]+=1
                    db.execute("INSERT INTO rejects(payload) VALUES(?)",(canonical_json({"path":label,"sha256":source["sha256"],"locator":locator,"scope":scope,"reason":str(reason)[:500]}),))
                try:
                    for locator,record,error in records(path,adapter,config.get("syslog_year",year),config.get("adapter_options")):
                        count+=1
                        if count>max_records:raise RuntimeError(f"record limit {max_records} exceeded")
                        try:
                            if error:raise ValueError(error)
                            if udm_search.is_undated(record,adapter):
                                udm_search.insert(db,udm_search.undated(record,source,locator));source["undated"]+=1
                            else:
                                e=normalize(record,source,locator,config.get("timezone",tz_name),{**mapping,**config.get("mapping",{})},config.get("clock_offset",corrections.get(label,0)))
                                enrich(e,config.get("timezone",tz_name));insert_event(db,e);source["timed"]+=1
                            source["accepted"]+=1
                        except (ValueError,TypeError,OverflowError) as exc:reject(locator,"record",exc)
                except (ValueError,UnicodeError,OSError,csv.Error,ET.ParseError) as exc:
                    source["status"]="incomplete";reject(None,"file",exc)
                if sha256(path)!=source["sha256"] or path.stat().st_size!=source["size_bytes"]:raise RuntimeError("input changed during acquisition: "+label)
                db.execute("INSERT INTO sources VALUES(?,?,?)",(label,canonical_json(source),count-start_count))
        # Verify even sources skipped through a resume before finalizing.
        for (path,label,_),info in zip(selected,inventory):
            if sha256(path)!=info["sha256"]:raise RuntimeError("input changed: "+label)
        checked=set()
        for archive,info in archive_sources.values():
            if archive in checked:continue
            checked.add(archive)
            if archive.is_symlink() or archive.stat().st_size!=info["size_bytes"] or sha256(archive)!=info["sha256"]:
                raise RuntimeError("archive changed during acquisition")
        derivation=derive(db,window)
        hunt_index=None
        if ioc_index:
            from .ioc_index import build_index
            hunt_index=build_index(db)
        db.execute("PRAGMA optimize")
        sources=list(payloads(db.execute("SELECT payload FROM sources ORDER BY path")))
        def n(table):return db.execute("SELECT count(*) FROM "+table).fetchone()[0]
        def distribution(column):
            return dict(db.execute(f"SELECT {column},count(*) n FROM events WHERE {column} IS NOT NULL GROUP BY {column} ORDER BY n DESC,{column} LIMIT 100"))
        count_events=n("events");undated_stats=udm_search.stats(db)
        first,last=db.execute("SELECT min(ts),max(ts) FROM events").fetchone()
        basis=Counter();semantics=Counter();bins=[0]*36
        span=max(1,ns_interval(first,last)+1) if first else 1
        for (payload,) in db.execute("SELECT payload FROM events"):
            e=json.loads(payload);basis[e["time_basis"]]+=1;semantics[e["time_semantics"]]+=1
            i=min(35,max(0,ns_interval(first,e["timestamp_precise_utc"])*36//span));bins[i]+=1
        summary={"schema_version":"1.1","case_id":case_id,"tool_version":__version__,"status":"review_required" if n("rejects") or skipped or undated_stats["count"] else "complete",
                 "event_count":count_events,"undated_observation_count":undated_stats["count"],"accepted_record_count":count_events+undated_stats["count"],"undated_summary":undated_stats,"rejection_count":n("rejects"),"skipped_count":len(skipped),"source_count":len(sources),
                 "correlation_count":n("groups"),"process_link_count":n("links"),"derivation":derivation,"layout":"compact-indexed" if compact else "full","first_utc":first,"last_utc":last,
                 "activity_bins":bins,"hosts":distribution("host"),"event_types":distribution("kind"),"distribution_limit":100,"time_basis":dict(basis),"time_semantics":dict(semantics),
                 "sources":sources,"skipped":skipped,"settings":{"timezone":tz_name,"syslog_year":year,"field_mapping":mapping,"clock_corrections_seconds":corrections,"source_config":source_config,"window_seconds":window,"auto_detect":auto_detect},
                 "upstream_derivative":upstream_metadata,"interpretation":"Correlations are investigative leads, not proof of causation or compromise."}
        if hunt_index is not None:
            if hunt_index["accepted_records"]!=summary["accepted_record_count"]:raise RuntimeError("IOC index coverage mismatch")
            summary["hunt_index"]=hunt_index
        if not compact:jsonl(stage/"timeline.jsonl",iter_events(db))
        for filename,table,order in [("correlations.jsonl","groups","ts,uid"),("process_links.jsonl","links","uid"),("rejected.jsonl","rejects","id")]:
            jsonl(stage/filename,payloads(db.execute(f"SELECT payload FROM {table} ORDER BY {order}")))
        if not compact:
            columns=["event_uid","timestamp_utc","timestamp_precise_utc","observed_utc","observed_precise_utc","timestamp_original","time_basis","time_semantics","clock_correction_seconds","host","user","event_type","event_code","provider","source_ip","destination_ip","source_ips","destination_ips","process","pid","parent_pid","process_guid","parent_process_guid","command_line","file_path","sha256","message","source_path","source_sha256","source_locator"]
            with (stage/"timeline.csv").open("w",encoding="utf-8",newline="") as f:
                writer=csv.DictWriter(f,fieldnames=columns);writer.writeheader()
                for e in iter_events(db):
                    flat={key:e.get(key) for key in columns}
                    flat.update(source_path=e["provenance"]["path"],source_sha256=e["provenance"]["sha256"],source_locator=e["provenance"]["locator"])
                    writer.writerow({k:spreadsheet_safe(canonical_json(v) if isinstance(v,list) else v) for k,v in flat.items()})
        preview={"summary":summary,"events":bounded(iter_events(db)),"undated":bounded(payloads(db.execute("SELECT payload FROM udm_undated ORDER BY rowid")),limit=500,byte_limit=3*1024*1024),"correlations":bounded(payloads(db.execute("SELECT payload FROM groups ORDER BY ts,uid"))),"process_links":bounded(payloads(db.execute("SELECT payload FROM links ORDER BY uid"))),"rejected":bounded(payloads(db.execute("SELECT payload FROM rejects ORDER BY id")))}
        summary["preview"]={k:len(preview[k]) for k in ("events","undated","correlations","process_links","rejected")}
        dump(stage/"summary.json",summary)
        payload=canonical_json(preview).replace("<","\\u003c").replace(">","\\u003e").replace("&","\\u0026")
        template=files("chronoforge").joinpath("viewer.html").read_text(encoding="utf-8")
        (stage/"report.html").write_text(template.replace("/*__CASE_JSON__*/",payload),encoding="utf-8")
        db.close();db=None
        manifest={"schema_version":"1.1","case_id":case_id,"tool_version":__version__,"algorithm":"SHA-256","inputs":sources,"layout":"compact-indexed" if compact else "full",
                  "outputs":{name:{"sha256":sha256(stage/name),"size_bytes":(stage/name).stat().st_size} for name in sorted(COMPACT_OUTPUTS if compact else OUTPUTS)}}
        dump(stage/"manifest.json",manifest)
        if output.exists() or output.is_symlink():raise ValueError("output appeared during build")
        stage.rename(output);published=True
        return summary
    finally:
        if db is not None:db.close()
        # Incomplete work remains for explicit --resume; never mistaken for a sealed case.
