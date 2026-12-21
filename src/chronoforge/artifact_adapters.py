"""Explicit derivative adapters. No fabricated occurrence times for snapshots."""
import csv
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import re
from .adapters import strict_json, records as base_records
from .enterprise import ADAPTERS as ENTERPRISE_ADAPTERS

UTC = timezone.utc
ADAPTERS = {"artifacthog", "plaso", "journal", "mft-csv", "prefetch-csv", "chrome-history", "firefox-history", "evtx", "evtx-precise", "mft-native", "prefetch-native"} | ENTERPRISE_ADAPTERS
def epoch_micro(value, origin=1970):
    if isinstance(value, bool) or not re.fullmatch(r"-?\d{1,20}", str(value)):
        raise ValueError("adapter requires integer microseconds")
    return (datetime(origin, 1, 1, tzinfo=UTC) + timedelta(microseconds=int(value))).isoformat(timespec="microseconds").replace("+00:00","Z")

def transformed(raw, **fields):
    return {**fields, "_artifact_original":raw}

def read_json_records(path):
    return base_records(path, "json" if path.suffix.lower()==".json" else "jsonl")

def records(path, adapter, year=None, options=None):
    if adapter in ENTERPRISE_ADAPTERS:
        from .enterprise import records as enterprise_records
        yield from enterprise_records(path,adapter,options);return
    if adapter in {"mft-native","prefetch-native"}:
        from .native import mft_records,prefetch_records
        if adapter=="mft-native":yield from mft_records(path,**(options or {}))
        else:yield from prefetch_records(path)
        return
    if adapter in {"artifacthog","plaso","journal"}:
        context = {}
        for loc, row, err in read_json_records(path):
            if err:
                yield loc,None,err; continue
            try:
                if not isinstance(row,dict): raise ValueError("expected object")
                if adapter=="artifacthog":
                    if row.get("schema")!="artifacthog.ai_ready/1":
                        raise ValueError("unsupported ArtifactHog schema")
                    kind=row.get("record_kind")
                    if kind=="chunk_context":
                        context={k:row.get(k) for k in ("host","case_id","export_id","privacy")}
                        continue
                    if kind!="event":
                        yield loc,None,"ArtifactHog non-event record: "+str(kind)[:50]; continue
                    # An upstream collector endpoint timestamp is an observation, not an occurrence.
                    fields=row.get("fields")
                    if not isinstance(fields,dict): raise ValueError("invalid ArtifactHog fields")
                    ref=row.get("evidence")
                    if not isinstance(ref,dict) or not re.fullmatch(r"[a-fA-F0-9]{64}",str(ref.get("sha256",""))):
                        raise ValueError("ArtifactHog evidence reference lacks digest")
                    stamp=row.get("timestamp_utc") or row.get("observation_utc")
                    if not stamp: raise ValueError("unresolved ArtifactHog time")
                    basis=row.get("time_basis") or "unknown"
                    yield loc, transformed(row,timestamp=stamp,host=context.get("host"),user=fields.get("user") or fields.get("account") or fields.get("username"),source_ip=fields.get("source_ip"),destination_ip=fields.get("destination_ip"),process=fields.get("image") or fields.get("process_name") or fields.get("executable"),pid=fields.get("pid") or fields.get("event_pid"),parent_pid=fields.get("ppid") or fields.get("event_ppid"),provider=fields.get("provider") or fields.get("channel"),event_type=row.get("event_type"),event_code=fields.get("event_id"),file_path=fields.get("path") or fields.get("target_filename"),_upstream_reference=ref,_upstream_event_id=row.get("event_id"),_upstream_export_id=context.get("export_id"),_upstream_network_tokens=[v for v in (fields.get("source_ip"),fields.get("destination_ip"),fields.get("local_address"),fields.get("remote_address")) if isinstance(v,str) and re.fullmatch(r"ip-[a-f0-9]{20}",v)],_time_semantics="occurrence" if basis in {"source_timestamp","source_event_time","event_time","source_time","event_timestamp"} else "upstream:"+str(basis)),None
                elif adapter=="plaso":
                    stamp=row.get("timestamp")
                    stamp=epoch_micro(stamp) if isinstance(stamp,(int,float)) or (isinstance(stamp,str) and re.fullmatch(r"-?\d+",stamp)) else stamp
                    yield loc, transformed(row,timestamp=stamp,host=row.get("hostname"),user=row.get("username"),file_path=row.get("filename") or row.get("display_name"),event_type=row.get("data_type") or "plaso_event",message=row.get("message"),provider="plaso",_time_semantics=str(row.get("timestamp_desc") or "plaso_unspecified")),None
                else:
                    stamp=epoch_micro(row.get("__REALTIME_TIMESTAMP"))
                    yield loc, transformed(row,timestamp=stamp,host=row.get("_HOSTNAME"),pid=row.get("_PID"),provider=row.get("SYSLOG_IDENTIFIER") or row.get("_SYSTEMD_UNIT"),event_type="journal_entry",message=row.get("MESSAGE"),_time_semantics="journal_reception",_upstream_reference={"cursor":row.get("__CURSOR"),"boot_id":row.get("_BOOT_ID")}),None
            except (ValueError,TypeError,OverflowError) as e:
                yield loc,None,str(e)
        return
    if adapter in {"mft-csv","prefetch-csv"}:
        for loc,row,err in base_records(path,"csv"):
            if err:
                yield loc,None,err;continue
            columns={k.casefold():v for k,v in row.items()}
            if adapter=="mft-csv":
                times=[("created0x10","mft_si_created"),("lastmodified0x10","mft_si_modified"),("lastrecordchange0x10","mft_si_record_changed"),("lastaccess0x10","mft_si_accessed"),("created0x30","mft_fn_created"),("lastmodified0x30","mft_fn_modified"),("lastrecordchange0x30","mft_fn_record_changed"),("lastaccess0x30","mft_fn_accessed")]
                name=columns.get("filename"); parent=columns.get("parentpath")
                path_value=(parent.rstrip("/\\")+"\\"+name) if parent and name else name
            else:
                times=[("lastrun","prefetch_last_run")]+[(f"previousrun{i}",f"prefetch_previous_run_{i}") for i in range(8)]
                path_value=columns.get("executable") or columns.get("sourcefilename")
            emitted=False
            for key,kind in times:
                if columns.get(key):
                    emitted=True
                    yield loc+":"+key,transformed(row,timestamp=columns[key],event_type=kind,file_path=path_value,process=path_value if adapter=="prefetch-csv" else None,provider=adapter,_time_semantics="artifact_timestamp"),None
            if not emitted: yield loc,None,"no recognized artifact timestamps"
        return
    if adapter in {"chrome-history","firefox-history"}:
        # Never touch browser profile lock state or read a potentially stale DB with WAL.
        if Path(str(path)+"-wal").exists() or Path(str(path)+"-shm").exists():
            raise ValueError("copy and checkpoint browser database including its WAL before import")
        db=sqlite3.connect(path.resolve().as_uri()+"?mode=ro&immutable=1",uri=True)
        try:
            db.execute("PRAGMA query_only=ON")
            db.execute("PRAGMA trusted_schema=OFF")
            if adapter=="chrome-history":
                query="SELECT v.id,v.visit_time,u.url,u.title FROM visits v JOIN urls u ON v.url=u.id ORDER BY v.id"
                origin=1601
            else:
                query="SELECT v.id,v.visit_date,p.url,p.title FROM moz_historyvisits v JOIN moz_places p ON v.place_id=p.id ORDER BY v.id"
                origin=1970
            for ident,stamp,url,title in db.execute(query):
                try:
                    row={"visit_id":ident,"visit_time":stamp,"url":url,"title":title}
                    yield str(ident),transformed(row,timestamp=epoch_micro(stamp,origin),event_type="browser_visit",provider=adapter,message=url,_time_semantics="browser_visit_record"),None
                except (ValueError,OverflowError) as e: yield str(ident),None,str(e)
        except sqlite3.DatabaseError as e: raise ValueError("browser database: "+str(e)) from e
        finally: db.close()
        return
    if adapter in {"evtx","evtx-precise"}:
        # Separate process, explicit time/output bounds, no shell execution.
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)/"events.jsonl"
            try:
                proc=subprocess.run([sys.executable,"-m","chronoforge.evtx_worker",str(path),str(out),adapter],capture_output=True,timeout=120)
            except subprocess.TimeoutExpired as e: raise ValueError("EVTX worker timed out") from e
            if proc.returncode:
                raise ValueError("EVTX worker failed: "+proc.stderr.decode("utf-8","replace")[-350:])
            for loc,row,err in base_records(out,"jsonl"):
                if err: yield loc,None,err
                elif row.get("error"): yield str(row["locator"]),None,row["error"]
                else: yield str(row["locator"]),row["event"],None
        return
    yield from base_records(path,adapter,year)
