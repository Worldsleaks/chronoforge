"""Explainable grouping. Shared identifiers indicate proximity, not causality."""
from collections import defaultdict
from datetime import datetime
import hashlib

def dt(event):
    return datetime.fromisoformat(event["timestamp_utc"].replace("Z", "+00:00"))

def correlate(events, window_seconds=300):
    groups = defaultdict(list)
    for event in events:
        # Keep user names scoped to a host; IP matches are cross-host leads only.
        host = event.get("host")
        if host and event.get("user"):
            groups[("host_user", host.casefold() + "|" + event["user"])].append(event)
        if host and event.get("process_guid"):
            groups[("host_process_guid", host.casefold() + "|" + event["process_guid"].casefold())].append(event)
        for ip in set(event.get("source_ips",[])+event.get("destination_ips",[])) | ({event.get("source_ip"), event.get("destination_ip")} - {None}):
            groups[("ip", ip)].append(event)
        if event.get("sha256"):
            groups[("sha256", event["sha256"])].append(event)
    output = []
    for (kind, key), members in sorted(groups.items()):
        members.sort(key=lambda e: (e.get("timestamp_precise_utc",e["timestamp_utc"]), e["event_uid"]))
        bucket = []
        def flush():
            if len(bucket) < 2:
                return
            ids = [e["event_uid"] for e in bucket]
            cid = hashlib.sha256((kind + "\0" + key + "\0" + "\0".join(ids)).encode()).hexdigest()
            output.append({"correlation_uid": cid, "kind": kind, "value": key,
                           "start_utc": bucket[0]["timestamp_utc"], "end_utc": bucket[-1]["timestamp_utc"],
                           "event_count": len(bucket), "event_uids": ids,
                           "source_count": len({e["provenance"]["path"] for e in bucket}),
                           "assessment": "shared identifier in a fixed time window; investigative lead only"})
        for event in members:
            if bucket and (dt(event) - dt(bucket[0])).total_seconds() > window_seconds:
                flush()
                bucket = []
            bucket.append(event)
        flush()
    return sorted(output, key=lambda x: (x["start_utc"], x["correlation_uid"]))

def process_links(events):
    parents = {}
    usable = [e for e in events if e.get("host")]
    for e in usable:
        if e.get("process_guid"):
            key = (e["host"].casefold(), e["process_guid"].casefold())
            existing = parents.get(key)
            if existing is None or (e.get("timestamp_precise_utc",e["timestamp_utc"]), e["event_uid"]) < (existing["timestamp_utc"], existing["event_uid"]):
                parents[key] = e
    links = []
    for e in usable:
        parent = e.get("parent_process_guid")
        if not parent or parent.casefold() == (e.get("process_guid") or "").casefold():
            continue
        p = parents.get((e["host"].casefold(), parent.casefold()))
        if p and p["timestamp_utc"] <= e["timestamp_utc"] and p["event_uid"] != e["event_uid"]:
            links.append({"parent_event_uid": p["event_uid"], "child_event_uid": e["event_uid"],
                          "basis": "same-host parent process GUID reference; not proof of process creation"})
    return links
