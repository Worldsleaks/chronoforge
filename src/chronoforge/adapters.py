"""Read-only input adapters; invalid rows are reported, not silently discarded."""
import csv
import json
import re
from datetime import datetime
import xml.etree.ElementTree as ET
from pathlib import Path

FORMATS = {".jsonl": "jsonl", ".ndjson": "jsonl", ".json": "json", ".csv": "csv", ".xml": "windows-xml", ".log": "ssh", ".txt": "ssh"}
MAX_XML_BYTES = 32 * 1024 * 1024
MAX_LINE = 4 * 1024 * 1024

def strict_json(value):
    def pairs(items):
        result = {}
        for k, v in items:
            if k in result:
                raise ValueError("duplicate JSON key")
            result[k] = v
        return result
    def constant(_):
        raise ValueError("non-finite JSON number")
    try:
        obj=json.loads(value, object_pairs_hook=pairs, parse_constant=constant)
        stack=[iter((obj,))]
        while stack:
            try:item=next(stack[-1])
            except StopIteration:
                stack.pop();continue
            if isinstance(item,(dict,list)):
                if len(stack)>128:raise ValueError("JSON nesting exceeds 128 containers")
                stack.append(iter(item.values() if isinstance(item,dict) else item))
        return obj
    except RecursionError as exc:
        raise ValueError("JSON nesting exceeds parser limit") from exc

def records(path, adapter, year=None):
    if adapter == "jsonl":
        with path.open(encoding="utf-8-sig") as f:
            for n, line in enumerate(f, 1):
                if not line.strip():
                    continue
                try:
                    if len(line) > MAX_LINE:
                        raise ValueError("record exceeds size limit")
                    yield str(n), strict_json(line), None
                except ValueError as e:
                    yield str(n), None, str(e)
    elif adapter == "json":
        if path.stat().st_size > MAX_XML_BYTES:
            raise ValueError("JSON file exceeds 32 MiB; convert to JSONL")
        obj = strict_json(path.read_text(encoding="utf-8-sig"))
        rows = obj if isinstance(obj, list) else [obj]
        for n, row in enumerate(rows, 1):
            yield str(n), row, None
    elif adapter == "csv":
        # Defender timeline exports can contain long script/JSON fields. Keep
        # a finite parser limit rather than silently truncating evidence.
        previous_limit = csv.field_size_limit(MAX_LINE)
        try:
            with path.open(encoding="utf-8-sig", newline="") as f:
                reader = csv.DictReader(f, strict=True)
                if not reader.fieldnames or len(set(reader.fieldnames)) != len(reader.fieldnames):
                    raise ValueError("CSV requires unique column names")
                for n, row in enumerate(reader, 1):
                    locator = f"record:{n};ending_line:{reader.line_num}"
                    if None in row or any(v is None for v in row.values()):
                        yield locator, None, "CSV row does not match header width"
                    elif sum(len(v) for v in row.values()) > MAX_LINE:
                        yield locator, None, "CSV record exceeds size limit"
                    else:
                        yield locator, row, None
        finally:
            csv.field_size_limit(previous_limit)
    elif adapter == "windows-xml":
        if path.stat().st_size > MAX_XML_BYTES:
            raise ValueError("XML exceeds 32 MiB; split the export")
        data = path.read_bytes()
        encoding = "utf-16" if data.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
        xml = data.decode(encoding)
        if "<!DOCTYPE" in xml.upper() or "<!ENTITY" in xml.upper():
            raise ValueError("XML DTD/entities are not supported")
        root = ET.fromstring(xml)
        nodes = [root] if local(root.tag) == "Event" else [el for el in root if local(el.tag) == "Event"]
        if not nodes:
            raise ValueError("no Windows Event records found")
        for i, el in enumerate(nodes, 1):
            yield str(i), windows_event(el), None
    elif adapter == "ssh":
        with path.open(encoding="utf-8-sig") as f:
            for n, line in enumerate(f, 1):
                if not line.strip():
                    continue
                try:
                    yield str(n), ssh_line(line.rstrip("\r\n"), year), None
                except ValueError as exc:
                    yield str(n), None, str(exc)
    else:
        raise ValueError(f"unsupported adapter: {adapter}")

def windows_event(el):
    row = {}
    system = child(el, "System")
    if system is not None:
        for key in ("EventID", "Computer", "Channel", "EventRecordID"):
            item = child(system, key)
            if item is not None:
                row[key] = item.text
        stamp = child(system, "TimeCreated")
        if stamp is not None:
            row["TimeCreated"] = stamp.attrib.get("SystemTime", "")
        provider = child(system, "Provider")
        if provider is not None:
            row["Provider"] = provider.attrib.get("Name")
    event_data = child(el, "EventData")
    if event_data is not None:
        row["EventData"] = []
        for item in event_data:
            if local(item.tag) == "Data":
                key = item.attrib.get("Name")
                row["EventData"].append({"name": key, "value": item.text})
                if key and key not in row:
                    row[key] = item.text
    row["_event_xml"] = ET.tostring(el, encoding="unicode")
    return row

def local(tag):
    return tag.rsplit("}", 1)[-1]

def child(el, name):
    return next((x for x in el if local(x.tag) == name), None)

def ssh_line(line, year):
    match = re.match(r"^(\d{4}-\d\d-\d\dT\S+)\s+(\S+)\s+([^:]+):\s*(.*)$", line)
    if match:
        ts, host, provider, msg = match.groups()
    else:
        match = re.match(r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d\d:\d\d:\d\d)\s+(\S+)\s+([^:]+):\s*(.*)$", line)
        if not match:
            raise ValueError("unsupported syslog line")
        if year is None:
            raise ValueError("yearless syslog needs --syslog-year")
        month, day, hms, host, provider, msg = match.groups()
        months = {m: i for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}
        if month not in months:
            raise ValueError("unknown syslog month")
        ts = datetime.fromisoformat(f"{year:04d}-{months[month]:02d}-{int(day):02d}T{hms}").isoformat()
    result = {"timestamp": ts, "hostname": host, "provider": provider,
              "message": msg, "event_type": "syslog", "_original_line": line}
    pid = re.search(r"\[(\d+)\]", provider)
    if pid:
        result["pid"] = pid.group(1)
    auth = re.search(r"\b(Accepted|Failed) \S+ for (?:invalid user )?(\S+) from (\S+)", msg)
    if provider.startswith("sshd") and auth:
        result.update(event_type="ssh_auth_success" if auth[1] == "Accepted" else "ssh_auth_failure",
                      user=auth[2], source_ip=auth[3])
    return result
