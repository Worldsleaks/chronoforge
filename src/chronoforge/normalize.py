"""Explicit time interpretation and a versioned, provenance-rich event schema."""
from datetime import datetime, timezone
from zoneinfo import ZoneInfo
import hashlib
import ipaddress
import json
import re

UTC = timezone.utc

ALIASES = {
    "timestamp": ("timestamp", "time", "datetime", "@timestamp", "event_time", "TimeCreated", "UtcTime", "TimeGenerated", "metadata.event_timestamp", "timestamp_utc"),
    "host": ("host", "hostname", "computer", "ComputerName", "device_name", "principal.hostname", "DeviceName", "computer_name"),
    "user": ("user", "username", "TargetUserName", "SubjectUserName", "AccountName", "principal.user.userid", "User", "account"),
    "source_ip": ("source_ip", "src_ip", "SourceIp", "IpAddress", "RemoteIP", "principal.ip"),
    "destination_ip": ("destination_ip", "dst_ip", "DestinationIp", "target.ip"),
    "process": ("process", "image", "Image", "NewProcessName", "FileName", "process_name", "principal.process.file.full_path", "process_name", "executable"),
    "pid": ("pid", "ProcessId", "NewProcessId", "process_id"),
    "parent_pid": ("parent_pid", "ParentProcessId", "CreatorProcessId", "ppid"),
    "process_guid": ("process_guid", "ProcessGuid"),
    "parent_process_guid": ("parent_process_guid", "ParentProcessGuid"),
    "command_line": ("command_line", "CommandLine", "ProcessCommandLine"),
    "event_type": ("event_type", "type", "ActionType", "event", "metadata.event_type"),
    "event_code": ("event_code", "EventID", "event_id", "EventId"),
    "provider": ("provider", "Provider", "source", "Channel", "log_name"),
    "message": ("message", "Message", "description", "summary", "rendered_message"),
    "file_path": ("file_path", "TargetFilename", "FullPath", "path"),
    "sha256": ("sha256", "SHA256"),
}

def canonical_json(obj):
    return json.dumps(obj, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False)

def parse_timestamp(value, tz_name=None):
    """Only offset-aware ISO 8601 or a caller-declared timezone; numeric epochs are deliberately not inferred."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError("timestamp must be a non-empty ISO-8601 string")
    value = value.strip()
    match = re.fullmatch(r"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})(?:[.,](\d+))?(Z|[+-]\d{2}:?\d{2})?", value)
    if not match:
        raise ValueError("unsupported timestamp; use ISO-8601 with seconds")
    base, fraction, offset = match.groups()
    if fraction and len(fraction) > 6 and any(c != "0" for c in fraction[6:]):
        raise ValueError("fractional seconds exceed microsecond precision")
    if fraction:
        base += "." + fraction[:6].ljust(6, "0")
    if offset == "Z":
        offset = "+00:00"
    elif offset and len(offset) == 5:
        offset = offset[:3] + ":" + offset[3:]
    try:
        dt = datetime.fromisoformat(base + (offset or ""))
    except ValueError as exc:
        raise ValueError("invalid ISO-8601 date or time") from exc
    if dt.tzinfo is None:
        if not tz_name:
            raise ValueError("naive timestamp requires --timezone")
        zone = ZoneInfo(tz_name)
        candidates = set()
        for fold in (0, 1):
            localized = dt.replace(tzinfo=zone, fold=fold)
            candidate = localized.astimezone(UTC)
            if candidate.astimezone(zone).replace(tzinfo=None) == dt:
                candidates.add(candidate)
        if len(candidates) != 1:
            raise ValueError("ambiguous or nonexistent local timestamp; supply explicit UTC offset")
        dt = candidates.pop()
        basis = "assumed:" + tz_name
    else:
        basis = "explicit-offset"
    return dt.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z"), basis

def lookup(record, names):
    def matching(obj,key):
        matches=[v for k,v in obj.items() if str(k).casefold()==key.casefold()]
        if len(matches)>1 and any(v!=matches[0] for v in matches[1:]):
            raise ValueError("ambiguous case-insensitive field: "+key[:100])
        return matches[0] if matches else None
    lower = {str(k).casefold() for k in record}
    for key in names:
        if key.casefold() in lower:
            val = matching(record,key)
        else:
            val = record
            for part in key.split("."):
                if not isinstance(val, dict):
                    val = None
                    break
                val = matching(val,part)
        if val is not None and val != "":
            return val
    return None

def scalar(value):
    if isinstance(value, list):
        # Do not silently select one element of multi-valued fields.
        return None
    if isinstance(value, (str, int, float)) and not isinstance(value, bool):
        return str(value).strip() or None
    return None

def address(value):
    value = scalar(value)
    try:
        return str(ipaddress.ip_address(value)) if value else None
    except ValueError:
        return None

def precise_timestamp(value, tz_name=None):
    """Preserve up to nine fractional digits while keeping legacy microsecond field."""
    if not isinstance(value, str):
        raise ValueError("timestamp must be ISO-8601")
    match = re.fullmatch(r"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})(?:[.,](\d+))?(Z|[+-]\d{2}:?\d{2})?", value.strip())
    if not match:
        raise ValueError("unsupported timestamp; use ISO-8601 with seconds")
    base, fraction, offset = match.groups()
    fraction = fraction or ""
    if len(fraction)>9 and any(c!="0" for c in fraction[9:]):
        raise ValueError("fractional seconds exceed nanosecond precision")
    digits=fraction[:9].ljust(9,"0")
    micro,basis=parse_timestamp(base+"."+digits[:6]+(offset or ""),tz_name)
    return micro,micro[:-1]+digits[6:]+"Z",basis,len(fraction[:9])

def addresses(value):
    values=value if isinstance(value,list) else [value]
    return sorted({ip for item in values if (ip:=address(item))})

def normalize(record, source, locator, tz_name=None, mapping=None, clock_offset=0):
    if not isinstance(record, dict):
        raise ValueError("record must be an object")
    mapping = mapping or {}
    fields = {key: lookup(record, (mapping[key],) if key in mapping else aliases)
              for key, aliases in ALIASES.items()}
    observed, precise, basis, precision = precise_timestamp(fields["timestamp"], tz_name)
    observed_precise = precise
    timestamp = observed
    if clock_offset:
        from datetime import timedelta
        timestamp = (datetime.fromisoformat(observed.replace("Z", "+00:00")) + timedelta(seconds=clock_offset)).isoformat(timespec="microseconds").replace("+00:00", "Z")
        precise = timestamp[:-1]+observed_precise[-4:-1]+"Z"
    fields.pop("timestamp")
    normalized = {key: scalar(value) for key, value in fields.items()}
    for key in ("source_ip", "destination_ip"):
        valid = addresses(fields[key])
        normalized[key + "s"] = valid
        normalized[key] = valid[0] if len(valid)==1 else None
    if normalized["sha256"] and not re.fullmatch(r"[a-fA-F0-9]{64}", normalized["sha256"]):
        normalized["sha256"] = None
    if normalized["sha256"]:
        normalized["sha256"] = normalized["sha256"].lower()
    for key in ("pid", "parent_pid"):
        if normalized[key]:
            try:
                raw = normalized[key]
                number = int(raw, 16 if raw.lower().startswith("0x") else 10)
                normalized[key] = str(number) if number >= 0 else None
            except ValueError:
                normalized[key] = None
    identity = {"path": source["path"], "sha256": source["sha256"], "locator": locator}
    event_id = hashlib.sha256(canonical_json(identity).encode()).hexdigest()
    return {
        "schema_version": "1.1",
        "event_uid": event_id,
        "timestamp_utc": timestamp,
        "observed_utc": observed,
        "timestamp_precise_utc": precise,
        "observed_precise_utc": observed_precise,
        "fractional_digits": precision,
        "time_semantics": scalar(record.get("_time_semantics")) or "source_record_time",
        "upstream_reference": record.get("_upstream_reference") if isinstance(record.get("_upstream_reference"),dict) else None,
        "upstream_event_id": scalar(record.get("_upstream_event_id")),
        "upstream_export_id": scalar(record.get("_upstream_export_id")),
        "upstream_network_tokens": sorted({v for v in record.get("_upstream_network_tokens",[]) if isinstance(v,str) and re.fullmatch(r"ip-[a-f0-9]{20}",v)}) if source["adapter"]=="artifacthog" and isinstance(record.get("_upstream_network_tokens"),list) else [],
        "timestamp_original": fields_timestamp(record, mapping),
        "time_basis": basis,
        "clock_correction_seconds": clock_offset,
        **normalized,
        "provenance": {**identity, "adapter": source["adapter"]},
        "raw": record,
    }

def fields_timestamp(record, mapping):
    return lookup(record, (mapping["timestamp"],) if "timestamp" in mapping else ALIASES["timestamp"])
