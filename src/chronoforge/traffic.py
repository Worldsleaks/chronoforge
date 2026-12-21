"""Bounded, read-only HTTP/WAF observation intelligence for sealed cases."""
from collections import Counter, defaultdict
from datetime import datetime, timezone
from statistics import median
import ipaddress, json, re

from .investigation import case_view
from .normalize import scalar
from .udm_search import exists
from .storage import iter_events

NOTICE = ("Counts are source observations, not unique requests. Vendor actions and HTTP status "
          "are independent. Principal/source roles do not establish original client identity.")
MAX_KEYS = 20000
MAX_SCAN = 1000000
ROLES = {"principal", "principal_asset", "src_asset", "target", "target_asset", "observer",
         "intermediary", "source", "destination"}
FILTERS = {"product", "log_type", "method", "status", "action", "resource", "ip", "role", "source"}


def bounded_text(value, size=2048):
    v = scalar(value)
    return v if v and len(v) <= size else None


def action_class(value):
    tokens = value if isinstance(value, list) else (scalar(value) or "").split(",")
    values = {t.strip().upper() for t in tokens if isinstance(t, str) and t.strip()}
    if not values:
        return "unknown"
    if len(values) > 1:
        return "mixed"
    return {"ALLOW": "allow", "ACCEPT": "allow", "BLOCK": "block", "DENY": "block",
            "FAIL": "failure", "FAILED": "failure", "ERROR": "failure"}.get(next(iter(values)), "other")


def valid_status(value):
    v = scalar(value)
    return int(v) if v and re.fullmatch(r"[1-5][0-9]{2}", v) else None


def projection(row):
    """Only explicit HTTP fields, never infer method or status from messages."""
    raw = row.get("raw") or {}
    meta = raw.get("_enterprise") or {}
    method = bounded_text(meta.get("http_method") or meta.get("method"), 32)
    code = valid_status(meta.get("http_response_code") if "http_response_code" in meta else meta.get("status"))
    if not method and code is None and row.get("event_type") not in {"http_request", "udm_http_observation"}:
        return None
    prov = row["provenance"]
    roles = meta.get("ip_roles")
    if not isinstance(roles, dict):
        roles = {"source": row.get("source_ips", []), "destination": row.get("destination_ips", [])}
        if prov["adapter"] == "chronicle-udm":
            roles = {"principal": row.get("source_ips", []), "target": row.get("destination_ips", [])}
    roles = {k: list(v) for k, v in roles.items() if k in ROLES and isinstance(v, list)}
    return {"citation_id": row.get("citation_id") or "CF:" + row["event_uid"],
            "uid": row.get("observation_uid") or row.get("event_uid"), "source": prov["path"],
            "source_sha256": prov["sha256"], "adapter": prov["adapter"],
            "product": bounded_text(meta.get("product"), 512) or bounded_text(row.get("provider"),512) or prov["adapter"],
            "log_type": bounded_text(meta.get("log_type"), 512),
            "method": method.upper() if method else None, "status": code,
            "action": meta.get("action_class") or action_class(meta.get("action")),
            "resource": bounded_text(meta.get("resource")), "ip_roles": roles,
            "timestamp_utc": row.get("timestamp_precise_utc"), "time_basis": row.get("time_basis"),
            "time_semantics": row.get("time_semantics")}


def validate_filters(scope):
    scope = scope or {}
    if set(scope) - FILTERS or any(not isinstance(v, str) or not v or len(v) > 2048 for v in scope.values()):
        raise ValueError("invalid traffic filters")
    out = dict(scope)
    if "ip" in out:
        out["ip"] = str(ipaddress.ip_address(out["ip"]))
    if "role" in out and ("ip" not in out or out["role"] not in ROLES):
        raise ValueError("role requires an IP and an explicit supported role")
    if "status" in out and valid_status(out["status"]) is None:
        raise ValueError("invalid HTTP status")
    if "action" in out and out["action"] not in {"allow", "block", "failure", "mixed", "unknown", "other"}:
        raise ValueError("invalid action class")
    return out


def matches(item, scope):
    for k, v in scope.items():
        if k in {"ip", "role"}:
            continue
        if str(item.get(k)) != (v.upper() if k == "method" else v):
            return False
    if "ip" in scope:
        roles = item["ip_roles"]
        if scope.get("role"):
            return scope["ip"] in roles.get(scope["role"], [])
        return any(scope["ip"] in ips for ips in roles.values())
    return True


def rows(db):
    yield from iter_events(db)
    if exists(db):
        for (payload,) in db.execute("SELECT payload FROM udm_undated ORDER BY rowid"):
            yield json.loads(payload)


def bucket_start(stamp, seconds):
    dt = datetime.fromisoformat(stamp[:19] + "+00:00")
    delta = dt - datetime(1970, 1, 1, tzinfo=timezone.utc)
    return (delta.days * 86400 + delta.seconds) // seconds * seconds


def utc(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat().replace("+00:00", "Z")


def analyze(case, scope=None, max_scan=100000, limit=30, bucket_seconds=60):
    view = case_view(case)
    scope = validate_filters(scope)
    if (type(max_scan) is not int or not 1 <= max_scan <= MAX_SCAN or type(limit) is not int
            or not 1 <= limit <= 100 or type(bucket_seconds) is not int or bucket_seconds not in {60, 300, 900, 3600}):
        raise ValueError("traffic bounds outside policy")
    counts = {k: Counter() for k in ("product", "log_type", "method", "status", "action", "resource", "ip_roles")}
    overflow = Counter()
    seen, matched, dated, untimed, collector_time, unknown_time = 0, 0, 0, 0, 0, 0
    bins, refs, repetitions = Counter(), {}, {}
    samples = []
    total_input = view.summary.get("accepted_record_count", view.summary["event_count"])
    def count(k, value):
        c = counts[k]
        if value in c or len(c) < MAX_KEYS:
            c[value] += 1
        else:
            overflow[k] += 1
    with view.open() as db:
        for record in rows(db):
            if seen >= max_scan:
                break
            seen += 1
            item = projection(record)
            if item is None or not matches(item, scope):
                continue
            matched += 1
            if len(samples) < min(limit, 20):
                samples.append(item)
            for k in ("product", "log_type", "method", "status", "action", "resource"):
                count(k, str(item[k]) if item[k] is not None else "(missing)")
            for role, ips in item["ip_roles"].items():
                for ip in ips:
                    count("ip_roles", role + ":" + ip)
            if item["timestamp_utc"] is None:
                untimed += 1
            else:
                dated += 1
                if item["time_semantics"] not in {"source_record_time", "occurrence"}:
                    collector_time += item["time_semantics"] == "collector_time"
                    unknown_time += item["time_semantics"] != "collector_time"
                    continue
                start = bucket_start(item["timestamp_utc"], bucket_seconds)
                if start in bins or len(bins) < MAX_KEYS:
                    bins[start] += 1
                    refs.setdefault(start, item["citation_id"])
                else:
                    overflow["time_buckets"] += 1
            # Repeated signatures are coverage/context only. Do not equate requests.
            principal = item["ip_roles"].get("principal") or item["ip_roles"].get("source") or []
            if len(principal) == 1 and item["method"] and item["resource"]:
                key = (principal[0], item["method"], item["resource"])
                if key not in repetitions and len(repetitions) >= MAX_KEYS:
                    overflow["repetition_keys"] += 1
                    continue
                r = repetitions.setdefault(key, {"count": 0, "origins": set(), "citations": []})
                r["count"] += 1
                origin = (item["product"], item["log_type"], item["source_sha256"])
                if len(r["origins"]) < 16:
                    r["origins"].add(origin)
                if len(r["citations"]) < 4:
                    r["citations"].append(item["citation_id"])
    complete = seen == total_input
    # Compare only observed, consecutive prior full buckets. No zero filling gaps,
    # no first/last partial bucket, no anomaly claims for a truncated scan.
    anomalies = []
    ordered = sorted(bins)
    if complete and not overflow["time_buckets"]:
        for i in range(7, len(ordered) - 1):
            t = ordered[i]
            history = ordered[i-6:i]
            if history != [t - bucket_seconds * j for j in range(6, 0, -1)]:
                continue
            base = median(bins[x] for x in history)
            mad = median(abs(bins[x] - base) for x in history)
            threshold = max(20, base * 3, base + 6 * max(mad, 1))
            if bins[t] >= threshold:
                anomalies.append({"bucket_utc": utc(t), "count": bins[t], "baseline_median": base,
                                  "threshold": threshold, "citation": refs[t],
                                  "assessment": "volume_review_candidate"})
    repeated = []
    for key, value in repetitions.items():
        if len(value["origins"]) > 1:
            repeated.append({"ip": key[0], "method": key[1], "resource": key[2], "count": value["count"],
                             "observed_origins": len(value["origins"]), "citations": value["citations"],
                             "assessment": "shared_signature_not_deduplication"})
    repeated.sort(key=lambda x: (-x["count"], x["ip"], x["resource"]))
    return {"schema": "chronoforge.traffic/1", "case": view.info(), "scope": scope, "notice": NOTICE,
            "coverage": {"accepted_records": total_input, "scanned": seen, "scan_complete": complete,
                         "http_observations": matched, "timed": dated, "undated": untimed,
                         "collector_time": collector_time, "other_time_semantics": unknown_time,
                         "aggregation_overflow": dict(overflow)},
            "distributions": {k: [{"value": v, "count": n} for v, n in c.most_common(limit)] for k, c in counts.items()},
            "bucket_seconds": bucket_seconds, "activity": [{"bucket_utc": utc(t), "count": bins[t]} for t in ordered[:1000]],
            "activity_bucket_count": len(ordered), "volume_review_candidates": sorted(anomalies, key=lambda x: -x["count"])[:limit],
            "volume_candidate_count": len(anomalies), "repeated_cross_origin_signatures": repeated[:limit],
            "repeated_signature_count": len(repeated), "samples": samples}
