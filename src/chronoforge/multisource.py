"""Conservative cross-origin observations; never assert request identity or causation."""
from collections import Counter, OrderedDict, deque
from .investigation import case_view, validate_scope
from .storage import iter_events, ns_interval, filters
from .traffic import projection, bounded_text
from .normalize import scalar

MAX_KEYS = 10000
MAX_PER_KEY = 24
MAX_EVENTS = 100000
NOTICE = ("Candidate associations between recorded values, not verified request chains, "
          "identity equivalence, compromise, or causal order. Repeated observations remain distinct.")


def validate_policy(policy, paths):
    if not isinstance(policy, dict) or set(policy) - set(paths):
        raise ValueError("correlation policy must use exact case logical source paths")
    allowed = {"request_namespace", "request_id_field", "asset_namespace", "identity_namespace", "layer"}
    for path, config in policy.items():
        if not isinstance(config, dict) or set(config) - allowed:
            raise ValueError("unknown correlation policy field")
        if any(not isinstance(v, str) or not v.strip() or len(v) > 256 for v in config.values()):
            raise ValueError("invalid bounded correlation policy value")
        if bool(config.get("request_namespace")) != bool(config.get("request_id_field")):
            raise ValueError("request identifier requires explicit field and shared namespace")
    return policy


def project(row, policy):
    p = row["provenance"]
    raw = row.get("raw") or {}
    meta = raw.get("_enterprise") or {}
    config = policy.get(p["path"], {})
    traffic = projection(row)
    product = bounded_text(meta.get("product"), 512) or bounded_text(row.get("provider"),512) or p["adapter"]
    log_type = bounded_text(meta.get("log_type"), 512)
    origin = (p["path"], product, log_type, config.get("layer"))
    projected = {"citation": "CF:" + row["event_uid"], "timestamp_utc": row["timestamp_precise_utc"],
                 "time_basis": row.get("time_basis"), "source": p["path"], "sha256": p["sha256"],
                 "adapter": p["adapter"], "product": product, "log_type": log_type,
                 "layer": config.get("layer"), "host": bounded_text(row.get("host"), 512),
                 "user": bounded_text(row.get("user"), 512), "origin": origin}
    keys = []
    # Exact singleton directed endpoint values only, no NAT guesses or multi-IP cross product.
    src, dst = row.get("source_ips", []), row.get("destination_ips", [])
    network_kind = row.get("event_type") in {"network_connection", "network_connection_failed", "network_observation",
                                            "firewall_flow", "cef_event", "arcsight_observation"}
    if (traffic or network_kind) and len(src) == len(dst) == 1:
        keys.append(("endpoint_pair", src[0], dst[0]))
        projected["recorded_endpoints"] = [src[0], dst[0]]
        if traffic and traffic["method"] and traffic["resource"]:
            keys.append(("http_signature", src[0], dst[0], traffic["method"], traffic["resource"]))
    if traffic:
        projected.update(method=traffic["method"], resource=traffic["resource"], status=traffic["status"], action=traffic["action"])
    # Only an explicitly configured exact original field participates. No vendor
    # ingestion IDs, UDM record IDs or session IDs are automatically promoted.
    if config.get("request_id_field"):
        original = raw.get("_enterprise_original", raw)
        value = original.get(config["request_id_field"]) if isinstance(original, dict) else None
        if isinstance(value, str) and value and len(value) <= 512 and value == value.strip():
            keys.append(("request_identifier", config["request_namespace"], value))
    if config.get("asset_namespace") and projected["host"]:
        keys.append(("scoped_asset", config["asset_namespace"], projected["host"]))
    if config.get("identity_namespace") and projected["user"]:
        keys.append(("scoped_account", config["identity_namespace"], projected["user"]))
    return projected, keys


def distinct(a, b):
    # Identically copied exports may have different paths, but not independent evidence.
    if a["origin"] == b["origin"]:
        return False
    if a["sha256"] == b["sha256"]:
        return (a["source"] == b["source"] and
                (a["product"], a["log_type"]) != (b["product"], b["log_type"]))
    return True


def correlate(case, scope=None, policy=None, max_events=50000, window_seconds=30, limit=100):
    view = case_view(case)
    scope = validate_scope(scope)
    if (type(max_events) is not int or not 1 <= max_events <= MAX_EVENTS or
            type(window_seconds) is not int or not 1 <= window_seconds <= 3600 or
            type(limit) is not int or not 1 <= limit <= 200):
        raise ValueError("multisource bounds outside policy")
    if policy is None:
        policy = {k: v["correlation"] for k, v in view.summary.get("settings", {}).get("source_config", {}).items()
                  if "correlation" in v}
    policy = validate_policy(policy, [s["path"] for s in view.manifest["inputs"]])
    active = OrderedDict()
    counts = Counter()
    retained = []
    total_paired = 0
    worst_index = None
    scanned = usable = 0
    limit_ns = window_seconds * 1_000_000_000
    ranking = {"shared_request_id_and_http_signature": 4, "shared_request_identifier": 3,
               "shared_http_signature": 2, "shared_endpoint_pair": 1, "scoped_identity_or_asset": 0}
    with view.open() as db:
        where, values = filters(scope)
        available = db.execute("SELECT count(*) FROM events" + where, values).fetchone()[0]
        for row in iter_events(db, scope):
            if scanned >= max_events:
                break
            scanned += 1
            if row.get("time_semantics") not in {"source_record_time", "occurrence"}:
                counts["excluded_non_occurrence_time"] += 1
                continue
            current, keys = project(row, policy)
            if not keys:
                counts["no_supported_join_keys"] += 1
                continue
            usable += 1
            now = current["timestamp_utc"]
            matches = {}
            for key in keys:
                if key not in active:
                    if len(active) >= MAX_KEYS:
                        active.popitem(last=False)
                        counts["key_evictions"] += 1
                    active[key] = deque()
                bucket = active[key]
                active.move_to_end(key)
                while bucket and ns_interval(bucket[0]["timestamp_utc"], now) > limit_ns:
                    bucket.popleft()
                peers = [p for p in bucket if distinct(p, current)]
                for prior in peers:
                    m = matches.setdefault(prior["citation"], {"prior": prior, "basis": [], "ambiguous": False})
                    m["basis"].append(key[0])
                    m["ambiguous"] |= len(peers) > 1
                if len(bucket) >= MAX_PER_KEY:
                    bucket.popleft()
                    counts["active_membership_evictions"] += 1
                bucket.append(current)
            for match in matches.values():
                prior = match["prior"]
                basis = sorted(set(match["basis"]))
                if "request_identifier" in basis and "http_signature" in basis:
                    level = "shared_request_id_and_http_signature"
                elif "request_identifier" in basis:
                    level = "shared_request_identifier"
                elif "http_signature" in basis:
                    level = "shared_http_signature"
                elif "endpoint_pair" in basis:
                    level = "shared_endpoint_pair"
                else:
                    level = "scoped_identity_or_asset"
                # A disagreement is exposed, not discarded or silently reconciled.
                differences = [k for k in ("method", "resource", "status", "action", "recorded_endpoints")
                               if prior.get(k) is not None and current.get(k) is not None and prior[k] != current[k]]
                candidate = {"assessment": level, "basis": basis, "multiple_prior_candidates": match["ambiguous"],
                             "elapsed_ms": ns_interval(prior["timestamp_utc"], now) / 1000000,
                             "different_recorded_fields": differences,
                             "explicit_offsets": prior["time_basis"] == current["time_basis"] == "explicit-offset",
                             "earlier": {k:v for k,v in prior.items() if k != "origin"},
                             "later": {k:v for k,v in current.items() if k != "origin"}}
                counts[level] += 1
                total_paired += 1
                if len(retained) < limit:
                    retained.append(candidate)
                    if len(retained) == limit:
                        worst_index = min(range(limit), key=lambda i: ranking[retained[i]["assessment"]])
                elif ranking[level] > ranking[retained[worst_index]["assessment"]]:
                    retained[worst_index] = candidate
                    worst_index = min(range(limit), key=lambda i: ranking[retained[i]["assessment"]])
    retained.sort(key=lambda c: (-ranking[c["assessment"]], c["later"]["timestamp_utc"], c["earlier"]["citation"]))
    return {"schema": "chronoforge.multisource/1", "case": view.info(), "scope": scope, "policy": policy, "notice": NOTICE,
            "window_seconds": window_seconds, "coverage": {"timed_in_scope": available, "scanned": scanned,
                "undated_excluded_casewide": view.summary.get("undated_observation_count", 0), "usable_join_rows": usable,
                "scan_complete": scanned == available, "bounded_join_complete": scanned == available and
                not (counts["key_evictions"] or counts["active_membership_evictions"]), "candidate_pairs": total_paired,
                "counters": dict(counts)}, "candidates": retained}
