"""Optional sealed exact-IOC accelerator. Raw evidence always remains authoritative."""
from functools import lru_cache
import hashlib
import json

from .normalize import canonical_json

VERSION = "chronoforge.exact-ioc/1"
SCHEMA = """
CREATE TABLE hunt_values(id INTEGER PRIMARY KEY, kind TEXT NOT NULL, value TEXT NOT NULL, UNIQUE(kind,value));
CREATE TABLE hunt_origins(id INTEGER PRIMARY KEY, source TEXT NOT NULL, product TEXT NOT NULL, UNIQUE(source,product));
CREATE TABLE hunt_refs(ref INTEGER PRIMARY KEY, origin_id INTEGER NOT NULL);
CREATE TABLE hunt_memberships(value_id INTEGER NOT NULL, ref INTEGER NOT NULL, PRIMARY KEY(value_id,ref)) WITHOUT ROWID;
CREATE TABLE hunt_index_meta(key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;
"""

def build_index(db):
    """Build in one transaction after source-boundary ingestion; restart on failure.

    Positive references are timed rowids; negative references are undated rowids.
    Only membership and origin are indexed, never copies of raw payloads.
    """
    from .hunting import projection, origin_for
    # DDL must be transactional; executescript would implicitly commit.
    @lru_cache(maxsize=8192)
    def value_id(kind,value):
        db.execute("INSERT OR IGNORE INTO hunt_values(kind,value) VALUES(?,?)",(kind,value))
        return db.execute("SELECT id FROM hunt_values WHERE kind=? AND value=?",(kind,value)).fetchone()[0]

    @lru_cache(maxsize=2048)
    def origin_id(source,product):
        db.execute("INSERT OR IGNORE INTO hunt_origins(source,product) VALUES(?,?)",(source,product))
        return db.execute("SELECT id FROM hunt_origins WHERE source=? AND product=?",(source,product)).fetchone()[0]

    count=limited=memberships=records_with_iocs=0
    with db:
        db.execute("BEGIN")
        for table in ("hunt_memberships","hunt_refs","hunt_origins","hunt_values","hunt_index_meta"):
            db.execute("DROP TABLE IF EXISTS "+table)
        for statement in SCHEMA.split(";"):
            if statement.strip():db.execute(statement)
        for table,sign in (("events",1),("udm_undated",-1)):
            for rowid,payload in db.execute("SELECT rowid,payload FROM "+table+" ORDER BY rowid"):
                p,_,observed,is_limited=projection(json.loads(payload))
                count+=1;limited+=is_limited
                if not observed:continue
                ref=sign*rowid
                db.execute("INSERT INTO hunt_refs VALUES(?,?)",(ref,origin_id(*origin_for(p))))
                db.executemany("INSERT INTO hunt_memberships VALUES(?,?)",
                               ((value_id(k,v),ref) for k,v in observed))
                records_with_iocs+=1;memberships+=len(observed)
        metadata={"version":VERSION,"complete":True,"accepted_records":count,
                  "limited_projection_rows":limited,"records_with_iocs":records_with_iocs,
                  "memberships":memberships,"distinct_indicators":db.execute("SELECT count(*) FROM hunt_values").fetchone()[0]}
        db.execute("INSERT INTO hunt_index_meta VALUES('coverage',?)",(canonical_json(metadata),))
    return metadata

def membership_counts(db,ids):
    """Count exact memberships and distinct matching records without decoding payloads."""
    # IDs originate from SQLite INTEGER PRIMARY KEY, not user strings.
    # Integer literals also support SQLite builds with 999 bind parameters.
    id_list=",".join(str(int(i)) for i in ids)
    where="value_id IN ("+id_list+")"
    counts=dict(db.execute("SELECT value_id,count(*) FROM hunt_memberships WHERE "+where+" GROUP BY value_id"))
    cte="WITH hits AS (SELECT DISTINCT ref FROM hunt_memberships WHERE "+where+") "
    matched,timed=db.execute(cte+"SELECT count(*),coalesce(sum(ref>0),0) FROM hits").fetchone()
    return cte,counts,matched,timed

def search(view,spec,matcher,scope,limit):
    from .hunting import projection, origin_for, evidence_sample, NOTICE
    if scope or any(k in {"cidr","domain_suffix"} for k,_ in matcher.indicators):
        raise ValueError("full exact index requires unscoped exact IOC indicators; use bounded scan for CIDR, suffix or scope")
    total=view.summary.get("accepted_record_count",view.summary["event_count"])
    manifest_meta=view.summary.get("hunt_index")
    if not isinstance(manifest_meta,dict) or not manifest_meta.get("complete") or manifest_meta.get("version")!=VERSION:
        raise ValueError("complete compatible IOC index required; build a new case with --ioc-index")
    samples=[];hits={};origins=[];matched=timed=undated=0
    with view.open() as db:
        row=db.execute("SELECT value FROM hunt_index_meta WHERE key='coverage'").fetchone()
        if not row or json.loads(row[0])!=manifest_meta or manifest_meta["accepted_records"]!=total:
            raise ValueError("IOC index coverage does not match the sealed case")
        ids={}
        for k,v in matcher.indicators:
            row=db.execute("SELECT id FROM hunt_values WHERE kind=? AND value=?",(k,v)).fetchone()
            if row:ids[row[0]]=(k,v)
        if ids:
            cte,counts,matched,timed=membership_counts(db,ids)
            hits={ids[ident]:n for ident,n in counts.items()}
            undated=matched-timed
            for source,product,n in db.execute(cte+"""SELECT o.source,o.product,count(*) AS n FROM hits h
                    CROSS JOIN hunt_refs r ON r.ref=h.ref CROSS JOIN hunt_origins o ON o.id=r.origin_id
                    GROUP BY o.id ORDER BY n DESC,o.source,o.product LIMIT 100"""):
                origins.append({"source":source,"product":product,"count":n})
            # Sort references, not large JSON payloads; retrieve only the sampled evidence.
            timed_refs=db.execute(cte+"""SELECT e.rowid FROM hits h CROSS JOIN events e ON e.rowid=h.ref
                                      WHERE h.ref>0 ORDER BY e.ts,e.uid LIMIT ?""",(limit,)).fetchall()
            undated_refs=db.execute(cte+"""SELECT -ref FROM hits WHERE ref<0 ORDER BY ref DESC LIMIT ?""",
                                   (max(0,limit-len(timed_refs)),)).fetchall() if len(timed_refs)<limit else []
            for table,refs in (("events",timed_refs),("udm_undated",undated_refs)):
                for (ref,) in refs:
                    record=json.loads(db.execute("SELECT payload FROM "+table+" WHERE rowid=?",(ref,)).fetchone()[0])
                    p,_,observed,_=projection(record)
                    found=matcher.match(observed)
                    if not found:raise ValueError("IOC index sample does not match evidence projection")
                    samples.append(evidence_sample(record,p,found,origin_for(p)))
    return {"schema":"chronoforge.hunt/1","case":view.info(),"mode":"ioc","scope":scope,
            "spec_sha256":hashlib.sha256(canonical_json(spec).encode()).hexdigest(),"notice":NOTICE,
            "strategy":"sealed_exact_index",
            "coverage":{"accepted_records":total,"scanned":total,"scan_complete":True,"eligible":total,
                        "payload_rows_read":len(samples),"unknown_predicate_rows":0,
                        "limited_projection_rows":manifest_meta["limited_projection_rows"],"matched_rows":matched,
                        "timed_matches":timed,"undated_matches":undated,"sample_rows":len(samples),
                        "omitted_match_rows":matched-len(samples),"unrepresented_origin_rows":0},
            "origins":origins,"indicators":[{"type":k,"value":v,"matched_rows":hits.get((k,v),0)} for k,v in matcher.indicators],
            "samples":samples}
