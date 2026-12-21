"""Private, read-only exact CSV round-trip validation; print aggregate counts only.

Usage: python validation/reconcile_csv.py CASE CSV --logical-path input1/export.csv
The case and CSV are explicitly authorized local files, never uploaded.
"""
import argparse,csv,json,heapq
from itertools import zip_longest
from pathlib import Path
from chronoforge.adapters import MAX_LINE
from chronoforge.investigation import CaseView
from chronoforge.pipeline import sha256
from chronoforge.enterprise import ADAPTERS
from chronoforge.udm_search import exists

def reconcile(case,source,logical_path):
    source=Path(source);view=CaseView(case)
    items=[x for x in view.manifest["inputs"] if x.get("path")==logical_path]
    if len(items)!=1 or not source.is_file() or source.is_symlink():raise ValueError("select exactly one recorded source and local CSV")
    item=items[0]
    if source.stat().st_size!=item["size_bytes"] or sha256(source)!=item["sha256"]:raise ValueError("source digest or size mismatch")
    if item.get("status")!="complete" or item.get("rejected")!=0:raise ValueError("reconciliation requires a fully accepted source; inspect rejects first")
    if item["adapter"] not in ADAPTERS|{"csv"} or source.suffix.lower()!=".csv":raise ValueError("supported CSV adapters only")
    count=bad_raw=bad_locator=bad_digest=0
    before=csv.field_size_limit(MAX_LINE)
    try:
        with view.open() as db,source.open(encoding="utf-8-sig",newline="") as f:
            reader=csv.DictReader(f,strict=True)
            def selected(table):
                for (p,) in db.execute("SELECT payload FROM "+table+" ORDER BY rowid"):
                    e=json.loads(p)
                    if e["provenance"]["path"]==logical_path:yield e
            streams=[selected("events")]
            if exists(db):streams.append(selected("udm_undated"))
            merged=heapq.merge(*streams,key=lambda e:int(e["provenance"]["locator"].split(";")[0].split(":")[1]))
            for i,(raw,e) in enumerate(zip_longest(reader,merged),1):
                count=i
                if raw is None or e is None:raise ValueError("CSV and accepted event counts differ")
                original=e["raw"]["_enterprise_original"] if item["adapter"] in ADAPTERS else e["raw"]
                bad_raw+=original!=raw
                bad_locator+=e["provenance"]["locator"]!=f"record:{i};ending_line:{reader.line_num}"
                bad_digest+=e["provenance"]["sha256"]!=item["sha256"]
    finally:csv.field_size_limit(before)
    if sha256(source)!=item["sha256"]:raise ValueError("source changed during reconciliation")
    result={"records_reconciled":count,"expected_records":item["accepted"],"raw_mismatches":bad_raw,"locator_mismatches":bad_locator,"digest_mismatches":bad_digest}
    result["status"]="complete" if count==item["accepted"] and not any((bad_raw,bad_locator,bad_digest)) else "review_required"
    return result

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("case");p.add_argument("csv");p.add_argument("--logical-path",required=True);a=p.parse_args()
    try:
        result=reconcile(a.case,a.csv,a.logical_path);print(json.dumps(result,indent=2));return 0 if result["status"]=="complete" else 2
    except (ValueError,OSError,csv.Error,KeyError,TypeError) as e:
        print("Reconciliation failed: "+str(e)[:200]);return 1
if __name__=="__main__":raise SystemExit(main())
