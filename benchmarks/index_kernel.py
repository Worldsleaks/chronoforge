"""Measure the production exact membership-count SQL only, not full ingestion."""
import argparse
import json
from pathlib import Path
import shutil
import tempfile
import time

from chronoforge.ioc_index import SCHEMA,membership_counts
from chronoforge.storage import connect
from chronoforge import __version__

def run(n,root):
    if shutil.disk_usage(root).free<n*80+128*1024*1024:
        return {"records":n,"status":"skipped_insufficient_disk"}
    with tempfile.TemporaryDirectory(prefix="cf-index-kernel-",dir=root) as tmp:
        path=Path(tmp)/"kernel.sqlite3"
        db=connect(path)
        try:
            db.executescript(SCHEMA)
            # Every record has one membership; every 10,000th additionally has a rare IOC.
            # Populate in bounded batches to avoid a giant Python object or SQL transaction.
            t=time.perf_counter()
            for start in range(1,n+1,100000):
                end=min(n,start+99999)
                with db:
                    db.execute("""
                        WITH RECURSIVE seq(i) AS (SELECT ? UNION ALL SELECT i+1 FROM seq WHERE i<?)
                        INSERT INTO hunt_memberships SELECT 1,i FROM seq
                    """,(start,end))
                    db.executemany("INSERT INTO hunt_memberships VALUES(2,?)",
                                   ((i,) for i in range(((start+9999)//10000)*10000,end+1,10000)))
            insertion=round(time.perf_counter()-t,6)
            cases=[]
            for name,ids,expected in (("rare",[2],n//10000),("common",[1],n),("absent",[3],0),("overlap_union",[1,2],n)):
                t=time.perf_counter()
                _,counts,matched,timed=membership_counts(db,ids)
                elapsed=round(time.perf_counter()-t,6)
                if matched!=expected or timed!=expected or (name=="overlap_union" and counts!={1:n,2:n//10000}):
                    raise RuntimeError("index membership count mismatch")
                cases.append({"query":name,"matches":matched,"seconds":elapsed})
            return {"records":n,"memberships":n+n//10000,"status":"verified_counts","insert_seconds":insertion,
                    "database_bytes":path.stat().st_size,"queries":cases}
        finally:db.close()

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--sizes",type=int,nargs="+",default=[1000000,5000000,10000000])
    p.add_argument("--work-dir",type=Path,default=Path(tempfile.gettempdir()))
    p.add_argument("--report",type=Path)
    a=p.parse_args()
    if any(not 1<=n<=10000000 for n in a.sizes):p.error("sizes must be between 1 and 10 million")
    a.work_dir.mkdir(parents=True,exist_ok=True)
    results=[]
    for n in a.sizes:
        results.append(run(n,a.work_dir))
        report={"version":__version__,"scope":"synthetic membership SQL only; excludes evidence ingestion, verification, origin aggregation and payload retrieval","results":results}
        if a.report:a.report.write_text(json.dumps(report,indent=2)+"\n",encoding="utf-8")
    print(json.dumps(report,indent=2))
if __name__=="__main__":main()
