"""Generate fictional data, build an indexed case and report throughput."""
import argparse,json,tempfile,time
try:import resource
except ImportError:resource=None
from pathlib import Path
from datetime import datetime,timedelta,timezone
from chronoforge.pipeline import build,verify
def main():
 p=argparse.ArgumentParser();p.add_argument("--records",type=int,default=100000);p.add_argument("--work-dir",type=Path,help="temporary case parent on a disk with ample free space");a=p.parse_args()
 if a.records<1:p.error("--records must be positive")
 if a.work_dir:a.work_dir.mkdir(parents=True,exist_ok=True)
 with tempfile.TemporaryDirectory(dir=a.work_dir) as t:
    root=Path(t);source=root/"events.jsonl";start=datetime(2026,1,1,tzinfo=timezone.utc)
    with source.open("w") as f:
        for i in range(a.records):
            f.write(json.dumps({"timestamp":(start+timedelta(seconds=i)).isoformat(),"host":f"lab-{i%100}","user":f"demo-{i%25}","source_ip":f"192.0.2.{1+i%200}","event_type":"network_connection"})+"\n")
    began=time.monotonic();result=build([source],root/"case",max_records=a.records)
    elapsed=time.monotonic()-began
    assert not verify(root/"case");assert result["event_count"]==a.records
    print(json.dumps({"records":a.records,"elapsed_seconds":round(elapsed,2),"records_per_second":round(a.records/elapsed),"peak_rss_platform_units":resource.getrusage(resource.RUSAGE_SELF).ru_maxrss if resource else None,"case_bytes":sum(x.stat().st_size for x in (root/"case").iterdir()),"correlations":result["correlation_count"],"verified":True},indent=2))
if __name__=="__main__":main()
