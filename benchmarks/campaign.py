"""Reproducible, synthetic-only full pipeline campaign.

Each size runs in an isolated process so its peak RSS is independent. Large cases
are opt-in, compact, sharded, verified and deleted on completion.
"""
import argparse
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

from chronoforge import __version__
from chronoforge.hunting import hunt, MAX_SCAN
from chronoforge.investigation import CaseView
from chronoforge.pipeline import build

SIZES=(1000000,5000000,10000000)
# Conservative fixture-specific budget (not an estimate for enterprise telemetry).
DISK_PER_RECORD=3000
HEADROOM=512*1024*1024

def rss_bytes():
    try:
        import resource
        n=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        return n if sys.platform=="darwin" else n*1024
    except ImportError:
        return None

def measure(fn):
    start=time.perf_counter()
    result=fn()
    return result,round(time.perf_counter()-start,6)

def require(condition,message):
    if not condition:raise RuntimeError(message)

def spec(*ips):
    return {"mode":"ioc","indicators":[{"type":"ip","value":ip} for ip in ips]}

def run_size(n,work_dir):
    available=shutil.disk_usage(work_dir).free
    required=n*DISK_PER_RECORD+HEADROOM
    if available<required:
        return {"records":n,"status":"skipped_insufficient_disk","available_bytes":available,"required_bytes":required}
    with tempfile.TemporaryDirectory(prefix="cf-synthetic-",dir=work_dir) as t:
        root=Path(t);paths=[]
        start=datetime(2026,1,1,tzinfo=timezone.utc)
        def generate():
            for offset in range(0,n,100000):
                path=root/f"events-{offset:09d}.jsonl";paths.append(path)
                with path.open("w",encoding="utf-8") as f:
                    for i in range(offset,min(offset+100000,n)):
                        event={"timestamp":(start+timedelta(seconds=i)).isoformat(),"event_type":"network_connection"}
                        if i%10000==0:event["source_ip"]="198.51.100.10"
                        elif i%5!=0:event["source_ip"]="192.0.2.1"
                        f.write(json.dumps(event,separators=(",",":"))+"\n")
        _,generation_seconds=measure(generate)
        case=root/"case"
        summary,build_seconds=measure(lambda:build(paths,case,max_records=n,compact=True,ioc_index=True))
        require(summary["accepted_record_count"]==n and summary["rejection_count"]==0,"unexpected ingestion coverage")
        view,verification_seconds=measure(lambda:CaseView(case))
        rare=(n+9999)//10000
        common=n-(n+4)//5
        tests=[]
        for name,query,expected in (("rare",spec("198.51.100.10"),rare),
                                    ("common",spec("192.0.2.1"),common),
                                    ("absent",spec("203.0.113.1"),0),
                                    ("union",spec("198.51.100.10","192.0.2.1"),rare+common)):
            result,seconds=measure(lambda:hunt(view,query,limit=20,indexed_full=True))
            c=result["coverage"]
            require(c["matched_rows"]==expected and c["scan_complete"] and c["payload_rows_read"]==min(20,expected),f"{name} result mismatch")
            tests.append({"query":name,"matches":c["matched_rows"],"payload_rows_read":c["payload_rows_read"],"seconds":seconds})
        parity=None
        if n<=MAX_SCAN:
            indexed=hunt(view,spec("198.51.100.10"),indexed_full=True,limit=20)
            scan,seconds=measure(lambda:hunt(view,spec("198.51.100.10"),max_scan=n,limit=20))
            require(scan["samples"]==indexed["samples"] and scan["indicators"]==indexed["indicators"] and scan["coverage"]["matched_rows"]==rare,"bounded scan parity failed")
            parity={"scan_seconds":seconds,"exact_index_seconds":tests[0]["seconds"],"same_samples_and_counts":True}
        return {"records":n,"status":"verified","fixture":"synthetic-network-v1","shards":len(paths),
                "generation_seconds":generation_seconds,"build_seconds":build_seconds,"verification_seconds":verification_seconds,
                "records_per_second":round(n/build_seconds),"peak_rss_bytes":rss_bytes(),
                "input_bytes":sum(x.stat().st_size for x in paths),"case_bytes":sum(x.stat().st_size for x in case.iterdir()),
                "index":summary["hunt_index"],"queries":tests,"scan_parity":parity}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--sizes",type=int,nargs="+",default=SIZES)
    p.add_argument("--work-dir",type=Path,default=Path(tempfile.gettempdir()))
    p.add_argument("--execute",action="store_true",help="actually build and validate cases")
    p.add_argument("--worker",type=int,help=argparse.SUPPRESS)
    p.add_argument("--report",type=Path,help="write JSON report including skipped sizes")
    a=p.parse_args()
    if any(not 1<=n<=10000000 for n in a.sizes) or (a.worker is not None and not 1<=a.worker<=10000000):p.error("sizes must be between 1 and 10 million")
    if a.worker is not None:
        print(json.dumps(run_size(a.worker,a.work_dir)));return
    a.work_dir.mkdir(parents=True,exist_ok=True)
    results=[]
    for n in a.sizes:
        if a.execute:
            result=subprocess.run([sys.executable,__file__,"--worker",str(n),"--work-dir",str(a.work_dir)],capture_output=True,text=True)
            data=json.loads(result.stdout) if result.returncode==0 else {"records":n,"status":"failed","error":result.stderr[-2000:]}
        else:data={"records":n,"status":"planned","required_bytes":n*DISK_PER_RECORD+HEADROOM}
        results.append(data)
        print(f"{n:,}: {data['status']}",file=sys.stderr,flush=True)
        if a.report:a.report.write_text(json.dumps({"version":__version__,"results":results},indent=2)+"\n",encoding="utf-8")
    print(json.dumps({"version":__version__,"results":results},indent=2))
    if any(x["status"]=="failed" for x in results):sys.exit(1)
if __name__=="__main__":main()
