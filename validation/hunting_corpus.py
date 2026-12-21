"""Small independently labelled fictional network/rule regression corpus."""
import json
from pathlib import Path
import tempfile

from chronoforge.pipeline import build
from chronoforge.investigation import CaseView
from chronoforge.hunting import hunt

def replay():
    events=[
        {"method":"POST","status":403,"src_ip":"192.0.2.1"},
        {"method":"GET","status":403,"dst_ip":"192.0.2.1"},
        {"method":"POST","status":403,"src_ip":"198.51.100.1"},
        {"method":"POST","status":200,"src_ip":"198.51.100.1","message":"192.0.2.1"},
        {"method":"POST","src_ip":"198.51.100.2"},
        {"method":"GET","src_ip":"198.51.100.2"},
        {"method":"GET","status":200,"message":"192.0.2.1"},
        {"method":"POST","status":403,"src_ip":"192.0.2.10"},
    ]
    ioc={"mode":"ioc","indicators":[{"type":"ip","value":"192.0.2.1"}]}
    predicates={"mode":"query","query":{"all":[{"field":"http_method","op":"eq","value":"POST"},{"field":"http_status","op":"eq","value":403}]}}
    sigma={"mode":"sigma","scope":{"adapter":"web-access-json"},"logsource_confirmed":True,
           "field_map":{"Method":"http_method","Status":"http_status"},
           "rule":{"title":"Synthetic blocked POST","logsource":{"category":"webserver"},
                   "detection":{"selection":{"Method":"POST","Status":403},"condition":"selection"}}}
    # Ground truth is specified separately from the rule evaluation.
    scenarios=[("exact_ip_scan",ioc,{1,2},set(),False),("exact_ip_index",ioc,{1,2},set(),True),
               ("structured_post",predicates,{1,3,8},{5},False),("sigma_post",sigma,{1,3,8},{5},False)]
    results=[]
    with tempfile.TemporaryDirectory() as t:
        root=Path(t);p=root/"synthetic.jsonl"
        p.write_text("".join(json.dumps({"timestamp":f"2026-01-01T00:00:{i:02}Z",**e})+"\n" for i,e in enumerate(events)),encoding="utf-8")
        case=root/"case"
        build([p],case,source_config={"input1/synthetic.jsonl":{"adapter":"web-access-json"}},compact=True,ioc_index=True)
        view=CaseView(case)
        for label,spec,positive,unknown,indexed in scenarios:
            d=hunt(view,spec,indexed_full=indexed,limit=100)
            predicted={int(x["loc"]) for x in d["samples"]}
            tp=len(predicted&positive);fp=len(predicted-positive);fn=len(positive-predicted)
            tn=len(set(range(1,len(events)+1))-positive-unknown-predicted)
            precision=tp/(tp+fp) if tp+fp else None
            recall=tp/(tp+fn) if tp+fn else None
            f1=2*tp/(2*tp+fp+fn) if 2*tp+fp+fn else None
            passed=(predicted==positive and d["coverage"]["unknown_predicate_rows"]==len(unknown)
                    and d["coverage"]["scan_complete"] and d["coverage"]["omitted_match_rows"]==0)
            results.append({"scenario":label,"tp":tp,"fp":fp,"fn":fn,"tn":tn,"expected_unknown":len(unknown),
                            "observed_unknown":d["coverage"]["unknown_predicate_rows"],"precision":precision,
                            "recall":recall,"f1":f1,"passed":passed})
    return {"scope":"fictional rule semantics; not empirical real incident detection accuracy","records":len(events),"results":results}

if __name__=="__main__":
    report=replay()
    print(json.dumps(report,indent=2))
    if not all(x["passed"] for x in report["results"]):raise SystemExit(1)
