"""Portable, escaped, local reports and independent derivative manifests."""
from html import escape
from pathlib import Path
import tempfile,shutil,json
from .pipeline import dump,sha256
from .investigation import case_view,investigate
from .comparison import compare

STYLE="""body{font:15px system-ui,sans-serif;background:#f3f6fa;color:#17283b;margin:0}
main{max-width:1180px;margin:auto;padding:32px}header{background:#102638;color:#fff;padding:26px 30px;border-radius:12px}
h1{font-size:30px;margin:0 0 8px}h2{font-size:20px;margin-top:30px}h3{font-size:16px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin:20px 0}
.card,section{background:white;border:1px solid #d5dee8;border-radius:9px;padding:18px;margin:14px 0;overflow:auto}
.metric{font-size:30px;color:#087c73;font-weight:700;display:block}
.warn{background:#fff5da;border-left:4px solid #c18b26;padding:14px}
table{width:100%;border-collapse:collapse;font-size:13px;text-align:left}th,td{padding:9px;border-bottom:1px solid #dce5ed;vertical-align:top;overflow-wrap:anywhere}
th{background:#e8eff5}code{font-size:12px;overflow-wrap:anywhere}small{color:#53677b}
@media print{body{background:white}main{padding:0}header{color:#17283b;background:white;border:1px solid #d5dee8}.card,section{break-inside:avoid}}"""
LABELS={
 "en":{"executive":"Executive investigation report","technical":"Technical investigation report","comparison":"Case comparison report","coverage":"Coverage and limitations","leads":"Multi-host correlation leads","chains":"Candidate event sequences","attack":"MITRE ATT&CK candidates","events":"Scanned events","status":"Review status","evidence":"Evidence references","notice":"Interpretation","counts":"Comparison counts","different":"Unmatched normalized observations","scope":"Scope / policy","left":"Left case","right":"Right case","missing":"No candidates within this bounded scope.","verified":"Manifest SHA-256 (case)","omitted":"Unscanned scope events"},
 "es":{"executive":"Informe ejecutivo de investigación","technical":"Informe técnico de investigación","comparison":"Informe de comparación de casos","coverage":"Cobertura y limitaciones","leads":"Correlaciones entre equipos","chains":"Secuencias candidatas de eventos","attack":"Candidatos MITRE ATT&CK","events":"Eventos examinados","status":"Estado de revisión","evidence":"Referencias de evidencia","notice":"Interpretación","counts":"Recuento de comparación","different":"Observaciones normalizadas no coincidentes","scope":"Alcance / política","left":"Caso izquierdo","right":"Caso derecho","missing":"No hay candidatos en el alcance examinado.","verified":"SHA-256 del manifiesto del caso","omitted":"Eventos del alcance no examinados"}
}
def e(value):
    return escape(str(value if value is not None else "—"),quote=True)
def table(headers,rows):
    return "<table><thead><tr>"+"".join("<th>"+e(h)+"</th>" for h in headers)+"</tr></thead><tbody>"+"".join(
        "<tr>"+"".join("<td>"+e(v)+"</td>" for v in row)+"</tr>" for row in rows)+"</tbody></table>"
def document(title,body,lang):
    return ('<!doctype html><html lang="'+lang+'"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
      '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; base-uri \'none\'; form-action \'none\'">'
      "<title>"+e(title)+"</title><style>"+STYLE+"</style></head><body><main><header><small>CHRONOFORGE · EVIDENCE-FIRST DFIR</small><h1>"+e(title)+"</h1></header>"+body+"</main></body></html>")
def block(title,html):return "<section><h2>"+e(title)+"</h2>"+html+"</section>"
def metrics(values):
    return '<div class="grid">'+"".join('<div class="card"><small>'+e(k)+'</small><span class="metric">'+e(v)+'</span></div>' for k,v in values)+"</div>"
def refs(references):
    return table(("Citation","UTC","Host","Activity","Time semantics","Time basis / correction","Source"),(
        (r["citation_id"],r["timestamp_utc"],r.get("host"),r.get("event_type") or r.get("event_code"),
         r.get("time_semantics"),str(r.get("time_basis"))+"/"+str(r.get("clock_correction_seconds")),r.get("source_path")) for r in references))
def render_investigation(data,technical=False,language="en"):
    l=LABELS[language];c=data["coverage"];case=data["case"]
    body=metrics([(l["events"],c["scanned_events"]),(l["leads"],c["multihost"]["returned"]),
                  (l["chains"],c["chains"]["returned"]),(l["attack"],c["attack"]["returned"])])
    body+='<p class="warn">'+e(l["notice"])+": "+e(data["notice"])+"</p>"
    body+=block(l["coverage"],table(("Field","Value"),[(l["status"],data["status"]),(l["verified"],case["manifest_sha256"]),
            ("Case",case["case_id"]),("Source count",case["source_count"]),("Rejected / skipped",str(case["rejection_count"])+"/"+str(case["skipped_count"])),
            (l["omitted"],c["omitted_events"]),(l["scope"],json.dumps(c["scope"],ensure_ascii=False))]+[(k,json.dumps(v,ensure_ascii=False)) for k,v in c.items() if k not in {"scope","scanned_events","omitted_events"}]))
    if technical:
        for i in data["multihost_leads"]:
            body+=block(l["leads"]+" · "+i["kind"]+" / "+i["value"],"<p>"+e(i["assessment"])+"</p><code>"+e(i["lead_id"])+"</code>"+refs(i["evidence"]))
        for i in data["chains"]:
            html="<p>"+e(i["basis"])+"</p><code>"+e(i["chain_id"])+"</code>"
            for step in i["steps"]:html+="<h3>"+e(step["label"])+"</h3>"+refs(step["evidence"])
            body+=block(l["chains"]+" · "+i["rule_id"],html)
        for i in data["attack_candidates"]:
            body+=block(i["technique_id"]+" · "+i["technique"],"<p>"+e(i["basis"])+"</p><small>"+e(i["reference_url"])+"</small>"+refs(i["evidence"]))
    else:
        body+=block(l["leads"],table(("Identifier type","Hosts","Observations","UTC interval","Sample citation"),((x["kind"],x["host_count"],x["event_count"],x["start_utc"]+" / "+x["end_utc"],x["evidence"][0]["citation_id"]) for x in data["multihost_leads"][:20])) if data["multihost_leads"] else "<p>"+e(l["missing"])+"</p>")
        body+=block(l["chains"],table(("Rule","Stages","Assessment","Sample citation"),((x["rule_id"],len(x["steps"]),x["assessment"],x["steps"][0]["evidence"][0]["citation_id"]) for x in data["chains"][:20])) if data["chains"] else "<p>"+e(l["missing"])+"</p>")
        body+=block(l["attack"],table(("Technique","Tactic","Observations","Sample citation"),((x["technique_id"]+" "+x["technique"],x["tactic"],len(x["evidence"]),x["evidence"][0]["citation_id"]) for x in data["attack_candidates"][:20])) if data["attack_candidates"] else "<p>"+e(l["missing"])+"</p>")
        body+="<p><small>Executive display: at most 20 candidates per section. Full returned evidence references are in the technical report and JSON.</small></p>"
    return document(l["technical" if technical else "executive"],body,language)
def render_comparison(data,language="en"):
    l=LABELS[language]
    body='<p class="warn">'+e(data["notice"])+"</p>"
    body+=block(l["coverage"],table(("Field","Value"),[(l["left"],data["left"]["case_id"]+" / "+data["left"]["manifest_sha256"]),
        (l["right"],data["right"]["case_id"]+" / "+data["right"]["manifest_sha256"]),(l["status"],data["status"])]+list(data["coverage"].items())))
    body+=metrics(list(data["counts"].items()))
    for key in ("host_distribution","event_type_distribution"):
        body+=block(key,table(("Value","Left","Right","Delta"),((i["value"],i["left"],i["right"],i["delta"]) for i in data[key]["rows"])))
    for key in ("left_only","right_only"):
        body+=block(key,table(("Fingerprint","Count difference","Sample citations"),((i["fingerprint"],i["count_difference"],", ".join(r["citation_id"] for r in i["sample_evidence"])) for i in data[key])))
    return document(l["comparison"],body,language)
def _publish(output,views,files,kind):
    output=Path(output).absolute()
    if output.exists() or output.is_symlink() or any(output.resolve().is_relative_to(v.path) for v in views):
        raise ValueError("use a new derivative directory outside every sealed case")
    output.parent.mkdir(parents=True,exist_ok=True)
    stage=Path(tempfile.mkdtemp(prefix=".chronoforge-report-",dir=output.parent))
    try:
        for name,content in files.items():
            (stage/name).write_text(content,encoding="utf-8")
        manifest={"schema_version":"chronoforge.derivative/1","kind":kind,
            "source_manifests":[v.manifest_sha256 for v in views],
            "outputs":{p.name:{"sha256":sha256(p),"size_bytes":p.stat().st_size} for p in sorted(stage.iterdir())}}
        dump(stage/"manifest.json",manifest)
        for v in views:v.assert_current()
        if output.exists() or output.is_symlink():raise ValueError("output appeared")
        stage.rename(output)
    finally:
        if stage.exists():shutil.rmtree(stage)
    return manifest
def investigation_report(case,output,language="en",**settings):
    view=case_view(case);data=investigate(view,**settings)
    _publish(output,[view],{"investigation.json":json.dumps(data,ensure_ascii=True,indent=2)+"\n",
       "executive.html":render_investigation(data,False,language),"technical.html":render_investigation(data,True,language)},"investigation")
    return data
def comparison_report(left,right,output,language="en",**settings):
    views=[case_view(left),case_view(right)];data=compare(*views,**settings)
    _publish(output,views,{"comparison.json":json.dumps(data,ensure_ascii=True,indent=2)+"\n","comparison.html":render_comparison(data,language)},"comparison")
    return data
def graph_report(case,output,**settings):
    from .graph import reconstruct
    view=case_view(case);data=reconstruct(view,**settings)
    body='<p class="warn">'+e(data["notice"])+"</p>"
    body+=block("Coverage",table(("Field","Value"),data["coverage"].items()))
    labels={x["id"]:x["label"] for x in data["nodes"]}
    body+=block("Recorded graph relationships",table(("Source","Relationship","Target","Observations","Sample citations"),(
        (labels[x["source"]],x["relationship"],labels[x["target"]],x["count"],", ".join(r["citation_id"] for r in x["evidence"])) for x in data["edges"])))
    for c in data["remote_access_candidates"]:
        body+=block("Candidate: "+c["source_host"]+" → "+c["target_host"],"<p>"+e(c["basis"])+"</p>"+refs(c["evidence"]))
    _publish(output,[view],{"graph.json":json.dumps(data,ensure_ascii=True,indent=2)+"\n","graph.html":document("Evidence graph",body,"en")},"graph")
    return data
def verify_derivative(path):
    path=Path(path)
    if path.is_symlink() or (path/"manifest.json").is_symlink():raise ValueError("invalid derivative path")
    data=json.loads((path/"manifest.json").read_text(encoding="utf-8"))
    sets={"investigation":{"investigation.json","executive.html","technical.html"},"comparison":{"comparison.json","comparison.html"},"graph":{"graph.json","graph.html"},"custody":{"custody.json","case-manifest.json","checkpoint.json"}}
    if data.get("schema_version")!="chronoforge.derivative/1" or data.get("kind") not in sets or set(data.get("outputs",{}))!=sets[data["kind"]]:
        raise ValueError("invalid derivative manifest")
    problems=[]
    for name,item in data["outputs"].items():
        p=path/name
        if p.is_symlink() or not p.is_file() or p.stat().st_size!=item["size_bytes"] or sha256(p)!=item["sha256"]:problems.append(name+": hash/size mismatch")
    problems.extend(p.name+": unexpected entry" for p in path.iterdir() if p.name not in set(data["outputs"])|{"manifest.json"})
    return problems
