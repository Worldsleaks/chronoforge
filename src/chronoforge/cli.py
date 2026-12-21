import argparse
import json
from pathlib import Path
import sys
import sqlite3
from . import __version__
from .pipeline import build, verify
from .adapters import strict_json

def main(argv=None):
    parser = argparse.ArgumentParser(prog="chronoforge", description="Offline forensic timeline reconstruction")
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)
    b = sub.add_parser("build", help="normalize logs and generate a self-contained case bundle")
    b.add_argument("inputs", nargs="+", help="files or directories")
    b.add_argument("-o", "--output", required=True, help="new output directory")
    b.add_argument("--case-id", default="case")
    b.add_argument("--timezone", help="IANA timezone for timestamps without offsets (no default)")
    b.add_argument("--syslog-year", type=int, help="year for classic syslog timestamps")
    b.add_argument("--source-config",type=Path,help="JSON per-logical-path adapter/timezone/mapping configuration")
    b.add_argument("--mapping", type=Path, help="JSON normalized-field to source-field mapping")
    b.add_argument("--clock-corrections", type=Path, help="JSON logical-source-path to signed seconds mapping")
    b.add_argument("--window-seconds", type=int, default=300)
    b.add_argument("--max-records", type=int, default=1000000)
    b.add_argument("--compact",action="store_true",help="omit duplicate full timeline CSV/JSONL; complete raw records remain in SQLite")
    b.add_argument("--ioc-index",action="store_true",help="build optional sealed exact IOC index for full-case hunting")
    b.add_argument("--auto-detect",action="store_true",help="opt in to unique enterprise header signatures")
    b.add_argument("--resume",action="store_true",help="resume a matching incomplete work directory")
    v = sub.add_parser("verify", help="verify case output sizes and hashes against manifest")
    v.add_argument("directory")
    def scope(p):
        for name in ("host","kind","user","provider","ip","start","end","q","uid","group","alert_id"):
            p.add_argument("--"+name.replace("_","-"))
    u=sub.add_parser("observations",help="query preserved undated UDM observations outside the timeline")
    u.add_argument("directory");u.add_argument("--limit",type=int,default=100);u.add_argument("--offset",type=int,default=0)
    for key in ("log_type","method","code","action_class","ip","role","uid"):u.add_argument("--"+key.replace("_","-"))
    ins=sub.add_parser("inspect-inputs",help="inspect source headers and suggest reviewed adapters/mappings")
    ins.add_argument("inputs",nargs="+")
    tr=sub.add_parser("traffic",help="aggregate HTTP/WAF observations, including undated evidence")
    tr.add_argument("directory");tr.add_argument("--max-scan",type=int,default=100000);tr.add_argument("--limit",type=int,default=30)
    tr.add_argument("--bucket-seconds",type=int,default=60)
    for k in ("product","log_type","method","status","action","resource","ip","role","source"):tr.add_argument("--"+k.replace("_","-"))
    ms=sub.add_parser("multisource",help="bounded cross-origin candidate correlation")
    ms.add_argument("directory");scope(ms);ms.add_argument("--policy",type=Path);ms.add_argument("--max-events",type=int,default=50000)
    ms.add_argument("--window-seconds",type=int,default=30);ms.add_argument("--limit",type=int,default=100)
    hu=sub.add_parser("hunt",help="bulk IOC, structured query and reviewed Sigma subset")
    hu.add_argument("directory");mode=hu.add_mutually_exclusive_group(required=True)
    mode.add_argument("--spec",type=Path);mode.add_argument("--saved");mode.add_argument("--ioc-file",type=Path);mode.add_argument("--sigma-rule",type=Path)
    hu.add_argument("--scope-file",type=Path);hu.add_argument("--field-map",type=Path);hu.add_argument("--confirm-logsource",action="store_true")
    hu.add_argument("--max-scan",type=int,default=100000);hu.add_argument("--limit",type=int,default=100)
    hu.add_argument("--indexed-full",action="store_true",help="search complete sealed exact IOC index, not bounded scan")
    hs=sub.add_parser("hunt-save",help="save validated hunt specification in case-bound local sidecar")
    hs.add_argument("directory");hs.add_argument("name");hs.add_argument("spec",type=Path)
    hlst=sub.add_parser("hunt-list",help="list saved hunts");hlst.add_argument("directory")
    q=sub.add_parser("query",help="query a sealed SQLite case")
    q.add_argument("directory");scope(q);q.add_argument("--limit",type=int,default=100);q.add_argument("--offset",type=int,default=0)
    x=sub.add_parser("export",help="stream selected events as JSONL")
    x.add_argument("directory");x.add_argument("-o","--output",type=Path,required=True);scope(x)
    w=sub.add_parser("serve",help="open loopback indexed investigation workspace")
    w.add_argument("directory");w.add_argument("--port",type=int,default=0);w.add_argument("--compare-case",help="explicitly authorize a second sealed case");w.add_argument("--custody-ledger",help="authorize a signed ledger for read-only inspection");w.add_argument("--trusted-key",action="append",default=[]);w.add_argument("--checkpoint")
    a=sub.add_parser("annotate",help="save a sidecar note/bookmark without modifying evidence")
    a.add_argument("directory");a.add_argument("uid");a.add_argument("--note",default="");a.add_argument("--bookmark",action="store_true")
    ai=sub.add_parser("ai-export",help="make bounded privacy-minimized AI-ready evidence package")
    ai.add_argument("directory");ai.add_argument("-o","--output",required=True);scope(ai)
    ai.add_argument("--max-records",type=int,default=100000);ai.add_argument("--chunk-records",type=int,default=2000)
    ai.add_argument("--chunk-bytes",type=int,default=2097152);ai.add_argument("--include-identifiers",action="store_true")
    ai.add_argument("--acknowledge-sensitive",action="store_true")
    sg=sub.add_parser("sign",help="sign case manifest with an existing Ed25519 PEM private key")
    sg.add_argument("directory");sg.add_argument("--key",required=True);sg.add_argument("--signature",required=True)
    vs=sub.add_parser("verify-signature",help="verify against an independently trusted Ed25519 public key")
    vs.add_argument("directory");vs.add_argument("--key",required=True);vs.add_argument("--signature",required=True)
    m=sub.add_parser("migrate",help="stream legacy normalized events to schema 1.1 without changing original")
    m.add_argument("directory");m.add_argument("-o","--output",required=True)
    ah=sub.add_parser("artifacthog-build",help="verify and import an ArtifactHog 3.18 AI-ready derivative folder")
    ah.add_argument("directory");ah.add_argument("-o","--output",required=True);ah.add_argument("--case-id",default="artifacthog-case")
    ah.add_argument("--max-records",type=int,default=1000000);ah.add_argument("--resume",action="store_true")
    def advanced(p):
        scope(p);p.add_argument("--max-events",type=int,default=50000);p.add_argument("--limit",type=int,default=200)
        p.add_argument("-o","--output",help="new derivative directory");p.add_argument("--language",choices=("en","es"),default="en")
    inv=sub.add_parser("investigate",aliases=["report"],help="generate advanced evidence-linked investigation and reports")
    inv.add_argument("directory");advanced(inv);inv.add_argument("--window-seconds",type=int,default=300);inv.add_argument("--chain-seconds",type=int,default=900);inv.add_argument("--profile")
    cmp=sub.add_parser("compare",help="compare two verified indexed cases");cmp.add_argument("left");cmp.add_argument("right");advanced(cmp)
    gp=sub.add_parser("graph",aliases=["reconstruct"],help="construct a bounded evidence graph and corroborated remote-access candidates")
    gp.add_argument("directory");scope(gp);gp.add_argument("--max-events",type=int,default=50000);gp.add_argument("--max-nodes",type=int,default=1000);gp.add_argument("--max-edges",type=int,default=2000);gp.add_argument("--limit",type=int,default=100);gp.add_argument("--window-seconds",type=int,default=300);gp.add_argument("-o","--output")
    pp=sub.add_parser("propose-hypotheses",help="produce structured evidence-linked review proposals")
    pp.add_argument("directory");scope(pp);pp.add_argument("--max-events",type=int,default=50000);pp.add_argument("--limit",type=int,default=30)
    vc=sub.add_parser("validate-claim",help="check a structured JSON predicate against exact case citations")
    vc.add_argument("directory");vc.add_argument("claim",type=Path);scope(vc);vc.add_argument("--max-events",type=int,default=50000)
    re=sub.add_parser("related-evidence",help="retrieve bounded additional observations for an exact citation")
    re.add_argument("directory");re.add_argument("citation");re.add_argument("--before-seconds",type=int,default=300);re.add_argument("--after-seconds",type=int,default=300);re.add_argument("--limit",type=int,default=30)
    mc=sub.add_parser("mde-context",help="inspect explicit same-alert links and separate temporal alert context")
    mc.add_argument("directory");mc.add_argument("uid");mc.add_argument("--window-seconds",type=int,default=5);mc.add_argument("--limit",type=int,default=50)
    cat=sub.add_parser("catalog",help="verify and catalog explicitly selected cases");cat.add_argument("directories",nargs="+")
    def custody_common(p):
        p.add_argument("directory");p.add_argument("ledger");p.add_argument("--trusted-key",action="append",required=True)
    ca=sub.add_parser("custody-append",help="sign and append a manifest-bound analyst statement")
    custody_common(ca);ca.add_argument("--key",required=True);ca.add_argument("--analyst",required=True);ca.add_argument("--action",required=True);ca.add_argument("--note",default="");ca.add_argument("--citation",action="append",default=[])
    cv=sub.add_parser("custody-verify",help="verify ledger signatures/hash chain against trusted public keys")
    custody_common(cv);cv.add_argument("--checkpoint");cv.add_argument("--require-current-checkpoint",action="store_true")
    cc=sub.add_parser("custody-checkpoint",help="sign a separate ledger head checkpoint")
    custody_common(cc);cc.add_argument("--key",required=True);cc.add_argument("-o","--output",required=True)
    cp=sub.add_parser("custody-package",help="make a separately manifested signed review derivative")
    custody_common(cp);cp.add_argument("--checkpoint");cp.add_argument("-o","--output",required=True)
    cvr=sub.add_parser("custody-verify-package",help="verify signed review package against original case and trusted public keys")
    cvr.add_argument("directory");cvr.add_argument("package");cvr.add_argument("--trusted-key",action="append",required=True);cvr.add_argument("--require-current-checkpoint",action="store_true");cvr.add_argument("--checkpoint",help="independently retained external checkpoint")
    vd=sub.add_parser("verify-derivative",help="verify report outputs against their separate manifest");vd.add_argument("directory")
    mp=sub.add_parser("mcp",help="local read-only MCP stdio server with explicitly selected cases")
    mp.add_argument("directory");mp.add_argument("--additional-case",action="append",default=[])
    mp.add_argument("--allow-model-access",action="store_true");mp.add_argument("--include-identifiers",action="store_true");mp.add_argument("--acknowledge-sensitive",action="store_true")
    ps=sub.add_parser("profile-save",help="save a reusable query scope outside the case");ps.add_argument("directory");ps.add_argument("name");scope(ps)
    pl=sub.add_parser("profile-list",help="list saved scopes");pl.add_argument("directory")
    hp=sub.add_parser("hypothesis-add",help="append a human hypothesis with exact supporting/contradicting references")
    hp.add_argument("directory");hp.add_argument("--title",required=True);hp.add_argument("--analyst",required=True);hp.add_argument("--status",choices=("open","supported","contradicted","inconclusive"),default="open");hp.add_argument("--support",action="append",default=[]);hp.add_argument("--contradict",action="append",default=[]);hp.add_argument("--note",default="")
    hl=sub.add_parser("hypothesis-list",help="list human-reviewed hypotheses");hl.add_argument("directory")
    opts = parser.parse_args(argv)
    try:
        if opts.command == "build":
            summary = build(opts.inputs, opts.output, opts.case_id, opts.timezone, opts.syslog_year,
                            strict_json(opts.mapping.read_text(encoding="utf-8")) if opts.mapping else None,
                            strict_json(opts.clock_corrections.read_text(encoding="utf-8")) if opts.clock_corrections else None,
                            opts.window_seconds, opts.max_records, strict_json(opts.source_config.read_text(encoding="utf-8")) if opts.source_config else None, opts.resume, compact=opts.compact, auto_detect=opts.auto_detect, ioc_index=opts.ioc_index)
            print(json.dumps({k: summary[k] for k in ("case_id", "status", "event_count", "undated_observation_count", "rejection_count",
                                                     "skipped_count", "source_count", "correlation_count")}, indent=2))
            print(f"Case bundle: {opts.output}")
            return 2 if summary["status"] != "complete" else 0
        if opts.command=="artifacthog-build":
            from .artifacthog import import_artifacthog
            summary=import_artifacthog(opts.directory,opts.output,opts.case_id,opts.max_records,opts.resume)
            print(json.dumps({k:summary[k] for k in ("case_id","status","event_count","rejection_count","upstream_derivative")},indent=2))
            return 2 if summary["status"]!="complete" else 0
        if opts.command=="inspect-inputs":
            from .pipeline import inspect_inputs
            print(json.dumps(inspect_inputs(opts.inputs),indent=2));return 0
        if opts.command=="traffic":
            from .traffic import analyze
            filters={k:getattr(opts,k) for k in ("product","log_type","method","status","action","resource","ip","role","source") if getattr(opts,k)}
            print(json.dumps(analyze(opts.directory,filters,opts.max_scan,opts.limit,opts.bucket_seconds),indent=2));return 0
        if opts.command=="multisource":
            from .multisource import correlate
            fields=("host","kind","user","provider","ip","start","end","q","uid","group","alert_id")
            scope_values={k:getattr(opts,k) for k in fields if getattr(opts,k)}
            policy=strict_json(opts.policy.read_text(encoding="utf-8")) if opts.policy else None
            print(json.dumps(correlate(opts.directory,scope_values,policy,opts.max_events,opts.window_seconds,opts.limit),indent=2));return 0
        if opts.command in {"hunt","hunt-save","hunt-list"}:
            from .hunting import hunt,MAX_SPEC_BYTES
            from .review import save_hunt,list_hunts,get_hunt
            def load_text(path):
                with path.open("rb") as f:b=f.read(MAX_SPEC_BYTES+1)
                if len(b)>MAX_SPEC_BYTES:raise ValueError("hunt input exceeds size policy")
                return b.decode("utf-8-sig")
            def load_json(path):return strict_json(load_text(path))
            if opts.command=="hunt-list":result=list_hunts(opts.directory)
            elif opts.command=="hunt-save":result=save_hunt(opts.directory,opts.name,load_json(opts.spec))
            else:
                if opts.saved or opts.spec:
                    if opts.scope_file or opts.field_map or opts.confirm_logsource:raise ValueError("scope/mapping belong inside saved or JSON specification")
                    spec=get_hunt(opts.directory,opts.saved) if opts.saved else load_json(opts.spec)
                elif opts.ioc_file:
                    if opts.field_map or opts.confirm_logsource:raise ValueError("Sigma options require --sigma-rule")
                    content=load_text(opts.ioc_file)
                    if content.lstrip().startswith("["):items=strict_json(content)
                    else:
                        items=[]
                        for line in content.splitlines():
                            if not line.strip() or line.lstrip().startswith("#"):continue
                            kind,sep,value=line.strip().partition(":")
                            if not sep:raise ValueError("IOC lines require type:value")
                            items.append({"type":kind,"value":value})
                    spec={"mode":"ioc","indicators":items,"scope":load_json(opts.scope_file) if opts.scope_file else {}}
                else:
                    content=load_text(opts.sigma_rule)
                    spec={"mode":"sigma","rule":strict_json(content) if content.lstrip().startswith("{") else content,
                          "scope":load_json(opts.scope_file) if opts.scope_file else {},
                          "field_map":load_json(opts.field_map) if opts.field_map else {},
                          "logsource_confirmed":opts.confirm_logsource}
                result=hunt(opts.directory,spec,opts.max_scan,opts.limit,indexed_full=opts.indexed_full)
            print(json.dumps(result,indent=2));return 0
        if opts.command=="observations":
            from .investigation import CaseView
            from .udm_search import query
            with CaseView(opts.directory).open() as db:result=query(db,{k:getattr(opts,k) for k in ("log_type","method","code","action_class","ip","role","uid") if getattr(opts,k)},opts.limit,opts.offset)
            print(json.dumps(result,indent=2));return 0
        if opts.command in {"query","export"}:
            from .storage import query_events,iter_events
            from .investigation import CaseView,validate_scope
            import os,tempfile
            from .normalize import canonical_json
            params=validate_scope({k:getattr(opts,k) for k in ("host","kind","user","provider","ip","start","end","q","uid","group","alert_id") if getattr(opts,k)})
            view=CaseView(opts.directory)
            if opts.command=="query":
                with view.open() as db:
                    result=query_events(db,params,opts.limit,opts.offset)
                print(json.dumps(result,indent=2));return 0
            if opts.output.resolve().is_relative_to(view.path):raise ValueError("export outside the sealed case")
            if opts.output.exists() or opts.output.is_symlink():raise ValueError("export output exists")
            fd,temp=tempfile.mkstemp(prefix=".chronoforge-export-",dir=opts.output.absolute().parent)
            try:
                with os.fdopen(fd,"w",encoding="utf-8",newline="\n") as f,view.open() as db:
                    for e in iter_events(db,params):f.write(canonical_json(e)+"\n")
                # Publish without overwriting existing output, including races.
                os.link(temp,opts.output)
            finally:Path(temp).unlink(missing_ok=True)
            return 0
        if opts.command=="serve":
            from .workspace import serve
            serve(opts.directory,opts.port,opts.compare_case,opts.custody_ledger,opts.trusted_key,opts.checkpoint);return 0
        if opts.command=="annotate":
            from .workspace import annotate
            annotate(opts.directory,opts.uid,opts.note,opts.bookmark);return 0
        if opts.command=="ai-export":
            from .interoperability import ai_export
            params={k:getattr(opts,k) for k in ("host","kind","user","provider","ip","start","end","q","uid","group","alert_id")}
            result=ai_export(opts.directory,opts.output,params,opts.max_records,opts.chunk_records,opts.chunk_bytes,opts.include_identifiers,opts.acknowledge_sensitive)
            print(json.dumps(result,indent=2));return 2 if result["status"]!="complete" else 0
        if opts.command in {"sign","verify-signature","migrate"}:
            from .interoperability import sign_manifest,verify_signature,migrate_legacy
            if opts.command=="sign":sign_manifest(opts.directory,opts.key,opts.signature)
            elif opts.command=="verify-signature":verify_signature(opts.directory,opts.key,opts.signature)
            else:migrate_legacy(opts.directory,opts.output)
            print("Completed "+opts.command);return 0
        if opts.command in {"investigate","report","compare"}:
            from .investigation import investigate,SCOPES
            from .comparison import compare
            from .reports import investigation_report,comparison_report
            params={k:getattr(opts,k) for k in SCOPES if getattr(opts,k)}
            if opts.command!="compare" and opts.profile:
                from .review import get_profile
                params={**get_profile(opts.directory,opts.profile),**params}
            settings=dict(scope=params,max_events=opts.max_events,limit=opts.limit)
            if opts.command=="compare":
                result=comparison_report(opts.left,opts.right,opts.output,opts.language,**settings) if opts.output else compare(opts.left,opts.right,**settings)
            else:
                settings.update(window_seconds=opts.window_seconds,chain_seconds=opts.chain_seconds)
                result=investigation_report(opts.directory,opts.output,opts.language,**settings) if opts.output else investigate(opts.directory,**settings)
            print(json.dumps(result,indent=2));return 2 if result["status"]!="complete" else 0
        if opts.command in {"graph","reconstruct"}:
            from .graph import reconstruct
            from .reports import graph_report
            from .investigation import SCOPES
            settings=dict(scope={k:getattr(opts,k) for k in SCOPES if getattr(opts,k)},max_events=opts.max_events,max_nodes=opts.max_nodes,max_edges=opts.max_edges,limit=opts.limit,window_seconds=opts.window_seconds)
            result=graph_report(opts.directory,opts.output,**settings) if opts.output else reconstruct(opts.directory,**settings)
            print(json.dumps(result,indent=2));return 2 if result["status"]!="complete" else 0
        if opts.command in {"propose-hypotheses","validate-claim","related-evidence"}:
            from .hypothesis import proposals,validate_claim,related_evidence
            from .investigation import SCOPES
            if opts.command=="related-evidence":
                result=related_evidence(opts.directory,opts.citation,opts.before_seconds,opts.after_seconds,opts.limit)
            else:
                params={k:getattr(opts,k) for k in SCOPES if getattr(opts,k)}
                if opts.command=="propose-hypotheses":result=proposals(opts.directory,params,opts.max_events,opts.limit)
                else:
                    if opts.claim.stat().st_size>16384:raise ValueError("claim exceeds input limit")
                    result=validate_claim(opts.directory,strict_json(opts.claim.read_text(encoding="utf-8")),opts.max_events,params)
            print(json.dumps(result,indent=2))
            return 2 if opts.command=="validate-claim" and result["status"]!="consistent_with_predicate" else 0
        if opts.command=="mde-context":
            from .mde_context import context
            print(json.dumps(context(opts.directory,opts.uid,opts.window_seconds,opts.limit),indent=2));return 0
        if opts.command=="catalog" or opts.command.startswith("custody-"):
            from . import custody
            if opts.command=="catalog":result=custody.catalog(opts.directories)
            elif opts.command=="custody-append":result=custody.append(opts.directory,opts.ledger,opts.key,opts.trusted_key,opts.analyst,opts.action,opts.note,opts.citation)
            elif opts.command=="custody-verify":result=custody.verify(opts.directory,opts.ledger,opts.trusted_key,opts.checkpoint,opts.require_current_checkpoint)
            elif opts.command=="custody-checkpoint":result=custody.checkpoint(opts.directory,opts.ledger,opts.output,opts.key,opts.trusted_key)
            elif opts.command=="custody-package":result=custody.package(opts.directory,opts.ledger,opts.output,opts.trusted_key,opts.checkpoint)
            else:result=custody.verify_package(opts.directory,opts.package,opts.trusted_key,opts.require_current_checkpoint,opts.checkpoint)
            print(json.dumps(result,indent=2));return 0
        if opts.command=="verify-derivative":
            from .reports import verify_derivative
            problems=verify_derivative(opts.directory)
            print("\n".join(problems) if problems else "Derivative outputs match their manifest.");return int(bool(problems))
        if opts.command=="mcp":
            from .mcp_server import run
            run([opts.directory,*opts.additional_case],opts.allow_model_access,opts.include_identifiers,opts.acknowledge_sensitive);return 0
        if opts.command in {"profile-save","profile-list","hypothesis-add","hypothesis-list"}:
            from .review import save_profile,list_profiles,add_hypothesis,list_hypotheses
            from .investigation import SCOPES
            if opts.command=="profile-save":result=save_profile(opts.directory,opts.name,{k:getattr(opts,k) for k in SCOPES if getattr(opts,k)})
            elif opts.command=="profile-list":result=list_profiles(opts.directory)
            elif opts.command=="hypothesis-add":result=add_hypothesis(opts.directory,opts.title,opts.analyst,opts.status,opts.support,opts.contradict,opts.note)
            else:result=list_hypotheses(opts.directory)
            print(json.dumps(result,indent=2));return 0
        problems = verify(opts.directory)
        if problems:
            print("\n".join(problems), file=sys.stderr)
            return 1
        print("All expected case output sizes and SHA-256 hashes match the manifest.")
        return 0
    except (OSError, ValueError, RuntimeError, KeyError, TypeError, OverflowError, sqlite3.Error, ImportError) as exc:
        print(f"ChronoForge: {exc}", file=sys.stderr)
        return 1
