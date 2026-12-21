"""Loopback-only indexed UI and sidecar annotation store."""
import json, secrets, sqlite3, hmac, os, threading
from pathlib import Path
from contextlib import closing
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from urllib.parse import urlsplit,parse_qs
from importlib.resources import files
from datetime import datetime,timezone
from .storage import connect,query_events,payloads
from .pipeline import verify
from .normalize import canonical_json

def notes_path(case):
    case=Path(case)
    return case.parent/(case.name+".notes.sqlite3")
def annotate(case,uid,note,bookmark=False):
    if not isinstance(note,str) or len(note)>4000 or not isinstance(bookmark,bool):raise ValueError("invalid note/bookmark")
    from .investigation import case_view
    view=case_view(case);case=view.path
    with view.open() as db:
        if not db.execute("SELECT 1 FROM events WHERE uid=?",(uid,)).fetchone():raise ValueError("unknown event UID")
    path=notes_path(case)
    if path.is_symlink():raise ValueError("notes sidecar symlink")
    if not path.exists():
        try: os.close(os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600))
        except FileExistsError: pass
    if path.is_symlink():raise ValueError("notes sidecar symlink")
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS notes(uid TEXT PRIMARY KEY,note TEXT NOT NULL,bookmark INTEGER NOT NULL,updated TEXT NOT NULL)")
        db.execute("INSERT INTO notes VALUES(?,?,?,?) ON CONFLICT(uid) DO UPDATE SET note=excluded.note,bookmark=excluded.bookmark,updated=excluded.updated",(uid,note,int(bookmark),datetime.now(timezone.utc).isoformat()))
def notes(case):
    path=notes_path(case)
    if not path.exists():return []
    if path.is_symlink():raise ValueError("notes sidecar symlink")
    db=connect(path,True)
    try:return [{"uid":uid,"note":note,"bookmark":bool(bookmark),"updated":updated} for uid,note,bookmark,updated in db.execute("SELECT uid,note,bookmark,updated FROM notes ORDER BY updated DESC LIMIT 10000")]
    finally:db.close()

def make_server(case,port=0,token=None,compare_case=None,custody_ledger=None,trusted_keys=None,checkpoint=None):
    from .investigation import CaseView,investigate,validate_scope
    from .comparison import compare
    from .graph import reconstruct
    from .hypothesis import proposals,validate_claim,related_evidence
    from .reports import render_investigation,render_comparison
    from .review import list_profiles,save_profile,list_hypotheses,add_hypothesis
    primary=CaseView(case);second=CaseView(compare_case) if compare_case else None
    case=primary.path
    if custody_ledger:
        from .custody import verify as verify_custody
        verify_custody(primary,custody_ledger,trusted_keys or [],checkpoint)
    elif trusted_keys or checkpoint:raise ValueError("custody ledger required when supplying trust keys/checkpoint")
    cache={};lock=threading.Lock()
    def advanced(kind,params,limit):
        scope=validate_scope({k:v for k,v in params.items() if k in {"host","kind","start","end","user","ip"} and v})
        policy=(min(limit,100),int(params.get("max_events","10000")),int(params.get("window_seconds","300")),int(params.get("chain_seconds","900")))
        if policy[1]>20000:raise ValueError("workspace cap: 20000 events per case; use CLI for larger scopes")
        key=(kind,tuple(sorted(scope.items())),policy)
        with lock:
            primary.assert_current()
            if kind=="compare":
                if second is None:raise ValueError("Start serve with --compare-case to authorize a second case")
                second.assert_current()
            if key not in cache:
                if kind=="compare":data=compare(primary,second,scope,policy[1],policy[0])
                elif kind=="graph":data=reconstruct(primary,scope,policy[1],400,800,policy[0],policy[2])
                elif kind=="proposals":data=proposals(primary,scope,policy[1],min(policy[0],50))
                else:data=investigate(primary,scope,policy[1],policy[0],policy[2],policy[3])
                cache.clear();cache[key]=data
            return cache[key]
    token=token or secrets.token_urlsafe(32)
    summary={**primary.summary,"comparison_available":second is not None,"custody_available":custody_ledger is not None}
    template=files("chronoforge").joinpath("viewer.html").read_text(encoding="utf-8")
    initial=canonical_json({"summary":{},"events":[],"correlations":[],"process_links":[],"rejected":[],"undated":[],"indexed":True}).replace("<","\\u003c").replace(">","\\u003e").replace("&","\\u0026")
    page=template.replace("/*__CASE_JSON__*/",initial).encode()
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def respond(self,code,body,content_type="application/json; charset=utf-8"):
            if not isinstance(body,bytes):body=canonical_json(body).encode()
            self.send_response(code);self.send_header("Content-Type",content_type);self.send_header("Content-Length",str(len(body)))
            self.send_header("Cache-Control","no-store");self.send_header("X-Content-Type-Options","nosniff")
            self.send_header("Referrer-Policy","no-referrer");self.send_header("X-Frame-Options","DENY")
            self.end_headers();self.wfile.write(body)
        def allowed_host(self):
            return self.headers.get("Host")==f"127.0.0.1:{self.server.server_port}"
        def authenticated(self):
            return self.allowed_host() and hmac.compare_digest(self.headers.get("X-ChronoForge-Token",""),token)
        def do_GET(self):
            if not self.allowed_host():return self.respond(403,{"error":"host denied"})
            parts=urlsplit(self.path)
            if parts.path=="/":return self.respond(200,page,"text/html; charset=utf-8")
            if not self.authenticated():return self.respond(403,{"error":"workspace token required"})
            try:
                params={k:v[-1] for k,v in parse_qs(parts.query).items()}
                limit=int(params.pop("limit","100"));offset=int(params.pop("offset","0"))
                if not 1<=limit<=1000 or offset<0:raise ValueError("invalid pagination")
                primary.assert_current()
                if parts.path=="/api/traffic":
                    from .traffic import analyze
                    cap=int(params.pop("max_scan","50000"));bucket=int(params.pop("bucket_seconds","60"))
                    if cap>100000:raise ValueError("workspace traffic cap: 100000 records")
                    return self.respond(200,analyze(primary,params,cap,min(limit,100),bucket))
                if parts.path=="/api/multisource":
                    from .multisource import correlate
                    cap=int(params.pop("max_events","20000"));win=int(params.pop("window_seconds","30"))
                    if cap>50000:raise ValueError("workspace correlation cap: 50000 events")
                    return self.respond(200,correlate(primary,params,None,cap,win,min(limit,100)))
                if parts.path=="/api/proposals":return self.respond(200,advanced("proposals",params,limit))
                if parts.path=="/api/related-evidence":return self.respond(200,related_evidence(primary,params["citation"],int(params.get("before_seconds","300")),int(params.get("after_seconds","300")),min(limit,50)))
                if parts.path=="/api/case-catalog":
                    if second:second.assert_current()
                    return self.respond(200,{"cases":[primary.info()]+([second.info()] if second else [])})
                if parts.path=="/api/custody":
                    if not custody_ledger:raise ValueError("Start serve with --custody-ledger and trusted public keys")
                    data=verify_custody(primary,custody_ledger,trusted_keys,checkpoint)
                    return self.respond(200,{"verification":data["verification"],"entries":data["entries"][offset:offset+min(limit,100)],"total":len(data["entries"]),"offset":offset})
                if parts.path=="/api/mde-context":
                    from .mde_context import context
                    return self.respond(200,context(primary,params["uid"],int(params.get("window_seconds","5")),min(limit,100)))
                if parts.path=="/api/graph":return self.respond(200,advanced("graph",params,limit))
                if parts.path=="/api/investigation":return self.respond(200,advanced("investigate",params,limit))
                if parts.path=="/api/compare":return self.respond(200,advanced("compare",params,limit))
                if parts.path=="/api/report":
                    language=params.pop("language","en");kind=params.pop("report_kind","technical")
                    if language not in {"en","es"} or kind not in {"technical","executive","comparison"}:raise ValueError("invalid report format")
                    data=advanced("compare" if kind=="comparison" else "investigate",params,limit)
                    html=render_comparison(data,language) if kind=="comparison" else render_investigation(data,kind=="technical",language)
                    return self.respond(200,{"html":html})
                if parts.path=="/api/hunt-profiles":
                    from .review import list_hunts,get_hunt
                    return self.respond(200,{"spec":get_hunt(primary,params["name"])} if "name" in params else {"hunts":list_hunts(primary)})
                if parts.path=="/api/profiles":return self.respond(200,{"profiles":list_profiles(primary)})
                if parts.path=="/api/hypotheses":return self.respond(200,{"hypotheses":list_hypotheses(primary)})
                if parts.path=="/api/notes":return self.respond(200,{"notes":notes(case)})
                if parts.path=="/api/summary":return self.respond(200,summary)
                result=None
                with primary.open() as db:
                    if parts.path=="/api/events":result=query_events(db,validate_scope(params),limit,offset)
                    if parts.path=="/api/observations":
                        from .udm_search import query
                        result=query(db,params,limit,offset)
                    tables={"/api/groups":("groups","ts,uid"),"/api/links":("links","uid"),"/api/rejected":("rejects","id")}
                    if parts.path in tables:
                        table,order=tables[parts.path]
                        where="";args=[]
                        if table=="groups" and params.get("quality"):
                            quality=params["quality"]
                            if quality not in {"single_source_context","cross_source_observation"}:raise ValueError("invalid correlation quality")
                            where=" WHERE coalesce(json_extract(payload,'$.quality'),CASE WHEN json_extract(payload,'$.source_count')=1 THEN 'single_source_context' ELSE 'cross_source_observation' END)=?"
                            args=[quality]
                        rows=list(payloads(db.execute(f"SELECT payload FROM {table}"+where+f" ORDER BY {order} LIMIT ? OFFSET ?",(*args,limit,offset))))
                        result={"rows":rows,"total":db.execute("SELECT count(*) FROM "+table+where,args).fetchone()[0]}
                if result is not None:return self.respond(200,result)
                return self.respond(404,{"error":"not found"})
            except (ValueError,TypeError,sqlite3.Error,OSError,KeyError,OverflowError) as e:return self.respond(400,{"error":str(e)[:250]})
        def do_POST(self):
            if not self.authenticated() or self.headers.get("Origin")!=f"http://127.0.0.1:{self.server.server_port}":
                return self.respond(403,{"error":"origin/token denied"})
            if self.path not in {"/api/notes","/api/profiles","/api/hypotheses","/api/claim-check","/api/hunt","/api/hunt-profiles"}:return self.respond(404,{"error":"not found"})
            try:
                length=int(self.headers.get("Content-Length","0"))
                if not 1<=length<=(70000 if self.path in {"/api/hunt","/api/hunt-profiles"} else 16000):raise ValueError("invalid body length")
                from .adapters import strict_json
                body=strict_json(self.rfile.read(length));primary.assert_current()
                if not isinstance(body,dict):raise ValueError("JSON object required")
                if self.path=="/api/hunt":
                    from .hunting import hunt
                    cap=body.get("max_scan",50000);limit=body.get("limit",100)
                    if type(cap) is not int or not 1<=cap<=100000 or type(limit) is not int or not 1<=limit<=200:raise ValueError("workspace hunt bounds outside policy")
                    return self.respond(200,hunt(primary,body["spec"],cap,limit,indexed_full=body.get("indexed_full",False)))
                if self.path=="/api/hunt-profiles":
                    from .review import save_hunt
                    return self.respond(200,save_hunt(primary,body["name"],body["spec"]))
                if self.path=="/api/claim-check":
                    cap=body.get("max_events",10000)
                    if type(cap) is not int or not 1<=cap<=20000:raise ValueError("workspace claim validation cap: 20000 events")
                    return self.respond(200,validate_claim(primary,body["claim"],cap,body.get("scope")))
                if self.path=="/api/profiles":save_profile(primary,body["name"],body["scope"])
                elif self.path=="/api/hypotheses":add_hypothesis(primary,body["title"],body["analyst"],body["status"],body.get("support",[]),body.get("contradict",[]),body.get("note",""))
                else:annotate(primary,body["uid"],body["note"],body.get("bookmark",False))
                return self.respond(200,{"saved":True})
            except (ValueError,KeyError,TypeError,sqlite3.Error,OSError,OverflowError,RecursionError) as e:return self.respond(400,{"error":str(e)[:250]})
    server=ThreadingHTTPServer(("127.0.0.1",port),Handler)
    return server,token

def serve(case,port=0,compare_case=None,custody_ledger=None,trusted_keys=None,checkpoint=None):
    server,token=make_server(case,port,compare_case=compare_case,custody_ledger=custody_ledger,trusted_keys=trusted_keys,checkpoint=checkpoint)
    print(f"ChronoForge workspace: http://127.0.0.1:{server.server_port}/#{token}",flush=True)
    print("Local only. Ctrl+C to stop. Keep the token private.",flush=True)
    try:server.serve_forever()
    except KeyboardInterrupt:pass
    finally:server.server_close()
