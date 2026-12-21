"""Loopback-only indexed UI and sidecar annotation store."""
import json, secrets, sqlite3, hmac, os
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
    with closing(connect(Path(case)/"case.sqlite3",True)) as db:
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

def make_server(case,port=0,token=None):
    case=Path(case).resolve()
    problems=verify(case)
    if problems:raise ValueError("case verification failed: "+"; ".join(problems))
    if not (case/"case.sqlite3").is_file():raise ValueError("indexed workspace requires case.sqlite3 (rebuild legacy case)")
    token=token or secrets.token_urlsafe(32)
    summary=json.loads((case/"summary.json").read_text())
    template=files("chronoforge").joinpath("viewer.html").read_text(encoding="utf-8")
    initial=canonical_json({"summary":{},"events":[],"correlations":[],"process_links":[],"rejected":[],"indexed":True}).replace("<","\\u003c").replace(">","\\u003e").replace("&","\\u0026")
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
                if parts.path=="/api/notes":return self.respond(200,{"notes":notes(case)})
                if parts.path=="/api/summary":return self.respond(200,summary)
                db=connect(case/"case.sqlite3",True)
                try:
                    if parts.path=="/api/events":return self.respond(200,query_events(db,params,limit,offset))
                    tables={"/api/groups":("groups","ts,uid"),"/api/links":("links","uid"),"/api/rejected":("rejects","id")}
                    if parts.path in tables:
                        table,order=tables[parts.path]
                        rows=list(payloads(db.execute(f"SELECT payload FROM {table} ORDER BY {order} LIMIT ? OFFSET ?",(limit,offset))))
                        return self.respond(200,{"rows":rows,"total":db.execute("SELECT count(*) FROM "+table).fetchone()[0]})
                finally:db.close()
                return self.respond(404,{"error":"not found"})
            except (ValueError,TypeError,sqlite3.Error) as e:return self.respond(400,{"error":str(e)[:250]})
        def do_POST(self):
            if not self.authenticated() or self.headers.get("Origin")!=f"http://127.0.0.1:{self.server.server_port}":
                return self.respond(403,{"error":"origin/token denied"})
            if self.path!="/api/notes":return self.respond(404,{"error":"not found"})
            try:
                length=int(self.headers.get("Content-Length","0"))
                if not 1<=length<=16000:raise ValueError("invalid body length")
                body=json.loads(self.rfile.read(length));annotate(case,body["uid"],body["note"],body.get("bookmark",False))
                return self.respond(200,{"saved":True})
            except (ValueError,KeyError,TypeError,sqlite3.Error) as e:return self.respond(400,{"error":str(e)[:250]})
    server=ThreadingHTTPServer(("127.0.0.1",port),Handler)
    return server,token

def serve(case,port=0):
    server,token=make_server(case,port)
    print(f"ChronoForge workspace: http://127.0.0.1:{server.server_port}/#{token}",flush=True)
    print("Local only. Ctrl+C to stop. Keep the token private.",flush=True)
    try:server.serve_forever()
    except KeyboardInterrupt:pass
    finally:server.server_close()
