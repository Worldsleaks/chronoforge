import asyncio, importlib.util, json, os, sys, tempfile, threading, unittest
import urllib.request,urllib.error
from pathlib import Path
from chronoforge.pipeline import build,verify
from chronoforge.investigation import CaseView,investigate
from chronoforge.comparison import compare
from chronoforge.reports import investigation_report,comparison_report,verify_derivative,render_investigation
from chronoforge.review import save_profile,get_profile,add_hypothesis,list_hypotheses
from chronoforge.workspace import make_server

FIXTURE=Path(__file__).resolve().parents[1]/"examples/advanced/incident.jsonl"

class AdvancedTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.root=Path(self.temp.name)
        self.case=self.root/"case";build([FIXTURE],self.case,case_id="synthetic <script>")
    def tearDown(self):self.temp.cleanup()
    def test_synthetic_chain_mappings_and_evidence(self):
        d=investigate(self.case)
        self.assertEqual(d["status"],"complete")
        self.assertEqual(d["coverage"]["scanned_events"],13)
        self.assertEqual({m["technique_id"] for m in d["attack_candidates"]},{"T1110","T1021.004","T1059.004","T1059.001","T1053.005","T1070.001"})
        self.assertEqual(sum(m["technique_id"]=="T1070.001" for m in d["attack_candidates"]),1)
        self.assertEqual(len(d["multihost_leads"]),2)
        chain=next(r for r in d["chains"] if r["rule_id"]=="remote-access-sequence")
        self.assertEqual([len(s["evidence"]) for s in chain["steps"]],[5,1,1,1])
        with CaseView(self.case).open() as db:
            for step in chain["steps"]:
                for ref in step["evidence"]:
                    self.assertTrue(db.execute("SELECT 1 FROM events WHERE uid=?",(ref["event_uid"],)).fetchone())
        self.assertEqual(investigate(self.case),d)
    def test_scope_and_caps(self):
        d=investigate(self.case,{"host":"fictional-linux"},max_events=5,limit=1)
        self.assertEqual(d["status"],"review_required")
        self.assertEqual(d["coverage"]["omitted_events"],3)
        self.assertFalse(d["multihost_leads"])
        with self.assertRaises(ValueError):investigate(self.case,max_events=100001)
        with self.assertRaises(ValueError):investigate(self.case,{"sql":"SELECT *"})
    def test_ambiguous_guid(self):
        rows=[json.loads(line) for line in FIXTURE.read_text().splitlines()]
        dup={**rows[6],"timestamp":"2026-01-02T10:00:08Z"}
        rows.append(dup)
        # A same-time process cannot establish a strict temporal chain.
        rows.append({**rows[6],"timestamp":"2026-01-02T10:00:06Z"})
        p=self.root/"ambig.jsonl";p.write_text("".join(json.dumps(r)+"\n" for r in rows))
        case=self.root/"ambiguous";build([p],case)
        d=investigate(case)
        self.assertGreater(d["coverage"]["ambiguous_process_guid_observations"],0)
        self.assertFalse(any(c["rule_id"]=="process-network-sequence" for c in d["chains"]))
        remote=next(c for c in d["chains"] if c["rule_id"]=="remote-access-sequence")
        self.assertEqual(len(remote["steps"]),3)
    def test_time_semantics_and_windows_provider_requirements(self):
        rows=[
            {"timestamp":"2026-01-02T10:00:00Z","host":"test","user":"demo","event_code":"4624","provider":"Microsoft-Windows-Security-Auditing","LogonType":10},
            {"timestamp":"2026-01-02T10:00:01Z","host":"test","user":"demo","event_code":"4624","provider":"Demo-Security","LogonType":10},
            {"timestamp":"2026-01-02T10:00:02Z","host":"test","event_code":"13","provider":"Microsoft-Windows-Sysmon","TargetObject":r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run\Demo"},
            {"timestamp":"2026-01-02T10:00:03Z","host":"test","event_type":"process_start","process":"cmd.exe","_time_semantics":"artifact_timestamp"},
            {"timestamp":"2026-01-02T10:00:04Z","host":"test","event_code":"7045","provider":"Service Control Manager"},
            {"timestamp":"2026-01-02T10:00:05Z","host":"test","event_type":"process_start","process":"cmd.exe"},
        ]
        p=self.root/"windows.jsonl";p.write_text("".join(json.dumps(r)+"\n" for r in rows))
        case=self.root/"windows";build([p],case)
        d=investigate(case)
        self.assertEqual([x["technique_id"] for x in d["attack_candidates"]],["T1021.001","T1547.001","T1543.003","T1059.003"])
        self.assertEqual(d["coverage"]["non_occurrence_observations"],1)
    def test_comparison_multiplicity_sources_and_caps(self):
        p=self.root/"copy.jsonl";p.write_text(FIXTURE.read_text()+FIXTURE.read_text().splitlines()[0]+"\n")
        other=self.root/"other";build([p],other)
        d=compare(self.case,other)
        self.assertEqual(d["counts"]["shared_normalized_observations"],13)
        self.assertEqual(d["counts"]["shared_exact_event_uids"],0)
        self.assertEqual(d["counts"]["right_only_observations"],1)
        self.assertEqual(compare(self.case,other,max_events=1)["status"],"review_required")
        self.assertEqual(compare(self.case,self.case)["counts"]["shared_exact_event_uids"],13)
    def test_report_and_integrity(self):
        dest=self.root/"report"
        d=investigation_report(self.case,dest,"es")
        self.assertEqual(verify_derivative(dest),[])
        html=(dest/"technical.html").read_text()
        self.assertNotIn("<script>",html)
        self.assertIn("&lt;script&gt;",html)
        self.assertIn(d["attack_candidates"][0]["evidence"][0]["citation_id"],html)
        with self.assertRaises(ValueError):investigation_report(self.case,self.case/"report")
        (dest/"technical.html").write_text("changed")
        self.assertTrue(verify_derivative(dest))
        self.assertEqual(verify(self.case),[])
        cp=self.root/"comparison";comparison_report(self.case,self.case,cp)
        self.assertEqual(verify_derivative(cp),[])
    def test_tampering_and_review_sidecar(self):
        view=CaseView(self.case)
        d=investigate(view);uid=d["attack_candidates"][0]["evidence"][0]["citation_id"]
        save_profile(view,"triage",{"host":"fictional-linux"})
        self.assertEqual(get_profile(view,"triage"),{"host":"fictional-linux"})
        add_hypothesis(view,"Review remote access","analyst","supported",[uid],[],"not a compromise conclusion")
        self.assertEqual(list_hypotheses(view)[0]["support"],[uid])
        with self.assertRaises(ValueError):add_hypothesis(view,"Unknown","analyst","supported",["f"*64],[])
        self.assertEqual(verify(self.case),[])
        with (self.case/"summary.json").open("a") as f:f.write(" ")
        with self.assertRaises(ValueError):investigate(view)
        with self.assertRaises(ValueError):investigate(self.case)
    def test_loopback_advanced(self):
        server,token=make_server(self.case,compare_case=self.case)
        t=threading.Thread(target=server.serve_forever,daemon=True);t.start()
        base=f"http://127.0.0.1:{server.server_port}"
        def request(path,auth=True,body=None):
            headers={"X-ChronoForge-Token":token} if auth else {}
            if body is not None:headers.update({"Content-Type":"application/json","Origin":base})
            req=urllib.request.Request(base+path,headers=headers,data=json.dumps(body).encode() if body is not None else None)
            with urllib.request.urlopen(req,timeout=10) as f:return json.load(f)
        try:
            with self.assertRaises(urllib.error.HTTPError) as err:request("/api/investigation",False)
            self.assertEqual(err.exception.code,403)
            self.assertEqual(request("/api/investigation")["coverage"]["scanned_events"],13)
            self.assertEqual(request("/api/compare")["counts"]["shared_exact_event_uids"],13)
            self.assertIn("Informe ejecutivo",request("/api/report?language=es&report_kind=executive")["html"])
            self.assertTrue(request("/api/profiles",body={"name":"web","scope":{"host":"fictional-linux"}})["saved"])
            self.assertEqual(request("/api/profiles")["profiles"][0]["name"],"web")
            with self.assertRaises(urllib.error.HTTPError):request("/api/investigation?max_events=20001")
            self.assertEqual(verify(self.case),[])
        finally:server.shutdown();server.server_close();t.join()

    @unittest.skipUnless(importlib.util.find_spec("mcp"),"optional MCP SDK not installed")
    def test_mcp_stdio_protocol(self):
        from mcp import ClientSession,StdioServerParameters
        from mcp.client.stdio import stdio_client
        from chronoforge.mcp_server import make_mcp
        with self.assertRaises(ValueError):make_mcp([self.case])
        with self.assertRaises(ValueError):make_mcp([self.case],True,True)
        async def run():
            cfg=StdioServerParameters(command=sys.executable,args=["-m","chronoforge","mcp",str(self.case),"--additional-case",str(self.case),"--allow-model-access"],env=os.environ.copy())
            async with stdio_client(cfg) as (read,write):
                async with ClientSession(read,write) as session:
                    await session.initialize()
                    ts=await session.list_tools()
                    self.assertEqual(len(ts.tools),8)
                    self.assertTrue(all(tool.annotations.readOnlyHint for tool in ts.tools))
                    async def call(name,args):
                        out=await session.call_tool(name,args)
                        self.assertFalse(out.isError)
                        return json.loads(out.content[0].text)
                    cases=await call("list_cases",{})
                    self.assertEqual(len(cases["cases"]),2)
                    d=await call("search_events",{"case_alias":"case-1"})
                    self.assertEqual(d["total"],13)
                    self.assertNotIn("fictional-linux",json.dumps(d))
                    self.assertNotIn("192.0.2.42",json.dumps(d))
                    self.assertNotIn("<script>",json.dumps(d))
                    e=await call("get_evidence",{"case_alias":"case-1","citation_id":d["events"][0]["citation_id"]})
                    self.assertEqual(e["event"],d["events"][0])
                    inv=await call("investigation",{"case_alias":"case-1"})
                    self.assertTrue(inv["chains"])
                    self.assertNotIn("fictional-linux",json.dumps(inv))
                    cp=await call("compare_cases",{"left_alias":"case-1","right_alias":"case-2"})
                    self.assertEqual(cp["counts"]["shared_exact_event_uids"],13)
                    proposed=await call("propose_hypotheses",{"case_alias":"case-1"})
                    self.assertTrue(proposed["proposals"])
                    checked=await call("validate_claim",{"case_alias":"case-1","claim":proposed["proposals"][0]["claim"]})
                    self.assertIn(checked["status"],{"consistent_with_predicate","inconclusive","inconsistent"})
                    denied=await call("validate_claim",{"case_alias":"case-1","claim":{"type":"event_fields","citation_id":d["events"][0]["citation_id"],"expected":{"host":"fictional-linux"}}})
                    self.assertIn("error",denied)
                    related=await call("related_evidence",{"case_alias":"case-1","citation_id":d["events"][0]["citation_id"]})
                    self.assertNotIn("fictional-linux",json.dumps(related))
                    self.assertIn("error",await call("search_events",{"case_alias":"../../etc/passwd"}))
        asyncio.run(asyncio.wait_for(run(),30))
