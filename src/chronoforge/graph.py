"""Bounded evidence graph and corroborated cross-host remote-access candidates.

Nodes/edges summarize recorded data, not a causal attack graph. No execution,
fuzzy identity merging, IP ownership inference, or attribution.
"""
from collections import Counter,defaultdict
from bisect import bisect_left
from .investigation import case_view,validate_scope,digest,feature,bounds,_remote,_network,NOTICE
from .storage import filters,payloads,ns_interval
from .normalize import addresses,canonical_json

MAX_NODES=5000
MAX_EDGES=10000
MAX_EDGE_REFS=8
MAX_ROUTES=100
GRAPH_NOTICE=NOTICE+" Graph edges represent recorded roles/relationships; IP addresses, names and accounts are not globally unique. Cross-host candidates require scoped address corroboration; NAT, reuse, shared services and clock differences remain alternatives."

def label(value):
    if not isinstance(value,str) or not value or len(value)>512:return None
    return value

def clean_resource(value):
    if isinstance(value,str):return label(value)
    if isinstance(value,(dict,list)):
        s=canonical_json(value)
        return s if len(s)<=512 else None
    return None

class Graph:
    def __init__(self,node_cap,edge_cap):
        self.node_cap=node_cap;self.edge_cap=edge_cap;self.nodes={};self.edges={};self.omitted=0;self.extra_refs=0
    @staticmethod
    def node(kind,value,key):
        if not value:return None
        return {"id":digest([kind,key]),"kind":kind,"label":value}
    def add(self,a,b,relationship,e):
        if not a or not b or a["id"]==b["id"]:return
        ident=digest([a["id"],b["id"],relationship])
        if ident not in self.edges:
            needed=sum(x["id"] not in self.nodes for x in (a,b))
            if len(self.edges)>=self.edge_cap or len(self.nodes)+needed>self.node_cap:
                self.omitted+=1;return
            self.nodes.setdefault(a["id"],a);self.nodes.setdefault(b["id"],b)
            self.edges[ident]={"id":ident,"source":a["id"],"target":b["id"],"relationship":relationship,"count":0,
                "first_utc":e.ts,"last_utc":e.ts,"evidence":[]}
        x=self.edges[ident];x["count"]+=1;x["last_utc"]=e.ts
        if len(x["evidence"])<MAX_EDGE_REFS:x["evidence"].append(e.reference())
        else:self.extra_refs+=1

def enterprise_metadata(row):
    raw=row.get("raw")
    if not isinstance(raw,dict):return {}
    m=raw.get("_enterprise")
    # Only explicit enterprise adapters may supply the mapped data. The
    # vendor data itself remains untrusted and may be incorrect.
    from .enterprise import ADAPTERS
    adapter=row["provenance"]["adapter"]
    return m if adapter in ADAPTERS and isinstance(m,dict) and m.get("adapter")==adapter else {}

def add_event(graph,e,m):
    node=graph.node
    # Account names are explicitly scoped to a recorded host or to an
    # issuer/tenant + stable ID. A generic name cannot link two hosts.
    h=node("host",e.host,e.host_key)
    uid=label(m.get("principal_id"));tenant=label(m.get("tenant_id"))
    if uid and tenant and e.adapter in {"entra-signin","entra-audit","aws-cloudtrail","gcp-audit"}:
        issuer={"entra-signin":"entra","entra-audit":"entra","aws-cloudtrail":"aws","gcp-audit":"gcp"}[e.adapter]
        u=node("identity",e.user or uid,[issuer,tenant,uid])
    else:u=node("account",e.user,[e.host_key or e.source_path,e.user])
    if e.guid and e.host_key:
        p=node("process",e.process or e.guid,[e.host_key,e.guid_key])
    elif e.adapter=="mde-timeline":
        candidate=m.get("process_candidate")
        # A recorded tuple groups observations, not a verified process instance.
        if isinstance(candidate,dict) and label(candidate.get("key")):
            p=node("process_candidate",e.process or "Reported PID "+str(candidate.get("pid")),candidate["key"])
        else:p=node("process_label",e.process,[e.source_path,e.host_key,e.process])
    else:p=node("process_observation",e.process,e.uid)
    f=node("sha256",e.sha,e.sha)
    graph.add(h,u,"recorded-account-on-host",e)
    graph.add(h,p,"recorded-process-on-host",e)
    graph.add(u,p,"recorded-account-and-process",e)
    graph.add(p or h,f,"recorded-file-hash",e)
    src=[node("ip",ip,ip) for ip in sorted(set(e.src))]
    dst=[node("ip",ip,ip) for ip in sorted(set(e.dst))]
    for n in src:graph.add(h or u,n,"observed-source-address",e)
    for n in dst:graph.add(h or u,n,"observed-destination-address",e)
    if _network(e) or e.kind in {"network_connection_failed","network_observation","firewall_flow","http_request"}:
        if len(src)==1 and len(dst)==1:graph.add(src[0],dst[0],"recorded-"+e.kind,e)
        if p:
            for n in dst:graph.add(p,n,"recorded-destination-with-process",e)
    resource=clean_resource(m.get("resource"))
    if resource:
        r=node("resource",resource,[e.provider,tenant or e.source_path,resource])
        graph.add(u or h,r,"recorded-resource-activity",e)
    # Retain hashes and IP roles only when an event supplies a related node;
    # no isolated node guessed from missing contextual fields.

def bindings(e,m):
    if not e.chronological:return []
    out=[]
    if e.adapter=="mde-network" and e.host_key:
        for ip in addresses(m.get("local_ips"))[:16]:out.append((ip,e.host_key,e.host,"device-local-address"))
    if e.adapter=="chronicle-udm" and e.kind=="network_connection":
        for key,ips,role in (("source_host","local_ips","UDM-principal-address"),("target_host","target_ips","UDM-target-address")):
            host=label(m.get(key))
            if host:
                for ip in addresses(m.get(ips))[:16]:out.append((ip,host.casefold(),host,role))
    return out

def outbound(e,m):
    if not e.chronological or not e.host_key or len(e.src)!=1 or len(e.dst)!=1 or e.src==e.dst:return False
    if e.adapter=="mde-network":return e.kind=="network_connection" and m.get("direction")=="outbound"
    if e.adapter=="chronicle-udm":return e.kind=="network_connection" and label(m.get("source_host")) and m["source_host"].casefold()==e.host_key
    return False

def remote_routes(observations,window,limit):
    # IP bindings only from explicit endpoint/UDM role observations, never
    # arbitrary WAF/firewall observer hostnames. An IP is disqualified if
    # multiple hosts claim it anywhere in the scanned scope.
    bind=defaultdict(list);hosts=defaultdict(set);routes=defaultdict(list);auth=[]
    stats=Counter()
    for e,m in observations:
        for ip,h,original,role in bindings(e,m):
            hosts[ip].add(h);bind[ip].append((e,h,original,role))
        if _remote(e) and e.host_key and len(e.src)==1:auth.append(e)
    indexed={ip:([x[0].ts for x in v],v) for ip,v in bind.items()}
    for e,m in observations:
        if not outbound(e,m):continue
        src,dst=e.src[0],e.dst[0]
        if hosts[src]!={e.host_key} or len(hosts[dst])!=1:
            stats["flow_address_ambiguity_or_missing_binding"]+=1;continue
        target=next(iter(hosts[dst]))
        if target==e.host_key:continue
        routes[(target,src)].append((e,dst))
    route_ix={k:([x[0].ts for x in v],v) for k,v in routes.items()}
    returned=[];total=0
    for login in auth:
        stamps,rows=route_ix.get((login.host_key,login.src[0]),([],[]))
        i=bisect_left(stamps,login.ts)
        if not i:
            stats["remote_logon_without_prior_corroborated_flow"]+=1;continue
        # Latest eligible flow only; reject equal-time alternatives and
        # more than 100 competing observations rather than guessing.
        flow,dst=rows[i-1]
        if not 0<ns_interval(flow.ts,login.ts)<=window*1000000000:
            stats["remote_logon_without_prior_corroborated_flow"]+=1;continue
        lo=max(0,i-MAX_ROUTES)
        if lo and ns_interval(rows[lo-1][0].ts,login.ts)<=window*1000000000:
            stats["ambiguous_route_window"]+=1;continue
        recent=[x for x in rows[lo:i] if 0<ns_interval(x[0].ts,login.ts)<=window*1000000000]
        if len({(x.host_key,d) for x,d in recent})>1 or (i>1 and rows[i-2][0].ts==flow.ts):
            stats["ambiguous_route_window"]+=1;continue
        bs,br=indexed[dst];j=bisect_left(bs,login.ts)
        candidates=[x for x in br[max(0,j-MAX_ROUTES):min(len(br),j+MAX_ROUTES)] if x[0].uid not in {flow.uid,login.uid}]
        if not candidates:
            stats["remote_logon_without_nearby_target_binding"]+=1;continue
        target_ref=min(candidates,key=lambda x:(abs(ns_interval(x[0].ts,login.ts)),x[0].uid))
        if abs(ns_interval(target_ref[0].ts,login.ts))>window*1000000000:
            stats["remote_logon_without_nearby_target_binding"]+=1;continue
        if target_ref[1]!=login.host_key:continue
        total+=1
        if len(returned)>=limit:continue
        returned.append({"candidate_id":digest(["corroborated-remote-access",flow.uid,login.uid,target_ref[0].uid]),
            "rule":"corroborated-remote-access","source_host":flow.host,"target_host":login.host,
            "source_ip":flow.src[0],"target_ip":dst,"technique_id":_remote(login),
            "assessment":"unconfirmed cross-host remote-access hypothesis",
            "basis":"Earlier explicitly oriented network observation; later remote logon from matching source address on distinctly recorded target host; target address corroborated by a nearby separate role observation. No session identifier or causality asserted.",
            "alternatives":["Authorized administration","Shared infrastructure or NAT not visible in the selected evidence","IP reuse, clock correction or collection gaps"],
            "evidence":[{**flow.reference(),"role":"prior network observation"},{**login.reference(),"role":"later remote logon"},{**target_ref[0].reference(),"role":"target address corroboration: "+target_ref[3],"bound_host":target_ref[2]}]})
    stats["scoped_conflicting_ip_bindings"]=sum(len(v)>1 for v in hosts.values())
    stats["remote_logons_examined"]=len(auth)
    stats["candidate_count"]=total;stats["returned_candidates"]=len(returned);stats["omitted_candidates"]=total-len(returned)
    return returned,dict(stats)

def reconstruct(case,scope=None,max_events=50000,max_nodes=1000,max_edges=2000,limit=100,window_seconds=300):
    bounds(max_events,limit,window_seconds)
    if type(max_nodes) is not int or not 1<=max_nodes<=MAX_NODES or type(max_edges) is not int or not 1<=max_edges<=MAX_EDGES:
        raise ValueError("graph limits outside policy")
    view=case_view(case);scope=validate_scope(scope);where,args=filters(scope)
    graph=Graph(max_nodes,max_edges);counters=Counter();observations=[]
    with view.open() as db:
        total=db.execute("SELECT count(*) FROM events"+where,args).fetchone()[0]
        for row in payloads(db.execute("SELECT payload FROM events"+where+" ORDER BY ts,uid LIMIT ?",[*args,max_events])):
            e=feature(row,counters);m=enterprise_metadata(row)
            add_event(graph,e,m)
            # Do not retain raw records or unrelated metadata for path reconstruction.
            reduced={k:label(m.get(k)) for k in ("source_host","target_host","direction")}
            for k in ("local_ips","target_ips"):
                values=m.get(k)
                if isinstance(values,list):
                    if len(values)>16:counters["omitted_binding_ip_values"]+=len(values)-16
                    reduced[k]=addresses(values[:16])
            observations.append((e,reduced))
    candidates,route_stats=remote_routes(observations,window_seconds,limit)
    degree=Counter()
    for edge in graph.edges.values():
        degree[edge["source"]]+=1;degree[edge["target"]]+=1
    nodes=sorted(({**n,"degree":degree[n["id"]]} for n in graph.nodes.values()),key=lambda n:(-n["degree"],n["id"]))
    coverage={"scope":scope,"matched_events":total,"scanned_events":len(observations),"omitted_events":total-len(observations),
       "nodes":len(nodes),"edges":len(graph.edges),"omitted_edge_observations":graph.omitted,"edge_reference_samples_omitted":graph.extra_refs,
       "route_review":route_stats,**dict(counters)}
    partial=bool(total>len(observations) or graph.omitted or graph.extra_refs or route_stats["omitted_candidates"] or view.summary["status"]!="complete" or counters)
    view.assert_current()
    return {"schema_version":"chronoforge.graph/1","case":view.info(),"status":"review_required" if partial else "complete",
            "notice":GRAPH_NOTICE,"policy":{"max_events":max_events,"max_nodes":max_nodes,"max_edges":max_edges,"max_route_candidates":limit,"window_seconds":window_seconds,"edge_reference_cap":MAX_EDGE_REFS},
            "coverage":coverage,"nodes":nodes,"edges":list(graph.edges.values()),"remote_access_candidates":candidates}
