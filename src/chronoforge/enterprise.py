"""Explicit offline enterprise export adapters (documented subsets).

No vendor APIs, automatic schema guessing, credentials, or network access.
Original records are retained; normalized fields carry conservative semantics.
"""
import json,re,hashlib
from datetime import datetime,timezone,timedelta
from .adapters import records as base_records,strict_json,MAX_LINE
from .normalize import lookup,scalar,addresses,canonical_json

ADAPTERS={"mde-timeline","mde-process","mde-network","mde-logon","entra-signin","entra-audit","chronicle-udm",
          "arcsight-cef","arcsight-csv","splunk-json","elastic-ecs","fortigate","web-access-json","gcp-http",
          "aws-cloudtrail","azure-activity","gcp-audit","linux-auditd","kubernetes-audit"}

def get(row,*keys):return lookup(row,keys)
def require(row,*keys):
    value=get(row,*keys)
    if scalar(value) is None:raise ValueError("required scalar field missing: "+keys[0])
    return value
def ns_epoch(seconds,nanos=0):
    if not re.fullmatch(r"-?\d{1,12}",str(seconds)) or not re.fullmatch(r"\d{1,9}",str(nanos)):raise ValueError("invalid explicit epoch")
    n=int(nanos)
    if not 0<=n<1000000000:raise ValueError("invalid nanoseconds")
    dt=datetime(1970,1,1,tzinfo=timezone.utc)+timedelta(seconds=int(seconds))
    return dt.isoformat(timespec="seconds").replace("+00:00",f".{n:09d}Z")
def decimal_epoch(v):
    m=re.fullmatch(r"(\d{1,12})(?:\.(\d{1,9}))?",str(v))
    if not m:raise ValueError("invalid epoch seconds")
    return ns_epoch(m[1],(m[2] or "").ljust(9,"0"))
def millis(v):
    if not re.fullmatch(r"\d{1,15}",str(v)):raise ValueError("expected integer epoch milliseconds")
    n=int(v);return ns_epoch(n//1000,n%1000*1000000)
def stamp(v):
    if isinstance(v,dict):
        return ns_epoch(v.get("seconds"),v.get("nanos",0))
    return v
def account(row,prefix=""):
    name=scalar(get(row,prefix+"AccountName"));domain=scalar(get(row,prefix+"AccountDomain"))
    return domain+"\\"+name if name and domain else name
def process_id(namespace,device,v):
    a=scalar(device);b=scalar(v)
    # Scope vendor process keys to a device; never make a PID a creation identity.
    if not a or not b or len(a)>512 or len(b)>512:return None
    return namespace+":"+hashlib.sha256(canonical_json([a,b]).encode()).hexdigest()
def outcome(v):
    s=(scalar(v) or "").casefold()
    return "success" if s in {"success","succeeded","successful","ok"} else "failure" if s in {"failure","failed","denied","error"} else "unknown"
def result(raw,adapter,ts,kind,provider,meta=None,semantics="source_record_time",**fields):
    # Explicit field names take precedence; preserve the untouched source record.
    return {"timestamp":ts,"event_type":kind,"provider":provider,**fields,
            "_time_semantics":semantics,"_enterprise":{"adapter":adapter,**(meta or {})},"_enterprise_original":raw}

def mde_timeline(row):
    """Defender device timeline CSV, distinct from advanced hunting tables.

    Keep marker/technique records as vendor observations, not verdicts. The
    original spaced-header export survives verbatim as parsed CSV cells.
    """
    def v(k):return scalar(row.get(k))
    ts,host,device,action,datatype=(v(k) for k in ("Event Time","Computer Name","Machine Id","Action Type","Data Type"))
    if not all((ts,host,device,action,datatype)):
        raise ValueError("timeline requires Event Time, Computer Name, Machine Id, Action Type and Data Type")
    def acct(prefix=""):
        name=v(prefix+"Account Name");domain=v(prefix+"Account Domain")
        return domain+"\\"+name if name and domain else name
    meta={"action":action,"device_id":device,"report_id":v("Report Id"),"data_type":datatype,
          "alert_ids_raw":v("Alert Ids"),"categories_raw":v("Categories"),"severities_raw":v("Severities"),
          "is_marked_raw":v("Is Marked")}
    local,remote=v("Local IP"),v("Remote IP")
    meta.update(local_ips=addresses(local),remote_ips=addresses(remote),local_port=v("Local Port"),remote_port=v("Remote Port"),protocol=v("Protocol"))
    fields={"host":host,"event_code":action,"message":action,"user":acct("Initiating Process "),
            "process":v("Initiating Process File Name"),"pid":v("Initiating Process Id"),
            "parent_pid":v("Initiating Process Parent Id"),"command_line":v("Initiating Process Command Line"),
            "sha256":v("Initiating Process SHA256")}
    kind="mde_timeline_event"
    if action=="Alert":
        kind="mde_alert"
        # A marker may contain no id, title or severity. Never fabricate them.
        fields["message"]="Defender alert marker"
    elif action=="AntivirusDetection":
        kind="mde_antivirus_detection"
        details=row.get("Additional Fields")
        if details:
            try:parsed=strict_json(details)
            except ValueError:parsed=None
            if isinstance(parsed,dict):
                meta["antivirus"]={k:parsed[k] for k in ("ThreatName","WasExecutingWhileDetected","Action","WasRemediated","IsPassiveMode") if k in parsed and isinstance(parsed[k],(str,int,bool))}
                if scalar(parsed.get("ThreatName")):fields["message"]=scalar(parsed["ThreatName"])
            else:meta["additional_fields_status"]="unparsed"
        # File target hash is retained separately from its initiating process.
        meta["target_sha256"]=v("Sha256")
        fields["file_path"]=v("Folder Path")
    elif datatype=="Techniques":
        kind="mde_technique"
    elif action=="ProcessCreated":
        kind="process_start"
        fields.update(user=acct(),process=v("File Name"),pid=v("Process Id"),parent_pid=v("Initiating Process Id"),
                      command_line=v("Process Command Line"),file_path=v("Folder Path"),sha256=v("Sha256"))
    elif action in {"ConnectionSuccess","ConnectionFailed","InboundConnectionAccepted"}:
        direction="inbound" if action=="InboundConnectionAccepted" else "outbound"
        meta["direction"]=direction
        fields.update(source_ip=remote if direction=="inbound" else local,destination_ip=local if direction=="inbound" else remote)
        kind="network_connection_failed" if action=="ConnectionFailed" else "network_connection"
    elif action in {"LogonSuccess","LogonFailed"}:
        kind="auth_success" if action=="LogonSuccess" else "auth_failure"
        fields.update(user=acct(),source_ip=remote)
        meta.update(logon_type=v("Logon Type"),outcome="success" if action=="LogonSuccess" else "failure")
    elif action in {"FileCreated","FileDeleted","FileRenamed","FileModified"}:
        kind={"FileCreated":"file_create","FileDeleted":"file_delete","FileRenamed":"file_rename","FileModified":"file_modify"}[action]
        fields["file_path"]=v("Folder Path")
        meta["target_sha256"]=v("Sha256")
    # PID alone (even with a reported creation time) is not a vendor unique ID.
    return result(row,"mde-timeline",ts,kind,"Microsoft Defender for Endpoint timeline",meta,**fields)

def transform(adapter,row,options=None):
    if not isinstance(row,dict):raise ValueError("expected an event object")
    raw=row
    if adapter=="mde-timeline":return mde_timeline(row)
    if adapter=="arcsight-csv":
        from .arcsight_csv import transform as transform_csv
        return transform_csv(row,options)
    if adapter.startswith("mde-"):
        ts=require(row,"Timestamp");host=require(row,"DeviceName")
        device=get(row,"DeviceId");action=scalar(require(row,"ActionType"))
        meta={"action":action,"device_id":device,"report_id":get(row,"ReportId"),
              "logon_id":get(row,"LogonId"),"local_ips":addresses(get(row,"LocalIP")),"remote_ips":addresses(get(row,"RemoteIP"))}
        if adapter=="mde-process":
            kind="process_start" if action=="ProcessCreated" else "mde_process_event"
            return result(raw,adapter,ts,kind,"Microsoft Defender XDR DeviceProcessEvents",meta,
                    host=host,user=account(row),process=get(row,"FileName"),pid=get(row,"ProcessId"),
                    parent_pid=get(row,"InitiatingProcessId"),process_guid=process_id("mde",device,get(row,"ProcessUniqueId")),
                    parent_process_guid=process_id("mde",device,get(row,"InitiatingProcessUniqueId")),
                    command_line=get(row,"ProcessCommandLine"),file_path=get(row,"FolderPath"),sha256=get(row,"SHA256"))
        if adapter=="mde-network":
            direction={"ConnectionSuccess":"outbound","ConnectionFailed":"outbound","InboundConnectionAccepted":"inbound"}.get(action)
            meta.update(direction=direction,local_port=get(row,"LocalPort"),remote_port=get(row,"RemotePort"),protocol=get(row,"Protocol"))
            src,dst=(get(row,"LocalIP"),get(row,"RemoteIP")) if direction=="outbound" else (get(row,"RemoteIP"),get(row,"LocalIP")) if direction=="inbound" else (None,None)
            kind="network_connection" if action in {"ConnectionSuccess","InboundConnectionAccepted"} else "network_connection_failed" if action=="ConnectionFailed" else "mde_network_event"
            return result(raw,adapter,ts,kind,"Microsoft Defender XDR DeviceNetworkEvents",meta,host=host,user=account(row,"InitiatingProcess"),
                 source_ip=src,destination_ip=dst,process=get(row,"InitiatingProcessFileName"),pid=get(row,"InitiatingProcessId"),
                 process_guid=process_id("mde",device,get(row,"InitiatingProcessUniqueId")),sha256=get(row,"InitiatingProcessSHA256"))
        logon=scalar(get(row,"LogonType"));remote=logon=="RemoteInteractive"
        state={"LogonSuccess":"success","LogonFailed":"failure"}.get(action,"unknown")
        meta.update(logon_type=logon,outcome=state)
        kind=("rdp_auth_" if remote else "auth_")+state if state!="unknown" else "mde_logon_event"
        return result(raw,adapter,ts,kind,"Microsoft Defender XDR DeviceLogonEvents",meta,host=host,user=account(row),source_ip=get(row,"RemoteIP"),
                      process=get(row,"InitiatingProcessFileName"),pid=get(row,"InitiatingProcessId"))
    if adapter=="entra-signin":
        ts=require(row,"createdDateTime");code=scalar(get(row,"status.errorCode"))
        state="success" if code=="0" else "failure" if code and code.isdigit() else "unknown"
        meta={"action":"sign_in","outcome":state,"tenant_id":get(row,"resourceTenantId","homeTenantId","tenantId"),
              "principal_id":get(row,"userId"),"application":get(row,"appId"),"correlation_id":get(row,"correlationId"),"record_id":get(row,"id"),"device_id":get(row,"deviceDetail.deviceId")}
        return result(raw,adapter,ts,"cloud_auth_"+state,"Microsoft Entra sign-in",meta,user=get(row,"userPrincipalName"),source_ip=get(row,"ipAddress"),event_code=code)
    if adapter=="entra-audit":
        ts=require(row,"activityDateTime");action=require(row,"activityDisplayName")
        return result(raw,adapter,ts,"identity_audit","Microsoft Entra audit",{"action":action,"outcome":outcome(get(row,"result")),
                 "principal_id":get(row,"initiatedBy.user.id","initiatedBy.app.servicePrincipalId"),"record_id":get(row,"id"),"correlation_id":get(row,"correlationId"),
                 "tenant_id":get(row,"tenantId")},user=get(row,"initiatedBy.user.userPrincipalName","initiatedBy.app.displayName"),source_ip=get(row,"initiatedBy.user.ipAddress"))
    if adapter=="chronicle-udm":
        if any(isinstance(k,str) and k.startswith("udm.") for k in row):
            from .udm_search import transform as transform_search
            return transform_search(row)
        # Explicit JSON/JSONL UDM record; accept protobuf JSON camelCase or snake_case.
        ts=stamp(get(row,"metadata.event_timestamp","metadata.eventTimestamp"))
        action=scalar(require(row,"metadata.event_type","metadata.eventType"))
        principal=get(row,"principal.hostname");target=get(row,"target.hostname")
        src=get(row,"principal.ip");dst=get(row,"target.ip")
        kind={"PROCESS_LAUNCH":"process_start","NETWORK_CONNECTION":"network_connection",
              "NETWORK_DNS":"dns_query","FILE_CREATION":"file_create","FILE_DELETION":"file_delete",
              "USER_LOGIN":"auth_observation","USER_LOGOUT":"logoff"}.get(action,"udm_event")
        if action=="NETWORK_HTTP":kind="http_request"
        proc="target.process" if action=="PROCESS_LAUNCH" else "principal.process"
        host=principal or (target if action=="PROCESS_LAUNCH" else None)
        def p(*fields):return get(row,*(proc+"."+f for f in fields))
        meta={"action":action,"source_host":principal,"target_host":target,"local_ips":addresses(src) if principal else [],
              "target_ips":addresses(dst) if target else [],"record_id":get(row,"metadata.id"),"vendor":get(row,"metadata.vendor_name","metadata.vendorName"),
              "product":get(row,"metadata.product_name","metadata.productName"),
              "log_type":get(row,"metadata.log_type","metadata.logType"),
              "http_method":get(row,"network.http.method"),"http_response_code":get(row,"network.http.response_code","network.http.responseCode"),
              "resource":get(row,"target.url")}
        if action=="NETWORK_HTTP":
            actions=get(row,"security_result.action","securityResult.action")
            from .traffic import action_class
            meta["action_class"]=action_class(actions)
        return result(raw,adapter,ts,kind,"Google SecOps UDM",meta,semantics="occurrence",host=host,user=get(row,"principal.user.userid","principal.user.userId"),
                      source_ip=src,destination_ip=dst,process=p("file.full_path","file.fullPath"),pid=p("pid"),
                      process_guid=process_id("udm",host,p("product_specific_process_id","productSpecificProcessId")) if action!="PROCESS_LAUNCH" or principal==target else None,
                      command_line=p("command_line","commandLine"),sha256=p("file.sha256"))
    if adapter=="arcsight-cef":
        ts=get(row,"start");sem="source_record_time"
        if ts is None:ts=get(row,"rt");sem="collector_time"
        if ts is None:raise ValueError("CEF requires explicit start or rt timestamp")
        if re.fullmatch(r"\d{13}",str(ts)):ts=millis(ts)
        return result(raw,adapter,ts,"cef_event","ArcSight CEF",{"action":get(row,"act"),"outcome":outcome(get(row,"outcome")),
                "vendor":row.get("_cef_vendor"),"product":row.get("_cef_product"),"severity":row.get("_cef_severity"),"device_external_id":get(row,"deviceExternalId"),
                "method":get(row,"requestMethod"),"resource":get(row,"request")},
                semantics=sem,host=get(row,"dvchost"),user=get(row,"suser"),source_ip=get(row,"src"),destination_ip=get(row,"dst"),
                event_code=row.get("_cef_signature"),message=get(row,"msg"),process=get(row,"sproc"))
    if adapter=="splunk-json":
        if row.get("preview") is True:raise ValueError("Splunk preview record is not a final result")
        if "result" in row:
            row=row["result"]
            if not isinstance(row,dict):raise ValueError("invalid Splunk result wrapper")
        ts=require(row,"_time")
        if re.fullmatch(r"\d+(?:\.\d+)?",str(ts)):ts=decimal_epoch(ts)
        return result(raw,adapter,ts,"splunk_event","Splunk search export",{"action":get(row,"action"),"sourcetype":get(row,"sourcetype"),"source":get(row,"source")},
                      host=get(row,"host"),user=get(row,"user"),source_ip=get(row,"src","src_ip"),destination_ip=get(row,"dest","dest_ip"),message=get(row,"message"))
    if adapter=="elastic-ecs":
        if "_source" in row:
            row=row["_source"]
            if not isinstance(row,dict):raise ValueError("invalid Elasticsearch hit")
        ts=require(row,"@timestamp");action=scalar(get(row,"event.action"));cat=get(row,"event.category");typ=get(row,"event.type")
        cats=set(cat if isinstance(cat,list) and all(isinstance(v,str) for v in cat) else [cat] if isinstance(cat,str) else [])
        types=set(typ if isinstance(typ,list) and all(isinstance(v,str) for v in typ) else [typ] if isinstance(typ,str) else [])
        state=outcome(get(row,"event.outcome"));kind="ecs_event"
        if "process" in cats and "start" in types:kind="process_start"
        elif "network" in cats and "connection" in types:kind="network_observation"
        elif "authentication" in cats:kind="auth_"+state
        host=get(row,"host.name");device=get(row,"host.id")
        return result(raw,adapter,ts,kind,"Elastic ECS",{"action":action,"outcome":state,"record_id":get(row,"event.id"),"device_id":device},
             host=host,user=get(row,"user.name"),source_ip=get(row,"source.ip"),destination_ip=get(row,"destination.ip"),
             process=get(row,"process.executable","process.name"),pid=get(row,"process.pid"),parent_pid=get(row,"process.parent.pid"),
             process_guid=process_id("ecs",device,get(row,"process.entity_id")),parent_process_guid=process_id("ecs",device,get(row,"process.parent.entity_id")),
             command_line=get(row,"process.command_line"),sha256=get(row,"process.hash.sha256"),event_code=get(row,"event.code"))
    if adapter=="fortigate":
        v=get(row,"eventtime")
        if v is not None:
            v=str(v)
            if re.fullmatch(r"\d{19}",v):ts=ns_epoch(v[:-9],v[-9:])
            elif re.fullmatch(r"\d{10}",v):ts=ns_epoch(v)
            else:raise ValueError("FortiGate eventtime requires epoch seconds or nanoseconds")
        else:ts=str(require(row,"date"))+"T"+str(require(row,"time"))+(scalar(get(row,"tz")) or "")
        action=scalar(get(row,"action"));typ=scalar(get(row,"type"))
        # A firewall traffic log is a flow observation, not process/socket creation.
        return result(raw,adapter,ts,"firewall_flow" if typ=="traffic" else "fortigate_event","FortiGate",{"action":action,"device_id":get(row,"devid"),
                "policy_id":get(row,"policyid"),"src_port":get(row,"srcport"),"dst_port":get(row,"dstport"),"session_id":get(row,"sessionid")},
                host=get(row,"devname"),user=get(row,"user"),source_ip=get(row,"srcip"),destination_ip=get(row,"dstip"),event_code=get(row,"logid"),message=get(row,"msg"))
    if adapter=="web-access-json" or adapter=="gcp-http":
        gcp=adapter=="gcp-http";ts=require(row,"timestamp")
        method=require(row,"httpRequest.requestMethod" if gcp else "method")
        return result(raw,adapter,ts,"http_request","Google Cloud HTTP log" if gcp else "Web access JSON",{"method":method,
                "status":get(row,"httpRequest.status" if gcp else "status"),"action":get(row,"jsonPayload.enforcedSecurityPolicy.outcome" if gcp else "action"),
                "resource":get(row,"httpRequest.requestUrl" if gcp else "path"),"request_id":get(row,"insertId" if gcp else "request_id")},
                host=get(row,"resource.labels.forwarding_rule_name" if gcp else "host"),
                source_ip=get(row,"httpRequest.remoteIp" if gcp else "src_ip"),destination_ip=get(row,"httpRequest.serverIp" if gcp else "dst_ip"))
    if adapter=="aws-cloudtrail":
        ts=require(row,"eventTime");action=require(row,"eventName");service=require(row,"eventSource")
        return result(raw,adapter,ts,"cloud_api","AWS CloudTrail",{"action":action,"service":service,"record_id":get(row,"eventID"),
                "tenant_id":get(row,"recipientAccountId"),"principal_id":get(row,"userIdentity.principalId"),"error_code":get(row,"errorCode"),
                "outcome":"failure" if get(row,"errorCode") else "unknown","resource":get(row,"resources")},
                semantics="source_record_time",user=get(row,"userIdentity.arn","userIdentity.userName"),source_ip=get(row,"sourceIPAddress"))
    if adapter=="azure-activity":
        ts=require(row,"eventTimestamp","time");action=require(row,"operationName.value","operationName")
        return result(raw,adapter,ts,"cloud_api","Azure Activity",{"action":action,"resource":get(row,"resourceId"),
                "record_id":get(row,"eventDataId"),"correlation_id":get(row,"correlationId"),"tenant_id":get(row,"tenantId","subscriptionId"),
                "outcome":outcome(get(row,"status.value","resultType"))},
                user=get(row,"caller"),source_ip=get(row,"httpRequest.clientIpAddress","callerIpAddress"))
    if adapter=="gcp-audit":
        ts=require(row,"timestamp");action=require(row,"protoPayload.methodName");service=require(row,"protoPayload.serviceName")
        return result(raw,adapter,ts,"cloud_api","Google Cloud Audit Logs",{"action":action,"service":service,"resource":get(row,"protoPayload.resourceName"),
                "record_id":get(row,"insertId"),"tenant_id":get(row,"resource.labels.project_id"),"principal_id":get(row,"protoPayload.authenticationInfo.principalSubject"),
                "status_code":get(row,"protoPayload.status.code")},
                user=get(row,"protoPayload.authenticationInfo.principalEmail"),source_ip=get(row,"protoPayload.requestMetadata.callerIp"))
    if adapter=="linux-auditd":
        ts=row["_audit_timestamp"];typ=row["_audit_type"];meta={"action":typ,"serial":row["_audit_serial"],"arch":get(row,"arch"),"syscall":get(row,"syscall"),"result":get(row,"res","success")}
        # Never guess syscall names/exec success from an architecture-dependent number.
        return result(raw,adapter,ts,"auditd_record","Linux auditd",meta,host=get(row,"node"),user=get(row,"acct","auid"),
                  source_ip=get(row,"addr"),process=get(row,"exe"),pid=get(row,"pid"),parent_pid=get(row,"ppid"))
    if adapter=="kubernetes-audit":
        ts=require(row,"stageTimestamp");action=require(row,"verb");stage=require(row,"stage");aid=require(row,"auditID")
        return result(raw,adapter,ts,"kubernetes_api","Kubernetes audit",{"action":action,"stage":stage,"record_id":aid,"resource":get(row,"objectRef"),
                "principal_id":get(row,"user.uid"),"status_code":get(row,"responseStatus.code"),"received":get(row,"requestReceivedTimestamp")},
                semantics="source_record_time",user=get(row,"user.username"),source_ip=get(row,"sourceIPs"))
    raise ValueError("unknown enterprise adapter")

# CEF header escapes and extension text containing spaces. No eval or shell.
def cef_unescape(s,extension=False):
    allowed={"\\":"\\","|":"|"} if not extension else {"\\":"\\","=":"=","n":"\n","r":"\r"}
    out=[];i=0
    while i<len(s):
        if s[i]=="\\":
            i+=1
            if i>=len(s) or s[i] not in allowed:raise ValueError("invalid CEF escape")
            out.append(allowed[s[i]])
        else:out.append(s[i])
        i+=1
    return "".join(out)
def cef_line(line):
    m=re.search(r"(?:^|\s)CEF:\s*",line)
    if not m:raise ValueError("missing CEF header")
    data=line[m.end():];parts=[];start=0;escaped=False
    for i,c in enumerate(data):
        if escaped:escaped=False;continue
        if c=="\\":escaped=True;continue
        if c=="|":
            parts.append(cef_unescape(data[start:i]));start=i+1
            if len(parts)==7:break
    if len(parts)!=7 or parts[0] not in {"0","1"}:raise ValueError("invalid CEF version/header")
    ext=data[start:].strip()
    # Find key boundaries while keeping escaped equal signs as data.
    matches=list(re.finditer(r"(?:^| +)([A-Za-z][A-Za-z0-9_.-]*)=",ext))
    if ext and (not matches or matches[0].start()!=0):raise ValueError("invalid CEF extension")
    row={"_cef_vendor":parts[1],"_cef_product":parts[2],"_cef_signature":parts[4],"_cef_severity":parts[6],"_original_line":line}
    for i,match in enumerate(matches):
        k=match[1]
        if k in row:raise ValueError("duplicate CEF extension")
        value=ext[match.end():matches[i+1].start() if i+1<len(matches) else len(ext)].rstrip()
        # Literal unescaped '=' in extension values is not valid CEF.
        if re.search(r"(?<!\\)=",value):raise ValueError("unescaped CEF extension equals")
        row[k]=cef_unescape(value,True)
    return row

def kv(line):
    row={};pos=0
    pattern=re.compile(r'\s*([A-Za-z0-9_.-]+)=(?:"((?:[^"\\]|\\.)*)"|([^\s]+))')
    while pos<len(line):
        if not line[pos:].strip():break
        m=pattern.match(line,pos)
        if not m:raise ValueError("invalid key-value record")
        k=m[1];v=m[2] if m[2] is not None else m[3]
        if k in row:raise ValueError("duplicate key-value field")
        if m[2] is not None:v=re.sub(r'\\(["\\])',r'\1',v)
        row[k]=v;pos=m.end()
    return row
def audit_line(line):
    m=re.fullmatch(r"(?:node=(\S+)\s+)?type=([A-Z0-9_]+)\s+msg=audit\((\d{1,12}(?:\.\d{1,9})?):(\d+)\):\s*(.*)",line)
    if not m:raise ValueError("unsupported auditd raw record")
    host,typ,stamp_value,serial,tail=m.groups()
    # USER_* records may contain quoted free text; keep the outer fields.
    fields=kv(tail)
    fields.update(node=host,_audit_type=typ,_audit_timestamp=decimal_epoch(stamp_value),_audit_serial=serial,_original_line=line)
    return fields

def input_rows(path,adapter):
    if adapter in {"arcsight-cef","linux-auditd"} or (adapter=="fortigate" and path.suffix.lower() not in {".json",".jsonl",".ndjson",".csv"}):
        parser={"arcsight-cef":cef_line,"linux-auditd":audit_line,"fortigate":kv}[adapter]
        with path.open(encoding="utf-8-sig") as f:
            for n,line in enumerate(f,1):
                if not line.strip():continue
                try:
                    if len(line)>MAX_LINE:raise ValueError("enterprise record exceeds size limit")
                    yield str(n),parser(line.strip()),None
                except ValueError as exc:yield str(n),None,str(exc)
        return
    if adapter in {"mde-timeline","arcsight-csv"} and path.suffix.lower()!=".csv":raise ValueError("adapter requires explicit CSV export")
    fmt={".json":"json",".jsonl":"jsonl",".ndjson":"jsonl",".csv":"csv"}.get(path.suffix.lower())
    if not fmt:raise ValueError("enterprise adapter expects JSON, JSONL or CSV")
    for loc,row,err in base_records(path,fmt):
        if err:yield loc,None,err;continue
        container=None;rows=None
        if isinstance(row,dict):
            keys={"aws-cloudtrail":"Records","entra-signin":"value","entra-audit":"value","azure-activity":"value","kubernetes-audit":"items"}
            if adapter in keys and keys[adapter] in row:container=keys[adapter];rows=row[container]
            elif adapter=="azure-activity" and "records" in row:container="records";rows=row[container]
            elif adapter=="elastic-ecs" and "hits" in row:
                container="hits";rows=get(row,"hits.hits")
        if container:
            if not isinstance(rows,list):yield loc,None,"invalid enterprise record container";continue
            for i,item in enumerate(rows,1):yield f"{loc}:{container}:{i}",item,None
        else:yield loc,row,None

def records(path,adapter,options=None):
    for loc,row,err in input_rows(path,adapter):
        if err:yield loc,None,err;continue
        try:yield loc,transform(adapter,row,options),None
        except (ValueError,TypeError,OverflowError,KeyError) as exc:yield loc,None,str(exc)
