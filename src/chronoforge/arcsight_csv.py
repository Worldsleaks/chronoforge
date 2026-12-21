"""Explicit ArcSight Logger/ESM CSV header subset; original cells retained."""
import re
from datetime import datetime
from .normalize import scalar
from .enterprise import millis, result

DATE_FORMATS = {"dmy": "%d/%m/%Y %H:%M:%S", "mdy": "%m/%d/%Y %H:%M:%S",
                "dmy-ms": "%d/%m/%Y %H:%M:%S.%f", "mdy-ms": "%m/%d/%Y %H:%M:%S.%f"}

def transform(row, options=None):
    columns = {}
    for k, v in row.items():
        key = re.sub(r"[ _-]", "", k).casefold()
        if key in columns and scalar(v) != scalar(columns[key]):
            raise ValueError("ambiguous ArcSight CSV header aliases")
        columns[key] = v
    def get(*keys):
        values = {scalar(columns.get(k)) for k in keys} - {None}
        if len(values) > 1:
            raise ValueError("conflicting ArcSight CSV aliases: " + keys[0])
        return next(iter(values), None)
    vendor, product = get("devicevendor"), get("deviceproduct")
    if not vendor or not product:
        raise ValueError("ArcSight CSV requires Device Vendor and Device Product")
    ts = get("starttime", "start")
    semantics = "source_record_time"
    if ts is None:
        ts = get("endtime", "end")
        semantics = "source_end_time"
    if ts is None:
        ts = get("managerreceipttime", "receipttime", "rt")
        semantics = "collector_time"
    if ts is None:
        ts = get("agentreceipttime")
        semantics = "collector_time"
    if ts is None:
        raise ValueError("ArcSight CSV requires explicit occurrence/end/receipt time")
    original_stamp = ts
    if re.fullmatch(r"\d{13}", ts):
        ts = millis(ts)
    elif "/" in ts:
        fmt = (options or {}).get("timestamp_format")
        if fmt not in DATE_FORMATS:
            raise ValueError("slash-date requires explicit timestamp_format dmy/mdy or dmy-ms/mdy-ms")
        ts = datetime.strptime(ts, DATE_FORMATS[fmt]).isoformat()
    method = get("requestmethod","httpmethod")
    return result(row, "arcsight-csv", ts, "http_request" if method else "arcsight_observation",
                  "ArcSight CSV", {"vendor": vendor, "product": product, "action": get("deviceaction","action"),
                  "method": method, "status": get("httpstatus","httpresponsecode"), "resource": get("requesturl","request"),
                  "device_external_id": get("deviceexternalid"), "record_id": get("eventid"),
                  "timestamp_original_csv": original_stamp, "start_time_raw": get("starttime","start"), "end_time_raw": get("endtime","end"),
                  "manager_receipt_raw": get("managerreceipttime","receipttime","rt"), "agent_receipt_raw": get("agentreceipttime")},
                  semantics=semantics, host=get("devicehostname","devicehost"), user=get("sourceusername","suser"),
                  source_ip=get("sourceaddress","src"), destination_ip=get("destinationaddress","dst"),
                  event_code=get("deviceeventclassid","signatureid"), message=get("name","eventname"), process=get("sourceprocessname","sproc"))
