"""Optional native EVTX parser worker, bounded and isolated from the parent."""
import json,sys,struct
import xml.etree.ElementTree as ET
from importlib.metadata import version
from .adapters import windows_event,local
from .native import filetime

def _legacy(path):
    from Evtx.Evtx import Evtx
    with Evtx(path) as log:
        for i,rec in enumerate(log.records(),1):
            try:
                payload=rec.data()
                if len(payload)<28 or not rec.verify() or struct.unpack_from("<I",payload)[0]!=0x2a2a:
                    raise ValueError("invalid EVTX record header")
                stamp=struct.unpack_from("<Q",payload,16)[0]
                yield str(i)+";offset:"+str(rec.offset()),rec.xml(),{
                    "evtx_parser":"python-evtx","evtx_parser_version":version("python-evtx"),
                    "record_header_id":rec.record_num(),"record_header_filetime_100ns":stamp,
                    "record_header_utc":filetime(stamp),"evtx_systemtime_precision":"parser-derived; may round microseconds"
                },None
            except Exception as exc:
                yield str(i),None,{},str(exc)[:300]

def _precise(path):
    from evtx import PyEvtxParser
    for i,rec in enumerate(PyEvtxParser(path).records(),1):
        try:
            if rec.get("recovered"):
                raise ValueError("recovered EVTX record requires separate carving workflow")
            ident=int(rec["event_record_id"])
            stamp=str(rec["timestamp"]).removesuffix(" UTC")
            yield str(i)+";header_record:"+str(ident),rec["data"],{
                "evtx_parser":"evtx-rust","evtx_parser_version":version("evtx"),
                "record_header_id":ident,"record_header_utc":stamp,
                "evtx_systemtime_precision":"parser-preserved FILETIME precision"
            },None
        except Exception as exc:
            yield str(i),None,{},str(exc)[:300]

def main():
    try:
        mode=sys.argv[3] if len(sys.argv)>3 else "evtx"
        if mode not in {"evtx","evtx-precise"}:raise ValueError("unknown EVTX adapter")
        iterator=(_precise if mode=="evtx-precise" else _legacy)(sys.argv[1])
        with open(sys.argv[2],"x",encoding="utf-8") as out:
            size=0
            for i,(locator,xml,metadata,error) in enumerate(iterator,1):
                if i>250000: raise ValueError("EVTX worker record cap exceeded")
                try:
                    if error:raise ValueError(error)
                    if len(xml)>4*1024*1024 or "<!DOCTYPE" in xml.upper() or "<!ENTITY" in xml.upper():
                        raise ValueError("unsafe or oversized XML event")
                    el=ET.fromstring(xml)
                    if local(el.tag)!="Event": raise ValueError("not a Windows Event")
                    row={"locator":locator,"event":{**windows_event(el),**metadata}}
                except Exception as exc:
                    row={"locator":locator,"error":str(exc)[:300]}
                line=json.dumps(row,ensure_ascii=True,allow_nan=False)+"\n"
                size+=len(line)
                if size>256*1024*1024: raise ValueError("EVTX worker output cap exceeded")
                out.write(line)
        return 0
    except ImportError:
        print("install chronoforge-dfir["+("evtx-precise" if mode=="evtx-precise" else "evtx")+"]",file=sys.stderr)
        return 1
    except Exception as exc:
        print(str(exc)[:350],file=sys.stderr);return 1
if __name__=="__main__": raise SystemExit(main())
