"""Optional native EVTX parser worker, bounded and isolated from the parent."""
import json,sys
import xml.etree.ElementTree as ET
from .adapters import windows_event, local

def main():
    try:
        from Evtx.Evtx import Evtx
    except ImportError:
        print("install chronoforge-dfir[evtx] to parse EVTX",file=sys.stderr); return 1
    try:
        with Evtx(sys.argv[1]) as log, open(sys.argv[2],"x",encoding="utf-8") as out:
            size=0
            for i,rec in enumerate(log.records(),1):
                if i>250000: raise ValueError("EVTX worker record cap exceeded")
                try:
                    xml=rec.xml()
                    if len(xml)>4*1024*1024 or "<!DOCTYPE" in xml.upper() or "<!ENTITY" in xml.upper():
                        raise ValueError("unsafe or oversized XML event")
                    el=ET.fromstring(xml)
                    if local(el.tag)!="Event": raise ValueError("not a Windows Event")
                    row={"locator":i,"event":windows_event(el)}
                except Exception as exc:
                    row={"locator":i,"error":str(exc)[:300]}
                line=json.dumps(row,ensure_ascii=True,allow_nan=False)+"\n"
                size+=len(line)
                if size>256*1024*1024: raise ValueError("EVTX worker output cap exceeded")
                out.write(line)
        return 0
    except Exception as exc:
        print(str(exc)[:350],file=sys.stderr);return 1
if __name__=="__main__": raise SystemExit(main())
