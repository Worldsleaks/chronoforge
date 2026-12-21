import csv,json,tempfile,unittest
from pathlib import Path
from chronoforge.pipeline import build,verify
from chronoforge.investigation import CaseView,investigate
from chronoforge.enterprise import transform,cef_line,kv,ADAPTERS
from chronoforge.storage import iter_events
ROOT=Path(__file__).resolve().parents[1]/"examples"

class EnterpriseTests(unittest.TestCase):
    def test_enterprise_corpus(self):
        with tempfile.TemporaryDirectory() as tmp:
            case=Path(tmp)/"case";cfg=json.loads((ROOT/"enterprise-sources.json").read_text(encoding="utf-8"))
            summary=build([ROOT/"enterprise"],case,source_config=cfg)
            self.assertEqual(summary["event_count"],len(ADAPTERS))
            self.assertEqual(summary["rejection_count"],0)
            self.assertEqual(verify(case),[])
            with CaseView(case).open() as db:events={r["provenance"]["adapter"]:r for r in iter_events(db)}
            self.assertEqual(set(events),ADAPTERS)
            self.assertTrue(all("_enterprise_original" in r["raw"] for r in events.values()))
            self.assertEqual(events["mde-process"]["process_guid"],events["mde-network"]["process_guid"])
            self.assertEqual(events["mde-network"]["source_ips"],["192.0.2.10"])
            self.assertEqual(events["mde-network"]["destination_ips"],["192.0.2.20"])
            self.assertEqual(events["mde-logon"]["event_type"],"rdp_auth_success")
            self.assertTrue(any(x["technique_id"]=="T1021.001" for x in investigate(case)["attack_candidates"]))
            self.assertEqual(events["fortigate"]["timestamp_precise_utc"],"2026-01-02T10:00:00.123456789Z")
            self.assertEqual(events["arcsight-cef"]["time_semantics"],"collector_time")
            self.assertEqual(events["chronicle-udm"]["source_ips"],["192.0.2.20","2001:db8::20"])
            self.assertEqual(events["splunk-json"]["timestamp_precise_utc"],"2026-01-02T10:00:00.123456789Z")
            self.assertEqual(events["entra-signin"]["event_type"],"cloud_auth_success")
            self.assertIsNone(events["entra-signin"]["host"])
            self.assertEqual(events["aws-cloudtrail"]["provenance"]["locator"],"1:Records:1")
            self.assertEqual(events["kubernetes-audit"]["raw"]["_enterprise"]["stage"],"ResponseComplete")
    def test_direction_and_unknown_outcomes(self):
        r={"Timestamp":"2026-01-01T00:00:00Z","DeviceName":"test","DeviceId":"d","ActionType":"Unknown","LocalIP":"192.0.2.1","RemoteIP":"192.0.2.2"}
        e=transform("mde-network",r)
        self.assertIsNone(e["source_ip"]);self.assertIsNone(e["destination_ip"])
        r["ActionType"]="InboundConnectionAccepted";e=transform("mde-network",r)
        self.assertEqual(e["source_ip"],"192.0.2.2")
        self.assertEqual(e["destination_ip"],"192.0.2.1")
        self.assertEqual(transform("entra-signin",{"createdDateTime":"2026-01-01T00:00:00Z"})["event_type"],"cloud_auth_unknown")
        e=transform("chronicle-udm",{"metadata":{"eventTimestamp":"2026-01-01T00:00:00Z","eventType":"USER_LOGIN"}})
        self.assertEqual(e["event_type"],"auth_observation")
    def test_device_timeline_csv_real_export_shape(self):
        # Fictional records; no customer evidence, identifiers or commands.
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"timeline.csv"; case=Path(tmp)/"case"
            common={"Event Time":"2026-01-02T10:00:00.123","Machine Id":"synthetic-device","Computer Name":"test.example","Data Type":"Events"}
            rows=[
                dict(common,**{"Action Type":"Alert","Categories":"Malware (alertCategory)"}),
                dict(common,**{"Action Type":"AntivirusDetection","Additional Fields":json.dumps({"ThreatName":"Synthetic:Test","WasRemediated":True,"WasExecutingWhileDetected":False})}),
                dict(common,**{"Action Type":"ProcessCreated","Process Id":"42","Initiating Process Id":"12","File Name":"test-program","Alert Ids":"fictional-alert","Severities":"128","Process Command Line":"x"*150000}),
                dict(common,**{"Action Type":"UnixExploratoryCommand","Data Type":"Techniques","Categories":"T1057 (mitre)"}),
                dict(common,**{"Action Type":"ConnectionSuccess","Local IP":"192.0.2.1","Remote IP":"192.0.2.2","Initiating Process File Name":"test-program"}),
                dict(common,**{"Action Type":"ConnectionRequest","Local IP":"192.0.2.1","Remote IP":"192.0.2.2"}),
            ]
            columns=list(dict.fromkeys(k for row in rows for k in row))
            previous=csv.field_size_limit()
            with p.open("w",encoding="utf-8-sig",newline="") as f:
                w=csv.DictWriter(f,fieldnames=columns);w.writeheader();w.writerows(rows)
            config={"input1/timeline.csv":{"adapter":"mde-timeline","timezone":"UTC"}}
            summary=build([p],case,source_config=config)
            self.assertEqual((summary["event_count"],summary["rejection_count"]),(6,0))
            self.assertEqual(csv.field_size_limit(),previous)
            self.assertEqual(verify(case),[])
            with CaseView(case).open() as db:
                es={e["event_code"]:e for e in iter_events(db)}
            self.assertEqual(es["Alert"]["event_type"],"mde_alert")
            self.assertIsNone(es["Alert"]["raw"]["_enterprise"]["alert_ids_raw"])
            self.assertEqual(es["Alert"]["time_basis"],"assumed:UTC")
            self.assertEqual(es["Alert"]["fractional_digits"],3)
            self.assertEqual(es["AntivirusDetection"]["raw"]["_enterprise"]["antivirus"]["WasRemediated"],True)
            self.assertEqual(es["AntivirusDetection"]["message"],"Synthetic:Test")
            self.assertEqual(es["ProcessCreated"]["raw"]["_enterprise"]["alert_ids_raw"],"fictional-alert")
            self.assertEqual(es["ProcessCreated"]["raw"]["_enterprise"]["severities_raw"],"128")
            self.assertEqual(len(es["ProcessCreated"]["raw"]["_enterprise_original"]["Process Command Line"]),150000)
            self.assertIsNone(es["ProcessCreated"]["process_guid"])
            self.assertEqual(es["UnixExploratoryCommand"]["event_type"],"mde_technique")
            self.assertEqual(es["ConnectionSuccess"]["source_ip"],"192.0.2.1")
            self.assertIsNone(es["ConnectionRequest"]["source_ip"])
            self.assertIsNone(es["ConnectionRequest"]["destination_ip"])
            self.assertTrue(es["Alert"]["provenance"]["locator"].startswith("record:1;"))
            no_zone=build([p],Path(tmp)/"no-zone",source_config={"input1/timeline.csv":{"adapter":"mde-timeline"}})
            self.assertEqual((no_zone["event_count"],no_zone["rejection_count"]),(0,6))
    def test_bad_vendor_records(self):
        for v in ("CEF:0|x|y|z|a|b|1|src=192.0.2.1 src=192.0.2.2","CEF:0|broken","CEF:0|a|b|c|d|e|1|msg=bad\\q"):
            with self.assertRaises(ValueError):cef_line(v)
        with self.assertRaises(ValueError):kv("a=1 a=2")
        with self.assertRaises(ValueError):transform("splunk-json",{"preview":True,"result":{"_time":"1"}})
        with self.assertRaises(ValueError):transform("fortigate",{"eventtime":"12345"})
        with self.assertRaises(ValueError):transform("aws-cloudtrail",{"eventTime":"2026-01-01T00:00:00Z"})
