"""Opt-in replay of pinned public artifact fixtures; never redistribute them.

The normal application and unit suite remain offline. This explicit validation
script downloads only declared public samples, validates their SHA-256 before
opening, and stores them outside the repository when no local cache is supplied.
No real evidence contents are printed or uploaded.
"""
import argparse,hashlib,json,tempfile,urllib.request
from pathlib import Path
from chronoforge.native import mft_records,prefetch_records
from chronoforge.artifact_adapters import records
from chronoforge.pipeline import build,verify
from chronoforge.xpress import unpack_mam
from chronoforge.normalize import precise_timestamp

PF="https://raw.githubusercontent.com/EricZimmerman/Prefetch/36d68bb223944b971dccc38b79a221d10af107b9/Prefetch.Test/TestFiles/"
MFT="https://raw.githubusercontent.com/EricZimmerman/MFT/9e7d413eed467b16789ecd9d0beb6fce43329f25/MFT.Test/TestFiles/"
EVTX="https://raw.githubusercontent.com/omerbenamram/pyevtx-rs/b9ab502b596caad46f888a034299903c7acf4810/samples/"
FIXTURES={
 "CALC.EXE-02CD573A.pf":(PF+"XPPro/CALC.EXE-02CD573A.pf","7d8b213231048b54909ad0f194c964d4c18c7c0860d0fae6d47b2e945699ac9a"),
 "EXPLORER.EXE-7A3328DA.pf":(PF+"Vista/EXPLORER.EXE-7A3328DA.pf","e9ccaf08911ccf272f2171c886b7e2bea2010668d6ee4cc3fe71a00ad92be562"),
 "NOTEPAD.EXE-D8414F97.pf":(PF+"Win2012R2/NOTEPAD.EXE-D8414F97.pf","70bfca708147cf0171195b6fad0b3ca9c147dc17f6c9786326ce5a87894a7834"),
 "CHROME.EXE-B3BA7868.pf":(PF+"Win10/CHROME.EXE-B3BA7868.pf","52543b5a85b9ee1936e048dc7f7fab6ffaa18834f5db68ee87926e38e84b8e13"),
 "MPCMDRUN.EXE-962E6200.pf":("https://media.githubusercontent.com/media/fox-it/dissect.target/46c4a45c3548df9e6fa87cedf027a55222af6c2d/tests/_data/plugins/os/windows/prefetch/MPCMDRUN.EXE-962E6200.pf","7f8a9fc9d51994de3316efb61303550be73a5de27c4da10e4f7287f394556f07"),
 "mft-0.bin":(MFT+"Generated/%24MFT","081234e05f21f28cbe59d2997b5c4e2ec8894bebfac53e6808310e6ae41b4450"),
 "mft-1.bin":(MFT+"NIST/DFR-16/%24MFT","9d42474a778c6c5c817c8b0ec59607df637eff24917e6266602d78fbd97b95f6"),
 "mft-2.bin":(MFT+"xw/%24MFT","2811d925d87be7e90cdc7943432a32b8c22f141c4eeb13ca708e0a67f12cfe08"),
 "Security_short_selected.evtx":(EVTX+"Security_short_selected.evtx","50c87926d2dfed9776906ffbcc77e61577940910a71fb1c1871860a4e2213456"),
}
EXPECT={
 "CALC.EXE-02CD573A.pf":(17,1,3,"2016-01-13T22:05:51.2812500Z"),
 "EXPLORER.EXE-7A3328DA.pf":(23,1,1,"2016-01-16T20:02:00.8326765Z"),
 "NOTEPAD.EXE-D8414F97.pf":(26,2,2,"2016-01-16T21:40:31.2944718Z"),
 "CHROME.EXE-B3BA7868.pf":(30,8,20,"2016-01-13T18:06:55.3344577Z"),
 # Dissect.Target's public test reports microseconds; the complete
 # FILETIME is checked independently via XPRESS decoder output.
 "MPCMDRUN.EXE-962E6200.pf":(30,8,21,"2024-04-29T08:11:44.8518966Z"),
}

def require(condition,message):
    if not condition:raise AssertionError(message)

def materialize(root,download):
    for name,(url,digest) in FIXTURES.items():
        p=root/name
        if not p.exists():
            if not download:raise FileNotFoundError(name)
            with urllib.request.urlopen(url,timeout=30) as f:
                data=f.read(4*1024*1024+1)
            require(len(data)<=4*1024*1024,"fixture too large")
            require(hashlib.sha256(data).hexdigest()==digest,"fixture hash mismatch: "+name)
            with p.open("xb") as f:f.write(data)
        require(hashlib.sha256(p.read_bytes()).hexdigest()==digest,"fixture hash mismatch: "+name)

def run(root):
    from dissect.util.compression import lzxpress_huffman
    from dissect.ntfs import NTFS
    results={}
    for name,expected in EXPECT.items():
        data=(root/name).read_bytes()
        rows=list(prefetch_records(root/name))
        require(all(not e for _,_,e in rows),"Prefetch rejects: "+name)
        first=rows[0][1]
        observed=(first["scca_version"],len(rows),first["run_count"],first["timestamp"])
        require(observed==expected,"Prefetch reference mismatch: "+name)
        info={"version":observed[0],"observations":observed[1],"validated":True}
        if data.startswith(b"MAM"):
            decoded=unpack_mam(data)
            reference=lzxpress_huffman.decompress(data[8:])
            require(reference[:len(decoded)]==decoded and not any(reference[len(decoded):]) and len(reference)-len(decoded)<=3,"independent MAM mismatch")
            info["reference_exact_declared_bytes"]=len(decoded)
            info["reference_extra_zero_bytes"]=len(reference)-len(decoded)
        results[name]=info
    for name in ("mft-0.bin","mft-1.bin","mft-2.bin"):
        rows=list(mft_records(root/name))
        accepted=[r for _,r,e in rows if not e]
        rejects=[e for _,r,e in rows if e]
        results[name]={"events":len(accepted),"rejects":len(rejects)}
        if name=="mft-0.bin":
            # ntfscat-generated sample is not raw sector-fixed evidence;
            # never relax fixups merely to match a permissive parser.
            require(not accepted and len(rejects)==96 and all("fix-up mismatch" in e for e in rejects),"expected strict fixup rejection")
        if name=="mft-1.bin":
            require(len(accepted)==924 and not rejects,"NIST MFT coverage mismatch")
            with (root/name).open("rb") as f:
                ntfs=NTFS(mft=f)
                for ident,expected in [(30,"\\$Extend\\$RmMetadata\\$Txf"),(77,"\\Y05\\Y05L01\\Y05L02\\Y05L03")]:
                    row=next(r for r in accepted if r["mft_record_index"]==ident and r["event_type"]=="mft_si_accessed")
                    require(row["file_path"]==expected=="\\"+ntfs.mft.get(ident).full_path(),"MFT path oracle mismatch")
                    if ident==77:require(row["timestamp"]=="2012-02-06T16:18:34.1586640Z","MFT timestamp mismatch")
            results[name]["reference_path_matches"]=2
        if name=="mft-2.bin":
            require(len(accepted)==5616 and len(rejects)==30,"mixed MFT coverage mismatch")
            results[name]["deleted_candidate_events"]=sum(r["path_resolution"]=="deleted_candidate" for r in accepted)
    ev=root/"Security_short_selected.evtx"
    legacy=list(records(ev,"evtx"));precise=list(records(ev,"evtx-precise"))
    require(len(legacy)==len(precise)==7 and all(not e for _,_,e in legacy+precise),"EVTX fixture coverage mismatch")
    require([r["EventID"] for _,r,_ in precise[:3]]==["5152","4611","4776"],"EVTX event IDs mismatch")
    require(precise[0][1]["TimeCreated"]=="2016-06-29T15:24:34.3460000Z","EVTX precise time mismatch")
    require(precise[3][1]["TimeCreated"]=="2016-06-29T15:24:36.6860000Z","EVTX XML time mismatch")
    require(precise_timestamp(precise[3][1]["record_header_utc"])[1]=="2016-06-29T15:24:36.717200000Z","EVTX header clock mismatch")
    for (_,a,_),(_,b,_) in zip(legacy,precise):
        require((a["EventID"],a["EventRecordID"],a["record_header_id"])==(b["EventID"],b["EventRecordID"],b["record_header_id"]),"EVTX independent parser identity mismatch")
        require(precise_timestamp(a["record_header_utc"])[1]==precise_timestamp(b["record_header_utc"])[1],"EVTX independent header mismatch")
    results[ev.name]={"events":7,"both_adapters":True,"header_clocks_match":True,"precision_difference_detected":legacy[0][1]["TimeCreated"]!=precise[0][1]["TimeCreated"]}
    with tempfile.TemporaryDirectory() as t:
        case=Path(t)/"case"
        # Include every supported sample except the two explicit negative/mixed
        # MFT fixtures. The binary adapters must also work in sealed cases.
        paths=[root/name for name in EXPECT]+[root/"mft-1.bin",ev]
        config={"input6/mft-1.bin":{"adapter":"mft-native"},"input7/"+ev.name:{"adapter":"evtx-precise"}}
        summary=build(paths,case,source_config=config)
        require(summary["event_count"]==951 and summary["rejection_count"]==0 and not verify(case),"sealed real-fixture case mismatch")
        results["sealed_case"]={"events":summary["event_count"],"sources":summary["source_count"],"verified":True}
    return results

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--fixtures-dir",type=Path)
    parser.add_argument("--download",action="store_true",help="explicit network permission for pinned public fixtures")
    args=parser.parse_args()
    if args.fixtures_dir:
        args.fixtures_dir.mkdir(parents=True,exist_ok=True)
        materialize(args.fixtures_dir,args.download);result=run(args.fixtures_dir)
    else:
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);materialize(root,args.download);result=run(root)
    print(json.dumps(result,indent=2,sort_keys=True))

if __name__=="__main__":main()
