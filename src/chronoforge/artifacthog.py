"""ArtifactHog AI-ready 3.18 derivative import with checksum verification."""
import re
from pathlib import Path
from .pipeline import sha256,build

def inspect(directory):
    root=Path(directory).resolve()
    if not root.is_dir() or (root/"INCOMPLETE").exists():raise ValueError("ArtifactHog derivative directory is missing or incomplete")
    sums=root/"SHA256SUMS"
    if sums.is_symlink() or not sums.is_file():raise ValueError("ArtifactHog SHA256SUMS required")
    expected={}
    for line in sums.read_text(encoding="utf-8").splitlines():
        m=re.fullmatch(r"([0-9a-fA-F]{64})  ([^/\\]+)",line)
        if not m or m[2] in {".","..","SHA256SUMS","INCOMPLETE"} or m[2] in expected:raise ValueError("invalid or duplicate SHA256SUMS entry")
        expected[m[2]]=m[1].lower()
    entries={p.name for p in root.iterdir()}-{"SHA256SUMS"}
    if entries!=set(expected):raise ValueError("ArtifactHog derivative inventory mismatch")
    for name,digest in expected.items():
        p=root/name
        if p.is_symlink() or not p.is_file() or sha256(p)!=digest:raise ValueError("ArtifactHog checksum mismatch: "+name)
    chunks=sorted(name for name in expected if re.fullmatch(r"(authentication|processes|network|identity|persistence|execution|software|system|indicators)_\d+\.jsonl",name))
    if not chunks:raise ValueError("no ArtifactHog AI-ready chunks")
    return [root/name for name in chunks],{"format":"artifacthog.ai_ready/1","sha256sums":sha256(sums),"verified_derivatives":len(expected),"metadata_digests":{k:v for k,v in expected.items() if not k.endswith(".jsonl")},"trust":"Derivative checksum consistency verified; original acquisition and authenticity not verified by ChronoForge."}
def import_artifacthog(directory,output,case_id="artifacthog-case",max_records=1000000,resume=False):
    if Path(output).resolve().is_relative_to(Path(directory).resolve()):raise ValueError("case output must be outside ArtifactHog derivatives")
    chunks,context=inspect(directory)
    source_config={f"input{i}/{p.name}":{"adapter":"artifacthog"} for i,p in enumerate(chunks,1)}
    return build(chunks,output,case_id=case_id,max_records=max_records,source_config=source_config,resume=resume,upstream_metadata=context)
