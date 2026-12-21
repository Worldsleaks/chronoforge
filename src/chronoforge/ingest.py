"""Conservative source inspection and isolated, bounded archive extraction."""
import codecs
import csv
import gzip
import re
import stat
import struct
import zipfile
from pathlib import Path, PurePosixPath

from .adapters import MAX_LINE, FORMATS
from .normalize import ALIASES

MAX_MEMBER = 512 * 1024 * 1024
MAX_EXPANDED = 2 * 1024 * 1024 * 1024
MAX_MEMBERS = 1000
MAX_RATIO = 250
ARC_SUFFIXES = {".zip", ".gz"}
ARC_ADAPTER = "arcsight-csv"


def csv_headers(path):
    previous = csv.field_size_limit(MAX_LINE)
    try:
        # Inspect a bounded prefix: do not read a large malformed header.
        with path.open("rb") as f:
            prefix = f.read(256 * 1024)
        line = codecs.getincrementaldecoder("utf-8-sig")().decode(prefix, final=False)
        reader = csv.reader(line.splitlines(keepends=True), strict=True)
        headers = next(reader, [])
        if not headers or len(headers) > 2048 or len(set(headers)) != len(headers):
            return []
        return headers
    except (UnicodeError, csv.Error, OSError):
        return []
    finally:
        csv.field_size_limit(previous)


def candidates(path):
    """High-specificity header signatures: no content-based timezone guesses."""
    if path.suffix.lower() != ".csv":
        if path.suffix.lower() in {".cef", ".log", ".txt"}:
            with path.open("rb") as f:
                line = f.read(8192)
            if re.search(rb"(?:^|\s)CEF:[01]\|", line):
                return ["arcsight-cef"]
        return []
    h = set(csv_headers(path))
    lower = {k.casefold() for k in h}
    result = []
    if {"Event Time", "Computer Name", "Machine Id", "Action Type", "Data Type"} <= h:
        result.append("mde-timeline")
    if "udm.metadata.log_type" in h and h & {"udm.principal.ip", "udm.metadata.product_name", "udm.metadata.event_type"}:
        result.append("chronicle-udm")
    if (lower & {"device vendor", "devicevendor"}) and (lower & {"device product", "deviceproduct"}) and (
            lower & {"start time", "starttime", "end time", "endtime", "manager receipt time", "managerreceipttime", "receipt time", "receipttime", "agent receipt time", "agentreceipttime"}):
        result.append(ARC_ADAPTER)
    if {"Timestamp", "DeviceName", "DeviceId", "ActionType"} <= h:
        if {"ProcessId", "FileName", "ProcessCommandLine"} <= h:
            result.append("mde-process")
        if {"LocalIP", "RemoteIP", "LocalPort", "RemotePort"} <= h:
            result.append("mde-network")
        if {"LogonType", "AccountName", "AccountDomain"} <= h:
            result.append("mde-logon")
    return sorted(set(result))


def inspect(path):
    headers = csv_headers(path) if path.suffix.lower() == ".csv" else []
    matches = candidates(path)
    mapping = {}
    for key, aliases in ALIASES.items():
        fields = [h for h in headers if h.casefold() in {a.casefold() for a in aliases}]
        if len(fields) == 1:
            mapping[key] = fields[0]
    return {"detected_candidates": matches, "recommended_adapter": matches[0] if len(matches) == 1 else None,
            "headers": headers[:256], "header_count": len(headers), "suggested_generic_mapping": mapping,
            "timezone": None, "timezone_note": "Choose an explicit timezone for offset-free timestamps; never inferred."}


def valid_name(name):
    if (not name or len(name) > 1024 or "\\" in name or "!" in name or ":" in name or
            any(ord(c) < 32 for c in name) or name.startswith("/") or
            any(p in {"", ".", ".."} for p in name.rstrip("/").split("/"))):
        raise ValueError("unsafe archive member path")
    p = PurePosixPath(name)
    if p.is_absolute() or ".." in p.parts:
        raise ValueError("unsafe archive member path")
    if p.suffix.lower() in ARC_SUFFIXES or p.suffix.lower() in {".7z", ".rar", ".tar", ".bz2", ".xz"}:
        raise ValueError("nested or unsupported archive member")
    return name.rstrip("/")


def check_zip_directory(path, size):
    """Reject oversized/split/ZIP64 directories before ZipFile loads metadata."""
    with path.open("rb") as f:
        start = max(0, size - 65557)
        f.seek(start)
        tail = f.read()
    end = tail.rfind(b"PK\x05\x06")
    if end < 0 or len(tail) - end < 22:
        raise ValueError("zip end of central directory missing")
    _, disk, central_disk, disk_count, count, cd_size, cd_offset, comment = struct.unpack_from("<4s4H2LH",tail,end)
    if (disk or central_disk or disk_count != count or count > MAX_MEMBERS or cd_size > 8*1024*1024
            or end + 22 + comment != len(tail) or cd_offset + cd_size != start + end
            or cd_offset == 0xffffffff or cd_size == 0xffffffff):
        raise ValueError("unsupported or oversized zip directory")

def expand(path, folder, budget):
    """No extractall, no member-controlled disk paths. Verify CRC on EOF."""
    from .pipeline import sha256
    source_hash = sha256(path)
    source_size = path.stat().st_size
    if source_size > MAX_EXPANDED:raise ValueError("compressed source exceeds size policy")
    folder.mkdir(mode=0o700, parents=True, exist_ok=False)
    members = []
    def extract(stream, name, advertised=None):
        if advertised is not None and (advertised > MAX_MEMBER or budget["bytes"] + advertised > MAX_EXPANDED):
            raise ValueError("archive expanded size exceeds policy")
        if budget["members"] >= MAX_MEMBERS:
            raise ValueError("archive member count exceeds policy")
        # Preserve member suffix for explicit format dispatch; disk path generated locally.
        suffix = PurePosixPath(name).suffix
        target = folder / (str(len(members)).zfill(5) + suffix)
        length = 0
        with target.open("xb") as out:
            while True:
                chunk = stream.read(1024 * 1024)
                if not chunk:
                    break
                length += len(chunk)
                if length > MAX_MEMBER or budget["bytes"] + length > MAX_EXPANDED:
                    raise ValueError("archive expanded size exceeds policy")
                if path.suffix.lower() == ".gz" and length > max(1, source_size) * MAX_RATIO:
                    raise ValueError("gzip expansion ratio exceeds policy")
                out.write(chunk)
        if advertised is not None and advertised != length:
            raise ValueError("archive member size mismatch")
        budget["bytes"] += length
        budget["members"] += 1
        members.append((target, name))
    try:
        if path.suffix.lower() == ".zip":
            check_zip_directory(path,source_size)
            with zipfile.ZipFile(path) as z:
                infos = z.infolist()
                if len(infos) > MAX_MEMBERS:
                    raise ValueError("archive member count exceeds policy")
                seen = set()
                for info in infos:
                    if info.orig_filename != info.filename:raise ValueError("invalid archive member name")
                    name = valid_name(info.filename)
                    if name.casefold() in seen:
                        raise ValueError("duplicate archive member name")
                    seen.add(name.casefold())
                    mode = stat.S_IFMT(info.external_attr >> 16)
                    if mode not in {0, stat.S_IFDIR, stat.S_IFREG} or info.flag_bits & 1:
                        raise ValueError("archive links, special files and encrypted members are unsupported")
                    if info.is_dir():
                        continue
                    if info.file_size > max(1, info.compress_size) * MAX_RATIO:
                        raise ValueError("zip expansion ratio exceeds policy")
                    with z.open(info) as stream:
                        extract(stream, name, info.file_size)
        else:
            name = valid_name(path.name[:-3])
            with gzip.open(path, "rb") as stream:
                extract(stream, name)
    except (zipfile.BadZipFile, gzip.BadGzipFile, EOFError, RuntimeError, NotImplementedError, OSError) as exc:
        raise ValueError("invalid or unsupported compressed evidence") from exc
    if not members:
        raise ValueError("archive contains no file members")
    if path.stat().st_size != source_size or sha256(path) != source_hash:
        raise ValueError("archive changed during expansion")
    return members, {"sha256": source_hash, "size_bytes": source_size, "format": path.suffix.lower()[1:]}
