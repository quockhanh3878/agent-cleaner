"""Explicit local reports, no overwrites, no spreadsheet formula execution."""
from __future__ import annotations
import csv
import json
import os
import io
import stat
import tempfile
from stable_file_identity import path_snapshot, fd_snapshot
from scope_guard import DirectoryScope
from pathlib import Path
from scanner import (ScanError, validate_path, validate_windows_segments,
                     canonicalize_validated_path, private_path_denied, _protected_name, _is_link)

def _excel_safe(value):
    if isinstance(value, (dict, list)):
        value = json.dumps(value, ensure_ascii=False)
    if isinstance(value, str) and (value.startswith(("\t","\r","\n")) or value.lstrip().startswith(("=", "+", "-", "@"))):
        return "'" + value
    return value

def write_report(data, target: str | Path, *, forbidden_scope=None, attest_publication=False):
    # Synthetic transaction journals may request a Win32 publication identity
    # tied to the staged descriptor. Normal report callers retain Path return.
    if attest_publication and os.name!="nt":
        raise ScanError("Windows publication identity unavailable.")
    p = Path(target).expanduser()
    if not p.is_absolute() or ".." in p.parts or p.suffix.lower() not in (".json", ".csv"):
        raise ScanError("Chọn đường dẫn tuyệt đối đuôi .json hoặc .csv.")
    validate_windows_segments(p)
    # Existing parent only; never resolve a missing or occupied destination.
    p = canonicalize_validated_path(validate_path(p.parent)) / p.name
    if _protected_name(p.name) or private_path_denied(p.parent):
        raise ScanError("Chọn nơi lưu báo cáo riêng, ngoài dữ liệu ứng dụng/secret/Git.")
    validate_path(p.parent)
    parent_scope=DirectoryScope.capture(p.parent)
    parent=p.parent.lstat()
    def parent_ok(check_scope=True):
        validate_path(p.parent)
        parent_scope.verify()
        if check_scope and forbidden_scope is not None:
            forbidden_scope.assert_export_outside(p.parent)
        st=p.parent.lstat()
        if (_is_link(st) or not stat.S_ISDIR(st.st_mode) or not st.st_dev or not st.st_ino
                or (st.st_dev,st.st_ino)!=(parent.st_dev,parent.st_ino)):
            raise ScanError("Report parent identity changed.")
    parent_ok()
    # Fully serialize before any output creation; never present partial JSON/CSV.
    if p.suffix.lower() == ".json":
        payload=(json.dumps(data,ensure_ascii=False,indent=2,allow_nan=False)+"\n").encode("utf-8")
    else:
        rows = data.get("records", []) if isinstance(data, dict) else data
        if not isinstance(rows, list) or not all(isinstance(r, dict) for r in rows):
            raise ScanError("Invalid CSV rows.")
        if isinstance(data, dict):
            meta = {f"scan_{k}": data.get(k) for k in (
                "app","root_name","observed_at","truncated","entries_seen","issues","limitations",
                "logical_bytes","known_unique_logical_bytes","review_logical_bytes","space_freed_bytes"
            )}
            if "demo_only" in data:
                meta["scan_demo_only"]=data["demo_only"]
            rows = [{**row, **meta} for row in rows] or [meta]
        columns = list(dict.fromkeys(key for r in rows for key in r.keys()))
        if not all(isinstance(k,str) for k in columns):
            raise ScanError("Invalid CSV field names.")
        safe_columns=[_excel_safe(k) for k in columns]
        if len(set(safe_columns))!=len(columns):
            raise ScanError("Ambiguous CSV headers.")
        stream=io.StringIO(newline="")
        writer=csv.writer(stream)
        writer.writerow(safe_columns)
        for row in rows:
            writer.writerow([_excel_safe(row.get(k,"")) for k in columns])
        payload=stream.getvalue().encode("utf-8-sig")
    if len(payload)>64*1024*1024:
        raise ScanError("Report exceeds 64 MiB output limit.")
    parent_ok()
    fd, name=tempfile.mkstemp(prefix=".agent-cleaner-report-",suffix=".tmp",dir=p.parent)
    staged=Path(name)
    stage_stat=os.fstat(fd)
    stage_id=(stage_stat.st_dev,stage_stat.st_ino)
    published=None
    try:
        with os.fdopen(fd,"wb") as f:
            if not all(stage_id): raise ScanError("Stage identity unavailable.")
            f.write(payload); f.flush(); os.fsync(f.fileno())
            snapshot=fd_snapshot(f.fileno(),os.fstat(f.fileno()))
        parent_ok()
        if path_snapshot(staged,staged.lstat())!=snapshot:
            raise ScanError("Report staging identity changed.")
        # Windows rename refuses existing destination; POSIX link publishes
        # an already complete file atomically without replacing any name.
        if os.name=="nt":
            os.rename(staged,p)
            if attest_publication:
                parent_ok()
                published=path_snapshot(p,p.lstat())
                # Rename may update NT ChangeTime. All other native fields,
                # especially full volume serial and FileId, must match stage.
                if (published[:4],published[5:])!=(snapshot[:4],snapshot[5:]):
                    raise ScanError("Published report identity differs from staged descriptor.")
        else:
            os.link(staged,p,follow_symlinks=False)
    finally:
        # Only our own generated staging name; never unlink the destination.
        try:
            # Source scope may have failed; still remove only our own stage
            # when the output parent and the stage identity remain pinned.
            parent_ok(check_scope=False)
            st=staged.lstat()
            if not _is_link(st) and stat.S_ISREG(st.st_mode) and (st.st_dev,st.st_ino)==stage_id:
                staged.unlink()
        except (FileNotFoundError,ScanError,OSError): pass
    return (p,published) if attest_publication else p

