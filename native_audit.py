"""R10 Windows read-only evidence collector. No file content or cleanup.

Only rows emitted as ordinary single-link review files by a fresh in-process
metadata scan may receive a native FILE_READ_ATTRIBUTES probe. A shared
metadata handle is not a lock test, so real paths always report lock UNKNOWN.
Allocation evidence is not storage that can safely be reclaimed.
"""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import stat
import struct
import time
from datetime import datetime, timezone, timedelta
import re

import scanner
import stable_file_identity as identity
from scope_guard import DirectoryScope

CATEGORIES=frozenset(("log","temporary","cache","test_artifact"))
MAX_FILES=200
_SHORT=re.compile(r"~[0-9]+(?:\.|$)",re.I)

class AuditStopped(RuntimeError):pass

def _assert_relative(raw):
    if type(raw) is not str or not raw or len(raw)>1024 or raw.startswith(("/","\\")):
        raise scanner.ScanError("Đường dẫn tương đối không hợp lệ.")
    p=Path(raw)
    if p.is_absolute() or len(p.parts)>64 or p.drive or not p.parts:
        raise scanner.ScanError("Đường dẫn không nằm trong phạm vi.")
    raw_parts=re.split(r"[/\\]",raw)
    if any(not part or part in (".","..") or _SHORT.search(part) or part.endswith((" ","."))
           or scanner._protected_name(part)
           or any(ord(c)<32 or ord(c)==127 or c in '<>:"|?*' for c in part)
           for part in raw_parts):
        raise scanner.ScanError("Tên mơ hồ hoặc dữ liệu bảo vệ; giữ nguyên.")
    return p

def _check_file(scope, row):
    rel=_assert_relative(row.get("relative_path"))
    root=scope.verify()
    p=root/rel
    scanner.validate_windows_segments(p)
    canonical=scanner.canonicalize_validated_path(scanner.validate_path(p,directory=False),directory=False)
    if canonical.relative_to(root).parts!=rel.parts:
        raise scanner.ScanError("Alias hoặc chữ hoa/thường đã đổi; giữ nguyên.")
    st=canonical.lstat()
    if (scanner._is_link(st) or not stat.S_ISREG(st.st_mode) or st.st_nlink!=1
            or not st.st_dev or not st.st_ino or st.st_dev!=scope.device
            or row.get("identity")!=f"{st.st_dev}:{st.st_ino}"
            or row.get("size_bytes")!=st.st_size or row.get("hardlink_count")!=1
            or row.get("modified_at")!=scanner._utc(st.st_mtime)):
        raise scanner.ScanError("Metadata/định danh đã thay đổi; giữ nguyên.")
    return canonical,st

def _stream_totals(handle, standard):
    """Bounded FILE_STREAM_INFO using the already pinned metadata-only handle.
    Named stream names are never decoded, returned, hashed, or logged.
    None means unknown; do not treat an unsupported query as no ADS.
    """
    try:
        buf=identity.C.create_string_buffer(65536)
        if not identity._get(handle,7,identity.C.byref(buf),identity.C.sizeof(buf)):
            return None
        offset=0; default=0; count=0; logical=allocated=0
        limit=identity.C.sizeof(buf)
        while True:
            if offset%8 or offset+24>limit:
                return None
            next_offset,name_bytes,size,allocation=struct.unpack_from("<IIqq",buf,offset)
            end=offset+24+name_bytes
            if name_bytes<2 or name_bytes%2 or end>limit or size<0 or allocation<0:
                return None
            # Only compare unnamed stream and type markers; never decode names.
            name=buf[offset+24:end]
            if name==b":\x00:\x00$\x00D\x00A\x00T\x00A\x00":
                default+=1
                if size!=standard.EndOfFile or allocation!=standard.AllocationSize:
                    return None
            elif name.startswith(b":\x00") and name.endswith(b":\x00$\x00D\x00A\x00T\x00A\x00"):
                count+=1
                logical+=size;allocated+=allocation
            else:
                return None
            if count>512 or logical>2**63-1 or allocated>2**63-1 or default>1:
                return None
            if not next_offset:
                break
            if next_offset<24+name_bytes or next_offset%8 or offset+next_offset+24>limit:
                return None
            offset+=next_offset
        return (count,logical,allocated) if default==1 else None
    except (OSError,ValueError,OverflowError,struct.error):
        return None


def _native_shared_probe(path, observed):
    """No-reparse/no-recall FILE_READ_ATTRIBUTES; no content/read-data access."""
    if os.name!="nt":
        raise OSError("Native Windows metadata unavailable")
    handle=identity._create(str(path),0x80,7,None,3,0x00200000|0x00100000|0x02000000,None)
    if handle is None or handle==identity._bad_handle:
        raise identity.C.WinError(identity.C.get_last_error())
    try:
        before=identity._windows_snapshot(handle,observed)
        first=identity._query(handle,1,identity._Standard)
        streams_first=_stream_totals(handle,first)
        middle=identity._windows_snapshot(handle,observed)
        second=identity._query(handle,1,identity._Standard)
        streams_second=_stream_totals(handle,second)
        final=identity._windows_snapshot(handle,observed)
        streams=streams_first if streams_first==streams_second else None
        if before!=middle or before!=final or first.AllocationSize!=second.AllocationSize or first.AllocationSize<0:
            raise OSError("Native metadata changed during observation")
        allocation=int(first.AllocationSize)
    finally:
        identity._close(handle)
    if identity.path_snapshot(path,path.lstat())!=before:
        raise OSError("File identity changed after handle observation")
    return before,allocation,streams

def _stamp(snapshot, allocation, streams):
    # Native snapshot tuple's FileId is binary; serialize only metadata.
    payload={"volume_serial":snapshot[0],"file_id_hex":snapshot[1].hex(),
             "creation_time_100ns":snapshot[2],"last_write_100ns":snapshot[3],
             "change_time_100ns":snapshot[4],"attributes":snapshot[5],
             "logical_bytes":snapshot[6],"links":snapshot[7],
             "delete_pending":bool(snapshot[8]),"directory":bool(snapshot[9]),
             "allocation_bytes":allocation,
             "allocation_scope":"unnamed_data_stream_only",
             "ads_state":"unknown" if streams is None else "present" if streams[0] else "none_observed",
             "ads_count":None if streams is None else streams[0],
             "ads_logical_bytes":None if streams is None else streams[1],
             "ads_allocation_bytes":None if streams is None else streams[2]}
    digest=hashlib.sha256(json.dumps(payload,sort_keys=True,separators=(",",":")).encode("ascii")).hexdigest()
    return payload,digest

def audit(app,root,*,age_days=60,max_entries=1000,max_files=100,checkpoint=None,progress=None):
    if type(age_days) is not int or age_days not in (30,60,90):
        raise scanner.ScanError("Chọn 30, 60 hoặc 90 ngày.")
    if type(max_files) is not int or not 1<=max_files<=MAX_FILES:
        raise scanner.ScanError("Giới hạn kiểm chứng native từ 1 tới 200 tệp.")
    if type(max_entries) is not int or not 1<=max_entries<=10000:
        raise scanner.ScanError("Giới hạn scan native từ 1 tới 10.000 mục.")
    deadline=time.monotonic()+20
    user_check=checkpoint or (lambda:None)
    notify=progress or (lambda _phase,_n:None)
    def check():
        user_check()
        if time.monotonic()>deadline:
            raise AuditStopped("Hết ngân sách đọc metadata; không giữ kết quả dở dang.")
    check()
    scope=DirectoryScope.capture(root,app=app)
    scan=scanner.scan_root(app,scope.path,max_entries=max_entries,checkpoint=check,
                           progress=lambda n:notify("Đọc metadata",n))
    scope.verify()
    rows=[];attempted=0;verified=0;allocated=0;old_bytes=0;limited=False
    now=datetime.now(timezone.utc)
    cutoff=now-timedelta(days=age_days)
    for row in scan["records"]:
        check()
        out=dict(row)
        out.update(scan_status=row["status"],status="protected",native_state="held",
                   allocation_bytes=None,lock_state="unknown_not_tested",
                   evidence=None,evidence_sha256=None,review_only=False,
                   allocation_scope="unnamed_data_stream_only",ads_state="unknown",
                   ads_count=None,ads_logical_bytes=None,ads_allocation_bytes=None)
        if row["status"]!="review" or row["kind"]!="file" or row["category"] not in CATEGORIES:
            out["reason"]="Dữ liệu bảo vệ/chưa rõ; không mở handle native."
        elif row.get("modified_at") is None:
            out["reason"]="Thời điểm sửa đổi không rõ; giữ nguyên."
        elif scan["truncated"] or scan["issues"]:
            out["reason"]="Scan chưa đầy đủ; không kiểm chứng để đề xuất."
        elif os.name!="nt":
            out["reason"]="Native Windows không khả dụng; không đề xuất."
        elif attempted>=max_files:
            limited=True
            out["reason"]="Chưa kiểm chứng vì chạm giới hạn handle."
        else:
            attempted+=1
            notify("Đối chiếu handle Windows",attempted)
            try:
                path,st=_check_file(scope,row)
                snap,allocation,streams=_native_shared_probe(path,st)
                if snap[0]!=scope.native_device:
                    raise scanner.ScanError("Native file volume differs from selected root.")
                scope.verify();check()
                meta,digest=_stamp(snap,allocation,streams)
                out.update(native_state="verified",allocation_bytes=allocation,
                           evidence=meta,evidence_sha256=digest,
                           ads_state=meta["ads_state"],ads_count=meta["ads_count"],
                           ads_logical_bytes=meta["ads_logical_bytes"],ads_allocation_bytes=meta["ads_allocation_bytes"])
                verified+=1;allocated+=allocation
                modified=datetime.fromisoformat(row["modified_at"])
                if streams is None:
                    out["reason"]="Không xác minh được ADS; giữ nguyên."
                elif streams[0]:
                    out["reason"]="Có luồng dữ liệu ADS; giữ nguyên, không đọc nội dung."
                elif modified<=cutoff:
                    out.update(status="review",review_only=True,
                               reason="Metadata native khớp, tệp đủ tuổi sửa đổi; chưa kiểm chứng khóa/ứng dụng, chỉ xem xét.")
                    old_bytes+=row["size_bytes"]
                else:
                    out["reason"]="Metadata native khớp nhưng chưa đủ tuổi sửa đổi."
            except (OSError,ValueError,scanner.ScanError) as e:
                # No raw path or content from exceptions in evidence.
                out["reason"]="Native từ chối hoặc metadata thay đổi; giữ nguyên ("+type(e).__name__+")."
        rows.append(out)
    scope.verify();check()
    if limited:
        # Partial evidence is never a review proposal, although native
        # observations already made remain useful in the report.
        for out in rows:
            if out.get("review_only"):
                out.update(status="protected",review_only=False,
                           reason="Kiểm chứng native chưa đầy đủ; giữ nguyên dù tệp đủ tuổi.")
        old_bytes=0
    return {"app":app,"root_name":scope.path.name,"selected_root":str(scope.path),
            "root_identity":f"{scope.native_device}:{scope.native_inode}",
            "observed_at":now.isoformat(),"age_days":age_days,
            "records":rows,"entries_seen":scan["entries_seen"],"issues":scan["issues"],
            "truncated":bool(scan["truncated"] or limited),"native_attempted":attempted,
            "native_verified":verified,"native_allocation_bytes":allocated,
            "native_allocation_scope":"unnamed_data_stream_only",
            "ads_present_files":sum(r["ads_state"]=="present" for r in rows),
            "ads_unknown_files":sum(r["ads_state"]=="unknown" for r in rows),
            "known_unique_logical_bytes":scan["known_unique_logical_bytes"],
            "review_logical_bytes":old_bytes,"space_freed_bytes":0,
            "execution_allowed":False,"content_read":False,
            "limitations":["Chỉ FILE_READ_ATTRIBUTES; không đọc nội dung. Không thử khóa trên dữ liệu thực.",
                           "Allocation chỉ tính luồng dữ liệu chính tại thời điểm kiểm, không phải byte có thể thu hồi.",
                           "ADS chỉ đếm và cộng metadata, không xuất tên hoặc nội dung. Có ADS hoặc chưa rõ thì giữ nguyên.",
                           "Danh tính snapshot có thể đổi sau khi quan sát. Không dọn hoặc xóa.",
                           "Tuổi tệp từ last write, không phải tuổi hội thoại."] }
