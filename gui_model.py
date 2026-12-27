"""Pure presentation and bounded worker contract for Agent Cleaner R8."""
from __future__ import annotations
from dataclasses import dataclass
from datetime import datetime, timezone, timedelta
from pathlib import Path
from threading import Thread, Event, Lock
from queue import Queue, Empty
import time
from scanner import scan_root, ScanError
from scope_guard import DirectoryScope

APP_LABELS = {"codex":"Codex", "claude":"Claude Code", "opencode":"OpenCode",
              "vscode":"VS Code", "cursor":"Cursor", "cline":"Cline",
              "roo":"Roo Code", "test":"Kết quả kiểm thử"}
MODE_LABELS = {"scan":"Quét rác", "retention":"Hội thoại", "git":"Git worktree", "native":"Kiểm chứng Windows", "fixture":"Lab cách ly mẫu", "recovery":"Lab phục hồi mẫu"}
CATEGORY = {"log":"Nhật ký", "temporary":"Tệp tạm", "cache":"Bộ nhớ đệm",
            "test_artifact":"Kết quả test", "unknown":"Không rõ loại",
            "conversation":"Hội thoại", "conversation_and_project":"Hội thoại/dự án",
            "configuration":"Cấu hình", "credential":"Thông tin đăng nhập",
            "checkpoint":"Điểm khôi phục", "memory":"Bộ nhớ", "skill":"Skill",
            "sensitive_or_state":"Dữ liệu nhạy cảm/trạng thái", "test_golden":"Mẫu test chuẩn",
            "test_fixture":"Dữ liệu test", "database":"Cơ sở dữ liệu",
            "profile_workspace_history":"Hồ sơ workspace", "backup":"Sao lưu",
            "extension":"Tiện ích", "diagnostic":"Chẩn đoán", "task":"Công việc",
            "plan":"Kế hoạch", "download":"Tệp tải", "plugin":"Plugin", "state":"Trạng thái"}
STATUS = {"review":"Xem xét", "protected":"Giữ nguyên", "unknown":"Không rõ",
          "candidate":"Xem xét", "archived":"Đã lưu trữ", "disabled":"Đang tắt",
          "observed":"Đã quan sát"}
LAB_STEPS={"initial":"Khởi tạo mẫu","lock_probe":"Thử khóa mẫu","quarantine":"Cách ly mẫu",
           "restore":"Khôi phục mẫu","final":"Kiểm tra cuối","fixture_state_after_error":"Vị trí sau lỗi"}
LAB_STATES={"ready":"Sẵn sàng","held":"Đã cách ly","restored":"Đã khôi phục","HOLD":"Dừng / giữ nguyên",
            "original_verified":"Mẫu tại vị trí gốc","held_verified":"Mẫu tại vị trí cách ly",
            "interrupted":"Worker đã gián đoạn","exclusive_probe_ok_instant":"Khóa mẫu đã đối chiếu",
            "observed":"Đã quan sát"}
PAGE_SIZE = 200

def human_bytes(n):
    if n is None: return "—"
    n = int(n)
    value=float(n)
    for unit in ("B","KiB","MiB","GiB","TiB"):
        if abs(value)<1024 or unit=="TiB":
            return f"{n:,} B" if unit=="B" else f"{value:,.1f} {unit}"
        value/=1024

def row_status(mode, r):
    if mode in ("fixture","recovery"):
        return "unknown" if r.get("state")=="HOLD" else "observed"
    if mode=="native":
        if r.get("native_state")!="verified":return "unknown" if r.get("scan_status")=="review" else "protected"
        return "review" if r.get("review_only") else "protected"
    if mode=="scan":
        if r.get("category")=="unknown" or r.get("kind") in ("mount","unavailable","special"):
            return "unknown"
        return "review" if r.get("status")=="review" else "protected"
    if mode=="retention":
        value=r.get("decision")
        if value=="candidate": return "review"
        if value in ("protected","archived","disabled"): return value
        return "unknown"
    return "unknown" if r.get("status")!="observed" or r.get("dirty") is None else "observed"

@dataclass(frozen=True)
class Result:
    mode: str
    label: str
    data: object
    scope: DirectoryScope | None = None
    demo: bool = False

    @property
    def rows(self):
        return self.data["records"] if self.mode in ("scan","native","fixture","recovery") else self.data

    @property
    def partial(self):
        return (self.mode in ("scan","native") and bool(self.data.get("truncated") or self.data.get("issues"))) or (self.mode in ("fixture","recovery") and bool(self.data.get("hold")))

    def export(self, destination):
        from exporter import write_report
        return write_report(self.data, destination, forbidden_scope=self.scope)

    def summary(self):
        rows=self.rows
        counts={k:0 for k in ("review","protected","unknown","archived","disabled","observed")}
        for row in rows: counts[row_status(self.mode,row)]+=1
        if self.mode in ("fixture","recovery"):
            return [("Bước bằng chứng",str(len(rows))),("Trạng thái lab",self.data["label_state"]),("Môi trường","Mẫu tự tạo"),("Dung lượng giải phóng","0 B")]
        if self.mode=="native":
            return [("Handle đã kiểm / thử",f'{self.data["native_verified"]:,} / {self.data["native_attempted"]:,}'),
                    ("Allocation luồng chính",human_bytes(self.data["native_allocation_bytes"])),
                    ("Logic đủ tuổi xem xét",human_bytes(self.data["review_logical_bytes"])),
                    ("Dung lượng giải phóng","0 B")]
        if self.mode=="scan":
            return [("Mục đã kiểm (gồm thư mục)", f'{self.data["entries_seen"]:,}'),
                    ("Byte logic xem xét", human_bytes(self.data["review_logical_bytes"])),
                    ("Giữ nguyên / không rõ", f'{counts["protected"]:,} / {counts["unknown"]:,}'),
                    ("Dung lượng đã giải phóng","0 B")]
        if self.mode=="retention":
            return [("Hội thoại metadata",f"{len(rows):,}"),("Đề xuất xem xét",f'{counts["review"]:,}'),
                    ("Giữ / lưu trữ / tắt",f'{counts["protected"]:,} / {counts["archived"]:,} / {counts["disabled"]:,}'),
                    ("Dung lượng đã giải phóng","0 B")]
        return [("Worktree",f"{len(rows):,}"),("Đã quan sát",f'{counts["observed"]:,}'),
                ("Trạng thái không rõ",f'{counts["unknown"]:,}'),("Đã xóa / sửa","0")]

def display_row(mode, r):
    if mode in ("fixture","recovery"):
        return (LAB_STEPS.get(r["step"],r["step"]),r["note"],LAB_STATES.get(r["state"],r["state"]),
                "HOLD / xem lại" if r["state"]=="HOLD" else "Đã quan sát")
    if mode=="native":
        return (CATEGORY.get(r.get("category"),r.get("category","—")),r.get("relative_path","—"),
                human_bytes(r.get("size_bytes"))+" / "+human_bytes(r.get("allocation_bytes")),
                STATUS[row_status(mode,r)])
    if mode=="scan":
        return (CATEGORY.get(r.get("category"),r.get("category","—")),
                r.get("relative_path","—"),human_bytes(r.get("size_bytes")),
                STATUS[row_status(mode,r)])
    if mode=="retention":
        return (APP_LABELS.get(r.get("app"),r.get("app") or "—"),
                r.get("id") or "—",
                str(r["age_days"])+" ngày" if r.get("age_days") is not None else "—",
                STATUS[row_status(mode,r)])
    kind="Repo chính" if r.get("is_main") is True else "Worktree" if r.get("is_main") is False else "Repo"
    state="Đã sửa" if r.get("dirty") is True else "Git không báo thay đổi" if r.get("dirty") is False else "Chưa biết"
    return (kind,r.get("path") or "—",state,STATUS[row_status(mode,r)])

def filtered_indices(result, filter_key="all", query=""):
    query=query.casefold().strip()
    for i,row in enumerate(result.rows):
        status=row_status(result.mode,row)
        if filter_key=="keep" and status not in ("protected","archived","disabled","observed"): continue
        if filter_key not in ("all","keep") and status!=filter_key: continue
        if query and query not in " ".join(map(str,display_row(result.mode,row))).casefold(): continue
        yield i

def detail_text(mode, row):
    if mode in ("fixture","recovery"):
        return row["detail"]+"\nChỉ mẫu tự tạo. Không xóa vĩnh viễn, không thao tác tệp thật."
    if mode=="native":
        return (f'{row.get("reason","—")} | Logic: {human_bytes(row.get("size_bytes"))} | '
                f'Allocation luồng chính: {human_bytes(row.get("allocation_bytes"))} | Khóa: chưa thử.\n'
                f'ADS: {row.get("ads_count") if row.get("ads_count") is not None else "chưa rõ"} | Dung lượng logic ADS: {human_bytes(row.get("ads_logical_bytes"))}. Giữ nguyên nếu có hoặc chưa rõ.\n'
                f'Checksum bằng chứng metadata: {row.get("evidence_sha256") or "không có"}. Không phải checksum nội dung.')
    if mode=="scan":
        return (f'{row.get("reason","—")}\nLoại: {CATEGORY.get(row.get("category"),row.get("category"))} | '
                f'Kích thước: {human_bytes(row.get("size_bytes"))} | '
                f'Liên kết: {row.get("hardlink_count") if row.get("hardlink_count") is not None else "không rõ"} | '
                f'Sửa đổi (UTC): {row.get("modified_at") or "không rõ"}')
    if mode=="retention":
        return (f'Quyết định: {STATUS[row_status(mode,row)]} | '
                f'Hoạt động cuối (UTC): {row.get("last_activity") or "không rõ"}\n'
                f'Lý do kỹ thuật: {", ".join(row.get("reasons",[]))}. Chỉ đề xuất, không xóa.')
    val=lambda key: "Có" if row.get(key) is True else "Không" if row.get(key) is False else "Không rõ"
    return (f'Nhánh: {row.get("branch") or "không rõ"} | Khóa: {val("locked")} | '
            f'Prunable: {val("prunable")} | Commit chưa gửi: {row.get("outgoing") if row.get("outgoing") is not None else "không rõ"}\n'
            f'Cờ ẩn thay đổi: assume-unchanged={row.get("assume_unchanged_count")}, skip-worktree={row.get("skip_worktree_count")}.\n'
            f'Git không báo thay đổi không đồng nghĩa nội dung nguyên vẹn; ADS/đang sử dụng chưa kiểm chứng.\n'
            f'Không đủ bằng chứng để xóa. Ghi chú kỹ thuật: {"; ".join(row.get("notes",[]))}')

class TaskAbort(RuntimeError): pass

class Job:
    """At most one daemon worker. Progress coalesces, result queue has one item."""
    def __init__(self, token, operation, fn, *, seconds=35, cancellable=True):
        self.token=token; self.operation=operation; self.fn=fn
        self.cancellable=cancellable; self.stop=Event(); self.deadline=time.monotonic()+seconds
        self.result=Queue(maxsize=1); self.lock=Lock(); self.latest=("Đang chuẩn bị…",None)
        self.thread=Thread(target=self._run,daemon=True,name="agent-cleaner-"+operation)

    def start(self): self.thread.start(); return self
    def cancel(self):
        if self.cancellable: self.stop.set()
        return self.cancellable
    def checkpoint(self):
        if self.stop.is_set(): raise TaskAbort("Đã hủy; không giữ kết quả.")
        if time.monotonic()>self.deadline and self.cancellable:
            raise TaskAbort("Hết thời gian khảo sát; cần chọn phạm vi nhỏ hơn.")
    def progress(self, phase, count=None):
        with self.lock: self.latest=(phase,count)
    def state(self):
        with self.lock: return self.latest
    def poll(self):
        try:return self.result.get_nowait()
        except Empty:return None
    def _run(self):
        try:
            self.checkpoint()
            value=self.fn(self)
            self.checkpoint()
            item=("ok",value)
        except TaskAbort as e:
            item=("cancelled",str(e))
        except Exception as e:
            item=("error",f"{type(e).__name__}: {e}")
        self.result.put(item)

def _demo_retention(now):
    def row(i,age,**kwargs):
        raw=dict(app="codex",id=i,parent_id=None,last_activity=(now-timedelta(days=age)).isoformat(),
                 observed_at=now.isoformat(),state="inactive",pinned=False,pending=False,
                 open_pr=False,dirty=False,remote=False,sync=False,unknown=False)
        raw.update(kwargs);return raw
    return [row("demo-45-ngay",45),row("demo-75-ngay",75),row("demo-120-ngay",120),
            row("demo-da-ghim",120,pinned=True),row("demo-luu-tru",150,state="archived"),
            row("demo-con-dang-mo",140,state="active"),row("demo-lien-ket",130,parent_id="demo-con-dang-mo")]

def observe(job, mode, app, path, days, limit, demo=False, *, scenario="after-quarantine-rename"):
    if mode in ("fixture","recovery"):
        # No input path passed to lab APIs, ever. Explicit GUI confirmation
        # occurs before the non-cancellable generated-fixture roundtrip.
        if path: raise ScanError("Lab không nhận đường dẫn tùy chọn.")
        import json
        job.progress("Đang kiểm tra mẫu tổng hợp…")
        if mode=="fixture":
            from fixture_lab import exercise
            report=exercise(do_move=demo)
            steps=[(key,report[key]) for key in ("initial","lock_probe","quarantine","restore","final","fixture_state_after_error") if key in report]
            root=report["initial"]["lab_root"]
            hold="error_type" in report
        else:
            from recovery_lab import exercise
            report=exercise(scenario,do_move=demo)
            steps=[(f"Bước {i+1}",v) for i,v in enumerate(report["trace"])]
            root=report["root"]
            hold=any(v.get("state")=="HOLD" for _,v in steps) or (demo and not report.get("exercise_passed"))
        records=[]
        for key,obj in steps:
            state=str(obj.get("state",obj.get("phase","observed")))
            if state=="HOLD": hold=True
            note=str(obj.get("reason",obj.get("phase",LAB_STEPS.get(key,key))))
            records.append({"step":key,"note":note,"state":state,
                            "detail":json.dumps(obj,ensure_ascii=False,indent=2)})
        if hold:
            records.append({"step":"Kiểm tra","note":"Dừng / chưa xác minh","state":"HOLD",
                            "detail":"Lab không chứng minh hoàn tất. Giữ mẫu và nhật ký để kiểm tra."})
        scope=DirectoryScope.capture(root);scope.verify()
        data={"fixture_only":True,"demo_only":True,"real_execution_allowed":False,
              "space_freed_bytes":0,"hold":hold,"records":records,"evidence":report,
              "label_state":"HOLD" if hold else "Đã thử" if demo else "Xem trước"}
        return Result(mode,"Mẫu tự tạo tại TEMP | "+str(scope.path),data,scope,True)
    if mode=="native":
        from native_audit import audit
        if demo:
            from fixture_lab import generate
            session=generate()
            target=session.source.parent.parent
        else:target=path
        scope=DirectoryScope.capture(target,app="codex" if demo else app)
        job.progress("Đang kiểm chứng Windows…",0)
        data=audit("codex" if demo else app,scope.path,age_days=days,max_entries=1000,max_files=100,
                   checkpoint=job.checkpoint,progress=lambda phase,n:job.progress(phase,n))
        scope.verify()
        if demo:data={**data,"demo_only":True}
        return Result(mode,("DEMO TỔNG HỢP | " if demo else "")+str(scope.path),data,scope,demo)
    if mode=="scan":
        job.progress("Đang kiểm tra thư mục…",0)
        target=Path(__file__).absolute().parent/"fixtures"/"codex" if demo else path
        scope=DirectoryScope.capture(target,app="codex" if demo else app)
        data=scan_root("codex" if demo else app,scope.path,max_entries=limit,
                       checkpoint=job.checkpoint,
                       progress=lambda n:job.progress("Đang đọc metadata…",n))
        scope.verify()
        if demo: data={**data,"demo_only":True}
        return Result(mode,("DEMO TỔNG HỢP | " if demo else "")+str(scope.path),data,scope,demo)
    if mode=="retention":
        from retention import evaluate
        from agent_cleaner import _input_metadata
        if days not in (30,60,90): raise ScanError("Chọn 30, 60 hoặc 90 ngày trước khi xem trước.")
        now=datetime.now(timezone.utc)
        job.progress("Đang kiểm tra metadata hội thoại…")
        raw=_demo_retention(now) if demo else _input_metadata(path)
        job.checkpoint()
        rows=evaluate(raw,days,now)
        job.checkpoint()
        if demo: rows=[{**r,"demo_only":True} for r in rows]
        return Result(mode,("DEMO TỔNG HỢP" if demo else str(path))+f" | {days} ngày",rows,None,demo)
    if mode=="git":
        from git_advisor import inspect_repo
        if demo:
            return Result(mode,"DEMO GIẢ LẬP | không chạy Git",[
                dict(kind="git_worktree",path="demo/repo",is_main=True,status="observed",dirty=True,
                     locked=False,prunable=False,outgoing=None,branch="refs/heads/demo",safe_to_delete=False,dirty_semantics="git_porcelain_only",
                     worktree_content_integrity="not_verified",worktree_ads_state="not_checked",worktree_active_use="unknown",
                     notes=["Ví dụ minh họa; không quan sát repo thật."],demo_only=True),
                dict(kind="git_worktree",path="demo/worktree",is_main=False,status="unknown",dirty=None,
                     locked=None,prunable=None,outgoing=None,branch=None,safe_to_delete=False,dirty_semantics="git_porcelain_only",
                     worktree_content_integrity="not_verified",worktree_ads_state="not_checked",worktree_active_use="unknown",
                     notes=["Ví dụ chưa xác minh; không được xóa."],demo_only=True)],None,True)
        job.progress("Đang kiểm tra Git ở phạm vi đã chọn…")
        scope=DirectoryScope.capture(path)
        rows=inspect_repo(scope.path,checkpoint=job.checkpoint)
        scope.verify()
        return Result(mode,str(scope.path),rows,scope)
    raise ScanError("Chế độ không hợp lệ.")
