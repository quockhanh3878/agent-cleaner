"""Agent Cleaner MVP — report-only. Python 3.10+."""
from __future__ import annotations
import argparse
import json
import math
from pathlib import Path
from release_version import APP_TITLE
from datetime import datetime, timezone
import sys
from scanner import (ADAPTERS, ScanError, scan_root, validate_path,
                     canonicalize_validated_path, private_path_denied, _protected_name)
from scope_guard import DirectoryScope
from exporter import write_report
from guarded_io import read_regular

HERE = Path(__file__).absolute().parent

def _input_metadata(path: str | Path):
    p = canonicalize_validated_path(validate_path(path, directory=False), directory=False)
    name=p.name.casefold()
    # Deliberate, prepared metadata only. Deny known private app locations
    # before opening JSON; input name is not proof of schema, but adds a guard.
    if (name != "metadata.json" and not name.endswith("-metadata.json")) or _protected_name(name) or private_path_denied(p.parent, builtin_metadata=(p == HERE / "fixtures" / "session-metadata.json")):
        raise ScanError("Chỉ nhận metadata.json hoặc *-metadata.json đã chuẩn bị riêng ngoài thư mục dữ liệu riêng tư.")
    def pairs(items):
        result={}
        for key,value in items:
            if key in result: raise ScanError("Duplicate JSON key.")
            result[key]=value
        return result
    def constant(_):
        raise ScanError("Nonfinite JSON number.")
    def finite_float(value):
        result=float(value)
        if not math.isfinite(result): raise ScanError("Nonfinite JSON number.")
        return result
    try:
        raw=read_regular(p,4*1024*1024)
        data=json.loads(raw.decode("utf-8-sig"),object_pairs_hook=pairs,
                        parse_constant=constant,parse_float=finite_float)
    except (UnicodeError, RecursionError, json.JSONDecodeError) as e:
        raise ScanError("Invalid UTF-8/JSON metadata.") from e
    # Schema is flat rows; nested values are not part of the approved input.
    if isinstance(data,list):
        for row in data:
            if not isinstance(row,dict) or any(isinstance(v,(dict,list)) for v in row.values()):
                raise ScanError("Nested JSON is not prepared flat metadata.")
    if not isinstance(data, list) or len(data) > 10000:
        raise ScanError("JSON phải là danh sách metadata tối đa 10.000 mục.")
    return data

def _emit(data, out, scope=None):
    if out:
        write_report(data, out, forbidden_scope=scope)
        print(f"Đã lưu báo cáo mới: {out}", file=sys.stderr)
    else:
        print(json.dumps(data, ensure_ascii=False, indent=2))

def main(argv=None):
    p = argparse.ArgumentParser(description=f"{APP_TITLE}, chỉ đọc và báo cáo. Không xóa.")
    p.add_argument("--version", action="version", version=APP_TITLE)
    sub = p.add_subparsers(dest="command", required=True)
    s = sub.add_parser("scan", help="Quét metadata ở một thư mục ứng dụng đã chọn")
    s.add_argument("--app", required=True, choices=ADAPTERS)
    s.add_argument("--root", required=True, help="Đường dẫn tuyệt đối thư mục dữ liệu")
    s.add_argument("--max-entries", type=int, default=10000)
    s.add_argument("--out", help="Tạo báo cáo JSON/CSV mới, đường dẫn tuyệt đối")
    d = sub.add_parser("demo", help="Chỉ quét fixture tổng hợp đi kèm")
    d.add_argument("--out")
    ret = sub.add_parser("retention", help="Đề xuất tuổi hội thoại từ metadata JSON do người dùng chọn")
    ret.add_argument("--metadata", required=True)
    ret.add_argument("--days", type=int, choices=[0,30,60,90], default=0)
    ret.add_argument("--out")
    g = sub.add_parser("worktrees", help="Kiểm tra Git worktree read-only trên repo được chọn")
    g.add_argument("--repo", required=True)
    g.add_argument("--out")
    sub.add_parser("gui", help="Mở giao diện tiếng Việt")
    n = sub.add_parser("native-audit", help="Đối chiếu metadata Win32, không đọc nội dung")
    n.add_argument("--app", required=True, choices=ADAPTERS)
    n.add_argument("--root", required=True)
    n.add_argument("--days", type=int, choices=(30,60,90), default=60)
    n.add_argument("--max-entries", type=int, default=1000)
    n.add_argument("--max-files", type=int, default=100)
    n.add_argument("--out")
    recovery = sub.add_parser("recovery-lab", help="Disposable fixture cross-worker recovery")
    recovery.add_argument("--scenario", choices=("before-quarantine-rename","after-quarantine-rename","before-restore-rename","after-restore-rename"), default="after-quarantine-rename")
    recovery.add_argument("--exercise", action="store_true", help="Only generated fixture; terminate own worker at a checkpoint")
    lab = sub.add_parser("fixture-lab", help="Tạo sandbox tổng hợp; chỉ cách ly/khôi phục mẫu do tool tạo")
    lab.add_argument("--exercise", action="store_true", help="Cho phép thực hành rename/restore mẫu tổng hợp; mặc định chỉ xem trước")
    a = p.parse_args(argv)
    try:
        if a.command == "scan":
            scope=DirectoryScope.capture(a.root,app=a.app)
            data=scan_root(a.app, scope.path, max_entries=a.max_entries)
            scope.verify()
            _emit(data, a.out, scope)
        elif a.command == "demo":
            scope=DirectoryScope.capture(HERE / "fixtures" / "codex",app="codex")
            data=scan_root("codex", scope.path)
            scope.verify()
            _emit({**data,"demo_only":True}, a.out, scope)
        elif a.command == "retention":
            from retention import evaluate
            _emit(evaluate(_input_metadata(a.metadata), a.days, datetime.now(timezone.utc)), a.out)
        elif a.command == "worktrees":
            from git_advisor import inspect_repo
            scope=DirectoryScope.capture(a.repo)
            data=inspect_repo(scope.path)
            scope.verify()
            _emit(data, a.out, scope)
        elif a.command == "native-audit":
            from native_audit import audit
            scope=DirectoryScope.capture(a.root,app=a.app)
            data=audit(a.app,scope.path,age_days=a.days,max_entries=a.max_entries,max_files=a.max_files)
            scope.verify()
            _emit(data,a.out,scope)
        elif a.command == "recovery-lab":
            from recovery_lab import exercise
            outcome=exercise(a.scenario,do_move=a.exercise)
            _emit(outcome,None)
            if any(r.get("state")=="HOLD" for r in outcome["trace"]) or (a.exercise and not outcome.get("exercise_passed")):
                return 2
        elif a.command == "fixture-lab":
            from fixture_lab import exercise
            outcome=exercise(do_move=a.exercise)
            _emit(outcome,None)
            if "error_type" in outcome:
                return 2
        elif a.command == "gui":
            from gui import launch
            launch()
        return 0
    except (ScanError, ValueError, OSError, ImportError, RuntimeError) as e:
        print(f"Không hoàn thành: {e}", file=sys.stderr)
        return 2

if __name__ == "__main__":
    # Keep redirected JSON and diagnostics UTF-8 on every Windows console.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream,"reconfigure"):
            stream.reconfigure(encoding="utf-8",errors="backslashreplace")
    raise SystemExit(main())

