"""Read-only metadata scanner for explicit, user-chosen application roots."""
from __future__ import annotations
from datetime import datetime, timezone
from pathlib import Path
import os
import stat

# Exact immediate child names only. Never search other drives/home or discover roots.
# "review" is a suggestion, NOT an authorization to delete.
ADAPTERS = {
    "codex": {
        "logs": ("log", "review"), "log": ("log", "review"),
        "tmp": ("temporary", "review"),
        "sessions": ("conversation", "protected"),
        "archived_sessions": ("conversation", "protected"),
        "memories": ("memory", "protected"), "skills": ("skill", "protected"),
        "config.toml": ("configuration", "protected"), "auth.json": ("credential", "protected"),
    },
    "claude": {
        "debug": ("log", "review"), "logs": ("log", "review"),
        "cache": ("cache", "review"),
        "projects": ("conversation_and_project", "protected"),
        "file-history": ("checkpoint", "protected"), "todos": ("task", "protected"),
        "plans": ("plan", "protected"), "downloads": ("download", "protected"),
        "settings.json": ("configuration", "protected"), "plugins": ("plugin", "protected"),
    },
    "opencode": {
        "log": ("log", "review"), "logs": ("log", "review"),
        "cache": ("cache", "review"),
        "storage": ("conversation_and_project", "protected"),
        "snapshot": ("checkpoint", "protected"), "snapshots": ("checkpoint", "protected"),
        "opencode.db": ("database", "protected"),
        "auth.json": ("credential", "protected"), "config.json": ("configuration", "protected"),
    },
    "vscode": {}, "cursor": {}, "cline": {}, "roo": {},
    "test": {
        "test-results": ("test_artifact", "review"), "playwright-report": ("test_artifact", "review"),
        "blob-report": ("test_artifact", "review"), "coverage": ("test_artifact", "review"),
        "snapshots": ("test_golden", "protected"), "fixtures": ("test_fixture", "protected"),
        "__snapshots__": ("test_golden", "protected"),
    },
}
for _app in ("vscode", "cursor"):
    ADAPTERS[_app] = {
        "Cache": ("cache", "review"), "CachedData": ("cache", "review"),
        "Code Cache": ("cache", "review"), "GPUCache": ("cache", "review"),
        "logs": ("log", "review"), "Crashpad": ("diagnostic", "protected"),
        "User": ("profile_workspace_history", "protected"),
        "extensions": ("extension", "protected"), "Backups": ("backup", "protected"),
    }
for _app in ("cline", "roo"):
    ADAPTERS[_app] = {
        "cache": ("cache", "review"), "logs": ("log", "review"),
        "tasks": ("conversation", "protected"), "checkpoints": ("checkpoint", "protected"),
        "settings": ("configuration", "protected"), "state": ("state", "protected"),
    }

REPARSE = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
UNSAFE_ATTRIBUTES = REPARSE | 0x1000 | 0x40000 | 0x400000
PROTECTED_NAMES = {"auth.json", "credentials.json", "settings.json", "config.toml",
                   "config.json", ".env", ".git", "secrets.json", "tokens.json",
                   "history.json", "keybindings.json", "storage.json", "golden", "goldens", "fixtures",
                   "__snapshots__", "snapshots", "baseline", "baselines", "pinned",
                   "sessions", "archived_sessions", "projects", "file-history", "history",
                   "checkpoints", "checkpoint", "memory", "memories", "tasks", "todos",
                   "plans", "storage", "state", "settings", "skills", "plugins", "extensions",
                   "backups", "backup", "user", "crashpad", "snapshot", "downloads"}
PROTECTED_SUFFIXES = (".sqlite", ".sqlite3", ".db", ".db-wal", ".db-shm", ".sqlite-wal",
                      ".sqlite-shm", ".sqlite3-wal", ".sqlite3-shm", ".pem", ".key", ".pfx")

class ScanError(ValueError): pass

def _is_link(st: os.stat_result) -> bool:
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & UNSAFE_ATTRIBUTES)

PRIVATE_METADATA_COMPONENTS = {
    ".git", ".codex", ".claude", ".opencode", ".cursor", ".cline", ".roo",
    "sessions", "archived_sessions", "file-history", "checkpoint", "checkpoints",
    "history", "memories", "memory", "tasks", "snapshots", "snapshot",
    "globalstorage", "workspacestorage", "user", "storage", "state",
    "projects", "skills", "plans", "todos", "backups", "backup",
    "settings", "plugins", "extensions", "crashpad", "downloads",
    "golden", "goldens", "__snapshots__", "baseline", "baselines", "pinned", "fixtures",
}
# Shared hard-deny installation ancestry. Normal AppData/Local/Roaming
# descendants remain usable; specific private names below are denied.
SYSTEM_ANCESTORS = frozenset(("windows","system32","program files","program files (x86)","programdata",
                              "syswow64","winsxs","system volume information","$recycle.bin","windows.old"))
APP_ROOT_NAMES = {"codex": ".codex", "claude": ".claude", "opencode": ".opencode",
                  "cursor": ".cursor", "cline": ".cline", "roo": ".roo"}
EXTENSION_ROOTS = {"cline": "saoudrizwan.claude-dev", "roo": "rooveterinaryinc.roo-cline"}
PROTECTED_NAMES.update(PRIVATE_METADATA_COMPONENTS)


def allowed_selected_app_root(path: Path, app: str) -> bool:
    return path.name.casefold() == APP_ROOT_NAMES.get(app)


def private_path_denied(path: Path, app: str | None = None, *, builtin_metadata=False) -> bool:
    """Shared name guard for explicit roots, retention and export parents.

    The account name immediately under Users/home isn't app metadata.
    Only an exact selected known app root, or an exact immediate known
    extension folder under globalStorage, receives a scanner-only exception.
    No descendant of these private roots is thereby authorized for export,
    retention metadata reading or Git inspection.
    """
    parts = [p.casefold() for p in path.parts[1:]]
    if len(parts) >= 2 and parts[0] in ("users", "home"):
        parts = parts[2:]
    exceptions = set()
    built_in = Path(__file__).absolute().parent / "fixtures"
    if app == "codex" and path == built_in / "codex" and len(parts) >= 2:
        exceptions.add(len(parts)-2)
    if builtin_metadata and path == built_in and parts:
        exceptions.add(len(parts)-1)
    if app and allowed_selected_app_root(path, app) and parts:
        exceptions.add(len(parts) - 1)
    extension = EXTENSION_ROOTS.get(app)
    if extension and len(parts) >= 2 and parts[-2:] == ["globalstorage", extension]:
        exceptions.add(len(parts) - 2)
        if len(parts) >= 3 and parts[-3] == "user":
            exceptions.add(len(parts) - 3)
    # _protected_name includes the exact private component set and the same
    # credential/config prefix/suffix policy used while traversing child names.
    # Apply to ALL canonical ancestors for scanners, readers, Git and exports.
    # Exact narrow exceptions above are scanner-only / bundled metadata only;
    # system installation components are never excepted.
    return any(part in SYSTEM_ANCESTORS or (_protected_name(part) and i not in exceptions)
               for i, part in enumerate(parts))


def validate_windows_segments(p: Path) -> None:
    devices = {"con", "prn", "aux", "nul", "conin$", "conout$"} | {
        f"{prefix}{i}" for prefix in ("com", "lpt")
        for i in "123456789\u00b9\u00b2\u00b3"
    }
    if os.name == "nt" and any(
        part.endswith((" ", ".")) or any(ord(c) < 32 or c in '<>:"|?*' for c in part)
        or part.split(".")[0].rstrip(" ").casefold() in devices
        for part in p.parts[1:]
    ):
        raise ScanError("Tên đường dẫn Windows không rõ nghĩa/ADS/thiết bị; từ chối.")

def validate_path(path: str | Path, *, directory: bool = True) -> Path:
    raw = os.fspath(path)
    if not raw or raw.startswith(("//", "\\\\")) or raw.lower().startswith(("\\wsl", "\\\\?\\", "\\\\.\\")):
        raise ScanError("Không chấp nhận UNC, WSL hoặc đường dẫn thiết bị.")
    if os.environ.get("WSL_INTEROP") or os.environ.get("WSL_DISTRO_NAME") or (
        hasattr(os, "uname") and "microsoft" in os.uname().release.casefold()
    ):
        raise ScanError("Không hỗ trợ quét từ WSL trong MVP.")
    p = Path(raw).expanduser()
    if not p.is_absolute() or ".." in p.parts:
        raise ScanError("Chọn đường dẫn tuyệt đối, không có '..'.")
    validate_windows_segments(p)
    if os.name == "nt":
        # Reject mapped network drives and unknown devices before touching the root.
        try:
            import ctypes
            get_drive_type = ctypes.windll.kernel32.GetDriveTypeW
            get_drive_type.argtypes = [ctypes.c_wchar_p]
            get_drive_type.restype = ctypes.c_uint
            drive_type = get_drive_type(str(p.anchor))
        except Exception as e:
            raise ScanError("Không xác định được ổ đĩa cục bộ.") from e
        if drive_type not in (2, 3, 6):  # removable, fixed, RAM disk
            raise ScanError("Chỉ hỗ trợ ổ đĩa cục bộ.")
    # Validate each component without resolve() (which follows symlinks).
    for part in reversed((p, *p.parents)):
        try:
            st = part.lstat()
        except OSError as e:
            raise ScanError(f"Không đọc được đường dẫn đã chọn: {type(e).__name__}") from e
        if _is_link(st):
            raise ScanError("Đường dẫn có symlink/junction/reparse point; từ chối.")
    if p == Path(p.anchor):
        raise ScanError("Không quét toàn ổ đĩa.")
    if directory and not stat.S_ISDIR(st.st_mode):
        raise ScanError("Chọn một thư mục.")
    if directory and p in (Path.home(), Path.home().parent):
        raise ScanError("Không quét toàn thư mục người dùng; chọn thư mục dữ liệu ứng dụng.")
    return p


def _win_name(path: Path, api_name: str) -> Path:
    """Expand an *already validated* existing path or enumerate its DOS alias.

    Never use this for an arbitrary metadata target: it can inspect the
    directory components. No resolve(), volume/device alias or UNC fallback.
    """
    if os.name != "nt":
        return path
    import ctypes
    from ctypes import wintypes
    if api_name not in ("GetLongPathNameW", "GetShortPathNameW"):
        raise ScanError("Unexpected Windows path-name operation.")
    api = getattr(ctypes.WinDLL("kernel32", use_last_error=True), api_name)
    api.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
    api.restype = wintypes.DWORD
    # One bounded call; a failed/unverified expansion is not a path match.
    buf = ctypes.create_unicode_buffer(32768)
    n = api(str(path), buf, len(buf))
    if not 0 < n < len(buf):
        raise ScanError("Windows path alias could not be verified.")
    raw = buf.value
    out = Path(raw)
    if (not out.is_absolute() or raw.startswith(("//", "\\\\"))
            or ".." in out.parts or out.anchor.casefold() != path.anchor.casefold()
            or len(out.parts) != len(path.parts)):
        raise ScanError("Unexpected Windows path alias shape.")
    validate_windows_segments(out)
    return out


def canonicalize_validated_path(path: Path, *, directory: bool = True) -> Path:
    """Canonical existing local directory/file after no-reparse lexical checks.

    Confirm physical identity before and after spelling expansion. This is
    still a best-effort user-space check, not a hostile-directory sandbox.
    """
    if os.name != "nt":
        return path
    original = validate_path(path, directory=directory)
    kind_check = stat.S_ISDIR if directory else stat.S_ISREG
    before = original.lstat()
    if _is_link(before) or not kind_check(before.st_mode):
        raise ScanError("Unsafe path identity.")
    long = validate_path(_win_name(original, "GetLongPathNameW"), directory=directory)
    after = long.lstat()
    recheck = original.lstat()
    identity = lambda st: (st.st_dev, st.st_ino)
    if (not all(identity(before)) or identity(before) != identity(after)
            or identity(before) != identity(recheck)
            or any(_is_link(s) or not kind_check(s.st_mode) for s in (after, recheck))):
        raise ScanError("Windows path identity changed during alias check.")
    return long

def _utc(ts):
    try:
        return datetime.fromtimestamp(ts, timezone.utc).isoformat()
    except (ValueError, OSError, OverflowError):
        return None

def _protected_name(name: str) -> bool:
    n = name.casefold()
    return (n in SYSTEM_ANCESTORS or n in PROTECTED_NAMES or n.startswith((".env.", "secret", "credential", "token"))
            or n.endswith(PROTECTED_SUFFIXES))

def selected_root_denied(path: Path, app: str) -> bool:
    # Shared explicit scanner-root policy, also used BEFORE a native scope
    # handle is opened. Do not broaden a scanner-only exception to other readers.
    blocked_roots = {"windows","program files","program files (x86)","users","appdata",
                     "roaming","local","locallow","globalstorage","system32","programdata"}
    return app not in ADAPTERS or path.name.casefold() in blocked_roots or private_path_denied(path, app)


def scan_root(app: str, root: str | Path, *, max_entries: int = 10000,
              checkpoint=None, progress=None) -> dict:
    """Stat only, no file content. Optional caller checkpoints for bounded UI work."""
    check = checkpoint or (lambda: None)
    tick = progress or (lambda _n: None)
    check()
    if app not in ADAPTERS:
        raise ScanError("Ứng dụng không được hỗ trợ.")
    if type(max_entries) is not int or not 1 <= max_entries <= 100000:
        raise ScanError("Giới hạn phải từ 1 đến 100.000 mục.")
    base = canonicalize_validated_path(validate_path(root))
    # Reject obviously broad roots or roots within known private subtrees.
    if selected_root_denied(base, app):
        raise ScanError("Chọn root ứng dụng, không chọn thư mục hệ thống hoặc dữ liệu riêng tư bên trong.")
    root_stat = base.lstat()
    if _is_link(root_stat) or not stat.S_ISDIR(root_stat.st_mode) or not root_stat.st_dev or not root_stat.st_ino:
        raise ScanError("Root identity unavailable or unsafe.")
    base_dev = root_stat.st_dev
    records, issues = [], []
    observed = datetime.now(timezone.utc).isoformat()
    scanned = 0
    truncated = False
    identities = {}

    def row(p, category, status, reason, kind, st=None):
        rel = str(p.relative_to(base))
        size = st.st_size if st is not None and kind == "file" else None
        identity = None
        nlinks = None
        if st is not None and kind == "file":
            nlinks = getattr(st, "st_nlink", None)
            ino = getattr(st, "st_ino", 0)
            dev = getattr(st, "st_dev", None)
            if ino and dev is not None:
                identity = f"{dev}:{ino}"
        d = {"app": app, "relative_path": rel, "category": category, "kind": kind,
             "size_bytes": size, "modified_at": _utc(st.st_mtime) if st is not None else None,
             "status": status, "reason": reason, "identity": identity,
             "hardlink_count": nlinks, "unique_counted_bytes": None}
        records.append(d)
        if identity is not None:
            identities.setdefault(identity, []).append(d)

    def walk(directory, category, status, depth=0):
        nonlocal scanned, truncated
        check()
        if scanned >= max_entries or depth > 64:
            truncated = True
            return
        try:
            # Repeat ancestor check immediately prior to traversal. This is a
            # conservative user-space check, not a race-proof handle sandbox.
            validate_path(directory)
            current = directory.lstat()
            if (_is_link(current) or not stat.S_ISDIR(current.st_mode) or
                    current.st_dev != base_dev or not current.st_ino or
                    (directory == base and current.st_ino != root_stat.st_ino)):
                row(directory, category or "unknown", "protected", "Khác filesystem.", "directory")
                return
            with os.scandir(directory) as entries:
                for entry in entries:
                    check()
                    if scanned >= max_entries:
                        truncated = True
                        break
                    scanned += 1
                    if scanned == 1 or scanned % 25 == 0:
                        tick(scanned)
                    p = Path(entry.path)
                    if category is None:
                        # On Windows aliases for case-insensitive names; casefold
                        # here only classifies, never constructs a path.
                        mapping = {k.casefold(): v for k,v in ADAPTERS[app].items()}
                        c, s = mapping.get(entry.name.casefold(), ("unknown", "protected"))
                    else:
                        c, s = category, status
                    if _protected_name(entry.name):
                        s = "protected"
                        if c == "unknown" or c in ("cache", "log", "temporary", "test_artifact"):
                            c = "sensitive_or_state"
                    try:
                        st = p.lstat()  # Windows DirEntry.stat may report zero device/inode/link count.
                        if _is_link(st):
                            row(p, c, "protected", "Bỏ qua link/reparse point.", "link")
                        elif st.st_dev != base_dev:
                            row(p, c, "protected", "Khác filesystem; không đi tiếp.", "mount")
                        elif stat.S_ISDIR(st.st_mode):
                            if s == "protected" or c == "unknown" or _protected_name(entry.name):
                                row(p, c, "protected", "Thư mục được bảo vệ/chưa biết, không duyệt tên con; chưa đo dung lượng.", "directory", st)
                            else:
                                walk(p, c, s, depth + 1)
                        elif stat.S_ISREG(st.st_mode):
                            reason = ("Xem xét thủ công; xác minh ứng dụng không dùng, không xóa tự động."
                                      if s == "review" else "Dữ liệu trạng thái hoặc chưa rõ; giữ nguyên.")
                            row(p, c, s, reason, "file", st)
                        else:
                            row(p, c, "protected", "Không phải tệp thông thường.", "special", st)
                    except OSError as e:
                        row(p, c, "protected", f"Không thể stat: {type(e).__name__}", "unavailable")
                        issues.append(f"{p.relative_to(base)}: stat failed")
        except (OSError, ScanError) as e:
            rel = "." if directory == base else str(directory.relative_to(base))
            issues.append(f"{rel}: {type(e).__name__}")
            if directory != base:
                row(directory, category or "unknown", "protected", "Không thể duyệt an toàn.", "unavailable")

    walk(base, None, None)
    check()
    tick(scanned)
    # Hardlinks: one logical file identity counted once; any link sharing or
    # unknown identity prevents candidate status. st_size != bytes reclaimed.
    for identity, group in identities.items():
        check()
        first = group[0]
        sizes = {r["size_bytes"] for r in group}
        if len(sizes) != 1:
            for r in group:
                r["status"] = "protected"
                r["reason"] = "Metadata thay đổi trong lúc quét."
            continue
        first["unique_counted_bytes"] = first["size_bytes"]
        if len(group) > 1 or any(r["hardlink_count"] != 1 for r in group):
            for r in group:
                r["status"] = "protected"
                r["reason"] = "Hardlink hoặc số liên kết không rõ; giữ nguyên."
    for r in records:
        check()
        if r["kind"] == "file" and not r["identity"]:
            r["status"] = "protected"
            r["reason"] = "Không xác định identity; không ước lượng duy nhất."
    return {"app": app, "observed_at": observed, "root_name": base.name,
            "records": records, "issues": issues, "truncated": truncated,
            "entries_seen": scanned,
            "logical_bytes": sum(r["size_bytes"] or 0 for r in records),
            "known_unique_logical_bytes": sum(r["unique_counted_bytes"] or 0 for r in records),
            "review_logical_bytes": sum(r["size_bytes"] or 0 for r in records if r["status"] == "review"),
            "space_freed_bytes": 0,
            "limitations": ["Chỉ metadata; không đo allocation, compression, sparse/COW hay dung lượng có thể thu hồi.",
                            "Không phát hiện app đang sử dụng tệp; review không có nghĩa là có thể xóa.",
                            "Thư mục bảo vệ/chưa biết, link, mount khác filesystem không được duyệt.",
                            "Không xác định tuổi hội thoại từ mtime. Không quét root tự động."]}

