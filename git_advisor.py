"""Read-only Git advisory. A result is never authorization to remove a worktree.

Only the explicitly supplied repo root is inspected. Linked worktrees outside
it are metadata-only, and their filesystem state and prunability are unknown.
No project code, hooks, filters, network operations or write commands run.
Git porcelain may read selected worktree bytes; its stat-cache observation is
not a byte-integrity, ADS, or active-use check.
"""
from __future__ import annotations

import os
import re
import stat
import subprocess
import threading
import time
from pathlib import Path
from typing import Any
from scanner import (validate_windows_segments, validate_path, ScanError,
                     canonicalize_validated_path, private_path_denied, _win_name)
from guarded_io import read_regular

_MAX_ENTRIES = 50_000
_MAX_DEPTH = 64
_SCAN_SECONDS = 4.0
_CMD_SECONDS = 4.0
_MAX_OUTPUT = 2 * 1024 * 1024
_MAX_METADATA = 256 * 1024
_MAX_WORKTREES = 100
_HEX = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")


class _Declined(RuntimeError):
    """The requested observation cannot be made within the safe scope."""


def _row(repo: Path | str, path: str | None = None) -> dict[str, Any]:
    return dict(
        kind="git_worktree", repo=str(repo), path=path or str(repo),
        is_main=None, is_bare=None, locked=None, prunable=None,
        detached=None, branch=None, head=None, dirty=None, staged=None,
        untracked=None, ignored=None, submodules=None, submodule_dirty=None,
        outgoing=None, outgoing_state="unknown", idle_state="unknown",
        active_state="unknown", safe_to_delete=False, status="unknown", notes=[],
        index_visibility="unknown", assume_unchanged_count=None, skip_worktree_count=None,
        dirty_semantics="git_porcelain_only",
        worktree_content_integrity="not_verified",
        worktree_ads_state="not_checked",
        worktree_active_use="unknown",
    )


def _is_remote_syntax(value: str) -> bool:
    return value.startswith(("\\\\", "//", "\\?\\", "\\.\\"))


def _unsafe_stat(st: os.stat_result) -> bool:
    return stat.S_ISLNK(st.st_mode) or bool(
        getattr(st, "st_file_attributes", 0)
        & (getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400) | 0x1000 | 0x40000 | 0x400000)
    )


def _local_drive(path: Path) -> None:
    if os.name == "nt":
        # Do not follow UNC paths or mapped network drives.
        import ctypes
        drive = path.anchor
        get_drive_type = ctypes.windll.kernel32.GetDriveTypeW
        get_drive_type.argtypes = [ctypes.c_wchar_p]
        get_drive_type.restype = ctypes.c_uint
        if not drive or get_drive_type(drive) in (0, 1, 4):
            raise _Declined("remote or unavailable drive; no Git inspection")


def _validated_root(repo: Path) -> Path:
    raw = os.fspath(repo)
    if not raw or not repo.is_absolute() or _is_remote_syntax(raw) or ".." in repo.parts:
        raise _Declined("relative, UNC/device or ambiguous parent path declined")
    if os.name == "nt" and repo.drive and not repo.is_absolute():
        raise _Declined("drive-relative path declined")
    root = Path(os.path.abspath(raw))  # lexical only; no resolve through symlinks
    _local_drive(root)
    validate_windows_segments(root)
    for component in (*reversed(root.parents), root):
        st = component.lstat()
        if _unsafe_stat(st) or not stat.S_ISDIR(st.st_mode):
            raise _Declined("symlink/reparse or non-directory path component declined")
    return canonicalize_validated_path(root)



def _scoped_relative(path: Path, root: Path) -> Path | None:
    """Only classify targets inside a validated selected root.

    On Windows accept mixed DOS/long spellings derived from the selected
    root itself. Do not canonicalize or stat an arbitrary external target.
    If the candidate prefix spells that known root, independently validate
    its components and verify its directory identity before using a suffix.
    A missing suffix is allowed (Git may report a missing local worktree).
    """
    if os.name != "nt":
        try:
            return path.relative_to(root)
        except ValueError:
            return None
    if (not path.is_absolute() or _is_remote_syntax(str(path))
            or ".." in path.parts):
        raise _Declined("ambiguous scope path")
    validate_windows_segments(path)
    if len(path.parts) < len(root.parts) or path.anchor.casefold() != root.anchor.casefold():
        return None
    prefix = Path(*path.parts[:len(root.parts)])
    if prefix != root:
        # All alias spellings come from the trusted, already selected root.
        short = _win_name(root, "GetShortPathNameW")
        if any(p.casefold() not in {a.casefold(), b.casefold()}
               for p, a, b in zip(prefix.parts, root.parts, short.parts)):
            return None
    # Do not let case-insensitive lexical equality alone authorize traversal
    # on a case-sensitive Windows directory or after a path substitution.
    candidate = _validated_root(prefix)
    observed, expected = candidate.lstat(), root.lstat()
    identity = lambda s: (s.st_dev, s.st_ino)
    if (not all(identity(expected)) or identity(observed) != identity(expected)
            or any(_unsafe_stat(s) or not stat.S_ISDIR(s.st_mode)
                   for s in (observed, expected))):
        raise _Declined("selected root alias identity mismatch")
    return Path(*path.parts[len(root.parts):])


def _within(path: Path, root: Path) -> bool:
    return _scoped_relative(path, root) is not None


def _same_known_directory(path: Path, expected: Path) -> bool:
    relative = _scoped_relative(path, expected)
    return relative is not None and not relative.parts



def _metadata_stat(path: Path) -> os.stat_result:
    st = path.lstat()
    if _unsafe_stat(st) or not stat.S_ISREG(st.st_mode) or st.st_size > _MAX_METADATA or st.st_nlink != 1 or not st.st_ino or not st.st_dev:
        raise _Declined("unsafe or oversized Git metadata")
    return st


def _exists_without_follow(path: Path) -> bool:
    try:
        path.lstat()
        return True
    except FileNotFoundError:
        return False


def _read_metadata(path: Path) -> bytes:
    _metadata_stat(path)
    try: return read_regular(path,_MAX_METADATA)
    except (OSError,ScanError) as e: raise _Declined("Unverified Git metadata file") from e


def _scan_tree(root: Path, *, exclude: Path | None = None,
               reject_nested_git: bool = False) -> None:
    """Bounded metadata-only scan, never recurse into symlink/reparse entries."""
    start = time.monotonic()
    seen = 0
    root_dev = root.lstat().st_dev
    stack = [(root, 0)]
    while stack:
        folder, depth = stack.pop()
        if depth > _MAX_DEPTH or time.monotonic() - start > _SCAN_SECONDS:
            raise _Declined("metadata safety scan exceeded its depth/time budget")
        st = folder.lstat()
        if _unsafe_stat(st) or not stat.S_ISDIR(st.st_mode) or st.st_dev != root_dev:
            raise _Declined("symlink/reparse/mounted directory declined")
        with os.scandir(folder) as entries:
            for item in entries:
                seen += 1
                if seen > _MAX_ENTRIES or time.monotonic() - start > _SCAN_SECONDS:
                    raise _Declined("metadata safety scan budget exceeded")
                p = folder / item.name
                if exclude is not None and p == exclude:
                    continue
                entry_stat = p.lstat()  # Obtain actual Windows volume/file identity; never follow links.
                if _unsafe_stat(entry_stat) or entry_stat.st_dev != root_dev:
                    raise _Declined("symlink/reparse/mounted entry; status not traversed")
                if reject_nested_git and item.name.lower() == ".git":
                    raise _Declined("nested repository/submodule; status not traversed")
                if stat.S_ISDIR(entry_stat.st_mode):
                    if os.path.ismount(p):
                        raise _Declined("nested mount; status not traversed")
                    stack.append((p, depth + 1))
                elif (not stat.S_ISREG(entry_stat.st_mode) or entry_stat.st_nlink != 1
                      or not entry_stat.st_ino or not entry_stat.st_dev):
                    raise _Declined("special filesystem entry declined")


def _environment(root: Path) -> dict[str, str]:
    # Do not inherit GIT_DIR, GIT_WORK_TREE, GIT_CONFIG*, GIT_EXEC_PATH, etc.
    env = {k: os.environ[k] for k in ("SystemRoot", "SYSTEMROOT", "WINDIR", "COMSPEC")
           if k in os.environ}
    parts = []
    for part in os.environ.get("PATH", os.defpath).split(os.pathsep):
        if not part or not os.path.isabs(part) or _is_remote_syntax(part):
            continue
        p = Path(os.path.abspath(part))
        try:
            _local_drive(p)
            validate_windows_segments(p)
        except (OSError,ScanError,_Declined):
            continue
        if not _within(p, root):
            parts.append(part)
    env.update(PATH=os.pathsep.join(parts), LC_ALL="C", LANG="C",
               GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
               GIT_CONFIG_SYSTEM=os.devnull, GIT_CONFIG_COUNT="0",
               GIT_ATTR_NOSYSTEM="1", GIT_OPTIONAL_LOCKS="0",
               GIT_TERMINAL_PROMPT="0", GIT_NO_LAZY_FETCH="1",
               GIT_ALLOW_PROTOCOL="", GIT_PROTOCOL_FROM_USER="0",
               GIT_NO_REPLACE_OBJECTS="1", GIT_LFS_SKIP_SMUDGE="1")
    return env


def _git_binary(root: Path, env: dict[str, str]) -> str:
    # Resolve the installed executable, not an executable from the selected repo.
    name = "git.exe" if os.name == "nt" else "git"
    p=None
    for folder in env["PATH"].split(os.pathsep):
        if not folder: continue
        candidate=Path(folder)/name
        try:
            validate_path(candidate,directory=False)
            st=candidate.lstat()
            if (not stat.S_ISREG(st.st_mode) or _unsafe_stat(st)
                    or st.st_nlink<1 or not st.st_dev or not st.st_ino
                    or not os.access(candidate,os.X_OK)):
                continue
            p=candidate
            break
        except (OSError,ScanError): continue
    if p is None:
        raise _Declined("Verified local Git executable unavailable")
    if _within(p, root) or _is_remote_syntax(str(p)):
        raise _Declined("Git executable inside selected repo or remote path")
    if os.name == "nt" and p.suffix.lower() != ".exe":
        raise _Declined("Git executable is not a native executable")
    return str(p)


def _run(git: str, root: Path, env: dict[str, str], args: list[str]) -> bytes:
    """Bounded stdout, suppressed stderr/stdin, no shell, no inherited Git env."""
    # Read the stdout incrementally so a large repository cannot exhaust memory.
    options: dict[str, Any] = {}
    if os.name == "nt":
        options["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    with subprocess.Popen([git, "--no-pager", "--no-optional-locks", *args],
                          cwd=root, env=env, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          shell=False, **options) as proc:
        result = bytearray()
        overflow = threading.Event()
        read_failed = threading.Event()

        def consume() -> None:
            try:
                assert proc.stdout is not None
                while True:
                    piece = proc.stdout.read(8192)
                    if not piece:
                        return
                    if len(result) + len(piece) > _MAX_OUTPUT:
                        overflow.set()
                        return
                    result.extend(piece)
            except (OSError, ValueError):
                read_failed.set()

        worker = threading.Thread(target=consume, daemon=True)
        worker.start()
        end = time.monotonic() + _CMD_SECONDS
        while proc.poll() is None or worker.is_alive():
            if overflow.is_set() or read_failed.is_set() or time.monotonic() >= end:
                if proc.poll() is None:
                    proc.kill()
                proc.wait(timeout=1)
                worker.join(timeout=0.25)
                raise _Declined("Git command timed out, failed to read, or exceeded output budget")
            worker.join(timeout=0.02)
        if overflow.is_set() or read_failed.is_set() or proc.returncode:
            raise _Declined("Git command did not produce a successful bounded observation")
        return bytes(result)


def _config_check(git: str, root: Path, admin: Path, env: dict[str, str]) -> None:
    config = admin / "config"
    if not _exists_without_follow(config):
        raise _Declined("Git config unavailable")
    # Validate type/size first; Git reads only the explicit config, with includes off.
    _metadata_stat(config)
    # Explicit --git-dir to a known nonexistent child avoids ancestor discovery.
    sentinel = admin / "__agent_cleaner_no_repo__"
    if _exists_without_follow(sentinel):
        raise _Declined("inspection sentinel path exists")
    names = _run(git, root, env, [f"--git-dir={sentinel}", "config", "--file",
                                 str(config), "--no-includes", "--name-only", "--null", "--list"])
    blocked_exact = {
        "core.worktree", "core.fsmonitor", "core.hookspath", "core.sshcommand",
        "core.gitproxy", "core.attributesfile", "core.excludesfile",
        "core.alternaterefscommand", "extensions.worktreeconfig", "extensions.partialclone",
        "diff.external", "credential.helper",
    }
    for raw in names.split(b"\0"):
        if not raw:
            continue
        key = raw.decode("utf-8", errors="replace").lower()
        if (key in blocked_exact or key.startswith(("include.", "includeif.", "filter."))
                or key.endswith((".promisor", ".partialclonefilter", ".textconv", ".driver", ".command"))):
            # Do not surface arbitrary config key names or values in a report.
            raise _Declined("custom Git include/filter/helper/worktree or execution-related config; declined")
    for p in (admin / "commondir", admin / "config.worktree",
              admin / "objects" / "info" / "alternates",
              admin / "objects" / "info" / "http-alternates"):
        if _exists_without_follow(p):
            raise _Declined("alternate/common Git metadata or worktree config; declined")


def _git_args(admin: Path, root: Path, bare: bool) -> list[str]:
    # Explicitly disable potential writes/exec; configuration was also checked.
    args = [f"--git-dir={admin}", "-c", "core.fsmonitor=false",
            "-c", f"core.hooksPath={os.devnull}", "-c", "maintenance.auto=false",
            "-c", "gc.auto=0", "-c", "submodule.recurse=false",
            "-c", "fetch.recurseSubmodules=false", "-c", "core.untrackedCache=false",
            "-c", f"core.excludesFile={os.devnull}", "-c", f"core.attributesFile={os.devnull}"]
    if not bare:
        args.insert(1, f"--work-tree={root}")
    return args


def _safe_branch(ref: str) -> bool:
    return (ref.startswith("refs/heads/") and len(ref) > len("refs/heads/")
            and not any(ord(c) < 33 or ord(c) == 127 or c in "~^:?*[\\" for c in ref)
            and ".." not in ref and "@{" not in ref and "//" not in ref
            and not ref.endswith(("/", ".")))


def _head_from_file(path: Path, record: dict[str, Any]) -> None:
    try:
        value = os.fsdecode(_read_metadata(path)).strip()
        if value.startswith("ref: ") and _safe_branch(value[5:]):
            record.update(branch=value[5:], detached=False)
        elif _HEX.fullmatch(value) and value.strip("0"):
            record.update(head=value, detached=True)
        else:
            record["notes"].append("HEAD format unrecognized")
    except (OSError, _Declined):
        record["notes"].append("HEAD unavailable")


def _metadata_worktrees(root: Path, admin: Path, main: dict[str, Any]) -> tuple[list[dict[str, Any]], bool]:
    """Read only admin metadata; do not inspect linked external gitdir targets."""
    rows = [main]
    linked = admin / "worktrees"
    all_targets_local = True
    if not linked.exists():
        return rows, True
    for folder in sorted(linked.iterdir(), key=lambda p: p.name):
        if len(rows) >= _MAX_WORKTREES:
            raise _Declined("worktree metadata count exceeds budget")
        if not folder.is_dir():
            continue
        pointer = folder / "gitdir"
        record = _row(root)
        record.update(is_main=False, is_bare=False, locked=(folder / "locked").exists())
        record["path"] = None
        record["notes"].append("linked worktree metadata only; filesystem state and activity unknown")
        try:
            value = os.fsdecode(_read_metadata(pointer)).rstrip("\r\n")
            if not value or _is_remote_syntax(value) or ".." in Path(value).parts:
                raise _Declined("remote or ambiguous linked worktree path")
            target = Path(value)
            if not target.is_absolute():
                raise _Declined("relative linked worktree pointer declined")
            if target.name.lower() != ".git":
                raise _Declined("unrecognized linked worktree pointer")
            validate_windows_segments(target)
            record["path"] = str(target.parent)
            relative = _scoped_relative(target, root)
            if relative is None:
                all_targets_local = False
                record["notes"].append("external path not traversed; prunability unknown")
            else:
                # Before invoking Git's worktree list, verify existing target
                # components inside root are not reparse/symlink entries.
                target = root / relative
                record["path"] = str(target.parent)
                here = root
                for component in relative.parts:
                    here = here / component
                    try:
                        st = here.lstat()
                    except FileNotFoundError:
                        break
                    if _unsafe_stat(st):
                        raise _Declined("linked target contains reparse/symlink")
                if _exists_without_follow(target):
                    gitfile = os.fsdecode(_read_metadata(target)).rstrip("\r\n")
                    if not gitfile.startswith("gitdir: "):
                        raise _Declined("linked .git marker invalid")
                    link = Path(gitfile[8:])
                    if (_is_remote_syntax(str(link)) or not link.is_absolute()
                            or ".." in link.parts):
                        raise _Declined("ambiguous or relative linked .git marker")
                    validate_windows_segments(link)
                    if not _same_known_directory(link, folder):
                        raise _Declined("linked .git marker points outside expected admin area")
            # Worktree records are expected to point at this common admin area.
            common_file = folder / "commondir"
            if _exists_without_follow(common_file):
                common_val = os.fsdecode(_read_metadata(common_file)).rstrip("\r\n")
                common_path = Path(common_val)
                if not common_val or _is_remote_syntax(common_val):
                    raise _Declined("linked common directory pointer unsafe")
                # Git normally writes ../..; permit only that exact relative
                # shape, not a path with a hidden intermediate symlink/..
                # that lexical normalization could disguise.
                if common_path.parts == ("..", ".."):
                    common_path = folder.parent.parent
                elif not common_path.is_absolute() or ".." in common_path.parts:
                    raise _Declined("ambiguous linked common directory pointer")
                validate_windows_segments(common_path)
                if not _same_known_directory(common_path, admin):
                    raise _Declined("linked common directory points outside selected admin area")
            record["status"] = "observed"
        except (OSError, ScanError, _Declined):
            all_targets_local = False
            record["notes"].append("linked pointer unsafe/unavailable, no target traversal")
        _head_from_file(folder / "HEAD", record)
        rows.append(record)
    return rows, all_targets_local


def _parse_worktrees(root: Path, data: bytes) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for field in data.split(b"\0"):
        if not field:
            if current is not None:
                rows.append(current)
                current = None
            continue
        key, sep, value = field.partition(b" ")
        if key == b"worktree" and sep:
            if current is not None:
                raise _Declined("malformed porcelain worktree list")
            current = _row(root, os.fsdecode(value))
            current.update(is_main=not rows, is_bare=False, locked=False,
                           prunable=False, detached=False, status="observed")
        elif current is not None:
            if key == b"HEAD" and _HEX.fullmatch(os.fsdecode(value)) and value.strip(b"0"):
                current["head"] = os.fsdecode(value)
            elif key == b"branch" and _safe_branch(os.fsdecode(value)):
                current["branch"] = os.fsdecode(value)
            elif key == b"bare":
                current["is_bare"] = True
                current["detached"] = None
            elif key == b"detached":
                current["detached"] = True
            elif key == b"locked":
                current["locked"] = True
            elif key == b"prunable":
                current["prunable"] = True
    if current is not None:
        rows.append(current)
    if not rows or len(rows) > _MAX_WORKTREES:
        raise _Declined("worktree list missing or too large")
    return rows


def _status(data: bytes) -> tuple[bool, bool, bool, bool]:
    staged = changed = untracked = ignored = False
    fields = data.split(b"\0")
    i = 0
    while i < len(fields):
        field = fields[i]
        i += 1
        if not field:
            continue
        if len(field) < 4 or field[2:3] != b" ":
            raise _Declined("unexpected Git status format")
        xy = field[:2]
        if xy == b"??":
            untracked = True
        elif xy == b"!!":
            ignored = True
        else:
            if not all(c in b" MADRCUT" for c in xy) or xy == b"  ":
                raise _Declined("unknown Git status code")
            staged |= xy[:1] != b" "
            changed |= xy[1:2] != b" "
            if b"R" in xy or b"C" in xy:
                i += 1  # porcelain -z rename/copy carries a second path
    return staged or changed or untracked, staged, untracked, ignored


def _index_visibility(data: bytes) -> tuple[int,int]:
    """Bounded NUL-delimited ls-files -v output; never expose tracked names."""
    if not data:
        return 0,0
    if not data.endswith(b"\0"):
        raise _Declined("index flags truncated; status unknown")
    assume=skip=0
    for field in data[:-1].split(b"\0"):
        if len(field)<3 or field[1:2]!=b" " or field[:1] not in (b"H",b"h",b"S",b"s",b"M",b"m"):
            raise _Declined("unexpected index flags; status unknown")
        assume += field[:1].islower()
        skip += field[:1].upper()==b"S"
    return assume,skip


def _oid(value: bytes) -> str:
    result = value.decode("ascii", errors="strict").strip()
    if not _HEX.fullmatch(result) or not result.strip("0"):
        raise _Declined("ref unavailable or malformed")
    return result


def inspect_repo(repo: Path, *, checkpoint=None) -> list[dict]:
    """Return conservative advisory records. Unknown is not clean or safe.

    The selected root must own a regular .git directory or be a bare repository.
    A linked .git pointer is deliberately declined, avoiding reads outside it.
    Linked worktree metadata can be reported from the selected common admin area.
    No external worktree status or activity is probed. Ignored state excludes
    user's global ignore file. Submodule working trees are not inspected.
    Filesystem/config checks are conservative, best-effort observations rather
    than a hostile-concurrent-modification security boundary; do not inspect a
    repository another untrusted process is actively changing.
    Outgoing counts compare local refs only, not a refreshed remote.
    """
    check = checkpoint or (lambda: None)
    check()
    main = _row(repo)
    try:
        root = _validated_root(Path(repo))
        if private_path_denied(root):
            raise _Declined("protected private ancestry; Git inspection declined")
        main = _row(root)
        marker = root / ".git"
        if _exists_without_follow(marker):
            st = marker.lstat()
            if _unsafe_stat(st) or not stat.S_ISDIR(st.st_mode):
                raise _Declined("linked .git pointer or reparse marker declined")
            admin, bare = marker, False
        elif _exists_without_follow(root / "HEAD") and _exists_without_follow(root / "objects"):
            _metadata_stat(root / "HEAD")
            obj_stat = (root / "objects").lstat()
            if _unsafe_stat(obj_stat) or not stat.S_ISDIR(obj_stat.st_mode):
                raise _Declined("unsafe bare repository metadata")
            admin, bare = root, True
        else:
            raise _Declined("explicit path is not a recognized repository root")
        _scan_tree(admin)
        check()
        main.update(is_main=True, is_bare=bare, locked=False, prunable=False)
        _head_from_file(admin / "HEAD", main)
        env = _environment(root)
        git = _git_binary(root, env)
        _config_check(git, root, admin, env)
        check()
        prefix = _git_args(admin, root, bare)
        def run(*args):
            check()
            value = _run(git, root, env, prefix + list(args))
            check()
            return value
        actual_bare = run("rev-parse", "--is-bare-repository").strip()
        if actual_bare != (b"true" if bare else b"false"):
            raise _Declined("selected path is not repository's actual bare/worktree root")
        rows, local_targets = _metadata_worktrees(root, admin, main)
        check()
        if local_targets:
            try:
                rows = _parse_worktrees(root, run("worktree", "list", "--porcelain", "-z"))
                main = rows[0]
            except _Declined:
                main["notes"].append("porcelain worktree list unavailable; metadata-only fallback")
        else:
            main["notes"].append("porcelain list not run because linked targets outside safe scope; linked prunability unknown")
        main["status"] = "observed"
        for row in rows[1:]:
            row["notes"].append("linked worktree activity and status not inspected")
        if main["head"] is None:
            try:
                main["head"] = _oid(run("rev-parse", "--verify", "--end-of-options", "HEAD^{commit}"))
            except (UnicodeError, _Declined):
                main["notes"].append("HEAD commit unavailable (possibly unborn)")
        if not bare:
            try:
                index = run("ls-files", "--stage", "-z")
                main["submodules"] = any(f.startswith(b"160000 ") for f in index.split(b"\0"))
                main["notes"].append("submodule working-tree status not inspected")
            except _Declined:
                main["notes"].append("submodule presence unknown")
            try:
                check()
                _scan_tree(root, exclude=admin, reject_nested_git=True)
                check()
                flags = run("ls-files", "-v", "-z")
                assume,skip = _index_visibility(flags)
                main.update(assume_unchanged_count=assume,skip_worktree_count=skip)
                if assume or skip:
                    main["index_visibility"]="masked"
                    main["notes"].append("index flags hide tracked changes; status unknown; no index modification")
                    raise _Declined("masked index")
                result = run("status", "--porcelain=v1", "-z", "--untracked-files=normal",
                             "--ignored=matching", "--ignore-submodules=all")
                # Recheck the same bounded flags after status. If Git or another
                # process changed the index, never call the result clean.
                if run("ls-files", "-v", "-z") != flags:
                    raise _Declined("index flags changed; status unknown")
                main["index_visibility"]="observed_no_hidden_flags"
                dirty, staged, untracked, ignored = _status(result)
                main.update(dirty=dirty, staged=staged, untracked=untracked, ignored=ignored)
                main["notes"].append("status excludes submodule working trees and global ignore rules")
                main["notes"].append("Git porcelain/stat-cache observation only; byte integrity, ADS and active use not verified")
            except (OSError, _Declined):
                main["notes"].append("status unknown: bounded filesystem safety check or Git status declined")
        else:
            main["notes"].append("bare repository has no working tree status")
        if main["detached"] is False and main["head"] and main["branch"]:
            try:
                upstream = _oid(run("rev-parse", "--verify", "--end-of-options", "@{upstream}^{commit}"))
                count = run("rev-list", "--count", f"{upstream}..{main['head']}", "--").strip()
                if not count.isdigit():
                    raise _Declined("outgoing count unavailable")
                main.update(outgoing=int(count), outgoing_state="known")
                main["notes"].append("outgoing compares local upstream only; remote not fetched")
            except (ValueError, UnicodeError, _Declined):
                main["notes"].append("outgoing unknown: upstream or local refs unavailable")
        else:
            main["notes"].append("outgoing unknown: detached/unborn or no branch ref")
        check()
        return rows
    except (OSError, ValueError, UnicodeError, subprocess.SubprocessError, _Declined) as exc:
        main["notes"].append(str(exc) if isinstance(exc, _Declined) else "inspection declined: path or Git observation unavailable")
        return [main]
