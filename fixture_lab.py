"""R9 disposable Windows fixture quarantine/restore laboratory.

No caller path or imported plan is accepted. A session is generated here,
has fixed source/destination and in-process identity pins. There is no
permanent delete, real-file apply, purge or cross-process restore API.
Journal intent is written before handle-based same-volume no-replace rename.
A crash may require manual recovery of these synthetic files; no claim of
power-loss durability. Python introspection/arbitrary code is outside scope.
"""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import tempfile
import time
from datetime import datetime,timezone
from dataclasses import dataclass
import stat

import scanner
import stable_file_identity as identity
from scope_guard import DirectoryScope
from exporter import write_report

_PAYLOAD=b"Agent Cleaner R9 synthetic disposable example.\n"
_DIGEST=hashlib.sha256(_PAYLOAD).hexdigest()
_TOKEN=object()

class FixtureHeld(RuntimeError):pass

def _absent(path):
    try:path.lstat()
    except FileNotFoundError:return True
    return False

def _stamp():
    return datetime.now(timezone.utc).isoformat()

def _rename_handle(handle,parent_handle,basename):
    """Use native FileRenameInformation with the verified rooted destination handle."""
    if os.name!="nt":raise FixtureHeld("Windows handle rename unavailable.")
    C=identity.C;W=identity.W
    class RenameInfo(C.Structure):
        _fields_=[("ReplaceIfExists",C.c_ubyte),("RootDirectory",W.HANDLE),
                  ("FileNameLength",W.DWORD),("FileName",W.WCHAR*1)]
    if basename!="old-synthetic.log":raise FixtureHeld("Unexpected fixture destination basename.")
    raw=basename.encode("utf-16-le")
    offset=RenameInfo.FileName.offset
    length=max(C.sizeof(RenameInfo),offset+len(raw)+2)
    data=C.create_string_buffer(length)
    header=C.cast(data,C.POINTER(RenameInfo)).contents
    header.ReplaceIfExists=False;header.RootDirectory=parent_handle
    header.FileNameLength=len(raw)
    C.memmove(C.addressof(data)+offset,raw,len(raw))
    # Win32 SetFileInformationByHandle rejected the handle-relative form
    # (87 on the test host). Use Microsoft's documented native user-mode
    # NtSetInformationFile / FileRenameInformation=10 without any absolute
    # path or replace fallback. A synchronous handle must complete now.
    class IOStatus(C.Structure):
        _fields_=[("status_or_pointer",C.c_void_p),("information",C.c_size_t)]
    io=IOStatus()
    api=C.WinDLL("ntdll").NtSetInformationFile
    api.argtypes=[W.HANDLE,C.POINTER(IOStatus),C.c_void_p,W.ULONG,C.c_int]
    api.restype=C.c_long
    code=api(handle,C.byref(io),C.byref(data),length,10)
    if code!=0:
        raise FixtureHeld("Native rooted rename refused (NTSTATUS=0x%08X)." % (code&0xffffffff))

def _open_pinned_directory(scope):
    path=scope.verify()
    h=identity._create(str(path),0x80|0x20,3,None,3,0x00200000|0x00100000|0x02000000,None)
    if h is None or h==identity._bad_handle:
        raise identity.C.WinError(identity.C.get_last_error())
    try:
        ids=identity._query(h,18,identity._Id)
        standard=identity._query(h,1,identity._Standard)
        basic=identity._query(h,0,identity._Basic)
        if (identity._type(h)!=1 or ids.VolumeSerialNumber!=scope.native_device
                or int.from_bytes(bytes(ids.FileId),"little")!=scope.native_inode
                or not standard.Directory or standard.DeletePending
                or basic.FileAttributes&identity.UNSAFE):
            raise FixtureHeld("Destination/ancestor directory handle identity mismatch.")
        scope.verify()
        return h
    except BaseException:
        identity._close(h);raise

def _read_pinned(path,expected,limit):
    """Read only the already-pinned synthetic fixture/journal descriptor."""
    p=scanner.canonicalize_validated_path(scanner.validate_path(path,directory=False),directory=False)
    if p!=path:raise FixtureHeld("Pinned path alias changed.")
    before=p.lstat()
    if identity.path_snapshot(p,before)!=expected or before.st_size>limit:
        raise FixtureHeld("Pinned synthetic data changed before read.")
    fd=identity.open_read(p,os.O_RDONLY|getattr(os,"O_BINARY",0))
    try:
        if identity.fd_snapshot(fd,os.fstat(fd))!=expected:
            raise FixtureHeld("Pinned descriptor changed; content not read.")
        data=b""
        while len(data)<=limit:
            chunk=os.read(fd,limit+1-len(data))
            if not chunk:break
            data+=chunk
        if len(data)!=before.st_size or len(data)>limit:
            raise FixtureHeld("Pinned data size changed.")
        if (identity.fd_snapshot(fd,os.fstat(fd))!=expected or
                identity.path_snapshot(p,p.lstat())!=expected):
            raise FixtureHeld("Pinned metadata changed during read.")
        return data
    finally:os.close(fd)

@dataclass(frozen=True)
class _Paths:
    lab: DirectoryScope
    input: DirectoryScope
    logs: DirectoryScope
    isolation: DirectoryScope

class FixtureSession:
    def __init__(self,paths,original,token):
        if token is not _TOKEN:raise FixtureHeld("Only the generated fixture API may construct a session.")
        self._paths=paths;self._expected=original
        self._token=token;self._state="ready";self._reports=[];self._journal_pins=[]
        self._seq=0

    @property
    def root(self):return self._paths.lab.path
    @property
    def source(self):return self._paths.input.path/"logs"/"old-synthetic.log"
    @property
    def held(self):return self._paths.isolation.path/"old-synthetic.log"
    @property
    def journal(self):return tuple(self._reports)
    @property
    def state(self):return self._state

    def _verify_scopes(self):
        if self._token is not _TOKEN:raise FixtureHeld("Unknown fixture token.")
        paths=self._paths
        lab=paths.lab.verify();src=paths.input.verify();logs=paths.logs.verify();dst=paths.isolation.verify()
        expected_src=lab/"agent-input";expected_dst=lab/"isolated"
        if src!=expected_src or dst!=expected_dst or len({paths.lab.native_device,paths.input.native_device,paths.logs.native_device,paths.isolation.native_device})!=1:
            raise FixtureHeld("Fixture scope changed.")
        if logs!=src/"logs":raise FixtureHeld("Fixture logs alias changed.")
        for path,expected,checksum in self._journal_pins:
            if path.parent!=lab or identity.path_snapshot(path,path.lstat())!=expected:
                raise FixtureHeld("Journal identity changed.")
            if hashlib.sha256(_read_pinned(path,expected,65536)).hexdigest()!=checksum:
                raise FixtureHeld("Journal content changed.")
        return lab

    def _snapshot(self,path,expected):
        self._verify_scopes()
        if path not in (self.source,self.held):raise FixtureHeld("Not an exact generated fixture path.")
        canonical=scanner.canonicalize_validated_path(scanner.validate_path(path,directory=False),directory=False)
        if canonical!=path:raise FixtureHeld("Fixture path alias changed.")
        st=canonical.lstat()
        if scanner._is_link(st) or not stat.S_ISREG(st.st_mode) or st.st_nlink!=1:
            raise FixtureHeld("Fixture is not an ordinary single-link file.")
        snap=identity.path_snapshot(canonical,st)
        if snap!=expected:raise FixtureHeld("Fixture identity changed before payload read.")
        raw=_read_pinned(canonical,expected,1024)
        if hashlib.sha256(raw).hexdigest()!=_DIGEST:
            raise FixtureHeld("Synthetic fixture payload changed.")
        if identity.path_snapshot(canonical,canonical.lstat())!=snap:
            raise FixtureHeld("Fixture changed after guarded hash.")
        return st,snap

    def _native_lock(self,path,observed,snapshot,delete_access=False):
        if os.name!="nt":raise FixtureHeld("Windows exclusive native probe unavailable.")
        # GENERIC_READ for this synthetic file only; no payload read here.
        # Deny all read/write/delete sharing while this handle is open.
        desired=0x80000000|(0x10000 if delete_access else 0)
        handle=identity._create(str(path),desired,0,None,3,0x00200000|0x00100000|0x02000000,None)
        if handle is None or handle==identity._bad_handle:
            raise identity.C.WinError(identity.C.get_last_error())
        try:
            current=identity._windows_snapshot(handle,observed)
            if current!=snapshot:raise FixtureHeld("Fixture identity changed before exclusive handle.")
            return handle
        except BaseException:
            identity._close(handle);raise

    def probe_lock(self):
        src=self.source if self.state=="ready" else self.held if self.state=="held" else None
        if src is None:raise FixtureHeld("Fixture state not eligible for lock probe.")
        try:
            st,snap=self._snapshot(src,self._expected)
            if snap!=self._expected:raise FixtureHeld("Fixture evidence changed.")
            handle=self._native_lock(src,st,snap)
            identity._close(handle)
            return {"state":"exclusive_probe_ok_instant","fixture_only":True,
                    "observed_at":_stamp(),"safe_to_delete":False}
        except OSError as e:
            return {"state":"sharing_busy_or_unavailable","winerror":getattr(e,"winerror",None),
                    "fixture_only":True,"safe_to_delete":False}

    def _event(self,op,phase,src,dst,snap):
        self._seq+=1
        filename=f"{self._seq:02d}-{op}-{phase}.json"
        target=self.root/filename
        record={"fixture_only":True,"operation":op,"phase":phase,"observed_at":_stamp(),
                "source":str(src),"destination":str(dst),"device":snap[0],
                "file_id":snap[1].hex(),"payload_sha256":_DIGEST,
                "permanent_delete":False,"space_freed_bytes":0,
                "real_execution_allowed":False}
        # Compute the expected JSON bytes from our own record and use the
        # staged descriptor's verified publication identity. Never read a
        # newly published path merely to establish trust.
        _,snap=write_report(record,target,forbidden_scope=self._paths.input,attest_publication=True)
        if snap is None:raise FixtureHeld("New journal publication identity unavailable.")
        checksum=hashlib.sha256((json.dumps(record,ensure_ascii=False,indent=2,allow_nan=False)+"\n").encode("utf-8")).hexdigest()
        self._journal_pins.append((target,snap,checksum))
        self._reports.append(str(target))

    def _move(self,op,src,dst):
        self._verify_scopes()
        if not _absent(dst):raise FixtureHeld("Đích đã tồn tại; không ghi đè.")
        st,snap=self._snapshot(src,self._expected)
        if snap!=self._expected:raise FixtureHeld("Định danh fixture không khớp snapshot.")
        directories={}
        handle=None
        new_snap=None
        try:
            # Pin every generated directory (including source and destination
            # parents) with deny-delete sharing through the rename. Rooted
            # destination handle prevents absolute-path redirection.
            for scope in (self._paths.lab,self._paths.input,self._paths.logs,self._paths.isolation):
                directories[scope.path]=_open_pinned_directory(scope)
            handle=self._native_lock(src,st,snap,delete_access=True)
            self._event(op,"intent",src,dst,snap)
            self._verify_scopes()
            if not _absent(dst):raise FixtureHeld("Đích xuất hiện trước rename; giữ nguyên.")
            if identity._windows_snapshot(handle,src.lstat())!=snap:
                raise FixtureHeld("Định danh nguồn đổi trước rename.")
            _rename_handle(handle,directories[dst.parent],dst.name)
            # From this moment the journal intent describes the only known
            # destination. Do not erase that evidence on any later exception.
            self._state="held_unverified" if op=="quarantine" else "restored_unverified"
            if not _absent(src):raise FixtureHeld("Tên nguồn xuất hiện lại sau rename; giữ trạng thái chưa xác minh.")
            moved=dst.lstat()
            new_snap=identity._windows_snapshot(handle,moved)
            # Rename may change NT ChangeTime, never discard identity/size/
            # last write/payload checks; other snapshot fields stay equal.
            if (new_snap[:4],new_snap[5:])!=(snap[:4],snap[5:]):
                raise FixtureHeld("Metadata khác ngoài ChangeTime sau rename.")
        finally:
            if handle is not None:identity._close(handle)
            for pinned in reversed(tuple(directories.values())):identity._close(pinned)
        _,verified=self._snapshot(dst,new_snap)
        if verified!=new_snap:raise FixtureHeld("Fixture changed after handle closed.")
        self._expected=verified
        self._state="held" if op=="quarantine" else "restored"
        # If completion logging fails the state and intent retain the location;
        # do not falsely claim completed report or discard the synthetic file.
        self._event(op,"complete",src,dst,verified)
        return self.status()

    def quarantine(self):
        if self.state!="ready":raise FixtureHeld("Only a ready generated fixture can be quarantined.")
        return self._move("quarantine",self.source,self.held)

    def restore(self):
        if self.state!="held":raise FixtureHeld("Only a verified held generated fixture can be restored.")
        return self._move("restore",self.held,self.source)

    def status(self):
        return {"fixture_only":True,"state":self.state,"lab_root":str(self.root),
                "source":str(self.source),"held":str(self.held),
                "journal":list(self.journal),"payload_sha256":_DIGEST,
                "space_freed_bytes":0,"real_execution_allowed":False,
                "permanent_delete":False}

def generate():
    if os.name!="nt":raise FixtureHeld("This native fixture laboratory requires Windows.")
    # No user-supplied path and no automatic cleanup. The synthetic evidence
    # remains in TEMP for visual inspection and manual recovery if interrupted.
    temp=os.environ.get("TEMP") or os.environ.get("TMP")
    if not temp:raise FixtureHeld("Windows TEMP path is unavailable.")
    parent=scanner.canonicalize_validated_path(scanner.validate_path(temp))
    if scanner.private_path_denied(parent):
        raise FixtureHeld("Windows TEMP resides in a protected scope; no fixture generated.")
    base=Path(tempfile.mkdtemp(prefix="agent-cleaner-r9-lab-",dir=parent))
    lab=DirectoryScope.capture(base)
    root=lab.path/"agent-input";held=lab.path/"isolated"
    (root/"logs").mkdir(parents=True)
    held.mkdir()
    source=root/"logs"/"old-synthetic.log"
    with source.open("xb") as h:
        h.write(_PAYLOAD);h.flush();os.fsync(h.fileno())
    old=time.time()-100*86400
    os.utime(source,(old,old))
    paths=_Paths(lab,DirectoryScope.capture(root),DirectoryScope.capture(root/"logs"),DirectoryScope.capture(held))
    snap=identity.path_snapshot(source,source.lstat())
    return FixtureSession(paths,snap,_TOKEN)

def exercise(*,do_move=False):
    from native_audit import audit
    session=generate()
    initial=session.status()
    audit_report=audit("codex",session.source.parent.parent,age_days=60,max_entries=100,max_files=5)
    probe=session.probe_lock()
    result={"fixture_only":True,"initial":initial,"native_audit":audit_report,
            "lock_probe":probe,"dry_run":not do_move,"real_execution_allowed":False,
            "space_freed_bytes":0}
    if do_move:
        try:
            result["quarantine"]=session.quarantine()
            result["restore"]=session.restore()
        except (OSError,RuntimeError,ValueError) as e:
            result["error_type"]=type(e).__name__
            result["fixture_state_after_error"]=session.status()
            return result
    result["final"]=session.status()
    return result
