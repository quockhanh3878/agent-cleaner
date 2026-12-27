"""R11 cross-worker recovery of a generated disposable fixture only.

A continuously alive trusted supervisor holds the original scope, snapshot and
journal publication pins in memory. A newly spawned child verifies them after
an owned child terminates. Nothing here accepts user/imported paths or trusts
an on-disk journal as authority. Full supervisor restart/power loss => HOLD.
"""
from __future__ import annotations
from dataclasses import dataclass
import multiprocessing
import os
from pathlib import Path
import stat
import time

import fixture_lab as lab
import native_audit
import scanner
import stable_file_identity as identity

SCENARIOS=("before-quarantine-rename","after-quarantine-rename",
           "before-restore-rename","after-restore-rename")
_PHASES=("ready","q_intent","q_complete","r_intent","restored")
_LAYOUT={
    "ready":(),
    "q_intent":("01-quarantine-intent.json",),
    "q_complete":("01-quarantine-intent.json","02-quarantine-complete.json"),
    "r_intent":("01-quarantine-intent.json","02-quarantine-complete.json","03-restore-intent.json"),
    "restored":("01-quarantine-intent.json","02-quarantine-complete.json","03-restore-intent.json","04-restore-complete.json"),
}
_TIMEOUT=8

@dataclass(frozen=True)
class _Trusted:
    paths:object
    expected:tuple
    pins:tuple
    phase:str

class RecoveryHeld(RuntimeError):pass

def _rebuild(t):
    if type(t) is not _Trusted or t.phase not in _PHASES:
        raise RecoveryHeld("Unknown in-process authorization")
    s=lab.FixtureSession(t.paths,t.expected,lab._TOKEN)
    s._journal_pins=list(t.pins)
    s._reports=[str(p) for p,_,_ in t.pins]
    s._seq=len(s._reports)
    if tuple(p.name for p,_,_ in t.pins)!=_LAYOUT[t.phase]:
        raise RecoveryHeld("Unexpected trusted journal sequence")
    return s

def _bounded_names(scope,allowed):
    p=scope.verify()
    names=set()
    with os.scandir(p) as entries:
        for i,entry in enumerate(entries,1):
            if i>12 or entry.name not in allowed or entry.name in names:
                raise RecoveryHeld("Unexpected or excessive generated fixture metadata")
            names.add(entry.name)
    scope.verify()
    return names

def _layout(s,phase):
    s._verify_scopes()
    expected=set(_LAYOUT[phase])|{"agent-input","isolated"}
    if _bounded_names(s._paths.lab,expected)!=expected:
        raise RecoveryHeld("Missing fixture journal or directory")
    if _bounded_names(s._paths.input,{"logs"})!={"logs"}:
        raise RecoveryHeld("Unexpected generated input layout")
    src=bool(_bounded_names(s._paths.logs,{"old-synthetic.log"}))
    held=bool(_bounded_names(s._paths.isolation,{"old-synthetic.log"}))
    if src==held:
        raise RecoveryHeld("Both or neither of original and held payload exist")
    return s.source if src else s.held

def _material(s,path,expected,*,rename_side=False):
    # Ignore only native ChangeTime (rename can update it). Full file ID,
    # volume, creation, last write, attrs, size, hardlink and hash still match.
    # We cannot prove what independently caused a ChangeTime change.
    canonical=scanner.canonicalize_validated_path(scanner.validate_path(path,directory=False),directory=False)
    if canonical!=path:raise RecoveryHeld("Generated path alias changed")
    st=canonical.lstat()
    if scanner._is_link(st) or not stat.S_ISREG(st.st_mode) or st.st_nlink!=1:
        raise RecoveryHeld("Not an ordinary single-link generated file")
    snap=identity.path_snapshot(canonical,st)
    if ((snap[:4],snap[5:])!=(expected[:4],expected[5:]) or
            (not rename_side and snap!=expected)):
        raise RecoveryHeld("Generated file identity or metadata changed")
    probed,_,streams=native_audit._native_shared_probe(canonical,st)
    if probed!=snap or streams is None or streams[0]!=0:
        raise RecoveryHeld("ADS unknown/present or metadata changed; no payload read")
    s._snapshot(canonical,snap) # known payload hash checked only after identity
    probed2,_,streams2=native_audit._native_shared_probe(canonical,canonical.lstat())
    if probed2!=snap or streams2!=streams:
        raise RecoveryHeld("Generated file changed during observation")
    return snap

def _observe(t):
    s=_rebuild(t)
    path=_layout(s,t.phase)
    orig=path==s.source
    # Only the pending destination can have rename-related ChangeTime drift.
    # Stable/source side must match the complete pinned snapshot exactly.
    rename_side=(t.phase=="q_intent" and not orig) or (t.phase=="r_intent" and orig)
    snap=_material(s,path,t.expected,rename_side=rename_side)
    if t.phase in ("ready","restored") and not orig:
        raise RecoveryHeld("Expected original payload absent")
    if t.phase=="q_complete" and orig:
        raise RecoveryHeld("Expected held payload absent")
    return {"state":("original_verified" if orig else "held_verified"),
            "phase":t.phase,"snapshot":snap,
            "source_present":orig,"held_present":not orig}

def _move(t,conn,crash):
    s=_rebuild(t)
    if t.phase not in ("q_intent","r_intent"):
        raise RecoveryHeld("Move requires a freshly pinned fixture intent")
    before=_observe(t)
    src,dst=(s.source,s.held) if t.phase=="q_intent" else (s.held,s.source)
    expected_state="original_verified" if t.phase=="q_intent" else "held_verified"
    if before["state"]!=expected_state:
        raise RecoveryHeld("Already moved or unexpected source; no replay")
    directories={};h=None
    try:
        for scope in (s._paths.lab,s._paths.input,s._paths.logs,s._paths.isolation):
            directories[scope.path]=lab._open_pinned_directory(scope)
        # Recheck after pinning all source/destination ancestors.
        current=_observe(t)
        if current!=before:raise RecoveryHeld("Fixture changed before exclusive handle")
        st=src.lstat();snap=before["snapshot"]
        h=s._native_lock(src,st,snap,delete_access=True)
        standard=identity._query(h,1,identity._Standard)
        streams=native_audit._stream_totals(h,standard)
        if streams is None or streams[0]!=0:
            raise RecoveryHeld("Named streams or stream visibility unknown")
        s._verify_scopes()
        if not lab._absent(dst) or identity._windows_snapshot(h,src.lstat())!=snap:
            raise RecoveryHeld("Destination occupied or source changed")
        if crash=="before":
            conn.send(("checkpoint",{"checkpoint":"before_native_rename","phase":t.phase,
                                      "snapshot":snap}))
            # Supervisor terminates ONLY this owned worker. If pipe dies,
            # no further action; bounded wait then stop.
            if conn.poll(_TIMEOUT*2):conn.recv()
            return
        lab._rename_handle(h,directories[dst.parent],dst.name)
        # Both normal completion and crash receipt bind to the destination
        # snapshot while the owned worker still holds its exclusive handle.
        if not lab._absent(src):
            raise RecoveryHeld("Source reappeared after rename")
        moved=identity._windows_snapshot(h,dst.lstat())
        if (moved[:4],moved[5:])!=(snap[:4],snap[5:]):
            raise RecoveryHeld("Post-rename native identity differs")
        if crash=="after":
            conn.send(("checkpoint",{"checkpoint":"after_native_rename","phase":t.phase,
                                      "snapshot":moved}))
            if conn.poll(_TIMEOUT*2):conn.recv()
            return
    finally:
        if h is not None:identity._close(h)
        for handle in reversed(tuple(directories.values())):identity._close(handle)
    result=_observe(t)
    if result["state"]==expected_state or result.get("snapshot")!=moved:
        raise RecoveryHeld("Native move not observable or destination changed after exclusive handle")
    conn.send(("result",result))

def _worker(t,action,crash,conn):
    try:
        if action=="observe":
            conn.send(("result",_observe(t)))
        elif action=="move":
            _move(t,conn,crash)
        else:raise RecoveryHeld("Unknown fixture operation")
    except (OSError,ValueError,RuntimeError,TypeError) as exc:
        # No raw exception path/content from child.
        try:conn.send(("hold",type(exc).__name__))
        except (OSError,EOFError):pass
    finally:conn.close()

def _run_child(t,action,crash=None):
    # Only this module creates its own multiprocessing child/pipe.
    # No user-facing worker launch or imports of persisted authorization.
    ctx=multiprocessing.get_context("spawn")
    parent,child=ctx.Pipe(duplex=True)
    proc=ctx.Process(target=_worker,args=(t,action,crash,child),daemon=True)
    proc.start();child.close()
    try:
        if not parent.poll(_TIMEOUT):
            return {"state":"HOLD","reason":"worker_timeout"}
        try:kind,payload=parent.recv()
        except (EOFError,OSError):return {"state":"HOLD","reason":"worker_lost"}
        if kind=="checkpoint" and crash in ("before","after"):
            # Exact owned worker object, not a PID search.
            proc.terminate();proc.join(3)
            if proc.is_alive():return {"state":"HOLD","reason":"owned_worker_not_stopped"}
            if (proc.exitcode in (None,0) or type(payload) is not dict or
                    payload.get("checkpoint")!=crash+"_native_rename" or payload.get("phase")!=t.phase):
                return {"state":"HOLD","reason":"checkpoint_termination_not_verified"}
            snap=payload.get("snapshot")
            if (type(snap) is not tuple or len(snap)!=len(t.expected) or
                    (snap[:4],snap[5:])!=(t.expected[:4],t.expected[5:]) or
                    (crash=="before" and snap!=t.expected)):
                return {"state":"HOLD","reason":"checkpoint_snapshot_not_verified"}
            return {"state":"interrupted","phase":t.phase,"checkpoint":payload["checkpoint"],
                    "owned_worker_exit":proc.exitcode,"snapshot":snap}
        proc.join(3)
        if proc.is_alive() or proc.exitcode!=0:
            return {"state":"HOLD","reason":"worker_not_cleanly_finished"}
        if kind=="result" and isinstance(payload,dict):
            return payload
        return {"state":"HOLD","reason":payload if kind=="hold" else "unknown_worker_result"}
    finally:
        parent.close()
        if proc.is_alive():
            proc.terminate();proc.join(3)
        if not proc.is_alive():proc.close()

@dataclass(frozen=True)
class _Receipt:
    # Internal only. Never share a mutable reference with a public result.
    phase:str
    side:str
    snapshot:tuple
    checkpoint:str|None
    exitcode:int|None

def _receipt(t,result):
    """Only an authenticated owned worker result/checkpoint may authorize finalization."""
    if type(result) is not dict or result.get("phase")!=t.phase:
        return None
    snap=result.get("snapshot")
    if (type(snap) is not tuple or len(snap)!=len(t.expected) or
            (snap[:4],snap[5:])!=(t.expected[:4],t.expected[5:])):
        return None
    stable="original_verified" if t.phase=="q_intent" else "held_verified"
    moved="held_verified" if t.phase=="q_intent" else "original_verified"
    if result.get("state")==moved:
        return _Receipt(t.phase,moved,snap,None,0)
    if result.get("state")=="interrupted" and type(result.get("owned_worker_exit")) is int and result["owned_worker_exit"]!=0:
        cp=result.get("checkpoint")
        if cp=="before_native_rename" and snap==t.expected:
            return _Receipt(t.phase,stable,snap,cp,result["owned_worker_exit"])
        if cp=="after_native_rename":
            return _Receipt(t.phase,moved,snap,cp,result["owned_worker_exit"])
    return None


class RecoverySupervisor:
    """No caller-supplied data. All authority retained only in this supervisor."""
    def __init__(self):
        self._session=lab.generate();self._phase="ready";self._attempted=False
        self._receipt=None;self._restore_retry_used=False
    @property
    def root(self):return self._session.root
    @property
    def source(self):return self._session.source
    @property
    def held(self):return self._session.held
    @property
    def journal(self):return self._session.journal
    def _trusted(self):
        s=self._session
        return _Trusted(s._paths,s._expected,tuple(s._journal_pins),self._phase)
    def _observe_raw(self):return _run_child(self._trusted(),"observe")
    @staticmethod
    def _public(result):
        return {k:v for k,v in result.items() if k!="snapshot"}
    def _reconcile(self,o):
        if o.get("state")=="HOLD" or self._phase not in ("q_intent","r_intent"):
            return o
        stable="original_verified" if self._phase=="q_intent" else "held_verified"
        if not self._attempted:
            if o.get("state")==stable and o.get("snapshot")==self._session._expected:
                return o
            return {"state":"HOLD","reason":"unexpected_move_without_owned_attempt"}
        receipt=self._receipt
        if (receipt is None or receipt.phase!=self._phase or
                o.get("state")!=receipt.side or o.get("snapshot")!=receipt.snapshot):
            return {"state":"HOLD","reason":"restart_observation_contradicts_owned_worker_receipt"}
        return o
    def observe(self):
        return self._public(self._reconcile(self._observe_raw()))
    def _event(self,op,phase,snapshot):
        # Verify original trusted scope and prior pinned journals before writing.
        s=self._session
        s._verify_scopes()
        # Recheck exact material in the continuously alive supervisor after
        # the independent child observation and before publishing the event.
        latest=_observe(self._trusted())
        if latest.get("snapshot")!=snapshot:
            raise RecoveryHeld("Fixture changed before journal publication")
        src,dst=(s.source,s.held) if op=="quarantine" else (s.held,s.source)
        s._event(op,phase,src,dst,snapshot)
        s._expected=snapshot
    def prepare_quarantine(self):
        if self._phase!="ready":raise RecoveryHeld("Quarantine intent cannot replay")
        o=self._observe_raw()
        if o.get("state")!="original_verified":return self._public(o)
        self._event("quarantine","intent",o["snapshot"])
        self._phase="q_intent";self._attempted=False;self._receipt=None
        return self.observe()
    def prepare_restore(self):
        if self._phase!="q_complete":raise RecoveryHeld("Restore requires verified held fixture")
        o=self._observe_raw()
        if o.get("state")!="held_verified":return self._public(o)
        self._event("restore","intent",o["snapshot"])
        self._phase="r_intent";self._attempted=False;self._restore_retry_used=False;self._receipt=None
        return self.observe()
    def run_move(self,crash=None):
        if crash not in (None,"before","after"):raise RecoveryHeld("Invalid fixture checkpoint")
        if self._phase not in ("q_intent","r_intent"):raise RecoveryHeld("No pending fixture intent")
        if self._attempted:
            # Only safe restoration may retry before rename, after fresh
            # independent observation. Never repeat quarantine.
            if not (self._phase=="r_intent" and not self._restore_retry_used and crash is None and self._receipt and
                    self._receipt.checkpoint=="before_native_rename"):
                raise RecoveryHeld("No replay of prior move")
            if self._reconcile(self._observe_raw()).get("state")!="held_verified":
                return {"state":"HOLD","reason":"restore_retry_not_verified"}
            self._restore_retry_used=True
        self._attempted=True
        self._receipt=None
        t=self._trusted()
        result=_run_child(t,"move",crash)
        self._receipt=_receipt(t,result)
        # On malformed/lost receipt, never infer completion from mere placement.
        if self._receipt is None:
            return {"state":"HOLD","reason":"owned_worker_receipt_unavailable"}
        return self._public(result)
    def finalize(self):
        if self._phase not in ("q_intent","r_intent"):
            # Idempotent verified observation, never new rename or journal.
            return self.observe()
        o=self._reconcile(self._observe_raw())
        if not self._attempted:return {"state":"HOLD","reason":"no_owned_move_attempt"}
        expected="held_verified" if self._phase=="q_intent" else "original_verified"
        if o.get("state")!=expected:
            return self._public(o)
        if (self._receipt is None or self._receipt.side!=expected or
                self._receipt.checkpoint=="before_native_rename" or self._receipt.snapshot!=o["snapshot"]):
            return {"state":"HOLD","reason":"no_verified_ownership_receipt_for_completion"}
        op="quarantine" if self._phase=="q_intent" else "restore"
        self._event(op,"complete",o["snapshot"])
        self._phase="q_complete" if op=="quarantine" else "restored"
        return self.observe()
    def report(self):
        return {"fixture_only":True,"root":str(self.root),"source":str(self.source),
                "held":str(self.held),"journal":list(self.journal),"phase":self._phase,
                "full_supervisor_restart_supported":False,
                "power_loss_durability_proven":False,"real_execution_allowed":False,
                "permanent_delete":False,"space_freed_bytes":0}

def exercise(scenario="after-quarantine-rename",*,do_move=False):
    if scenario not in SCENARIOS:raise RecoveryHeld("Invalid scenario")
    s=RecoverySupervisor();trace=[s.observe()]
    if not do_move:return {**s.report(),"dry_run":True,"trace":trace}
    def add(action):
        result=action();trace.append(result);return result
    add(s.prepare_quarantine)
    if scenario.startswith("before-quarantine"):
        add(lambda:s.run_move("before"));add(s.finalize)
    else:
        add(lambda:s.run_move("after" if scenario.startswith("after-quarantine") else None))
        if add(s.finalize).get("phase")=="q_complete":
            add(s.prepare_restore)
            crash="before" if scenario.startswith("before-restore") else "after" if scenario.startswith("after-restore") else None
            add(lambda:s.run_move(crash))
            if crash=="before" and add(s.observe).get("state")=="held_verified":
                add(s.run_move)
            add(s.finalize)
            add(s.finalize) # idempotent observation
    expected_phase="q_intent" if scenario.startswith("before-quarantine") else "restored"
    ok=(s.report()["phase"]==expected_phase and trace[-1].get("state")=="original_verified"
        and any(r.get("state")=="interrupted" for r in trace)
        and not any(r.get("state")=="HOLD" for r in trace))
    return {**s.report(),"dry_run":False,"scenario":scenario,"trace":trace,"exercise_passed":ok}
