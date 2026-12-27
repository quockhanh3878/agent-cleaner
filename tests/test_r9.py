"""R9 native disposable evidence tests. No caller/user roots."""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

import native_audit, fixture_lab, scanner, stable_file_identity as identity

@unittest.skipUnless(os.name=="nt","R9 native Windows test")
class NativeR9(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="agent-cleaner-r9-test-")
        self.addCleanup(self.temp.cleanup);self.base=Path(self.temp.name)
        self.env=mock.patch.dict(os.environ,{"TEMP":str(self.base),"TMP":str(self.base)})
        self.env.start();self.addCleanup(self.env.stop)

    def _root(self):
        p=self.base/"app-root";(p/"logs").mkdir(parents=True)
        a=p/"logs"/"older.log";a.write_bytes(b"synthetic")
        old=time.time()-95*86400;os.utime(a,(old,old))
        (p/"logs"/"recent.log").write_bytes(b"recent")
        (p/"sessions").mkdir();(p/"sessions"/"SECRET_SENTINEL.jsonl").write_bytes(b"synthetic private")
        return p,a

    def test_native_attributes_only_age_and_cap(self):
        root,a=self._root()
        with mock.patch.object(identity,"open_read",side_effect=AssertionError("content open")):
            result=native_audit.audit("codex",root,age_days=60,max_files=100)
        self.assertEqual(result["native_verified"],2)
        self.assertEqual(result["review_logical_bytes"],a.stat().st_size)
        self.assertFalse(result["content_read"])
        self.assertFalse(result["execution_allowed"])
        self.assertEqual(result["space_freed_bytes"],0)
        self.assertNotIn("SECRET_SENTINEL",json.dumps(result))
        self.assertTrue(all(r["lock_state"]=="unknown_not_tested" for r in result["records"]))
        cap=native_audit.audit("codex",root,max_files=1)
        self.assertTrue(cap["truncated"]);self.assertEqual(cap["review_logical_bytes"],0)
        self.assertTrue(all(not r["review_only"] for r in cap["records"]))

    def test_native_replaced_file_identity_is_held(self):
        root,a=self._root()
        original=scanner.scan_root
        old=a.stat()
        def swap(*args,**kwargs):
            r=original(*args,**kwargs)
            a.rename(root/"prior-file")
            a.write_bytes(b"synthetic")
            os.utime(a,ns=(old.st_atime_ns,old.st_mtime_ns))
            return r
        with mock.patch.object(native_audit.scanner,"scan_root",side_effect=swap):
            result=native_audit.audit("codex",root)
        item=next(r for r in result["records"] if Path(r["relative_path"]).name=="older.log")
        self.assertEqual(item["native_state"],"held")
        self.assertIsNone(item["evidence"])
        self.assertFalse(item["review_only"])

    def test_actual_fixture_cycle_pinned_id_and_journal(self):
        s=fixture_lab.generate()
        before=s.source.lstat();checksum=hashlib.sha256(s.source.read_bytes()).hexdigest()
        self.assertEqual(s.probe_lock()["state"],"exclusive_probe_ok_instant")
        self.assertEqual(s.quarantine()["state"],"held")
        self.assertFalse(s.source.exists());self.assertTrue(s.held.exists())
        self.assertEqual(s.restore()["state"],"restored")
        self.assertFalse(s.held.exists())
        after=s.source.lstat();self.assertEqual((before.st_dev,before.st_ino),(after.st_dev,after.st_ino))
        self.assertEqual(hashlib.sha256(s.source.read_bytes()).hexdigest(),checksum)
        self.assertEqual(len(s.journal),4)
        for path in s.journal:
            payload=json.loads(Path(path).read_text(encoding="utf8"))
            self.assertTrue(payload["fixture_only"]);self.assertFalse(payload["real_execution_allowed"])
            self.assertFalse(payload["permanent_delete"]);self.assertEqual(payload["space_freed_bytes"],0)
            self.assertNotIn("synthetic disposable example",Path(path).read_text(encoding="utf8"))

    def test_native_lock_and_hardlink_hold(self):
        s=fixture_lab.generate()
        handle=identity._create(str(s.source),0x80000000,0,None,3,0x00200000|0x00100000,None)
        self.assertNotEqual(handle,identity._bad_handle)
        try:
            self.assertEqual(s.probe_lock()["state"],"sharing_busy_or_unavailable")
            with self.assertRaises((OSError,fixture_lab.FixtureHeld,scanner.ScanError)):s.quarantine()
        finally:identity._close(handle)
        self.assertTrue(s.source.exists());self.assertFalse(s.held.exists());self.assertEqual(s.journal,())
        link=s.source.with_name("hardlink.log");os.link(s.source,link)
        with self.assertRaises((OSError,fixture_lab.FixtureHeld,scanner.ScanError)):s.quarantine()
        self.assertTrue(s.source.exists());self.assertTrue(link.exists())

    def test_changed_fixture_identity_held_before_read(self):
        s=fixture_lab.generate();old=s.source.stat();payload=s.source.read_bytes()
        s.source.rename(s.source.with_name("old-saved.log"))
        s.source.write_bytes(payload);os.utime(s.source,ns=(old.st_atime_ns,old.st_mtime_ns))
        with mock.patch.object(fixture_lab,"_read_pinned",side_effect=AssertionError("read replaced fixture")):
            with self.assertRaises((OSError,fixture_lab.FixtureHeld,scanner.ScanError)):s.quarantine()
        self.assertFalse(s.held.exists());self.assertEqual(s.journal,())

    def test_changed_parent_and_restore_collision(self):
        s=fixture_lab.generate();p=s.source.parent
        p.rename(p.with_name("old-logs"));p.mkdir()
        with self.assertRaises((OSError,fixture_lab.FixtureHeld,scanner.ScanError)):s.quarantine()
        s2=fixture_lab.generate();s2.quarantine()
        s2.source.write_bytes(b"new synthetic sentinel")
        with self.assertRaises((OSError,fixture_lab.FixtureHeld,scanner.ScanError)):s2.restore()
        self.assertEqual(s2.source.read_bytes(),b"new synthetic sentinel")
        self.assertTrue(s2.held.exists());self.assertEqual(s2.state,"held")

    def test_changed_journal_held_before_restore(self):
        s=fixture_lab.generate();s.quarantine()
        path=Path(s.journal[0]);path.write_bytes(b"tampered synthetic report")
        with self.assertRaises((OSError,fixture_lab.FixtureHeld,scanner.ScanError)):s.restore()
        self.assertTrue(s.held.exists());self.assertFalse(s.source.exists())

    def test_intent_recoverability_on_rename_and_complete_log_faults(self):
        s=fixture_lab.generate()
        with mock.patch.object(fixture_lab,"_rename_handle",side_effect=fixture_lab.FixtureHeld("synthetic refusal")):
            with self.assertRaises(fixture_lab.FixtureHeld):s.quarantine()
        self.assertTrue(s.source.exists());self.assertFalse(s.held.exists())
        self.assertEqual(len(s.journal),1)
        s2=fixture_lab.generate();event=s2._event
        def fail_complete(op,phase,*args):
            if phase=="complete":raise OSError("synthetic journal fault")
            return event(op,phase,*args)
        with mock.patch.object(s2,"_event",side_effect=fail_complete):
            with self.assertRaises(OSError):s2.quarantine()
        self.assertEqual(s2.state,"held")
        self.assertTrue(s2.held.exists());self.assertFalse(s2.source.exists());self.assertEqual(len(s2.journal),1)
        self.assertEqual(s2.restore()["state"],"restored")

    def test_journal_publication_substitute_aborts_before_move(self):
        import exporter
        s=fixture_lab.generate()
        native_rename=os.rename
        def substitute(stage,published):
            native_rename(stage,published)
            published=Path(published)
            native_rename(published,published.with_suffix(".saved"))
            published.write_bytes(b"unrelated synthetic sentinel")
        with mock.patch.object(exporter.os,"rename",side_effect=substitute):
            with self.assertRaises((OSError,fixture_lab.FixtureHeld,scanner.ScanError)):
                s.quarantine()
        self.assertEqual(s.state,"ready")
        self.assertTrue(s.source.exists());self.assertFalse(s.held.exists())
        self.assertEqual(s.journal,())
        self.assertEqual((s.root/"01-quarantine-intent.json").read_bytes(),b"unrelated synthetic sentinel")

    def test_cli_fixture_default_dry_run_and_explicit_cycle(self):
        root=Path(__file__).absolute().parent.parent
        def run(*args):
            r=subprocess.run([sys.executable,"-B",str(root/"agent_cleaner.py"),*args],cwd=root,
                             capture_output=True,encoding="utf8",timeout=10)
            self.assertEqual(r.returncode,0,r.stderr+" "+r.stdout[:500])
            return json.loads(r.stdout)
        preview=run("fixture-lab")
        self.assertTrue(preview["dry_run"]);self.assertEqual(preview["final"]["state"],"ready")
        self.assertEqual(preview["final"]["journal"],[])
        exercise=run("fixture-lab","--exercise")
        self.assertFalse(exercise["dry_run"]);self.assertEqual(exercise["final"]["state"],"restored")
        self.assertFalse(exercise["real_execution_allowed"])
        out=self.base/"report.json"
        root,a=self._root()
        r=subprocess.run([sys.executable,"-B",str(Path(__file__).absolute().parent.parent/"agent_cleaner.py"),
                          "native-audit","--app","codex","--root",str(root),"--out",str(out)],
                         capture_output=True,encoding="utf8",timeout=10)
        self.assertEqual(r.returncode,0,r.stderr);self.assertTrue(out.exists())
        self.assertFalse(json.loads(out.read_text(encoding="utf8"))["content_read"])

    def test_native_gui_demo_withdrawn(self):
        try:
            import tkinter as tk
            from gui import AgentCleanerUI
            w=tk.Tk();w.withdraw()
        except (ImportError,RuntimeError,Exception) as e:
            if type(e).__name__ in ("TclError","ImportError","ModuleNotFoundError"):self.skipTest("Tk/display unavailable")
            raise
        self.addCleanup(w.destroy)
        ui=AgentCleanerUI(w)
        ui.select_mode("native");ui.days_var.set("60");ui.start(demo=True)
        end=time.monotonic()+8
        while ui.job is not None and time.monotonic()<end:
            w.update();time.sleep(.01)
        self.assertIsNone(ui.job)
        self.assertIsNotNone(ui.result,ui.status.get())
        self.assertEqual(ui.result.mode,"native")
        self.assertTrue(ui.result.demo)
        self.assertEqual(ui.result.data["native_verified"],1)
        self.assertEqual(len(ui.tree.get_children()),1)
        self.assertFalse(ui.result.data["execution_allowed"])
        self.assertTrue(ui.export_to(self.base/"gui-native.json"))
        end=time.monotonic()+8
        while ui.job is not None and time.monotonic()<end:
            w.update();time.sleep(.01)
        self.assertIsNone(ui.job)
        self.assertTrue((self.base/"gui-native.json").exists())

if __name__=="__main__":unittest.main()
