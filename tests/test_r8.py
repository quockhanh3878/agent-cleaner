"""R8 safety/worker regressions; only synthetic paths and prepared rows."""
import json
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest import mock

import scanner, agent_cleaner, exporter, git_advisor
from gui_model import Job, observe, Result, filtered_indices
from scope_guard import DirectoryScope
from retention import evaluate

def wait_job(job):
    job.thread.join(5)
    if job.thread.is_alive():raise AssertionError("synthetic worker did not finish")
    return job.poll()

class R8Safety(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="agent-r8-fixture-")
        self.addCleanup(self.temp.cleanup);self.base=Path(self.temp.name)
    def _root(self,name="ordinary-root"):
        root=self.base/name;(root/"logs").mkdir(parents=True)
        (root/"logs"/"synthetic.log").write_bytes(b"abc")
        return root

    def test_boolean_limit_denied(self):
        root=self._root()
        with self.assertRaises(scanner.ScanError):scanner.scan_root("codex",root,max_entries=True)

    def test_private_ancestry_and_nested_subtrees(self):
        for name in ("projects","User","workspaceStorage","globalStorage","storage","state","goldens","fixtures","Windows"):
            root=self._root(name+"/nested")
            with self.subTest(name=name):
                with self.assertRaises(scanner.ScanError):scanner.scan_root("codex",root)
        root=self._root("normal")
        (root/"logs"/"workspaceStorage").mkdir()
        (root/"logs"/"workspaceStorage"/"PRIVATE_SENTINEL").write_bytes(b"never display")
        data=scanner.scan_root("codex",root)
        self.assertNotIn("PRIVATE_SENTINEL",json.dumps(data))

    def test_exact_extension_exception_only(self):
        good=self._root("Code/User/globalStorage/saoudrizwan.claude-dev")
        self.assertEqual(scanner.scan_root("cline",good)["app"],"cline")
        for denied in (good/"logs",good.parent):
            with self.assertRaises(scanner.ScanError):scanner.scan_root("cline",denied)
        with self.assertRaises(scanner.ScanError):scanner.scan_root("codex",good)

    def test_private_input_export_git_decline_before_open(self):
        p=self.base/"workspaceStorage"/"nested";p.mkdir(parents=True)
        metadata=p/"metadata.json";metadata.write_bytes(b"[]")
        with mock.patch.object(agent_cleaner,"read_regular",side_effect=AssertionError("private read")):
            with self.assertRaises(scanner.ScanError):agent_cleaner._input_metadata(metadata)
        with mock.patch.object(exporter.tempfile,"mkstemp",side_effect=AssertionError("private write")):
            with self.assertRaises(scanner.ScanError):exporter.write_report([],p/"report.json")
        with mock.patch.object(git_advisor,"_scan_tree",side_effect=AssertionError("private Git scan")):
            rows=git_advisor.inspect_repo(p)
        self.assertEqual(rows[0]["status"],"unknown")
        self.assertFalse(rows[0]["safe_to_delete"])

    def test_scope_bound_export_and_root_replaced_during_flush(self):
        root=self._root();scope=DirectoryScope.capture(root)
        with self.assertRaises(scanner.ScanError):exporter.write_report([],root/"out.json",forbidden_scope=scope)
        out=self.base/"out.json";old=exporter.os.fsync
        def replace_source(fd):
            old(fd)
            root.rename(self.base/"old-root");root.mkdir()
        with mock.patch.object(exporter.os,"fsync",side_effect=replace_source):
            with self.assertRaises(scanner.ScanError):exporter.write_report([],out,forbidden_scope=scope)
        self.assertFalse(out.exists())
        self.assertEqual(list(self.base.glob(".agent-cleaner-report-*.tmp")),[])

    def test_duplicate_id_blocks_same_app_inventory(self):
        from gui_model import _demo_retention
        from datetime import datetime,timezone
        now=datetime.now(timezone.utc)
        row=_demo_retention(now)[2]
        rows=evaluate([row,row.copy(),{**row,"id":"different"},{**row,"app":"other","id":"different"}],60,now)
        self.assertEqual([x["decision"] for x in rows],["protected","protected","protected","candidate"])

    def test_worker_cancellation_rejects_late_result(self):
        entered=threading.Event();release=threading.Event()
        def fn(job):
            entered.set();release.wait(3);return "never publish"
        job=Job(17,"observe",fn).start()
        self.assertTrue(entered.wait(2));self.assertTrue(job.cancel());release.set()
        kind,_=wait_job(job);self.assertEqual(kind,"cancelled")

    def test_scan_checkpoint_aborts_without_content_or_result(self):
        root=self._root()
        calls=[]
        class Stop(RuntimeError):pass
        def check():
            calls.append(1)
            if len(calls)>=3:raise Stop()
        with self.assertRaises(Stop):scanner.scan_root("codex",root,checkpoint=check)
        self.assertEqual((root/"logs"/"synthetic.log").read_bytes(),b"abc")

    def test_demo_modes_thresholds_and_filters(self):
        for days,expected in ((30,3),(60,2),(90,1)):
            job=Job(days,"observe",lambda j:observe(j,"retention","codex","",days,1000,True)).start()
            kind,r=wait_job(job);self.assertEqual(kind,"ok")
            self.assertTrue(r.demo);self.assertEqual(len(list(filtered_indices(r,"review"))),expected)
            self.assertTrue(all(x["demo_only"] and x["space_freed_bytes"]==0 for x in r.rows))
        for mode in ("scan","git"):
            job=Job(1,"observe",lambda j:observe(j,mode,"codex","",60,1000,True)).start()
            kind,r=wait_job(job);self.assertEqual(kind,"ok");self.assertTrue(r.demo)
            self.assertEqual(len(r.summary()),4)
            if mode=="scan":self.assertEqual(r.data["review_logical_bytes"],45)
            else:self.assertTrue(all(not x["safe_to_delete"] for x in r.rows))

if __name__=="__main__":unittest.main()
