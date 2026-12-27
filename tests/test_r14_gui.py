import json
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
import tkinter as tk
from gui import AgentCleanerUI, SCENARIOS
from gui_model import TaskAbort

class R14UI(unittest.TestCase):
    def setUp(self):
        try:self.w=tk.Tk()
        except tk.TclError:self.skipTest("Tk display unavailable")
        self.w.withdraw()
        self.addCleanup(self.w.destroy)
        self.u=AgentCleanerUI(self.w)
        self.tmp=tempfile.TemporaryDirectory(prefix="agent-r14-ui-")
        self.addCleanup(self.tmp.cleanup)

    def finish(self, seconds=30):
        t=time.monotonic()+seconds
        while self.u.job is not None and time.monotonic()<t:
            self.w.update();time.sleep(.015)
        self.assertIsNone(self.u.job)

    def test_modes_filters_and_empty(self):
        u=self.u
        for mode in ("scan","retention","git","native"):
            u.select_mode(mode)
            u.start(demo=True);self.finish()
            self.assertIsNotNone(u.result, u.status.get())
            self.assertTrue(u.result.demo)
            self.assertGreater(len(u.tree.get_children()),0)
            u.query_var.set("nonexistent-marker-1b2c3")
            self.assertEqual(len(u.tree.get_children()),0)
            self.assertIn("Không có mục",u.page_text.get())
            self.assertIn("Không có mục",u.empty.cget("text"))
            u.reset_filters();self.assertGreater(len(u.tree.get_children()),0)
            u.query_var.set("stale marker")
        u.select_mode("scan")
        self.assertEqual(u.query_var.get(),"")
        self.assertIsNone(u.result)

    def test_fixture_and_recovery(self):
        u=self.u
        u.select_mode("fixture")
        u.start();self.finish()
        self.assertIsNotNone(u.result,u.status.get());self.assertTrue(u.result.data["evidence"]["dry_run"])
        self.assertFalse(u.result.data["real_execution_allowed"])
        p=Path(self.tmp.name)/"lab.json"
        self.assertFalse(u.export_to(str(p.with_suffix(".csv"))))
        self.assertTrue(u.export_to(str(p)));self.finish()
        self.assertTrue(json.loads(p.read_text(encoding="utf8"))["fixture_only"])
        with patch("gui.messagebox.askyesno",return_value=False):
            u.start(demo=True)
            self.assertIsNone(u.job)
        with patch("gui.messagebox.askyesno",return_value=True):
            u.start(demo=True);self.finish()
        self.assertEqual(u.result.data["evidence"]["final"]["state"],"restored")
        self.assertEqual(u.result.data["space_freed_bytes"],0)
        u.select_mode("recovery")
        u.start();self.finish()
        self.assertTrue(u.result.data["evidence"]["dry_run"])
        for scenario in SCENARIOS:
            u.scenario_var.set(scenario)
            with patch("gui.messagebox.askyesno",return_value=True):
                u.start(demo=True);self.finish()
            self.assertIsNotNone(u.result,u.status.get())
            self.assertTrue(u.result.data["evidence"]["exercise_passed"],u.result.data)
            self.assertFalse(u.result.data["real_execution_allowed"])
            self.assertEqual(u.result.data["space_freed_bytes"],0)
        self.assertEqual(u.path_var.get(),"")

    def test_actual_scan_error_cancel_no_stale(self):
        u=self.u
        u.path_var.set(str(Path(self.tmp.name)/"not-a-directory"));u.start();self.finish()
        self.assertIsNone(u.result)
        self.assertEqual(u.result_label.get(),"Không hoàn thành")
        self.assertEqual(str(u.export_btn.cget("state")),"disabled")
        started=threading.Event()
        def slow(job,*args,**kwargs):
            started.set()
            while not job.stop.is_set():time.sleep(.005)
            job.checkpoint()
        u.path_var.set(str(Path(self.tmp.name)))
        with patch("gui.observe",side_effect=slow):
            u.start();self.assertTrue(started.wait(.5));u.cancel();self.finish()
        self.assertIsNone(u.result);self.assertEqual(u.result_label.get(),"Đã dừng")
        self.assertEqual(len(u.tree.get_children()),0)

    def test_actual_synthetic_scope_export(self):
        u=self.u
        scope=Path(self.tmp.name)/"Ứng dụng"
        (scope/"logs").mkdir(parents=True)
        (scope/"logs"/"mẫu.log").write_text("synthetic payload",encoding="utf8")
        u.path_var.set(str(scope))
        u.start();self.finish()
        self.assertIsNotNone(u.result,u.status.get())
        self.assertFalse(u.result.demo)
        p=Path(self.tmp.name)/"report.json"
        self.assertTrue(u.export_to(str(p)));self.finish()
        report=json.loads(p.read_text(encoding="utf8"))
        self.assertTrue(any("mẫu.log" in r["relative_path"] for r in report["records"]))
        previous=p.read_bytes()
        self.assertTrue(u.export_to(str(p)));self.finish()
        self.assertEqual(p.read_bytes(),previous)
        self.assertIn("Không lưu được",u.status.get())
        self.assertTrue(u.export_to(str(scope/"report.json")));self.finish()
        self.assertFalse((scope/"report.json").exists())
        self.assertTrue((scope/"logs"/"mẫu.log").exists())
