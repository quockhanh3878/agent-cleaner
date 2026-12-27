"""Withdrawn-Tk smoke with real GUI commands; no user roots."""
import json
from pathlib import Path
import tempfile
import time
import unittest

class R8GUI(unittest.TestCase):
    def setUp(self):
        try:
            import tkinter as tk
            from gui import AgentCleanerUI
            self.w=tk.Tk();self.w.withdraw()
        except (ImportError,RuntimeError,Exception) as e:
            # Only skip missing display/Tk, not errors constructing the UI.
            if type(e).__name__ in ("TclError","ImportError","ModuleNotFoundError"):self.skipTest("Tk/display unavailable")
            raise
        self.addCleanup(self.w.destroy)
        self.ui=AgentCleanerUI(self.w)
        self.temp=tempfile.TemporaryDirectory(prefix="agent-r8-gui-")
        self.addCleanup(self.temp.cleanup)

    def finish(self):
        end=time.monotonic()+8
        while self.ui.job is not None and time.monotonic()<end:
            self.w.update();time.sleep(.01)
        self.assertIsNone(self.ui.job,"GUI worker did not settle")

    def test_modes_export_and_stale_result_clearing(self):
        u=self.ui
        self.assertIsNone(u.result)
        self.assertEqual(str(u.export_btn.cget("state")),"disabled")
        u.start(demo=True);self.finish()
        self.assertTrue(u.result.demo)
        self.assertEqual(len(u.tree.get_children()),4)
        u.filter_var.set("Chỉ xem xét")
        self.assertEqual(len(u.tree.get_children()),1)
        out=Path(self.temp.name)/"scan.json"
        self.assertTrue(u.export_to(out));self.finish()
        self.assertEqual(len(json.loads(out.read_text(encoding="utf8"))["records"]),4)
        u.path_var.set("new path")
        self.assertIsNone(u.result);self.assertEqual(len(u.tree.get_children()),0)
        self.assertEqual(str(u.export_btn.cget("state")),"disabled")
        u.select_mode("retention");u.days_var.set("90");u.start(demo=True);self.finish()
        self.assertEqual(sum(r["decision"]=="candidate" for r in u.result.rows),1)
        u.days_var.set("60")
        self.assertIsNone(u.result);u.start(demo=True);self.finish()
        self.assertEqual(sum(r["decision"]=="candidate" for r in u.result.rows),2)
        u.select_mode("git");u.start(demo=True);self.finish()
        self.assertTrue(all(not r["safe_to_delete"] for r in u.result.rows))

if __name__=="__main__":unittest.main()
