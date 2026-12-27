"""R12 shared ancestry guards and honest report identity; generated fixtures."""
import csv,json,os,subprocess,sys,tempfile,unittest
from pathlib import Path
from unittest import mock

import agent_cleaner,scanner,native_audit,exporter,git_advisor,fixture_lab,gui_model
from release_version import APP_TITLE,RELEASE

ANCESTORS=("Windows/System32","ProgramData","Program Files (x86)/GeneratedApp",
           "secret-vault","credential-backup","token-store",".env.local","archive.db","auth.json",
           "SysWOW64","WinSxS","System Volume Information","$Recycle.Bin","Windows.old")

class SharedAncestry(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix="agent-cleaner-r12-")
        self.addCleanup(self.tmp.cleanup);self.base=Path(self.tmp.name)
    def test_all_adapters_deny_protected_ancestors_before_scan_or_native(self):
        for ancestor in ANCESTORS:
            root=self.base/ancestor/"selected-app";(root/"logs").mkdir(parents=True)
            (root/"logs"/"generated.log").write_bytes(b"synthetic")
            for app in scanner.ADAPTERS:
                with self.subTest(ancestor=ancestor,app=app):
                    with mock.patch.object(scanner.os,"scandir",side_effect=AssertionError("forbidden traversal")),mock.patch.object(native_audit,"_native_shared_probe",side_effect=AssertionError("forbidden native probe")):
                        with self.assertRaises(scanner.ScanError):scanner.scan_root(app,root)
                        with self.assertRaises(scanner.ScanError):native_audit.audit(app,root)
    def test_all_consumers_deny_before_read_stage_git_or_fixture_creation(self):
        for ancestor in ANCESTORS:
            root=self.base/ancestor/"nested";root.mkdir(parents=True)
            metadata=root/"metadata.json";metadata.write_bytes(b"[]")
            (root/".git").mkdir()
            with self.subTest(ancestor=ancestor):
                with mock.patch.object(agent_cleaner,"read_regular",side_effect=AssertionError("forbidden read")):
                    with self.assertRaises(scanner.ScanError):agent_cleaner._input_metadata(metadata)
                with mock.patch.object(exporter.tempfile,"mkstemp",side_effect=AssertionError("forbidden stage")):
                    with self.assertRaises(scanner.ScanError):exporter.write_report([],root/"report.json")
                self.assertFalse((root/"report.json").exists())
                with mock.patch.object(git_advisor,"_scan_tree",side_effect=AssertionError("forbidden Git traversal")),mock.patch.object(git_advisor,"_run",side_effect=AssertionError("forbidden Git execution")):
                    row=git_advisor.inspect_repo(root)[0]
                self.assertIsNone(row["dirty"]);self.assertFalse(row["safe_to_delete"])
                self.assertIn("protected private ancestry",row["notes"][0])
                with mock.patch.dict(os.environ,{"TEMP":str(root),"TMP":str(root)}),mock.patch.object(fixture_lab.tempfile,"mkdtemp",side_effect=AssertionError("forbidden fixture creation")):
                    with self.assertRaises(fixture_lab.FixtureHeld):fixture_lab.generate()
    def test_nested_system_names_and_exact_near_misses(self):
        root=self.base/"app";logs=root/"logs";logs.mkdir(parents=True)
        for name in scanner.SYSTEM_ANCESTORS:
            p=logs/name;p.mkdir();(p/"DO_NOT_ENUMERATE").write_bytes(b"synthetic")
        for name in ("Windows-tools","ProgramDataArchive","archive.dbx"):
            p=logs/name;p.mkdir();(p/"ordinary").write_bytes(b"ordinary")
        scan=scanner.scan_root("codex",root)
        self.assertNotIn("DO_NOT_ENUMERATE",json.dumps(scan))
        self.assertEqual(sum(r["status"]=="review" for r in scan["records"]),3)
        self.assertEqual(sum(r["status"]=="protected" for r in scan["records"]),len(scanner.SYSTEM_ANCESTORS))
        for name in ("Windows-tools","ProgramDataArchive","archive.dbx"):
            self.assertFalse(scanner.private_path_denied(logs/name,"codex"))

    def test_narrow_positive_exceptions_all_adapters(self):
        for app,mapping in scanner.ADAPTERS.items():
            # Exact app root name if one exists, otherwise ordinary app root.
            root=self.base/app/scanner.APP_ROOT_NAMES.get(app,"selected-app")
            name=next(k for k,v in mapping.items() if v[1]=="review")
            (root/name).mkdir(parents=True);(root/name/"ordinary").write_bytes(b"fixture")
            rows=scanner.scan_root(app,root)["records"]
            self.assertEqual(len(rows),1);self.assertEqual(rows[0]["status"],"review")
            if app in scanner.APP_ROOT_NAMES:
                self.assertTrue(scanner.private_path_denied(root))
                self.assertFalse(scanner.private_path_denied(root,app))
        for app,ext in scanner.EXTENSION_ROOTS.items():
            root=self.base/app/"User"/"globalStorage"/ext
            (root/"cache").mkdir(parents=True);(root/"cache"/"ordinary").write_bytes(b"fixture")
            self.assertEqual(scanner.scan_root(app,root)["records"][0]["status"],"review")
            self.assertTrue(scanner.private_path_denied(root))
            self.assertTrue(scanner.private_path_denied(root,"codex"))
            self.assertTrue(scanner.private_path_denied(root/"cache",app))
        self.assertEqual(scanner.scan_root("codex",agent_cleaner.HERE/"fixtures"/"codex")["space_freed_bytes"],0)
        prepared=agent_cleaner._input_metadata(agent_cleaner.HERE/"fixtures"/"session-metadata.json")
        self.assertIsInstance(prepared,list)
        self.assertTrue(scanner.private_path_denied(agent_cleaner.HERE/"fixtures"))
    def test_account_and_normal_appdata_boundaries(self):
        # Pure path checks only; no access to actual Windows/user directories.
        if os.name=="nt":
            self.assertFalse(scanner.private_path_denied(Path(r"C:\Users\secret-account\AppData\Local\Code"),"vscode"))
            self.assertFalse(scanner.private_path_denied(Path(r"C:\Users\Windows\AppData\Roaming\Code"),"vscode"))
            self.assertTrue(scanner.private_path_denied(Path(r"C:\Users\secret-account\AppData\Local\secret-vault\Code"),"vscode"))
            self.assertTrue(scanner.private_path_denied(Path(r"C:\Program Files\Code"),"vscode"))
        ordinary=self.base/"AppData"/"Local"/"ordinary"
        ordinary.mkdir(parents=True);p=ordinary/"metadata.json";p.write_text("[]",encoding="utf8")
        self.assertEqual(agent_cleaner._input_metadata(p),[])
        target=ordinary/"report.json";exporter.write_report([],target);self.assertTrue(target.exists())

class ReportIdentity(unittest.TestCase):
    def test_cli_demo_and_version(self):
        with tempfile.TemporaryDirectory(prefix="agent-cleaner-r12-demo-") as tmp:
            root=Path(tmp)
            def run(*args):
                return subprocess.run([sys.executable,"-B","-X","utf8","agent_cleaner.py",*args],capture_output=True,check=True,timeout=10).stdout
            self.assertEqual(run("--version").decode().strip(),APP_TITLE)
            self.assertIn(APP_TITLE,run("--help").decode())
            self.assertTrue(json.loads(run("demo"))["demo_only"])
            j=root/"demo.json";c=root/"demo.csv"
            run("demo","--out",str(j));run("demo","--out",str(c))
            self.assertTrue(json.loads(j.read_text(encoding="utf8"))["demo_only"])
            with c.open(encoding="utf-8-sig",newline="") as f:
                self.assertTrue(all(r["scan_demo_only"]=="True" for r in csv.DictReader(f)))
    def test_git_report_and_visible_label_not_integrity(self):
        row=git_advisor._row("synthetic")
        row.update(is_main=True,status="observed",dirty=False)
        self.assertEqual(row["dirty_semantics"],"git_porcelain_only")
        self.assertEqual(row["worktree_content_integrity"],"not_verified")
        self.assertEqual(row["worktree_ads_state"],"not_checked")
        self.assertEqual(row["worktree_active_use"],"unknown")
        self.assertFalse(row["safe_to_delete"])
        self.assertEqual(gui_model.display_row("git",row)[2],"Git không báo thay đổi")
        self.assertIn("không đồng nghĩa nội dung nguyên vẹn",gui_model.detail_text("git",row))
    def test_gui_version(self):
        import tkinter as tk
        from gui import AgentCleanerUI
        try:w=tk.Tk()
        except tk.TclError:self.skipTest("Tk/display unavailable")
        try:
            w.withdraw();ui=AgentCleanerUI(w)
            self.assertIn(APP_TITLE,w.title())
            self.assertEqual(RELEASE,"R14")
            def labels(widget):
                values=[]
                for child in widget.winfo_children():
                    if child.winfo_class()=="Label":values.append(str(child.cget("text")))
                    values+=labels(child)
                return values
            strings=labels(w)
            self.assertTrue(any(x.startswith(RELEASE+"  ·") for x in strings))
            self.assertFalse(any(x.startswith("R9  |") for x in strings))
        finally:w.destroy()
