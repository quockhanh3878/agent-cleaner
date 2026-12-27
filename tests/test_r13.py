"""R13 old CPython native identity compatibility and GUI filter lifecycle."""
from pathlib import Path
import os,sys,tempfile,unittest,time
from types import SimpleNamespace
from unittest import mock
import stable_file_identity as i
import scanner,scope_guard,guarded_io,native_audit,exporter

@unittest.skipUnless(os.name=="nt","Windows native")
class LegacyIdentity(unittest.TestCase):
    def test_no_low_bits_only_legacy_corroboration(self):
        volume=0x1234567800001234;fid=0x123456789abc
        ids=SimpleNamespace(VolumeSerialNumber=volume,FileId=fid.to_bytes(16,"little"))
        old=SimpleNamespace(st_dev=0x1234,st_ino=fid)
        def prove(serial,index):
            def get(_h,ptr):
                v=i.C.cast(ptr,i.C.POINTER(i._LegacyInfo)).contents
                v.dwVolumeSerialNumber=serial;v.nFileIndexHigh=index>>32;v.nFileIndexLow=index&0xffffffff
                return 1
            return get
        with mock.patch.object(i.sys,"version_info",(3,11,9)):
            with mock.patch.object(i,"_get_legacy",side_effect=prove(0x1234,fid)):
                self.assertTrue(i._identity_matches(1,old,ids))
            for serial,index in ((0x1235,fid),(0x1234,fid+1),(0,fid)):
                with mock.patch.object(i,"_get_legacy",side_effect=prove(serial,index)):
                    self.assertFalse(i._identity_matches(1,old,ids))
            with mock.patch.object(i,"_get_legacy",return_value=0):
                self.assertFalse(i._identity_matches(1,old,ids))
            wide=SimpleNamespace(VolumeSerialNumber=volume,FileId=(fid+(1<<80)).to_bytes(16,"little"))
            with mock.patch.object(i,"_get_legacy",side_effect=prove(0x1234,fid)):
                self.assertFalse(i._identity_matches(1,old,wide))
        with mock.patch.object(i.sys,"version_info",(3,12,0)),mock.patch.object(i,"_get_legacy",side_effect=AssertionError("modern fallback")):
            self.assertFalse(i._identity_matches(1,old,ids))
            self.assertTrue(i._identity_matches(1,SimpleNamespace(st_dev=volume,st_ino=fid),ids))

    def test_actual_full_native_path_fd_scope_export(self):
        with tempfile.TemporaryDirectory(prefix="agent-r13-identity-") as tmp:
            root=Path(tmp)/"ứng-dụng";(root/"logs").mkdir(parents=True)
            p=root/"logs"/"cũ.log";p.write_bytes(b"synthetic")
            old=time.time()-100*86400;os.utime(p,(old,old))
            path=i.path_snapshot(p,p.lstat())
            handle=i._create(str(p),0x80,7,None,3,0x00200000|0x00100000|0x02000000,None)
            try:
                native=i._query(handle,18,i._Id)
                self.assertEqual(path[0],native.VolumeSerialNumber)
                self.assertEqual(path[1],bytes(native.FileId))
            finally:i._close(handle)
            fd=i.open_read(p,os.O_RDONLY|getattr(os,"O_BINARY",0))
            try:self.assertEqual(i.fd_snapshot(fd,os.fstat(fd)),path)
            finally:os.close(fd)
            scope=scope_guard.DirectoryScope.capture(root,app="codex")
            self.assertEqual(scope.native_device,path[0]);self.assertTrue(scope.native_inode)
            self.assertEqual(guarded_io.read_regular(p,1024),b"synthetic")
            report=native_audit.audit("codex",root)
            self.assertEqual(report["native_verified"],1)
            self.assertEqual(report["root_identity"],f"{scope.native_device}:{scope.native_inode}")
            out=Path(tmp)/"report.json";exporter.write_report(report,out,forbidden_scope=scope)
            self.assertTrue(out.exists())
            root.rename(Path(tmp)/"displaced");root.mkdir()
            with self.assertRaises(scanner.ScanError):scope.verify()

    def test_protected_scope_denied_before_native_pin(self):
        with tempfile.TemporaryDirectory(prefix="agent-r13-privacy-") as tmp:
            root=Path(tmp)/"secret-vault"/"inner";root.mkdir(parents=True)
            with mock.patch.object(scope_guard,"directory_identity",side_effect=AssertionError("private native handle")):
                with self.assertRaises(scanner.ScanError):scope_guard.DirectoryScope.capture(root,app="codex")
                with self.assertRaises(scanner.ScanError):scope_guard.DirectoryScope.capture(root)
                with self.assertRaises(scanner.ScanError):native_audit.audit("codex",root)

class FilterLifecycle(unittest.TestCase):
    def test_layout_reserves_bottom_rows_at_requested_minimum(self):
        import tkinter as tk
        from gui import AgentCleanerUI
        try:w=tk.Tk()
        except tk.TclError:self.skipTest("Tk/display unavailable")
        try:
            w.withdraw();u=AgentCleanerUI(w);w.update_idletasks()
            # Hidden Tk exposes requested geometry, not mapped child pixels.
            # The parent performs visible default/minimum-window acceptance.
            self.assertEqual(int(u.body.grid_rowconfigure(6)["weight"]),1)
            self.assertEqual(tuple(int(x.grid_info()["row"]) for x in (u.table_frame,u.pagination,u.detail.master,u.footer)),(6,7,8,9))
            self.assertEqual(int(u.body.grid_rowconfigure(9)["weight"]),0)
            chrome=w.winfo_reqheight()-u.table_frame.winfo_reqheight()
            min_width,min_height=w.minsize()
            self.assertGreaterEqual(min_width,900)
            self.assertGreaterEqual(min_height,chrome+115)
            self.assertGreaterEqual(w.winfo_height(),min_height)
            w.geometry(f"{min_width}x{min_height}");w.update_idletasks()
            self.assertGreaterEqual(w.winfo_height(),min_height)
        finally:w.destroy()

    def test_switch_all_tabs_resets_search_and_status_filter(self):
        import tkinter as tk
        from gui import AgentCleanerUI,FILTERS
        try:w=tk.Tk()
        except tk.TclError:self.skipTest("Tk/display unavailable")
        try:
            w.withdraw();u=AgentCleanerUI(w)
            filters={v:k for k,v in FILTERS.items()}
            def finish():
                until=time.monotonic()+8
                while u.job is not None and time.monotonic()<until:
                    w.update();time.sleep(.01)
                self.assertIsNone(u.job)
            for mode,count in (("scan",4),("retention",7),("git",2),("native",1),("scan",4)):
                if mode!=u.mode:u.mode_buttons[mode].invoke()
                self.assertEqual(u.query_var.get(),"")
                self.assertEqual(u.filter_var.get(),filters["all"])
                u.demo_btn.invoke();finish()
                self.assertIsNotNone(u.result)
                self.assertEqual(len(u.tree.get_children()),count,mode)
                u.query_var.set("unmatched-old-mode-filter")
                self.assertEqual(len(u.tree.get_children()),0)
                self.assertIn("Không có mục khớp bộ lọc",u.page_text.get())
                self.assertIn(str(count),u.page_text.get())
                u.filter_var.set(filters["unknown"])
            self.assertIn("gồm thư mục",u.title_vars[0].get())
        finally:w.destroy()
