"""Synthetic regression for Windows DirEntry.stat returning zero IDs."""
from pathlib import Path
from types import SimpleNamespace
from unittest import mock
import os
import tempfile
import unittest
import scanner
import git_advisor


class ZeroEntry:
    def __init__(self, entry):
        self.name = entry.name
        self.path = entry.path
    def stat(self, *, follow_symlinks=False):
        return SimpleNamespace(st_dev=0, st_ino=0, st_nlink=0,
                               st_mode=0, st_file_attributes=0)


class ZeroScan:
    def __init__(self, real, path):
        self.real = real
        self.path = path
    def __enter__(self):
        with self.real(self.path) as entries:
            return iter([ZeroEntry(entry) for entry in entries])
    def __exit__(self, *args):
        return False


class WindowsIdentityTests(unittest.TestCase):
    def test_mock_zero_direntry_scanner_and_git_preflight(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/"logs").mkdir()
            (root/"logs"/"synthetic.log").write_bytes(b"abc")
            real=os.scandir
            # Deliberately make cached DirEntry.stat zero on every OS.
            with mock.patch.object(os, "scandir", side_effect=lambda p: ZeroScan(real,p)):
                report=scanner.scan_root("codex",root)
                git_advisor._scan_tree(root)
            by={r["relative_path"].replace(chr(92),"/"):r for r in report["records"]}
            self.assertEqual(by["logs/synthetic.log"]["status"],"review")
            self.assertEqual(report["known_unique_logical_bytes"],3)
            self.assertEqual(report["space_freed_bytes"],0)

    def test_native_hardlink_identity_without_symlink_privilege(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/"logs").mkdir()
            first=root/"logs"/"a.log"
            first.write_bytes(b"abc")
            try:
                os.link(first,root/"logs"/"b.log")
            except OSError as e:
                self.skipTest(f"Hardlink unavailable: {type(e).__name__}")
            report=scanner.scan_root("codex",root)
            self.assertEqual(report["logical_bytes"],6)
            self.assertEqual(report["known_unique_logical_bytes"],3)
            self.assertEqual(report["review_logical_bytes"],0)
            self.assertEqual({r["hardlink_count"] for r in report["records"]},{2})
            self.assertEqual({r["status"] for r in report["records"]},{"protected"})
