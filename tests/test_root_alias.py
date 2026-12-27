"""Targeted Windows root alias regression; synthetic directories only."""
import ctypes
from ctypes import wintypes
import os
from pathlib import Path
import tempfile
import unittest

import scanner


@unittest.skipUnless(os.name == "nt", "Windows DOS name test")
class RootAliasTests(unittest.TestCase):
    def test_protected_root_dos_basename_is_not_scan_candidate(self):
        with tempfile.TemporaryDirectory(prefix="agent-cleaner-root-alias-") as temp:
            private = Path(temp) / "archived_sessions"
            (private / "logs").mkdir(parents=True)
            sentinel = private / "logs" / "SYNTHETIC.txt"
            sentinel.write_bytes(b"synthetic protected")
            fn = ctypes.WinDLL("kernel32", use_last_error=True).GetShortPathNameW
            fn.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
            fn.restype = wintypes.DWORD
            buf = ctypes.create_unicode_buffer(32768)
            n = fn(str(private), buf, len(buf))
            if not 0 < n < len(buf) or Path(buf.value).name.casefold() == private.name.casefold():
                self.skipTest("Fixture protected directory has no short-name alias")
            alias = Path(buf.value)
            self.assertTrue(os.path.samefile(alias, private))
            with self.assertRaises(scanner.ScanError):
                scanner.scan_root("codex", alias)
            self.assertEqual(sentinel.read_bytes(), b"synthetic protected")

    def test_private_alias_metadata_and_report_are_refused(self):
        from unittest import mock
        import agent_cleaner
        import exporter
        with tempfile.TemporaryDirectory(prefix="agent-cleaner-private-alias-") as temp:
            private = Path(temp) / "archived_sessions"
            private.mkdir()
            sentinel = private / "metadata.json"
            sentinel.write_bytes(b"synthetic protected")
            fn = ctypes.WinDLL("kernel32", use_last_error=True).GetShortPathNameW
            fn.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
            fn.restype = wintypes.DWORD
            buf = ctypes.create_unicode_buffer(32768)
            n = fn(str(private), buf, len(buf))
            if not 0 < n < len(buf) or Path(buf.value).name.casefold() == private.name.casefold():
                self.skipTest("Fixture protected directory has no short-name alias")
            alias = Path(buf.value)
            self.assertTrue(os.path.samefile(alias, private))
            with mock.patch.object(agent_cleaner, "read_regular", side_effect=AssertionError("private content read")):
                with self.assertRaises(scanner.ScanError):
                    agent_cleaner._input_metadata(alias / "metadata.json")
            with mock.patch.object(exporter.tempfile, "mkstemp", side_effect=AssertionError("private staging file created")):
                with self.assertRaises(scanner.ScanError):
                    exporter.write_report({"records": []}, alias / "report.json")
            self.assertFalse((private / "report.json").exists())
            self.assertEqual(sentinel.read_bytes(), b"synthetic protected")

    def test_name_expansion_cannot_change_native_file_identity(self):
        from unittest import mock
        with tempfile.TemporaryDirectory(prefix="agent-cleaner-identity-") as temp:
            a, b = Path(temp) / "a.txt", Path(temp) / "b.txt"
            a.write_bytes(b"fixture")
            b.write_bytes(b"fixture")
            self.assertFalse(os.path.samefile(a, b))
            with mock.patch.object(scanner, "_win_name", return_value=b):
                with self.assertRaises(scanner.ScanError):
                    scanner.canonicalize_validated_path(a, directory=False)
            self.assertEqual(a.read_bytes(), b"fixture")
            self.assertEqual(b.read_bytes(), b"fixture")
