from pathlib import Path
import tempfile
import unittest
import os
from scanner import scan_root, ScanError, validate_path
from exporter import write_report

class ScannerTests(unittest.TestCase):
    def test_bundled_demo(self):
        p=Path(__file__).absolute().parent.parent/"fixtures"/"codex"
        r=scan_root("codex",p)
        by={x["relative_path"].replace("\\","/"):x for x in r["records"]}
        self.assertEqual(by["logs/example.log"]["status"],"review")
        self.assertEqual(by["sessions"]["status"],"protected")
        self.assertEqual(by["config.toml"]["status"],"protected")
        self.assertEqual(by["unknown_file.txt"]["status"],"protected")
        self.assertEqual(r["space_freed_bytes"],0)
        self.assertFalse(r["truncated"])
    def test_hardlink_and_symlink_and_unknown(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)
            (p/"logs").mkdir();(p/"logs"/"a").write_bytes(b"abc")
            (p/"unknown").mkdir();(p/"unknown"/"secret").write_bytes(b"xxx")
            os.link(p/"logs"/"a",p/"logs"/"b")
            (p/"logs"/"linked").symlink_to(p/"unknown",target_is_directory=True)
            r=scan_root("codex",p)
            by={x["relative_path"].replace("\\","/"):x for x in r["records"]}
            self.assertEqual(by["logs/a"]["status"],"protected")
            self.assertEqual(by["logs/b"]["status"],"protected")
            self.assertEqual(by["logs/linked"]["kind"],"link")
            self.assertEqual(r["known_unique_logical_bytes"],3)
            self.assertEqual(r["logical_bytes"],6)
            self.assertNotIn("unknown/secret",by)
    def test_cap_path_and_protected_artifacts(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp);(p/"test-results").mkdir()
            (p/"test-results"/"golden").mkdir()
            (p/"test-results"/"golden"/"file").write_bytes(b"x")
            (p/"test-results"/"artifact").write_bytes(b"x")
            r=scan_root("test",p)
            self.assertFalse(any("golden/file" in x["relative_path"] for x in r["records"]))
            self.assertTrue(scan_root("test",p,max_entries=1)["truncated"])
            with self.assertRaises(ScanError):scan_root("test",Path(p.anchor))
            with self.assertRaises(ScanError):validate_path(p/".."/p.name)
    def test_export_no_overwrite_and_formula_safe(self):
        with tempfile.TemporaryDirectory() as tmp:
            target=Path(tmp)/"report.csv"
            write_report([{"path":"=1+1","bytes":2}],target)
            raw=target.read_text(encoding="utf-8-sig")
            self.assertIn("'=1+1",raw)
            with self.assertRaises(FileExistsError):write_report([], target)
            self.assertEqual(raw,target.read_text(encoding="utf-8-sig"))

if __name__=="__main__": unittest.main()
