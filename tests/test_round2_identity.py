"""Round2 synthetic regressions. Never reads a real agent home/repo."""
import json, os, subprocess, sys, tempfile, unittest
from pathlib import Path, PureWindowsPath
from unittest.mock import patch
import agent_cleaner, exporter, scanner, guarded_io, git_advisor
ROOT=Path(__file__).absolute().parent.parent

class Round2(unittest.TestCase):
    def setUp(self):
        self.dir=Path(tempfile.mkdtemp(prefix="agent-cleaner-round2-synthetic-"))
    def metadata(self,raw):
        p=self.dir/"metadata.json"
        p.write_bytes(raw);return p
    def cli(self,*args):
        return subprocess.run([sys.executable,"-B",str(ROOT/"agent_cleaner.py"),*map(str,args)],
                              capture_output=True,timeout=10,encoding="utf-8")
    def test_valid_entrypoint_and_utf8(self):
        p=self.metadata(b'[]')
        r=self.cli("retention","--metadata",p)
        self.assertEqual(r.returncode,0,r.stderr)
        self.assertEqual(json.loads(r.stdout),[])
        out=self.dir/"report.json"
        r=self.cli("retention","--metadata",p,"--out",out)
        self.assertEqual(r.returncode,0,r.stderr)
        self.assertEqual(json.loads(out.read_text(encoding="utf-8")),[])
        self.assertNotIn("\ufffd",r.stderr)
    def test_duplicate_keys_and_nonfinite_at_entrypoint(self):
        for raw in (b'[{"pinned":true,"pinned":false}]',b'[{"x":NaN}]',b'[{"x":Infinity}]',b'[{"x":1e999}]',b'['*2000+b']'*2000,b'[{"x":{"nested":1}}]'):
            p=self.metadata(raw)
            r=self.cli("retention","--metadata",p,"--days",30)
            self.assertEqual(r.returncode,2,r.stderr)
            self.assertNotIn("Traceback",r.stderr)
    def test_hardlink_metadata_never_opened(self):
        source=self.dir/"source.json";source.write_bytes(b'[]')
        alias=self.dir/"metadata.json"
        os.link(source,alias)
        with patch.object(guarded_io,"open_read",side_effect=AssertionError("opened hardlink")):
            with self.assertRaises(scanner.ScanError):agent_cleaner._input_metadata(alias)
    def test_mismatched_descriptor_never_reads(self):
        p=self.metadata(b'[]')
        with patch.object(guarded_io,"fd_snapshot",return_value=("wrong",)), patch.object(guarded_io.os,"read",side_effect=AssertionError("read mismatched descriptor")):
            with self.assertRaises(scanner.ScanError):agent_cleaner._input_metadata(p)
    def test_partial_json_not_published(self):
        p=self.dir/"output.json"
        with self.assertRaises(ValueError):exporter.write_report({"x":float("nan")},p)
        self.assertFalse(p.exists())
        with patch.object(exporter.os,"fsync",side_effect=OSError("synthetic flush failure")):
            with self.assertRaises(OSError):exporter.write_report({"safe":1},p)
        self.assertFalse(p.exists())
    def test_no_replace_and_formula_safe_headers(self):
        p=self.dir/"output.json";p.write_bytes(b"ORIGINAL")
        with self.assertRaises((OSError,scanner.ScanError)):exporter.write_report({"x":1},p)
        self.assertEqual(p.read_bytes(),b"ORIGINAL")
        q=self.dir/"output.csv"
        exporter.write_report([{"=header":"\tvalue","normal":"safe"}],q)
        import csv
        with q.open(encoding="utf-8-sig",newline="") as f:
            row=list(csv.reader(f))
        self.assertEqual(row,[["'=header","normal"],["'\tvalue","safe"]])
    def test_windows_device_spellings(self):
        # Patch the os.name branch only, PureWindowsPath has no I/O.
        for name in ("COM\u00b9.txt","LPT\u00b2","CON .txt","name:stream","x\\bad.","CONIN$","control\x01.json"):
            with patch.object(scanner.os,"name","nt"):
                with self.assertRaises(scanner.ScanError):scanner.validate_windows_segments(PureWindowsPath("C:/safe/"+name))
    def test_git_metadata_hardlink_denied(self):
        a=self.dir/"a";a.write_bytes(b"synthetic")
        b=self.dir/"b";os.link(a,b)
        with self.assertRaises(git_advisor._Declined):git_advisor._read_metadata(b)
        with self.assertRaises(git_advisor._Declined):git_advisor._scan_tree(self.dir)
    def test_demo_only_fixture(self):
        r=self.cli("demo")
        self.assertEqual(r.returncode,0,r.stderr)
        d=json.loads(r.stdout)
        self.assertEqual(d["review_logical_bytes"],45)
        self.assertEqual(d["space_freed_bytes"],0)
if __name__=="__main__":unittest.main()
