"""R10 actual disposable Git and NTFS ADS acceptance."""
import hashlib,json,os
from pathlib import Path
import shutil,subprocess,sys,tempfile,time,unittest
from unittest import mock
import native_audit,git_advisor,stable_file_identity as identity

def sha(path): return hashlib.sha256(path.read_bytes()).hexdigest()

class IndexFlags(unittest.TestCase):
    def test_parser(self):
        self.assertEqual(git_advisor._index_visibility(b"H x\0h y\0S z\0s q\0"),(2,2))
        for data in (b"H x",b"Z z\0",b"H\0",b"H x\0\0"):
            with self.assertRaises(git_advisor._Declined):
                git_advisor._index_visibility(data)

    @unittest.skipUnless(shutil.which("git"),"Git required")
    def test_native_hidden_flags_cli(self):
        with tempfile.TemporaryDirectory(prefix="agent-cleaner-r10-git-") as tmp:
            root=Path(tmp)
            env={k:v for k,v in os.environ.items() if not k.startswith("GIT_")}
            env.update(GIT_CONFIG_NOSYSTEM="1",GIT_CONFIG_GLOBAL=os.devnull,GIT_TERMINAL_PROMPT="0")
            def git(*args):
                return subprocess.run(["git","-c","core.hooksPath="+os.devnull,
                    "-c","commit.gpgSign=false",*args],cwd=root,env=env,
                    check=True,capture_output=True,timeout=8).stdout
            git("init","-b","main")
            a=root/"a.txt";b=root/"b.txt"
            a.write_bytes(b"synthetic a");b.write_bytes(b"synthetic b")
            git("add","a.txt","b.txt")
            git("-c","user.email=fixture@example.invalid","-c","user.name=Fixture","commit","-m","fixture")
            git("update-index","--assume-unchanged","a.txt")
            git("update-index","--skip-worktree","b.txt")
            a.write_bytes(b"changed a");b.write_bytes(b"changed b")
            before=sha(root/".git/index")
            result=subprocess.run([sys.executable,"-B","-X","utf8","agent_cleaner.py","worktrees","--repo",str(root)],
                                  capture_output=True,check=True,timeout=15)
            row=json.loads(result.stdout)[0]
            self.assertEqual(row["index_visibility"],"masked")
            self.assertEqual(row["assume_unchanged_count"],1)
            self.assertEqual(row["skip_worktree_count"],1)
            self.assertIsNone(row["dirty"]);self.assertFalse(row["safe_to_delete"])
            self.assertEqual(sha(root/".git/index"),before)
            self.assertEqual(a.read_bytes(),b"changed a");self.assertEqual(b.read_bytes(),b"changed b")

@unittest.skipUnless(os.name=="nt","Windows native")
class AlternateStreams(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="agent-cleaner-r10-ads-")
        self.addCleanup(self.temp.cleanup);self.root=Path(self.temp.name)
        logs=self.root/"logs";logs.mkdir();self.file=logs/"old.log"
        self.file.write_bytes(b"synthetic base")
        old=time.time()-100*86400;os.utime(self.file,(old,old))
    def test_ads_actual_cli_no_name_or_content_leak(self):
        name="R10_SECRET_STREAM_SENTINEL"
        stream=Path(str(self.file)+":"+name)
        try: stream.write_bytes(b"R10_SECRET_PAYLOAD"*15)
        except OSError:self.skipTest("fixture volume does not support named streams")
        old=time.time()-100*86400;os.utime(self.file,(old,old))
        before=(sha(self.file),sha(stream))
        result=subprocess.run([sys.executable,"-B","-X","utf8","agent_cleaner.py","native-audit",
            "--app","codex","--root",str(self.root),"--days","60"],capture_output=True,check=True,timeout=12)
        data=json.loads(result.stdout);row=data["records"][0]
        self.assertEqual(row["ads_state"],"present")
        self.assertEqual(row["ads_count"],1)
        self.assertEqual(row["ads_logical_bytes"],len(stream.read_bytes()))
        self.assertEqual(row["allocation_scope"],"unnamed_data_stream_only")
        self.assertEqual(row["status"],"protected")
        self.assertFalse(row["review_only"]);self.assertEqual(data["review_logical_bytes"],0)
        self.assertFalse(data["execution_allowed"]);self.assertFalse(data["content_read"])
        self.assertNotIn(name.encode(),result.stdout)
        self.assertNotIn(b"R10_SECRET_PAYLOAD",result.stdout)
        self.assertEqual((sha(self.file),sha(stream)),before)
    def test_unknown_metadata_held(self):
        with mock.patch.object(native_audit,"_stream_totals",return_value=None),mock.patch.object(identity,"open_read",side_effect=AssertionError("read data")):
            data=native_audit.audit("codex",self.root)
        row=data["records"][0]
        self.assertEqual(row["ads_state"],"unknown");self.assertIsNone(row["ads_count"])
        self.assertFalse(row["review_only"]);self.assertEqual(data["review_logical_bytes"],0)
    def test_no_ads_regular_old(self):
        data=native_audit.audit("codex",self.root)
        row=data["records"][0]
        self.assertEqual(row["ads_state"],"none_observed");self.assertEqual(row["ads_count"],0)
        self.assertTrue(row["review_only"]);self.assertEqual(data["review_logical_bytes"],self.file.stat().st_size)
