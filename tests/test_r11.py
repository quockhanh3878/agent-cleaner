"""R11 native disposable fixture worker interruption/recovery."""
from pathlib import Path
import hashlib,json,os,subprocess,sys,tempfile,unittest
from unittest import mock
import recovery_lab as r

def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()

@unittest.skipUnless(os.name=="nt","Windows native")
class Recovery(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="agent-cleaner-r11-test-")
        self.addCleanup(self.temp.cleanup)
        self.env=mock.patch.dict(os.environ,{"TEMP":self.temp.name,"TMP":self.temp.name})
        self.env.start();self.addCleanup(self.env.stop)

    def supervisor(self):
        s=r.RecoverySupervisor()
        self.assertEqual(s.observe()["state"],"original_verified")
        return s

    def hold(self,s):
        self.assertEqual(s.observe()["state"],"HOLD")
        self.assertFalse(s.report()["real_execution_allowed"])

    def test_native_cli_after_quarantine(self):
        result=subprocess.run([sys.executable,"-B","-X","utf8","agent_cleaner.py","recovery-lab",
            "--exercise","--scenario","after-quarantine-rename"],capture_output=True,check=True,timeout=60)
        out=json.loads(result.stdout)
        self.assertTrue(out["exercise_passed"]);self.assertEqual(out["phase"],"restored")
        self.assertEqual(len(out["journal"]),4)
        self.assertEqual(out["trace"][2]["checkpoint"],"after_native_rename")
        self.assertNotEqual(out["trace"][2]["owned_worker_exit"],0)
        self.assertEqual(out["trace"][-1],out["trace"][-2])
        self.assertFalse(out["full_supervisor_restart_supported"])
        self.assertTrue(Path(out["source"]).exists());self.assertFalse(Path(out["held"]).exists())

    def test_other_native_checkpoints(self):
        for scenario in ("before-quarantine-rename","before-restore-rename","after-restore-rename"):
            with self.subTest(scenario=scenario):
                out=r.exercise(scenario,do_move=True)
                self.assertTrue(out["exercise_passed"],out)
                self.assertTrue(Path(out["source"]).exists())
                self.assertFalse(Path(out["held"]).exists())
                self.assertEqual(len(out["journal"]),1 if scenario.startswith("before-quarantine") else 4)
                self.assertEqual(out["phase"],"q_intent" if scenario.startswith("before-quarantine") else "restored")

    def test_no_replay_and_no_completion_without_attempt(self):
        s=self.supervisor();s.prepare_quarantine()
        self.assertEqual(s.finalize()["state"],"HOLD")
        result=s.run_move("before")
        self.assertEqual(result["state"],"interrupted")
        self.assertEqual(s.finalize()["state"],"original_verified")
        with self.assertRaises(r.RecoveryHeld):s.run_move()
        self.assertEqual(len(s.journal),1);self.assertTrue(s.source.exists())

    def test_occupied_original_holds_before_rollback(self):
        s=self.supervisor();s.prepare_quarantine();s.run_move("after")
        self.assertEqual(s.observe()["state"],"held_verified")
        before=sha(s.held)
        s.source.write_bytes(b"new synthetic occupant")
        self.hold(s)
        self.assertEqual(s.finalize()["state"],"HOLD")
        self.assertEqual(sha(s.held),before)
        self.assertEqual(s.source.read_bytes(),b"new synthetic occupant")
        self.assertEqual(len(s.journal),1)

    def test_missing_partial_and_unexpected_journals(self):
        for mode in ("missing","partial","extra"):
            with self.subTest(mode=mode):
                s=self.supervisor();s.prepare_quarantine()
                p=Path(s.journal[0])
                if mode=="missing":p.rename(Path(self.temp.name)/"displaced-intent.json")
                elif mode=="partial":p.write_bytes(b'{"partial":')
                else:(s.root/"99-extra-intent.json").write_bytes(b"synthetic")
                self.hold(s)
                self.assertEqual(s.run_move()["state"],"HOLD")
                self.assertTrue(s.source.exists());self.assertFalse(s.held.exists())

    def test_replaced_identity_and_ads_hold(self):
        for mode in ("identity","ads"):
            with self.subTest(mode=mode):
                s=self.supervisor();s.prepare_quarantine();s.run_move("after")
                self.assertEqual(s.observe()["state"],"held_verified")
                if mode=="identity":
                    contents=s.held.read_bytes();old=s.held.stat()
                    s.held.rename(Path(self.temp.name)/"original-synthetic-held.log")
                    s.held.write_bytes(contents);os.utime(s.held,ns=(old.st_atime_ns,old.st_mtime_ns))
                else:
                    try:Path(str(s.held)+":synthetic_r11_ads").write_bytes(b"fixture stream")
                    except OSError:self.skipTest("fixture volume does not support ADS")
                self.hold(s)
                self.assertEqual(s.finalize()["state"],"HOLD")
                self.assertFalse(s.source.exists());self.assertTrue(s.held.exists())

    def test_change_time_only_on_stable_side_holds(self):
        import stable_file_identity as identity
        s=self.supervisor();s.prepare_quarantine()
        expected=identity.path_snapshot(s.source,s.source.lstat())
        old=s.source.stat()
        os.utime(s.source,ns=(old.st_atime_ns-1234000000,old.st_mtime_ns))
        current=identity.path_snapshot(s.source,s.source.lstat())
        if current==expected:self.skipTest("fixture volume did not update ChangeTime")
        self.assertEqual(current[:4],expected[:4])
        self.assertEqual(current[5:],expected[5:])
        self.hold(s)
        self.assertEqual(s.run_move()["state"],"HOLD")
        self.assertTrue(s.source.exists());self.assertFalse(s.held.exists())

    def test_external_quarantine_after_before_receipt_cannot_finalize(self):
        s=self.supervisor();s.prepare_quarantine()
        result=s.run_move("before")
        self.assertEqual(result["checkpoint"],"before_native_rename")
        # A caller can edit a public display result but not the internal receipt.
        result.update(state="held_verified",checkpoint="after_native_rename",owned_worker_exit=-15)
        before=sha(s.source)
        s.source.rename(s.held) # external action on test-owned synthetic file
        self.hold(s)
        self.assertEqual(s.finalize()["state"],"HOLD")
        self.assertEqual(len(s.journal),1)
        self.assertEqual(sha(s.held),before)
        with self.assertRaises(r.RecoveryHeld):s.prepare_restore()

    def test_external_restore_after_before_receipt_cannot_finalize(self):
        s=self.supervisor();s.prepare_quarantine();s.run_move()
        self.assertEqual(s.finalize()["phase"],"q_complete")
        s.prepare_restore();result=s.run_move("before")
        self.assertEqual(result["checkpoint"],"before_native_rename")
        before=sha(s.held)
        s.held.rename(s.source) # external action, not owned worker
        self.hold(s)
        self.assertEqual(s.finalize()["state"],"HOLD")
        self.assertEqual(s.run_move()["state"],"HOLD")
        self.assertEqual(len(s.journal),3)
        self.assertEqual(sha(s.source),before)

    def test_after_receipt_contradiction_never_finalize(self):
        s=self.supervisor();s.prepare_quarantine();result=s.run_move("after")
        self.assertEqual(result["checkpoint"],"after_native_rename")
        before=sha(s.held)
        s.held.rename(s.source) # external reversal after verified checkpoint
        self.hold(s)
        self.assertEqual(s.finalize()["state"],"HOLD")
        self.assertEqual(len(s.journal),1)
        self.assertEqual(sha(s.source),before)

    def test_restore_after_receipt_contradiction_never_finalize(self):
        s=self.supervisor();s.prepare_quarantine();s.run_move()
        self.assertEqual(s.finalize()["phase"],"q_complete")
        s.prepare_restore();result=s.run_move("after")
        self.assertEqual(result["checkpoint"],"after_native_rename")
        before=sha(s.source)
        s.source.rename(s.held) # external reversal after owned restore
        self.hold(s)
        self.assertEqual(s.finalize()["state"],"HOLD")
        self.assertEqual(len(s.journal),3)
        self.assertEqual(sha(s.held),before)

    def test_failed_worker_receipt_cannot_be_inferred_from_placement(self):
        s=self.supervisor();s.prepare_quarantine()
        with mock.patch.object(r,"_run_child",return_value={"state":"HOLD","reason":"worker_lost"}):
            self.assertEqual(s.run_move()["state"],"HOLD")
        s.source.rename(s.held)
        self.hold(s)
        self.assertEqual(s.finalize()["state"],"HOLD")
        self.assertEqual(len(s.journal),1)

    def test_public_entrypoint_no_import_or_path(self):
        with self.assertRaises(TypeError):r.RecoverySupervisor(self.temp.name)
        for args in (["--root",self.temp.name],["--plan","x"],["--apply"]):
            proc=subprocess.run([sys.executable,"-B","-X","utf8","agent_cleaner.py","recovery-lab",*args],
                capture_output=True,timeout=10)
            self.assertNotEqual(proc.returncode,0)
        out=r.exercise(do_move=False)
        self.assertTrue(out["dry_run"]);self.assertEqual(out["journal"],[])
        self.assertFalse(out["real_execution_allowed"])
