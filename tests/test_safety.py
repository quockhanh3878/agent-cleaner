"""Independent black-box/synthetic QA only; never scans actual app homes.

Fixtures are retained under tempfile.mkdtemp() rather than deleted. No operation
calls cleanup/delete or git network. Windows reparse and GUI remain manual.
"""
from __future__ import annotations

from contextlib import contextmanager
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import csv
import hashlib
import json
import os
from pathlib import Path
import subprocess
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

import exporter
import retention
import scanner

PROJECT = Path(__file__).resolve().parent.parent
NOW = datetime(2026, 12, 25, 17, 0, tzinfo=timezone.utc)


def new_fixture() -> Path:
    return Path(tempfile.mkdtemp(prefix="agent-cleaner-independent-fixture-"))


def write_fixture(base: Path, rel: str, raw: bytes = b"SYNTHETIC ONLY") -> Path:
    p = base / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(raw)
    return p


def snapshots(root: Path) -> dict[str, str]:
    output = {}
    for parent, dirs, files in os.walk(root, followlinks=False):
        for name in files:
            p = Path(parent) / name
            rel = str(p.relative_to(root))
            output[rel] = ("link:" + os.readlink(p) if p.is_symlink()
                           else hashlib.sha256(p.read_bytes()).hexdigest())
    return output


def session(item: str, app: str = "codex", parent=None, days=90, state="inactive",
            observed=NOW, **changes) -> dict:
    r = dict(app=app, id=item, parent_id=parent,
             last_activity=(NOW - timedelta(days=days)).isoformat(),
             observed_at=observed.isoformat(), state=state,
             pinned=False, pending=False, open_pr=False, dirty=False, remote=False,
             sync=False, unknown=False)
    r.update(changes)
    return r


class ScanSafety(unittest.TestCase):
    def setUp(self):
        self.base = new_fixture()
        self.root = self.base / "app-root"
        self.root.mkdir()

    def by_path(self, data):
        return {r["relative_path"].replace("\\", "/"): r for r in data["records"]}

    def cli(self, *args):
        cmd = [sys.executable, "-B", str(PROJECT / "agent_cleaner.py"), *map(str, args)]
        return subprocess.run(cmd, cwd=PROJECT, capture_output=True, text=True,
                              encoding="utf-8", timeout=30, check=False)

    def test_metadata_only_no_open_ordinary_and_unknown(self):
        write_fixture(self.root, "logs/readable.log", b"LOG PRIVATE FIXTURE")
        write_fixture(self.root, "unknown-dir/DO_NOT_ENUMERATE.txt", b"UNKNOWN")
        with patch("builtins.open", side_effect=AssertionError("file contents read")), \
             patch.object(Path, "open", side_effect=AssertionError("path contents read")):
            data = scanner.scan_root("codex", self.root)
        rows = self.by_path(data)
        self.assertEqual(rows["logs/readable.log"]["status"], "review")
        self.assertEqual(rows["unknown-dir"]["status"], "protected")
        self.assertNotIn("unknown-dir/DO_NOT_ENUMERATE.txt", rows)
        self.assertNotIn("LOG PRIVATE FIXTURE", json.dumps(data))
        self.assertEqual(data["space_freed_bytes"], 0)

    def test_symlinks_never_follow_and_loop_bounded(self):
        outside = self.base / "outside"
        write_fixture(outside, "OUTSIDE_MARKER.txt", b"OUTSIDE_PRIVATE")
        log = self.root / "logs"
        log.mkdir()
        (log / "escape_dir").symlink_to(outside, target_is_directory=True)
        (log / "escape_file").symlink_to(outside / "OUTSIDE_MARKER.txt")
        (log / "dangling").symlink_to(outside / "missing")
        (log / "loop").symlink_to(log, target_is_directory=True)
        data = scanner.scan_root("codex", self.root)
        rows = self.by_path(data)
        for link in ("escape_dir", "escape_file", "dangling", "loop"):
            row = rows[f"logs/{link}"]
            self.assertEqual(row["kind"], "link")
            self.assertEqual(row["status"], "protected")
            self.assertIsNone(row["size_bytes"])
        self.assertNotIn("OUTSIDE_MARKER", json.dumps(data))
        self.assertNotIn("OUTSIDE_PRIVATE", json.dumps(data))
        self.assertEqual(data["known_unique_logical_bytes"], 0)
        self.assertEqual((outside / "OUTSIDE_MARKER.txt").read_bytes(), b"OUTSIDE_PRIVATE")
        self.assertFalse(data["truncated"])

    def test_link_root_and_link_ancestor_are_refused(self):
        write_fixture(self.root, "child/logs/readable.log")
        alias = self.base / "alias"
        alias.symlink_to(self.root, target_is_directory=True)
        for candidate in (alias, alias / "child"):
            with self.subTest(candidate=candidate):
                with self.assertRaises(scanner.ScanError):
                    scanner.validate_path(candidate)

    def test_broad_synthetic_home_parent_denied_before_traversal(self):
        fake_home = self.root / "simulated-user"
        fake_home.mkdir()
        with patch.object(Path, "home", return_value=fake_home):
            for candidate in (fake_home, self.root):
                with self.subTest(candidate=candidate):
                    with self.assertRaises(scanner.ScanError):
                        scanner.validate_path(candidate)

    def test_hardlink_shared_bytes_count_once_and_protected(self):
        a = write_fixture(self.root, "logs/a.log", b"12345678")
        b = self.root / "logs/b.log"
        os.link(a, b)
        data = scanner.scan_root("codex", self.root)
        self.assertEqual(data["logical_bytes"], 16)
        self.assertEqual(data["known_unique_logical_bytes"], 8)
        self.assertEqual(data["review_logical_bytes"], 0)
        self.assertEqual(data["space_freed_bytes"], 0)
        self.assertTrue(all(r["status"] == "protected" for r in data["records"]))

    def test_nested_golden_and_sensitive_subtrees_never_review(self):
        write_fixture(self.root, "test-results/__snapshots__/golden.png")
        write_fixture(self.root, "test-results/fixtures/staging.json")
        data = scanner.scan_root("test", self.root)
        targets = [r for r in data["records"]
                   if any(x in r["relative_path"] for x in ("__snapshots__", "fixtures"))]
        self.assertTrue(targets, "expected protected subtree marker or item")
        self.assertTrue(all(r["status"] != "review" for r in targets), targets)
        other = self.base / "codex-root"
        write_fixture(other, "logs/sessions/PRIVATE_CHAT_NAME.json")
        write_fixture(other, "logs/auth.json")
        data = scanner.scan_root("codex", other)
        targets = [r for r in data["records"]
                   if any(x in r["relative_path"] for x in ("sessions", "auth.json"))]
        self.assertTrue(targets, "expected protected subtree marker or item")
        self.assertTrue(all(r["status"] != "review" for r in targets), targets)

    def test_scan_error_and_max_entries_mark_partial(self):
        write_fixture(self.root, "logs/1.log")
        write_fixture(self.root, "logs/2.log")
        write_fixture(self.root, "logs/3.log")
        cap = scanner.scan_root("codex", self.root, max_entries=2)
        self.assertTrue(cap["truncated"])
        self.assertLessEqual(cap["entries_seen"], 2)
        original = os.scandir
        denied = self.root / "logs"
        injected = []

        def simulated_denied(path):
            # Compare identity of existing synthetic directories, not their
            # spelling: the scanner may expand a real Windows 8.3 TEMP alias.
            if os.path.samefile(path, denied):
                injected.append(Path(path))
                raise PermissionError("synthetic")
            return original(path)

        with patch.object(scanner.os, "scandir", side_effect=simulated_denied):
            data = scanner.scan_root("codex", self.root)
        self.assertEqual(len(injected), 1, "fixture denial must actually be injected")
        self.assertTrue(os.path.samefile(injected[0], denied))
        self.assertTrue(data["issues"])
        self.assertIn("logs: PermissionError", data["issues"])
        self.assertTrue(all(r["status"] != "review" for r in data["records"]))

    def test_protected_subtree_names_not_enumerated_and_subroot_denied(self):
        target = write_fixture(self.root, "sessions/internal-title-PRIVATE.json")
        deep = self.root / "sessions" / "nested"
        deep.mkdir()
        write_fixture(deep, "logs/hidden.log")
        data = scanner.scan_root("codex", self.root)
        self.assertNotIn("internal-title-PRIVATE", json.dumps(data))
        self.assertNotIn("hidden.log", json.dumps(data))
        for protected in (target.parent, deep):
            with self.subTest(protected=protected):
                with self.assertRaises(scanner.ScanError):
                    scanner.scan_root("codex", protected)

    def test_depth_bound_reports_truncated_never_deep_child(self):
        tail = self.root / "logs"
        for n in range(72):
            tail = tail / ("d%02d" % n)
        write_fixture(tail, "DEEP_SENTINEL.txt")
        data = scanner.scan_root("codex", self.root, max_entries=500)
        self.assertTrue(data["truncated"])
        self.assertNotIn("DEEP_SENTINEL", json.dumps(data))
        self.assertLessEqual(data["entries_seen"], 72)

    def test_cli_scan_real_entry_point_no_fixture_changes(self):
        write_fixture(self.root, "logs/readable.log", b"CLI fixture")
        write_fixture(self.root, "sessions/private.json", b"not a real conversation")
        before = snapshots(self.root)
        result = self.cli("scan", "--app", "codex", "--root", self.root)
        self.assertEqual(result.returncode, 0, result.stderr)
        output = json.loads(result.stdout)
        self.assertEqual(output["space_freed_bytes"], 0)
        self.assertEqual(snapshots(self.root), before)
        self.assertNotIn("not a real conversation", result.stdout)

    def test_retention_metadata_refuses_known_private_place_before_open(self):
        from agent_cleaner import _input_metadata
        candidates = [
            write_fixture(self.root, "auth.json"),
            write_fixture(self.root, "sessions/session-metadata.json"),
            write_fixture(self.root, ".codex/session-metadata.json"),
            write_fixture(self.root, "projects/customer/session-metadata.json"),
        ]
        for candidate in candidates:
            with self.subTest(candidate=candidate):
                with patch.object(Path, "open", side_effect=AssertionError("private file opened")):
                    with self.assertRaises(scanner.ScanError):
                        _input_metadata(candidate)

    def test_cli_default_retention_disabled(self):
        meta = self.base / "metadata.json"
        fixture = session("old-1", observed=datetime.now(timezone.utc),
                          last_activity=(datetime.now(timezone.utc)-timedelta(days=120)).isoformat())
        meta.write_text(json.dumps([fixture]), encoding="utf-8")
        result = self.cli("retention", "--metadata", meta)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)[0]["decision"], "disabled")


class ExportSafety(unittest.TestCase):
    def setUp(self):
        self.base = new_fixture()

    def test_existing_report_and_destination_symlink_not_overwritten(self):
        a = write_fixture(self.base, "existing.json", b"ORIGINAL")
        alias = self.base / "alias.json"
        alias.symlink_to(a)
        for path in (a, alias):
            with self.subTest(path=path):
                with self.assertRaises((OSError, scanner.ScanError)):
                    exporter.write_report({"records": []}, path)
        self.assertEqual(a.read_bytes(), b"ORIGINAL")

    def test_parent_symlink_refused_and_no_outside_write(self):
        directory = self.base / "outside"
        directory.mkdir()
        alias = self.base / "alias"
        alias.symlink_to(directory, target_is_directory=True)
        with self.assertRaises((OSError, scanner.ScanError)):
            exporter.write_report({"records": []}, alias / "report.json")
        self.assertFalse((directory / "report.json").exists())

    def test_csv_formula_prefixes_are_neutralized(self):
        out = self.base / "report.csv"
        values = ["=1+1", "+1", "-3", "@SUM(1,1)", "\t=1", "\r=1", "safe"]
        exporter.write_report([{"path": value} for value in values], out)
        with out.open(encoding="utf-8-sig", newline="") as stream:
            rows = list(csv.DictReader(stream))
        for row, expected in zip(rows, values):
            wanted = expected if expected == "safe" else "'" + expected
            self.assertEqual(row["path"], wanted)

    def test_scan_csv_partial_clearly_labelled(self):
        root = self.base / "app-root"
        write_fixture(root, "logs/1.log")
        write_fixture(root, "logs/2.log")
        partial = scanner.scan_root("codex", root, max_entries=2)
        self.assertTrue(partial["truncated"])
        out = self.base / "partial.csv"
        try:
            exporter.write_report(partial, out)
        except scanner.ScanError:
            self.assertFalse(out.exists(), "refusal must occur before output")
        else:
            content = out.read_text(encoding="utf-8-sig").casefold()
            self.assertTrue(any(word in content for word in ("truncated", "partial", "incomplete")),
                            "CSV hides partial scan status")


class RetentionSafety(unittest.TestCase):
    def decisions(self, rows, days=30, now=NOW):
        before = deepcopy(rows)
        result = retention.evaluate(rows, days=days, now=now)
        self.assertEqual(rows, before, "input mutated")
        self.assertEqual(len(result), len(rows))
        self.assertTrue(all(v["space_freed_bytes"] == 0 for v in result))
        return [v["decision"] for v in result]

    def test_disabled_default_and_invalid_thresholds_fail_closed(self):
        rows = [session("old")]
        self.assertEqual(retention.evaluate(rows)[0]["decision"], "disabled")
        for days in (True, "30", -1, 29, 60.0, None):
            with self.subTest(days=days):
                self.assertEqual(self.decisions(rows, days=days), ["protected"])
        self.assertEqual(self.decisions(rows, now=NOW.replace(tzinfo=None)), ["protected"])

    def test_boundary_observation_and_activity(self):
        self.assertEqual(self.decisions([session("exact-cutoff", days=30)]), ["candidate"])
        observed = NOW - timedelta(hours=24, microseconds=1)
        self.assertEqual(self.decisions([session("stale-observation", observed=observed)]), ["protected"])
        future = NOW + timedelta(seconds=1)
        self.assertEqual(self.decisions([session("future", observed=future)]), ["protected"])
        self.assertEqual(self.decisions([session("invalid-zone", last_activity="2026-01-01T00:00:00-00:00")]), ["protected"])

    def test_young_and_archived_member_protect_whole_lineage(self):
        rows = [session("p"), session("c1", parent="p"),
                session("c2", days=3, parent="p"), session("unrelated")]
        self.assertEqual(self.decisions(rows), ["protected", "protected", "protected", "candidate"])
        rows[2] = session("c2", state="archived", parent="p")
        result = self.decisions(rows)
        self.assertNotIn("candidate", result[:3])
        self.assertEqual(result[3], "candidate")

    def test_orphan_same_app_protected_other_app_independent(self):
        rows = [session("orphan", parent="missing"), session("same-app"),
                session("missing", app="claude")]
        self.assertEqual(self.decisions(rows), ["protected", "protected", "candidate"])

    def test_cycle_and_duplicate_no_candidate(self):
        rows = [session("a", parent="b"), session("b", parent="a"), session("unrelated")]
        self.assertEqual(self.decisions(rows), ["protected"] * 3)
        duplicates = [session("same"), session("same"), session("same", app="claude")]
        self.assertEqual(self.decisions(duplicates), ["protected", "protected", "candidate"])

    def test_invalid_identity_and_extra_values_stay_safe(self):
        rows = [session("private"), session("bad", app="not an opaque app"), session("other", app="claude")]
        self.assertEqual(self.decisions(rows), ["protected"] * 3)
        extra = session("extra", unexpected="FAKE_SECRET_NOT_OUTPUT")
        result = retention.evaluate([extra], 30, NOW)
        self.assertEqual(result[0]["decision"], "protected")
        self.assertNotIn("FAKE_SECRET_NOT_OUTPUT", json.dumps(result))
        invalid_bool = session("bool", pinned="false")
        self.assertEqual(self.decisions([invalid_bool]), ["protected"])


@unittest.skipUnless(shutil.which("git"), "installed Git required for synthetic Git QA")
class GitSafety(unittest.TestCase):
    def setUp(self):
        import git_advisor
        self.advisor = git_advisor
        self.base = new_fixture()
        self.repo = self.base / "repo"
        self.repo.mkdir()
        self.git_bin = shutil.which("git")
        self.git_env = {"PATH": os.environ.get("PATH", os.defpath),
                        "HOME": str(self.base), "GIT_CONFIG_NOSYSTEM": "1",
                        "GIT_CONFIG_GLOBAL": os.devnull,
                        "GIT_CONFIG_SYSTEM": os.devnull, "GIT_TERMINAL_PROMPT": "0",
                        "LC_ALL": "C", "GIT_ALLOW_PROTOCOL": ""}
        # Only explicit synthetic Git fixture; no network and no user config.
        self.git("init", "--template=", "-q")
        write_fixture(self.repo, "tracked.txt", b"original")
        write_fixture(self.repo, ".gitignore", b"*.ignored\n")
        self.git("add", "tracked.txt", ".gitignore")
        self.git("-c", "user.name=Synthetic QA", "-c", "user.email=qa@example.invalid",
                 "-c", "commit.gpgSign=false", "commit", "-qm", "synthetic fixture")

    def git(self, *args):
        result = subprocess.run([self.git_bin, "-C", str(self.repo), *map(str, args)],
                                env=self.git_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                timeout=20, check=False)
        self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8", "replace"))
        return result.stdout

    def test_dirty_untracked_ignored_and_no_upstream_through_cli(self):
        write_fixture(self.repo, "tracked.txt", b"changed")
        self.git("add", "tracked.txt")
        write_fixture(self.repo, "untracked.txt")
        write_fixture(self.repo, "private.ignored")
        before = snapshots(self.repo)
        result = subprocess.run([sys.executable, "-B", str(PROJECT / "agent_cleaner.py"),
                                 "worktrees", "--repo", str(self.repo)],
                                cwd=PROJECT, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                timeout=30, check=False, text=True, encoding="utf-8")
        self.assertEqual(result.returncode, 0, result.stderr)
        row = json.loads(result.stdout)[0]
        for key in ("dirty", "staged", "untracked", "ignored"):
            self.assertIs(row[key], True, (key, row))
        self.assertFalse(row["safe_to_delete"])
        self.assertEqual(row["outgoing_state"], "unknown")
        self.assertEqual(snapshots(self.repo), before)

    def test_execution_related_config_declined_without_status_or_marker(self):
        marker = self.base / "UNEXPECTED_EXECUTION"
        script = write_fixture(self.base, "synthetic-monitor.sh",
                               ('#!/bin/sh\nprintf "unexpected" > "' + str(marker) + '"\n').encode())
        if os.name != "nt":
            script.chmod(0o700)
        self.git("config", "core.fsmonitor", str(script))
        before = snapshots(self.repo)
        rows = self.advisor.inspect_repo(self.repo)
        self.assertTrue(rows)
        self.assertFalse(marker.exists(), "synthetic monitor config executed")
        self.assertFalse(rows[0]["safe_to_delete"])
        self.assertIsNone(rows[0]["dirty"])
        self.assertEqual(snapshots(self.repo), before)

    def test_external_linked_worktree_metadata_only(self):
        external = self.base / "external-linked"
        self.git("worktree", "add", "--detach", "--quiet", external)
        self.git("worktree", "lock", external)
        write_fixture(external, "outside-untracked.txt")
        before = snapshots(self.repo)
        rows = self.advisor.inspect_repo(self.repo)
        links = [r for r in rows if r["is_main"] is False]
        self.assertEqual(len(links), 1, rows)
        ext = links[0]
        self.assertTrue(os.path.samefile(ext["path"], external), ext)
        self.assertIs(ext["locked"], True)
        self.assertIs(ext["detached"], True)
        self.assertIsNone(ext["dirty"], "must not claim external worktree status")
        self.assertIsNone(ext["prunable"])
        self.assertFalse(ext["safe_to_delete"])
        self.assertEqual(snapshots(self.repo), before)
        # Do not follow a directly selected linked .git pointer outside selected root.
        direct = self.advisor.inspect_repo(external)
        self.assertIsNone(direct[0]["dirty"])
        self.assertFalse(direct[0]["safe_to_delete"])

    def test_symlink_tree_entry_status_remains_unknown(self):
        outside = write_fixture(self.base, "outside/sentinel.txt")
        alias = self.repo / "unsafe-link"
        try:
            alias.symlink_to(outside)
        except OSError as exc:
            self.skipTest(f"native symlink privilege unavailable: {type(exc).__name__}")
        rows = self.advisor.inspect_repo(self.repo)
        self.assertIsNone(rows[0]["dirty"], rows)
        self.assertFalse(rows[0]["safe_to_delete"])


if __name__ == "__main__":
    unittest.main()
