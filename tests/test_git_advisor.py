"""Synthetic-only fixtures for the read-only Git advisor."""
from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import git_advisor as advisor


@unittest.skipUnless(shutil.which('git'), 'Git is not installed')
class GitAdvisorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='agent-cleaner-git-fixture-')
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.repo = self.base / 'repository'
        self.repo.mkdir()
        self.git('init', '-b', 'main')
        self.git('config', 'user.email', 'fixture@example.invalid')
        self.git('config', 'user.name', 'Synthetic Fixture')
        self.git('config', 'commit.gpgSign', 'false')
        (self.repo / 'tracked.txt').write_text('initial\n')
        (self.repo / '.gitignore').write_text('ignored.dat\n')
        self.git('add', 'tracked.txt', '.gitignore')
        self.git('commit', '-m', 'fixture')

    def git(self, *args, cwd=None):
        env = {k: v for k, v in os.environ.items() if not k.startswith('GIT_')}
        env.update(GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull,
                   GIT_TERMINAL_PROMPT='0', GIT_CONFIG_COUNT='0')
        return subprocess.run(['git', '-c', 'core.hooksPath=' + os.devnull,
                               '-c', 'commit.gpgSign=false', *args],
                              cwd=cwd or self.repo, env=env, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              check=True, timeout=10).stdout.decode().strip()

    def snapshot(self, root):
        # Hash only our synthetic fixture; compare bytes, not filesystem atime.
        return {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
                for p in root.rglob('*') if p.is_file() and not p.is_symlink()}

    def one(self, root=None):
        rows = advisor.inspect_repo(root or self.repo)
        self.assertEqual(len(rows), 1, rows)
        self.assertIs(rows[0]['safe_to_delete'], False)
        self.assertEqual(rows[0]['idle_state'], 'unknown')
        return rows[0]

    def test_clean_and_contents_unchanged(self):
        before = self.snapshot(self.repo)
        row = self.one()
        self.assertEqual(row['status'], 'observed', row)
        self.assertTrue(row['is_main'])
        self.assertFalse(row['is_bare'])
        self.assertEqual(row['branch'], 'refs/heads/main')
        self.assertRegex(row['head'], r'^[0-9a-f]{40}$')
        self.assertIs(row['dirty'], False, row)
        self.assertIs(row['staged'], False)
        self.assertIs(row['untracked'], False)
        self.assertIs(row['ignored'], False)
        self.assertIs(row['submodules'], False)
        self.assertIsNone(row['outgoing'])
        self.assertEqual(before, self.snapshot(self.repo))

    def test_staged_unstaged_untracked_ignored(self):
        (self.repo / 'tracked.txt').write_text('staged\n')
        self.git('add', 'tracked.txt')
        (self.repo / 'tracked.txt').write_text('unstaged\n')
        (self.repo / 'new.txt').write_text('not tracked\n')
        (self.repo / 'ignored.dat').write_text('ignored\n')
        before = self.snapshot(self.repo)
        row = self.one()
        for key in ('dirty', 'staged', 'untracked', 'ignored'):
            self.assertIs(row[key], True, (key, row))
        self.assertEqual(before, self.snapshot(self.repo))

    def test_ignored_only_is_not_dirty(self):
        (self.repo / 'ignored.dat').write_text('ignored\n')
        row = self.one()
        self.assertTrue(row['ignored'])
        self.assertFalse(row['dirty'])

    def test_outgoing_uses_existing_local_upstream(self):
        self.git('branch', 'upstream-fixture')
        self.git('branch', '--set-upstream-to=upstream-fixture', 'main')
        (self.repo / 'tracked.txt').write_text('new commit\n')
        self.git('commit', '-am', 'local change')
        row = self.one()
        self.assertEqual(row['outgoing'], 1, row)
        self.assertEqual(row['outgoing_state'], 'known')
        self.assertFalse(row['dirty'])
        self.assertTrue(any('remote not fetched' in n for n in row['notes']))

    def test_external_linked_metadata_only_locked_and_detached(self):
        linked = self.base / 'linked external'
        self.git('worktree', 'add', '--detach', str(linked))
        self.git('worktree', 'lock', str(linked))
        (linked / 'dirty.txt').write_text('external fixture not inspected')
        before = self.snapshot(self.repo)
        rows = advisor.inspect_repo(self.repo)
        self.assertEqual(len(rows), 2, rows)
        self.assertTrue(rows[0]['is_main'])
        item = rows[1]
        self.assertTrue(os.path.samefile(item['path'], linked), item)
        self.assertTrue(item['locked'])
        self.assertTrue(item['detached'])
        self.assertIsNone(item['prunable'])
        self.assertIsNone(item['dirty'])
        self.assertIs(item['safe_to_delete'], False)
        self.assertEqual(before, self.snapshot(self.repo))
        self.assertEqual(self.one(linked)['status'], 'unknown')

    def test_internal_linked_uses_porcelain_and_marks_nested_status_unknown(self):
        linked = self.repo / 'inner-worktree'
        self.git('worktree', 'add', '-b', 'other-fixture', str(linked))
        rows = advisor.inspect_repo(self.repo)
        self.assertEqual(len(rows), 2, rows)
        self.assertTrue(os.path.samefile(rows[1]['path'], linked), rows)
        self.assertEqual(rows[1]['branch'], 'refs/heads/other-fixture')
        self.assertFalse(rows[1]['prunable'])
        self.assertIsNone(rows[0]['dirty'])  # no nested Git directory traversal
        self.assertIsNone(rows[1]['dirty'])
        self.assertTrue(all(not item['safe_to_delete'] for item in rows))

    def test_bare_and_unborn_repo(self):
        bare = self.base / 'bare'
        self.git('init', '--bare', str(bare))
        row = self.one(bare)
        self.assertTrue(row['is_bare'], row)
        self.assertIsNone(row['dirty'])
        unborn = self.base / 'unborn'
        self.git('init', '-b', 'main', str(unborn))
        row = self.one(unborn)
        self.assertIsNone(row['head'], row)
        self.assertFalse(row['dirty'], row)
        self.assertIsNone(row['outgoing'])

    def test_submodule_presence_from_parent_index_without_traversal(self):
        commit = self.git('rev-parse', 'HEAD')
        self.git('update-index', '--add', '--cacheinfo', f'160000,{commit},fixture-submodule')
        row = self.one()
        self.assertIs(row['submodules'], True, row)
        self.assertIsNone(row['submodule_dirty'])

    def test_risky_filter_and_include_declined_without_execution(self):
        signal = self.base / 'should-not-exist'
        self.git('config', 'filter.fixture.clean', f'echo unsafe > {signal}')
        (self.repo / '.gitattributes').write_text('tracked.txt filter=fixture\n')
        (self.repo / 'tracked.txt').write_text('new content\n')
        row = self.one()
        self.assertEqual(row['status'], 'unknown', row)
        self.assertFalse(signal.exists())
        self.git('config', '--remove-section', 'filter.fixture')
        self.git('config', 'include.path', str(self.base / 'outside-config'))
        row = self.one()
        self.assertEqual(row['status'], 'unknown', row)
        self.assertIsNone(row['dirty'])

    def test_environment_git_dir_and_exec_config_ignored(self):
        with mock.patch.dict(os.environ, {'GIT_DIR': str(self.base / 'outside'),
                                          'GIT_WORK_TREE': str(self.base),
                                          'GIT_CONFIG_COUNT':'1',
                                          'GIT_CONFIG_KEY_0':'include.path',
                                          'GIT_CONFIG_VALUE_0':str(self.base / 'outside-config')}):
            row = self.one()
        self.assertEqual(row['status'], 'observed', row)
        self.assertIs(row['dirty'], False)

    def test_remote_and_symlink_paths_declined(self):
        row = self.one(Path('//not-a-real-server/share'))
        self.assertEqual(row['status'], 'unknown')
        try:
            symlink = self.base / 'link'
            symlink.symlink_to(self.repo, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest('symlink unavailable')
        self.assertEqual(self.one(symlink)['status'], 'unknown')
        outside = self.base / 'outside'
        outside.mkdir()
        (self.repo / 'nested-link').symlink_to(outside, target_is_directory=True)
        row = self.one()
        self.assertIsNone(row['dirty'])
        self.assertFalse(row['safe_to_delete'])

    def test_bounded_command_failure_does_not_claim_clean(self):
        with mock.patch.object(advisor, '_MAX_OUTPUT', 1):
            row = self.one()
        self.assertEqual(row['status'], 'unknown')
        self.assertIsNone(row['dirty'])
        self.assertFalse(row['safe_to_delete'])

    def test_missing_internal_worktree_prunable_without_external_traversal(self):
        linked = self.repo / 'missing-worktree'
        self.git('worktree', 'add', '-b', 'missing-fixture', str(linked))
        linked.rename(self.base / 'moved-fixture')
        rows = advisor.inspect_repo(self.repo)
        self.assertEqual(len(rows), 2, rows)
        observed = Path(rows[1]['path'])
        self.assertEqual(observed.name, linked.name)
        self.assertTrue(os.path.samefile(observed.parent, linked.parent), rows)
        self.assertIs(rows[1]['prunable'], True, rows)
        self.assertIs(rows[1]['safe_to_delete'], False)

    def test_altered_internal_gitfile_never_used_as_git_target(self):
        linked = self.repo / 'inner-worktree'
        self.git('worktree', 'add', '-b', 'unsafe-fixture', str(linked))
        # Git for Windows marks the synthetic .git link file hidden; opening
        # in 'w' uses CREATE_ALWAYS and fails. OPEN_EXISTING via r+ preserves
        # its attributes while replacing fixture contents.
        with (linked / '.git').open('r+', encoding='utf-8') as handle:
            handle.seek(0)
            handle.write('gitdir: ' + str(self.base / 'outside-admin') + '\n')
            handle.truncate()
        rows = advisor.inspect_repo(self.repo)
        self.assertEqual(len(rows), 2, rows)
        self.assertIsNone(rows[1]['prunable'])
        self.assertEqual(rows[1]['status'], 'unknown')
        self.assertIsNone(rows[0]['dirty'])


    def test_external_target_never_stat_or_porcelain(self):
        linked = self.base / 'outside-worktree'
        self.git('worktree', 'add', '--detach', str(linked))
        # The fixture's actual pointer spelling is known independently.
        pointer = next((self.repo / '.git' / 'worktrees').glob('*/gitdir'))
        raw = Path(pointer.read_text(encoding='utf-8').rstrip('\r\n')).parent
        spellings = {linked, raw}
        before = self.snapshot(self.repo)
        old_stat = Path.lstat
        old_run = advisor._run
        def stat_guard(path):
            for spelling in spellings:
                if path == spelling or spelling in path.parents:
                    raise AssertionError('external target touched')
            return old_stat(path)
        def run_guard(git, root, env, args):
            if 'worktree' in args and 'list' in args:
                raise AssertionError('external target passed to porcelain')
            return old_run(git, root, env, args)
        with mock.patch.object(Path, 'lstat', stat_guard), mock.patch.object(advisor, '_run', run_guard):
            rows = advisor.inspect_repo(self.repo)
        self.assertEqual(len(rows), 2, rows)
        self.assertIsNone(rows[1]['dirty'], rows)
        self.assertIsNone(rows[1]['prunable'], rows)
        self.assertFalse(rows[1]['safe_to_delete'])
        self.assertEqual(before, self.snapshot(self.repo))

    @unittest.skipUnless(os.name == 'nt', 'Windows DOS name identity regression')
    def test_dos_alias_internal_marker_checked_then_fail_closed(self):
        import ctypes
        from ctypes import wintypes
        fn = ctypes.WinDLL('kernel32', use_last_error=True).GetShortPathNameW
        fn.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
        fn.restype = wintypes.DWORD
        # Test fixture only; os.path.realpath is independent of the candidate.
        long = Path(os.path.realpath(self.repo, strict=True))
        buf = ctypes.create_unicode_buffer(32768)
        n = fn(str(long), buf, len(buf))
        if not 0 < n < len(buf):
            self.skipTest('DOS path aliases unavailable on this fixture volume')
        alias = Path(buf.value)
        if alias == long:
            self.skipTest('Fixture did not receive an 8.3 alias')
        self.assertTrue(os.path.samefile(alias, long))
        linked = long / 'inside-worktree'
        self.git('worktree', 'add', '-b', 'alias-fixture', str(linked))
        before = self.snapshot(self.repo)
        rows = advisor.inspect_repo(alias)
        self.assertEqual(len(rows), 2, rows)
        self.assertFalse(rows[1]['prunable'], rows)
        self.assertTrue(os.path.samefile(rows[1]['path'], linked), rows)
        self.assertFalse(rows[1]['safe_to_delete'])
        self.assertEqual(before, self.snapshot(self.repo))
        with (linked / '.git').open('r+', encoding='utf-8') as handle:
            handle.seek(0)
            handle.write('gitdir: ' + str(self.base / 'outside-admin') + '\n')
            handle.truncate()
        before = self.snapshot(self.repo)
        rows = advisor.inspect_repo(alias)
        self.assertEqual(len(rows), 2, rows)
        self.assertEqual(rows[1]['status'], 'unknown', rows)
        self.assertIsNone(rows[1]['prunable'])
        self.assertIsNone(rows[1]['dirty'])
        self.assertFalse(rows[1]['safe_to_delete'])
        self.assertEqual(before, self.snapshot(self.repo))


    def test_internal_relative_gitfile_declined(self):
        linked = self.repo / 'inside-relative'
        self.git('worktree', 'add', '-b', 'relative-fixture', str(linked))
        pointer = next((self.repo / '.git' / 'worktrees').glob('*/gitdir'))
        relative = os.path.relpath(pointer.parent, linked)
        with (linked / '.git').open('r+', encoding='utf-8') as handle:
            handle.seek(0)
            handle.write('gitdir: ' + relative + '\n')
            handle.truncate()
        before = self.snapshot(self.repo)
        rows = advisor.inspect_repo(self.repo)
        self.assertEqual(len(rows), 2, rows)
        self.assertEqual(rows[1]['status'], 'unknown', rows)
        self.assertIsNone(rows[1]['prunable'])
        self.assertFalse(rows[1]['safe_to_delete'])
        self.assertEqual(before, self.snapshot(self.repo))

    @unittest.skipUnless(os.name == 'nt', 'Windows alias classifier only')
    def test_mocked_mixed_alias_requires_verified_root_identity(self):
        # Mock only the name API and prefix validator, not the actual
        # comparison of native st_dev and st_ino between synthetic dirs.
        root = Path(os.path.realpath(self.repo, strict=True))
        fake_short = root.with_name('FAKE~1')
        target = fake_short / 'worktree' / '.git'
        outside = self.base / 'outside'
        outside.mkdir()
        with mock.patch.object(advisor, '_win_name', return_value=fake_short), \
             mock.patch.object(advisor, '_validated_root', return_value=root) as verified:
            self.assertEqual(advisor._scoped_relative(target, root), Path('worktree/.git'))
            verified.assert_called_once_with(fake_short)
            verified.reset_mock()
            self.assertIsNone(advisor._scoped_relative(outside / '.git', root))
            verified.assert_not_called()
        with mock.patch.object(advisor, '_win_name', return_value=fake_short), \
             mock.patch.object(advisor, '_validated_root', return_value=outside):
            with self.assertRaises(advisor._Declined):
                advisor._scoped_relative(target, root)

    def test_relative_root_declined(self):
        self.assertEqual(self.one(Path('relative-fixture'))['status'], 'unknown')

    def test_subdirectory_not_auto_discovered_as_repository(self):
        child = self.repo / 'child'
        child.mkdir()
        row = self.one(child)
        self.assertEqual(row['status'], 'unknown')
        self.assertIsNone(row['dirty'])

    def test_status_rename_original_path_not_misread(self):
        self.assertEqual(advisor._status(b'R  dest\0?? old-source\0!! ignored\0'),
                         (True, True, False, True))


if __name__ == '__main__':
    unittest.main()
