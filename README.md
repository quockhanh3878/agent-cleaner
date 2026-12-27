# Agent Cleaner

**A local, metadata-only audit tool for AI coding-agent workspaces on Windows.**

Agent Cleaner helps identify cache, temporary files, logs, test artifacts, conversation-retention *candidates*, and Git worktree observations without automatically removing anything. Its Vietnamese desktop interface uses the Python standard library and does not require an AI model, network service, or API key.

> **Advisory tool, not an automatic disk cleaner.** Real files are never quarantined or deleted by this application. A review candidate is not proof that a file can safely be removed, and reported logical or allocated bytes are not guaranteed reclaimable space.

## Capabilities

- Explicitly selected directory scans for Codex, Claude Code, OpenCode, VS Code, Cursor, Cline, Roo Code, and test-artifact folders. No automatic scan of entire disks or home directories.
- Metadata-only inventory, bounded work, cancellation, protected/unknown classification, and UTF-8 JSON or CSV report export without overwriting an existing file.
- 30-, 60-, and 90-day conversation-retention previews from separately prepared flat JSON metadata. No conversation database or transcript import. The CLI defaults to disabled retention unless an age threshold is chosen.
- Local Git worktree advisory. Git porcelain reports are not content-integrity checks; active-use, ADS, and unverified state remain conservative. No Git cleanup, branch deletion, or network fetch.
- Native Windows metadata checks for file identity, main-stream allocation, and alternate data streams. No file-content reading in the scan and no real-file lock probe.
- An explicitly confirmed **generated-fixture-only** lab for quarantine/restore and worker interruption recovery. Lab paths cannot be supplied by the user. The lab keeps its sample and journal in the temporary directory and does not permanently delete data. It is not a production recovery service or proof of power-loss durability.

## Quick start

Tested on Windows with Python 3.11 and 3.15. Python includes the required standard-library modules; the desktop UI needs Tkinter. Git must be installed to use the optional Git advisory. No package installation is required for the core or GUI.

Open PowerShell in this repository:

```powershell
py -3 -X utf8 -B agent_cleaner.py --version
py -3 -X utf8 -B agent_cleaner.py demo
py -3 -X utf8 -B agent_cleaner.py gui
```

Alternatively, double-click **Launch-Agent-Cleaner.cmd**.

The bundled demo is synthetic. The real modes require an explicit, appropriate application-data scope. Do not select a whole drive, home directory, protected system directory, or private session store.

### CLI examples (synthetic data only)

```powershell
py -3 -X utf8 -B agent_cleaner.py scan --app codex --root "$PWD\fixtures\codex"
py -3 -X utf8 -B agent_cleaner.py retention --metadata "$PWD\fixtures\session-metadata.json" --days 60
py -3 -X utf8 -B agent_cleaner.py native-audit --app codex --root "$PWD\fixtures\codex" --days 60
py -3 -X utf8 -B agent_cleaner.py fixture-lab
py -3 -X utf8 -B agent_cleaner.py recovery-lab --scenario after-quarantine-rename
```

The last two commands default to preview mode but create disposable synthetic fixtures. Their optional exercise mode performs bounded lab-only operations. The fixed-date conversation example may be held as stale by design. GUI demo mode generates current synthetic metadata instead.

Export requires a new absolute JSON or CSV destination outside the selected scope and protected locations. Reports can contain metadata such as relative filenames, repository paths, or conversation IDs. Treat exports as potentially sensitive; review before sharing. The lab report should be kept as JSON.

## Architecture

| Component | Responsibility |
|---|---|
| `agent_cleaner.py`, `gui.py`, `gui_model.py` | CLI routing, native Tk interface, bounded worker and presentation |
| `scanner.py`, `scope_guard.py` | Explicit scopes, metadata enumeration and conservative classification |
| `stable_file_identity.py`, `guarded_io.py` | Native identity and guarded metadata input |
| `native_audit.py` | Windows main-stream and ADS metadata observation |
| `retention.py`, `git_advisor.py` | Advisory retention and local Git observations |
| `exporter.py` | No-replace report publication |
| `fixture_lab.py`, `recovery_lab.py` | Generated-sample-only transaction and recovery exercises |

## Tests

From the root of the repository:

```powershell
py -3.15 -X utf8 -B -m unittest discover -s tests -v
```

The R14 Windows acceptance baseline recorded **147 passes, 3 environment-dependent skips and zero failures** on each of Python 3.11 and 3.15 (150 tests each; 294 passes total). The three skips concern hosts that do not create 8.3 short-name aliases for the synthetic fixtures. Skips are not equivalent to passes.

The native Tk interface was exercised using synthetic data at 1366 × 768 and its enforced 1000 × 682 minimum. Simulated 125% Tk font scaling increased the minimum to 1000 × 786; this is not an exhaustive physical-display/DPI or accessibility certification. Tests intentionally use temporary or repository-bundled fixtures, not private application histories.

The test plan is in [tests/SAFETY-MATRIX.md](tests/SAFETY-MATRIX.md). Some historical acceptance-matrix text describes the earlier MVP; the R14 fixture-only lab is distinct from real-data operations.

## Limitations

- No automatic cleanup, persistent background service, real quarantine/restore, irreversible deletion, or production worktree modification.
- Logical sizes and main-stream allocation describe different observations. The tool does not promise freed disk space or detect every active-file lock.
- A protected or unknown item should stay untouched. Partial scans, permission limits, aliases, reparse points, or changed identity can cause the tool to decline work rather than widen access.
- Windows 11, every filesystem, every application version, and all display settings have not been independently certified. The Windows-oriented GUI and native checks require a compatible host.
- The project is an experimental local tool; use its reports as input to a human review.

## License

[MIT](LICENSE). See [PROVENANCE.md](PROVENANCE.md) for the local implementation and dependency review.
