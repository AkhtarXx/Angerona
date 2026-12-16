# Windows Support (Wave 1)

Angerona was Linux-first. Wave 1 removed the hard Windows import and
filesystem blockers so the deterministic workspace, evidence, export staging,
and CLI layers can run natively. Full `full-re` still requires a Linux/WSL host
because the Ghidra/IDA parser sandbox and agent sandbox are POSIX-based.

## Agent sandbox on Windows (Wave 4 change)

The Claude/Codex agent CLIs run with permission bypass, so the filesystem
sandbox (bubblewrap) is the containment boundary. **Windows has no bwrap**,
and running a permission-bypass agent with no sandbox is now **fail-closed**:
set `ANGERONA_ALLOW_UNSANDBOXED_AGENT=1` to opt in explicitly on a host
without bwrap. Previously this downgraded silently with only a stderr
warning. `ANGERONA_PINNED_AGENT` is also preflight-validated against the
available agents, and `.cmd`-shim-only CLI installs are refused (the "no
cmd.exe argument parsing" invariant is a security boundary — reinstall the
CLI so its native `.exe` is present).

## What works natively now

- `python -m src.cli --help` under a pipe or redirected stdout (UTF-8
  reconfiguration; no cp1252 `UnicodeEncodeError`).
- `Config.runs_dir`, platform-aware `analyzeHeadless` (`.bat` on Windows), and
  a Ghidra JDK-minimum readiness check (`application.java.min`).
- `RunWorkspace.create`, run metadata, logs, and the observability ledger
  (SQLite + JSONL mirror) with a `msvcrt` lock fallback.
- `SecureArtifactStore` (audit state, context history, evidence blobs) with a
  path-based Windows branch and short temp names to avoid MAX_PATH failures.
- Audit-state snapshots, retry leases, context checkpoints, and child trace
  spools.
- Deterministic export staging and audit-readiness validation (POSIX-style
  manifest paths; Windows-safe fsync).
- `tests/test_agent_output_boundary.py` (24 tests) passes on Windows.
- `reconstruct` fails fast with a clear error when no compatible compiler is
  available instead of spending an hour on an unbuildable run.

## Requirements

- Python 3.11/3.12.
- Ghidra 12.x requires **JDK 21+**. `angerona status` now reports
  `Ghidra requires Java 21+ but JAVA_HOME is Java 17` instead of a false
  "ready".
- Native Windows PE reconstruction needs `i686-w64-mingw32-gcc` (or
  `x86_64-w64-mingw32-gcc` for PE64). The standard MSVC toolchain is not yet
  modeled.
- For `full-re`, Android dynamic analysis, bwrap sandboxing, Unicorn/GDB
  differentials, and IDA/Ghidra parser sandboxes, use WSL2/Linux.

## Known limitations

- `full-re` still exits with a clear "requires Linux" message on native
  Windows; use WSL for the full agent pipeline.
- PE32 behavioral/structural verification is not yet implemented (Unicorn and
  native StructDiff are 64-bit/ELF-oriented). A PE32 reconstruction is a draft
  until an i686 verifier lands.
- Windows symlink creation requires Developer Mode or elevation; tests that
  create symlinks are POSIX-qualified.
- Directory `fsync` is skipped on Windows; file durability relies on the
  filesystem and `os.replace`.

## Verification

```powershell
python -m src.cli --help > $env:TEMP\angerona_help.txt
python -c "from src.config import load_config; c=load_config('ghidra'); print(c.runs_dir, c.analyze_headless, c.ghidra_ready())"
python -m pytest tests/test_agent_output_boundary.py -q
```

Expected: help exits 0; `runs_dir` is `...\workspaces\runs`; `analyze_headless`
ends in `analyzeHeadless.bat`; readiness is false with an explicit JDK message
when JAVA_HOME is JDK 17; 24 output-boundary tests pass.
