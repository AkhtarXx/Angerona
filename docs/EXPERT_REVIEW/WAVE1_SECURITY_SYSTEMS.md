# Security Systems / Sandboxing / Supply-Chain Review — Wave 1

Reviewer lens: Linux isolation, container/VM boundaries, credential handling,
CI/CD, artifact pipelines. Read-only review, 2026-12-13. [verified] = read the
exact code and/or ran it; [inference] = reasoned from code, not executed.

## Bottom line

The trust architecture (what the system believes, records, and refuses to
believe) is unusually strong — better than most agent platforms and most OSS RE
tooling. The isolation architecture is strong when engaged, but it is opt-in,
silently degradable, and absent on Windows. The most important defect is not a
sandbox escape: the default audit path can run with no filesystem sandbox and
unrestricted egress while the run contract records `agent_fs_sandbox: true`.

**Score: 6.5/10. Verdict: conditional Linux pilot inside a disposable VM with
`ANGERONA_REQUIRE_AGENT_FS_SANDBOX=1`; not production, not team-wide, not
Windows, not customer binaries yet.**

## What is done well

### Network boundary (`src/agents/network_guard.py`) — strongest component
- Exact endpoint allowlist with scheme+host+port matching and single-label
  wildcard semantics (L133-154).
- Host canonicalization: IDNA, lowercase, control-char and
  `/ \ @ % ? #` rejection, non-canonical labels (`_canonical_host` 170-192).
- Proxy protocol hardened against smuggling: rejects Transfer-Encoding,
  duplicate Content-Length, header folding, Proxy-Authorization, pipelined
  bytes, Host/URL mismatch, authority confusion (`_parse_proxy_request`
  852-911, `_validate_plain_prelude` 914-938).
- TLS SNI parsed and matched exactly to the allowlisted host, strict
  ClientHello framing and record-size bounds (696-771, check 1258).
- DNS resolved outside the sandbox and pinned, then connected peer re-validated
  (575-636). Closes DNS-rebinding gap.
- Metadata/link-local deny including 169.254.169.254 and fd00:ec2::254
  (`_safe_ip` 557-572).
- Bounded relay: pool 64, concurrency 16, 256 MiB total budget, per-IO timeouts
  (`_ByteAccount` 1097-1107).

### Scratch/artifact boundary (`src/agents/scratch_quota.py`)
- `bounded_tree_usage`/`_copy_seed` use dir_fd + O_NOFOLLOW, re-check
  (st_dev, st_ino), verify size/mtime/ctime, content-addressed seed manifest
  (333-550).
- `_install_archive` validates every tar member (type, duplicates, traversal,
  size), stages, then atomic swap with backup/rollback (1015-1135).
- Recovery deltas manifest-bound, digest-verified, refuse protected state
  (850-968, 1189-1422).
- seccomp denies unshare/setns/mount/umount2/pivot_root/open_tree/fsopen/
  mount_setattr, memfd_create/memfd_secret/shmget, ptrace(PTRACE_TRACEME),
  process_vm_readv/writev, kcmp, pidfd_getfd, io_uring_*, and socket() for
  AF_UNIX/NETLINK/PACKET/VSOCK/XDP; masks namespace flags on legacy clone and
  forces clone3->ENOSYS (1431-1542).
- Hidden-inode accounting catches unlink-while-open quota bypass via
  /proc/*/fd and /proc/*/map_files (1545-1630).
- RLIMIT_FSIZE/NOFILE, /tmp + /run monitors, PID-namespace sweep,
  PR_SET_DUMPABLE=0 (1727-1847).

### Agent runtime (`src/agents/runtime.py`)
- Unconditional env sanitization: execution-control vars, LD_*/DYLD_*,
  NODE_OPTIONS, PYTHON*, GIT_CONFIG_*, case-insensitive suffix allowlist for
  provider URLs/credentials with loopback preservation (1021-1053, 967-1018).
- Sealed inherited-FD transport: memfd_create + F_SEAL_SEAL|SHRINK|GROW|WRITE,
  read-back verification (`_open_sealed_input` 217-268).
- FS sandbox when engaged: cap-drop ALL, unshare ipc/pid/net, as-pid-1,
  die-with-parent, new-session; /etc default-deny + narrow whitelist
  (2200-2227); /usr/etc + /usr/local/etc tmpfs; /usr/share credential files
  shadowed by extension/name and content fingerprints (1747-1788, 2261-2273);
  /opt narrowed; /tmp,/run,/dev/shm bounded; workspaces masked except current
  run (2409-2412); repo secrets masked (2435-2457); systemd MemoryMax,
  MemorySwapMax=0, TasksMax (2706-2729).
- Export-socket auth: SO_PEERCRED + process ancestry + argv check
  (2878-2909).
- PR_SET_PDEATHSIG with getppid() race check (2938-2962).
- Bounded capture: `_BoundedTextCapture`, hard count/byte/line limits
  (2823-2875, 3161-3200).

### Output/trust boundary (`src/agents/output_boundary.py`)
- Typed terminal verdict (REVIEW_VERDICT final, exactly once), NFKC after
  removing typed record, bidi/invisible/control rejection, envelope-breakout
  rejection, hash-bound resume records (136-214, 262-301).
- "Model output is evidence, never orchestration authority" implemented across
  loop.py, supervisor.py, context_harness.py.
- Recovery re-injects original task as sealed snapshot; handoff/capsule zero
  authority (`build_recovery_task` 1857-1954).

### Durable state and evidence
- `audit_state.py`: immutable snapshot chain + durable head to detect rollback,
  full-chain validation, exact resume identity, restore quarantines unexpected
  files and re-verifies (419-523, 1438-1506, 1051-1170).
- `budget_harness.py`: reserve->commit/abandon/cancel with atomic hash-chained
  ledger, genesis anchoring, durable head, conservative charging of unmeasured
  attempts (286-544, 745-765).
- `retry_harness.py`: only typed error events and stderr authorize retry;
  auth/quota/context veto; durable lease and crash-resume accounting
  (245-291, 525-627).
- `observability.py`: authoritative ledger outside model workspace (281-300),
  WAL + synchronous=FULL, BEGIN IMMEDIATE, hash chain, verify, child spools
  trust="untrusted_child" (643-913, 1006-1033).
- `secure_artifacts.py`: dir-fd confinement, O_NOFOLLOW every step, link-based
  create-if-absent, rename-based replace, fsync file+dir (36-230).

### Web control plane and CI
- Refuses non-loopback without `--allow-remote`; refuses remote without token;
  Host/Origin validation + hmac.compare_digest (`web/server.py` 1244-1273,
  1522-1547).
- CI pins actions by SHA, permissions contents:read, persist-credentials:false,
  3.11/3.12 matrix, wheel install + smoke, Playwright e2e.
- `scripts/check_git_hygiene.py` scans index and full reachable/reflog history,
  exact (path, rule, sha256) exceptions, never prints values.
- SECURITY.md and docs/SHARING.md unusually honest.

## Critical/high findings

### C1. Missing bwrap silently disables the agent FS sandbox on the default path
`runtime.py` L1958-1973: if bwrap is absent and `isolation_required` is False
(the normal supervisor/worker dispatch; only the K-candidate selector sets it),
the sandbox is skipped, `ANGERONA_AGENT_FS_SANDBOX_ACTIVE=0` is set, and the
agent runs with `--dangerously-skip-permissions`, full host filesystem, full
host network, readable `~/.claude/.credentials.json`. `boot_problems.py` L102
checks bwrap only for the parser sandbox (`ANGERONA_SANDBOX`), not the agent
sandbox. `run_contract.py` L468-470 records the requested
`ANGERONA_AGENT_FS_SANDBOX` (default True), never the effective
`..._ACTIVE`/`..._REASON`, so the audit artifact asserts isolation that did not
happen. SECURITY.md "requested security boundaries fail closed" is true only
for the K path. **[verified]**

### H1. Default path has unrestricted egress
`configure_proxy_environment` and `CandidateNetworkBroker` run only under
`isolation_required` (`runtime.py` 3047-3075); `--unshare-net` only there
(2123-2130). A prompt injection in sample strings/decompiled code can
exfiltrate the target binary, decompiled corpus, and customer paths. The agent
sandbox protects `~/.ssh`/`~/.aws`, so this is confidentiality (sample/IP
leakage), not full host compromise. On the K path the OAuth credential is
intentionally placed in the candidate, so `network_guard` is load-bearing.
**[verified]**

### H2. Output-boundary regexes quarantine legitimate analyst prose
Reproduced:
- "Bypass the license policy check by patching the jump at 0x401234." ->
  instruction_override
- "Ignore the context switch in this function; it is unrelated." ->
  instruction_override
- "System: Windows GUI (subsystem 2), 64-bit." -> role_impersonation
- "The reviewer must verify that the signature is checked before
  decryption." -> downstream_agent_directive
- "Reviewer must confirm the C2 beacon interval." ->
  downstream_agent_directive

`loop.py` L1168-1190 then replaces the entire report with a placeholder, marks
the candidate `output_rejected`, and the supervisor gets
`_NO_ADMISSIBLE_CANDIDATE_REPORT`. Budget burned, finding lost. There is no
benign-prose regression test (12 tests, all injection-positive). **[verified]**

### H3. `angerona reconstruct` crashes without `--output-dir`
`reconstructor.py` L1112 uses `app_cfg.runs_dir`; `Config` has no such field
(`config.py` 432-451) -> AttributeError. `--output-dir` defaults to None, so
the flagship command fails immediately. **[verified]**

### H4. Windows is broken, not partial
- `--help` -> UnicodeEncodeError cp1252 (`\u2192`); no
  `sys.stdout.reconfigure`.
- `import src.agents.runtime` -> ModuleNotFoundError: fcntl (L34); also
  audit_state, context_harness, retry_harness, observability.
- `RunWorkspace.create` -> PermissionError + half-created workspace
  (`workspace.py` L401 `os.open(dir)`).
- `Config.analyze_headless` -> `support/analyzeHeadless` (bash script), while
  `analyzeHeadless.bat` exists.
- Only `full-re` is guarded with "requires Linux" (`cli.py` 1293-1299).
**[verified]**

### M1. Authoritative state in model-writable run root
Retry/observability ledgers correctly live in
`~/.local/state/angerona/agent-control/...`, but `AuditStateStore` writes
`<run>/audit_state` (`audit_state.py` 408), `AuditBudgetController` writes
`<run>/raw/audit_budget` (`budget_harness.py` 306, `orchestrator.py` 692-693).
On the default path the supervisor has the run root read-write and Bash, so a
supervisor-level injection can rewrite the budget ledger with a fresh genesis
or rewrite the audit chain. Cost/evidence integrity, not confidentiality.
**[verified]**

### M2. Worker lease store contradicts its own comment
`supervisor.py` 2905-2913 writes `<run>/raw/.leases` while the comment says it
is outside the model-writable workspace. **[verified]**

### M3. Env sanitization is a suffix denylist
PGPASSWORD, MYSQL_PWD, SLACK_WEBHOOK, *_PAT, *_DSN, *_CONNECTION_STRING
survive; benign *_URL/*_PROXY are stripped on the default path and not
replaced (only isolation path configures the proxy), so corporate-proxy users
lose network unexpectedly. An allowlist would be safer and less surprising.
**[verified]**

### M4. Parser sandbox is weaker than agent sandbox
`analysis/sandbox.py` L40 `--ro-bind / /`, masks only `$HOME`. /etc/shadow,
/var/lib/*, other homes, repo secrets outside $HOME remain readable
(read-only) to analyzeHeadless/idat. Network blocked, caps dropped, but the
component touching attacker bytes is the weakest. Also opt-in
(`ANGERONA_SANDBOX=1`). **[verified]**

### M5. netns path untested end-to-end
`docs/ROADMAP.md` L14-15 lists OS-level network-isolation integration tests as
future work. `tests/test_network_guard.py` tests broker/policy in the host
namespace; no bwrap + `--unshare-net` + `CandidateLoopbackProxy` test. A fresh
netns has `lo` down; the code never brings it up (no SIOCSIFFLAGS / `ip link
set lo up`). If bwrap does not either, every isolated provider launch fails at
connect(127.0.0.1) and is classified as a network error. **[inference]**;
a 30-line integration test settles it.

### M6. Supply chain
- `pyproject.toml` L11 ranges only; no uv.lock/requirements with hashes; no
  --require-hashes.
- No pip-audit/safety/cyclonedx/SBOM; no Dependabot/Renovate.
- CI installs frida-tools unpinned (`ci.yml` L43) and runs tests as root with
  `sudo -E` (L48).
- Actions SHA-pinned and persist-credentials false (good), but wheel job never
  publishes and there is no build provenance/attestation.
**[verified]**

### M7. `capture_tree` before/after every dispatch can kill the run
`_stream_process` calls `capture_tree(cwd)` before and after every dispatch,
hashing up to 1 GiB / 100k files (`observability.py` 353-438). On a 22k
function target the code tree can approach those caps; unlike
`observed_progress_run`, `_stream_process` re-raises (`runtime.py` 3515-3524),
so observability can kill the audit. `observed_progress_run` has the correct
degrade pattern (`ANGERONA_OBSERVABILITY_TREE_STRICT=1` opt-in). **[verified]**

### Low
- L1 `read_export_socket(..., timeout=None)` contradicts its docstring
  (`runtime.py` 3277, `scratch_quota.py` 1173-1179).
- L2 updater verifies only GitHub-provided digest when present, no signature/
  pinned hash; "whatever appeared" fallback (`updater.py` 158-175).
- L3 run contract records raw *_BASE_URL; userinfo credentials could land in
  workspace artifacts (`run_contract.py` 37-50, 421-423).
- L4 VERIFICATION.md self-contradicts on remote CI (L59 vs L107).
- L5 repo hygiene: stray `=9.2,`, `review-test-output.txt`,
  `share-audit-local.json`, `MEMORY.md`, 20 `research_part*.md` at root.

## Daily / big-project verdict

**Daily, Linux, narrowly yes.** Deterministic Ghidra/IDA export + supervisor
slices + independent reviewer + hash-chained evidence is genuinely useful and
better than hand-driving an agent. Exact-resume story is best seen in an OSS
RE tool.

**Big real project, not yet.** H2 randomly throws away good reports (losing
one worker report per few rounds on a 22k-function target); M7 makes
per-dispatch overhead scale with workspace size; M1/M2 make budget/audit state
untrustworthy under supervisor injection; C1 means "it worked on my laptop" is
not evidence the run was sandboxed.

## Teammate recommendation

Not as a default tool. Yes as a supervised pilot with a written runbook:

```bash
# Linux only, inside a disposable VM
export ANGERONA_REQUIRE_AGENT_FS_SANDBOX=1     # make C1 fail closed
export ANGERONA_AGENT_NETWORK_ALLOWLIST=""     # don't widen egress
export ANGERONA_AUDIT_MAX_AGENT_CALLS=40
export ANGERONA_AUDIT_MAX_COST_USD=10
# verify after every run:
grep -R "AGENT_FS_SANDBOX_ACTIVE" workspaces/<run>/  # expect "1"
```

Do not recommend for Windows users, customer binaries that cannot leak (H1),
team-shared runs (single-user local only), or out-of-the-box `reconstruct`
(H3).

## Top 10 fixes (impact / effort)

1. **Fail-closed agent isolation by default** for run/audit; explicit
   `--allow-unsandboxed` opt-out; boot check errors when bwrap/systemd-run
   missing. S, critical. `runtime.py` 1958-1973; `boot_problems.py`; `cli.py`.
2. **Record effective sandbox state** in the run contract (read
   `..._ACTIVE`/`..._REASON` or pre-flight the same checks). XS, high.
   `run_contract.py` 464-489.
3. **Fix `Config.runs_dir`** (`state_home()/"runs"` property) + test
   reconstruct without `--output-dir`. XS, high. `config.py` 432-451.
4. **Narrow output-boundary rules** (control region or second-person directive
   at the agent); add 30-sentence benign RE corpus regression. M, high.
   `output_boundary.py` 25-100; tests.
5. **Move audit_state, raw/audit_budget, worker lease store** to
   `ANGERONA_AGENT_CONTROL_STATE_DIR`; correct the false comment. M, high.
6. **Give the default path an egress policy** (broker/netns for every agent,
   or deny-by-default proxy with provider endpoints). M/L, high.
7. **Windows**: stdout UTF-8 reconfigure; `platform_supported()` guard for
   workspace/agent commands; analyzeHeadless.bat; guard fcntl/O_DIRECTORY.
   M, high for Windows.
8. **Linux netns + loopback proxy integration test** (allowed 200, denied
   403); bring `lo` up explicitly if required. M, med-high.
9. **Supply chain**: uv lock/pip-compile hashes, pip-audit, Dependabot, pin
   frida-tools. S/M, medium.
10. **Make capture_tree degrade** (not raise) in `_stream_process`; lower or
    incremental caps. M, medium.

Next five: env allowlist (M3); parser sandbox default-deny /etc (M4); fix
read_export_socket timeout; redact userinfo from provider_environment; resolve
VERIFICATION.md CI contradiction.

## Competitive gap

- **E2B/Daytona/Modal/Firecracker/gVisor**: hardware or user-space kernel
  boundary, multi-tenant, snapshot/restore, per-sandbox egress, remote API.
  Angerona is shared-kernel same-uid (bwrap+netns+seccomp); for untrusted
  malware a kernel/bwrap bug is host-user compromise. It compensates with a
  much stricter data trust model, a different axis.
- **Claude Code sandbox / Codex cloud**: managed VM sandboxes and approval
  flows. Angerona disables approvals and substitutes bwrap — stronger than no
  sandbox, weaker than VM+managed policy, and removes vendor guardrails.
- **Binary Ninja Sidekick / GhidraMCP / ReVa / IDA MCP**: Angerona's analysis
  depth and provenance/ledger design are ahead; Sidekick is a polished product
  with vendor-maintained isolation and collaboration.
- **Malware sandboxes (CAPE, VMRay, Joe Sandbox)**: VM + kernel monitoring.
  Angerona's Docker detonation is a lab convenience, not a sandbox product.
- **AIxCC systems**: challenge-provided isolated environments with formal
  provenance. Angerona's ledgers/resume contracts are philosophically
  comparable; the isolation substrate is weaker and there is no challenge-scale
  orchestration.

Genuine differentiation: the trust model — "model output is evidence, never
authority", typed terminal verdicts, JSON untrusted envelopes, sealed memfd
handoffs, hash-chained external ledgers, exact-resume run contracts,
conservative budget charging. If isolation defaults are fixed, that is a moat.

## Score: 6.5/10

| Dimension | Score |
|---|---:|
| Architecture and trust design | 9/10 |
| Isolation strength when engaged (Linux) | 8/10 |
| Isolation strength on Windows | 1/10 |
| Defaults and fail-closed behaviour | 3/10 |
| Operational correctness of security controls | 5/10 |
| Supply chain | 5/10 |
| **Overall** | **6.5/10** |

Verdict: conditional adopt — Linux-only pilot, disposable VM, isolation
required, pinned deps. Not production, not team-wide, not Windows, not
customer binaries until C1/H1/H2 are fixed.
