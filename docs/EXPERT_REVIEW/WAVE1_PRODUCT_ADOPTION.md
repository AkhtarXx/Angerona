# Product / Adoption Review — Wave 1

Reviewer lens: Product / Adoption Engineer (security tooling, developer UX,
packaging, trust). Read-only review, 2026-12-13.

## Bottom line

Angerona is a genuinely interesting research beta with unusually serious
evidence and audit engineering, wrapped in a product experience that is not yet
ready for a security team. The architecture is ahead of the evidence: the
hash-chained ledger, run contracts, target snapshots, fail-closed sandboxing,
and honest verification docs are better than most 0.1.0 projects. But the first
30 minutes are rough, the flagship reconstruction output is not reliably
buildable, the differentiation against raw Ghidra/IDA is unproven, and the
"local-first" story is contradicted by a Cloudflare-only reconstruction path.

**Score: 5/10. Adoption verdict: pilot only; do not standardize.**

## What is done well

- Unusual honesty about limits (`README.md`, `docs/VERIFICATION.md`,
  `CAMPAIGN.md`).
- Serious audit/evidence architecture (`src/observability.py`,
  `src/agents/run_contract.py`, target snapshots, fail-closed sandbox).
- Security-aware local web server (loopback default, token for remote,
  Origin/Host checks, bounded reads, escaping).
- Real-target case study, not a toy demo (IDM installer: 272 stub functions,
  188 overlay files, 22,616 installer functions, 21,828 decompiled).
- Useful output artifacts (per-function C, CSV, strings, imports, manifests,
  evidence ledger, progress/findings).
- Test/CI discipline (1,851 passed/0 failed/38 skipped recorded; Python
  3.11/3.12; real GCC/Clang/bwrap/GDB/Docker; pinned actions; wheel smoke).
- Reviewer documentation (`REVIEW_GUIDE.md`, `CONTRIBUTING.md`,
  `docs/SHARING.md`, `docs/PUBLICATION.md`).
- Modular packaging; MIT license and OFL font notice.
- Polished public site with ethical copy; accessibility/reduced motion.
- MCP integration (Ghidra server + IDA safety proxy).
- Self-aware internal review process (`docs/EXPERT_REVIEW_WAVE1.md`,
  `FIX_BACKLOG.md`).

## Critical/high issues

| # | Severity | Issue | Evidence | Impact |
|---|---|---|---|---|
| 1 | Critical | Windows first-run/readiness broken or false-positive | `--help` UnicodeEncodeError on redirect; `status` says Ghidra ready with JDK 17 while Ghidra 12.1.3 requires Java 21; `Config.analyze_headless` returns Unix script; `full-re` refuses Windows; `Config.subprocess_env()` uses `:` PATH separator | Blocks largest IDA audience; contradicts "Windows IDA extraction tested" |
| 2 | Critical | Reconstruction artifact not buildable / invalid C | 5 functions, 0 compiled, `strict_link_failed`; duplicate `indirect_call_thunk` in `crypto.c` and `helpers.c`; `__NLG_Notify1` code is a JSON blob; `main.c` is CRT startup with undefined externals | `make` fails; trust collapses |
| 3 | High | Reconstruction is Cloudflare-only, sequential, slow | 5,403 s (90 min) for 5 functions, 10 calls, 4 models; no parallel reconstruction; no provider abstraction | Data-handling blocker; not viable for big projects; contradicts local-first/air-gapped |
| 4 | High | Differentiation vs raw Ghidra/IDA unproven | CAMPAIGN: raw Ghidra/IDA 0/3 strict links, 9/9 unevaluable; model-enabled candidate not run; no external baseline | Buyers cannot justify switching/adding a layer |
| 5 | High | Finding severity noisy/misleading | MEDIUM `unchecked_indirect_call` on a 3-byte compiler thunk claiming ACE; same pattern INFO elsewhere; `verified=0, corroborated=11` | Analysts dismiss tool as false-positive generator |
| 6 | High | Onboarding source-only, Linux-centric, no one-command path | venv/source install; no Windows activation; no PyPI/Docker/pipx; `dist/` review zips, not wheel | High time-to-first-value |
| 7 | High | Web UI omits reliable workflows, defaults to unavailable tools | modal only `run` (agent), default `ida`/`claude`; no deterministic `--no-ai` or `reconstruct`; readiness not checked | First click fails |
| 8 | Medium-High | CLI is 48-command research surface with jargon/missing help | 48 subcommands; ~30 flags on full-re; no `--version`; main catches only RuntimeError/ValueError | Users do not know where to start |
| 9 | Medium | Output readability inconsistent | `review.md` empty; 17.9 MB clean C truncated at 2 MB in web; findings duplicates audit guide; no prioritized summary; jargon unexplained | Analysts spend time interpreting tool |
| 10 | Medium | Documentation drift/contradictions | README says no web auth vs `--auth-token`; VERIFICATION says remote CI not run vs PUBLICATION says hosted CI passed; JDK 21 vs status JDK 17; site 500+ tests vs README 1,851 | Erodes evidence-first brand |
| 11 | Medium-High | Commercial/support/legal signals thin | "You?" team card; no pricing/privacy/terms/SLA/SOC2/SBOM/signed releases; third-party license open item | Procurement/legal stalls |
| 12 | High (operational) | `reversed/` untracked but not ignored | `git status` shows `?? reversed/`; `.gitignore` lacks `/reversed/`; guard-workspace only covers `workspaces/`; contains proprietary IDM decompilation/payloads/paths | `git add -A` leak risk |
| 13 | Medium | Android "dangerous-skip/yolo" switch | `--ai-dangerous-skip-permissions` | Security reviewers flag it |
| 14 | Medium | Error handling/cancellation uneven | `main()` catches only two exceptions; `--help` traceback; interrupted reconstruct leaves `status: running`; provider failures cycle models | Stack traces; wrong state |
| 15 | Medium | Packaging anti-pattern: top-level package `src` | `pyproject.toml` installs `src*`; console script `src.cli:main`; Beta classifier for 0.1.0 research beta | Packaging review red flag |
| 16 | Medium | No team workflow integration | No SARIF, GitHub Action, baseline suppression, Jira/DefectDojo, SSO, Binary Ninja adapter | Hard to insert into AppSec/IR pipelines |

## Five issues that matter most

### A. Windows is not a supported first-run platform
- `python -m src.cli --help` fails on Windows when stdout is redirected:
  `UnicodeEncodeError: 'charmap' codec can't encode character '\u2192'`.
- `angerona status` reports Ghidra ready with JDK 17, but Ghidra 12.1.3
  requires Java 21; `Config.ghidra_ready()` checks only path existence.
- `Config.analyze_headless` always returns the Unix script; `subprocess`
  raises `WinError 193`.
- `Config.subprocess_env()` builds `PATH` with `:` instead of `;`.
- `RunWorkspace._save_meta` uses `O_DIRECTORY`; `ObservabilityLedger` imports
  `fcntl`/uses `dir_fd`.
- `full-re` refuses Windows with exit 2 (clear, but main deterministic
  workflow unavailable natively).

### B. Reconstruction output is a draft scaffold, not a buildable project
- 5 functions, 0 compiled, `strict_link_failed`; 90 minutes.
- Duplicate `indirect_call_thunk` in `crypto.c` and `helpers.c`.
- `__NLG_Notify1` "code" is a JSON object string, embedded as C.
- `main.c` is CRT startup with undefined externals; actual installer entry
  `FUN_004018f0` not reconstructed.
- Selection is CRT/thunk-heavy; actual unpacker/WinMain/launcher missing.

### C. Reconstruction is Cloudflare-only, sequential, too slow
- `CloudflareAIClient` hardcoded; no provider abstraction/local model.
- 90 minutes for 5 trivial functions; ~18 min/function; 40 functions ~12 h;
  21,828 functions ~273 days sequential (inference).
- No `--max-cost-usd`, `--max-wall-time`, or parallel flag.
- `--max-functions 0` is not a realistic product promise; position as
  function-level, on-demand reconstruction with selection and budgets.

### D. Differentiation vs raw Ghidra/IDA is unproven
- Raw Ghidra/IDA pilot: 0/3 strict links, 9/9 behavior inputs unevaluable.
- Model-enabled candidate not run.
- No independent external baseline comparison.
- Need head-to-head: strict-link rate, behavior match, analyst time, cost,
  false-positive rate.

### E. Finding severity is noisy
- MEDIUM `unchecked_indirect_call` on a 3-byte `call eax` thunk claiming ACE.
- Same pattern INFO elsewhere.
- `verified=0, corroborated=11`; "corroborated" undefined.
- `findings.md` duplicates audit guide; `review.md` empty.
- Calibrate severity, default compiler thunks to INFO, require
  reachability/attacker control for MEDIUM+, add suppression.

## Top 10 fixes (impact vs effort)

1. Fix Windows P0s and publish a platform support matrix (or one-command WSL
   bootstrap).
2. Make deterministic analysis the default, first-class workflow in CLI/web.
3. Add one-command install (PyPI wheel, pipx/uvx, Docker, Windows/WSL
   bootstrap).
4. Fix reconstruction output correctness and selection (validate C, dedupe by
   address, stubs for unresolved externals, rename CRT startup, no Makefile
   until build, `--functions`/centrality selection).
5. Publish a head-to-head benchmark and redacted sample report.
6. Calibrate findings and add suppression.
7. Abstract the provider and support local models; document data egress.
8. Fix public site self-serve/commercial signals (GitHub/docs/quickstart,
   research-beta badge, sample report, pricing/support, privacy/terms, team).
9. Add team workflow integrations (SARIF 2.1.0, GitHub Action, baseline
   suppression, Jira/DefectDojo).
10. Curate CLI/docs/output hygiene (five workflow commands, advanced section,
    examples/exit codes/glossary, UTF-8, SIGINT, `/reversed/` gitignore,
    download/pagination).

## Competitive positioning

Angerona is not an IDA/Ghidra/Binary Ninja replacement; it is an orchestration
and evidence layer on top of them. Sharpest positioning: "Evidence-first
reconstruction and audit for IDA/Ghidra teams that must defend their findings."

Risks:
- "AI RE platform" invites comparison to better-funded startups/native AI.
- "Local-first" contradicted by Cloudflare-only reconstruction.
- "Windows IDA extraction" contradicted by broken first-run.
- "Whole-project reconstruction" contradicted by 18 min/function sequential.
- Site sells enterprise but has no pricing/privacy/SLA/self-serve.

## Score: 5/10 — PILOT ONLY, DO NOT STANDARDIZE

| Dimension | Score |
|---|---:|
| Documentation and honesty | 8/10 |
| Architecture and security design | 8/10 |
| Output quality | 4/10 |
| Onboarding and install | 3/10 |
| Windows portability | 2/10 |
| CLI/UX | 5/10 |
| Differentiation proof | 3/10 |
| Commercial/support/legal | 3/10 |
| **Overall** | **5/10** |

Adopt now only if: research lab/consultancy with Linux/WSL, Ghidra/IDA, and
Cloudflare access; bounded 10-20 function slices; named analyst manually
verifies every finding; audit ledger value outweighs beta bugs.

Do not adopt if: Windows-only IDA shop; air-gapped/local-model requirement;
SARIF/CI/SSO/multi-user/SLA needed; proven accuracy required; mobile appsec
(use MobSF) or deployed-target blockchain validation.

Conditions to revisit: Windows P0s fixed/WSL bootstrap; deterministic default
and buildable reconstruction; model-enabled head-to-head benchmark; local-model
support; severity calibration/SARIF/CI; pricing/support/privacy/licensing.

**Final sentence:** Angerona's evidence architecture is ahead of its evidence.
The next release should not add more analysis modules; it should make the first
30 minutes work, make the first reconstructed project build, and prove on a
real binary why an analyst should use this instead of raw Ghidra/IDA.
