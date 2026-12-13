# Wave 1 Expert Review Index

Twelve independent reviews, 2026-12-13. Each report is read-only; the fixes
landed afterward are listed in `docs/EXPERT_REVIEW_WAVE1.md` and
`docs/EXPERT_REVIEW/FIX_BACKLOG.md`.

| # | Reviewer lens | Report | Score | Verdict |
|---|---|---|---|---|
| 1 | AIxCC / SOTA research | `WAVE1_AIXCC_SOTA.md` | n/a | Verification breadth is the bottleneck |
| 2 | RE competition research | `WAVE1_RE_COMPETITIONS.md` | n/a | Winners win by orchestration/experimental loops |
| 3 | Product / adoption | `WAVE1_PRODUCT_ADOPTION.md` | 5/10 | Pilot only; do not standardize |
| 4 | Data / graph / ML infra | `WAVE1_DATA_GRAPH.md` | 4/10 | Do not adopt as a data platform |
| 5 | Android / mobile RE | `WAVE1_ANDROID.md` | 6/10 | Conditional pilot as evidence bundle |
| 6 | AI decompilation research | `WAVE1_AI_DECOMPILATION.md` | 4/10 | Do not adopt as a verification oracle |
| 7 | Security systems / sandbox / supply chain | `WAVE1_SECURITY_SYSTEMS.md` | 6.5/10 | Conditional Linux pilot, disposable VM |
| 8 | Offensive security / vuln research | `WAVE1_OFFENSIVE_SECURITY.md` | 4/10 | Do not adopt as a vulnerability scanner |
| 9 | CTF / time pressure | `WAVE1_CTF.md` | 4/10 (6/10 Linux batch) | Hold as primary; sidecar only |
| 10 | DFIR / malware analysis | `WAVE1_DFIR.md` | 5/10 | Conditional static deep-dive |
| 11 | Solana / SBF | `WAVE1_SOLANA.md` | 4/10 | Hold; secondary evidence layer |
| 12 | Principal binary RE | `WAVE1_BINARY_RE.md` | 5/10 | Pilot only |

Mean numeric score: **~4.8/10**.

## Shared verdict

The evidence/audit architecture is ahead of the evidence. The core analysis
data layer, PE32/MSVC support, reconstruction verification, Windows first-run,
and real-world Android/DFIR usability are not yet production-grade. The
highest-leverage work is not another analysis module; it is making the first
30 minutes work, making the first reconstructed project build, and proving on a
real binary why an analyst should use this instead of raw Ghidra/IDA.

## Shared top fixes

1. Windows P0 (launcher, JDK, fcntl/dir-fd, UTF-8, secure artifacts).
2. Fail-closed agent sandbox and effective-state evidence.
3. Edge dedup + import call edges + address normalization.
4. Instruction-level export / real CFG or explicit unavailability.
5. Reconstruction preflight, output validation, vuln-erasure gate, selection.
6. Provider abstraction/local models + budgets/telemetry.
7. Similarity ingest/query scale.
8. Output-boundary calibration.
9. Sink catalog/taint/call sites.
10. PE32/LLP64 types + MSVC RTTI.
11. Android native refusal/containment/per-finding coverage/finding collapse.
12. Checkpoint wiring + graph persistence + benchmark rigor + SARIF/CI.
