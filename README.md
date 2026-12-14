# Angerona

Angerona is a local reverse-engineering and binary-analysis workspace. It turns
IDA Pro or Ghidra output into a shared analysis graph, runs deterministic analysis
passes, and saves reports and checkpoints for inspection. A Python CLI, MCP
interfaces, and a local web control panel expose the same core functionality.

**Version 0.1.0 — research beta.** The deterministic pipeline has been tested on
real executables. Optional AI investigation and device workflows have separate
requirements and are not all qualified.

## Start here

- [Review guide](REVIEW_GUIDE.md): suggested reading order and important boundaries.
- [Architecture](docs/codebase/ARCHITECTURE.md): components, data flow and trust model.
- [Verification](docs/VERIFICATION.md): actual results, environment and limitations.
- [2000–2026 RE Competition Benchmark & Winner Gap Analysis](docs/COMPETITION_BENCHMARK_2000_2026.md): 21-target blind baseline vs. winner methodologies and verified Before/After scorecard across desktop, mobile, and multi-era targets.
- [Reconstruction quality benchmark](benchmarks/reconstruction_bench/README.md) and comparative release criteria.
- [Global RE Labs Research Compendium](docs/GLOBAL_RE_LABS_RESEARCH.md): country-by-country survey of AI/LLM decompilation & source-reconstruction research labs (2020–2026).
- [Hardened, Encrypted, Obfuscated & Stripped Binary Research Compendium](docs/HARDENED_BINARY_RE_RESEARCH.md): country-wise & lab-wise survey of packing, runtime unpacking, string/payload decryption, crypto ID, anti-analysis tracing, CFF/MBA/VM deobfuscation, and stripped Go/Rust/C++/Mach-O/PE recovery (2020–2026).
- [Sharing guide](docs/SHARING.md): produce a source-only archive without local data.
- [Contributing](CONTRIBUTING.md): setup and development checks.

## What the system does

The deterministic `full-re --no-ai` workflow runs eight stages:

```text
Executable -> triage -> IDA/Ghidra extraction -> analysis graph
           -> signatures -> types -> cross-references -> sinks -> C++ recovery
           -> saved report, evidence artifacts and checkpoint
```

Analysis results are evidence to inspect, not automatically confirmed
vulnerabilities. Optional execution and behavioral checks can corroborate bounded
claims. AI orchestration is available separately and requires a configured
provider; the deterministic workflow makes no model calls.

| Directory | Responsibility |
| --- | --- |
| `src/orchestration/` | Deterministic stage execution and run reports |
| `src/engines/` | Analysis engine integrations |
| `src/models/`, `src/workspace.py` | Shared graph and persisted run state |
| `src/analysis/`, `src/execution/` | Analysis passes, verification and runtime adapters |
| `src/agents/` | Optional provider processes, investigation and evidence gates |
| `src/web/`, `src/mcp/` | Local control panel and MCP interfaces |
| `tests/`, `samples/`, `benchmarks/` | Regression tests and reproducible source fixtures |
| `frontend/` | Public informational website; separate from the local control panel |

## Install

Python **3.11+** is required. Linux/WSL provides the sandbox/runtime/agent
environment used for qualification. Native Windows now supports the CLI,
configuration/readiness, workspace creation, the observability ledger, secure
artifacts, deterministic export staging, and audit readiness; see
[`docs/WINDOWS.md`](docs/WINDOWS.md). `full-re`, Android dynamic analysis,
bubblewrap sandboxing, and Unicorn/GDB differentials still require Linux/WSL.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[dev]'
angerona --help
```

Install Ghidra and JDK 21 separately, then point the CLI to them:

```bash
export GHIDRA_INSTALL_DIR=/absolute/path/to/ghidra
export JAVA_HOME=/absolute/path/to/jdk-21
angerona full-re /path/to/binary --engine ghidra --no-ai --json
```

Reconstruction supports Cloudflare Workers AI or a local OpenAI-compatible
endpoint (llama.cpp, vLLM, Ollama, LM Studio). See
[`docs/AI_PROVIDERS.md`](docs/AI_PROVIDERS.md) for provider flags, data egress,
and budgets. The real CTF benchmark and writeup gap analysis are in
[`docs/CTF_BENCHMARK.md`](docs/CTF_BENCHMARK.md), and the 2000–2026 multi-era
desktop/mobile competition benchmark & verified Before/After scorecard are in
[`docs/COMPETITION_BENCHMARK_2000_2026.md`](docs/COMPETITION_BENCHMARK_2000_2026.md).

Reconstruction is language-aware: it refuses to generate C for non-C targets
(Go, Python/PyInstaller, C#/.NET AOT) unless `--allow-non-c-reconstruction` is
passed, and refuses packed/protected binaries unless
`--allow-packed-reconstruction` is passed.

Binaries whose logic hides in an encrypted executable section get a dedicated
lane: `angerona encsec-recover <binary>` detects substitution-encrypted
sections (by name or statistical shape), quarantines them, and attempts
automated statistical recovery — symtab-anchored, disassembly-scored, and
gated by seven verification checks before any "decrypted" claim is made. See
[`docs/ENCRYPTED_SECTIONS.md`](docs/ENCRYPTED_SECTIONS.md).

PyInstaller targets get the same treatment for their Python layer:
`angerona pyinstaller-extract <binary>` parses the CArchive (cookie + TOC),
extracts the main script and bootstrap modules as header-fixed `.pyc` files,
quarantines bundled binaries as data, and never executes anything.

IDA needs a licensed installation and compatible idalib/`idapro` tooling. Engines,
licenses, target binaries and credentials are not bundled. The full optional
integration set below requires Python 3.12 or newer because pypcode 4 does.
Python 3.11 supports the base install and the emulation/symbols integrations.

```bash
python -m pip install -e '.[emulation,symbols,lifting,signing,symbolic]'
```

GCC, bubblewrap, GDB, Docker, QEMU, JADX and Android tools are separate requirements
for the features that use them. The symbolic adapter currently requires angr
below version 10. See [interfaces](docs/codebase/INTERFACES.md) for configuration.

## Common workflows

```bash
# Identify a target and inspect decompiled code.
angerona analyze-any /path/to/binary --json
angerona decompile /path/to/binary main --engine ghidra --json

# Run the deterministic pipeline or resume its saved workspace.
angerona full-re /path/to/binary --engine ghidra --no-ai --json
angerona full-re /path/to/binary --engine ghidra --no-ai \
  --resume-workspace /path/to/workspace --json

# Start local interfaces.
python -m src.web.server --host 127.0.0.1 --port 8765
python -m src.mcp.server
```

Run `full-re` under Linux or WSL. Resume uses a receipt issued by a successful
deterministic run, with SHA-256 digests of the original binary and exported
artifacts checked against the external audit ledger. Create a fresh deterministic
run to resume workspaces created before receipts were introduced.

Inspect the JSON report's stage status and artifact paths. A successful run means
its requested stages completed; it does not mean every recovered function is
correct. Android audit exit `3` explicitly denotes incomplete coverage.

The local web server has no application authentication. Keep it bound to
loopback. Use only targets you own or are authorized to analyze; runtime execution
belongs in an appropriately contained lab.

## Tested behavior and limits

The 2026-10-15 fresh public-clone qualification recorded **1,851 passed, zero failed,
38 skipped**. Forty new real behavior/archive edge cases ran, including Docker
timeout cleanup. Actual Ghidra-recovered `add` code matched known source on
**267 input pairs**, with **11 original machine-code calls** checked through GDB.
A fresh installed wheel completed **8/8 deterministic stages** outside the checkout.
After compatible dependency updates, the public website passed lint/build and
**22 browser tests**; npm audit reported zero known vulnerabilities.

These are recorded source-snapshot results, not a guarantee for every machine or
future edit. Strict cross-engine function/vtable parity still fails. The public
APK audit is partial. Live AI/provider execution, Android device/emulator runs and
deployed Solana targets remain unqualified. Behavioral comparison needs a runnable
C driver and reference and checks supplied inputs, not universal program equivalence.

See [verification details](docs/VERIFICATION.md) for reproduction commands and
scope. No production-readiness or complete vulnerability-coverage claim is made.

## Research Credits & Implemented Techniques

Angerona's binary analysis, deobfuscation, and source reconstruction pipeline builds upon published reverse-engineering and program-analysis research. For transparency and proper attribution, every technique adapted into Angerona is credited below to its originating paper and authors (see [docs/GLOBAL_RE_LABS_RESEARCH.md](docs/GLOBAL_RE_LABS_RESEARCH.md) for the full literature compendium):

### Pre-LLM Normalization, Simplification & Deobfuscation

| Paper & Venue | Authors | Implemented Technique in Angerona | Module |
| --- | --- | --- | --- |
| **DEFLATE-D** (SURE 2026) | S. Enders, E.-M. C. Behner, E. Gerhards-Padilla | Deterministic decompiler token compression stripping warnings, stack-canary boilerplate, redundant casts, and excess whitespace without semantic loss | `src/analysis/decompile_prep.py` |
| *Does Representation Matter? Evaluating IRs for LLM-based Binary Decompilation* (NDSS BAR 2026) | T. Pelayo-Benedet, K. Borgolte, R. J. Rodríguez | Halstead complexity scoring (`simple` / `moderate` / `complex`) for adaptive model routing & hybrid C + disassembly prompting | `src/analysis/decompile_prep.py`, `src/analysis/reconstructor.py` |
| **ALT4Decompile** (`arXiv:2509.14646`) & **ReF Decompile** (`arXiv:2502.12221`) | Y. Wang, B. Shen et al.; Y. Feng, W. Che et al. | Loop-hierarchy pre-structuring, backward vs. forward `goto` classification, magic-constant preservation, and callee signature injection | `src/analysis/decompile_prep.py` |
| **ProMBA** (ACM CCS 2023 / TOSEM 2026), **SiMBA** (ACM CheckMATE 2022), **GAMBA** (IEEE EuroS&PW 2023), **MSiMBA** (`arXiv:2406.10016`), **MBA-Blast** (USENIX Security 2021) & **Xyntia / SMIR** (ACM CCS 2021 & 2025) | W. Lee, Y. Park et al.; B. Reichenwallner, P. Meerwald-Stadler; C. Skees; B. Liu, D. Xu, J. Ming et al.; G. Menguy, S. Bardin, V. Attias et al. | Exact subset-Möbius truth-table linear MBA simplification (`SiMBA`), bottom-up non-linear/semi-linear AST isolation (`GAMBA`/`MSiMBA`), black-box I/O synthesis (`Xyntia`/`SMIR`), Z3 formal bit-vector proofs, and fixpoint rewrite caching | `src/analysis/cf_mba_simplifier.py` |
| **ALMOND** (ISSTA 2025), **Blazytko CFF Score**, **CaDeCFF** (Internetware 2022), **Baek & Lee** (IEEE TSE 2026), **Backward-Bounded DSE** (IEEE S&P 2017), **LOOP** (ACM CCS 2015), **LUCID** (FSE 2026), **Pushan** (`arXiv:2603.18355`) & **VMPredator** (`arXiv:2605.30902`) | X. Li, H. Yin; T. Blazytko; W. Dong, R. Chang; S. Baek, S. Lee; S. Bardin, R. David, J.-Y. Marion; J. Ming, D. Wu; X. Chen et al.; A. Sudhir, R. Wang, M. Schloegel; E.-S. Cho et al. | Zero-shot instruction-perplexity obfuscation triage, dominator-centrality CFF detection, selective state-variable un-flattening, backward-bounded Z3 opaque-predicate pruning, and VPC-sensitive constraint-free VM bytecode CFG unfolding | `src/analysis/hardened_deobf.py` |
| **dewolf** (NDSS BAR 2023), **DREAM++** (IEEE S&P 2016), **rev.ng Combing** (ACM ASIACCS 2020) & **SAILR** (USENIX Security 2024) | S. Enders, K. Yakdan, E. Padilla; A. Gussoni, A. Di Federico, P. Fezzardi; Z. L. Basque, R. Wang, Y. Shoshitaishvili et al. | Local predicate simplification and bounded text-level tail-exit `goto` cleanup inspired by structuring research | `src/analysis/cf_mba_simplifier.py` |
| **FidelityGPT** (NDSS 2026, `arXiv:2510.19615`) | Z. Zhou, X. Li, Y. Li et al. | Distortion-pattern RAG repair hints (magic-number division, `CONCAT`/`SUB`/IDA macros, scaled array indexing, jump tables) and dead variable-dependency pruning | `src/analysis/qbindiff_aligner.py` |

### Type, Struct, Class & Module Reconstruction

| Paper & Venue | Authors | Implemented Technique in Angerona | Module |
| --- | --- | --- | --- |
| **TypeForge** (IEEE S&P 2025), **RecStruct** (USENIX Security 2026), **ReSym** (ACM CCS 2024 Dist.), **Idioms** (NDSS 2026), **GenNm** (NDSS 2025) & **rev.ng DLA2** | Y. Wang, R. Liang, K. Chen et al.; Y. Chen, J. Wang et al.; D. Xie, X. Xu, L. Tan, X. Zhang; L. Dramko, C. Le Goues, E. J. Schwartz; A. Di Federico, P. Fezzardi | Interprocedural Type Flow Graph, Stack-Driven Nested Struct Unification, joint code+UDT prediction, call-graph signature propagation, and O(k) double-elimination struct tournament | `src/analysis/type_flow_unifier.py`, `src/analysis/resym_solver.py`, `src/analysis/qbindiff_aligner.py` |
| **STRIDE** (`arXiv:2407.02733`) | H. Green, E. J. Schwartz, C. Le Goues, B. Vasilescu | Zero-LLM CPU contextual n-gram token-window variable type inference | `src/analysis/oss_controlblock_filter.py` |
| **SLaDe / Psyche-C** (IEEE/ACM CGO 2024, `arXiv:2305.12520`) | J. Armengol-Estapé, M. F. P. O'Boyle, C. Cummins | Compiler-driven type-stub closure synthesizing missing `typedef`/struct stubs from GCC/Clang diagnostics | `src/analysis/qbindiff_aligner.py` |
| **CLASScanner** (ISSTA 2026) | J. Wang, C. Zhang et al. | Interprocedural C++ Object Flow Graph (`this`-pointer tracking) recovering non-polymorphic classes without RTTI or vtables | `src/analysis/qbindiff_aligner.py` |
| **BinStruct** (ASE 2025) | Y. Zhang, Z. Xu, Y. Liu | Static call-graph, shared-struct, and domain-affinity clustering recovering coherent `.c`/`.h` project modules | `src/analysis/type_flow_unifier.py` |
| [SK²Decompile](https://arxiv.org/abs/2509.22114) and [LLM4Decompile](https://aclanthology.org/2024.emnlp-main.203/) | H. Tan, W. Li, X. Tian et al. and H. Tan, Q. Luo, J. Li, Y. Zhang | Optional identifier naming screened by a token heuristic and behavioral retesting, plus separate build and re-execution results | `src/analysis/decompile_prep.py`, `src/analysis/reconstructor.py` |

### Equivalence Verification, Symbolic Feedback & Ranking

| Paper & Venue | Authors | Implemented Technique in Angerona | Module |
| --- | --- | --- | --- |
| **SymDec** (`arXiv:2611.18892`) & **D-Helix** (USENIX Security 2024) | Y. Hu, X. Wang, K. Leach; M. Zou, A. Bianchi, D. Tian et al. | Coverage-guided `angr` symbolic seed discovery (including branchless `cmov` ITE cracking) confirmed by concrete Unicorn/GDB machine-code replay | `src/analysis/symdec_oracle.py`, `src/analysis/binary_bequiv.py` |
| **Decompile-Diverge** (`arXiv:2609.05370`) | C. Liu, E. Raff, K. Micinski | Automated silent vulnerability-erasure guard preventing LLMs from sanitizing original unsafe sinks (`strcpy`, `gets`, `sprintf`, format strings) during reconstruction | `src/analysis/symdec_oracle.py`, `src/analysis/reconstructor.py` |
| **D-LiFT** (NDSS 2026, `arXiv:2506.10125`), **R2I** (ACM FSE 2024) & **Walking The Last Mile** (ACM CCS 2025) | M. Zou, H. Cai, Z. L. Basque, R. Wang, D. Xu; H. Eom, H. Koo, S. Hwang; J. Wiedemeier, S. K. Cha | Quantitative decompiled-C readability scoring (`R2I`) strictly gated inside lexicographic accuracy-first `D-Score` ranking (`Compile -> Behavior -> Vuln-Preserved -> StructDiff -> R2I`) | `src/analysis/decompile_prep.py`, `src/analysis/reconstructor.py` |
| **PCodeTrans** (ASE 2026, `arXiv:2603.14855`), **Basil** (FMCAD 2026), **TraceDis** (NDSS BAR 2024) & **FuzzFlesh** (ECOOP 2025) | Y. Cui, Z. Gao, C. Zhang; A. Michael, N. Coughlin, K. Winter; L. Akbar, Z. Liang, R. Yap; A. Gorzynski, A. F. Donaldson | Lockstep breakpoint-matched Unicorn differential tracing pinpointing causal heap-write divergence, conditional SP-balance/bounds assertions, dynamic basic-block coverage audit, and randomized CFG stress vectors | `src/analysis/insitu_trace_verifier.py` |
| **codealign** (ACM TOSEM 2025, `arXiv:2501.04811`) & **PRD** (IEEE TDSC 2025) | L. Dramko, C. Le Goues, E. J. Schwartz; P. Reiter, W. Weimer, R. Wang, S. Forrest | Per-region localized diff hints and standalone Partially Recompilable Decompilation function slices with weak ABI stubs | `src/analysis/per_region_equiv.py`, `src/analysis/insitu_trace_verifier.py` |

### OSS Matching, Binary Alignment, Reconciliation & Security Evidence

| Paper & Venue | Authors | Implemented Technique in Angerona | Module |
| --- | --- | --- | --- |
| **CENTRIS** (ICSE 2021), **SBridge** (ACM FSE 2026, `arXiv:2606.28058`), **WARP** & **BSim** | S. Woo, H. Lee, H. Yang; Vector 35; NSA Research | Unique-component OSS filtering, inlining-resilient cross-domain control-block matching, and structural UUIDv5 block GUIDs | `src/analysis/oss_controlblock_filter.py` |
| **FunProbe** (ESEC/FSE 2023), **SURI** (ASPLOS 2025) & **Kerberoid** (ACM CCS 2019 / EMSE 2023) | S. Kim, H. Kim, S. K. Cha; H. Kim et al. | Structural-hint function boundary reconciliation (`endbr64` Intel CET anchors, call targets, prologues) and `R2I`-guided IDA+Ghidra multi-decompiler stitching | `src/analysis/oss_controlblock_filter.py` |
| **QBinDiff** (CAID / ComplexNetworks 2024) & **LENA** (IEEE TSE Oct 2026) | R. Cohen, R. David, R. Mori; M. Amouei, B. C. M. Fung | Damped belief-propagation call-graph Network Alignment and neutralized-assembly similarity across register/compiler shifts | `src/analysis/qbindiff_aligner.py` |
| **CLAP** (ISSTA 2024, `arXiv:2402.16928`) & **BINREX** (USENIX Security 2026) | H. Wang, C. Zhang; Y. Liu, Y. Zhang et al. | Zero-shot algorithm idiom retrieval (FNV-1a, CRC32, TEA/XTEA, RC4, SHA-256, VM dispatchers) and verifiable read-only Ghidra/IDAPython query plan synthesis | `src/analysis/qbindiff_aligner.py` |
| **Project Ire** (Black Hat USA 2025), **QueryX** (IEEE S&P 2023), **DAFL** (USENIX Security 2023) & **ATLANTIS** (`arXiv:2509.14589`) | Microsoft Research; H. Han, B. Pak, I. Yun; T. Kim, J. Choi, K. Heo, S. K. Cha; T. Kim et al. | Reconstructed-source corroboration with address and function-quality hints, ordered callback queries with backward data-dependency slicing, and two-phase finding deduplication | `src/analysis/evidence_chain_gate.py`, `src/analysis/insitu_trace_verifier.py` |

### Hardened, Packed, Encrypted & Stripped Production Binaries

| Paper & Venue | Authors | Implemented Technique in Angerona | Module |
| --- | --- | --- | --- |
| **OmniUnpack** (ACSAC 2007), **BinUnpack** (ACM CCS 2018), **API-Xray** (USENIX Security 2021) & **Pinicorn** (Electronics 2024) | L. Martignoni, M. Christodorescu, S. Jha; B. Cheng, J. Ming et al.; G. Lee, H. Cho et al. | Multi-layer Unicorn W^X OEP hunter with dynamic payload dumping and fault-tolerant API trampoline micro-execution resolving indirect/hashed imports | `src/analysis/packed_crypto_analyzer.py` |
| **FLARE FLOSS v2/v3**, *Automated Detection of String Deobfuscation Functions* (2025) & **Symbion** (IEEE CNS 2020) | W. Ballenthin, M. Raabe; K. A. Edie; F. Gritti, G. Vigna, C. Kruegel et al. | Per-binary z-score ranking of string decryption stubs and Unicorn pre/post memory diffing recovering runtime-decrypted plaintext & tight strings | `src/analysis/packed_crypto_analyzer.py` |
| **Where's Crypto?** (USENIX Security 2021), **K-Hunt++** (ACM CheckMATE 2024), **FoC** (ACM TOSEM 2025) & **CREBench** (COLM 2026, `arXiv:2604.03750`) | C. Meijer, V. Moonsamy, J. Wetzels; T. Faingnaert, B. De Sutter; X. Shang, S. Cheng et al.; B. Chen, T. He et al. | Constant-independent ARX/SPN/stream crypto loop identification and key/IV exposure classification (`hardcode_plain`, `fragmented_build`, `weak_prng_seeded`) | `src/analysis/packed_crypto_analyzer.py` |
| *Finding Anti-Debugging Routines in Arm-Linux via Hardware Tracing* (Sci. Rep. 2024), **BluePill** (IEEE TIFS 2020), **HALY** (IEEE EuroS&P 2025), **HyperEvade** (JOT 2026), **PackHero** (DIMVA 2025) & **PackGenome** (ACM CCS 2023) | Y. Park, S. Choi et al.; D. C. D'Elia, L. Cavallaro; M. Steinböck, M. Lindorfer; B. Ruytenberg, M. S. Karvandi; M. Di Gennaro, S. Zanero; S. Li, J. Ming, C. Jia | Instruction/IR anti-debug/timing/anti-VM scanner, clean-vs-debugged differential trace branch locator, WL entry-point CFG packer fingerprinting, and invariant YARA gene rule synthesis | `src/analysis/packed_crypto_analyzer.py` |
| **GoReSym**, **Redress**, **GoResolver** (2025) & *Memory Forensics for Go Malware* (DFRWS 2026, `arXiv:2605.14020`) | S. Eckels; J. Kennedy; K. Raimbaud, P. Rascagneres; H. Ali, A. Case, I. Ahmed | Pure-Python `.gopclntab` & `.go.buildinfo` parser recovering stripped Go function symbols, source files, runtime/stdlib filtering, and `regabi` ABI hints | `src/analysis/prod_binary_recovery.py` |
| **Oxidizer** (IEEE S&P 2026), *Stripped but not Silent* (2026), **Ruby** (DSN 2026, `arXiv:2211.00111`) & `cargo-auditable` | Y. Liu, Z. L. Basque, R. Wang et al.; Y. Wang, P. Legg et al.; X. Cheng, T. Kim et al. | Stripped Rust `.dep-v0` dependency parsing, Cargo `.rodata` panic/crate attribution, `dyn Trait` vtable discovery, and `unsafe`-idiom hotspot flagging | `src/analysis/prod_binary_recovery.py` |
| *SoK: Binary Disassembly* (IEEE S&P 2021), *Exception Handling for Function Detection* (DSN 2021), *Let Me Unwind That For You* (NDSS 2023), **iHunter** (USENIX Security 2024) & *Pointer Authentication on Apple M1* (USENIX Security 2023) | C. Pang, J. Xu et al.; V. Duta, C. Giuffrida et al.; D. Liu, L. Xing et al.; Z. Cai, K. Ren et al. | ELF `.eh_frame` DWARF CFI / `.gcc_except_table` & Windows PE `.pdata` / `GuardCF` unwind boundary extraction, plus pure-Python Mach-O Objective-C & Swift 5+ runtime metadata parsing with ARM64e PAC stripping | `src/analysis/prod_binary_recovery.py` |

## Git hygiene and review

The repository tracks application source, tests, source fixtures and reviewer
documentation. Local credentials, workspaces, raw logs, target binaries and
internal notes remain ignored. Public author/license attribution is preserved.

```bash
git status --short
python scripts/check_git_hygiene.py --staged
python scripts/check_git_hygiene.py --history
```

The checker scans actual Git blobs, rejects tracked private/ignored paths, and
prints finding locations without credential values. Install the pre-commit guard
with `bash scripts/install-git-hooks.sh`. Exact hash-bound exceptions document
synthetic scanner test fixtures. Pattern checks cannot recognize every secret
format; review changes before publishing. See [Git sharing policy](docs/SHARING.md).

Project license: [MIT](LICENSE). Bundled website fonts retain their
[SIL Open Font License](frontend/public/fonts/OFL.txt).
