# Global Binary Reverse Engineering, AI/LLM Decompilation & Source Reconstruction Research Compendium (2020–2026)

> **Purpose:** Country-wide survey of academic, national/defense, and industry research laboratories across **USA, China (Mainland/HK/Macau/SG-China), South Korea, and Europe/Global** building binary reverse engineering, AI/LLM decompilation, type/struct/class recovery, recompilable source reconstruction, binary diffing, and automated vulnerability analysis frameworks — paired with a direct gap analysis and engineering implementation plan for **Angerona**.
>
> **Verification Standard:** All institutions, researchers, papers, venues, years, and arXiv/DOI identifiers cataloged below were web-verified (2020–2026; seminal pre-2020 anchors such as `rev.ng`, `DREAM`, `DEBIN`, `B2R2`, and `TIE` are explicitly tagged where they anchor 2020–2026 work).

---

## Table of Contents

1. [Executive Synthesis: Global Convergence (2024–2026)](#1-executive-synthesis-global-convergence-20242026)
2. [Critical Attribution & Provenance Corrections](#2-critical-attribution--provenance-corrections)
3. [Part A — United States (USA) Research Landscape](#3-part-a--united-states-usa-research-landscape)
4. [Part B — China (Mainland, HK, Macau & SG-China Joint) Research Landscape](#4-part-b--china-mainland-hk-macau--sg-china-joint-research-landscape)
5. [Part C — South Korea Research Landscape](#5-part-c--south-korea-research-landscape)
6. [Part D — Europe & Global Research Landscape](#6-part-d--europe--global-research-landscape)
7. [Gap Analysis Matrix: Global SOTA vs. Angerona](#7-gap-analysis-matrix-global-sota-vs-angerona)
8. [Cross-Country SOTA Upgrades Implemented in Angerona](#8-cross-country-sota-upgrades-implemented-in-angerona)

---

## 1. Executive Synthesis: Global Convergence (2024–2026)

Across nearly **100 research groups** spanning North America, East Asia, Europe, and Oceania, binary source reconstruction research underwent a decisive paradigm shift between 2024 and 2026. Rather than treating AI decompilation as single-shot text translation scored by BLEU/CodeBLEU, leading labs in every region independently converged on **six foundational architectural principles**:

1. **Recompilability Alone Is a Trap — Behavioral & Symbolic Equivalence Must Gate Everything.**
   - Syracuse/CrowdStrike (**`Decompile-Diverge`**, 2026) proved that aggressive LLM decompilers often boost compilation rates while silently altering logic or **accidentally erasing/patching real security vulnerabilities** (4.9%–13% divergence even on unit-test-passing outputs).
   - Vanderbilt (**`SymDec`**, 2026), Purdue (**`D-Helix`**, USENIX Sec '24), Tsinghua (**`PCodeTrans`**, ASE '26), Imperial College (**`FuzzFlesh`**, ECOOP '25), and Univ. of Queensland (**`Basil`**, FMCAD '26) all proved that **symbolic branch-input discovery + concrete machine-code replay confirmation** is required to verify semantics faithfully without symbolic false positives.
2. **Decouple Structural Fidelity from Cosmetic Readability (`Skeleton -> Skin` & Lexicographic `D-Score`).**
   - SUSTech/HKPolyU (**`SK²Decompile`**, ICLR '26), IIE-CAS (**`DeGPT` MSSC**, NDSS '24), Purdue/ASU (**`D-LiFT`**, NDSS '26), and CUMT (**`CoDe-R` DDPF**, IJCNN '26) demonstrated that asking an LLM to fix control flow, types, and semantic naming in one unconstrained pass creates a conflicting objective.
   - The winning pattern: verify **Compile + Behavioral + Structural equivalence FIRST**, rank candidates lexicographically (`D-Score`: Accuracy strictly gates Readability via SKKU's **`R2I`** AST readability metric, FSE '24), apply AST/MSSC-checked cosmetic naming second, and provide a **Dynamic Dual-Path Fallback (DDPF)** so aggressive rewrites never leave a function uncompilable.
3. **Deterministic Pre-Processing Dramatically Cuts LLM Cost & Improves Accuracy.**
   - Fraunhofer FKIE (**`DEFLATE-D`**, SURE '26) proved that stripping whitespace, boilerplate comments, and redundant casts saves **20%–60% LLM tokens** with zero semantic loss.
   - Univ. of Zaragoza + Ruhr Univ. Bochum (**NDSS BAR '26**) proved that **Halstead complexity** (not cyclomatic complexity) predicts LLM decompilation difficulty, enabling adaptive routing of simple vs. complex functions across fast vs. flagship reasoning models, while hybrid high-level C + targeted disassembly outperforms either alone.
   - ASU (**`SAILR`**, USENIX Sec '24), SJTU/Tsinghua (**`ALT4Decompile`**, 2025), and HIT (**`ReF Decompile`**, 2025) showed that pre-structuring loops, jump labels, and callee signatures boosts downstream accuracy substantially.
4. **Interprocedural Type & Struct Recovery Must Run Before/Alongside the LLM.**
   - IIE-CAS (**`TypeForge`**, IEEE S&P '25), Sichuan Univ. (**`RecStruct`**, USENIX Sec '26), Purdue (**`ReSym`**, ACM CCS '24), CMU (**`Idioms`**, NDSS '26), Politecnico di Milano (**`rev.ng` DLA2**), and Tsinghua (**`CLASScanner`**, ISSTA '26) converged on building an **interprocedural Type Flow Graph / offset-stack unification pass** to recover consistent composite structs and nested types across call boundaries rather than letting isolated function prompts hallucinate conflicting layouts.
5. **Scale Beyond Single Functions to Whole Projects & OSS Filtering.**
   - Korea Univ. (**`CENTRIS`**, ICSE '21; **`SBridge`**, ACM FSE '26) and SKKU (**NDSS '26**) showed that real-world binaries contain heavy OSS reuse and `-O3` function inlining, requiring control-block matching to avoid wasting analysis on library boilerplate.
   - NTU Singapore (**`BinStruct`**, ASE '25) showed how combining call-graph, shared-struct, and string affinity recovers coherent `.c`/`.h` module boundaries instead of dumping all functions into one flat file.
6. **Evidence-Grounded Multi-Agent Orchestration Beats Monolithic Agents.**
   - DARPA AIxCC 2025 winners — Team Atlanta (**`ATLANTIS`**, Georgia Tech + Samsung Research + KAIST + POSTECH, 1st Place), Trail of Bits (**`Buttercup`**, 2nd Place), Theori (**`RoboDuck`**, 3rd Place) — alongside Microsoft Research (**`Project Ire`**, Black Hat '25, Computable Evidence Chain) and Google Project Zero/DeepMind (**`Big Sleep`**) proved that pairing specialized agents with deterministic compilers, fuzzers, symbolic engines, and verifiable evidence chains delivers near-zero false positives.

---

## 2. Critical Attribution & Provenance Corrections

During literature verification, several widely repeated misattributions in community blogs/surveys were identified and corrected here:

| System / Researcher | Frequent Misattribution | Verified True Attribution |
|---|---|---|
| **VarBERT** (IEEE S&P '24) | CMU | **Arizona State University (SEFCOM)** — Pal, Basque, Shoshitaishvili, Doupé, Wang et al. |
| **DecGPT → DecLLM** (ISSTA '25) | CUHK / ASE '23 | **HKUST + Tencent Security Keen Lab** — Wong, Wu, Wang, Tang, Nie et al. (`arXiv:2310.06530` → PACMSE ISSTA '25) |
| **NERO** (OOPSLA '20) | ETH Zurich SRI | **Technion (Israel)** — David, Alon, Yahav (`arXiv:1902.09122`). ETH SRI authored **DEBIN** (CCS '18). |
| **D-ARM** (IEEE S&P '23) | KAIST SoftSec | **Purdue University** — Ye, Zhang, Shi, Xiangyu Zhang |
| **B2SFinder** (ASE '19) | Korea University | **Chinese Academy of Sciences (CAS)** — Feng et al. |
| **DecompileBench** vs. **Decompile-Bench** | Conflated as one benchmark | **Two distinct benchmarks:** `DecompileBench` (ACL '25 Findings, **Tsinghua/IIE-CAS**, 23.4K funcs, `arXiv:2505.11340`) vs. `Decompile-Bench` (NeurIPS '25, **SUSTech/HKPolyU**, 2M binary-source pairs, `arXiv:2505.12668`) |
| **Kexin Pei** | Attributed solely to one school | Produced `XDA` (NDSS '21), `StateFormer` (FSE '21), `Trex`, `SymLM` (CCS '22) at **Columbia Univ.**; now faculty at **Univ. of Chicago** (`EditLord` ICML '25, `Symbolon` '26) |
| **HexT5** (ASE '23) & **ByteTR** (TOSEM '25/'26) | HKUST / CUHK | **USTC** — Shaoyin Cheng, Weiming Zhang, Nenghai Yu et al. |
| **JongHyup Lee** (`TIE`, `MeanDiff`) | Pusan National Univ. | **Gachon University** (formerly CMU, KNUT, Yonsei) |
| **Nova** (ICLR '25), **GenNm** (NDSS '25), **D-LiFT** (NDSS '26), **PalmTree** (CCS '21) | Grouped under Mainland China | Led by Chinese researchers at **US universities** (Purdue / UIUC / ASU / UC Riverside) |

---

## 3. Part A — United States (USA) Research Landscape

### A.1 Academic Research Labs (27 Institutions)

| University / Lab | Lead Researchers | Verified Flagship Works (2020–2026) | Core Technical Focus |
|---|---|---|---|
| **Carnegie Mellon Univ.** (CyLab / SEI / squaresLab) | Edward J. Schwartz, Claire Le Goues, Bogdan Vasilescu, Luke Dramko, Graham Neubig | **DIRTY** (USENIX Sec '22), **STRIDE** (`arXiv:2407.02733`), **codealign** (`arXiv:2501.04811`, ACM TOSEM '25), **Idioms** (NDSS '26, `arXiv:2502.04536`) | Neural decompilation w/ UDTs (`REALTYPE`), fast CPU n-gram typing (>210× DIRTY), fine-grained SSA+CFG equivalence alignment *(lineage: TIE '11, Phoenix '13, OOAnalyzer '18)* |
| **Arizona State Univ.** (SEFCOM / Shellphish) | Yan Shoshitaishvili, Ruoyu "Fish" Wang, Adam Doupé, Tiffany Bao, Zion Leonahenahe Basque | **SAILR** (USENIX Sec '24), **VarBERT** (IEEE S&P '24), **TYGR** (USENIX Sec '24), **PRD** (IEEE TDSC '25), **Decompiling the Synergy** (NDSS '26 Dist.), **Oxidizer** (IEEE S&P '26), **D-LiFT** (NDSS '26), **BinSync**, **ARTIPHISHELL** (AIxCC '25) | Compiler-aware CFG structuring (`angr`), GNN/LLM type & symbol recovery, Rust decompilation, human-LLM SRE teaming, autonomous CRS |
| **Purdue Univ.** (PurSec / PurS3) | Xiangyu Zhang, Lin Tan, Dave (Jing) Tian, Antonio Bianchi, Dongyan Xu, Aravind Machiry, Danning Xie, Xiangzhe Xu, Zhuo Zhang, Muqi Zou | **OSPREY** (IEEE S&P '21), **D-ARM** (IEEE S&P '23), **D-Helix** (USENIX Sec '24), **ReSym** (ACM CCS '24 Dist.), **TYGR** (USENIX Sec '24), **Nova** (ICLR '25), **GenNm** (NDSS '25), **D-LiFT** (NDSS '26, `arXiv:2506.10125`) | Probabilistic & neuro-symbolic struct/var recovery, Prolog cross-function constraint solving, symbolic decompiler testing, GRPO RL decompiler fine-tuning |
| **Univ. of Pennsylvania** | Mayur Naik, Rajeev Alur | **TYGR** (USENIX Sec '24, w/ ASU, Google, Purdue) | Neuro-symbolic program analysis & GNN binary type inference |
| **Vanderbilt Univ.** | Kevin Leach, Yuxin Hu, Xiaohan Wang | **SymDec** (`arXiv:2611.18892`, Nov '26) | Coverage-guided symbolic feedback + concrete replay-confirmed iterative LLM decompilation repair |
| **Syracuse Univ.** (+ CrowdStrike) | Kristopher Micinski, Chang Liu, Edward Raff | **Decompile-Diverge** (`arXiv:2609.05370`, Sep '26) | Differential fuzzing oracle proving semantic drift & silent vulnerability erasure in LLM decompilers |
| **Georgia Institute of Technology** | Taesoo Kim, Brendan Saltaformaggio, Wenke Lee, Hyesoon Kim | **ATLANTIS** / Team Atlanta (`arXiv:2509.14589`, **1st Place DARPA AIxCC '25**), **CuLifter** ('26) | Autonomous vulnerability discovery & patching CRS; GPU SASS-to-LLVM typed lifting |
| **Columbia Univ.** | Junfeng Yang, Baishakhi Ray, Vasileios Kemerlis (now Brown), Kexin Pei | **Egalito** (ASPLOS '20), **XDA** (NDSS '21), **StateFormer** (ESEC/FSE '21), **Trex**, **SymLM** (ACM CCS '22) | Layout-agnostic binary recompilation, execution-aware pretraining, transfer-learning disassembly & type inference |
| **Univ. of Chicago** | Kexin Pei | **EditLord** (ICML '25), **Symbolon** ('26), **TopoVerus** (NeurIPS '26) | Learned code transformation rules, ML-guided symbolic execution, formal verification repair |
| **Ohio State Univ.** (SecLab) | Zhiqiang Lin, Xin Jin, Linxi Jiang | **SymLM** (ACM CCS '22), **SymGen** (NDSS '25) | Execution-aware embeddings & LoRA domain-adapted generative function name recovery |
| **UC Riverside** | Heng Yin, Xuezixiang Li, Sheng Yu, Yue Duan | **DeepBinDiff** (NDSS '20), **PalmTree** (ACM CCS '21), **DeepDi** (USENIX Sec '22), **ALMOND** (ISSTA '25), **Neurosymbolic Disassembly** (ACM CCS '26) | Assembly language models, RGCN disassembly, binary diffing, 0-shot obfuscation detection |
| **UC Berkeley** (Berkeley RDI) | Alvin Cheung, Sanjit Seshia, Dawn Song | **Metalift / LLMLift** (NeurIPS '24, `arXiv:2406.03003`), **CyberGym** ('25), **CyberGym-E2E** (ICML '26) | CEGIS + LLM verified code lifting/transpilation; large-scale real-world security agent benchmarks |
| **Stanford Univ.** (Centaur Lab) | Alex Aiken, Clark Barrett, Dan Boneh, Anjiang Wei | **EquiBench** (EMNLP '25, `arXiv:2502.12466`), **cvc5**, **Clover** | Semantic equivalence checking benchmarks (incl. x86-64 asm), SMT solving, verifiable synthesis |
| **Univ. of Michigan** | Westley Weimer, Pemma Reiter, Hui Jun Tay | **PRD** (*Partially Recompilable Decompilation*, IEEE TDSC '25, w/ ASU) | Targeted function-level binary decompilation, repair, and binary-level patching |
| **Univ. of Utah** | John Regehr, Zhengyang Liu (w/ MSR & SNU) | **Alive2** (PLDI '21 Dist. Paper) | SMT-backed bounded translation validation for LLVM IR |
| **UC Irvine** | Michael Franz, Anil Altinay | **BinRec** (EuroSys '20, w/ VU Amsterdam) | Dynamic trace-based binary lifting to LLVM IR & recompilation bypassing static obfuscation |
| **Stony Brook Univ.** | R. Sekar, Michalis Polychronakis, Soumyakant Priyadarshan | *Accurate Disassembly Without Compiler Metadata* (ASPLOS '23) | Metadata-free accurate disassembly & binary lifting/rewriting |
| **Penn State Univ.** | Gang Tan, Dinghao Wu, Sun Hyoung Kim | **Binpointer** (CC '22), *Refining Indirect Call Targets* (NDSS) | Sound/scalable binary-level pointer analysis & indirect-call type refinement |
| **NYU Tandon** | Brendan Dolan-Gavitt, Hammond Pearce (now UNSW), Ramesh Karri | *Pop Quiz! Can an LLM Help With Reverse Engineering?* (`arXiv:2202.01142`, '22) | Foundational evaluation of LLMs for binary comprehension & vulnerability spotting |
| **Univ. of Maryland** (+ Tufts/Syracuse) | Michelle Mazurek, Daniel Votipka, Jeffrey Foster | *Observational Investigation of Reverse Engineers' Processes* (USENIX Sec '20) | Empirical modeling of human RE workflows (overview, scanning, experimentation) |
| **UC Santa Barbara** (SecLab / ACTION) | Giovanni Vigna, Christopher Kruegel | **ChainReactor** (USENIX Sec '24), **ARTIPHISHELL** (AIxCC '25) | Automated binary/exploit analysis & NSF ACTION AI security |
| **Northwestern Univ.** | Xinyu Xing | **LLM-Fuzzer** (USENIX Sec), automated vuln repair & binary greybox fuzzing | AI-assisted fuzzing, binary security, and automated patching |
| **UMBC** (KAI2 Lab) | Peyman Najafirad, Elias Bou-Harb, Dylan Manuel | **DeBinVul** (`arXiv:2411.04981`, Nov '24) | Benchmarking LLMs for vulnerability analysis on decompiled binaries |
| **Texas A&M Univ.** | Guofei Gu, Jeff Huang | *All You Need Is A Fuzzing Brain* (DARPA AIxCC Finalist, '25) | Autonomous AI fuzzing & vulnerability discovery CRS |
| **UW–Madison** | Thomas Reps, Somesh Jha | Interprocedural binary/static dataflow, CFLOBDDs, SemGuS ('20–'25) | Formal static analysis & synthesis foundations (close GrammaTech collaboration) |
| **UIUC** | Grigore Roșu, Vikram Adve, Lingming Zhang, Gang Wang | Formal **K-framework x86-64 semantics**, LLVM foundations | Executable formal ISA semantics used in binary translation validation |
| **MIT** (CSAIL) | Armando Solar-Lezama, Martin Rinard | Neurosymbolic synthesis, *CompCert4Lean* ('26), *EquiBench* collab | Verified compiler/program synthesis *(binary-specific MIT work sits at MIT Lincoln Lab)* |

### A.2 US National / Defense Labs & Industry Research Labs

| Category | Organization | Flagship Systems / Papers (2020–2026) | Core Contribution |
|---|---|---|---|
| **National / Defense** | **NSA Research** | **Ghidra** P-Code Decompiler & **BSim** (2023–2025) | Open-source decompiler; BSim CFG/DFG feature vectors for fuzzy binary matching |
| **National / Defense** | **MIT Lincoln Lab** | **Penguin** (NDSS BAR '25), **PANDA** | Architecture-neutral dynamic binary analysis, record-replay, firmware rehosting |
| **National / Defense** | **GrammaTech** | **Ddisasm** (USENIX Sec '20 Dist.) & **GTIRB** | Soufflé Datalog reassemblable disassembly & protobuf binary IR |
| **National / Defense** | **Galois, Inc.** | **Macaw** (PACMPL '24, `arXiv:2407.05063`), **Reopt**, **Crucible/SAW** | Typed Haskell binary analysis, x86-64→LLVM lifting with SMT soundness proofs |
| **National / Defense** | **Sandia / LLNL / SRI** | **Oxide** (Sandia), **ROSE** (LLNL), SRI deobfuscation | Distributed multi-engine binary analysis meta-frameworks & O0–O3 fidelity assurance |
| **Industry** | **Google Project Zero & DeepMind** | **Project Naptime** ('24) → **Big Sleep** (SQLite 0-day Nov '24; CVE-2025-6965) | Agentic LLM bug hunter w/ Code Browser, ASan Debugger, Python sandbox & Crash Controller |
| **Industry** | **Microsoft Research & Defender** | **Project Ire** (Black Hat USA '25 → Defender Binary Analyzer) | Autonomous Ghidra/angr RE agent w/ **Computable Evidence Chain** (0.98 precision / 0.83 recall on Windows drivers) |
| **Industry** | **Trail of Bits** | **Remill / Anvill / Rellic** & **Buttercup** (**2nd Place DARPA AIxCC '25**) | Machine code → LLVM → goto-free C; multi-agent CRS (28 vulns, 19 valid patches) |
| **Industry** | **Meta FAIR** | **Meta LLM Compiler** (`arXiv:2407.02524`, '24) & **SLaDe** (CGO '24 w/ Edinburgh) | 7B/13B foundation models trained on 546B LLVM-IR/asm tokens (45% round-trip disassembly) |
| **Industry** | **Vector 35** | **Binary Ninja** (LLIL/MLIL/HLIL), **WARP**, **Sidekick** (BNQL + MCP) | UUIDv5 basic-block/function GUID library matching (WARP); agentic RE query language |
| **Industry** | **CrowdStrike** | **Large Byte Model (LBM)** (`arXiv:2606.02834`, '26) & **Decompile-Diverge** ('26) | Byte-native LLM operating directly on raw binary bytes; differential fuzzing audit |
| **Industry** | **Anthropic** (Frontier Red Team) | Autonomous firmware/binary auditing ('25–'26: EDK II CVE-2026-97631, QUIC CVE-2026-33096) | End-to-end Ghidra/source-assisted RE, logic reconstruction & patch verification |

### A.3 USA Breakthrough Algorithms Relevant to Angerona

- **CMU `DIRTY` / `STRIDE` / `codealign` / `Idioms`:** Jointly predicting C code + UDT `struct`/`typedef` definitions (`Idioms`, NDSS '26), CPU-only n-gram typing 210× faster than Transformers (`STRIDE`), and SSA+CFG control-dependence instruction alignment (`codealign`, ACM TOSEM '25).
- **ASU `SAILR` / `VarBERT` / `TYGR` / `PRD` / `Oxidizer`:** Undoing compiler jump-threading/tail-duplication prior to structuring (`SAILR`, USENIX Sec '24) instead of destructive goto-less rewriting; targeted function-slice recompilation (`PRD`, IEEE TDSC '25).
- **Purdue `ReSym` / `D-Helix` / `GenNm` / `D-LiFT`:** Splitting variable/struct prediction (`VarDecoder` + `FieldDecoder`) reconciled globally via Prolog constraints (`ReSym`, CCS '24); propagating call-graph context (`GenNm`, NDSS '25); **lexicographic `D-Score` accuracy-gated reward** (`Compile -> Semantic Equiv -> Readability`, `D-LiFT`, NDSS '26).
- **Vanderbilt `SymDec` & Syracuse/CrowdStrike `Decompile-Diverge`:** Coverage-guided symbolic path exploration + **concrete machine-code replay confirmation** to eliminate symbolic false positives (`SymDec`, found bugs in 4.5% of unit-test-passing candidates) + guarding against silent vulnerability erasure (`Decompile-Diverge`, 4.9%–13% divergence).

---

## 4. Part B — China (Mainland, HK, Macau & SG-China Joint) Research Landscape

### B.1 Mainland China Universities & CAS Institutes (18 Institutions)

| Institution / Lab | Lead Researchers | Verified Landmark Systems / Papers | Venue & Year | Core Focus |
|---|---|---|---|---|
| **IIE-CAS & UCAS** | Kai Chen, Ruigang Liang, Peiwei Hu, Bolun Zhang, Limin Sun, Wei Huo, Shouguo Yang | **DeGPT**, **TypeForge**, **Tady** (w/ THU), **BinQuery**, **BinEnhance**, **Asteria-Pro**, **Robin**, **BinAtlas/BinAres** (w/ NTU), **XLoc** (w/ NTU) | NDSS '24, IEEE S&P '25, USENIX Sec '25, NDSS '25, ISSTA '25, TOSEM '23, ASE '25, OOPSLA '26 | 3-role LLM decompiler optimization + MSSC, TFG + LLM tournament struct recovery, PDT-constrained neural disassembly |
| **Tsinghua Univ.** (VUL337 / NISL) & **Zhongguancun Lab** | Chao Zhang, Jianwei Zhuge, Han Qiu, Yu Jiang, Dan Li, Hao Wang, Zeyu Gao, Yuxin Cui, Puzhuo Liu | **jTrans**, **kTrans**, **CLAP**, **DecompileBench**, **PCodeTrans**, **AutoDecompiler**, **CLASScanner**, **LATTE**, **DISPATCH** | ISSTA '22/'24, ACL '25 Findings, USENIX Sec '25, TOSEM/ASE '25, ASE '26, ISSTA '26, `arXiv:2606.16162` | NL-aligned assembly embeddings (195M pairs), **in-situ hot-swap differential tracing (>99.5% consistency)**, stage-aware RL multi-turn decompilation, C++ Object Flow Graph recovery |
| **SUSTech** (+ **HKPolyU** Joint Group) | Yuqun Zhang, Jing Li, Hanzhuo Tan, Qi Luo | **LLM4Decompile (V1/V2 End & Ref)**, **Decompile-Bench**, **SK²Decompile**, **BinaryAI** (w/ Tencent Keen) | ICSE '24, EMNLP '24, NeurIPS '25, ICLR '26 | Flagship open-weight decompilation LLMs, 2M-pair dataset, **Two-Phase Skeleton→Skin RL decompilation** |
| **Shanghai Jiao Tong Univ. (SJTU)** | Zhi Xue, Libo Chen, Beijun Shen, Xiaodong Gu, Juanru Li | **SaTC**, **HermesSim** (w/ Ant), **LibvDiff** (w/ CAS), **ALT4Decompile** (`arXiv:2509.14646`) | USENIX Sec '21/'24, ICSE '24, arXiv '25 | Firmware taint, Semantics-Oriented Graph BCSD, C-aligned **Abstract Loop Tree (ALT)** for LLM decompilation |
| **Fudan Univ.** | Min Yang, Yuan Zhang, Zhemin Yang, Bihuan Chen, Yuzhe Liu | **BinXray**, **FirmRec**, **FirmCross**, **BINREX** (w/ Tencent Keen), **VulWeaver** | ISSTA '20, ACM CCS '24, NDSS '26, USENIX Sec '26 | **Agentic IDAPython synthesis + verifiable reasoning (`BINREX`)**, firmware recurring vuln detection |
| **Zhejiang Univ. (ZJU)** | Zhenguang Liu, Ziqi Yang, Zhan Qin, Song Li | **BINALIGNER** (w/ UCL), **RETROFIT** (w/ Alibaba/UCL), **RlDecompiler** (w/ UESTC) | NDSS '26, USENIX Sec '26, ICPC '26 | Cross-compilation CFG alignment/diffing, continual learning for binary security, RL decompilation |
| **USTC** | Shaoyin Cheng, Weiming Zhang, Nenghai Yu, Jiaqi Xiong, Gangyang Li | **HexT5**, **ByteTR** (`arXiv:2503.07243`) | ASE '23, ACM TOSEM '25/'26 | Multi-task stripped pseudocode pre-training; inter-procedural GGNN type recovery |
| **Sichuan Univ.** (+ Info. Eng. Univ.) | Junfeng Wang, Yuxin Chen, Zhiyang Fang | **RecStruct** | USENIX Security '26 | Flow-insensitive symexec + **Stack-Driven Unification** for nested/recursive struct recovery |
| **Tianjin Univ.** (+ SCU & UNSW) | Xiaohong Li, Zhiping Zhou, Yao Zhang, Yuekang Li | **FidelityGPT** (`arXiv:2510.19615`) | NDSS '26 | RAG + dynamic semantic intensity + variable dependency compression fixing decompilation distortions |
| **Harbin Inst. of Tech. (HIT)** (+ ECNU) | Wanxiang Che, Qingfu Zhu, Yunlong Feng, Bohan Li | **ReF Decompile** (`arXiv:2502.12221`) | arXiv '25 | Structured jump relabeling & external call type/context enrichment for LLM decompilation |
| **Huazhong Univ. of Sci. & Tech. (HUST)** | Haoyu Wang, Yanjie Zhao, Jikai Wang | **WaDec**, **NotDec** (w/ HKPolyU), co-authors on **DecompileBench** & **CLASScanner** | ASE '24, ICSE '26, ACL '25, ISSTA '26 | LLM WebAssembly decompilation & inter-procedural polymorphic Wasm type recovery |
| **Nanjing Univ. (NJU)** | Bing Mao, Chengbin Pang, Tiantai Zhang | *SoK: x86/x64 Binary Disassembly*; *Ground Truth for Disassembly is Not Easy* | IEEE S&P '21, USENIX Sec '22 | Foundational disassembly systematization & cross-arch ground-truth evaluation |
| **NUDT** | Baosheng Wang, Pengfei Wang, Kai Lu, Zhenhao Luo | **VulHawk** | NDSS '23 | Cross-architecture entropy-adapted binary vulnerability search |
| **Peking Univ. (PKU)** | Yao Guo, Jiaming Liu | **Eunomia** (Dist. Paper), co-authors on **SK²Decompile** & **DecompileBench** | ISSTA '23, ACL '25, ICLR '26 | Interval symbolic execution for Wasm; collaborative LLM decompilation |
| **Beihang Univ. (BUAA)** | Richong Zhang, Yiru Dong, Fanshuang Kong | *Instruction Alignment for Binary Code Representation Learning* | ASE '26 | Instruction-alignment auxiliary objective for BCSD |
| **China Univ. of Mining & Tech. (CUMT)** | Qiang Zhang, Zhongnian Li | **CoDe-R** (`arXiv:2604.12913`) | IJCNN '26 | Rationale-guided cognitive enhancement + **Dynamic Dual-Path Fallback (DDPF)** |
| **UESTC** (+ ZJU) | Xiaosong Zhang, Weina Niu, Yuchi Su | **RlDecompiler** | ICPC '26 | Multi-faceted RL reward (AST + compilability + execution) with Ghidra static-info injection |
| **ISCAS & ICT-CAS** | CAS Software & Computing Systems teams | Firmware BCSD studies, dynamic binary translation/instrumentation (LLVM/QEMU/Pin) | 2020–2026 | Practical firmware SCA, binary instrumentation, JIT/memory-safety analysis |

### B.2 Hong Kong, Macau, SG-China Joint & Chinese Industry Labs

| Organization | Lead Researchers | Verified Landmark Systems / Papers | Venue & Year | Core Contribution |
|---|---|---|---|---|
| **HKUST** | Shuai Wang, Wai Kin Wong, Daoyuan Wu, Huaijin Wang, Zongjie Li | **DecGPT → DecLLM** (w/ Tencent Keen), **BinAug** | ISSTA '25 (PACMSE), ICSE '24 | Static compiler + runtime feedback lifting IDA recompilability from 0% to >75%; robust BCSD input repair |
| **HKPolyU** | Yuqun Zhang, Jing Li, Xiapu Luo, Hanzhuo Tan | **LLM4Decompile**, **Decompile-Bench**, **SK²Decompile**, **NotDec** | EMNLP '24, NeurIPS '25, ICLR '26, ICSE '26 | Open-source decompilation LLM ecosystem, 2M-pair dataset, two-phase RL |
| **CUHK-Shenzhen** (+ Shanghai Qi Zhi/THU/IIE-CAS) | Baicheng Chen, Tianxing He, Juanru Li | **CREBench** (`arXiv:2604.03750`) | arXiv '26 | Cryptographic binary RE benchmark for LLMs (algo ID, key/IV extraction) |
| **CityU HK / HKU / Univ. of Macau** | Program Analysis & IoT Security groups | LLM program analysis surveys, C++ recovery, IoT firmware protocol RE | 2022–2026 | Program analysis systematization & embedded firmware dynamic analysis |
| **NTU Singapore** (Joint w/ IIE-CAS/Fudan) | Yang Liu, Zhengzi Xu | **BinXray**, **BinAtlas/BinAres**, **XLoc** | ISSTA '20, ASE '25, OOPSLA '26 | Binary patch matching, mega-scale AI-BCSD benchmarking, source-to-binary localization |
| **Tencent Security Keen Lab** | Qiyi Tang, Sen Nie, Shi Wu, Zeping Yu | **OrderMatters**, **BinaryAI**, **DecLLM**, **KEENHash**, **BINREX** | AAAI '20, ICSE '24, ISSTA '25, USENIX Sec '26 | End-to-end industrial binary intelligence, SCA, recompilable decompilation & agentic RE |
| **Ant Group / Alibaba / QiAnXin / DeepSeek / Huawei** | Peng Di, Yanhao Wang, Qwen & DeepSeek teams | **HermesSim** (USENIX '24), **LATTE** (TOSEM/ASE '25), **RETROFIT** (USENIX '26), **SaTC** (USENIX '21), **DeepSeek-Coder / Qwen** | 2021–2026 | Semantics-Oriented Graph BCSD, LLM static binary taint analysis, continual learning & open code-LLM backbones |

### B.3 China Breakthrough Algorithms Relevant to Angerona

- **`SK²Decompile` (ICLR '26):** Phase 1 constructs a verified canonical skeleton (exact control flow + types, canonical placeholders); Phase 2 locks the AST and recovers meaningful semantic names ("Skin").
- **`DeGPT` MSSC (NDSS '24) & `CoDe-R` DDPF (IJCNN '26):** Three-role Referee/Advisor/Operator guarded by **Micro-Snippet Semantic Calculation (MSSC)** invariant checking (symbol/call/constant conservation) + **Dynamic Dual-Path Fallback (DDPF)** from aggressive rewriting to conservative syntax-safe cleanup when verification fails.
- **`TypeForge` (IEEE S&P '25) & `RecStruct` (USENIX Sec '26):** Lightweight parallel Type Flow Graph + **Stack-Driven Unification** (offset-stack union-find for nested/recursive structs) + **LLM Double-Elimination Struct Tournament** (88.2% layout F1 in 3.8% of OSPREY's runtime).
- **`PCodeTrans` (ASE '26):** Minimal context extraction + in-situ function hot-swap + breakpoint-matched differential tracing achieving **100% compilability** and **>96%–99.5% behavioral consistency**.

---

## 5. Part C — South Korea Research Landscape

### C.1 South Korean Universities, National Institutes & Industry Labs (20+ Groups)

| Institution / Org | Lab / Group | Lead Researchers | Verified Flagship Systems / Papers (2020–2026) | Primary Focus |
|---|---|---|---|---|
| **KAIST** | **SoftSec Lab** | Sang Kil Cha (w/ Soomin Kim, Hyungseok Kim, Jaeseung Choi) | **SURI** (ASPLOS '25), **Walking The Last Mile** (ACM CCS '25), **FunProbe** (ESEC/FSE '23), **REASSESSOR** (USENIX Sec '23), **Intel CET Func ID** (DSN '22), **NtFuzz** (IEEE S&P '21), **SMARTIAN** (ASE '21), **DAFL** (USENIX Sec '23), **EVMpress** (ESORICS-CBT '26), **B2R2** (BAR '19 → v0.10.1 / ICST '26) | Parallel hash-consed lifting/SSA (`B2R2`), probabilistic factor-graph function ID (`FunProbe`), sound x86-64 reassembly (`SURI`), recompilation-diff decompiler correction, data-dependency directed fuzzing (`DAFL`) |
| **KAIST** | **Hacking Lab** | Insu Yun | **QueryX** (IEEE S&P '23 w/ Theori), **ATLANTIS** (AIxCC 1st, `arXiv:2509.14589`), **PatchIsland** (`arXiv:2601.17471`), **BaseComp** (USENIX Sec '23), **Windows plays Jenga** (CCS '25), **MTEscape** (CCS '26 Dist.) | Symbolic querying on Hex-Rays decompiled C ASTs w/ CFG reduction (10 CVEs), multi-agent CRS/patching |
| **KAIST** | **ProSys Lab** | Kihong Heo | **DAFL** (USENIX Sec '23), **Evaluating Directed Fuzzers** (FSE '24), **BayeSmith** (ICSE '22), **PacJam** (ASIACCS '22), **V8 JIT TV** (ICSE '24), **Opt-Directed Compiler Fuzzing** (PLDI '25), **Expecto** (PLDI '26) | Data-dependency directed fuzzing, Bayesian alarm ranking, compiler translation validation |
| **KAIST** | **SysSec / WSP / CSRC** | Yongdae Kim, Brent ByungHoon Kang, Sooel Son, Insik Shin | **BinKit & TikNib** (IEEE TSE '23), **BinBench** (PeerJ CS '23), **FirmAE** (ACSAC '20), **FirmKit**, **BaseSpec** (NDSS '21), **SymSan** (USENIX Sec '22) | Interpretable binary similarity & large-scale BCSA benchmarks, IoT firmware arbitrated emulation (~80% boot rate) |
| **SKKU** (Sungkyunkwan Univ.) | **SecAI / SecSysLab** | Hyungjoon (Kevin) Koo; Sungjae Hwang | **R2I** (ACM FSE '24), **Function Inlining & ML Binary Analysis** (NDSS '26), **Fool Me If You Can** (FSE '26), **Localizing Vulns under Inlining** (ACSAC '26), **BinAdapter** (ASIACCS '24), **ToolPhet** (IEEE Access '24), **BinShot** (ACSAC '22), **Decompilation Survey** (`arXiv:2608.24955`) | **31-feature quantitative decompiled-code readability (`R2I`)**, function inlining resilience, stripped compiler provenance (`ToolPhet`) |
| **SKKU** | **SecLab / SSLab / Testing** | Hyoungshick Kim, Sooyoung Cha, Hojoon Lee | **Kerberoid** (CCS '19 / EMSE '23), **SymTuner** (ICSE '22 Dist.), **SEAMFUZZ** (ICSE '23), **RSFuzz** (FSE '26) | Multi-decompiler stitching, learning-guided symbolic execution & adaptive fuzzing |
| **Korea Univ.** | **SSP Lab (CSSA)** | Heejo Lee, Seunghoon Woo | **SBridge** (ACM FSE '26, `arXiv:2606.28058`), **GANADI** (ASE '26), **CNEPS** (ICSE '24), **V1SCAN** (USENIX Sec '23), **MOVERY** (USENIX Sec '22), **V0Finder** (USENIX Sec '21), **CENTRIS** (ICSE '21) | Unique-function OSS component filtering (`CENTRIS`), **inlining-resilient control-block source-to-binary matching (`SBridge`: 75.13% Recall@1 vs 43.31% prior SOTA)** |
| **Korea Univ.** | **SAL & System Sec / CIST** | Hakjoo Oh, Yuseok Jeon (ex-UNIST), Huy Kang Kim, Junbeom Hur | **SymTuner** (ICSE '22), **SEAMFUZZ** (ICSE '23), **RSFuzz** (FSE '26), **ERASan** (S&P '24), **CMASan** (S&P '25), **RustGo** (CCS '26), **Intent-aware Android Fuzzing** (CCS '25) | Learning-guided symbolic pruning, custom-allocator sanitizers, hardened mobile binary fuzzing |
| **Seoul National Univ. (SNU)** | **CompSec / SOR / ROPAS / SF Lab** | Byoungyoung Lee, Yunheung Paek, Kwangkeun Yi, Chung-Kil Hur | **SymSan** (USENIX Sec '22), **Constraint-Guided DGF** (USENIX Sec '21), **OZZ** (SOSP '24 Best Paper), **TikTag** (S&P '25), **DMGuard** (USENIX Sec '26), **BinShot** (ACSAC '22), **Alive2** (PLDI '21 Dist.), **Forward-Backward AI Synthesis** (PLDI '23) | DFDA high-speed concolic execution, bounded SMT LLVM translation validation, bidirectional abstract interpretation synthesis |
| **POSTECH** | **CompSec Lab & AIxCC Group** | Seulbae Kim, Sangdon Park, Minjae Gwon, Jong Kim | **ATLANTIS** (AIxCC 1st), **PatchIsland** (`arXiv:2601.17471`), **Compiler-Introduced Security Bugs Fuzzing** (EuroSec '26), **SwarmBox** (FSE '26) | Autonomous CRS & continuous patch generation, compiler IR mutation fuzzing |
| **Yonsei Univ.** | **SSLab & AI Security Lab** | Dokyung Song, Taekyoung Kwon | **BoKASAN** (USENIX Sec '23), **Moneta** (NDSS '25), **ReUSB** (USENIX Sec '23), **Graph-Aligned Binary Rep** (ISSTA '22) | Binary-only kernel ASan, snapshot driver fuzzing, graph-aligned cross-platform embeddings |
| **Hanyang Univ. & CNU** | **PSL (Hanyang) & Sec Lab (CNU)** | Woosuk Lee, Yongsu Park; Eun-Sun Cho | **ProMBA** (ACM CCS '23 + TOSEM ext.), **Arm-Linux ETM Anti-Debug Ghidra Plugin** (Sci. Rep. '24, w/ ETRI) | Linear algebra + localized SyGuS + fixpoint term rewriting MBA deobfuscation; hardware-trace Ghidra unpacking |
| **Sogang / UNIST / Kyung Hee / Soongsil / Sejong / Gachon** | InfoSec / STAR / PWNLAB / CSEC / SysCore / SecLab | Jaeseung Choi, Mijung Kim, Daehee Jang, Haehyun Cho, Ki-Woong Park, JongHyup Lee | **EVMpress** ('26), **Lightweight Concolic Path-Condition Synthesis** (ICSE '25), **FT-Framework**, **ES-Fuzz**, **BinSight** ('26), `TIE` / `MeanDiff` heritage | Bytecode type inference, incomplete firmware forced-execution fuzzing, MMIO modeling, principled binary typing |
| **Samsung Research / Team Atlanta** | Security Team | Taesoo Kim, Samsung Research & SRA engineers | **ATLANTIS** (1st Place DARPA AIxCC '25, `arXiv:2509.14589`), **AVAS** | `FP²` provider-aware scheduling, `Crete` unified agent sandbox, two-phase patch dedup |
| **Theori** | Vulnerability Research / AIxCC Team | Brian Pak, HyungSeok Han, JeongOh Kyea, Yonghwi Jin | **QueryX** (IEEE S&P '23), **RoboDuck** (**3rd Place DARPA AIxCC '25**) | Symbolic AST queries over Hex-Rays; custom Python/Rust LLM-native PoV & patch CRS |
| **ETRI / NSRI / Labrador Labs / Stealien / AhnLab ASEC / KISA** | National & Commercial RE | Seokwoo Choi, Heejo Lee, industry RE ops | ETM Ghidra plugin ('24), Hermes Ghidra SLEIGH lifters, Labrador commercial SCA (`CENTRIS`/`V1SCAN`), Stealien AppSuit, AhnLab ASEC | Hardware-assisted binary tracing, Ghidra extensions, commercial binary OSS/CVE scanning, native `.so` protection/unpacking |

### C.2 South Korea Breakthrough Algorithms Relevant to Angerona

- **SKKU `R2I` (ACM FSE '24):** Quantifies decompiled C readability using decompilation-specific AST features (casts, `goto`, unnamed temps, pointer-offset expressions, nesting depth, meaningful identifiers) — solving the exact problem that standard source readability metrics fail on decompiled C.
- **KAIST SoftSec `FunProbe` (FSE '23) + `SURI` (ASPLOS '25) + `Walking The Last Mile` (CCS '25):** Probabilistic factor-graph function boundary resolution via Bogus Dependency Pruning; Intel CET `endbr64` + backward-slicing superset CFG for sound reassembly; recompilation-diff-guided interactive decompiler correction.
- **Korea Univ. `CENTRIS` (ICSE '21) + `SBridge` (ACM FSE '26):** Control-block matching surviving `-O3` function inlining (75.13% Recall@1) + unique-function OSS library filtering.
- **Hanyang `ProMBA` (ACM CCS '23) + KAIST/Theori `QueryX` (IEEE S&P '23):** On-the-fly localized SyGuS + fixpoint term rewriting for MBA deobfuscation; decompiler-AST-bound symbolic vulnerability queries with Automated CFG Reduction.

---

## 6. Part D — Europe & Global Research Landscape

### D.1 Broad International Coverage (25+ Institutions Across 13 Countries)

| Country | Institution / Lab | Lead Researchers | Verified Flagship Systems & Papers | Core Focus |
|---|---|---|---|---|
| **Italy** | **Politecnico di Milano / rev.ng Labs** | Alessandro Di Federico, Pietro Fezzardi, Giovanni Agosta, Andrea Gussoni | **`rev.ng`** (CC '17), **`Combing`** (ASIACCS '20), **DLA2 Type Graph**, **Type Shrinking**, **`Clift`** MLIR C99 dialect ('22–'26) | QEMU→LLVM lifting, bounded block-duplication goto-free structuring, interprocedural ABI/struct recovery, MLIR C emission |
| **Italy** | **Sapienza Univ. of Rome / Univ. of Verona** | Emilio Coppa, Daniele Cono D'Elia, Mariano Ceccato | `WEIZZ`, `SENinja`, **`QSynth`** (NDSS BAR '20 w/ Quarkslab) | Symbolic execution, taint tracking, program-synthesis MBA/VM deobfuscation |
| **Germany** | **Fraunhofer FKIE & Univ. of Bonn** | Elmar Gerhards-Padilla, Matthew Smith, Khaled Yakdan, Steffen Enders, Eva-Maria C. Behner | **`DREAM`** (NDSS '15), **`DREAM++`** (IEEE S&P '16), **`dewolf`** (NDSS BAR '23 w/ DSO SG), **`DEFLATE-D`** (SURE '26) | Reaching-condition structuring, custom graph-based logic simplifier for asm comparisons, **20%–60% deterministic LLM token compression (`DEFLATE-D`)** |
| **Germany** | **CISPA Helmholtz & Ruhr Univ. Bochum (RUB)** | Thorsten Holz, Moritz Schloegel, Tim Blazytko, Kevin Borgolte, Ali Abbasi | **`Loki`** (USENIX Sec '22), **`Pushan`** ('26 w/ ASU), *Does Representation Matter?* (NDSS BAR '26 w/ Zaragoza) | Trace-free VM deobfuscation, IR benchmarking & **Halstead complexity** predictors for LLM decompilation |
| **Germany** | **TU Berlin / BIFOLD & LMU/TUM** | Konrad Rieck, Alwin Maier, Johannes Kinder | *Role of Pre-trained Embeddings in Binary Analysis* (ASIACCS '24), *Data Augmentation in Binary ML* (AISec '26) | Empirical ML binary embedding foundations & formal semantics-based analysis |
| **Spain** | **Univ. of Zaragoza** | Ricardo J. Rodríguez, Tomás Pelayo-Benedet | *Does Representation Matter? Evaluating IRs for LLM-based Binary Decompilation* (NDSS BAR '26 w/ RUB) | Disassembly vs. LLIL/MLIL/HLIL trade-off (disasm recompiles higher; HLIL preserves semantics better; Halstead predicts difficulty) |
| **Switzerland** | **ETH Zurich (SRI & COMSEC)** | Martin Vechev, Jingxuan He, Kaveh Razavi | **`DEBIN`** (ACM CCS '18), `McSee`, `HARTBREAKER` | CRF probabilistic debug/type/symbol recovery; low-level hardware/binary interface fuzzing |
| **Switzerland** | **EPFL (HexHive)** | Mathias Payer, Luca Di Bartolomeo, Hossein Moghaddas | **`RetroWrite`** (IEEE S&P '20), **`ARMore`** (USENIX Sec '23) | Heuristic-free static binary rewriting & reassembly (x86-64 & AArch64) |
| **UK** | **Univ. of Edinburgh** | Michael F. P. O'Boyle, Jordi Armengol-Estapé, Jackson Woodruff, Pasquale Minervini | **`SLaDe`** (CGO '24 w/ Meta AI, `arXiv:2305.12520`), **`Forklift`** (CoLM '24, `arXiv:2404.16041`) | Small LM decompilation + Psyche-C compiler type closure; extensible multi-ISA neural lifter |
| **UK** | **Imperial College / Cambridge REMS / UCL** | Alastair Donaldson, Peter Sewell, Lorenzo Cavallaro, Jens Krinke | **`FuzzFlesh`** (ECOOP '25), **`Sail` / `Isla` (CAV '21) / `Islaris` (PLDI '22)**, **`BINALIGNER`** (NDSS '26 w/ ZJU) | CFG-based differential decompiler fuzzing; authoritative formal ISA semantics; cross-compilation alignment |
| **France** | **EURECOM (S3 Lab)** | Davide Balzarotti, Aurélien Francillon, Sebastian Poeplau, Alessandro Mantovani | **`SymCC`** (USENIX Sec '20 Dist.), **`SymQEMU`** (NDSS '21), *Convergence of Source & Binary Vuln Discovery* (ASIACCS '22), *ML Binary Similarity* (USENIX Sec '22) | Compilation-based binary symbolic execution (`SymQEMU`), SAST on decompiled code, binary similarity benchmarking |
| **France** | **CEA List (BINSEC) & Quarkslab** | Sébastien Bardin, Grégoire Menguy, Robin David, Roxane Cohen | **`BINSEC`**, **`Xyntia`** (CCS '21) & *Local-Inference Black-Box Deobfuscation* (CCS '25), **`QSynth`** (BAR '20), **`QBinDiff`** ('24) | S-metaheuristic + local-inference MBA synthesis; **belief-propagation Network Alignment binary diffing (`QBinDiff`)** |
| **Netherlands / Belgium / Austria** | **VU Amsterdam (VUSec) / TU Delft / Ghent & KU Leuven / TU Wien** | Herbert Bos, Cristiano Giuffrida, Bjorn De Sutter, Martina Lindorfer | **`BinRec`** (EuroSys '20), **`reAnalyst`** (JSS '25), *Evaluation in Software Protection* (ACM CSUR '25) | Dynamic trace-based lifting, MATE obfuscation modeling & scalable RE annotation |
| **Israel** | **Technion & Ben-Gurion Univ.** | Eran Yahav, Yaniv David, Uri Alon; Yossef Oren | **`NERO`** (ACM OOPSLA '20, `arXiv:1902.09122`), IoT/Apple Silicon microarch RE | Augmented-CFG GNN/Transformer neural procedure naming |
| **Australia** | **Univ. of Queensland & DSTG / UNSW** | Kirsten Winter, Nicholas Coughlin; Yuekang Li | **`Basil`** (*Validated Binary Decompilation Without Tears*, FMCAD '26), **`FidelityGPT`** (NDSS '26 w/ Tianjin) | Conditional trace-equivalence translation validation for AArch64 decompilation; RAG distortion repair |
| **Canada** | **McGill Univ. & DRDC / Univ. of Toronto** | Benjamin C. M. Fung, Philippe Charland; David Lie, Fan Long | **`LENA`** (IEEE TSE Oct '26), binary vulnerability ID & runtime error recovery | Llama neutralized-assembly optimization-translation embeddings for BCSD |
| **Japan** | **Univ. of Tokyo / NTT / Waseda** | Ryota Shioya, Takahiro Shinagawa, Rui Ueyama; Toshinori Usui | **`Biotite`** (CC '25), **`sail-x86`** (`arXiv:2611.40606`, Nov '26), NTT `EIGER` | Static RV64GC→LLVM translation; full-system formal x86-64 Sail spec; VM/packed binary tracing |
| **Singapore** | **NUS / NTU / DSO National Labs** | Abhik Roychoudhury, Gregory Duck, Zhenkai Liang; Yang Liu, Zhengzi Xu; Er Xue Hui | **`E9Patch`** (PLDI '20), **`TraceDis`** (BAR '24), **`BinStruct`** (ASE '25), **`Robin`** (TOSEM '23), **`SemPRE`** (`arXiv:2610.31844`), **`dewolf`** (BAR '23) | Control-flow-free binary rewriting, sound dynamic tracing, **static+LLM source-file/module boundary recovery (`BinStruct`)** |

---

## 7. Gap Analysis Matrix: Global SOTA vs. Angerona

| Global SOTA Capability | Leading Labs / Papers | Angerona Baseline (Before Phase 2) | Phase 2 Implementation Status |
|---|---|---|---|
| **Pre-LLM Token Compression & Boilerplate Normalization** | Germany FKIE **`DEFLATE-D`** (SURE '26), Italy **`rev.ng` Type Shrinking** | Raw Ghidra/IDA pseudocode sent verbatim (wasting 20%–50% tokens on comments, whitespace, canary noise) | **IMPLEMENTED** in `src/analysis/decompile_prep.py` (`deflate_decompiled_c`) |
| **Halstead Complexity Scoring & Adaptive Model Routing** | Spain/Germany **`BAR '26`** (*Does Representation Matter?*) | Fixed primary model used identically for 5-line getters and 200-line crypto loops | **IMPLEMENTED** in `src/analysis/decompile_prep.py` (`compute_halstead_metrics`, `select_model_for_complexity`) |
| **Structured Loop / Jump Hint Pre-Structuring** | China SJTU **`ALT4Decompile`** ('25), HIT **`ReF Decompile`** ('25), USA ASU **`SAILR`** ('24) | No pre-extracted loop/branch hierarchy summary in prompt | **IMPLEMENTED** in `src/analysis/decompile_prep.py` (`extract_loop_and_jump_hints`) |
| **Decompilation-Specific Readability Metric (`R2I`)** | South Korea SKKU **`R2I`** (ACM FSE '24) | No quantitative readability score for reconstructed C | **IMPLEMENTED** in `src/analysis/decompile_prep.py` (`compute_r2i_readability`) |
| **Lexicographic Accuracy-Gated `D-Score` Ranking** | USA Purdue/ASU **`D-LiFT`** (NDSS '26) | Ranked only on compile/behavior/struct without readability tie-breaker or hard readability gating | **IMPLEMENTED** in `src/analysis/decompile_prep.py` (`compute_d_score`) & wired into `reconstructor.py` |
| **Two-Phase Skeleton→Skin + MSSC Semantic Guard** | China SUSTech/HKPolyU **`SK²Decompile`** (ICLR '26) + IIE-CAS **`DeGPT` MSSC** (NDSS '24) | Single-phase combined rewrite + rename | **IMPLEMENTED** (`mssc_semantic_check` + optional `--two-phase-skin` AST/MSSC-locked naming pass) |
| **Dynamic Dual-Path Fallback (`DDPF`)** | China CUMT **`CoDe-R`** (IJCNN '26) | Uncompiled functions remained broken `DRAFT` after `max_rounds` | **IMPLEMENTED** in `reconstructor.py` (conservative syntax-minimal fallback path when aggressive reconstruction fails to compile) |
| **Interprocedural Type Flow Graph + Stack-Driven Struct Unification** | China IIE-CAS **`TypeForge`** (S&P '25) + Sichuan **`RecStruct`** (USENIX '26) + USA **`ReSym`** (CCS '24) + Italy **`rev.ng` DLA2** | Structs discovered only ad-hoc per LLM prompt; cross-function offset drift possible | **IMPLEMENTED** in `src/analysis/type_flow_unifier.py` (`recover_project_structs`, pre-seeding `ProjectHeaderState`) |
| **Source-File / Module Boundary Clustering (`BinStruct`)** | Singapore NTU **`BinStruct`** (ASE '25) | Flat `helpers.c` / `core.c` / `main.c` split only | **IMPLEMENTED** in `src/analysis/type_flow_unifier.py` (`cluster_functions_into_modules`) |
| **Coverage-Guided Symbolic Seed Discovery + Replay Confirmation** | USA Vanderbilt **`SymDec`** (Nov '26) + Purdue **`D-Helix`** ('24) | Fixed boundary + pseudo-random vectors in Unicorn/GDB (misses magic constants / deep branch conditions) | **IMPLEMENTED** in `src/analysis/symdec_oracle.py` (`discover_symbolic_seeds` via `angr` + replay-confirmed in Unicorn/GDB) |
| **Silent Vulnerability Erasure Guard (`Decompile-Diverge`)** | USA Syracuse/CrowdStrike **`Decompile-Diverge`** (Sep '26) | Prompt told LLM not to fix bugs, but no automated deterministic check caught silent erasure | **IMPLEMENTED** in `src/analysis/symdec_oracle.py` (`detect_vulnerability_erasure`, automatically flags & triggers repair) |
| **Computable Evidence Chain + QueryX AST Queries + DAFL Backward Slicing** | USA Microsoft **`Project Ire`** ('25), South Korea KAIST/Theori **`QueryX`** (S&P '23) + **`DAFL`** (USENIX '23) | Unverified LLM security notes with no deterministic sink slicing | **IMPLEMENTED** in `src/analysis/evidence_chain_gate.py` |
| **MBA Deobfuscation + Logic Simplification + Bounded Combing/SAILR** | South Korea Hanyang **`ProMBA`** (CCS '23), France CEA **`Xyntia`** (CCS '21/'25), Germany **`dewolf`/`DREAM++`**, Italy **`rev.ng` Combing**, USA **`SAILR`** | Raw obfuscated MBA & negated/tail-goto decompiler code sent directly to LLM | **IMPLEMENTED** in `src/analysis/cf_mba_simplifier.py` |
| **OSS Control-Block Filtering, CPU N-Gram Typing & Cross-Engine Reconciliation** | South Korea **`CENTRIS`**/'21 + **`SBridge`** (FSE '26) + **`FunProbe`**/'23 + **`SURI`**/'25 + **`Kerberoid`**, USA CMU **`STRIDE`** + **`WARP`/`BSim`** | No inlining-resilient OSS control-block matching, no CPU n-gram typer, no multi-decompiler stitching | **IMPLEMENTED** in `src/analysis/oss_controlblock_filter.py` |
| **Call-Graph Belief-Propagation Diff, Distortion RAG, Psyche-C Closure, Struct Tournament, C++ OFG & CLAP/BINREX** | France **`QBinDiff`** ('24), Canada **`LENA`** (TSE '26), China/AU **`FidelityGPT`** (NDSS '26), UK **`SLaDe`/Psyche-C** (CGO '24), China **`TypeForge`** (S&P '25) + **`CLASScanner`** (ISSTA '26) + **`CLAP`**/'24 + **`BINREX`**/'26 | Isolated per-function diff/prompting without belief-prop alignment, distortion RAG, type closure, or OFG | **IMPLEMENTED** in `src/analysis/qbindiff_aligner.py` |
| **In-Situ Lockstep Trace Diff, Conditional Trace-Equiv, Dynamic PC Audit, PRD Slicing & ATLANTIS Dedup** | China **`PCodeTrans`** (ASE '26), Australia **`Basil`** (FMCAD '26), Singapore **`TraceDis`** (BAR '24), UK **`FuzzFlesh`** (ECOOP '25), USA **`PRD`** (TDSC '25), Korea/USA **`ATLANTIS`** (AIxCC '25) | Coarse return-value diff without causal heap-write trace diff, Basil SP checks, or standalone PRD slices | **IMPLEMENTED** in `src/analysis/insitu_trace_verifier.py` |

---

## 8. Cross-Country SOTA Upgrades Implemented in Angerona

Every concrete technique synthesized across all four regional reports (USA, China, South Korea, and Europe/Global) is now implemented and tested directly inside Angerona's `src/analysis/` stack (with full per-paper academic credits also documented in the root [`README.md`](../README.md)):

1. **`src/analysis/decompile_prep.py`** *(Germany `DEFLATE-D`, Spain/Germany `BAR '26`, China `ALT4Decompile`/`ReF`/`DeGPT` MSSC/`SK²Decompile`, South Korea `R2I`, USA `D-LiFT`)*
2. **`src/analysis/type_flow_unifier.py`** *(China `TypeForge` + `RecStruct`, USA `ReSym` + `Idioms`, Italy `rev.ng` DLA2, Singapore `BinStruct`)*
3. **`src/analysis/symdec_oracle.py`** *(USA `SymDec` incl. branchless `cmov` ITE cracking + `D-Helix` + `Decompile-Diverge`)*
4. **`src/analysis/evidence_chain_gate.py`** *(USA Microsoft `Project Ire` Computable Evidence Chain + South Korea KAIST/Theori `QueryX` + `DAFL`)*
5. **`src/analysis/cf_mba_simplifier.py`** *(South Korea Hanyang `ProMBA` Z3-verified fixpoint MBA + France CEA `Xyntia` + Germany `dewolf`/`DREAM++` + Italy `rev.ng` Combing + USA `SAILR`)*
6. **`src/analysis/oss_controlblock_filter.py`** *(South Korea `CENTRIS` + `SBridge` + `FunProbe` + `SURI` + `Kerberoid` + USA `STRIDE` + `WARP`/`BSim`)*
7. **`src/analysis/qbindiff_aligner.py`** *(France `QBinDiff` + Canada `LENA` + China/Australia `FidelityGPT` + UK/Meta `SLaDe`/Psyche-C + China `TypeForge` Tournament + `CLASScanner` OFG + `CLAP` + `BINREX`)*
8. **`src/analysis/insitu_trace_verifier.py`** *(China `PCodeTrans` + Australia `Basil` + Singapore `TraceDis` + UK `FuzzFlesh` + USA `PRD` + Korea/USA `ATLANTIS` Dedup)*
9. **`src/analysis/reconstructor.py` & `src/cli.py`** *(Unified closed-loop pipeline wiring all 8 cross-country SOTA modules + `CoDe-R` DDPF + `SK²Decompile` MSSC skin + full telemetry in `RECONSTRUCTION_MAP.json` & `README.md`)*

