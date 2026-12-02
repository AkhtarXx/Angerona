# Hardened, Encrypted, Obfuscated & Stripped Production Binary Reverse Engineering Compendium (2020–2026)

> **Purpose:** Internal country-wise and lab-wise reference compendium covering verified academic and industry research on **real-world hardened production binaries**:
> - **Track A:** Packed, Encrypted, & Anti-Analysis-Hardened Binaries (Unpacking, OEP/IAT Recovery, Runtime String/Payload Decryption, Cryptographic Primitive & Key/IV Recovery, Anti-Debug/Anti-VM/Anti-Tamper Transparent Tracing)
> - **Track B:** Obfuscated Binaries (Control-Flow Flattening / OLLVM / Tigress Un-Flattening, Opaque Predicates & Bogus CF, Indirect Branch Deobfuscation, Algebraic & Synthesis MBA Deobfuscation, VM Devirtualization, and Neuro-Symbolic / LLM Deobfuscation)
> - **Track C:** Stripped Production Binaries Across Modern Toolchains (Stripped Go `.gopclntab`/`moduledata`/`regabi`, Stripped Rust `Oxidizer`/`Ruby`/Panic Metadata/Vtables, `-O3`/LTO/Extreme-Inlining C/C++, ELF `.eh_frame`/`.gcc_except_table` & Windows PE `.pdata`/`GuardCF`, Mach-O Objective-C & Swift 5+, Hardened Android `.so`, and Embedded Firmware)
>
> **Companion Document:** See [`GLOBAL_RE_LABS_RESEARCH.md`](GLOBAL_RE_LABS_RESEARCH.md) for the core AI/LLM decompilation & source-reconstruction labs survey, and [`README.md`](../README.md) for concise paper attributions mapped to implemented Angerona modules.
>
> **Responsible Use Scope:** All techniques documented and implemented in Angerona target authorized defensive reverse engineering, malware/firmware auditing, and software security analysis.

---

## Navigation Index

- [Track A — Packed, Encrypted & Anti-Analysis-Hardened Binaries (Country & Lab Catalog)](#track-a--packed-encrypted--anti-analysis-hardened-binaries)
- [Track B — Obfuscation, CFF, Opaque Predicates, MBA & VM Devirtualization (Country & Lab Catalog)](#track-b--obfuscation-cff-opaque-predicates-mba--vm-devirtualization)
- [Track C — Stripped Production Binaries: Go, Rust, C++, PE, Mach-O, Android & Firmware (Country & Lab Catalog)](#track-c--stripped-production-binaries-go-rust-c-pe-mach-o-android--firmware)
- [Unified Implementation Status in Angerona](#unified-implementation-status-in-angerona)

---

<a id="track-a--packed-encrypted--anti-analysis-hardened-binaries"></a>
# TRACK A — Packed, Encrypted & Anti-Analysis-Hardened Binaries

## Defensive Reverse Engineering of Packed, Encrypted, and Anti-Analysis-Hardened Binaries (2020–2026 Literature & Lab Survey)

> **Scope & Verification Note:** Every paper, author list, institutional affiliation, venue, year, and DOI/arXiv identifier below was verified via web search. Foundational pre-2020 anchors are explicitly labeled `[Foundational]`. Entries are organized by **Country & Lab/Institution** (ready for `docs/HARDENED_BINARY_RE_RESEARCH.md`) and tagged by sub-area:
> - **`[SA1]`** Automated Generic Unpacking, OEP Detection, Section Decryption & IAT/Import Reconstruction
> - **`[SA2]`** Automated String/Constant/Payload Encryption Detection & Recovery; Crypto Algorithm & Key/IV Identification
> - **`[SA3]`** Anti-Debugging, Anti-VM, Anti-Tamper, Timing Checks & Transparent Tracing

---

## Executive Cross-Reference by Sub-Area

| Sub-Area | Key 2020–2026 Verified Systems & Benchmarks | Foundational Anchors |
|---|---|---|
| **`[SA1]` Unpacking, OEP, Section Decryption & IAT Reconstruction** | `API-Xray` (USENIX '21), `LoopHPCs` (USENIX '23), `PackGenome` (CCS '23), `PackHero` (DIMVA '25), `Packing-Box` (CRiSIS '23 / DIMVA '24), `Pinicorn` (Electronics '24), `UnSafengine64` (Sensors '24), `PackerGrind` (TSE '20/'22), `PackDiff` (ESEC/FSE '22), `Gupacker` (TIFS '25), `NCScope` (ISSTA '22), `Purifire` (arXiv '25), `Symbion` (CNS '20), `Ramamoorthy et al.` (ISDFS '25), `MLxPack` (CySSS '22), `ESET Wslink` ('22), `ReversingLabs TitaniumCore`, `UniPacker` | `OmniUnpack` (ACSAC '07), `SoK: Deep Packer Inspection` (S&P '15), `PinDemonium` (BH USA '16), `BinUnpack` (CCS '18), `DroidUnpack` (NDSS '18) |
| **`[SA2]` String/Payload Decryption & Crypto Alg/Key/IV ID** | `CREBench` (COLM '26), `FoC` (TOSEM '25), `BinCryptID` (ICICS '26), `Where's Crypto?` (USENIX '21), `K-Hunt++` (CheckMATE@CCS '24), `BASECOMP` (USENIX '23), `Xyntia` (CCS '21), `FLARE FLOSS v2/v3` ('22–'24), `Edie` (Brown CS '25), `SEMA` (UCLouvain), `CAPE Sandbox` | `CryptoHunt` (S&P '17), `K-Hunt` (CCS '18), `CryptoREX` (USENIX '19) |
| **`[SA3]` Anti-Debug, Anti-VM, Anti-Tamper, Timing & Transparent Tracing** | `HyperDbg` (CCS '22), `HyperEvade` (JOT '26), `ETRI/Hanyang ARM ETM Ghidra Plugin` (Sci. Rep. '24), `PyPANDA` (NDSS BAR '21), `BluePill` (TIFS '20), `HALY / Mobile Hardening SoK` (EuroS&P '25), `Armor` (TIFS '24), `Nailgun` (TDSC '23), `Galloro et al.` (C&S '22), `Küchler/Balzarotti` (NDSS '21), `Wong et al.` (SOUPS '24), `Lee et al.` (IEEE Access '21), `Park & Park` (Electronics '24), `SeqTrace` (ICA3PP '22), `Leon et al.` (Cybersecurity '21), `DRAKVUF`, `ScyllaHide` | `PANDA` ('15), `Ninja` (USENIX '17), `SoK: Using DBI for Security` (AsiaCCS '19) |

---

## 1. UNITED STATES (USA)

### 1.1 Tulane University & University of Texas at Arlington *(Joint with Wuhan Univ. / Shandong Univ., China & LORIA, France)*
- **Country:** USA *(with China & France)*
- **Lab / Institution:** Tulane University (Dept. of Computer Science) & University of Texas at Arlington — **Lead Researchers:** Jiang Ming, Binlin Cheng (Wuhan Univ. / Hubei Normal Univ. / Shandong Univ.), Erika A. Leal, Haotian Zhang, Jianming Fu, Guojun Peng, Jean-Yves Marion (Université de Lorraine, CNRS, LORIA)
- **Papers:**
  1. **`[SA1]` `[Foundational]`** *Towards Paving the Way for Large-Scale Windows Malware Analysis: Generic Binary Unpacking with Orders-of-Magnitude Performance Boost* (**BinUnpack**) — **ACM CCS 2018** — DOI: `10.1145/3243734.3243771`
     - **Core Algorithm:** Eliminates fine-grained W^X memory-write instrumentation overhead by observing that packers reconstruct the Import Address Table (IAT) right before transferring control to the OEP. Uses kernel-level DLL hijacking / API-monitoring stubs to detect IAT reconstruction completion, paired with an optimized OEP jump/loop search heuristic to dump unpacked PE images orders of magnitude faster than page-fault unpackers.
  2. **`[SA1]`** *Obfuscation-Resilient Executable Payload Extraction From Packed Malware* (**API-Xray**) — **30th USENIX Security Symposium (2021)** — Artifact DOI: `10.5281/zenodo.5653364` (Open Access USENIX)
     - **Core Algorithm:** Solves post-OEP IAT destruction, stolen bytes, API hashing, and trampoline obfuscation via **API Micro-Execution** + hardware-assisted tracing (**Intel Branch Trace Store [BTS]** and the **NX bit**). Systematically isolates every potential API callsite in unpacked memory and locally executes each site in a sandboxed micro-environment *without* needing valid runtime arguments, tracing through trampoline/obfuscation layers via BTS/NX faults until execution hits a loaded DLL export to automatically resolve API names and rebuild a clean runnable IAT.
  3. **`[SA1]` `[SA3]`** *On the Feasibility of Malware Unpacking via Hardware-assisted Loop Profiling* (**LoopHPCs**) — **32nd USENIX Security Symposium (2023)**, pp. 7481–7498 — ISBN: `978-1-939133-37-3` (ACM DL: `10.5555/3620237.3620656`)
     - **Core Algorithm:** Overcomes Hardware Performance Counter (HPC) non-determinism (interrupt skid and multiplexing noise) by profiling micro-architectural events specifically at **loop granularity** using Intel **PEBS (Precise Event-Based Sampling)** and **LBR (Last Branch Record)**. Distinguishes unpacking/decryption loops from payload execution across multi-layer written-then-executed boundaries with stealthy hardware-level overhead.

### 1.2 University of California, Santa Barbara (UCSB — SecLab)
- **Country:** USA
- **Lab / Institution:** UC Santa Barbara, Computer Security Lab (SecLab) — **Lead Researchers:** Fabio Gritti, Lorenzo Fontana, Eric Gustafson, Fabio Pagani, Andrea Continella, Christopher Kruegel, Giovanni Vigna
- **Paper:** **`[SA1]` `[SA2]` `[SA3]`** *Symbion: Interleaving Symbolic with Concrete Execution* — **IEEE CNS 2020** — DOI: `10.1109/CNS48642.2020.9162164`
  - **Core Algorithm:** Integrated into **`angr`**, interleaves concrete execution (via a concrete target/debugger backend) with symbolic execution. Concretely executes through complex unpacking stubs, environment initialization, and decryption loops to avoid path explosion, then seamlessly synchronizes concrete memory/register state into `angr` at a target breakpoint to symbolically solve trigger predicates, decrypt conditional payloads, or bypass evasive checks.

### 1.3 MIT Lincoln Laboratory, New York University (NYU), & Northeastern University
- **Country:** USA
- **Lab / Institution:** MIT Lincoln Laboratory, NYU Tandon, Northeastern University — **Lead Researchers:** Luke Craig, Andrew Fasano, Tiemoko Ballo, Tim Leek, Brendan Dolan-Gavitt, William Robertson *(Foundational PANDA team also included Joshua E. Hodosh, Ryan Whelan, Patrick Hulin, Engin Kirda)*
- **Papers:**
  1. **`[SA3]`** *PyPANDA: Taming the PANDAmonium of Whole System Dynamic Analysis* — **NDSS Workshop on Binary Analysis Research (BAR 2021)** — DOI: `10.14722/bar.2021.23001`
  2. **`[SA3]` `[Foundational]`** *PANDA: A Platform for Architecture-Neutral Dynamic Analysis* (2015)
  - **Core Algorithm:** Whole-system QEMU-based deterministic **record-and-replay** decoupled from analysis. Records a single full-system execution once (capturing non-deterministic hardware/I/O inputs), then replays it offline arbitrarily many times with Python-scriptable callbacks (`PyPANDA`), LLVM-based dynamic taint propagation, and OS introspection (OSI)—eliminating timing-perturbation artifacts during the recording phase and enabling retroactive decryption/unpacking analysis across x86, ARM, and MIPS.

### 1.4 Pennsylvania State University (PSU)
- **Country:** USA
- **Lab / Institution:** Pennsylvania State University (College of IST / CSE) — **Lead Researchers:** Dongpeng Xu, Jiang Ming, Dinghao Wu *(plus Trent Jaeger, Danfeng Zhang)*
- **Paper:** **`[SA2]` `[Foundational]`** *Cryptographic Function Detection in Obfuscated Binaries via Bit-precise Symbolic Loop Mapping* (**CryptoHunt**) — **IEEE Symposium on Security and Privacy (S&P 2017)** — DOI: `10.1109/SP.2017.56`
  - **Core Algorithm:** Detects standard cryptographic algorithms (AES, TEA, RC4, MD5, RSA) under heavy control/data obfuscation (flattening, instruction substitution, virtualization). Extracts loop abstractions from dynamic execution traces, runs **bit-precise symbolic execution** over each loop body to produce canonical Boolean bit-vector formulas, and matches them against reference crypto formulas via guided fuzzing + SMT/symbolic equivalence checking.

### 1.5 Georgia Institute of Technology (Georgia Tech)
- **Country:** USA
- **Lab / Institution:** Georgia Institute of Technology — **Lead Researchers:** Miuyin Yong Wong, Matthew Landen, Frank Li, Fabian Monrose, Mustaque Ahamad
- **Paper:** **`[SA3]`** *Comparing Malware Evasion Theory with Practice: Results from Interviews with Expert Analysts* — **USENIX SOUPS 2024** (Open Access USENIX Proceedings)
  - **Core Algorithm / Empirical Study:** Systematically maps academic evasion countermeasures against semi-structured interviews with 24 expert industry malware analysts across 15 organizations (avg. 10 yrs experience). Identifies obfuscation, anti-debugging, stalling, and environment-aware branching as top real-world bottlenecks and pinpoints why academic transparent-tracing systems fail adoption (operational friction, rigidity, poor human-in-the-loop integration).

### 1.6 University of Wisconsin–Madison & IBM T.J. Watson Research Center
- **Country:** USA
- **Lab / Institution:** UW–Madison & IBM Research — **Lead Researchers:** Lorenzo Martignoni, Mihai Christodorescu, Somesh Jha
- **Paper:** **`[SA1]` `[Foundational]`** *OmniUnpack: Fast, Generic, and Safe Unpacking of Malware* — **ACSAC 2007** — DOI: `10.1109/ACSAC.2007.15`
  - **Core Algorithm:** Coarse-grained page-level W^X tracking (marking written memory pages non-executable via page faults) paired with system-call interception to detect when execution transitions from an unpacking routine into newly written payload pages across one or more packing layers, triggering safe memory dumping at dangerous syscalls.

### 1.7 UC Riverside / Syracuse University / Indiana University
- **Country:** USA
- **Lab / Institution:** UC Riverside, Syracuse University, Indiana University — **Lead Researchers:** Yue Duan, Mu Zhang, Abhishek Vasist Bhaskar, Heng Yin, Xiaorui Pan, Tongxin Li, Xueqiang Wang, XiaoFeng Wang
- **Paper:** **`[SA1]` `[Foundational]`** *Things You May Not Know About Android (Un)Packers: A Systematic Study based on Whole-System Emulation* (**DroidUnpack**) — **NDSS 2018**
  - **Core Algorithm:** Whole-system QEMU-based instrumentation tracking code-loading and memory-write/execute semantics across Dalvik/ART and native `.so` layers to systematically dissect commercial Android packers and extract unpacked DEX/native payloads without modifying in-guest Android APIs.

### 1.8 Brown University & Sam Houston State University
- **Country:** USA
- **Lab / Institution (Brown):** Brown University (Dept. of Computer Science) — **Lead Researcher:** Kelsie A. Edie
  - **Paper:** **`[SA2]`** *Automated Detection and Extraction of String Deobfuscation Functions in Malware Binaries via Static and Dynamic Analysis* — **Brown University CS Technical Report / Thesis (June 2025)**
  - **Core Algorithm:** Multi-format (PE, ELF, Mach-O) pipeline built atop Ghidra/Pyhidra that scores functions via per-binary statistical **z-score ranking** over XOR density, instruction patterns, entropy, and CFG complexity to shortlist string-decryption stubs, then validates candidates via bounded micro-execution/emulation to cut false positives.
- **Lab / Institution (SHSU):** Sam Houston State University (Dept. of Computer Science) — **Lead Researchers:** Jayanthi Ramamoorthy, Cihan Varol, Narasimha K. Shashidhar
  - **Paper:** **`[SA1]`** *Packers and Features: Efficacy of Static Analysis for Packed Linux Malware* — **13th IEEE ISDFS (April 2025)** — DOI: `10.1109/ISDFS65363.2025.11012083`
  - **Core Algorithm:** Evaluates static reverse-engineered ELF features against Linux packers (`UPX`, `elf-packer`, `Elfpack`, `Kiteshield`). Proves entropy-based static classifiers fail on multi-layer/low-entropy ELF packers (`Elfpack`, `Kiteshield`), motivating hybrid/dynamic ELF unpacking.

### 1.9 Mandiant / Google Cloud — FLARE Team *(US Industry Lab)*
- **Country:** USA
- **Lab / Institution:** Mandiant (Google Cloud) FLARE Team — **Lead Researchers:** William Ballenthin, Moritz Raabe, Blaine Stancill
- **System / Technical Releases:** **`[SA2]`** **FLARE FLOSS (v1–v3, 2016–2024; Tight Strings v2.0+)** (`github.com/mandiant/flare-floss`; OSDFCon / Mandiant Technical Whitepapers)
  - **Core Algorithm:** Uses **`vivisect`** to disassemble PE/ELF binaries and build CFGs, scores candidate string-decoding functions via heuristic plugins (tight loops, non-zeroing XOR/bitwise ops, high xref fan-in), emulates candidate decoders with recovered callsite arguments, and **diffs heap/stack/global memory before vs. after emulation** to extract plaintext strings. **FLOSS v2+ Tight Strings** specifically detects hybrid stack+loop obfuscation (e.g., `ADVobfuscator`, `KEGTAP`) by emulating stack-byte construction followed immediately by a tight in-place decoding loop.

---

## 2. CHINA (Mainland & Hong Kong)

### 2.1 Wuhan University, Shandong University, & Hubei Normal University
- **Country:** China *(Joint with Tulane Univ. / UT Arlington, USA & LORIA, France)*
- **Lab / Institution:** Wuhan University (School of Cyber Science & Engineering), Shandong University, Hubei Normal University — **Lead Researchers:** Binlin Cheng, Jianming Fu, Guojun Peng *(with Jiang Ming, Jean-Yves Marion)*
- **Papers:** **`[SA1]` `[SA3]`** Co-leads of **BinUnpack** (ACM CCS '18, `10.1145/3243734.3243771`), **API-Xray** (USENIX Security '21, `10.5281/zenodo.5653364`), and **LoopHPCs** (USENIX Security '23) — detailed in Section 1.1 above.

### 2.2 Nankai University & State Key Laboratory of Information Security (SKLOIS), IIE CAS / UCAS
- **Country:** China *(with Tulane Univ., USA)*
- **Lab / Institution:** Nankai University (College of Computer Science), SKLOIS / Institute of Information Engineering (IIE), Chinese Academy of Sciences (CAS) & UCAS — **Lead Researchers:** Shijia Li, Jiang Ming, Pengda Qiu, Qiyuan Chen, Lanqing Liu, Huaifeng Bao, Qiang Wang, Chunfu Jia
- **Paper:** **`[SA1]`** *PackGenome: Automatically Generating Robust YARA Rules for Accurate Malware Packer Detection* — **ACM CCS 2023** — DOI: `10.1145/3576915.3616625`
  - **Core Algorithm:** Bio-inspired "packer gene" extraction. Instruments packed Windows/Linux executables via Intel Pin to trace instructions responsible for writing/recovering unpacked code across unpacking layers, extracts invariant instruction-level "genes" conserved across binaries packed by the same packer, and runs a statistical **byte-selection & mismatch-probability minimization** algorithm to synthesize low-FP/zero-FN YARA detection rules automatically.

### 2.3 The Hong Kong Polytechnic University (PolyU), Tsinghua University, Zhejiang University, HUST, PKU, & BUPT
- **Country:** China & Hong Kong *(with Penn State, Washington State, & Case Western Reserve, USA)*
- **Lab / Institution:** PolyU Hong Kong (Xiapu Luo), Huazhong Univ. of Science & Technology (Haoyu Wang), Tsinghua Univ. (Chao Zhang), Zhejiang Univ. (Yajin Zhou), Peking Univ. (Yao Guo), BUPT (Guoai Xu)
- **Papers:**
  1. **`[SA1]`** *PackerGrind: An Adaptive Unpacking System for Android Apps* — Lei Xue, Xiapu Luo, Le Yu, Shuai Wang, Dinghao Wu — **IEEE Transactions on Software Engineering (TSE)**, Vol. 48, Issue 2 (Early Access May 2020; Issue Feb 2022) — DOI: `10.1109/TSE.2020.2996433`
     - **Core Algorithm:** Multi-level adaptive Android unpacking across Java/ART, JNI, native ELF/system-call, and instruction layers. Dynamically monitors code loading and memory modifications across Dalvik/ART and native `.so` components, adapting hooks automatically to custom/mutated packers to recover DEX and hidden code.
  2. **`[SA1]`** *What Did You Pack in My App? A Systematic Analysis of Commercial Android Packers* (**PackDiff**) — Zikan Dong, Hongxuan Liu, Liu Wang, Xiapu Luo, Yao Guo, Guoai Xu, Xusheng Xiao, Haoyu Wang — **ACM ESEC/FSE 2022** — DOI: `10.1145/3540250.3558969`
     - **Core Algorithm:** Introduces **PackDiff**, a differential instrumentation framework dissecting commercial Android packers across DEX and native `.so` ELF layers (custom ELF section encryption, `.init_array` runtime decryption, OLLVM obfuscation, and anti-debugging/anti-repackaging stubs).
  3. **`[SA1]` `[SA3]`** *NCScope: Hardware-Assisted Analyzer for Native Code in Android Apps* — Hao Zhou, Shuohan Wu, Xiapu Luo, Ting Wang, Yajin Zhou, Chao Zhang, Haipeng Cai — **ACM ISSTA 2022 (ACM SIGSOFT Distinguished Paper)** — DOI: `10.1145/3533767.3534410`
     - **Core Algorithm:** Solves native `.so` visibility blind spots and Frida-detection evasion by fusing **ARM Embedded Trace Macrocell (ETM)** hardware branch tracing (capturing indirect branches transparently in silicon) with **kernel eBPF** memory/syscall context capture. Offline trace decoding correlates ETM control-flow streams with eBPF runtime state to expose native anti-debugging, self-protection, and packed `.so` behavior.

### 2.4 Sichuan University
- **Country:** China
- **Lab / Institution:** Sichuan University — **Lead Researchers:** Tao Zheng, Qiyu Hou, Xingshu Chen, Hao Ren, Meng Li, Hongwei Li, Changxiang Shen
- **Paper:** **`[SA1]` `[SA3]`** *Gupacker: Generalized Unpacking Framework for Android Malware* — **IEEE TIFS**, Vol. 20, pp. 4338–4352, **2025** — DOI: `10.1109/TIFS.2025.3558592`
  - **Core Algorithm:** Customizes Android AOSP/ART runtime source code to transparently neutralize anti-analysis checks and generically unpack all **three generations** of Android packers: (1) automated type recognition + hook routing for holistic packers, (2) active deep call-chain reconstruction for function-extraction packers, and (3) JNI-boundary + instruction-level monitoring for third-generation custom-VM / virtualized packers.

### 2.5 Tsinghua University (IIIS), Shanghai Qi Zhi Institute, IIE CAS / UCAS, CUHK-Shenzhen, & ECNU
- **Country:** China
- **Lab / Institution:** Shanghai Qi Zhi Institute, Tsinghua Univ. (IIIS), Xiongan AI Institute, IIE CAS, UCAS, CUHK-SZ, ECNU — **Lead Researchers:** Baicheng Chen, Yu Wang, Ziheng Zhou, Xiangru Liu, Juanru Li, Yilei Chen, Tianxing He
- **Paper:** **`[SA2]`** *CREBench: Evaluating Large Language Models in Cryptographic Binary Reverse Engineering* — **COLM 2026** — arXiv: `arXiv:2604.03750` (April 2026)
  - **Core Algorithm / Benchmark:** Comprehensive 432-challenge cryptographic binary RE benchmark spanning **48 standard cryptographic algorithms** across **3 key/IV vulnerability modes** (`hardcode_plain`, `fragmented_build`, `weak_prng_seeded`) and **3 build/obfuscation tiers** (`-O0`, `-O3`, `constxor` constant-obfuscation). Evaluates LLM/agent pipelines across 4 progressive tasks: **L1 Algorithm ID**, **L2 Key/IV Extraction**, **L3 Wrapper Code Reimplementation**, and **L4 End-to-End Decryption/Flag Recovery**.

### 2.6 University of Science and Technology of China (USTC)
- **Country:** China
- **Lab / Institution:** USTC (Anhui Province Key Laboratory of Digital Security) — **Lead Researchers:** Xiuwei Shang, Guoqiang Chen, Shaoyin Cheng, Shikai Guo, Yanming Zhang, Weiming Zhang, Nenghai Yu
- **Paper:** **`[SA2]`** *FoC: Figure out the Cryptographic Functions in Stripped Binaries with LLMs* — **ACM TOSEM 2025** — arXiv: `arXiv:2403.18403` — DOI: `10.1145/3731449`
  - **Core Algorithm:** Hybrid two-stage stripped-binary crypto analyzer: **(1) `FoC-BinLLM`** (multi-task fine-tuned CodeT5+-220M over decompiled pseudocode) generates natural-language semantic summaries of crypto routines, paired with **(2) `FoC-Sim`**, which fuses decompiled pseudocode, **Attributed Control-Flow Graphs (ACFGs)**, and extracted cryptographic features (constants, bitwise-op density) into change-sensitive embeddings to retrieve exact library/algorithm matches even across compiler optimizations and patches.

### 2.7 Shanghai Jiao Tong University (SJTU — G.O.S.S.I.P Lab)
- **Country:** China *(with Ohio State Univ., USA & IMDEA Software Institute, Spain)*
- **Lab / Institution:** SJTU (G.O.S.S.I.P Lab) — **Lead Researchers:** Juanru Li, Zhiqiang Lin, Juan Caballero, Yuanyuan Zhang, Dawu Gu
- **Paper:** **`[SA2]` `[Foundational]`** *K-Hunt: Pinpointing Insecure Cryptographic Keys from Execution Traces* — **ACM CCS 2018** — DOI: `10.1145/3243734.3243783`
  - **Core Algorithm:** Intel Pin dynamic binary analyzer that identifies cryptographic basic blocks via intrinsic computational properties (loop-based bitwise/arithmetic density), identifies key-holding memory buffers via buffer-size/entropy/reuse heuristics, and performs backward data-origin/taint tracking to pinpoint hardcoded, deterministically derived, or insecurely negotiated keys without needing crypto signatures.

### 2.8 Chinese Academy of Sciences (CAS) & Jinan University / Shandong University / CUHK
- **Country:** China & Hong Kong
- **Lab / Institution:** CAS, Jinan University, Shandong University, The Chinese University of Hong Kong — **Lead Researchers:** Long Zhao, Jingdian Ming, Dandan Xu, Yongbin Zhou, Jian Weng; Li Zhang, Kehuan Zhang; Zhenquan Ding, Zhiyu Hao
- **Papers:**
  1. **`[SA2]`** *BinCryptID: Semantic-Structural Identification of Cryptographic Functions in Stripped Binaries* — Long Zhao, Jingdian Ming, Dandan Xu, Yongbin Zhou, Jian Weng — **ICICS 2026** (Part III, pp. 780–798)
     - **Core Algorithm:** Combines deep semantic code representations with structural graph attributes to classify cryptographic functions in stripped binaries across compilers, optimization flags, and library versions.
  2. **`[SA2]` `[Foundational]`** *CryptoREX: Large-scale Analysis of Cryptographic Misuse in IoT Devices* — Li Zhang, Jiongyi Chen, Wenrui Diao, Shanqing Guo, Jian Weng, Kehuan Zhang — **28th USENIX Security Symposium (2019)**
     - **Core Algorithm:** Lifts multi-architecture IoT firmware binaries (ARM, MIPS, x86) into a unified IR and executes cross-function static taint analysis to locate cryptographic API calls and detect hardcoded keys, static IVs, ECB mode, and weak PRNG seeds at scale.
  3. **`[SA1]` `[SA3]`** *SeqTrace: API Call Tracing Based on Intel PT and VMI for Malware Detection* — Zhenquan Ding, Yonghe Guo, Hui Xu, Longchuan Yan, Lei Cui, Yuanlong Peng, Feng Cheng, Zhiyu Hao — **ICA3PP 2022 / Springer LNCS 13777**, pp. 98–116 — DOI: `10.1007/978-3-031-22677-9_6`
     - **Core Algorithm:** Couples hypervisor Virtual Machine Introspection (VMI) with hardware **Intel Processor Trace (PT)** decoding to stealthily trace control-flow transitions into OS APIs without in-guest hooks or software breakpoints, resisting anti-debugging and anti-DBI checks.

### 2.9 Southern University of Science and Technology (SUSTech) & NUDT *(formerly Wayne State Univ., USA)*
- **Country:** China *(with USA lineage)*
- **Lab / Institution:** SUSTech (COMPASS Lab) & National University of Defense Technology (NUDT) — **Lead Researchers:** Fengwei Zhang, Zhenyu Ning, Tai Yue, Pengfei Wang, Xu Zhou, Kai Lu, Lei Zhou, Jiannong Cao
- **Papers:**
  1. **`[SA3]`** *Armor: Protecting Software Against Hardware Tracing Techniques* — Tai Yue, Fengwei Zhang, Zhenyu Ning, Pengfei Wang, Xu Zhou, Kai Lu, Lei Zhou — **IEEE TIFS**, Vol. 19, pp. 4247–4262, **2024** — DOI: `10.1109/TIFS.2024.3372816`
     - **Core Algorithm:** Systematically analyzes the attack/defense boundary of **Intel PT** and **ARM CoreSight ETM** hardware tracing—showing how hardened binaries can detect or disrupt hardware trace buffers (e.g., buffer overflow/packet-drop saturation and trace-aware obfuscation) and what defenders must harden in hardware-trace collection pipelines.
  2. **`[SA3]`** *Revisiting ARM Debugging Features: Nailgun and its Defense* — Zhenyu Ning, Chenxu Wang, Yinhua Chen, Fengwei Zhang, Jiannong Cao — **IEEE TDSC**, Vol. 20, No. 1, pp. 574–589, **2023** (Early Access 2021) — DOI: `10.1109/TDSC.2021.3139840`
     - **Core Algorithm:** Dissects ARM CoreSight hardware debugging/tracing privilege boundaries and defenses against unauthorized debug-register inspection/tampering.
  3. **`[SA3]` `[Foundational]`** *Ninja: Towards Transparent Tracing and Debugging on ARM* — Zhenyu Ning, Fengwei Zhang — **USENIX Security 2017** (Wayne State Univ.)
     - **Core Algorithm:** Uses ARM **TrustZone** (Secure World), Performance Monitor Unit (PMU), and **CoreSight ETM** to transparently trace and debug evasive ARM/Android binaries from an isolated hardware domain invisible to Normal World anti-debugging checks.

---

## 3. SOUTH KOREA

### 3.1 Electronics and Telecommunications Research Institute (ETRI) & Hanyang University
- **Country:** South Korea
- **Lab / Institution:** ETRI & Hanyang University (Dept. of Computer Science) — **Lead Researchers:** Yongsu Park, Yeongung Park (ETRI), Seokwoo Choi (ETRI/Hanyang), Un Yeong Choi, Haimin Jin, Nurul Harzira Mohamad Nor, Taejoo Chang, Seongwoo Park
- **Papers:**
  1. **`[SA3]`** *A practical approach for finding anti-debugging routines in the Arm-Linux using hardware tracing* — Yeongung Park, Seokwoo Choi, Un Yeong Choi, Haimin Jin, Nurul Harzira Mohamad Nor, Yongsu Park — **Nature Scientific Reports (June 2024)** — DOI: `10.1038/s41598-024-65374-w`
     - **Core Algorithm:** Uses artifact-free **ARM CoreSight ETM** hardware tracing to record two execution traces of an Arm-Linux ELF binary: **Trace A (clean native execution)** vs. **Trace B (debugger-attached execution)**. Runs an automated **differential CFG/trace-divergence algorithm** to pinpoint the exact conditional branch and basic block implementing the debugger check, delivered as a **Ghidra plugin** that highlights and patches anti-debugging sites (validated on 15 anti-debug techniques, Mirai, and 423 Arm-Linux malware samples).
  2. **`[SA1]` `[SA3]`** *UnSafengine64: A Safengine Unpacker for 64-Bit Windows Environments and Detailed Analysis Results on Safengine 2.4.0* — Seokwoo Choi, Taejoo Chang, Yongsu Park — **Sensors (MDPI, Feb 2024)** — DOI: `10.3390/s24030840`
     - **Core Algorithm:** Dissects 64-bit commercial protector `Safengine 2.4.0` (anti-debugging, section encryption, stolen/obfuscated IAT, VM/obfuscated stubs) and automates OEP recovery, section decryption, and PE64 import reconstruction.
  3. **`[SA3]`** *Detection Techniques for DBI Environment in Windows* — Seongwoo Park, Yongsu Park — **Electronics (MDPI, March 2024)** — DOI: `10.3390/electronics13061058`
     - **Core Algorithm:** Systematizes Windows anti-DBI detection vectors targeting Intel Pin / DynamoRIO (code-cache footprints, RIP/EIP divergence, exception handling, memory layout, and timing artifacts) to guide transparent unpacker hardening.

### 3.2 Soongsil University
- **Country:** South Korea
- **Lab / Institution:** Soongsil University (School of Software / Computer Science) — **Lead Researchers:** Gwangyeol Lee, Minho Kim, Jeong Hyun Yi, Haehyun Cho
- **Paper:** **`[SA1]`** *Pinicorn: Towards Automated Dynamic Analysis for Unpacking 32-Bit PE Malware* — **Electronics (MDPI, 2024)** — DOI: `10.3390/electronics13112081`
  - **Core Algorithm:** Hybrid **Intel Pin + Unicorn** generic unpacker targeting commercial/heavily obfuscated PE32 packers (e.g., Themida, VMProtect, ASProtect). Uses Intel Pin natively to monitor memory writes/allocations and locate candidate OEP/API transitions, then offloads obfuscated **OEP trampolines** and **argument-sensitive API trampolines** (stubs that compute target API addresses dynamically from register/stack arguments) into isolated **Unicorn** CPU emulation to resolve true OEP and reconstruct the Import Directory/IAT automatically.

### 3.3 Korea Advanced Institute of Science and Technology (KAIST) & Samsung SDS
- **Country:** South Korea
- **Lab / Institution:** KAIST (SysSec / Binary Analysis Labs) & Samsung SDS — **Lead Researchers:** Eunsoo Kim, Min Woo Baek, CheolJun Park, Dongkwan Kim, Yongdae Kim, Insu Yun
- **Paper:** **`[SA2]`** *BASECOMP: A Comparative Analysis for Integrity Protection in Cellular Baseband Software* — **32nd USENIX Security Symposium (2023)** (Open Access USENIX)
  - **Core Algorithm:** Combines **factor-graph probabilistic inference** (mapping stripped firmware functions against 3GPP protocol/crypto specifications such as ZUC, SNOW 3G, and integrity routines) with **symbolic execution (`angr` + IDA Pro)** to locate cryptographic integrity-protection routines in massive stripped proprietary baseband firmware images and verify spec compliance (uncovered 29 bugs including a critical NAS AKA bypass).

### 3.4 Korea University
- **Country:** South Korea
- **Lab / Institution:** Korea University (Graduate School of Information Security) — **Lead Researchers:** Young Bi Lee, Jae Hyuk Suk, Dong Hoon Lee
- **Paper:** **`[SA1]` `[SA3]`** *Bypassing Anti-Analysis of Commercial Protector Methods Using DBI Tools* — **IEEE Access (Jan 2021; Early Access Dec 2020)** — DOI: `10.1109/ACCESS.2020.3048848`
  - **Core Algorithm:** Dissects anti-debugging, anti-VM, and anti-DBI checks across commercial Windows protectors and designs DBI-level instrumentation/bypass hooks that conceal DBI memory/timing/API side-effects during automated unpacking.

### 3.5 Sungkyunkwan University (SKKU — SecAI / InfoLab)
- **Country:** South Korea *(with Loyola University Chicago, USA)*
- **Lab / Institution:** Sungkyunkwan University (SKKU) — **Lead Researchers:** Qirui Sun, Mohammed Abuhamad, Eldor Abdukhamidov, Eric Chan-Tin, Tamer Abuhmed
- **Paper:** **`[SA1]`** *MLxPack: Investigating the Effects of Packers on ML-based Malware Detection Systems Using Static and Dynamic Traits* — **ACM CySSS '22 (co-located with ASIACCS 2022)** — DOI: `10.1145/3494108.3522768`
  - **Core Algorithm / Evaluation:** Empirically quantifies how runtime packers degrade static vs. dynamic ML malware classifiers and isolates which dynamic behavioral traits survive packing vs. which require full pre-classification unpacking.

---

## 4. EUROPE & GLOBAL LABS

### 4.1 Politecnico di Milano (NECSTLab / DEIB, Italy)
- **Country:** Italy
- **Lab / Institution:** Politecnico di Milano (DEIB / NECSTLab) — **Lead Researchers:** Stefano Zanero, Mario Polino, Michele Carminati, Marco Di Gennaro, Mario D'Onghia, Nicola Galloro, Andrea Continella, Sebastiano Mariani, Lorenzo Fontana
- **Papers:**
  1. **`[SA1]`** *PackHero: A Scalable Graph-based Approach for Efficient Packer Identification* — Marco Di Gennaro, Mario D'Onghia, Mario Polino, Stefano Zanero, Michele Carminati — **DIMVA 2025** (Springer LNCS 15748) — arXiv: `arXiv:2506.00659` — DOI: `10.1007/978-3-031-97623-0_16`
     - **Core Algorithm:** Formulates packer identification as scalable **graph similarity** rather than brittle byte signatures. Extracts Call Graphs (CGs) scoped heuristically around the entry point / unpacking stub (pruning external noise), clusters reference packer CGs for sub-linear lookup, and scores incoming unknown binaries via a **Graph Matching Network (GMN)**—achieving 93.7% macro-F1 with just 10 samples/packer (98.3% at 100), including strong accuracy on virtualized packers like Themida/WinLicense.
  2. **`[SA3]`** *A Systematical and Longitudinal Study of Evasive Behaviors in Windows Malware* — Nicola Galloro, Mario Polino, Michele Carminati, Andrea Continella, Stefano Zanero — **Computers & Security**, Vol. 113, `102550`, **2022** — DOI: `10.1016/j.cose.2021.102550`
     - **Core Algorithm / Measurement:** Longitudinal dynamic measurement of anti-debugging, anti-VM, anti-sandbox, and timing evasion prevalence across Windows malware families over a decade, establishing empirical baselines for anti-evasion prioritization.
  3. **`[SA1]` `[Foundational]`** *PinDemonium: A DBI-Based Generic Unpacker for Windows Executables* — Sebastiano Mariani, Lorenzo Fontana (with Fabio Gritti, Stefano D'Alessio) — **Black Hat USA 2016**
     - **Core Algorithm:** Intel Pin DBI generic unpacker combining W^X memory-write/execute tracking, entropy heuristics, jump-to-section detection, and Scylla-assisted IAT reconstruction, plus plugin-based anti-evasion hooks.

### 4.2 Sapienza University of Rome (Italy) & King's College London (UK)
- **Country:** Italy & United Kingdom
- **Lab / Institution:** Sapienza University of Rome & King's College London (S2Lab) — **Lead Researchers:** Daniele Cono D'Elia, Emilio Coppa, Federico Palmaro, Simone Nicchi, Lorenzo Cavallaro
- **Papers:**
  1. **`[SA3]`** *On the Dissection of Evasive Malware* (**BluePill**) — Daniele Cono D'Elia, Emilio Coppa, Federico Palmaro, Lorenzo Cavallaro — **IEEE TIFS**, Vol. 15, pp. 2750–2765, **2020** — DOI: `10.1109/TIFS.2020.2976559`
     - **Core Algorithm:** Introduces **BluePill** (an open-source Intel Pin DBI engine—distinct from the VM rootkit) implementing an **observe-check-replace** JIT paradigm for *stealth patching* during interactive dissection. Intercepts memory reads, syscalls, and environment queries so self-checksumming / anti-tamper / anti-debugging checks read clean unmodified bytes/values while execution transparently runs analyst patches and dynamic taint tracking via JIT trampolines.
  2. **`[SA3]` `[Foundational]`** *SoK: Using Dynamic Binary Instrumentation for Security (And How You May Get Caught Red Handed)* — Daniele Cono D'Elia, Emilio Coppa, Simone Nicchi, Federico Palmaro, Lorenzo Cavallaro — **ACM AsiaCCS 2019** — DOI: `10.1145/3321705.3329819`
     - **Core Algorithm:** Comprehensive taxonomy of DBI transparency breaks (code cache artifacts, JIT overhead, FPU/flags/stack leaks, self-modifying code, and timing channels) and systematic countermeasures.

### 4.3 Ghent University (Belgium)
- **Country:** Belgium
- **Lab / Institution:** Ghent University (Computer Systems Lab) — **Lead Researchers:** Thomas Faingnaert, Willem Van Iseghem, Bjorn De Sutter
- **Paper:** **`[SA2]`** *K-Hunt++: Improved Dynamic Cryptographic Key Extraction* — **ACM CheckMATE '24 (co-located with ACM CCS 2024)** — DOI: `10.1145/3689934.3690818`
  - **Core Algorithm:** Directly extends `K-Hunt` (CCS '18) to survive modern software obfuscation and real-world cipher modes. Replaces coarse-grained taint tracking with a **distance-based data-dependency metric** that links key-loading buffers to key-usage sites even when widely separated in execution, resolves fixed-small-buffer collisions in chained modes (e.g., AES-CBC), and disambiguates shared helper functions processing both keys and bulk plaintext.

### 4.4 Université catholique de Louvain (UCLouvain, Belgium)
- **Country:** Belgium
- **Lab / Institution:** UCLouvain (INGI / Cybersecurity) — **Lead Researchers:** Axel Legay, Alexandre D'Hondt, Charles-Henry Bertrand Van Ouytsel, Charles-Henri Cornut, Christophe Crochet
- **Papers:**
  1. **`[SA1]`** *Experimental Toolkit for Manipulating Executable Packing* (**CRiSIS / LNCS**, DOI: `10.1007/978-3-031-61231-2_17`) & *Extended Abstract: Evading Packing Detection: Breaking Heuristic-Based Static Detectors* (**DIMVA 2024 / LNCS**, DOI: `10.1007/978-3-031-64171-8_9`) — **Packing-Box** (also Black Hat Arsenal Europe 2022–2024)
     - **Core Algorithm:** Containerized multi-format (PE/ELF/Mach-O) experimental framework spanning dozens of packers/detectors; demonstrates systematic adversarial evasion of entropy and heuristic static packer detectors (low-entropy padding, section manipulation) and benchmarks ML-based structural packing detection.
  2. **`[SA2]` `[SA3]`** *SEMA: Symbolic Execution Toolchain for Malware Analysis* — (`hdl.handle.net/2078.1/267919`)
     - **Core Algorithm:** `angr`-based automated symbolic execution toolchain that bypasses evasive conditional checks and extracts structured System-Call Dependency Graphs (SCDGs) and resolved API arguments from packed/obfuscated binaries.

### 4.5 Radboud University (Netherlands), Ruhr-Universität Bochum (Germany), & Midnight Blue Labs (Netherlands)
- **Country:** Netherlands & Germany
- **Lab / Institution:** Radboud University, Ruhr-Universität Bochum, Midnight Blue Labs — **Lead Researchers:** Carlo Meijer, Veelasha Moonsamy, Jos Wetzels
- **Paper:** **`[SA2]`** *Where’s Crypto?: Automated Identification and Classification of Proprietary Cryptographic Primitives in Binary Code* — **30th USENIX Security Symposium (2021)**, pp. 555–572 — ISBN: `978-1-939133-24-3`
  - **Core Algorithm:** Overcomes signature-only and known-template-only DFG matching (Lestringant et al.) by coupling **symbolic execution** with **Data Flow Graph (DFG) isomorphism** (released as an open-source IDA plugin). Symbolically executes candidate loops/fragments to build bit/byte-precise expression DFGs independent of compiler layout or magic constants, matching both known primitives via subgraph isomorphism and *proprietary/unknown* primitives via structural diffusion/SPN/Feistel/ARX invariants.

### 4.6 TU Wien (Austria), Vrije Universiteit Amsterdam (VUSec, Netherlands), & University of Twente (Netherlands)
- **Country:** Austria & Netherlands
- **Lab / Institution:** TU Wien, Vrije Universiteit Amsterdam (VUSec), University of Twente — **Lead Researchers:** Magdalena Steinböck, Jens Troost, Wilco van Beijnum, Jan Seredynski, Herbert Bos, Martina Lindorfer, Andrea Continella; Björn Ruytenberg
- **Papers:**
  1. **`[SA3]`** *SoK: Hardening Techniques in the Mobile Ecosystem — Are We There Yet?* (**HALY**) — Magdalena Steinböck, Jens Troost, Wilco van Beijnum, Jan Seredynski, Herbert Bos, Martina Lindorfer, Andrea Continella — **10th IEEE EuroS&P 2025**, pp. 789–806 — DOI: `10.1109/EuroSP63326.2025.00050`
     - **Core Algorithm:** Systematizes RASP, anti-debugging (GDB/LLDB/`ptrace`), anti-tampering (code-signing/checksum integrity), and root/jailbreak detection across Android (Java + native `.so`) and iOS. Introduces **HALY** (static+dynamic analyzer evaluated on 2,646 popular cross-platform apps), finding that iOS apps deploy ~50% fewer protections than Android apps and that most single-layer RASP checks remain trivially bypassable.
  2. **`[SA3]`** *HyperEvade: Countering Anti-Debugging Techniques and Enhancing Transparency in Nested Virtualization using HyperDbg* — Björn Ruytenberg (VU Amsterdam) & Mohammad Sina Karvandi (HyperDbg Org) — **Journal of Object Technology (JOT), 2026** — DOI: `10.5381/jot.2026.25.1.a8`
     - **Core Algorithm:** Transparency extension layer for `HyperDbg` targeting nested virtualization (Hyper-V/KVM/VMware) and microarchitectural timing attacks (`RDTSC`/`RDTSCP` VM-exit latency deltas and MSR probes). Intercepts hypervisor-revealing instructions, configures MSR bitmaps, and normalizes/offsets TSC readouts with calibrated jitter to defeat timing-based anti-VM and anti-debugging checks.

### 4.7 CISPA Helmholtz Center for Information Security (Germany) & IPM / HyperDbg Org (Iran/USA)
- **Country:** Germany *(with Iran & USA — WPI, Stony Brook)*
- **Lab / Institution:** CISPA Helmholtz Center for Information Security (Michael Schwarz), IPM / HyperDbg Org — **Lead Researchers:** Mohammad Sina Karvandi, MohammadHossein Gholamrezaei, Saleh Khalaj Monfared, Soroush Meghdadizanjani, Behrooz Abbassi, Ali Amini, Reza Mortazavi, Saeid Gorgin, Dara Rahmati, Michael Schwarz
- **Paper:** **`[SA3]`** *HyperDbg: Reinventing Hardware-Assisted Debugging* — **ACM CCS 2022**, pp. 1709–1723 — DOI: `10.1145/3548606.3560649`
  - **Core Algorithm:** Ring `-1` (Intel VT-x VMX-root) user- and kernel-mode debugger completely decoupled from OS debugging APIs. Uses **Extended Page Tables (EPT) split-page hidden hooks** (serving clean original code on read while trapping execute violations), hardware **Monitor Trap Flag (MTF)** single-stepping, hardware debug-register virtualization beyond DR0–DR3 limits, and an in-VMX-root **script engine** to eliminate guest-to-host context-switch latency during stealthy malware unpacking/tracing.

### 4.8 EURECOM (France) & Fraunhofer AISEC (Germany)
- **Country:** France & Germany
- **Lab / Institution:** EURECOM (Sophia Antipolis) & Fraunhofer AISEC — **Lead Researchers:** Davide Balzarotti, Alessandro Mantovani, Alexander Küchler, Yufei Han, Leyla Bilge; Xabier Ugarte-Pedrero, Igor Santos, Pablo G. Bringas
- **Papers:**
  1. **`[SA3]`** *Does every second count? Time-based evolution of malware behavior in sandboxes* — Alexander Küchler, Alessandro Mantovani, Yufei Han, Leyla Bilge, Davide Balzarotti — **NDSS 2021** — DOI: `10.14722/ndss.2021.24475`
     - **Core Algorithm / Empirical Analysis:** Large-scale temporal analysis of malware execution inside sandboxes demonstrating how time-stalling loops and delayed payload decryption thwart fixed-timeout dynamic unpackers, deriving optimal execution-time budgets and stall-detection heuristics.
  2. **`[SA1]` `[Foundational]`** *SoK: Deep Packer Inspection: A Longitudinal Study of the Complexity of Run-Time Packers* — Xabier Ugarte-Pedrero, Davide Balzarotti, Igor Santos, Pablo G. Bringas — **36th IEEE S&P (2015)** — DOI: `10.1109/SP.2015.46`
     - **Core Algorithm:** Defines the canonical **Type I–VI packer complexity taxonomy** (single-layer, re-packing, multi-layer, partial-frame/on-demand decryption, virtualization) and longitudinal metrics for unpacking complexity.

### 4.9 Université Paris-Saclay, CEA List & Nomadic Labs (France)
- **Country:** France
- **Lab / Institution:** Université Paris-Saclay, CEA List & Nomadic Labs — **Lead Researchers:** Grégoire Menguy, Sébastien Bardin, Richard Bonichon, Cauim de Souza Lima
- **Paper:** **`[SA2]` `[SA3]`** *Search-Based Local Black-Box Deobfuscation: Understand, Improve and Mitigate* (**Xyntia**) — **ACM CCS 2021**, pp. 2513–2525 — DOI: `10.1145/3460120.3485250`
  - **Core Algorithm:** Replaces unstable Monte Carlo Tree Search (`Syntia`) with **S-metaheuristics (Iterated Local Search, ILS)** guided by a **log-arithmetic distance objective** over black-box I/O samples. Synthesizes clean equivalent expressions in fractions of a second for heavily obfuscated Mixed Boolean-Arithmetic (MBA) expressions, VM handlers, and obfuscated constant/string-decryption stubs (Tigress/OLLVM) where white-box symbolic execution times out.

### 4.10 Carleton University (Canada)
- **Country:** Canada
- **Lab / Institution:** Carleton University (School of Computer Science) — **Lead Researchers:** Mohammad Hossein Asghari, Lianying Zhao
- **Paper:** **`[SA1]` `[SA3]`** *To Unpack or Not to Unpack: Living with Packers to Enable Dynamic Analysis of Android Apps* (**Purifire**) — **arXiv:2509.16340** (Sept 2025)
  - **Core Algorithm:** Instead of forcing fragile DEX/ELF unpacking, deploys an **in-kernel eBPF evasion engine** (`kprobes`/`tracepoints` on `openat`, `mprotect`, `ptrace`, `prctl`, `readlinkat`) correlated with target memory maps and userland Defined Evasion Rules. Transparently spoofs anti-debugging/anti-hooking/anti-tamper checks inside kernel space so packed apps execute naturally under downstream dynamic instrumentation.

### 4.11 University of Jyväskylä (Finland) & Holon Institute of Technology (Israel)
- **Country:** Finland & Israel
- **Lab / Institution:** University of Jyväskylä & Holon Institute of Technology — **Lead Researchers:** Roee S. Leon, Michael Kiperberg, Anat Anatey Leon Zabag, Nezer Jacob Zaidenberg
- **Paper:** **`[SA3]`** *Hypervisor-assisted dynamic malware analysis* — **Cybersecurity (Springer/BMC, 2021)** — DOI: `10.1186/s42400-021-00083-9`
  - **Core Algorithm:** Camouflaged thin-hypervisor analysis engine executing natively alongside the guest OS to intercept execution/system events while eliminating VM environment artifacts and timing discrepancies.

### 4.12 Global Industry & Open-Source Labs (Europe / Global)
- **ESET Research (Slovakia) — Vladislav Hrčka:** **`[SA1]`** *Under the hood of Wslink's multilayered virtual machine* (ESET Research Whitepaper, March 2022). Details dissecting a MPRESS-packed server loader wrapped in a multi-layered custom process VM (junk code, opaque predicates, nested VMs) using **Miasm** symbolic execution to lift and deobfuscate virtual bytecode handlers.
- **ReversingLabs (Croatia / USA):** **`[SA1]`** **TitaniumCore** deep static recursive unpacking/de-obfuscation engine — focuses on high-throughput static file-format decomposition and multi-layer packer/crypter stripping without full sandbox execution overhead.
- **DRAKVUF (Intel / CERT Poland — Tamás K. Lengyel):** **`[SA1]` `[SA3]`** Agentless Xen/KVM virtualization-based black-box dynamic analysis using **Intel VT-x EPT (`altp2m`)** and **Intel PT** for stealthy syscall tracing, memory-injection capture, and OEP payload dumping with zero guest agent footprint.
- **UniPacker (`github.com/unipacker`) & Qiling (`qiling.io`):** **`[SA1]`** Cross-platform Python/Unicorn CPU-emulation PE unpacker (`UPX`, `ASPack`, `FSG`, `MEW`, `MPRESS`, `PEtite`, `YZPack`) and OS-level instrumentable emulation framework (extended in Cao, *Journal of Computer Science and Cybernetics*, 2024, DOI `10.15625/1813-9663/20741` for bypassing anti-emulation).
- **ScyllaHide (`x64dbg/ScyllaHide`) & CAPE Sandbox (Kevin O'Reilly):** **`[SA2]` `[SA3]`** Open-source industry baselines: ScyllaHide provides user-mode API hooking for PEB/DRx/timing anti-anti-debugging; CAPE automates memory-dump payload/config extraction across malware families via YARA-triggered decryption stub parsing.

---

## Top 5 Concrete, High-Impact Defensive Analysis Techniques to Implement in Angerona

> **Grounded in Angerona's current codebase** (`pyproject.toml` stack: Python 3.11+, Ghidra/IDA, `unicorn`, `angr`, `pypcode`/`pyvex`, `capstone`, `networkx`, `yara-python`, Z3 via angr, LLM agents; existing modules inspected: `unpacking.py`, `constructor_pre_emulator.py`, `crypto_const_fingerprints.py`, `key_derivation_carver.py`, `native_anti_tamper_scanner.py`, `packing_detect.py`, `cf_mba_simplifier.py`, `unicorn_oracle.py`, `symdec_oracle.py`).

### 1. Multi-Layer Unicorn W^X OEP Hunter + Argument-Insensitive API Micro-Execution (`API-Xray` USENIX '21 + `Pinicorn` '24 + `BinUnpack` CCS '18)
- **Gap in Angerona today:** `src/analysis/unpacking.py` can synthesize PE import sections (`_synthesize_pe_imports`) and rebuild dumped images, and `constructor_pre_emulator.py` emulates ELF `.init_array`, but Angerona lacks an automated **multi-layer W^X OEP hunter** and **trampoline/API-hash IAT resolver** for packed PE & ELF binaries.
- **Direct Implementation:**
  1. Add a Unicorn `UC_HOOK_MEM_WRITE` + `UC_HOOK_CODE` shadow page/byte write-bitmap to track W^X transitions across stacked packing layers (`OmniUnpack`/`Pinicorn`), scoring OEP candidates via stack-pointer stabilization, inter-section jumps, and post-IAT-write completion (`BinUnpack`).
  2. Once unpacked code is dumped, disassemble indirect `call`/`jmp` sites with **Capstone** and spawn bounded **API Micro-Execution** (`API-Xray`) sessions in **Unicorn** with synthetic PEB/LDR + stub export tables (PE) or PLT/GOT/dlopen tables (ELF) and fault-tolerant unmapped-memory page-on-demand allocation. Follow execution through API-hash lookup loops and argument-sensitive trampolines (`Pinicorn`) until hitting a stub export address to emit exact `ResolvedImport(callsite, module, symbol)` records directly into `unpacking._synthesize_pe_imports()` and Ghidra/IDA `writeback.py`.

### 2. Cross-Architecture Emulated String & Config Decrypter with Tight-String & Constructor Replay (`FLARE FLOSS v2/v3` + `Edie` '25 + `Symbion` CNS '20)
- **Gap in Angerona today:** `key_derivation_carver.py` performs ARM64-only static carving (`XOR_LOOP_HEURISTIC` explicitly returns `partial=True` without executing the loop), while `constructor_pre_emulator.py` only replays `.init_array` on Android `.so` without per-function decoder discovery or callsite-driven emulation across x86/x64/ARM/AArch64 PE & ELF.
- **Direct Implementation:**
  1. Build a cross-arch static decoder ranker (over Ghidra/IDA CFG + Capstone/P-code in `networkx`) using per-binary **z-score ranking** over non-zeroing XOR/ROL/ROR/ADD instruction density, tight back-edge loop structure, high xref fan-in, and `.rodata`/stack write patterns (`FLOSS` + Edie '25).
  2. For top-K decoder functions and **tight-string** basic blocks (stack-constructed ciphertext decoded in-place by an immediate loop), extract caller argument setups (falling back to **`angr`** interleaved concolic execution à la `Symbion` when caller arguments depend on local computations), emulate inside bounded **Unicorn** snapshots, and **diff readable stack/heap/data memory before vs. after emulation** to extract plaintext strings, C2 endpoints, and configs—auto-commenting callsites via `writeback.py`.

### 3. Symbolic-DFG Crypto Primitive Identification + Distance-Based Key/IV Carving & Self-Verifying LLM Pipeline (`Where's Crypto?` USENIX '21 + `K-Hunt++` CheckMATE '24 + `FoC` TOSEM '25 + `CREBench` COLM '26)
- **Gap in Angerona today:** `crypto_const_fingerprints.py` only matches static magic constants (AES Te0, SHA-256 K, ChaCha sigma, MD5 K, TEA delta, ARM64 `aese/aesd`)—completely blind to proprietary ciphers, table-less/bit-sliced implementations, `constxor`-obfuscated constants (`CREBench`), and key/IV extraction.
- **Direct Implementation:**
  1. **Constant-Independent Crypto Loop ID (`Where's Crypto?` + `CryptoHunt`):** Lift high-bitwise-density loops via `pypcode`/`pyvex` + `angr`/Z3 into normalized expression DFGs; match canonical diffusion/SPN/Feistel/ARX subgraph topologies and check bit-vector equivalence in **Z3** against standard round functions (defeating `-O3` transformations and `constxor`).
  2. **Key/IV Provenance Carving (`K-Hunt++`):** During Unicorn tracing of identified crypto loops, compute instruction-distance data-dependency graphs back to key-schedule inputs to separate key/IV buffers from bulk plaintext buffers (even across chained CBC/CTR modes and distant key-load sites).
  3. **Closed-Loop `CREBench` L1–L4 Verification (`FoC` + LLM):** Feed decompiled pseudocode + ACFG/DFG metadata + candidate key/IV buffers to Angerona's LLM agent to identify algorithm/mode/wrapper, then **mechanically verify** the claim by re-running encryption/decryption in Python against captured ciphertext/plaintext pairs before emitting a corroborated finding.

### 4. Differential Evasion-Branch Locator + Stealth Split-Memory / Timing-Normalized Emulation (`ETRI/Hanyang` Sci. Rep. '24 + `BluePill` TIFS '20 + `Purifire` '25 + `HyperEvade` '26)
- **Gap in Angerona today:** `native_anti_tamper_scanner.py` only searches static ASCII byte patterns (`b"ptrace"`, `b"TracerPid"`, `b"/proc/self/maps"`, `b"frida"`, `b"crc32"`), missing encrypted strings, raw `svc #0`/`syscall` numbers, PEB/TEB offset probes, `RDTSC`/`cntvct_el0` timing deltas, and `.text` self-checksumming loops.
- **Direct Implementation:**
  1. **IR/Instruction-Level Anti-Analysis Scanner:** Extend `native_anti_tamper_scanner.py` with Capstone/`pypcode` pattern passes detecting raw syscall numbers (`ptrace`, `openat`, `prctl`, `NtQueryInformationProcess`), PEB/TEB/DRx reads, paired timing instructions (`rdtsc`/`rdtscp`/`cntvct_el0` feeding a subtract+branch), and **self-checksumming loops** (loops reading memory within executable `.text` segment bounds).
  2. **Differential Trace-Divergence Engine (`ETRI/Hanyang` '24):** Run dual Unicorn/QEMU/Frida/hardware traces—**Trace A (clean/spoofed environment)** vs. **Trace B (debugger/instrumentation-present environment)**—diff executed basic-block sequences in `networkx`, and pinpoint the exact divergence branch address for automated Ghidra/IDA annotation and bypass-patch generation.
  3. **Stealth Split-Memory & Normalized Clock Hooks (`BluePill` + `Purifire` + `HyperEvade`):** Add a Unicorn/QEMU memory-read shadow hook serving original unpatched `.text` bytes to read instructions (defeating CRC/self-checksumming) while executing patched code, plus monotonic calibrated virtual `RDTSC`/`clock_gettime` responses and syscall return-value spoofing (`/proc/self/status` `TracerPid: 0`, filtered `/proc/self/maps`).

### 5. Entry-Point Call-Graph Packer Fingerprinting + ILS Black-Box Stub Synthesis (`PackHero` DIMVA '25 + `PackGenome` CCS '23 + `Xyntia` CCS '21)
- **Gap in Angerona today:** `packing_detect.py` and `android_packer_db.py` rely on entropy and static signatures that fail on low-entropy ELF/PE packers (`Packing-Box` DIMVA '24, `Ramamoorthy et al.` ISDFS '25) and custom/virtualized stubs, while `cf_mba_simplifier.py` can stall on heavily nested MBA expressions or custom VM/key-derivation handlers.
- **Direct Implementation:**
  1. **Graph-Based Packer Fingerprinting (`PackHero` + `PackGenome`):** Extract entry-point and `.init_array` Call Graphs + basic-block CFGs in `networkx` from Ghidra/IDA exports, compute Weisfeiler-Lehman / structural graph embeddings against a clustered reference packer corpus (resilient to byte mutation and low-entropy padding), and optionally auto-synthesize unpacking-trace YARA "genes" (`PackGenome`) from Unicorn write-set instruction traces.
  2. **Black-Box ILS Deobfuscator with Z3 Proof (`Xyntia`):** Upgrade `cf_mba_simplifier.py` with a black-box synthesis fallback: sample concrete I/O vectors of obfuscated MBA / key-derivation / OEP-calculation basic blocks in **Unicorn**, run **Iterated Local Search (ILS)** with log-arithmetic distance over a compact arithmetic/bitwise AST grammar, prove bit-vector equivalence with **Z3**, and write the simplified expression back into Ghidra/IDA pseudocode before LLM summarization.

---

<a id="track-b--obfuscation-cff-opaque-predicates-mba--vm-devirtualization"></a>
# TRACK B — Obfuscation, CFF, Opaque Predicates, MBA & VM Devirtualization

## Web-Verified Literature Compendium: Defensive Reverse Engineering of Obfuscated Binaries (2020–2026 + Foundational Anchors)

All papers, authors, affiliations, venues, years, DOIs/arXiv IDs, and algorithms below have been web-verified for `docs/HARDENED_BINARY_RE_RESEARCH.md`.

**Sub-Area Tag Legend:**
- `[S1: CFF]` Control-Flow Flattening Detection & Un-Flattening / CFG Recovery
- `[S2: OP/IBR/Det]` Opaque Predicates, Dead/Bogus CF, Instruction Substitution, Indirect Branch/Call Deobfuscation & Obfuscation Detection
- `[S3: VM/MBA]` Virtualization-Based Obfuscation (Devirtualization) & Mixed Boolean-Arithmetic (MBA) Deobfuscation
- `[S4: LLM/NeSy]` LLM-Assisted & Hybrid Neuro-Symbolic Deobfuscation (2023–2026)

---

## PART I — VERIFIED LABS & PAPERS ORGANIZED BY COUNTRY & INSTITUTION

---

### 1. UNITED STATES (USA)

#### 1.1 Arizona State University (SEFCOM Lab) — with CISPA Helmholtz Center (Germany)
- **Country:** USA (with Germany)
- **Lab / University:** SEFCOM Lab, Arizona State University (ASU) & CISPA Helmholtz Center for Information Security
- **Lead Researchers:** Ashwin Sudhir, Zion Leonahenahe Basque, Wil Gibbs, Ati Priya Bajaj, Pulkit Singh Singaria, Mitchell Zakocs, Jie Hu, Moritz Schloegel, Tiffany Bao, Adam Doupé, Yan Shoshitaishvili, Ruoyu Wang
- **Paper Title:** *Pushan: Trace-Free Deobfuscation of Virtualization-Obfuscated Binaries* `[S3: VM/MBA]`
- **Venue & Year:** arXiv Preprint, 2026
- **arXiv / DOI:** `arXiv:2603.18355` | DOI: `10.48550/arXiv.2603.18355`
- **Core Algorithm:** **VPC-Sensitive, Constraint-Free Symbolic Emulation.** Eliminates execution traces and NP-hard path-constraint accumulation/solving by tracking Virtual Program Counter (VPC) sensitivity during constraint-free symbolic emulation. Recovers a complete VPC-sensitive flattened CFG across Tigress, VMProtect, and Themida binaries, iteratively applies semantics-preserving algebraic/IR simplifications to strip VM interpreter logic, and feeds the resulting cleaned CFG into a decompiler to emit readable C pseudocode.

#### 1.2 University of Texas at Austin & University of Arizona
- **Country:** USA
- **Lab / University:** UT Austin (UToPiA Lab) & University of Arizona (Dept. of Computer Science)
- **Lead Researchers:** Benjamin Mariano, Ziteng Wang, Shankara Pailoor, Işil Dillig (UT Austin); Christian Collberg (Univ. of Arizona)
- **Paper Title:** *Control-Flow Deobfuscation Using Trace-Informed Compositional Program Synthesis* (**Chisel**) `[S1: CFF]` `[S2: OP/IBR/Det]`
- **Venue & Year:** PACMPL, Vol. 8, OOPSLA2, Article 349, pp. 2211–2241 (October 2024)
- **arXiv / DOI:** DOI: `10.1145/3689789` (Artifact DOI: `10.5281/zenodo.13863694`)
- **Core Algorithm:** **Trace-Informed Compositional Program Synthesis.** Formulates control-flow deobfuscation as synthesizing the smallest semantically equivalent "control-flow reduction" of obfuscated program $P$. Extracts dynamic execution traces to infer a candidate control-flow skeleton, then decomposes global program synthesis into independent per-basic-block synthesis subproblems, defeating CFF, bogus control flow, and composed Tigress transformations without fixed syntactic rules.

*(Foundational University of Arizona Anchors)*
- **Lead Researchers:** Sharath K. Udupa, Saumya K. Debray (Univ. of Arizona, USA); Matias Madou (Ghent Univ., Belgium)
- **Paper Title:** *Deobfuscation: Reverse Engineering Obfuscated Code* `[S1: CFF]`
- **Venue & Year:** 12th IEEE WCRE, 2005 | **DOI:** `10.1109/WCRE.2005.13`
- **Core Algorithm:** First systematic CFF un-flattening algorithm combining static control-flow cloning/reachability with dynamic trace-driven path discovery to reconstruct the original CFG from flattened switch dispatchers.

- **Lead Researchers:** Babak Yadegari, Brian Johannesmeyer, Ben Whitely, Saumya K. Debray (Univ. of Arizona, USA)
- **Paper Title:** *A Generic Approach to Automatic Deobfuscation of Executable Code* `[S1: CFF]` `[S3: VM/MBA]`
- **Venue & Year:** IEEE Symposium on Security and Privacy (S&P), 2015 | **DOI:** `10.1109/SP.2015.47`
- **Core Algorithm:** Architecture-agnostic dynamic bit-level taint analysis + input-output dependency slicing + quasi-invariant propagation + semantics-preserving CFG simplification over execution traces to strip CFF and VM interpreters without VM-specific heuristics.

#### 1.3 University of California, Riverside & Deepbits Technology
- **Country:** USA
- **Lab / University:** UC Riverside (Systems & Security Lab) & Deepbits Technology
- **Lead Researchers:** Xuezixiang Li, Sheng Yu, Heng Yin
- **Paper Title:** *ALMOND: Learning an Assembly Language Model for 0-Shot Code Obfuscation Detection* `[S2: OP/IBR/Det]` `[S4: LLM/NeSy]`
- **Venue & Year:** PACMSE, Vol. 2, ISSTA 2025
- **arXiv / DOI:** DOI: `10.1145/3728886` (Code: `github.com/LM4BinAnalysis/ALMOND`)
- **Core Algorithm:** **Zero-Shot Assembly LM Error-Perplexity Detection.** Pre-trains an assembly language model exclusively on clean, unobfuscated compiler output so obfuscated code (CFF, opaque predicates, instruction substitution, dead code) manifests as out-of-distribution syntactic/semantic anomalies. Computes **Error-Perplexity** and **Continuous Error Perplexity** over poorly predicted assembly tokens to detect unseen/private obfuscators zero-shot without labeled obfuscated training data.

- **Lead Researchers:** Sheng Yu, Yu Qu, Xunchao Hu, Heng Yin (UC Riverside / Deepbits Technology)
- **Paper Title:** *DeepDi: Learning a Relational Graph Convolutional Network Model on Instructions for Fast and Accurate Disassembly* `[S2: OP/IBR/Det]`
- **Venue & Year:** 31st USENIX Security Symposium, 2022
- **arXiv / DOI:** USENIX Security '22 Proceedings (`usenix.org/conference/usenixsecurity22/presentation/yu-sheng`)
- **Core Algorithm:** Constructs an Instruction Flow Graph (IFG) over superset-disassembled byte offsets and applies a Relational GCN (R-GCN) to classify true vs. false instruction boundaries and recover code/CFGs disrupted by compiler obfuscations such as Hikari's register-based indirect branching (`indibran`).

#### 1.4 The Pennsylvania State University (with UNH, UT Arlington & Xidian Univ.)
- **Country:** USA (with China collaborators on select papers)
- **Lab / University:** Penn State University (Software & Systems Security Lab / PL & Security Group); collaborators at University of New Hampshire (UNH), University of Texas at Arlington (UTA), and Xidian University (China)
- **Lead Researchers (Penn State PL/Binary Analysis):** Sun Hyoung Kim, Dongrui Zeng, Monika Santra, Gang Tan (Penn State); Cong Sun (Xidian Univ.)
  1. *Refining Indirect Call Targets at the Binary Level* (**BPA**) `[S2: OP/IBR/Det]` — **NDSS 2021** | DOI: `10.14722/ndss.2021.24386`. **Core Algorithm:** Block-Based Pointer Analysis modeling memory as disjoint abstract memory blocks (global, stack frame, heap) to soundly resolve indirect call targets and refine binary CFGs without source-level type symbols.
  2. *BinPointer: Towards Precise, Sound, and Scalable Binary-Level Pointer Analysis* `[S2: OP/IBR/Det]` — **ACM CC 2022** | DOI: `10.1145/3497776.3517776`. **Core Algorithm:** Extends BPA with higher-precision memory-region modeling for indirect control-flow recovery.
  3. *BinType: Type-based Indirect Call Target Refinement on Binary Programs* `[S2: OP/IBR/Det]` — **ACM CODASPY 2026**. **Core Algorithm:** Type-inference signature matching at the binary level to prune spurious indirect call targets with much lower cost than full points-to analysis.
- **Lead Researchers (Penn State Neuro-Symbolic Deobfuscation):** Rong Feng, Suman Saha (Penn State Univ.)
  4. *Can LLMs Recover Program Semantics? A Systematic Evaluation with Symbolic Execution* `[S1: CFF]` `[S2: OP/IBR/Det]` `[S4: LLM/NeSy]` — **arXiv, Nov 2025** | `arXiv:2511.19130`. **Core Algorithm:** Fine-tunes LLMs on obfuscated-to-clean code pairs augmented with KLEE symbolic execution artifacts (SMT path constraints, `istats` path statistics, concrete `ktest` inputs) across CFF, opaque predicates, arithmetic encoding, and branch encoding; proves symbolic conditioning dramatically improves semantic preservation and compilation fidelity.
- **Lead Researchers (Penn State / UNH / UTA / USTC — MBA & Virtualization Lineage):**
  5. **MBA-Solver:** Dongpeng Xu (UNH), Binbin Liu (USTC), Weijie Feng (USTC), Jiang Ming (UTA), Qilong Zheng (USTC), Jing Li (USTC), Qiaoyan Yu (UNH) — *Boosting SMT Solver Performance on Mixed-Bitwise-Arithmetic Expressions* `[S3: VM/MBA]` — **ACM PLDI 2021** | DOI: `10.1145/3453483.3454068`. **Core Algorithm:** Truth-table-guided bit-level rewriting and linear MBA algebraic normalization used as an SMT pre-processing/solving accelerator to prevent bit-blasting blowup on Z3/CVC4.
  6. **MBA-Blast:** Binbin Liu, Junfu Shen, Qilong Zheng, Jing Li (USTC); Jiang Ming (UTA); Dongpeng Xu (UNH) — *MBA-Blast: Unveiling and Simplifying Mixed Boolean-Arithmetic Obfuscation* `[S2: OP/IBR/Det]` `[S3: VM/MBA]` — **30th USENIX Security Symposium, 2021** (`usenix.org/conference/usenixsecurity21/presentation/liu-binbin`). **Core Algorithm:** Proves $n$-bit-to-$1$-bit equivalence for linear MBA identities; projects $n$-bit MBA expressions into a 1-bit Boolean truth-table signature vector space, decomposes them over a canonical bitwise basis via linear algebra, and reconstructs minimal $n$-bit expressions (resolving both MBA arithmetic and algebraic opaque predicates).
  7. *(Foundational)* **LOOP:** Jiang Ming, Dongpeng Xu, Li Wang, Dinghao Wu (Penn State Univ.) — *LOOP: Logic-Oriented Opaque Predicate Detection in Obfuscated Binary Code* `[S2: OP/IBR/Det]` — **ACM CCS 2015** | DOI: `10.1145/2810103.2813617`. **Core Algorithm:** Dynamic trace slicing + symbolic execution + SMT invariant checking (`(cond)` vs `!(cond)` feasibility) specifically detecting invariant, contextual, and dynamic opaque predicates.
  8. *(Foundational)* **VMHunt:** Dongpeng Xu (UNH/Penn State), Jiang Ming (UTA/Penn State), Yu Fu, Dinghao Wu (Penn State) — *VMHunt: A Verifiable Approach to Partially-Virtualized Binary Code Simplification* `[S3: VM/MBA]` — **ACM CCS 2018** | DOI: `10.1145/3243734.3243827`. **Core Algorithm:** Isolates VM-protected regions via context-switch boundary detection, applies multiple-granularity symbolic execution to recover simplified bytecode semantics, and performs SMT-based verifiable equivalence checks against the original virtualized trace.

#### 1.5 Purdue University
- **Country:** USA
- **Lab / University:** Purdue University (Dept. of Computer Science)
- **Lead Researchers:** Danning Xie, Zhuo Zhang, Nan Jiang, Xiangzhe Xu, Lin Tan, Xiangyu Zhang
- **Paper Title:** *ReSym: Harnessing LLMs to Recover Variable and Data Structure Symbols from Stripped Binaries* `[S4: LLM/NeSy]`
- **Venue & Year:** ACM CCS 2024
- **arXiv / DOI:** DOI: `10.1145/3658644.3670340`
- **Core Algorithm:** **Neuro-Symbolic Symbol & Layout Recovery.** Combines fine-tuned LLMs (VarDecoder/FieldDecoder) to predict variable names, types, and struct field accesses with a deterministic Prolog-based logical consistency solver that resolves cross-function conflicts and eliminates LLM hallucinations across stripped/layout-obfuscated binaries.

#### 1.6 Columbia University
- **Country:** USA
- **Lab / University:** Columbia University
- **Lead Researchers:** Kexin Pei, Zhou Xuan, Junfeng Yang, Suman Jana, Baishakhi Ray
- **Paper Title:** *TREX: Learning Execution Semantics from Micro-Traces for Binary Similarity* `[S2: OP/IBR/Det]`
- **Venue & Year:** IEEE Symposium on Security and Privacy (S&P), 2021
- **arXiv / DOI:** DOI: `10.1109/SP40001.2021.00030` | `arXiv:2012.08680`
- **Core Algorithm:** Forces execution of short **micro-traces** (register/memory state transitions) and pre-trains a hierarchical Transformer on both static assembly and dynamic micro-trace values, preserving semantic invariance across OLLVM/Hikari CFF, bogus CF, and register-based indirect branching (`ibr`).

#### 1.7 University of California, Irvine
- **Country:** USA
- **Lab / University:** University of California, Irvine
- **Lead Researchers:** Yu-Jye Tung, Ian G. Harris
- **Paper Title:** *A Heuristic Approach to Detect Opaque Predicates that Disrupt Static Disassembly* `[S2: OP/IBR/Det]`
- **Venue & Year:** Workshop on Binary Analysis Research (BAR @ NDSS), 2020
- **arXiv / DOI:** DOI: `10.14722/bar.2020.23004`
- **Core Algorithm:** Detects desynchronizing opaque predicates (which inject junk bytes along unreachable branches to break linear/recursive disassemblers) by analyzing disassembly-damage signatures, invalid/illogical instruction sequences, and overlapping branch targets without solving the predicate formula.

#### 1.8 US Industry Labs (GrammaTech, Mazeworks Security, Independent)
- **GrammaTech (USA)** — Antonio Flores-Montoya, Eric Schulte: *Datalog Disassembly* (**Ddisasm**) `[S2: OP/IBR/Det]` — **29th USENIX Security Symposium, 2020** | `arXiv:1906.03969`. **Core Algorithm:** Declarative Soufflé Datalog analysis combining value-set/data-flow inference, register-def-use slicing, and symbolization rules to recover jump tables, indirect branches, and sound reassemblable IR for stripped binaries.
- **Mazeworks Security (USA)** — Colton Skees: *Deobfuscation of Semi-Linear Mixed Boolean-Arithmetic Expressions* (**MSiMBA**) `[S3: VM/MBA]` — **arXiv Preprint, 2024** | `arXiv:2406.10016` (DOI: `10.48550/arXiv.2406.10016`). **Core Algorithm:** Extends SiMBA's truth-table basis algebra from pure linear MBAs to **semi-linear MBAs** (containing arbitrary $n$-bit constants inside bitwise ops like `x & 0x5`) via an $n$-bit-to-$n$-bit basis transformation and multi-bit linear solving.
- *(Foundational)* **Independent / Retroscope (USA)** — Rolf Rolles: *Unpacking Virtualization Obfuscators* `[S3: VM/MBA]` — **USENIX WOOT 2009**. **Core Algorithm:** Pioneering systematic devirtualization blueprint: identify VM entry/exit context switches, isolate bytecode dispatcher & handlers, lift virtual ISA to IR, and apply compiler optimization passes to recover native semantics.

---

### 2. CHINA (Mainland & Hong Kong SAR)

#### 2.1 Institute of Information Engineering, Chinese Academy of Sciences (CAS IIE) & UCAS
- **Country:** China
- **Lab / University:** Institute of Information Engineering, Chinese Academy of Sciences (CAS IIE) & University of Chinese Academy of Sciences (UCAS), Beijing
- **Lead Researchers:** Xiao Chen, Qiuyun Wang, Shuwei Wang, Weize Zhang, Yuling Liu, Baoxu Liu, Zhengwei Jiang
- **Paper Title:** *Large Language Models for Opaque Predicate Resolution: A Universal Control Flow Deobfuscation Framework* (**LUCID**) `[S1: CFF]` `[S2: OP/IBR/Det]` `[S4: LLM/NeSy]`
- **Venue & Year:** PACMSE, Vol. 3, FSE 2026 (Article 2049, June 2026)
- **arXiv / DOI:** DOI: `10.1145/3808099`
- **Core Algorithm:** Formalizes control-flow deobfuscation via the **Topologically Feasible Path Set (TFPS)**. Uses an LLM to infer **Predicate Mapping Rules** between basic blocks in linear time, leverages those rules to expand the **Runtime Feasible Path Set (RFPS)** while pruning opaque/spurious branches without path explosion, and merges semantically equivalent paths into a clean, compilable CFG and C pseudocode.

- **Lead Researchers (CAS IIE):** Peiwei Hu, Ruigang Liang, Kai Chen
- **Paper Title:** *DeGPT: Optimizing Decompiler Output with LLM* `[S4: LLM/NeSy]`
- **Venue & Year:** NDSS Symposium 2024
- **arXiv / DOI:** DOI: `10.14722/ndss.2024.24401`
- **Core Algorithm:** End-to-end three-role LLM architecture (*Referee*, *Advisor*, *Operator*) with semantic-consistency verification (micro-execution/AST checks) that iteratively cleans bloated/obfuscated decompiler pseudocode, simplifies control structures, and restores meaningful variable names/comments.

#### 2.2 National University of Defense Technology (NUDT)
- **Country:** China
- **Lab / University:** National University of Defense Technology (NUDT)
- **Lead Researchers:** Kangchen Zhu, Shangwen Wang, Zhiliang Tian, Zhouyang Jia, Xiaoling Li, Jun Ma, Jie Yu, Xiaoguang Mao
- **Paper Title:** *Behavior Specification-Guided Program Synthesis for Binary Deobfuscation* (**BinMirror**) `[S1: CFF]` `[S2: OP/IBR/Det]` `[S3: VM/MBA]` `[S4: LLM/NeSy]`
- **Venue & Year:** arXiv Preprint (August 2026)
- **arXiv / DOI:** `arXiv:2608.20628`
- **Core Algorithm:** **Behavior-Driven Neuro-Symbolic Synthesis.** Bypasses brittle decompiler-pseudocode rewriting by: (1) capturing runtime behavioral anchors (syscalls, register/memory snapshots $S_{\text{pre}} \to S_{\text{post}}$) via DBI & syscall-guided exploration; (2) applying trace-enhanced backward data-flow slicing to strip CFF, opaque predicates, and MBA noise; (3) prompting an LLM conditioned on filtered slices and state-transfer specifications to synthesize clean source code; and (4) iteratively validating candidates via differential execution against the obfuscated binary.

#### 2.3 University of Science and Technology of China (USTC) — with SMU (Singapore), UNH & UTA (USA)
- **Country:** China (with Singapore, USA, Canada collaborators)
- **Lab / University:** University of Science and Technology of China (USTC), Hefei (with Singapore Management University, Univ. of Alberta, UNH, UTA)
- **Lead Researchers (LLM Deobfuscation Benchmark):** Li Hu, Xiuwei Shang, Shaoyin Cheng, Junqi Zhang, Gangyang Li, Weiming Zhang (USTC); Jieke Shi, David Lo (SMU); Zhou Yang (Univ. of Alberta)
- **Paper Title:** *Can LLMs Deobfuscate Binary Code? A Systematic Analysis of Large Language Models into Pseudocode Deobfuscation* (**BinDeObfBench**) `[S1: CFF]` `[S2: OP/IBR/Det]` `[S3: VM/MBA]` `[S4: LLM/NeSy]`
- **Venue & Year:** arXiv Preprint (April 2026)
- **arXiv / DOI:** `arXiv:2604.08083` | DOI: `10.48550/arXiv.2604.08083`
- **Core Algorithm / Empirical Findings:** First unified benchmark evaluating LLMs on binary-to-pseudocode deobfuscation across pre-compilation, compile-time (OLLVM/Tigress CFF, BCF, SUB, MBA), and post-compilation obfuscations. Establishes four evaluation axes (*Reasoning Depth, Pattern Recognition, Noise Filtering, Context Integration*) and demonstrates that reasoning capability + domain-specific SFT outweigh raw parameter count.

- **Lead Researchers (Neural MBA):** Weijie Feng, Binbin Liu, Qilong Zheng, Yun Xu (USTC); Dongpeng Xu (UNH, USA)
- **Paper Title:** *NeuReduce: Reducing Mixed Boolean-Arithmetic Expressions by Recurrent Neural Network* `[S3: VM/MBA]` `[S4: LLM/NeSy]`
- **Venue & Year:** Findings of EMNLP 2020, pp. 635–644
- **arXiv / DOI:** DOI: `10.18653/v1/2020.findings-emnlp.56`
- **Core Algorithm:** Formulates MBA deobfuscation as sequence-to-sequence string translation using an attention-equipped RNN trained on 1M synthetic obfuscated-to-canonical MBA pairs, paired with SMT/random-testing validation. *(Also co-authored **MBA-Blast** USENIX'21 and **MBA-Solver** PLDI'21 listed in §1.4.)*

#### 2.4 Information Engineering University (IEU) & Zhejiang University
- **Country:** China
- **Lab / University:** Information Engineering University (IEU) & Zhejiang University
- **Lead Researchers:** Weiyu Dong, Jian Lin, Ruimin Wang (IEU); Rui Chang (Zhejiang Univ.)
  1. *CaDeCFF: Compiler-Agnostic Deobfuscator of Control Flow Flattening* `[S1: CFF]` — **13th Asia-Pacific Symposium on Internetware (Internetware '22)** | DOI: `10.1145/3545258.3545269`. **Core Algorithm:** Compiler-agnostic CFF un-flattening that detects state variables and dispatcher hierarchies via conditional-branch and def-use data-flow analysis, then executes **selective symbolic execution** over only state-updating basic blocks to recover real successor edges independent of OLLVM/Tigress templates.
  2. Jian Lin, Hao-Ran Liu, Jia-Han Liu, Ruimin Wang (IEU) — *A Data Flow-Aware Control Flow Flattening Deobfuscation Approach* `[S1: CFF]` — **5th IEEE SEAI 2025**, pp. 351–356 | DOI: `10.1109/SEAI65851.2025.11108802`. **Core Algorithm:** Tracks arithmetic/encoded data-flow mutations applied directly to CFF state variables prior to dispatcher transition reconstruction, defeating hardened CFF variants with encoded/aliased state updates.

#### 2.5 Nankai University — with UT Arlington (USA) & SMU (Singapore)
- **Country:** China (with USA & Singapore)
- **Lab / University:** Nankai University & Tianjin Key Lab of Network and Data Security Technology (with UT Arlington & Singapore Management University)
- **Lead Researchers:** Shijia Li, Chunfu Jia, Pengda Qiu, Qiyuan Chen (Nankai Univ.); Jiang Ming (UT Arlington); Debin Gao (SMU)
- **Paper Title:** *Chosen-Instruction Attack Against Commercial Code Virtualization Obfuscators* `[S3: VM/MBA]`
- **Venue & Year:** 29th NDSS Symposium, 2022
- **arXiv / DOI:** DOI: `10.14722/ndss.2022.24015`
- **Core Algorithm:** **Chosen-Instruction Attack (CIA).** Analogous to cryptographic chosen-plaintext attacks: proactively crafts probe programs wrapped in **anchor instructions**, compiles/protects them with commercial black-box virtualizers (VMProtect, Themida), and uses guided trace simplification to isolate and build a semantic lookup database of VM instruction handlers and dispatcher mechanics.

#### 2.6 Hong Kong Polytechnic University (PolyU), SUSTech, BUPT & Peking University
- **Country:** China (Hong Kong SAR & Mainland)
- **Lab / University:** PolyU & Southern University of Science and Technology (SUSTech)
- **Lead Researchers:** Hanzhuo Tan, Qi Luo, Jing Li, Yuqun Zhang
- **Paper Title:** *LLM4Decompile: Decompiling Binary Code with Large Language Models* `[S4: LLM/NeSy]`
- **Venue & Year:** EMNLP 2024
- **arXiv / DOI:** DOI: `10.18653/v1/2024.emnlp-main.203`
- **Core Algorithm:** Open-source LLM family pre-trained on paired x86 assembly / Ghidra-refined IR and C source across O0–O3 optimization levels (End2End & Ref modes), establishing standard re-executability testing (`Decompile-Eval`) now widely used as a baseline for obfuscated binary decompilation.

- **Lab / University:** BUPT, Zhejiang Univ., Peking Univ., PolyU
- **Lead Researchers:** Zeliang Kan, Haoyu Wang (BUPT); Lei Wu (ZJU); Yao Guo (PKU); Xiapu Luo (PolyU)
- **Paper Title:** *Automated Deobfuscation of Android Native Binary Code* (**DiANa**) `[S1: CFF]` `[S2: OP/IBR/Det]`
- **Venue & Year:** arXiv Preprint (2019; cited across 2020–2026 Android native deobfuscation benchmarks)
- **arXiv / DOI:** `arXiv:1907.06828` | DOI: `10.48550/arXiv.1907.06828`
- **Core Algorithm:** ARM/ELF binary deobfuscation pipeline targeting O-LLVM on Android `.so` libraries via dispatcher/pre-dispatcher structural detection, symbolic execution of state-variable paths, and binary patching to eliminate CFF and bogus control flow.

- **Other Verified China Lab Contributions:**
  - Yufeng Wang, Yuhong Feng, Yixuan Cao, Haoran Li, Haiyue Feng, Yifeng Wang — *ORCAS: Obfuscation-Resilient Binary Code Similarity Analysis using Dominance Enhanced Semantic Graph* `[S2: OP/IBR/Det]` — **ACM CIKM 2025** | `arXiv:2506.06161`. **Core Algorithm:** Constructs a Dominance Enhanced Semantic Graph (DESG) using dominator relations to preserve semantic invariance under compiler obfuscation (CFF/BCF/SUB).

---

### 3. SOUTH KOREA

#### 3.1 Chungnam National University (CNU)
- **Country:** South Korea
- **Lab / University:** Department of Computer Science and Engineering, Chungnam National University (Daejeon)
- **Lead Researchers (Abstract Interpretation CFF):** Soyeon Baek, Sungho Lee
  1. *Deobfuscation of Control Flow Flattening Based on Abstract Interpretation* `[S1: CFF]` — **IEEE Transactions on Software Engineering (TSE)**, Vol. 52, No. 3, pp. 1110–1124 (March 2026) | DOI: `10.1109/TSE.2026.3659437`.
     - **Core Algorithm:** Pattern-independent, sound static CFF deobfuscation using **Abstract Interpretation** equipped with **$k$-switch context sensitivity** (tracking the last $k$ dispatcher switch contexts to disambiguate state-variable transitions without path explosion). Partitions the lifted IR/CFG into sequentially executable basic-block fragments and mathematically reassembles the original hierarchical CFG covering all execution paths.
- **Lead Researchers (Virtualization & Neural/Symbolic MBA):** Eun-Sun Cho, Seoksu Lee, Wanju Kim, Youjeong Noh, Joon-Young Paik, Jingun Kwon
  2. *A Core-Structure-Based Automated Analysis Tool for Commercial Virtualization Obfuscation Deobfuscation* (**VMPredator**) `[S3: VM/MBA]` — **arXiv Preprint, 2026** | `arXiv:2605.30902`.
     - **Core Algorithm:** Targets universal **core structures / semantic anchors** of commercial virtualizers (VM entry/exit, threaded dispatch loops, handler boundaries) rather than brittle VM-specific layouts. Combines automated memory analysis with execution-trace analysis to map virtual operands to native machine states and extract standalone semantic units (~85% code-length reduction).
  3. *gMBA: Expression Semantic Guided Mixed Boolean-Arithmetic Deobfuscation Using Transformer Architectures* `[S3: VM/MBA]` `[S4: LLM/NeSy]` — **Findings of ACL 2025** | `arXiv:2506.23634` | DOI: `10.18653/v1/2025.findings-acl.1127`.
     - **Core Algorithm:** Automatically generates a **semantic truth table** for any input MBA expression and fuses both the syntactic token sequence and the semantic truth-table embedding inside an encoder-decoder Transformer Seq2Seq architecture, substantially outperforming purely syntactic neural MBA simplifiers.

#### 3.2 Hanyang University (Programming Systems Lab) — with Chungnam National University
- **Country:** South Korea
- **Lab / University:** Programming Systems Lab, Hanyang University (Seoul) & Chungnam National University (Daejeon)
- **Lead Researchers:** Jaehyung Lee, Woosuk Lee (Hanyang Univ.); extended in journal version with Seoksu Lee, Eun-Sun Cho (Chungnam National Univ.)
- **Paper Titles:**
  1. *Simplifying Mixed Boolean-Arithmetic Obfuscation by Program Synthesis and Term Rewriting* (**ProMBA**) `[S3: VM/MBA]` — **ACM CCS 2023** | DOI: `10.1145/3576915.3623186`
  2. *Simplifying Mixed Boolean-Arithmetic Obfuscation by Program Synthesis and Equality Saturation* (**ProMBA Journal Extension**) `[S3: VM/MBA]` — **ACM TOSEM 2026** | DOI: `10.1145/3816695`
- **Core Algorithm:** **Synergistic Program Synthesis + On-the-Fly Term Rewriting / Equality Saturation (E-Graphs).** Instead of fixed static rule tables, ProMBA iteratively identifies complex MBA subexpressions, invokes bounded program synthesis + SMT verification to **learn new verified rewrite rules on the fly**, and propagates those rules across the entire expression/program via equality saturation (e-graphs), simplifying both linear and non-linear/polynomial MBAs.

#### 3.3 KAIST (SoftSec Lab) & ETRI
- **Country:** South Korea
- **Lab / University:** SoftSec Lab, KAIST (Daejeon) & ETRI
- **Lead Researchers:** Hyungseok Kim, Soomin Kim, Sang Kil Cha
- **Paper Title:** *Towards Sound Reassembly of Modern x86-64 Binaries* (**SURI**) `[S2: OP/IBR/Det]`
- **Venue & Year:** 30th ACM ASPLOS (Volume 2), 2025
- **arXiv / DOI:** DOI: `10.1145/3676641.3716026`
- **Core Algorithm:** **Superset CFG & Sound Indirect Branch/Jump-Table Symbolization.** Performs backward data-flow slicing on indirect jumps (`base + index * scale`) to safely **over-approximate** jump tables and indirect branch targets into a Superset CFG, paired with a Superset Symbolizer and hardware **Intel CET (`endbr64`)** target anchors to soundly symbolize stripped PIE binaries without broken control flow.

---

### 4. EUROPE & GLOBAL LABS

#### 4.1 CEA LIST (BINSEC Group), Université Paris-Saclay, LORIA / INRIA & VERIMAG (France)
- **Country:** France
- **Lab / University:** CEA LIST (Université Paris-Saclay), LORIA / Université de Lorraine / INRIA, VERIMAG (Univ. Grenoble Alpes / CNRS), and Quarkslab
- **Lead Researchers:** Sébastien Bardin, Grégoire Menguy, Vidal Attias, Nicolas Bellec, Richard Bonichon, Cauim de Souza Lima, Jean-Yves Marion, Robin David, Jonathan Salwan, Marie-Laure Potet
  1. **Xyntia:** Grégoire Menguy, Sébastien Bardin, Richard Bonichon, Cauim de Souza Lima — *Search-Based Local Black-Box Deobfuscation: Understand, Improve and Mitigate* `[S2: OP/IBR/Det]` `[S3: VM/MBA]` — **ACM CCS 2021** | DOI: `10.1145/3460120.3485250` | `arXiv:2102.04805`.
     - **Core Algorithm:** Replaces expensive MCTS (Syntia) with **Iterated Local Search (ILS)** / stochastic search guided by bitwise/arithmetic distance heuristics over concrete black-box I/O samples, achieving 10–100× faster synthesis of MBA, opaque expressions, and VM handlers directly inside `BINSEC`.
  2. **SMIR (Xyntia++):** Vidal Attias, Nicolas Bellec, Grégoire Menguy, Sébastien Bardin, Jean-Yves Marion — *Augmenting Search-based Program Synthesis with Local Inference Rules to Improve Black-box Deobfuscation* `[S3: VM/MBA]` — **ACM CCS 2025** | DOI: `10.1145/3719027.3765134`.
     - **Core Algorithm:** Introduces **SMIR (Search Modulo Inference Rules)**, embedding algebraic/semantic local inference rules directly inside black-box stochastic search to analytically infer arbitrary constants, bit-masks, offsets, and affine/polynomial MBA relations that defeat pure black-box search.
  3. *(Foundational)* **Backward-Bounded DSE:** Sébastien Bardin, Robin David, Jean-Yves Marion — *Backward-Bounded DSE: Targeting Infeasibility Questions on Obfuscated Codes* `[S2: OP/IBR/Det]` — **IEEE S&P 2017** | DOI: `10.1109/SP.2017.36`.
     - **Core Algorithm:** Executes dynamic symbolic execution **backward** from a target branch up to bounded depth $k$, converting infeasible opaque-predicate and stack-tampering proofs into compact local SMT queries without forward path explosion.
  4. *(Foundational)* **Triton + LLVM Devirtualization:** Jonathan Salwan (Quarkslab/UGA/CEA), Sébastien Bardin (CEA), Marie-Laure Potet (UGA/VERIMAG) — *Symbolic Deobfuscation: From Virtualized Code Back to the Original* `[S3: VM/MBA]` — **DIMVA 2018** | DOI: `10.1007/978-3-319-93411-2_17`.
     - **Core Algorithm:** Combines dynamic taint analysis + symbolic execution (**Triton**) to slice virtualized execution traces (Tigress/VMProtect), synthesizes SSA expressions, and lifts them to **LLVM IR** so standard LLVM compiler optimization passes reconstruct clean native binaries.
  5. *(Foundational)* **BINSEC/SE:** Robin David, Sébastien Bardin, Thanh Dinh Ta, Laurent Mounier, Josselin Feist, Marie-Laure Potet, Jean-Yves Marion — *BINSEC/SE: A Dynamic Symbolic Execution Toolkit for Binary-Level Analysis* `[S2: OP/IBR/Det]` — **IEEE SANER 2016**.

#### 4.2 Quarkslab, Thales Trusted Labs, Univ. Grenoble Alpes & Paris-Dauphine/PSL (France) — with Italy
- **Country:** France (with Italy)
- **Lab / University:** Quarkslab (Paris), Université Paris-Dauphine / PSL, Univ. of Trento & Univ. of Verona (Italy); Thales Trusted Labs & Univ. Grenoble Alpes (Institut Fourier)
- **Lead Researchers:** Robin David, Roxane Cohen, Florian Yger, Fabrice Rossi; Luigi Coniglio, Mariano Ceccato; Ramtine Tofighi-Shirazi, Irina Măriuca Asăvoae, Philippe Elbaz-Vincent, Thanh-Ha Le
  1. **QSynth:** Robin David (Quarkslab), Luigi Coniglio (Univ. Trento), Mariano Ceccato (Univ. Verona) — *QSynth: A Program Synthesis based Approach for Binary Code Deobfuscation* `[S2: OP/IBR/Det]` `[S3: VM/MBA]` — **BAR @ NDSS 2020** | DOI: `10.14722/bar.2020.23009`.
     - **Core Algorithm:** **Offline Enumerative Synthesis + Top-Down Randomized BFS AST Rewriting.** Pre-computes a large offline synthesis lookup oracle indexed by I/O behavior vectors; iteratively replaces matching subtrees in obfuscated ASTs with placeholder variables until fixpoint.
  2. **Graph-Based Obfuscation Detection:** Roxane Cohen, Robin David, Florian Yger, Fabrice Rossi (Quarkslab / PSL) — *Identifying Obfuscated Code through Graph-Based Semantic Analysis of Binary Code* `[S2: OP/IBR/Det]` — **Complex Networks 2024 / Applied Network Science** (`arXiv:2504.01481`, DOI: `10.48550/arXiv.2504.01481`).
     - **Core Algorithm:** Function-level obfuscation detection using Graph Neural Networks over semantically enriched CFGs, showing semantic node/edge features outperform pure syntactic graph metrics.
  3. **ML + Static Opaque Predicate Elimination:** Ramtine Tofighi-Shirazi, Irina Măriuca Asăvoae, Philippe Elbaz-Vincent, Thanh-Ha Le (Univ. Grenoble Alpes / Thales Trusted Labs) — *Defeating Opaque Predicates Statically through Machine Learning and Binary Analysis* `[S2: OP/IBR/Det]` — **ACM SPRO @ CCS 2019** | DOI: `10.1145/3338503.3357719` | `arXiv:1909.01640`.
     - **Core Algorithm:** Extracts static binary/CFG/instruction features around conditional jumps and applies supervised ensemble/tree classifiers to statically classify and strip opaque predicates at scale without SMT timeouts.

#### 4.3 Ruhr-Universität Bochum (RUB), CISPA Helmholtz Center & FAU Erlangen-Nürnberg (Germany)
- **Country:** Germany
- **Lab / University:** Ruhr-Universität Bochum (SysSec), CISPA Helmholtz Center for Information Security (Saarbrücken), FAU Erlangen-Nürnberg, and Thales DIS (Munich) with Zimperium (Italy)
- **Lead Researchers:** Moritz Schloegel, Tim Blazytko, Moritz Contag, Cornelius Aschermann, Julius Basler, Thorsten Holz, Ali Abbasi (RUB/CISPA); Anatoli Kalysch, Johannes Götzfried, Tilo Müller (FAU); Peter Garba (Thales Germany), Matteo Favaro (Zimperium Italy)
  1. **Loki:** Moritz Schloegel, Tim Blazytko, Moritz Contag, Cornelius Aschermann, Julius Basler, Ali Abbasi (RUB); Thorsten Holz (CISPA) — *Loki: Hardening Code Obfuscation Against Automated Attacks* `[S3: VM/MBA]` — **31st USENIX Security Symposium, 2022** (`usenix.org/conference/usenixsecurity22/presentation/schloegel`).
     - **Core Algorithm (Hardening Benchmark / Threat Model):** Uses enumerative program synthesis over a context-free grammar to precompute formally verified semantic equivalence classes, then applies recursive randomized rewriting inside VM handlers and MBA key encodings—slashing program-synthesis attack success (e.g., Syntia) down to ~19% and establishing the hardest modern evaluation bar for defensive deobfuscators.
  2. *(Foundational)* **Syntia:** Tim Blazytko, Moritz Contag, Cornelius Aschermann, Thorsten Holz (RUB) — *Syntia: Synthesizing the Semantics of Obfuscated Code* `[S3: VM/MBA]` — **26th USENIX Security Symposium, 2017**.
     - **Core Algorithm:** First Monte Carlo Tree Search (MCTS)-guided black-box program synthesizer for binary execution traces (VMProtect/Themida handlers & MBAs) verified via SMT equivalence.
  3. **Automated Detection of CFF & `msynth`:** Tim Blazytko (RUB / Secret Club, 2020–2021, `synthesis.to`) `[S1: CFF]` `[S3: VM/MBA]`.
     - **Core Algorithms:** (a) **CFG Flattening Score** using dominator-tree coverage and dispatcher-loop centrality/back-edge ratios to auto-flag CFF functions; (b) **`msynth`**, combining offline precomputed equivalence-class lookup tables with Miasm AST rewriting and stochastic synthesis + SMT verification.
  4. *(Foundational)* **VMAttack:** Anatoli Kalysch, Johannes Götzfried, Tilo Müller (FAU Erlangen-Nürnberg) — *VMAttack: Deobfuscating Virtualization-Based Packed Binaries* `[S3: VM/MBA]` — **ACM ARES 2017** | DOI: `10.1145/3098954.3098995`.
     - **Core Algorithm:** Static + dynamic IDA Pro analysis targeting stack-based VMs (VMProtect), compressing redundant trace instructions and lifting bytecode streams to simplified pseudo-instructions.
  5. **SATURN:** Peter Garba (Thales DIS, Munich) & Matteo Favaro (Zimperium, Italy) — *SATURN — Software Deobfuscation Framework Based On LLVM* `[S1: CFF]` `[S2: OP/IBR/Det]` `[S3: VM/MBA]` — **ACM SPRO @ CCS 2019** | DOI: `10.1145/3338503.3357721`.
     - **Core Algorithm:** Lifts obfuscated binaries to LLVM IR via Remill, runs Biondi-style iterative CFG recovery using LLVM optimizations + SMT solving to resolve indirect jumps/opaque predicates, and applies LLVM + Souper superoptimization to fold constant/MBA obfuscations.

#### 4.4 Austria & Benelux (Denuvo GmbH, Univ. of Vienna, St. Pölten UAS, Hex-Rays SA, VU Amsterdam)
- **Country:** Austria (and Belgium / Netherlands)
- **Lab / University:** Denuvo GmbH (Salzburg, Austria); St. Pölten Univ. of Applied Sciences & Univ. of Vienna (Austria); Hex-Rays SA (Belgium); Vrije Universiteit Amsterdam (Netherlands)
- **Lead Researchers:** Benjamin Reichenwallner, Peter Meerwald-Stadler (Denuvo GmbH); Patrick Kochberger, Sebastian Schrittwieser, Stefan Schweighofer, Peter Kieseberg, Edgar R. Weippl (Austria); Garrett Gu (Hex-Rays SA)
  1. **SiMBA:** Benjamin Reichenwallner, Peter Meerwald-Stadler (Denuvo GmbH, Austria) — *Efficient Deobfuscation of Linear Mixed Boolean-Arithmetic Expressions* `[S3: VM/MBA]` — **ACM CheckMATE @ CCS 2022**, pp. 19–28 | DOI: `10.1145/3560831.3564256`.
     - **Core Algorithm:** Exploits the theorem that any $t$-variable linear MBA expression over $n$-bit integers is uniquely determined by its $2^t$ evaluations on $\{0, 1\}^t$. Evaluates the expression on $\{0,1\}^t$, decomposes the resulting signature vector into a minimal disjoint bitwise-basis linear combination directly in milliseconds (no bit-blasting or SMT needed for linear MBAs).
  2. **GAMBA:** Benjamin Reichenwallner, Peter Meerwald-Stadler (Denuvo GmbH, Austria) — *Simplification of General Mixed Boolean-Arithmetic Expressions: GAMBA* `[S3: VM/MBA]` — **IEEE EuroS&PW (WORMA) 2023** | DOI: `10.1109/EuroSPW59978.2023.00053` | `arXiv:2305.06763`.
     - **Core Algorithm:** Extends SiMBA to **general non-linear/polynomial MBAs** by parsing the expression AST, refactoring and isolating non-linear subtrees (e.g., $x \cdot y$, modular products) as temporary variables, iteratively simplifying linear layers with SiMBA, and combining results via algebraic factorization + Z3 verification.
  3. **Virtualization SoK:** Patrick Kochberger, Sebastian Schrittwieser, Stefan Schweighofer, Peter Kieseberg, Edgar R. Weippl (St. Pölten UAS & Univ. of Vienna) — *SoK: Automatic Deobfuscation of Virtualization-protected Applications* `[S3: VM/MBA]` — **ACM ARES 2021** | DOI: `10.1145/3465481.3465772`.
     - **Core Algorithm / Taxonomy:** Systematic classification of automated devirtualization into static syntax/IR, dynamic trace slicing/symbolic execution, and program-synthesis pipelines, benchmarking failure modes across commercial protectors.
  4. **GooMBA (Industry Tool, Belgium):** Garrett Gu (Hex-Rays SA, 2023, `github.com/HexRaysSA/goomba`) `[S3: VM/MBA]` — Hex-Rays microcode plugin implementing SiMBA/algebraic basis simplification + Z3 equivalence validation directly inside IDA Pro.
  5. **European Evaluation (CSR 2026):** Anton Tkachenko — *An Attacker-Oriented Evaluation of OLLVM Obfuscation Resilience Against LLM Deobfuscation* `[S1: CFF]` `[S2: OP/IBR/Det]` `[S4: LLM/NeSy]` — **IEEE CSR 2026** | DOI: `10.1109/csr69374.2026.11759946`.
  6. *(Foundational)* **TypeArmor:** Victor van der Veen, Enes Göktas, Moritz Contag et al. (VU Amsterdam & RUB) — *A Tough Call: Mitigating Advanced Code-Reuse Attacks at the Binary Level* `[S2: OP/IBR/Det]` — **IEEE S&P 2016** | DOI: `10.1109/SP.2016.60`.

---

### 5. VERIFICATION NOTE ON PROMINENT OPEN-SOURCE / INDUSTRY TOOLS (NOT PEER-REVIEWED PAPERS)
To ensure strict academic accuracy in our compendium, the following widely cited names are **open-source/industry reverse-engineering tools** (not peer-reviewed papers):
- **D-810** (Boris Batteux / eShard, France): IDA Pro Hex-Rays microcode plugin for OLLVM/Tigress CFF unflattening, opaque predicate removal, and MBA rewriting (`eshard.com`).
- **DeFlat** (`cq674350529` / `za233`, OSS): `angr`/Triton symbolic-execution OLLVM CFF unflattening scripts widely used as academic baselines (e.g., in DiANa & Baek/Lee TSE'26).
- **MODeflattener** (Suraj Malhotra / `mrT4ntr4`, OSS): Miasm-based static OLLVM CFF deflattener using symbolic IR propagation.
- **`D-CFF`, `NoFlattening`, `Opaq`**: Do **not** correspond to distinct peer-reviewed 2020–2026 binary deobfuscation papers (`D-CFF`/`NoFlattening` appear as PoC script/pass labels; `Opaq` is not a verified binary opaque-predicate venue paper — the verified landmark opaque-predicate papers are **LOOP** CCS'15, **Backward-Bounded DSE** S&P'17, **Tofighi-Shirazi** SPRO'19, **Tung & Harris** BAR'20, and **LUCID** FSE'26).

---

## PART II — CROSS-REFERENCE SUMMARY ACROSS THE 4 SUB-AREAS

| Sub-Area | Key Verified Milestones (2020–2026 + Foundational) | Dominant SOTA Algorithmic Shift |
| :--- | :--- | :--- |
| **1. CFF Detection & Un-Flattening** | Udupa WCRE'05, Yadegari S&P'15, DiANa'19, Blazytko'21, **CaDeCFF** Internetware'22, **Chisel** OOPSLA'24, Lin SEAI'25, **Baek & Lee** IEEE TSE'26, **LUCID** FSE'26 | Moved from brittle OLLVM-specific symbolic execution (`DeFlat`) to **pattern-independent $k$-switch abstract interpretation** (TSE'26), **selective data-flow symbolic execution** (CaDeCFF), and **trace-informed compositional synthesis** (Chisel). |
| **2. Opaque Predicates, Bogus CF, Indirect Branches & Detection** | LOOP CCS'15, Backward-Bounded DSE S&P'17, Tofighi-Shirazi SPRO'19, SATURN SPRO'19, Tung BAR'20, **Ddisasm** USENIX'20, **BPA** NDSS'21, **TREX** S&P'21, **DeepDi** USENIX'22, Cohen'24/25, **SURI** ASPLOS'25, **ALMOND** ISSTA'25, **LUCID** FSE'26 | Shift from forward DSE (path explosion) to **backward-bounded SMT proofs**, **superset CFG + CET symbolization** (SURI), **zero-shot assembly LM error-perplexity detection** (ALMOND), and **LLM predicate mapping rules** (LUCID). |
| **3. Virtualization & MBA Deobfuscation** | Rolles WOOT'09, Syntia USENIX'17, VMAttack ARES'17, Salwan DIMVA'18, VMHunt CCS'18, **QSynth** BAR'20, **NeuReduce** EMNLP'20, **MBA-Solver** PLDI'21, **MBA-Blast** USENIX'21, **Xyntia** CCS'21, **CIA** NDSS'22, **Loki** USENIX'22, **SiMBA** CheckMATE'22, **GAMBA** EuroS&PW'23, **ProMBA** CCS'23/TOSEM'26, **MSiMBA**'24, **SMIR** CCS'25, **gMBA** ACL'25, **Pushan**'26, **VMPredator**'26 | **MBA:** Truth-table basis algebra (`SiMBA`/`MSiMBA`) + AST isolation (`GAMBA`) + synthesis-learned e-graph rewrites (`ProMBA`) + local inference rules in black-box search (`SMIR`). **VM:** Trace-free VPC-sensitive constraint-free symbolic emulation (`Pushan`) + universal core-structure anchors (`VMPredator`). |
| **4. LLM-Assisted & Hybrid Neuro-Symbolic** | **DeGPT** NDSS'24, **LLM4Decompile** EMNLP'24, **ReSym** CCS'24, **gMBA** ACL'25, **Feng & Saha**'25, **BinDeObfBench**'26, **LUCID** FSE'26, **BinMirror**'26, Tkachenko CSR'26 | Pure prompt-based LLMs stall on CFF/MBA/VM. SOTA uses **closed-loop neuro-symbolic verification**: semantic truth tables (`gMBA`), KLEE/Z3 symbolic artifacts (`Feng & Saha`), Prolog consistency (`ReSym`), and DBI state-transfer synthesis + differential testing (`BinMirror`). |

---

## PART III — TOP 5 CONCRETE, HIGH-IMPACT DEFENSIVE DEOBFUSCATION ALGORITHMS TO IMPLEMENT IN ANGERONA

**Current Angerona Gap Audit** (inspected in `src/analysis/`):
- `src/analysis/cf_mba_simplifier.py` currently uses **11 hardcoded regex patterns** + Z3 check (cannot solve arbitrary linear, semi-linear, or polynomial MBAs).
- `src/analysis/deobfuscate.py` currently performs only a **static regex disassembly traversal** — Unicorn/angr symbolic & concrete execution are stubbed/unimplemented.
- `src/analysis/obfuscation_detect.py` & `obfuscation.py` rely on **regex/keyword heuristics** (`switch`, `vm_`, `test reg, reg`), easily evaded by stripped/custom obfuscators.
- `src/analysis/indirect_flow.py` performs pure graph heuristics without backward slicing, superset validation, or symbolic/emulated confirmation.

Below are the **Top 5 highest-ROI defensive algorithms** directly implementable on Angerona's exact stack (`Python + Ghidra/IDA + Capstone + Unicorn + angr + Z3 + LLM`):

### Algorithm 1: Algebraic Truth-Table + AST-Decomposing MBA Simplifier with Learned Rewrite Cache (`SiMBA` + `MSiMBA` + `GAMBA` + `ProMBA`)
- **Target Module:** Upgrade `src/analysis/cf_mba_simplifier.py`
- **Stack:** Pure Python (`ast`, `numpy`/integer linear algebra) + `z3-solver`
- **Exact Pipeline:**
  1. Parse decompiled C / Ghidra P-code / Hex-Rays expressions into a bit-vector AST with tracked bit-width $w \in \{8,16,32,64\}$.
  2. **Bottom-up AST isolation (`GAMBA`):** Factor out non-linear subtrees (e.g., $x \cdot y$, shifts, calls) and non-trivial bitwise constants (`x & C`, `MSiMBA`) as fresh temporary symbols so each residual subtree is a linear MBA over $t$ variables ($t \le 5$).
  3. **Truth-table signature decomposition (`SiMBA` / `MBA-Blast`):** Evaluate the linear subtree on $\{0, 1\}^t$ ($2^t \le 32$ concrete evaluations), project onto a canonical disjoint bitwise basis via linear algebra over $\mathbb{Z}_{2^w}$, and emit the minimal expression in milliseconds without calling Z3 for search.
  4. **Z3 proof gate + learned rewrite cache (`ProMBA`):** Verify `ForAll(vars, orig == simplified)` in `Z3` (bounded timeout; fallback to 64-point black-box I/O check à la `Xyntia`), and cache canonicalized rewrite rules (`orig_pattern -> simplified_pattern`) in a workspace rule table for instant reuse across functions.
- **Impact:** Replaces 11 fragile regexes with mathematically complete simplification of OLLVM/Tigress/VMProtect linear, semi-linear, and nested polynomial MBAs pre-LLM.

### Algorithm 2: Dominator-Centrality CFF Detector + Selective Symbolic / $k$-Switch State-Variable Un-Flattener (`Blazytko` + `CaDeCFF` + `Baek & Lee TSE'26`)
- **Target Modules:** Upgrade `src/analysis/obfuscation_detect.py` and `src/analysis/deobfuscate.py`
- **Stack:** `NetworkX` (already in Angerona) + Ghidra/IDA/Capstone CFG + `angr` / `Unicorn` + `Z3`
- **Exact Pipeline:**
  1. **Compiler-agnostic CFF detection (`Blazytko`):** Compute the CFG dominator tree and natural loops via `NetworkX`. Flag a function as flattened when a loop header $D$ (dispatcher) dominates a high fraction of blocks whose back-edges all converge on a pre-dispatcher/dispatcher hub (eliminating reliance on decompiled `switch` regexes).
  2. **State-variable & backbone identification (`CaDeCFF`):** Backward-slice from the dispatcher's indirect jump / comparison chain to locate the state variable(s) (register or stack slot) and classify basic blocks into *entry*, *dispatcher/backbone*, *real/original blocks (OBBs)*, and *return blocks*.
  3. **Selective symbolic / $k$-switch transition recovery (`CaDeCFF` + `Baek & Lee`):** Rather than full-function symbolic execution, execute **only** each OBB (with $k$-switch dispatcher context when state variables are computed across nested switches) in `angr` (or concrete `Unicorn` seeding when paths have non-symbolic constants) until the dispatcher is re-entered; read the resulting concrete or 2-way conditional state-variable values and map them directly to target OBBs.
  4. **CFG reconstruction & patching:** Emit a clean recovered CFG (edges `OBB_i -> OBB_j` plus branch condition if 2-way), strip dead dispatcher/backbone nodes, and pass the recovered CFG + cleaned pseudocode to Angerona's `reconstructor.py` / `writeback.py`.
- **Impact:** Turns CFF functions (currently un-deobfuscated) into clean structured CFGs without path explosion.

### Algorithm 3: Backward-Bounded DSE + LLM Predicate-Mapping Opaque Predicate & Bogus-CF Pruner (`Backward-Bounded DSE S&P'17` + `LOOP CCS'15` + `LUCID FSE'26`)
- **Target Module:** Add `opaque_predicate_pruner` pass in `src/analysis/deobfuscate.py`
- **Stack:** `Capstone` / Ghidra P-code + `angr`/`Z3` + `Unicorn` + Angerona LLM agent
- **Exact Pipeline:**
  1. **Cheap disassembly-damage & invariant pre-filter (`Tung BAR'20`):** Flag overlapping/invalid branch targets and register-self invariants before invoking solvers.
  2. **Backward-bounded symbolic infeasibility check (`Bardin S&P'17`):** For every remaining conditional branch `Jcc` in flagged functions, extract a backward def-use slice of bounded depth $k$ (e.g., $k \in [8, 32]$ instructions), simplify arithmetic via Algorithm 1 (to defeat MBA-wrapped predicates), and issue two fast local Z3 queries: `SAT(slice ∧ cond)` and `SAT(slice ∧ ¬cond)`. If either is `UNSAT`, the branch is mathematically proven opaque.
  3. **LLM Predicate-Mapping fallback (`LUCID FSE'26`):** For anti-SMT predicates (hash/loop/pointer-aliased invariants where Z3 times out or returns `UNKNOWN`), pass the bounded slice to Angerona's LLM to infer a linear-time **Predicate Mapping Rule**, then validate the proposed invariant across randomized concrete inputs in `Unicorn` (`Runtime Feasible Path Set`) before marking the dead edge pruned (never trusting unverified LLM claims).
- **Impact:** Removes bogus control flow and dead/desynchronizing branches in linear time per branch without global path explosion.

### Algorithm 4: VPC-Sensitive, Constraint-Free Symbolic Emulation + Black-Box Handler Synthesis (`Pushan '26` + `VMPredator '26` + `Xyntia/SMIR CCS'25`)
- **Target Modules:** `src/analysis/deobfuscate.py` & `src/analysis/indirect_flow.py`
- **Stack:** `Capstone` + `angr` (claripy ASTs without solver path constraints) + `Unicorn` + `Z3`
- **Exact Pipeline:**
  1. **VM & Indirect-Branch Core-Structure Detection (`VMPredator` + `SURI`):** Detect high-fanout indirect jumps (`jmp reg` / `jmp [base + idx*scale]`), pushad/context-save prologues, and Intel CET `endbr64` / backward-sliced jump-table anchors to isolate VM entry/exit boundaries and handler tables.
  2. **VPC-Sensitive, Constraint-Free Symbolic Emulation (`Pushan`):** Identify the virtual program counter (VPC) register/memory slot (monotonically read/advanced at each dispatch cycle). Symbolically step basic blocks in `angr`/`claripy` **without accumulating path constraints**, keying CFG states by `(native_PC, concrete_VPC)` so the flat native VM loop unfolds into a clean VPC-indexed CFG of handler transitions.
  3. **Handler Semantic Lifting (`SMIR` + Algorithm 1):** Simplify each handler's symbolic register/stack delta using Algorithm 1 (MBA solver); for opaque/Loki-hardened handlers, run black-box concrete sampling in `Unicorn` + stochastic synthesis augmented with local affine/mask inference rules (`SMIR`), verified by Z3/I/O differential tests.
- **Impact:** Gives Angerona true trace-free devirtualization on Tigress / custom VMs and partial VMProtect handlers without dynamic trace-coverage gaps or SMT path explosion.

### Algorithm 5: Behavior Specification-Guided Neuro-Symbolic Reconstruction & Zero-Shot Obfuscation Triage (`ALMOND ISSTA'25` + `BinMirror '26` + `Chisel OOPSLA'24` + `Feng & Saha '25`)
- **Target Modules:** Upgrade `src/analysis/obfuscation_detect.py`, `src/analysis/reconstructor.py`, and `src/analysis/per_region_equiv.py`
- **Stack:** Lightweight n-gram / small assembly LM + `Unicorn`/`qemu_oracle.py` + `angr`/`Z3` + Angerona LLM + `verify.py`
- **Exact Pipeline:**
  1. **Zero-shot obfuscation triage (`ALMOND`):** Replace fragile keyword regexes in `obfuscation_detect.py` with a clean-binary baseline instruction-transition perplexity scorer (n-gram / lightweight assembly LM trained on clean compiler output) + Blazytko CFG centrality + entropy. High **Continuous Error Perplexity** automatically routes unseen/custom obfuscators into Angerona's deobfuscation path and adjusts structural convergence weights.
  2. **Behavior specification extraction (`BinMirror` + `Chisel`):** For functions that remain opaque after Algorithms 1–4, run multi-seed concrete execution in `Unicorn` (`unicorn_oracle.py`) to record I/O and API/syscall state-transfer specifications ($S_{\text{pre}} \to S_{\text{post}}$) plus backward data-flow slices stripping dead/obfuscation noise.
  3. **Symbolic-conditioned LLM synthesis + closed-loop verification (`Feng & Saha` + `BinMirror`):** Prompt Angerona's LLM with `(filtered slice + simplified MBA expressions + concrete I/O specs + local Z3 path constraints)` to synthesize clean C pseudocode, then **compile and differentially test** the synthesized C against the original obfuscated binary in `Unicorn`/`qemu_oracle.py` (plus `Z3` equivalence check on pure regions), iterating on counterexamples until behaviorally verified.
- **Impact:** Bridges Angerona's existing `unicorn_oracle.py`, `symdec_oracle.py`, and `per_region_equiv.py` into a SOTA 2026 neuro-symbolic deobfuscation loop with cryptographic/runtime verification rather than hallucinated LLM guesses.

---

<a id="track-c--stripped-production-binaries-go-rust-c-pe-mach-o-android--firmware"></a>
# TRACK C — Stripped Production Binaries: Go, Rust, C++, PE, Mach-O, Android & Firmware

## Defensive Reverse Engineering of Stripped Production Binaries (2020–2026): Web-Verified Global Research Compendium

*(Prepared for `docs/HARDENED_BINARY_RE_RESEARCH.md` — every paper title, author list, institution, venue, year, DOI/arXiv ID, and algorithm below was verified via web search. Unverified details are omitted rather than guessed.)*

---

## Coverage Index Across Requested Sub-Areas
- **[SA1] Stripped Go (Golang) Binary RE:** `.gopclntab` / `moduledata` / `itab` / `rtype` / `regabi` / goroutines / runtime-vs-user filtering / Garble CFG recovery.
- **[SA2] Stripped Rust Binary RE:** `Oxidizer` (IEEE S&P '26), vtable/`drop_in_place`/trait/enum/`Option`/`Result`/`?`/macro recovery, panic-string & `cargo-auditable` crate recovery, stdlib filtering, `unsafe` region unmasking.
- **[SA3] Heavily Optimized Stripped C/C++ & Firmware:** `-O3`, LTO, PGO, extreme function inlining, tail-call optimization, stack-frame omission, SIMD auto-vectorization, `.eh_frame`/`.gcc_except_table` CFI/LSDA, RTTI-free class & nested struct recovery, compiler provenance, stripped ARM64/MIPS/RISC-V & bare-metal firmware base-address recovery and rehosting.
- **[SA4] Cross-Format Stripped Production Targets:** Windows PE (`.pdata` / `RUNTIME_FUNCTION` / `UNWIND_INFO` / SEH / `GuardCFFunctionTable`), Mach-O / iOS Swift & ObjC (`__objc_classlist`, `__swift5_types`, `__swift5_fieldmd`, `__swift5_reflstr`, `__swift5_proto`, `dyld_shared_cache`, ARM PAC), Android native `.so` hardening (wiped section headers, `JNI_OnLoad`/`RegisterNatives`, `DT_INIT_ARRAY`, OLLVM).

---

## Part 1: Verified Labs, Papers & Landmark Tools by Country & Institution

### 1. United States (USA)

#### 1.1 Arizona State University — SEFCOM Lab
- **Country:** USA
- **Lab / Institution:** Arizona State University (SEFCOM)
- **Lead Researchers:** Yibo Liu, Zion Leonahenahe Basque, Arvind S. Raj, Chavin Udomwongsa, Chang Zhu, Jie Hu, Changyu Zhao, Fangzhou Dong, Adam Doupé, Tiffany Bao, Yan Shoshitaishvili, Ruoyu Wang
- **Paper / Tool:** *Oxidizer: Toward Concise and High-fidelity Rust Decompilation* (`sefcom/oxidizer`, integrated into `angr`)
- **Venue & Year:** 47th IEEE Symposium on Security and Privacy (**IEEE S&P 2026**)
- **DOI / Repo:** `10.1109/SP63933.2026.00257` | `github.com/sefcom/oxidizer`
- **Sub-Area:** [SA2] Stripped Rust Binary RE
- **Core Algorithm:**
  1. **Rust Compiler Version & Stdlib Identification:** Uses FLIRT-based function matching with match-rate analysis across Rust `1.39.0`–`1.93.0` to identify exact `rustc` version, recover statically linked `std`/`core`/`alloc` functions, and load version-specific Rust type databases (structs, enums).
  2. **Pre-Type-Recovery CFG Simplification:** Identifies and strips compiler-injected Rust safety checks, panic paths, and unwinding boilerplate from the CFG prior to type inference so C-like noise does not pollute type constraints.
  3. **High-Level Rust Abstraction Recovery:** Reconstructs tagged-union `enum` discriminants and `match` arms, collapses nested error-handling branches back into idiomatic `?` propagation, and restores standard macro expansions (`println!`, `format!`, `panic!`).
  4. **Empirical Impact:** Evaluated across 28 real-world Rust binaries (`ripgrep`, `uv`, `bat`, `Firecracker`, `SurrealDB`); human analysts achieved +28% accuracy and -20% completion time vs. Hex-Rays.

#### 1.2 Purdue University (w/ University of Waterloo)
- **Country:** USA (w/ Canada collaboration)
- **Lab / Institution:** Purdue University (Dept. of Computer Science)
- **Lead Researchers:** Danning Xie, Zhuo Zhang, Nan Jiang, Xiangzhe Xu, Lin Tan, Xiangyu Zhang
- **Paper:** *ReSym: Harnessing LLMs to Recover Variable and Data Structure Symbols from Stripped Binaries*
- **Venue & Year:** **ACM CCS 2024** (*ACM SIGSAC Distinguished Paper Award*)
- **DOI:** `10.1145/3658644.3670340`
- **Sub-Area:** [SA2], [SA3] Stripped C/C++/Rust Variable & Struct Recovery
- **Core Algorithm:** Combines fine-tuned LLMs over decompiled pseudocode with a **Prolog-based logical consistency solver** that enforces cross-function offset, field-size, and type unification constraints to recover local variable names and user-defined struct layouts while filtering LLM hallucinations under aggressive optimizations.

- **Lead Researchers:** Yapeng Ye, Zhuo Zhang, Qingkai Shi, Yousra Aafer, Xiangyu Zhang (Purdue Univ. & Univ. of Waterloo)
- **Paper:** *D-ARM: Disassembling ARM Binaries by Lightweight Superset Instruction Interpretation and Graph Modeling*
- **Venue & Year:** **IEEE S&P 2023**
- **DOI:** `10.1109/SP46215.2023.10179307`
- **Sub-Area:** [SA3] Stripped ARM/ARM64/Thumb Disassembly & Firmware
- **Core Algorithm:** Performs lightweight superset disassembly across mixed ARM/Thumb instruction streams and inline literal pools, executes lightweight abstract/superset instruction interpretation to extract register/control-flow semantics, and solves instruction/code-vs-data disambiguation via graph modeling.

#### 1.3 Georgia Institute of Technology (SSLab) — w/ POSTECH (South Korea), Microsoft, GMU
- **Country:** USA / South Korea
- **Lab / Institution:** Georgia Institute of Technology (collaborating with POSTECH, Microsoft, George Mason Univ.)
- **Lead Researchers:** Xiang Cheng, Sangdon Park, HyungSeok Han, Xiaokuan Zhang, Taesoo Kim
- **Paper:** *Ruby: Unmasking Unsafe Rust in Stripped Binaries*
- **Venue & Year:** 56th Annual IEEE/IFIP International Conference on Dependable Systems and Networks (**DSN 2026**)
- **arXiv / DOI:** `arXiv:2211.00111` | `10.48550/arXiv.2211.00111`
- **Sub-Area:** [SA2] Stripped Rust Security Analysis
- **Core Algorithm:** Builds ground-truth datasets (`CrateU`, `RustSecU`) mapping debug-build `unsafe` AST blocks to compiled machine instructions; extracts micro-architectural/instruction idioms emitted by `rustc` for raw pointers, FFI, mutable statics, and unions; trains a calibrated ML classifier (>91% recall at ~6% FPR) that prioritizes `unsafe` regions in stripped Rust binaries to direct downstream `angr` symbolic execution and fuzzing (finding patched bugs in Android Rust libraries).

#### 1.4 Virginia Commonwealth University (VCU) & The Volatility Foundation
- **Country:** USA
- **Lab / Institution:** Virginia Commonwealth University & The Volatility Foundation
- **Lead Researchers:** Hala Ali, Andrew Case, Irfan Ahmed
- **Paper:** *Memory Forensics Techniques for Automated Detection and Analysis of Go Malware*
- **Venue & Year:** **DFRWS USA 2026** / *Forensic Science International: Digital Investigation* (May 2026)
- **arXiv:** `arXiv:2605.14020`
- **Sub-Area:** [SA1] Stripped/Obfuscated Go Binary & Runtime Forensics
- **Core Algorithm:** Volatility 3 plugins targeting Go malware (`BRICKSTORM`, `Obscura`, `Pantegana`): locates `runtime.moduledata` and `.gopclntab` in process memory, walks `itab` (`inter`, `_type`, `fun` dispatch arrays) and `_type` descriptors to reconstruct concrete/interface types, recovers static and heap-allocated pointer-length Go strings, and performs **Go `regabi`-aware backward analysis** from active call sites on goroutine stacks to recover call arguments, C2 endpoints, and crypto keys.

#### 1.5 MIT Lincoln Laboratory, Northeastern University & Georgia Tech
- **Country:** USA
- **Lab / Institution:** MIT Lincoln Laboratory, Northeastern University, Georgia Institute of Technology
- **Lead Researchers:** Andrew Fasano, Zachary Estrada, Luke Craig, Ben Levy, Jordan McLeod, Jacques Becker, Elysia Witham, Cole DiLorenzo, Caden Kline, Ali Bobi, Dinko Dermendzhiev, Tim Leek, William K. Robertson
- **Paper / Tool:** *Target-Centric Firmware Rehosting with Penguin*
- **Venue & Year:** NDSS Workshop on Binary Analysis Research (**BAR 2025**)
- **DOI / Repo:** `10.14722/bar.2025.23010` | `github.com/rehosting/penguin`
- **Sub-Area:** [SA3] Stripped Embedded Linux Firmware (ARM/MIPS/etc.)
- **Core Algorithm:** Replaces rigid one-size-fits-all firmware emulators with a target-centric 4-phase loop (`fw2tar` → `penguin init` → analyst-editable `config.yaml` → `penguin run`): statically analyzes extracted ELF binaries to detect architecture, endianness, init entry points, missing pseudofiles, NVRAM keys, and network interfaces, generating an instrumented whole-system QEMU environment per firmware image.

#### 1.6 Stevens Institute of Technology (w/ Nanjing Univ., UNH)
- **Country:** USA (w/ China collaboration)
- **Lab / Institution:** Stevens Institute of Technology (w/ Nanjing University & University of New Hampshire)
- **Lead Researchers:** Chengbin Pang, Ruotong Yu, Yaohui Chen, Eric Koskinen, Georgios Portokalidis, Bing Mao, Jun Xu
- **Paper 1:** *SoK: All You Ever Wanted to Know About x86/x64 Binary Disassembly But Were Afraid to Ask*
- **Venue & Year:** **IEEE S&P 2021** | **DOI:** `10.1109/SP40001.2021.00012`
- **Paper 2:** *Towards Optimal Use of Exception Handling Information for Function Detection* (Chengbin Pang, Ruotong Yu, Dongpeng Xu, Eric Koskinen, Georgios Portokalidis, Jun Xu)
- **Venue & Year:** **IEEE/IFIP DSN 2021** | **DOI:** `10.1109/DSN48987.2021.00046`
- **Sub-Area:** [SA3], [SA4] `.eh_frame`/CFI & Windows PE `.pdata` Function Boundary Recovery
- **Core Algorithm:** Systematizes x86/x64 disassembly pitfalls (tail calls, jump tables, overlapping/cold chunks, padding, LTO layout) and demonstrates how compiler-emitted exception-handling Call Frame Information (`.eh_frame` FDEs in ELF, `.pdata` `RUNTIME_FUNCTION` in PE) provides near-complete function start/range coverage—while identifying and automatically repairing compiler-generated CFI anomalies that break naive recursive disassembly.

#### 1.7 Carnegie Mellon University — Software Engineering Institute (CMU SEI)
- **Country:** USA
- **Lab / Institution:** Carnegie Mellon University Software Engineering Institute (Pharos / OOAnalyzer group)
- **Lead Researchers:** Edward J. Schwartz, Cory F. Cohen, Stephanie Schwartz
- **Paper:** *Systematic Testing of C++ Abstraction Recovery Systems by Iterative Compiler Model Refinement* (`EmCee`)
- **Venue & Year:** ACM Workshop on Software Understanding and Reverse Engineering (**SURE 2025**)
- **DOI:** `10.1145/3733822.3764669`
- **Sub-Area:** [SA3], [SA4] Stripped C++ Class/Vtable/RTTI-Free Recovery (MSVC/PE)
- **Core Algorithm:** Builds `EmCee`, an iteratively refined formal model of MSVC's C++ object/vtable/VTT layout compiler semantics, paired with grey-box differential fuzzing to expose soundness bugs in RTTI-free C++ binary abstraction recovery tools (`OOAnalyzer` Prolog-based class solver and `VirtAnalyzer`).
- *(Related US work: Rukayat Ayomide Erinfolami & Aravind Prakash, **VirtAnalyzer: Reversing Virtual Inheritance in C++ Binaries**, `arXiv:2003.05039`, 2020 — targets virtual inheritance & construction vtables/VTTs.)*

#### 1.8 The Ohio State University (OSUSecLab)
- **Country:** USA
- **Lab / Institution:** The Ohio State University
- **Lead Researchers:** Haohuang Wen, Zhiqiang Lin, Yinqian Zhang
- **Paper / Tool:** *FirmXRay: Detecting Bluetooth Link Layer Vulnerabilities From Bare-Metal Firmware* (`OSUSecLab/FirmXRay`)
- **Venue & Year:** **ACM CCS 2020**
- **DOI:** `10.1145/3372297.3423344`
- **Sub-Area:** [SA3] Stripped Bare-Metal ARM Cortex-M Firmware Base-Address Recovery
- **Core Algorithm:** Built on Ghidra; automatically determines the unknown load/base address of stripped bare-metal ARM Cortex-M blobs by combining vector-table alignment constraints (initial SP + Reset/ISR handlers), `LDR` literal-pool/global function pointer alignment, and string pointer convergence, followed by data-structure recognition and inter-procedural value resolution.

#### 1.9 Columbia University (w/ Univ. of Toronto) & UC Riverside / Deepbits
- **Country:** USA
- **Lab / Institution:** Columbia University (w/ Univ. of Toronto)
- **Lead Researchers:** Kexin Pei, Jonas Guan, David Williams-King, Junfeng Yang, Suman Jana
- **Paper:** *XDA: Accurate, Robust Disassembly with Transfer Learning*
- **Venue & Year:** **NDSS 2021** | **DOI:** `10.14722/ndss.2021.23112`
- **Sub-Area:** [SA3] Stripped Binary Function & Instruction Boundary Recovery
- **Core Algorithm:** Self-supervised masked-byte pretraining (RoBERTa-style) on raw machine-code byte sequences followed by fine-tuning for instruction-boundary and function-boundary classification, resilient to `-O3`, omitted frame pointers, and inline data.

- **Lab / Institution:** University of California, Riverside & Deepbits Technology Inc.
- **Lead Researchers:** Sheng Yu, Yu Qu, Xunchao Hu, Heng Yin
- **Paper:** *DeepDi: Learning a Relational Graph Convolutional Network Model on Instructions for Fast and Accurate Disassembly*
- **Venue & Year:** **USENIX Security 2022** | URL: `usenix.org/conference/usenixsecurity22/presentation/yu-sheng`
- **Sub-Area:** [SA3] High-Speed Superset Disassembly & Function Entry Detection
- **Core Algorithm:** Decodes a superset of candidate instructions from every byte offset, constructs an **Instruction Flow Graph** with typed relational edges (fall-through, jump, call, overlap), and runs a Relational GCN (R-GCN) to classify true instructions and function entry points at production speed.

#### 1.10 UC Davis & University of Arizona
- **Country:** USA
- **Lab / Institution:** University of California, Davis & University of Arizona
- **Lead Researchers:** Ryan Tsang, Asmita, Doreen Joseph, Soheil Salehi, Prasant Mohapatra, Houman Homayoun
- **Paper:** *FFXE: Dynamic Control Flow Graph Recovery for Embedded Firmware Binaries*
- **Venue & Year:** **USENIX Security 2024**
- **Sub-Area:** [SA3] Embedded Firmware CFG & Base-Address/Vector-Table Recovery
- **Core Algorithm:** Combines forced/targeted dynamic execution with vector-table layout and memory-region bound analysis (handling relocated base addresses vs. `0x0`) to resolve indirect branches and recover sound CFGs on stripped embedded firmware binaries.

#### 1.11 University of Cincinnati
- **Country:** USA
- **Lab / Institution:** University of Cincinnati
- **Lead Researchers:** Ryan Evans, William Hawkins, Boyang Wang
- **Paper:** *RustBound: Function Boundary Detection over Rust Stripped Binaries*
- **Venue & Year:** EAI **SmartSP 2024** (Springer LNICST Vol. 622, 2025)
- **DOI:** `10.1007/978-3-031-93354-7_11`
- **Sub-Area:** [SA2] Stripped Rust Function Boundary Detection
- **Core Algorithm:** Large-scale empirical evaluation of function start/end recovery on stripped Rust binaries demonstrating that IDA Pro and Ghidra accurately recover Rust function *starts* but degrade heavily on function *ends* due to `rustc`/LLVM cold-split/panic/optimization layouts, adapting neural boundary detectors (XDA-style) to Rust binaries.

#### 1.12 North Carolina State University (NCSU)
- **Country:** USA
- **Lab / Institution:** North Carolina State University
- **Lead Researchers:** Chongxin Zhong, Qidong Zhao, Xu Liu
- **Paper:** *BinGo: Pinpointing Concurrency Bugs in Go via Binary Analysis*
- **Venue & Year:** **arXiv (Jan 2022)** | **arXiv / DOI:** `arXiv:2201.06753` / `10.48550/arXiv.2201.06753`
- **Sub-Area:** [SA1] Go Binary Concurrency Semantics Recovery
- **Core Algorithm:** Performs dynamic binary analysis directly on compiled Go binaries without source or compiler modifications by identifying Go runtime concurrency primitives (goroutine creation `runtime.newproc`, channel send/recv/close, mutexes) and tracking happens-before synchronization traces to pinpoint concurrency bugs.

#### 1.13 US Industry Threat Intelligence & Binary RE Labs (Mandiant/Google FLARE & Volexity)
- **Country:** USA (Industry Labs)
- **Mandiant / Google Cloud FLARE — Lead Researcher:** Stephen Eckels et al.
  - **Tool:** **`GoReSym`** (2022–2026, `github.com/mandiant/GoReSym`) — [SA1]
  - **Core Algorithm:** Locates `.gopclntab` via section lookup or endianness-aware magic-byte scanning (`0xfffffffb`/`0xfffffffa`/`0xfffffff0`/`0xfffffff1`) + header sanity validation (`pad1=pad2=0`, `minLC∈{1,2,4}`, `ptrSize∈{4,8}`), cross-references `runtime.moduledata`, and uses embedded version-adapted Go compiler/runtime parsers to extract user vs. stdlib functions, source file/line tables, `itab`s, and `rtype` struct/interface descriptors even in stripped/packed PE/ELF/Mach-O binaries.
- **Volexity Threat Intelligence — Lead Researchers:** Killian Raimbaud, Paul Rascagneres
  - **Tool:** **`GoResolver`** (April 2025, `github.com/volexity/GoResolver`) — [SA1]
  - **Core Algorithm:** Combines Go runtime metadata extraction with **Control-Flow Graph (CFG) similarity matching** against clean Go stdlib/package reference binaries to recover randomized/obfuscated function and package names from `garble`-obfuscated and stripped Go binaries, exporting directly to IDA Pro and Ghidra plugins.

---

### 2. China

#### 2.1 Tsinghua University, Huazhong University of Science & Technology (HUST) & Zhongguancun Laboratory
- **Country:** China
- **Lab / Institution:** Tsinghua University, HUST, and Zhongguancun Laboratory
- **Lead Researchers:** Jiaming Wang, Gongming Wang, Songtao Yang, Xi Cao, Chao Zhang
- **Paper:** *CLASScanner: Efficient C++ Class Recovery from Binaries Driven by Object Flow Graphs*
- **Venue & Year:** **PACMSE / ACM ISSTA 2026**
- **DOI:** `10.1145/3832103`
- **Sub-Area:** [SA3] RTTI-Free & Non-Polymorphic C++ Class Recovery
- **Core Algorithm:** Eliminates dependency on RTTI, vtables, and dynamic test suites by constructing an **Object Flow Graph (OFG)**—a static data-flow abstraction tracking object allocation, `this`-pointer propagation, field accesses, and inter-procedural lifecycle interactions. A progressive analysis pipeline then pairs the structural OFG backbone with targeted **LLM-based semantic reasoning** to infer class layouts, member attributes, constructors/destructors, and inheritance/composition hierarchies—including **non-polymorphic** classes.

#### 2.2 Sichuan University & Information Engineering University
- **Country:** China
- **Lab / Institution:** Sichuan University & Information Engineering University
- **Lead Researchers:** Yuxin Chen, Zhiyang Fang, Shiyi Wu, Yixin Xu, Yuhang Wang, Xiaokang Yin, Junfeng Wang
- **Paper:** *RecStruct: Recovering Nested Struct Types from Stripped Binaries via Stack-Driven Unification*
- **Venue & Year:** 35th USENIX Security Symposium (**USENIX Security 2026**)
- **arXiv:** `arXiv:2505.16366` | URL: `usenix.org/conference/usenixsecurity26/presentation/chen-yuxin`
- **Sub-Area:** [SA3] Decompiler-Agnostic Stripped Nested Struct Recovery
- **Core Algorithm:** Performs lightweight flow-insensitive symbolic execution to collect base+offset memory access constraints, then resolves composite and recursive nested structs via **Stack-Driven Unification** (a union-find algorithm augmented with an offset stack), avoiding expensive SMT/Prolog constraint solving and scaling to large stripped production binaries (QEMU, OpenSSL).

#### 2.3 Southern University of Science and Technology (SUSTech) & Tencent Security Keen Lab
- **Country:** China
- **Lab / Institution:** SUSTech & Tencent Security Keen Lab
- **Lead Researchers:** Ling Jiang, Junwen An, Huihui Huang, Qiyi Tang, Sen Nie, Shi Wu, Yuqun Zhang
- **Paper:** *BinaryAI: Binary Software Composition Analysis via Intelligent Binary Source Code Matching*
- **Venue & Year:** **IEEE/ACM ICSE 2024**
- **DOI:** `10.1145/3597503.3639100`
- **Sub-Area:** [SA1], [SA3] Stripped Binary-to-Source SCA & Library Filtering
- **Core Algorithm:** Two-phase binary-to-source matching combining Transformer-based cross-modal function embeddings with link-time locality/call-graph neighborhood constraints to isolate statically linked OSS libraries inside stripped production binaries.

#### 2.4 Xi'an Jiaotong University (XJTU) & Tencent Security Keen Lab
- **Country:** China
- **Lab / Institution:** Xi'an Jiaotong University & Tencent Security Keen Lab
- **Lead Researchers:** Ang Jia, Ming Fan, Wuxia Jin, Xi Xu, Zhaohui Zhou, Qiyi Tang, Sen Nie, Shi Wu, Ting Liu
- **Paper:** *1-to-1 or 1-to-n? Investigating the Effect of Function Inlining on Binary Similarity Analysis*
- **Venue & Year:** **ACM TOSEM 2023**
- **DOI:** `10.1145/3561385`
- **Sub-Area:** [SA3] Extreme Function Inlining & `-O3` Optimization Resilience
- **Core Algorithm:** Empirical and formal analysis proving that aggressive compiler inlining breaks 1-to-1 function matching assumptions in stripped binaries, replacing them with **1-to-n caller-callee containment relationships**; quantifies accuracy drops across BCSD engines and establishes partial-subgraph/inlining-aware matching criteria.

#### 2.5 Peking University & Alibaba Group (w/ Indiana University Bloomington)
- **Country:** China (w/ USA collaboration)
- **Lab / Institution:** Peking University, Alibaba Group & Indiana University Bloomington
- **Lead Researchers:** Dexin Liu, Yue Xiao, Chaoqi Zhang, Kaitao Xie, Xiaolong Bai, Shikun Zhang, Luyi Xing
- **Paper:** *iHunter: Hunting Privacy Violations at Scale in the Software Supply Chain on iOS*
- **Venue & Year:** 33rd USENIX Security Symposium (**USENIX Security 2024**)
- **Sub-Area:** [SA4] Mach-O / iOS Objective-C & Swift Binary Analysis
- **Core Algorithm:** Parses stripped iOS Mach-O binaries by extracting Objective-C (`__objc_classlist`, method lists, inheritance trees) and Swift runtime metadata, uses **finite-state automata** for Swift name demangling/type reconstruction, and runs under-constrained symbolic execution to build inter-procedural data-flow graphs across ObjC/Swift boundaries.

#### 2.6 Zhejiang University, Xidian University & Hangzhou Cyberserval
- **Country:** China
- **Lab / Institution:** Zhejiang University (incl. ZJU-Hangzhou Global Scientific & Technological Innovation Center), Xidian University, Hangzhou Cyberserval
- **Lead Researchers:** Zechao Cai, Jiaxun Zhu, Wenbo Shen, Yutian Yang, Rui Chang, Kui Ren, Yu Wang, Jinku Li
- **Paper:** *Demystifying Pointer Authentication on Apple M1*
- **Venue & Year:** 32nd USENIX Security Symposium (**USENIX Security 2023**)
- **Sub-Area:** [SA4] ARM64e / Mach-O Apple Pointer Authentication (PAC) RE
- **Core Algorithm:** Reverse-engineers Apple's customized ARMv8.3-A Pointer Authentication (`PACIA`/`AUTIA`/`BLRAA`) implementation across macOS/iOS ARM64e Mach-O binaries and XNU, clarifying PAC key diversification, ABI signing conventions for vtables/function pointers/return addresses, and CFI constraints needed by static lifters/decompilers.

#### 2.7 Hong Kong Polytechnic University (PolyU), Zhejiang Univ., Tsinghua Univ. (w/ PSU, WSU)
- **Country:** China / Hong Kong SAR (w/ USA collaboration)
- **Lab / Institution:** PolyU, Zhejiang University, Tsinghua University (w/ Penn State & Washington State)
- **Lead Researchers:** Hao Zhou, Shuohan Wu, Xiapu Luo, Ting Wang, Yajin Zhou, Chao Zhang, Haipeng Cai
- **Paper:** *NCScope: Hardware-Assisted Analyzer for Native Code in Android Apps*
- **Venue & Year:** **ACM ISSTA 2022**
- **DOI:** `10.1145/3533767.3534410`
- **Sub-Area:** [SA4] Hardened Android Native `.so` & `JNI_OnLoad`/`RegisterNatives` Tracing
- **Core Algorithm:** Uses ARM CoreSight Embedded Trace Macrocell (**ETM**) hardware instruction tracing paired with Android **eBPF** probes to trace stripped, packed, and anti-debug-hardened Android `.so` libraries at near-zero software-detection footprint, capturing dynamically registered `JNI_OnLoad`/`RegisterNatives` bindings and instruction-level traces.

#### 2.8 Xidian University (w/ Palo Alto Networks, PSU, UNSW) & Tianjin / Nankai Univ. (w/ NTU Singapore)
- **Country:** China (w/ USA, Australia, Singapore collaborations)
- **Xidian Univ. — Lead Researchers:** Yafei Wu, Cong Sun, Dongrui Zeng, Gang Tan, Siqi Ma, Peicheng Wang
  - **Paper:** *LibScan: Towards More Precise Third-Party Library Identification for Android Applications* (**USENIX Security 2023**) — [SA4] Fine-grained method-opcode & call-chain similarity resilient to optimization, obfuscation, and packing.
- **Tianjin Univ. & Nankai Univ. (w/ NTU Singapore) — Lead Researchers:** Shiyang Zhang, Chengwei Liu, Sen Chen, Lyuye Zhang, Yang Liu
  - **Paper:** *DroidNative: A Greedy-Constructed Large-Scale Indexing for Android Native Libraries* (**IEEE/ACM ASEW A-Mobile 2025**, DOI: `10.1109/ASEW67777.2025.00028`) — [SA4] Greedy feature extraction & indexing across >60K Android native `.so` libraries / 292K versions for stripped native TPL/SCA attribution.

---

### 3. South Korea

#### 3.1 Sungkyunkwan University (SKKU) — SoftSec / SecAI Lab
- **Country:** South Korea
- **Lab / Institution:** Sungkyunkwan University (SKKU)
- **Lead Researchers (Paper 1):** Omar Abusabha, Jiyong Uhm, Tamer Abuhmed, Hyungjoon Koo
- **Paper 1:** *A Deep Dive into Function Inlining and its Security Implications for ML-based Binary Analysis*
- **Venue & Year:** **NDSS 2026**
- **DOI / arXiv:** `10.14722/ndss.2026.241872` | `arXiv:2512.14045`
- **Sub-Area:** [SA3] Extreme Function Inlining & ML-Based RE Fragility
- **Core Algorithm:** Systematically dissects compiler inlining cost models (LLVM) and introduces **"extreme inlining"** compiler flag regimes that push inlining ratios far beyond standard `-O3`. Demonstrates how merging callees into callers destroys static CFG topology, instruction n-grams, and function boundaries, causing severe degradation/evasion in ML-based BCSD, malware classification, and symbol/type recovery models on stripped binaries.

- **Lead Researchers (Paper 2):** Hohyeon Jang, Nozima Murodova, Hyungjoon Koo
- **Paper 2:** *ToolPhet: Inference of Compiler Provenance From Stripped Binaries With Emerging Compilation Toolchains*
- **Venue & Year:** *IEEE Access*, Vol. 12, pp. 12667–12682 (**Jan 2024**)
- **DOI:** `10.1109/ACCESS.2024.3355098`
- **Sub-Area:** [SA1], [SA2], [SA3] Multi-Toolchain Compiler Provenance (GCC, Clang, Rust, Go, Nim)
- **Core Algorithm:** End-to-end **BERT-based Transformer** pre-trained on disassembled instruction sequences across GCC, Clang, Rust (`rustc`), Go (`gc`), and Nim; fine-tuned on two complementary downstream heads—**(1) Toolchain Classification** and **(2) Binary Code Similarity Detection**—explicitly resolving transpiled/shared-backend ambiguity (e.g., Nim compiling through GCC/Clang) and identifying default language runtime subroutines in stripped binaries without brittle signature databases.

#### 3.2 Korea University — Software Security and Privacy Laboratory
- **Country:** South Korea
- **Lab / Institution:** Korea University
- **Lead Researchers:** Heedong Yang, Jeongwoo Lee, Hajin Yun, Seunghoon Woo
- **Paper:** *SBridge: Identifying Source-to-Binary Function Similarity via Cross-Domain Control Block Matching*
- **Venue & Year:** **PACMSE / ACM FSE 2026**
- **DOI / arXiv:** `10.1145/3797090` | `arXiv:2606.28058`
- **Sub-Area:** [SA3] Optimization & Inlining-Resilient Source-to-Binary Matching
- **Core Algorithm:** Bridges the cross-domain semantic gap between source functions and aggressively optimized/inlined stripped binaries via **Cross-Domain Control Block Matching**: extracts fine-grained structural control-block invariants (loops, branch predicates, constants, API anchors) from both source AST/CFGs and binary CFGs, allowing partial-function and inlined-OSS component matching even when 1:1 function boundaries are erased by `-O3`/LTO/inlining.

#### 3.3 KAIST — SoftSec Lab & SysSec Lab (w/ Oregon State Univ.)
- **Country:** South Korea
- **Lab / Institution:** KAIST (SoftSec Lab)
- **Lead Researchers (Paper 1):** Soomin Kim, Hyungseok Kim, Sang Kil Cha
- **Paper 1:** *FunProbe: Probing Functions from Binary Code through Probabilistic Analysis*
- **Venue & Year:** **ACM ESEC/FSE 2023**
- **DOI:** `10.1145/3611643.3616366`
- **Sub-Area:** [SA3], [SA4] Stripped Function Boundary Recovery (ELF `.eh_frame`, PE `.pdata`, Tail Calls)
- **Core Algorithm:** Formulates architecture-neutral stripped function entry identification as Bayesian inference over a factor graph combining **16 weighted probabilistic hints**—explicitly integrating `.eh_frame` (ELF) and `.pdata` (PE) unwind addresses, direct/tail-call targets, alignment/padding, and prologue/call-graph relationships—achieving high precision/recall across x86/x64/ARM/MIPS without training data.

- **Lead Researchers (Paper 2):** Mingeun Kim, Dongkwan Kim, Eunsoo Kim, Suryeon Kim, Yeongjin Jang, Yongdae Kim (KAIST, MND, Oregon State Univ.)
- **Paper 2:** *FirmAE: Towards Large-Scale Emulation of IoT Firmware for Dynamic Analysis*
- **Venue & Year:** **ACM ACSAC 2020**
- **DOI:** `10.1145/3427228.3427294`
- **Sub-Area:** [SA3] Stripped Linux Embedded Firmware Rehosting (ARM/MIPS)
- **Core Algorithm:** Introduces five targeted arbitration heuristics (boot, network, NVRAM, kernel, and filesystem/init arbitration) to overcome emulation boot failures in stripped MIPS/ARM Linux IoT firmware images, raising whole-system emulation success dramatically over Firmadyne.

*(Note: POSTECH / Taesoo Kim also co-authored **Ruby**, DSN 2026 — see §1.3.)*

---

### 4. Europe & Global

#### 4.1 Switzerland — EPFL (HexHive Lab, w/ UC Irvine & Univ. of Padua)
- **Country:** Switzerland (w/ USA & Italy collaborations)
- **Lab / Institution:** EPFL (HexHive Lab)
- **Lead Researchers (Paper 1):** Luca Di Bartolomeo, Philipp Mao, Yu-Jye Tung, Jessy Ayala, Samuele Doria, Paolo Celada, Marcel Busch, Joshua Garcia, Eleonora Losiouk, Mathias Payer
- **Paper 1:** *Hercules Droidot and the murder on the JNI Express* (**POIROT**)
- **Venue & Year:** 34th USENIX Security Symposium (**USENIX Security 2025**)
- **Sub-Area:** [SA4] Stripped Android Native `.so` & Bidirectional JNI Analysis
- **Core Algorithm:** Automatically synthesizes fuzzing harnesses for closed-source/stripped Android `.so` native libraries without source code by analyzing bidirectional Java↔JNI API call sequences, recovering JNI argument/object constraints, and fuzzing across the JNI boundary.

- **Lead Researchers (Paper 2):** Philipp Mao, Marcel Busch, Mathias Payer (EPFL)
- **Paper 2:** *NASS: Fuzzing All Native Android System Services with Interface Awareness and Coverage*
- **Venue & Year:** 34th USENIX Security Symposium (**USENIX Security 2025**)
- **Sub-Area:** [SA4] Stripped Android Native System Service RPC Recovery
- **Core Algorithm:** Uses **deserialization-guided interface extraction** on stripped native Android Binder RPC binaries to automatically recover proprietary `Parcel` deserialization schemas and RPC transaction interfaces without source code.

#### 4.2 France / Switzerland — Télécom Paris & Ledger Donjon (w/ Univ. of the Western Cape)
- **Country:** France / Switzerland (w/ South Africa)
- **Lab / Institution:** Télécom Paris & Ledger Donjon
- **Lead Researchers:** Karolina Gorna, Nicolas Iooss, Yannick Seurin, Rida Khatoun, Keith Makan
- **Papers:**
  1. *Zorya: Automated Concolic Execution of Single-Threaded Go Binaries* (**ACM SAC 2026**)
  2. *From TinyGo to gc Compiler: Extending Zorya's Concolic Framework to Real-World Go Binaries* (**arXiv:2605.03492**, May 2026)
- **Sub-Area:** [SA1] Go Binary Concolic Execution & `gc` Runtime Handling
- **Core Algorithm:** Lifts real-world `gc`-compiled Go binaries to **Ghidra P-Code IR** and executes concolically via **Z3**; handles Go's multi-threaded runtime preemption and goroutine state by restoring OS thread snapshots from debugger dumps and applying copy-on-write overlay path exploration to detect bugs (e.g., nil-pointer dereferences) in compiled Go executables.

#### 4.3 Germany — TU Berlin / BIFOLD & Binarly Inc.
- **Country:** Germany (w/ Global Industry Lab)
- **Lab / Institution:** TU Berlin, BIFOLD & Binarly, Inc.
- **Lead Researchers:** Lukas Seidel, Sam L. Thomas, Konrad Rieck
- **Paper:** *Practical Type Inference: High-Throughput Recovery of Real-World Structures and Function Signatures* (**XTRIDE**)
- **Venue & Year:** **ACM CODASPY 2026**
- **arXiv / DOI:** `arXiv:2603.08225` | `10.48550/arXiv.2603.08225`
- **Sub-Area:** [SA3] High-Throughput Stripped Binary Type & Struct Recovery
- **Core Algorithm:** Extends n-gram binary type prediction (`STRIDE`) to recover complex real-world structs and function signatures at **~0.04 ms/function** with calibrated confidence scores suitable for large-scale stripped firmware and production binary triage.

#### 4.4 Germany — Ruhr-Universität Bochum & CISPA Helmholtz Center
- **Ruhr-Universität Bochum (w/ VU Amsterdam & UC Santa Barbara):**
  - **Lead Researchers:** Tobias Scharnowski, Nils Bars, Moritz Schloegel, Eric Gustafson, Marius Muench, Giovanni Vigna, Christopher Kruegel, Thorsten Holz, Ali Abbasi
  - **Paper:** *Fuzzware: Using Precise MMIO Modeling for Effective Firmware Fuzzing* (**USENIX Security 2022**) — [SA3]
  - **Core Algorithm:** Eliminates manual peripheral modeling for stripped bare-metal ARM Cortex-M firmware blobs by running local symbolic execution (`angr`) on-the-fly at each unmodeled MMIO read to synthesize minimal bit-level peripheral models (constant, passthrough, bitextract, set) directly from how stripped firmware code consumes register values.
- **CISPA Helmholtz Center for Information Security (Germany):**
  - **Lead Researchers:** Arash Ale Ebrahim, Nils Ole Tippenhauer
  - **Paper:** *Protocol Prying: Systematic Vulnerability Research in the AirDrop and Android Quick Share Proximity Transfer Protocols* (**USENIX Security 2025**) — [SA4] Systematic binary RE of proprietary stripped macOS/iOS Mach-O daemons (including Swift `fatalError` logic flaws and HTTP/protocol parser bugs).

#### 4.5 Netherlands — Vrije Universiteit Amsterdam (VUSec, w/ UCSD & UCSB)
- **Country:** Netherlands (w/ USA collaboration)
- **Lab / Institution:** Vrije Universiteit Amsterdam (VUSec)
- **Lead Researchers:** Victor Duta, Fabian Freyer, Fabio Pagani, Marius Muench, Cristiano Giuffrida
- **Paper:** *Let Me Unwind That For You: Exceptions to Backward-Edge Protection*
- **Venue & Year:** **NDSS 2023**
- **DOI:** `10.14722/ndss.2023.23295` (also indexed as `232295`)
- **Sub-Area:** [SA3], [SA4] ELF `.eh_frame`/`.gcc_except_table` & Windows PE `.pdata`/SEH Unwind Internals
- **Core Algorithm:** Deeply dissects C++/OS exception unwinding tables (`.eh_frame` DWARF CFI + `.gcc_except_table` LSDA landing pads on Linux, `.pdata`/SEH unwind metadata on Windows) showing how unwind state machines encode exact stack-frame restoration rules, catch/cleanup handlers, and object destructor edges—crucial both defensively (for CFI auditing) and for unwinding-driven RE.

#### 4.6 Luxembourg — University of Luxembourg (SnT)
- **Country:** Luxembourg (w/ France, Germany, Australia collaborators)
- **Lab / Institution:** University of Luxembourg (SnT)
- **Lead Researchers:** Jordan Samhi, Jun Gao, Nadia Daoudi, Pierre Graux, Henri Hoyez, Xiaoyu Sun, Kevin Allix, Tegawendé F. Bissyandé, Jacques Klein
- **Paper:** *JuCify: A Step Towards Android Code Unification for Enhanced Static Analysis*
- **Venue & Year:** **IEEE/ACM ICSE 2022**
- **DOI:** `10.1145/3510003.3512766`
- **Sub-Area:** [SA4] Android Native `.so` + DEX Unified Call Graph
- **Core Algorithm:** Recovers native `.so` call graphs and `JNI` cross-language edges (including dynamically registered native methods and Java callbacks from native code) and unifies them into Soot/Jimple IR so standard Android static analyzers can analyze hidden native behavior.

#### 4.7 United Kingdom — University of the West of England (UWE Bristol)
- **Country:** UK
- **Lab / Institution:** University of the West of England (UWE Bristol)
- **Lead Researchers:** Yen Wang, Benedict Gaster, Nathan Renney, Phil Legg
- **Paper:** *Stripped but not Silent: Rust Crate Identity Survives in Panic Metadata that Mainstream Reverse-Engineering Platforms Do Not Natively Attribute*
- **Venue & Year:** **SSRN Preprint / Zenodo (July 2026)**
- **DOI:** `10.2139/ssrn.7123266`
- **Sub-Area:** [SA2] Stripped Rust Crate & Panic Metadata Attribution
- **Core Algorithm:** Formalizes the "stripping-identity asymmetry" in Rust binaries: even after `-s`/`strip`, Cargo registry paths, crate names, versions, and source file/line tuples persist inside `.rodata` panic/assertion metadata structures (`core::panic::Location`); automates crate-to-function attribution via `.rodata` string/xref resolution that IDA/Ghidra display raw but do not natively attribute.

#### 4.8 Cyprus & Romania — University of Cyprus & TU Cluj-Napoca
- **University of Cyprus — Lead Researchers:** Antonis Louka, Antreas Dionysiou, Elias Athanasopoulos
  - **Paper:** *Validating Memory Safety in Rust Binaries* (**ACM EuroSec 2024**, DOI: `10.1145/3642974.3652281`) — [SA2] Binary-level validation of compile-time spatial/temporal Rust safety guarantees at load time on distributed production binaries.
- **Technical University of Cluj-Napoca (Romania) — Lead Researchers:** Denisa Muntean, Ciprian Oprişa
  - **Paper:** *Software Composition Analysis on Rust Binaries* (**IEEE ICCP 2025**, DOI: `10.1109/ICCP66070.2025.11181216`) — [SA2] SCA fingerprinting and dependency recovery across stripped and aggressively optimized Rust binaries.

#### 4.9 Canada — University of Toronto & Carleton University
- **University of Toronto — Lead Researcher:** Zixu Zhou
  - **Paper:** *Decompiling Rust: An Empirical Study of Compiler Optimizations and Reverse Engineering Challenges* (**arXiv:2507.18792**, July 2025) — [SA2] Benchmark study quantifying how `--release` optimizations, monomorphized generics, trait objects, iterators, and `Option`/`Result` error handling degrade mainstream decompilers.
- **Carleton University — Lead Researchers:** Mohammad Hossein Asghari, Lianying Zhao
  - **Paper:** *To Unpack or Not to Unpack: Living with Packers to Enable Dynamic Analysis of Android Apps* (**Purifire**, **arXiv:2509.16340**, Sept 2025) — [SA4] Kernel-level eBPF evasion-resistant dynamic analysis framework enabling behavioral analysis of packed/hardened Android native apps without brittle static unpacking.

#### 4.10 Singapore — National University of Singapore (NUS)
- **Country:** Singapore
- **Lab / Institution:** National University of Singapore (NUS)
- **Lead Researchers:** Lambang Akbar Wijayadi, Yuancheng Jiang, Roland H.C. Yap, Zhenkai Liang, Zhuohao Liu
- **Paper:** *Evaluating Disassembly Errors With Only Binaries* (`TraceBin`)
- **Venue & Year:** **ACM ASIA CCS 2025**
- **DOI / arXiv:** `10.1145/3708821.3733884` | `arXiv:2506.20109`
- **Sub-Area:** [SA3] Binary-Only Disassembly Auditing Under `-O3` + LTO
- **Core Algorithm:** Uses dynamic execution tracing (`TraceBin`) to soundly detect disassembly and CFG recovery errors (hidden/misaligned instructions, broken indirect edges) in closed-source stripped binaries compiled with `-O3 + LTO` without needing source code or compiler ground truth.

#### 4.11 Global Open-Source & Commercial Production RE Tooling Benchmarks
- **Go RE:** **`Redress`** (Joakim Kennedy / `go-re.tk`) — parses `gopclntab`, `moduledata`, Go compiler version, packages, and types; **Hex-Rays IDA Pro 9.1/9.2** (Belgium) — native **tuple types** for Go multi-register returns under `regabi`.
- **Rust RE:** **`cargo-auditable`** (embeds zlib-compressed JSON crate dependency graph in `.dep-v0` section); **`rustbinsign`** (stdlib/crate FLIRT signature generation for stripped Rust); **`GhidRust`** (Rust idiom/vtable/drop recovery plugin).
- **Mach-O / iOS RE:** **`dsdump`** (Derek Selander) — fast Objective-C (`__objc_classlist`) & Swift (`__swift5_types`/`__swift5_fieldmd`) class dumper; **`ipsw`** (Blacktop) — Apple IPSW & `dyld_shared_cache` extractor, dylib splitter, Swift/ObjC dumper, and cross-version binary differ.
- **Firmware Base-Address RE:** **`rbasefind`** (exhaustive string-offset vs. 32-bit pointer intersection voting) & **`binbloom` v2** (Quarkslab, France — 32/64-bit endianness + base address heuristic solver) & Binary Ninja **BASE**.

---

## Part 2: Technical Synthesis of Core Production-Binary Recovery Mechanics (Sub-Areas 1–4)

1. **[SA1] Stripped Go Binaries:**
   - **`.gopclntab` Magic & Endianness Auto-Detection:** `runtime.pcHeader` begins with 4-byte negative `uint32` magic (`0xfffffffb` Go 1.2–1.15; `0xfffffffa` Go 1.16–1.17; `0xfffffff0` Go 1.18–1.19 relative entry PCs; `0xfffffff1` Go 1.20+). Sanity validation checks `pad1==0`, `pad2==0`, `minLC∈{1,2,4}`, `ptrSize∈{4,8}`. Even when section headers are stripped, scanning raw `PT_LOAD`/`.rdata` segments recovers `funcnametab`, `functab`, `filetab`, and `pctab`.
   - **`moduledata` → `itab` / `rtype` Type Reconstruction:** Back-referencing the `pcHeader` VA locates `runtime.moduledata`, unlocking `types`/`typelinks` (`_type`/`rtype` descriptors with struct field names, offsets, kinds) and `itablinks` (concrete-to-interface method dispatch arrays `fun[]`).
   - **Runtime/Stdlib Filtering & `regabi`:** Partition recovered package prefixes (`runtime.*`, `internal/*`, `syscall.*`, `reflect.*`, `net/*`, stdlib vs. `main.*`/third-party module paths from `.go.buildinfo`). Under Go 1.17+ `regabi` (AMD64: `RAX, RBX, RCX, RDI, RSI, R8–R11`; ARM64: `R0–R15`), multi-value returns and pointer-length string/slice pairs travel in register tuples rather than stack slots. Against `garble` obfuscation, fall back to CFG similarity (`GoResolver`).

2. **[SA2] Stripped Rust Binaries:**
   - **Layered Metadata Survival ("Stripped but not Silent"):** Check `.dep-v0` (`cargo-auditable`), `.comment`/`.rodata` `rustc` commit hash (`rustc/<40-hex>`), and `.rodata` Cargo registry paths (`~/.cargo/registry/src/.../<crate>-<ver>/src/...`) + `core::panic::Location` structs (file ptr, len, line, col).
   - **Stdlib Filtering & Version-Specific Type DBs (`Oxidizer`):** Match `rustc` version via FLIRT/hash match-rate analysis, filter `std`/`core`/`alloc` noise, then simplify panic/bounds-check/unwind edges *before* type inference.
   - **Trait Vtables & Idioms:** Dynamic dispatch (`dyn Trait`) uses 2-word fat pointers `(data_ptr, vtable_ptr)` where every Rust vtable starts with `[drop_in_place_fn_ptr, size: usize, align: usize, trait_method_0, ...]`. Enum niche optimizations and discriminant switches map back to `Option`/`Result`/`?` propagation. Prioritize high-risk auditing on ML-flagged `unsafe` blocks (`Ruby`).

3. **[SA3] Heavily Optimized Stripped C/C++ & Embedded Firmware:**
   - **Extreme Inlining & LTO (`-O3`, PGO):** Destroys 1-to-1 function granularity (`Jia et al.` TOSEM'23; `Abusabha et al.` NDSS'26). Defend via **control-block-level cross-domain matching** (`SBridge` FSE'26) and binary-only dynamic trace auditing (`TraceBin` ASIA CCS'25).
   - **Stack-Frame Omission (`-fomit-frame-pointer`), Tail Calls & C++ Exceptions:** Parse `.eh_frame` DWARF CFI FDEs (exact `[start, end)` function intervals + Canonical Frame Address `CFA` rules per PC offset + saved-register unwind offsets) and `.gcc_except_table` LSDA (call-site table + landing pads → C++ `try`/`catch` and RAII destructor cleanup edges), fused with probabilistic factor-graph recovery (`FunProbe` FSE'23; `Pang et al.` DSN'21).
   - **RTTI-Free Class & Nested Struct Recovery:** Combine flow-insensitive **Stack-Driven Unification** (`RecStruct` USENIX'26) for nested C/C++ structs with **Object Flow Graph (OFG)**-guided progressive static+LLM inference (`CLASScanner` ISSTA'26) for non-polymorphic classes, plus high-throughput n-gram inference (`XTRIDE` CODASPY'26).
   - **SIMD Auto-Vectorization & Bare-Metal Firmware:** Track vector-register lane propagation (XMM/YMM/NEON) to prevent type-inference collapse on vectorized loops; for stripped ARM/MIPS/RISC-V blobs, combine vector-table/pointer-voting base-address recovery (`FirmXRay`, `rbasefind`, `binbloom`), superset ARM/Thumb graph disassembly (`D-ARM`), on-the-fly symbolic MMIO modeling (`Fuzzware`), and target-centric Linux rehosting (`Penguin`).

4. **[SA4] Cross-Format Stripped Production Targets:**
   - **Windows PE (x64/ARM64):** Parse `IMAGE_DIRECTORY_ENTRY_EXCEPTION` (`.pdata` `RUNTIME_FUNCTION` `{BeginAddress, EndAddress, UnwindInfoAddress}` → `UNWIND_INFO` prolog size, frame register, unwind opcodes, SEH/C++ handler RVA) AND `IMAGE_LOAD_CONFIG_DIRECTORY` (`GuardCFFunctionTable` / XFG hashes) as near-oracle function boundary & indirect-call-target tables even in stripped MSVC/Clang-CL release binaries.
   - **Mach-O / iOS Swift & Objective-C:** Parse `__DATA`/`__DATA_CONST` sections (`__objc_classlist`, `__objc_protolist`, `__objc_selrefs`, `__objc_classrefs`) to resolve `objc_msgSend` receiver/selector pairs, AND Swift 5+ ABI sections (`__swift5_types`, `__swift5_fieldmd`, `__swift5_reflstr`, `__swift5_proto`, `__swift5_assocty`, `__swift5_typeref`) using relative 32-bit offsets to recover structs/classes/enums/fields without symbol tables (`iHunter`, `dsdump`, `ipsw`). Account for ARM64e Pointer Authentication (`PACIA`/`AUTIA`) stripping/signing semantics (`Cai et al.` USENIX'23).
   - **Android Native `.so` Hardening:** Hardened `.so` files wipe section headers (`e_shoff=0, e_shnum=0`), forcing `PT_LOAD` + `PT_DYNAMIC` (`DT_SYMTAB`, `DT_STRTAB`, `DT_GNU_HASH`, `DT_INIT_ARRAY`, `DT_JMPREL`) parsing. Defeat `DT_INIT_ARRAY` runtime decryptors, zero-export `JNI_OnLoad`/`RegisterNatives` stack-string bindings, and ARM64 OLLVM (`CSEL`/`BR X8` CFF) via isolated `JNIEnv*`-mocked Unicorn/angr emulation, `JNINativeMethod` triplet scanning, and hardware-assisted/eBPF tracing (`NCScope`, `POIROT`, `Purifire`).

---

## Part 3: Top 5 Concrete Defensive Techniques to Implement Directly in Angerona

*(Grounded in an inspection of Angerona's existing `src/analysis/` codebase: Angerona already has `format_detector.py`, `native_elf.py`, `jni_registration_resolver.py`, `constructor_pre_emulator.py`, `blob_fingerprint.py` with rbasefind-style voting, `oss_controlblock_filter.py`, `resym_solver.py`, `stack_frame_recovery.py` [currently regex-only on disassembly text], and `compiler_personality.py` [currently regex-matching `.gopclntab`/`.pdata` section names without parsing them]. The 5 implementations below close the largest production-binary blind spots directly on Angerona's Python + `pyelftools` + Capstone + Ghidra/IDA + Unicorn + `angr` + LLM stack.)*

### 1. Native Go Runtime Metadata & `regabi` Pre-Lifter (`src/analysis/go_metadata_recovery.py`)
- **Inspired by:** `GoReSym` (Mandiant), `Redress` (Kennedy), `GoResolver` (Volexity, 2025), Ali et al. (DFRWS'26).
- **Why high-impact for Angerona:** `compiler_personality.py` detects `.gopclntab` by section name but recovers zero Go symbols, types, or stdlib boundaries—leaving Ghidra/IDA/LLM drowning in thousands of unnamed `runtime.*` functions.
- **Concrete Implementation:**
  - Pure-Python parser over ELF (`pyelftools`), PE, and Mach-O bytes that locates `.gopclntab` by section name OR raw byte scan for `0xfffffff1`/`0xfffffff0`/`0xfffffffa`/`0xfffffffb` + `pcHeader` sanity check (`pad1=pad2=0`, `minLC∈{1,2,4}`, `ptrSize∈{4,8}`).
  - Extracts all `(entry_va, func_name, source_file, line_table)` tuples, locates `runtime.moduledata` via `pcHeader` VA xref to parse `typelinks` (`rtype` struct fields/offsets) and `itablinks` (interface→concrete method tables), and parses `.go.buildinfo` module/dependency metadata.
  - Classifies functions into `{go_runtime, go_stdlib, third_party_mod, user_main}` so Angerona's `semantic_ai_controller.py` / `native_semantic_queue.py` skips 80%+ runtime noise and feeds recovered Go struct layouts + `regabi` register-tuple hints directly into `writeback.py` (IDA/Ghidra) and LLM prompts.
  - Optional fallback hook into `qbindiff_aligner.py` / `cfg_spine.py` for CFG-similarity matching against clean Go stdlib fingerprints when `garble` randomizes names (`GoResolver`).

### 2. Unified Unwind-Table Function, Stack-Frame & Exception-Edge Extractor (`src/analysis/unwind_metadata.py`, upgrading `stack_frame_recovery.py`)
- **Inspired by:** Pang et al. (IEEE S&P'21 & DSN'21), `FunProbe` (KAIST, ESEC/FSE'23), Duta et al. (VUSec, NDSS'23).
- **Why high-impact for Angerona:** Angerona's `stack_frame_recovery.py` currently relies on x86 text regexes (`push rbp`, `sub rsp`), which fail completely on `-O3 -fomit-frame-pointer`, tail-call-optimized binaries, and ARM64/Windows x64 production binaries, and `reconstruction_receipt.py` only checks whether `.eh_frame` exists without parsing it.
- **Concrete Implementation:**
  - **ELF (`.eh_frame` + `.gcc_except_table` via `pyelftools` DWARF CFI):** Parse every CIE/FDE to extract exact `[pc_begin, pc_end)` function boundaries, decode DWARF CFI bytecode to recover exact per-PC `CFA` stack frame sizes and callee-saved register offsets *without needing a frame pointer*, and parse LSDA call-site/action/landing-pad tables in `.gcc_except_table` to surface C++ `try`/`catch` blocks and RAII destructor cleanup edges.
  - **Windows PE (`.pdata` + `IMAGE_LOAD_CONFIG_DIRECTORY`):** Parse `IMAGE_DIRECTORY_ENTRY_EXCEPTION` (`RUNTIME_FUNCTION` → `UNWIND_INFO` prolog size, `FrameRegister`, `UNWIND_CODE` stack allocations, SEH/C++ exception handler RVAs) AND `GuardCFFunctionTable` RVAs as high-confidence function-entry & valid indirect-call-target oracles.
  - Feed parsed boundaries and CFA/stack-delta tables directly into `stack_frame_recovery.py`, `cfg_spine.py`, and Ghidra/IDA writeback (`writeback.py`).

### 3. Rust Stripped Binary Triage, Crate Attribution & `Oxidizer`-Inspired Pre-Decompilation Pass (`src/analysis/rust_recovery.py`)
- **Inspired by:** `Oxidizer` (ASU, IEEE S&P'26), Wang et al. (UWE Bristol, 2026), `Ruby` (Georgia Tech/POSTECH, DSN'26), `cargo-auditable`, `rustbinsign`.
- **Why high-impact for Angerona:** Stripped `--release` Rust binaries flood C-oriented decompilers with panic/bounds-check/unwind boilerplate and statically linked `std`/`core`/crate code, wasting Angerona's LLM token budget and degrading pseudocode quality.
- **Concrete Implementation:**
  - **Stage 1 (Crate & Version Attribution):** Parse `.dep-v0` (`cargo-auditable` zlib JSON), `.rodata` `rustc` version commit strings, and `.rodata` Cargo registry/panic `Location` structs (`(ptr, len, line, col)`), cross-referencing `.rodata` pointers via Capstone/Ghidra xrefs to tag each stripped function with its originating crate + source file (Wang et al. 2026).
  - **Stage 2 (Rust Vtable & `drop_in_place` Discovery):** Scan `.data.rel.ro`/`.rdata` for aligned `(fn_ptr, small_size, power_of_2_align, fn_ptr...)` tuples referenced alongside data pointers to reconstruct `dyn Trait` vtables and `drop_in_place` destructors.
  - **Stage 3 (`angr`/P-Code CFG Simplification & Stdlib Filtering):** Filter `std`/`core`/`alloc` functions via versioned hash/FLIRT signatures (`library_signatures.py`), prune cold `core::panicking::*` / `_Unwind_Resume` basic blocks from the CFG passed to LLM summarization, and annotate `Option`/`Result` discriminant checks and `unsafe`-idiom hotspots (raw pointer arithmetic / FFI calls) for security triage.

### 4. RTTI-Free Object Flow Graph (OFG) + Stack-Driven Nested Struct Unification (`src/analysis/ofg_struct_recovery.py`, upgrading `structrecovery.py` & `resym_solver.py`)
- **Inspired by:** `CLASScanner` (Tsinghua/HUST/ZGC Lab, ISSTA'26), `RecStruct` (Sichuan Univ., USENIX Security'26), `ReSym` (Purdue, CCS'24), `XTRIDE` (TU Berlin/Binarly, CODASPY'26).
- **Why high-impact for Angerona:** Production C++ binaries routinely compile with `-fno-rtti` and heavy non-polymorphic classes (no vtables), where naive vtable scanning misses >60% of classes and pure LLM struct guessing hallucinates nested offsets.
- **Concrete Implementation:**
  - **Fast Nested Struct Pass (`RecStruct`):** Over Capstone/P-Code/`angr` IR, run flow-insensitive intra/inter-procedural base+offset collection (`[reg + off]`, `lea reg, [base + off]`) and resolve recursive/nested structs via **Stack-Driven Unification** (union-find + offset stack in O(α(N)), zero SMT timeout risk).
  - **Object Flow Graph (OFG) for Non-Polymorphic C++ Classes (`CLASScanner`):** Track allocator sites (`operator new`, stack-object `lea`, `malloc`) and first-argument `this`-pointer flows across call chains to cluster methods operating on the same unified object layout—identifying constructors, destructors (cross-checked against `.gcc_except_table` landing pads!), and composition/inheritance edges even with zero vtables/RTTI.
  - **Progressive LLM Semantic Naming:** Pass each OFG cluster + unified offset table (not isolated single functions) to Angerona's `resym_solver.py` + LLM to infer semantically coherent class names, field names, and method signatures with cross-function offset verification.

### 5. Pure-Python Mach-O Objective-C & Swift 5+ Runtime Metadata Parser (`src/analysis/macho_runtime_metadata.py`)
- **Inspired by:** `iHunter` (Peking Univ./Alibaba/IU, USENIX Security'24), `dsdump` (Selander), `ipsw` (Blacktop), Cai et al. (ZJU, USENIX Security'23).
- **Why high-impact for Angerona:** `format_detector.py` detects `macho`/`macho_fat` and routes blindly to IDA/Ghidra without extracting the rich runtime reflection tables that survive stripping in virtually all iOS/macOS binaries.
- **Concrete Implementation:**
  - Parse Mach-O / Universal Fat headers and load commands (`LC_SEGMENT_64`, `LC_DYLD_CHAINED_FIXUPS`) in pure Python (stripping ARM64e PAC pointer tags during pointer chase).
  - **Objective-C Recovery:** Parse `__objc_classlist`, `__objc_catlist`, `__objc_protolist`, `__objc_selrefs`, and `__objc_classrefs` to reconstruct the complete class hierarchy, ivar layouts, property attributes, and `(class, selector) → IMP_va` tables, annotating `objc_msgSend` call sites in `xref_graph.py`.
  - **Swift 5+ Recovery:** Walk relative 32-bit pointer arrays in `__swift5_types`, `__swift5_proto`, `__swift5_fieldmd`, `__swift5_reflstr`, and `__swift5_typeref` to recover Swift structs, classes, enums, protocol conformances, and field names/types—emitting a structured metadata artifact consumed by Angerona's `decompile_prep.py`, `symbolrecovery.py`, and LLM summarizer.

*(Bonus enhancement to existing Angerona module `oss_controlblock_filter.py`: Upgrade function-level OSS filtering with **SBridge-style cross-domain control-block invariance** [Korea Univ., FSE'26] and **1-to-n inlined-subgraph scoring** [Jia et al., TOSEM'23; SKKU, NDSS'26] so aggressively `-O3`/LTO-inlined OSS libraries are flagged at basic-block/region granularity rather than missed when merged into user callers.)*

---

<a id="unified-implementation-status-in-angerona"></a>
# Unified Implementation Status in Angerona

All major concrete defensive algorithms from Tracks A, B, and C are implemented directly in Angerona's `src/analysis/` stack and tested against real compiled hardened, obfuscated, encrypted, and stripped ELF/PE/Mach-O/Go/Rust targets:

| Capability | Originating Papers & Techniques | Angerona Module |
|---|---|---|
| **Algebraic Truth-Table + AST-Decomposing MBA Solver** | `SiMBA` (CheckMATE'22), `MSiMBA` ('24), `GAMBA` (EuroS&PW'23), `MBA-Blast` (USENIX'21), `ProMBA` (CCS'23/TOSEM'26), `Xyntia`/`SMIR` (CCS'21/'25) | `src/analysis/cf_mba_simplifier.py` |
| **Dominator-Centrality CFF Detector, Selective Symbolic Un-Flattener, Backward-Bounded Opaque Predicate Pruner & VPC-Sensitive VM Unfolder** | Blazytko ('21), `CaDeCFF` (Internetware'22), Baek & Lee (IEEE TSE'26), `Backward-Bounded DSE` (S&P'17), `LOOP` (CCS'15), `LUCID` (FSE'26), `Pushan` ('26), `VMPredator` ('26), `ALMOND` (ISSTA'25) | `src/analysis/hardened_deobf.py` |
| **Multi-Layer Unicorn W^X OEP Hunter, API Micro-Execution, Emulated String Decrypter, Crypto Loop/Key Recovery & Anti-Analysis Stealth Hooks** | `API-Xray` (USENIX'21), `Pinicorn` ('24), `BinUnpack` (CCS'18), `FLARE FLOSS` v2/v3, Edie ('25), `Symbion` (CNS'20), `Where's Crypto?` (USENIX'21), `K-Hunt++` (CheckMATE'24), `CREBench` (COLM'26), ETRI/Hanyang ARM ETM Diff ('24), `BluePill` (TIFS'20), `HyperEvade` ('26), `PackHero` (DIMVA'25), `PackGenome` (CCS'23) | `src/analysis/packed_crypto_analyzer.py` |
| **Stripped Go `.gopclntab`/`moduledata` Parser, Rust Crate/Panic/Vtable/Unsafe Recovery, ELF `.eh_frame` & PE `.pdata`/`GuardCF` Unwind Extractor, & Mach-O ObjC/Swift 5+ Metadata Parser** | `GoReSym` (Mandiant), `Redress`, `GoResolver` (Volexity), Ali et al. (DFRWS'26), `Oxidizer` (IEEE S&P'26), Wang et al. (UWE Bristol'26), `Ruby` (DSN'26), Pang et al. (S&P'21 & DSN'21), Duta et al. (NDSS'23), `iHunter` (USENIX'24), `dsdump`/`ipsw`, Cai et al. (USENIX'23) | `src/analysis/prod_binary_recovery.py` |
