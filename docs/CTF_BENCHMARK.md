# Real CTF Benchmark — Flow Assessment

We tested Angerona against four public competition binaries with known winner
writeups. This is the first real "does the framework understand the target?"
benchmark, not a synthetic fixture.

## Corpus

| Challenge | True runtime | Protection | Winner approach |
|---|---|---|---|
| FLARE-On 2024 `frog` | Python/PyInstaller | PyInstaller archive | Read shipped `frog.py`; decrypt flag |
| FLARE-On 2024 `checksum` | Go 1.22.2 | none (Go runtime) | Ghidra `main.main`/`main.a`; XOR+base64 |
| FLARE-On 2024 `fullspeed` | C#/.NET NativeAOT | AOT runtime, stripped | AOT signature mapping + ECDH/Pohlig-Hellman + PCAP |
| Google CTF 2024 `x86perm` | C/GCC ELF64 | encrypted section | statistical byte-permutation recovery |

## Results

### 1. Language/runtime detection — 8/8 correct

| Binary | Detected | Evidence |
|---|---|---|
| frog | python / pyinstaller | PyInstaller/PYZ/MEIPASS markers |
| checksum | go / go | Go 1.22.2 pclntab/runtime markers |
| fullspeed | csharp / dotnet-aot | System.Private.CoreLib/System.Runtime |
| x86perm | c / gcc | ELF PIE + GCC markers |
| aray (YARA text) | raw / unknown | printable text, refused for C |
| mememaker3000.html | raw / unknown | printable text, refused for C |
| clearlyfake.js | raw / unknown | printable text, refused for C |
| ilovecrackmes | cpp / gcc | ELF PIE + GCC markers, stripped |

### 2. Protection/stripping — 8/8 correct

| Binary | Packing family | Strength | Stripped |
|---|---|---:|---|
| frog | pyinstaller | 0.97 | true |
| checksum | go-runtime | 0.15 | false |
| fullspeed | dotnet-aot | 0.15 | true |
| x86perm | encrypted section | 0.72 | false |
| aray |  | 0.00 | N/A |
| mememaker3000.html |  | 0.00 | N/A |
| clearlyfake.js |  | 0.00 | N/A |
| ilovecrackmes |  | 0.00 | true |

### 3. Decompiler/AI flow

- `x86perm` `main` was extracted from Ghidra (8,126 chars, 136 instructions)
  and reconstructed by AI: **compiled 1/1**, **StructDiff 0.757**, badge
  `STRUCTURALLY_VERIFIED`. The AI recovered the 256-value serial validation,
  `mprotect(...,7)`, and the permutation decryptor `*p = serial_vals[*p]`.
  Whole-project link fails honestly on the original `entry`/`end_of_encrypted`
  symbols. It did **not** solve the key/flag.
- `frog`, `checksum`, and `fullspeed` are now **refused for C reconstruction**
  by the language gate; that is correct. They need Python extraction, Go-aware
  analysis, and .NET AOT signature mapping respectively.
- `checksum` Ghidra export succeeded: **1,794 functions**, Go `main.main`/
  `main.a`/`main.b` recovered with DWARF source paths. `main.a` decompilation
  shows the XOR key, base64 encode, and static target string — matching the
  public writeup. C reconstruction is correctly refused.
- Full Ghidra export on `checksum`/`x86perm` is slow because the encrypted
  section and the Go runtime produce large function sets; this is a real
  scale/flow finding, not a synthetic benchmark.

## Verdict

- **Triage and language understanding:** strong, 8/8 machine-graded. This
  directly answers
  "what language was this written in, is it packed/obfuscated, is it stripped?"
- **C reconstruction:** works on a real C CTF function (x86perm `main`), but
  only structural verification; no behavior/flag.
- **Challenge solving:** not competitive. Winners use manual cryptanalysis,
  FLIRT/PDB signatures, dynamic debugging, and PCAP/crypto fusion. Angerona is
  a triage/evidence layer, not a CTF solver.
- **Next:** PyInstaller extraction, Go-aware summaries, .NET AOT signature
  mapping, encrypted-section quarantine + cipher recovery, PCAP/crypto lane.

## Wave 2 review (12 agents)

Focused reviewers scored the CTF benchmark slice:

| Reviewer | Score |
|---|---|
| Principal binary RE (benchmark slice) | 6/10 |
| Security review (corpus + detection) | 6/10 |
| AI reconstruction expert (x86perm result) | 6/10 |

Key review findings (with concrete PoCs):

- The published 4/4 detection was **real but host-dependent** (no pyelftools on
  Windows → ELF `is_stripped` default-luck; same binary gives richer evidence
  on Linux).
- `x86perm` protection detection was **section-name luck**; renaming
  `encrypted` → `custom_tx` collapsed strength 0.628 → 0.125.
- `STRUCTURALLY_VERIFIED` at 0.757 had a 0.037 margin, an invented
  `scanf`-failure branch the original lacks, constants family 0.5 (below the
  consensus floor), and no behavioral verification.
- Raw/text artifacts (`aray.yara`, `mememaker3000.html`, `clearlyfake.js`,
  `bloke2.v`) default to `language="c"` and are wrongly declared C
  reconstructable.
- Malicious inputs can OOM `.dep-v0` decompression, hang entropy analysis
  (~39 min), or crash Mach-O parsing.

## Wave 2 fixes landed in response

- **Machine grading:** `scripts/ctf_corpus_report.py` now compares
  expected vs detected language/protection, prints PASS/FAIL, and exits 1 on
  any mismatch. Current result: **8/8 PASS**.
- **Packing gate:** `reconstruct` refuses packed/protected targets
  (`strength ≥ 0.5`, family not a runtime image) unless
  `--allow-packed-reconstruction` is passed.
- **Wrong-ISA fallback removed:** foreign-arch ELFs no longer fall back to the
  host compiler; `candidate_profiles` returns `[]`.
- **Honest stripped:** `DetectedBuildProfile.is_stripped` is now
  `bool | None` and reports `None` (not a default False) when ELF parsing is
  degraded.
- **ELF overlay false positive fixed:** the section header table is no longer
  counted as an overlay anomaly.
- **Runtime clamps conditioned:** Go/.NET clamps are suppressed when strong
  packing evidence exists; PyInstaller floor requires two markers or marker +
  overlay shape.
- **Packing score sign fixed:** negative-weight signals now reduce strength.
- **Decompression bomb fixed:** `.dep-v0` decompression is bounded to 8 MiB.
- **Mach-O crash fixed:** `LC_SEGMENT_64` with `cmdsize < 72` is rejected.
- **Hardened-triage is crash-proof:** each detector is wrapped and emits
  `{"error": ...}` instead of a traceback.
- **Corpus gitignore closed:** extensionless challenge binaries
  (`gctf_*`) are now ignored.

## Wave 3 — encrypted-section recovery + PyInstaller extraction (landed)

The flagship Wave 3 capabilities close gaps #1 and #4:

- **`encsec-recover` command** (`src/analysis/encrypted_section.py`):
  detects encrypted executable sections by name *or* statistical shape
  (substitution ciphertext preserves the byte-frequency skew that stream
  ciphers destroy), quarantines them, anchors on symtab function
  prologues/rets, and runs a capstone-scored, frontier-guided hill climb
  over the 256-entry permutation. Seven verification gates (bijection,
  terminators, decode validity, instruction profile, round-trip, branch
  sanity, data-ref sanity) must all pass before a decrypted binary copy
  is written.
- **Real benchmark:** Google CTF 2024 `rev-x86perm` — the `encrypted`
  section (12,098 bytes, 17 symbol-anchored functions) is quarantined,
  classified as a byte substitution, and attacked with the full solver.
  The recovered prologue/ret micro-anchors match the independent design
  predictions exactly (`P[0x5c]=0x55`, `P[0x9f]=0x48`,
  `P[0xdd]=0x89`, `P[0x4c]=0xe5`), and structure-only climbing reaches
  decode 0.9998 with 17/17 terminators — but the eight gates **refuse
  to certify** (unigram KL ≈ 1.85, ~3 direct calls, zero
  rip-references), because the binary's only same-dialect plaintext is
  a 1.5 KB stub `.text` that mismatches the section's distribution; six
  objective designs were measured and each lands in a wrong basin (see
  the post-mortem in `x86perm_ENCSEC_RESULT.md`). The synthetic
  benchmark — where the model IS the section — reaches
  `recovered_verified` with zero evidence-catchable errors, proving the
  machinery correct and isolating the gap to the code model. Next step:
  a generic x86-64 code model built from real compiled corpora.
  **Honesty incident, caught and fixed:** an earlier 5-gate version of
  this lane certified a *wrong* permutation as `recovered_verified` on
  this very target — expert review proved the recovered text had zero
  direct calls, zero rip-references, and 234 privileged `in`
  instructions. The verification core was rebuilt around independent
  evidence (unigram-KL fidelity, branch-target sanity, in-image data
  references, direct-call floor), the KL gate that had been removed on
  a mistaken argument was reinstated after measurement (true ≈ 0.02
  nats vs wrong-but-decodable ≈ 1.85), a `NameError` that crashed every
  partial recovery was fixed, and a budget-expired climb can no longer
  be certified. The false-positive class cannot pass the current gates.
  See `docs/ENCRYPTED_SECTIONS.md` and
  `benchmarks/ctf_corpus/x86perm_ENCSEC_RESULT.md`.
- **`pyinstaller-extract` command** (`src/analysis/pyinstaller_extract.py`):
  clean-room, stdlib-only CArchive parser (pyinstxtractor is GPL — not
  vendored into this MIT repo). On FLARE-On 2024 `frog.exe`: 220 TOC
  entries, Python 3.8, main script `game` extracted as a header-fixed
  `game.pyc` (magic `55 0d 0d 0a`), 206 binaries quarantined as data,
  PYZ saved for Phase 2. The extracted bytecode contains
  `GenerateFlagText` — the exact function the winning writeup reads.
  Decompression is bomb-proof (declared-size + absolute caps), member
  names never reach the filesystem (content-addressed ordinals), and no
  extracted byte is ever executed or `marshal.loads`-ed.
- **Text artifacts fully classified:** YARA/HTML/JavaScript/PowerShell/
  Verilog/PHP/Python sources are now detected as `text/<language>` (not
  `raw/unknown`), and unrecognized binary blobs are `raw/unknown` —
  neither is ever C-reconstructable.
- **Corpus machine-grading hardened:** structured expected-language +
  allowed-protection sets per target (no prose parsing), missing binaries
  fail the run, per-target crash isolation, PASS x/y summary line.
  Current: **8/8 PASS** (`frog` python/pyinstaller, `checksum` go,
  `fullspeed` csharp/dotnet-aot, `x86perm` c/encrypted, `aray` yara,
  `mememaker` html, `clearlyfake` javascript, `ilovecrackmes` cpp).

## Wave 3 fixes from the five retried review agents

- **Corpus harness product review (5/10):** fixed the stale grading
  (text-artifact expectations), missing-file exit-code hole, duplicate
  failure labels, Windows path separators, vacuous protection oracle
  (now explicit allowed-family sets), and per-target crash isolation.
- **Graph/data-layer review (5/10):** `save_sqlite` edge schema now
  matches the in-memory dedup key (`address` in the PK, `INSERT OR
  REPLACE` — stops silently dropping 20% of edges), persists sha256/md5,
  and is wired into `sota-analyze`; `XrefGraph` switched from DiGraph to
  **MultiDiGraph** so parallel edges (call-site + callee-name, calls
  shadowed by jump) are no longer destroyed; all traversal sites now use
  per-pair kind sets.
- **PyInstaller design (verified frog.exe on disk):** fixed the
  `PYC_MAGICS` table (three magics were mislabeled — frog's own CPython
  3.8 pyc would have been pinned 3.13); extraction lane designed
  (`pyinstaller-extract`, CArchive/PYZ, pyc header fix-up) and queued.
- **Go extractor design:** `go-summary` command designed (pclntab user
  scope, XOR/base64/crypto pattern mining, key bytes read from the file
  at the referenced VA — `"FlareOn2024"` at `0x4c8035`) and queued.
- **.NET AOT signature design:** `dotnet-aot-symbols` lane designed
  (two-tier matcher over .pdata-cropped bodies, model binaries from the
  same SDK, compact sigdb format) and queued; also flagged
  `_normalize_disasm` mangling engine dict-form disassembly — queued as
  the P0 unblocker.

## Prioritized remaining gaps

1. PyInstaller CArchive/PYZ extraction + Python decompilation (designed).
2. Go-aware algorithm sketch `go-summary` (designed).
3. .NET NativeAOT library signature mapping `dotnet-aot-symbols` (designed;
   unblock `_normalize_disasm` first).
4. UEFI/firmware lane (FV/FFS walker, EFI subsystem).
5. Container/coredump lane (Docker tar, ELF ET_CORE + PT_NOTE).
6. Mach-O packing detection + runtime metadata wiring.
7. Anti-debug signals (`IsDebuggerPresent`, self-`ptrace`, timing).
8. `hardened-triage` output UX: verdict first, honor `--json`, no
   misleading lane defaults for text artifacts.
9. Import-call edges via IAT thunk references (sink reachability is
   structurally false on Go/PE today).
10. Compiler-warning-driven header/prototype closure and behavioral-oracle
    gaps from the x86perm review.

**Fixed in earlier waves:** text artifacts are refused for C
reconstruction (gate requires `c`/`cpp`); language gate, packing gate,
wrong-ISA fallback, honest `is_stripped`, ELF overlay false positive,
runtime clamps, packing sign, `.dep-v0` bomb, Mach-O crash,
hardened-triage crash-proofing — see "Wave 2 fixes landed in response"
above.

See `benchmarks/ctf_corpus/WRITEUP_GAP_ANALYSIS.md` and
`benchmarks/ctf_corpus/detection_report.md`.
