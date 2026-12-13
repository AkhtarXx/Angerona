# CTF Corpus — Writeup Gap Analysis

We ran Angerona's deterministic triage on four public competition binaries and
compared the detected language/protection with the public winner writeups.

## Detection vs ground truth

| Challenge | True language | True protection | Angerona language | Angerona protection | Correct? |
|---|---|---|---|---|---|
| FLARE-On 2024 `frog` | Python/PyInstaller | PyInstaller self-extracting | python / pyinstaller | 0.95 pyinstaller | ✅ |
| FLARE-On 2024 `checksum` | Go 1.22.2 | none (Go runtime) | go / go | 0.15 go-runtime | ✅ |
| FLARE-On 2024 `fullspeed` | C#/.NET NativeAOT | AOT runtime, stripped | csharp / dotnet-aot | 0.15 dotnet-aot | ✅ |
| Google CTF 2024 `x86perm` | C/GCC ELF64 | encrypted executable section | c / gcc | 0.72 encrypted | ✅ |

Stripping detection: `frog` true, `fullspeed` true, `checksum` false (Go
symbols), `x86perm` false (`.symtab` present) — all correct.

**This is the strongest result of the day:** 4/4 language/runtime and 4/4
protection categories correct, in seconds, with evidence strings.

## How the public writeups solved each challenge

### frog (PyInstaller/Python)
- The archive ships `frog.py`; the writeup reads the Python source and either
  decrypts `GenerateFlagText(10,10)` directly or patches the wall check.
- It never decompiles the native PyInstaller stub.
- **Angerona today:** detects PyInstaller, refuses C reconstruction, and —
  since Wave 3 — **extracts the CArchive** (`pyinstaller-extract` command,
  clean-room stdlib parser): 220 TOC entries, Python 3.8 (`python38.dll`),
  main script `game` extracted as `game.pyc` with the correct CPython 3.8
  magic, 206 binaries quarantined as data (never executed), PYZ bundle
  saved for Phase 2. The extracted main-script bytecode contains
  `GenerateFlagText` — the exact function the winning writeup reads.
- **Remaining gap:** Python bytecode decompilation (pycdc/uncompyle6 bridge
  for 3.8) and PYZ-internal module listing (needs the safe marshal reader).

### checksum (Go)
- The writeup identifies Go from strings, opens `main.main`/`main.a` in Ghidra,
  reads the XOR with `FlareOn2024` + base64 checksum, and recovers the JPG flag.
- Go symbols/pclntab are the key advantage.
- **Angerona today:** detects Go 1.22.2; Ghidra recovers `main.main`,
  `main.a`, `main.b` with Go/DWARF source paths. `main.a` decompilation shows
  the XOR key `DAT_004c8035`, the base64 `EncodeToString`, and the static
  `cQoFRQEr...` target — matching the writeup's checksum logic. C
  reconstruction is refused as non-C.
- **Gap:** a Go-aware summary/algorithm extractor (function names + strings +
  crypto/XOR patterns) would answer this without C reconstruction.

### fullspeed (.NET NativeAOT)
- The writeup identifies AOT, builds library signatures from a model binary /
  FLIRT, finds ECDH constants, recovers the private key with Pohlig-Hellman
  from the PCAP, and decrypts ChaCha20 traffic.
- **Angerona today:** detects `.NET NativeAOT` and refuses C reconstruction; no
  AOT library signature mapping, no PCAP/crypto fusion.
- **Gap:** .NET AOT symbol/library mapping and a crypto+network evidence lane.

### x86perm (encrypted ELF)
- The official writeup notes ~10 kB of encrypted code, uses symbols and
  prologue/epilogue statistics to recover a byte-permutation mapping, then
  decompiles the decrypted code.
- **Angerona today:** the `encsec-recover` lane detects the `encrypted`
  executable section (by name or by substitution-cipher statistical shape),
  quarantines it, anchors on the 17 symtab functions (the recovered
  prologue/ret micro-anchors match the independent design predictions
  exactly: `P[0x5c]=0x55`, `P[0x9f]=0x48`, `P[0xdd]=0x89`,
  `P[0x4c]=0xe5`), and attacks the permutation behind eight verification
  gates. **Honest outcome on this target: not recovered.** Structure-only
  climbing reaches decode 0.9998 with 17/17 terminators, but the gates
  refuse to certify (~3 direct calls, zero rip-refs, unigram KL ≈ 1.85):
  the binary's only same-dialect plaintext is a 1.5 KB stub whose
  distribution mismatches the section, and every measured
  frequency-weighted objective lands in a wrong basin. The synthetic
  benchmark (model == section) reaches `recovered_verified` with zero
  evidence-catchable errors — the machinery is proven; the missing piece
  is a generic code model from real compiled corpora. An earlier 5-gate
  version falsely "verified" a wrong permutation here (expert review
  proved it: 0 direct calls, 0 rip-refs, 234 privileged `in`
  instructions) — the gates were rebuilt and that class can no longer
  pass. Full post-mortem: `x86perm_ENCSEC_RESULT.md`,
  `docs/ENCRYPTED_SECTIONS.md`.
- **Real AI result:** `main` (unencrypted) was reconstructed end-to-end:
  compiled 1/1, StructDiff 0.757, badge `STRUCTURALLY_VERIFIED`. The AI
  recovered the 256-value serial validation and the permutation decryptor
  `*p = serial_vals[*p]` + `mprotect(...,7)` + indirect execution. It did not
  recover the key or flag. See `x86perm_AI_RESULT.md`.
- **Remaining gap:** a generic x86-64 code model (removes the
  dialect-mismatch barrier), EM-style model re-estimation, k-cycle
  compound moves for residual rel-byte rotations. Challenge-specific
  solves (the accepted serial, the flag) still need the analyst.

## What Angerona does better than the manual writeup flow

- One deterministic command identifies language, runtime, packer/protector,
  stripping, architecture, and evidence in seconds.
- Refuses to generate C for Go/Python/.NET targets instead of producing
  plausible-but-wrong C.
- Hash-bound evidence and reproducible artifacts; no ad-hoc notes.
- The CTF corpus report is repeatable (`scripts/ctf_corpus_report.py`).

## What the winners do better

- Challenge-specific cryptanalysis (Pohlig-Hellman, permutation recovery,
  XOR/base64 inversion).
- IDA FLIRT/PDB/library signature mapping for AOT and Go.
- Dynamic debugging, patching, and runtime observation.
- PCAP/network + crypto fusion.
- Human judgment about which section is real code vs ciphertext.

## Current verdict

- **Triage/orchestration:** strong (4/4 detection, correct refusal).
- **Challenge solving:** not yet competitive; the framework is a triage and
  evidence layer, not a CTF solver.
- **Next fixes:** PyInstaller extraction, Go-aware summaries, AOT signature
  mapping, encrypted-section quarantine + cipher recovery, PCAP/crypto lane.

## Reproduce

```bash
python scripts/ctf_corpus_report.py
python -m src.cli hardened-triage benchmarks/ctf_corpus/flare_frog/frog.exe --json
```
