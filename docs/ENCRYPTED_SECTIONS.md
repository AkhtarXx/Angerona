# Encrypted executable-section recovery (`encsec-recover`)

Some protectors and CTF challenges ship a native binary whose real logic
lives in an executable section encrypted at build time with a bytewise
substitution (a permutation of 0..255). Entropy alone never flags these —
a permutation preserves the byte histogram exactly — so ordinary packing
detection misses the whole class unless the section has a telling name.

## Command

```
python -m src.cli encsec-recover BINARY \
    [--json] [--out DIR] [--budget-seconds 60] [--no-solve] [--no-patch]
```

Exit codes: `0` verified recovery or no encrypted sections; `1` sections
found but not verified; `2` machine error.

## Pipeline

1. **Detect** candidate encrypted executable sections (ELF/PE): suspicious
   names (`encrypt|pack|vm|obfus|protect|shell|stub`) or substitution
   statistical shape (index of coincidence ≥ 0.010 with code-like entropy —
   permutation ciphertext keeps the frequency skew of real code, stream
   ciphers destroy it).
2. **Quarantine**: every candidate is reported as ciphertext that must not
   be decompiled as code, regardless of whether recovery succeeds.
3. **Anchor**: `STT_FUNC` symbols inside the section give function
   starts (learned prologues, majority vote) and function ends (`ret`) —
   constraints a position-independent substitution cannot hide.
4. **Classify** the cipher: byte-substitution vs stream/block (frequency
   skew survived encryption or not).
5. **Solve**: anchor constraint resolution → frequency-matched initial
   bijection (blending the binary's own plaintext code with a generic
   x86-64 prior) → deterministic, budget-bounded hill climb scored by
   real decoding (capstone): decode validity, function terminators,
   branch-target sanity (in-window, in-function for conditional branches,
   function starts for cross-function branches), rip-relative data
   references inside the image, and opcode-mix typicality (compiled code
   calls; a mis-mapped call opcode renders as `mov reg, imm32` and this is
   the only trace it leaves). The climb is frontier-guided: bytes at
   decode failures and semantically impossible instructions are swapped
   first.
6. **Verify** — seven gates, all must pass for `recovered_verified`:

| Gate | Checks |
|---|---|
| G1 | bijection + all resolved anchor mappings hold |
| G2 | ≥90% of functions terminate (ret/tail-jmp) within `st_size` |
| G3 | ≥95% of section bytes decode as valid instructions |
| G4 | instruction profile is compiler-like *and* unigram KL vs the binary's
  own plaintext code ≤ 1.0 nat (a bijection preserves the frequency
  *multiset* but not per-byte probabilities — measured on the real corpus:
  true ≈ 0.02 nats, decode-valid-but-wrong ≈ 1.85, random ≈ 2.6–2.9) |
| G5 | inverse table round-trips (implementation sanity; any bijection passes
  this — it catches table-construction bugs, not wrongness) |
| G6 | direct branch targets sane (window, function boundaries, starts) |
| G7 | in-image data references present and sane (sections > 2 KiB must
  show at least 3 — real x86-64 code references its data) |
| G8 | direct-call floor (sections > 2 KiB with ≥4 anchored functions must
  show direct calls — absence means the call opcode is mis-mapped) |

A budget-expired climb is never certified: `recovered_verified` requires
the optimization to have converged.

Only `recovered_verified` writes a patched binary copy
(`<stem>.decrypted<ext>`) for **static** analysis — the original runtime
decryptor still re-substitutes the section if executed, so the patched
copy is not behaviorally equivalent.

## What a claim means

`recovered_verified` means: *the section decrypts to valid code that
respects the symbol table's function boundaries, terminates correctly,
branches sanely, references in-image data, makes direct calls, and its
byte-frequency distribution matches the binary's own plaintext code
(KL ≤ 1.0 nat).* It does **not** mean byte-exact equality with the
original pre-encryption binary: bytes that appear only inside instruction
immediates are constrained by frequency statistics (rank ties are
information-theoretically ambiguous), and the verified badge is a
structural+semantic certification, not a equality proof.

The synthetic regression test pins this precisely: the solver must reach
`recovered_verified` with **zero mapping errors that evidence could have
caught** — every remaining error must lie inside a provable
frequency-equivalence class.

## Artifacts (default `<binary>.encsec/`)

- `encrypted_sections.json` — full report (candidates, anchors, cipher
  classification, solver metrics, gate results, evidence)
- `recovery/<section>.perm.json` — the 256-entry permutation + sha256
- `recovery/<section>.plaintext.bin` — decrypted section bytes
- `<stem>.decrypted<ext>` — patched binary copy (verified recovery only)

## Benchmark

Google CTF 2024 `rev-x86perm`: the `encrypted` section (12,098 bytes, 17
symbol-anchored functions) is quarantined, classified as a byte
substitution, and attacked with the full solver. The recovered
prologue/ret micro-anchors match the independent design predictions
exactly (`P[0x5c]=0x55`, `P[0x9f]=0x48`, `P[0xdd]=0x89`, `P[0x4c]=0xe5`),
and structure-only climbing demonstrably reaches decode 0.9998 with
17/17 terminators — but the eight gates **refuse to certify** the
result (unigram KL ≈ 1.85, ~3 direct calls, zero rip-references),
because the binary's only same-dialect plaintext is a 1.5 KB stub whose
distribution mismatches the section, trapping every frequency-weighted
objective in a wrong basin. The honest status for this target today is
`failed`/`recovered_candidate` — see the full engineering post-mortem
in `benchmarks/ctf_corpus/x86perm_ENCSEC_RESULT.md`. On the synthetic
benchmark (model == section) the same machinery reaches
`recovered_verified` with zero evidence-catchable errors.

An earlier 5-gate version of this lane falsely "verified" a wrong
permutation on this target (caught by expert review, gates rebuilt);
see the honesty record in the result document.
