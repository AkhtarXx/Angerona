# x86perm — encrypted-section recovery (`encsec-recover`) result

Target: Google CTF 2024 quals `rev-x86perm` (`google_x86perm.bin`,
SHA-256 `f6237ff2714f0e1866e7a11423e3198e8ed5e3f4dfabbe9145b70a3180bb04a2`).
The 12,098-byte `encrypted` executable section (W+X, entropy 5.75, IOC
0.044 — permutation ciphertext preserves the byte histogram, so entropy
detectors alone never flag it) hides the entire game; 17 `STT_FUNC`
symbols (`entry`, `go`, `shop`, `fight`, `game`, ... `end_of_encrypted`)
tile it exactly.

## Run

```
python -m src.cli encsec-recover benchmarks/ctf_corpus/google_x86perm.bin \
    --budget-seconds 900
```

## What works (verified end-to-end on this binary)

- **Detection**: the section is found by name *and* statistical shape;
  IOC 0.0441 vs 0.0039 uniform → classified `byte-substitution`.
- **Anchoring**: all 17 function symbols collected; hard-anchor
  constraint resolution recovers the 4-byte prologue and ret mappings
  with exactly one majority-vote conflict (disclosed in evidence).
- **Micro-anchors**: the recovered prologue mappings match independent
  design predictions EXACTLY — `P[0x5c]=0x55`, `P[0x9f]=0x48`,
  `P[0xdd]=0x89`, `P[0x4c]=0xe5` (push rbp; mov rbp, rsp) — including
  the shared cipher prefix of `entry` and `end_of_encrypted` the design
  predicted before any code was written.
- **Structural climbing (measured, reproducible)**: with structure-only
  scoring the climb reaches decode 0.9998 and 17/17 terminators — but
  with only ~3 direct calls rendered, zero rip-references, and unigram
  KL ≈ 1.85 nats vs the binary's plaintext code. The **eight
  verification gates correctly refuse to certify that state** (G4 KL,
  G6 branch sanity, G7 data refs, G8 call floor all fail).

## Honest status: not recovered

`recovered_verified` is **not claimed** for this binary. The full-solver
runs end `failed` or `recovered_candidate` with the gates deciding, and
that is the tool working as designed: an earlier version of this lane
falsely certified a wrong permutation here (see below), and the rebuilt
gates now refuse exactly that class of result.

## Engineering post-mortem (all numbers measured on this target)

The solver's search objective must balance structure (decode validity,
branch targets, calls, data refs) against frequency fidelity (unigram
KL vs the binary's own plaintext code). On this target the two signals
conflict, and six objective/move-set designs were measured:

| Design | Result on this binary |
|---|---|
| structure-only | decode 0.9998 but KL 1.85, 0 rip-refs, ~3 calls → gates refuse |
| + sharp KL term (`exp(-KL/0.05)`) | frequency-locked: decode 0.10 |
| + saturating KL (0.25 × 1/(1+KL)) | frequency-locked: decode 0.12 |
| + drift-relative KL | frequency-locked: decode 0.10 |
| two-phase (structure then polish) | structure phase drifts to KL 1.45+ |
| + frontier batch compound moves | amplifies whichever basin it is in |

Root cause: the only same-dialect plaintext is a **1.5 KB stub `.text`**
whose byte distribution differs from the 12 KB encrypted game section.
A rank-matched init scores BETTER than the true permutation against
this mismatched model (init KL 0.001 vs truth ≈ 0.02-0.05), so every
positive frequency weight traps the climb in the frequency-locked basin;
with no frequency weight the climb scrambles frequencies into
decode-valid garbage. Single swaps cannot cross between the basins
(measured: 236/236 correcting swaps from the local optimum are
individually score-decreasing), and compound moves amplify the current
basin rather than bridging.

On the synthetic benchmark — where the model IS the section's own
plaintext — the same solver reaches `recovered_verified` with all eight
gates passing and **zero mapping errors that evidence could catch**
(every residual error lies inside a provable frequency-equivalence
class). The machinery is correct; the missing piece is a code model
that matches the target's dialect.

## Next steps (ranked)

1. **Generic x86-64 code model from real compiled corpora** (a proper
   unigram+bigram table built once from ordinary GCC/Clang output) so
   the true permutation of ANY ordinary compiled section scores near
   optimally on frequency — removing the dialect-mismatch barrier that
   defeats the 1.5 KB stub model here.
2. EM-style model re-estimation: climb structurally, re-estimate the
   reference from the recovered text, re-climb with frequency weight.
3. K-cycle compound moves over count-1 rel-byte classes for the last
   call-target rotations (bounded residue on the synthetic).

## What a verified claim would mean here

Structure and semantics — valid decoding, terminators, sane branch
targets, in-image data references, direct calls, frequency/bigram
consistency — **not** byte-exact equality (immediates are
rank-ambiguous). The accepted serial and the flag require the analyst;
this lane's job is to make the section statically analyzable and to
certify only what the evidence supports. On this target it currently
delivers detection, quarantine, exact prologue/ret anchor recovery, and
an honest refusal — not a decryption.

Artifacts: `benchmarks/ctf_corpus/x86perm_encsec/`
(`encrypted_sections.json` with full evidence, gate results and solver
metrics; `recovery/encrypted.perm.json` for the best climb state).

## Honesty record

This lane's first version certified this very target as
`recovered_verified` with a wrong permutation — expert review proved the
recovered text had **zero direct calls, zero rip-relative references,
and 234 privileged `in al,dx` renders** (only 5/256 mappings correct),
and that the five gates then in place could not distinguish it from
truth. In response: the KL gate that had been removed on a
mathematically false argument was reinstated after measurement (true ≈
0.02-0.05 nats vs decode-valid-but-wrong ≈ 1.85 vs random ≈ 2.6-2.9);
independent-evidence gates were added (data-ref floor, direct-call
floor); a `NameError` crashing every partial recovery was fixed;
budget-expired climbs are capped at `recovered_candidate`; and the
synthetic regression test now demands certification only with zero
evidence-catchable errors. The false-positive class that started this
cannot pass the current gates.
