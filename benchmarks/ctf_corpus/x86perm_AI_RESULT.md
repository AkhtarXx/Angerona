# x86perm — Real AI Reconstruction Result

Target: Google CTF 2024 quals `rev-x86perm` (`google_x86perm.bin`, SHA-256
`f6237ff2714f0e1866e7a11423e3198e8ed5e3f4dfabbe9145b70a3180bb04a2`).

## Run

```bash
angerona reconstruct google_x86perm.bin \
  --engine ghidra \
  --analysis-json x86perm_main_analysis.json \
  --functions main --max-functions 1 --max-rounds 1 \
  --model @cf/openai/gpt-oss-120b --thinking low \
  --no-behavior-verify --no-security-review \
  --no-symbolic-seeds --no-ddpf
```

## Result

- Ghidra `main`: 8,126 chars decompiled, 136 instructions.
- AI clean C: 4,900-byte `src/main.c`.
- **compiled 1/1** with host GCC.
- **StructDiff 0.757**, R2I 0.96, badge **STRUCTURALLY_VERIFIED**
  (behavior not evaluated).
- Whole-project build: `strict_link_failed` because `entry` and
  `end_of_encrypted` are original-binary memory symbols, not defined in the
  reconstructed project.
- Security notes: RWX `mprotect` + indirect execution; unbounded `scanf("%x")`.

## What the AI recovered correctly

- 256-value serial-key loop and `seen[256]` bitmap.
- Requirement that every byte value 0–255 appears exactly once.
- `mprotect(entry, 0x2f3b, 7)` and the permutation decryption:
  `*p = (unsigned char)serial_vals[(unsigned)*p];`
- Transfer of control to the decrypted payload.
- The high-level purpose: x86perm-protector serial key → decrypt → execute.

This matches the official writeup's core mechanism (the serial key is a
byte-permutation used to decrypt the `encrypted` section). The official solve
additionally performs statistical ciphertext recovery and solves for the flag;
Angerona did not decrypt the section or produce the flag.

## Gaps exposed

1. `sys/mman.h` was missing from the generated header; fixed by adding an
   `mprotect/mmap` header rule.
2. Whole-project link needs original-binary symbols or explicit stubs; the
   report is honest (`strict_link_failed`), but the project is not runnable.
3. The encrypted section is not quarantined/decrypted; only `main` is
   meaningful. The challenge-specific cipher solve remains manual.

## Verdict

This is a **real, useful reconstruction**: the AI recovered the protector's
control flow and permutation algorithm from a public CTF binary, compiled it,
and scored 0.757 structural similarity. It is not a full challenge solve and
must not be presented as one.
