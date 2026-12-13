# CTF Reverse-Engineering Corpus (real competition binaries)

Public binaries used to test the Angerona flow end-to-end: language/runtime
identification, packing/obfuscation, stripping, decompiler export, AI
reconstruction, and comparison against public winner writeups.

| # | Binary | Source | True language/runtime | Protection / obfuscation | Symbols | Public writeup |
|---|---|---|---|---|---|---|
| 1 | `flare_frog/frog.exe` | FLARE-On 11 (2024) #1 | Python / PyInstaller + PyGame | PyInstaller self-extracting archive; native stub stripped | Native symbols stripped; Python bytecode inside | https://0xdf.gitlab.io/flare-on-2024/frog |
| 2 | `flare_checksum/checksum.exe` | FLARE-On 11 (2024) #2 | Go 1.22.2 (PE32+ x64) | None; Go runtime sections are high-entropy | Go symbols/pclntab retained | https://0xdf.gitlab.io/flare-on-2024/checksum |
| 3 | `flare_fullspeed/fullspeed.exe` | FLARE-On 11 (2024) #7 | C# / .NET NativeAOT 8.0.5 | AOT-compiled runtime image; no IL; stripped | Native symbols stripped | https://0xdf.gitlab.io/flare-on-2024/fullspeed |
| 4 | `google_x86perm.bin` | Google CTF 2024 quals `rev-x86perm` | C (GCC, ELF64 x86-64) | `encrypted` executable section; byte-permutation cipher | `.symtab` retained (functions named) | https://github.com/google/google-ctf/tree/main/2024/quals/rev-x86perm/solution |
| 5 | `flare_aray/aray.yara` | FLARE-On 11 (2024) #3 | YARA rule text (not a binary) | none | text | https://0xdf.gitlab.io/flare-on-2024/aray |
| 6 | `flare_mememaker3000/mememaker3000.html` | FLARE-On 11 (2024) #4 | HTML/obfuscated JavaScript | JS obfuscation | text | https://0xdf.gitlab.io/flare-on-2024/meme-maker-3000 |
| 7 | `flare_clearlyfake/clearlyfake.js` | FLARE-On 11 (2024) #8 | JavaScript → BSC chain → PowerShell | JS obfuscation | text | https://0xdf.gitlab.io/flare-on-2024/clearly-fake |
| 8 | `gctf_ilovecrackmes` | Google CTF 2024 quals `rev-ilovecrackmes` | C++17 (GCC, ELF64 x86-64) | none; static OpenSSL + Paillier | stripped | https://github.com/google/google-ctf/tree/main/2024/quals/rev-ilovecrackmes |

## Angerona detection results (machine-graded, 8/8 PASS)

| Binary | Format/arch | Language | Runtime/packer family | Packing strength | Stripped |
|---|---|---|---|---:|---|
| frog.exe | PE / i386 | python | pyinstaller | 0.97 | true |
| checksum.exe | PE / x86_64 | go | go-runtime | 0.15 | false |
| fullspeed.exe | PE / x86_64 | csharp | dotnet-aot | 0.15 | true |
| google_x86perm.bin | ELF / x86_64 | c | encrypted section | 0.72 | false |
| aray.yara | text | yara |  | 0.00 | N/A |
| mememaker3000.html | text | html |  | 0.00 | N/A |
| clearlyfake.js | text | javascript |  | 0.00 | N/A |
| gctf_ilovecrackmes | ELF / x86_64 | cpp |  | 0.00 | true |

Regenerate with `python scripts/ctf_corpus_report.py` (exit 1 on any
mismatch; text artifacts and unrecognized blobs are refused for C
reconstruction).

## Expected vs actual difficulty

- **frog**: the source (`frog.py`) is shipped, so a human solves it by reading
  Python. Angerona must not waste time decompiling the PyInstaller native stub
  as if it were the application; it should identify the Python layer and point
  at the embedded `frog.py`/PYZ.
- **checksum**: Ghidra must recover Go `main.main`/`main.a` and the
  `FlareOn2024` XOR + base64 checksum. Go function names are the key advantage.
- **fullspeed**: Ghidra sees a huge AOT runtime with no symbols; the challenge
  is library-function identification and ECDH/Pohlig-Hellman cryptanalysis, not
  C reconstruction. Angerona should say "AOT runtime, not C" and avoid claiming
  clean C.
- **x86perm**: Ghidra sees a small encrypted executable section and named
  symbols; the challenge is statistical code decryption, not decompilation of
  the encrypted bytes. Angerona should flag the encrypted section and refuse to
  treat its decompilation as meaningful until decrypted.

## Reproduce

```bash
python -m src.cli hardened-triage benchmarks/ctf_corpus/flare_frog/frog.exe --json
python -m src.cli hardened-triage benchmarks/ctf_corpus/flare_checksum/checksum.exe --json
python -m src.cli hardened-triage benchmarks/ctf_corpus/flare_fullspeed/fullspeed.exe --json
python -m src.cli hardened-triage benchmarks/ctf_corpus/google_x86perm.bin --json
python scripts/ctf_corpus_report.py     # machine-graded 8/8 gate
python -m src.cli encsec-recover benchmarks/ctf_corpus/google_x86perm.bin \
    --budget-seconds 600                 # encrypted-section recovery
```

For decompiler export, run `sota-analyze --engine ghidra` under Linux/WSL.

## Real AI reconstruction result

`x86perm` `main` was reconstructed end-to-end: Ghidra 8,126 chars → AI clean C
4,900 bytes, compiled 1/1, StructDiff 0.757, badge `STRUCTURALLY_VERIFIED`.
The AI recovered the 256-value serial validation and the permutation decryptor
`*p = serial_vals[*p]` + `mprotect(...,7)` + indirect execution. Whole-project
link fails honestly on the original `entry`/`end_of_encrypted` symbols.
See `x86perm_AI_RESULT.md`.

