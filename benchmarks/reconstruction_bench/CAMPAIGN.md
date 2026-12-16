# Whole-program reconstruction campaign

## Development pilot on 2026-12-02

The public pilot uses shipped Ubuntu binaries for `basename` (GNU coreutils),
`rev` (util-linux source, `bsdextrautils` binary package), and `gzip`. The runner
checks that each binary is an x86-64 ELF with no full symbol table and freezes
the package versions, target digests, input digests, toolchain, and budgets
before baseline observations. All nine original-versus-original observations
matched exactly.

| Baseline | Raw exports | Strict GCC links | Unevaluable behavior inputs |
| --- | ---: | ---: | ---: |
| Ghidra 12.1.3 C/C++ exporter | 3/3 | 0/3 | 9/9 |
| IDA Professional 9.1 stock C export with its vendor header | 3/3 | 0/3 | 9/9 |

Both baselines used the same target bytes and GCC 13.3.0 with `-std=gnu11 -O2`.
The pilot used raw exports without target-specific source edits or generated
entry point stubs. Ghidra export ran on WSL and IDA export ran on Windows.
The shared verifier ran on WSL. Export timing is diagnostic because the
platforms differ. The compiler diagnostics and raw-export digests were retained.

Reproduce the Ghidra pilot on a matching Ubuntu runner with its three packages,
Ghidra headless, a JDK, GCC, `readelf`, bubblewrap and `prlimit`.

```bash
python -m benchmarks.reconstruction_bench.ghidra_pilot --ghidra /path/to/ghidra --output /tmp/angerona-real-cli-pilot
```

For IDA, stage byte-identical binaries in `ida-work/<case-id>/<case-id>` and run
the installation's stock `produce_c_file.py` via headless `idat`. Save the export
as `ida-work/<case-id>/raw.i64.c`. Record `revision` and an `observations` array
in `ida-work/exports.json`. Each row contains `case_id`, `target_sha256`,
`export_status` (`exported` or `unavailable`) and `export_seconds`. Then score on
the same Linux host with IDA's stock include directory.

```bash
python -m benchmarks.reconstruction_bench.score_ida_pilot /tmp/angerona-real-cli-pilot --ida-includes /path/to/ida/include
```

[Ghidra C/C++ exporter](https://ghidra.re/ghidra_docs/api/ghidra/app/util/exporter/CppExporter.html) · [Hex-Rays stock C exporter](https://python.docs.hex-rays.com/produce_c_file/index.html)

## Draft preregistration for the held-out study

- Scope the first comparison to strictly linked whole CLI programs on stripped
  Linux x86-64 ELF. Count at the upstream project level. Group forks, related
  utilities and compiler variants. Exclude the three pilot project families
  and other development fixtures from the held-out study.
- Freeze an independently selected manifest containing source releases, build
  recipes, binary hashes, declared input digests and exact baseline/model
  versions. Keep evaluation inputs with the evaluator until the candidate
  outputs are frozen. Plan for GCC and Clang at `-O0` and `-O2` on targets that
  support those builds. Report exclusion reasons before results are observed.
- Compare raw Ghidra and raw IDA and qualify a reproducible research baseline
  for this exact endpoint. Agent4Decompile is a candidate for qualification.
  Its primary large experiment uses ExeBench functions with test drivers, so
  its published aggregate rates cannot be imported as whole-project results.
  Its linked reproduction archive could not be verified in this environment.
  Baseline qualification requires an executable artifact and a verified adapter
  for the whole-program endpoint. [Agent4Decompile study and artifacts link](https://arxiv.org/html/2604.23940v2#S5)
- Proposed criteria are an observed gain of at least five percentage points,
  one-sided exact paired p-value at most 0.05 against each baseline, at most 5%
  unevaluable cases, and no observed regression in a declared stratum. The
  thresholds are proposals to freeze before the held-out run. Use actual pilot
  discordance from the full systems to size the study. For planning only, if
  20% of independent project pairs are Angerona-only wins and 10% are
  baseline-only wins, 400 projects gives about 97% power per comparison for the
  significance and observed-gain criteria together. This calculation sums the
  binomial probability of discordant counts and conditional Angerona wins.
  [Exact paired binary outcomes](https://pmc.ncbi.nlm.nih.gov/articles/PMC3716987/)
- Before a claim, reproduce the locked comparison on a second evaluator and
  report total model spend, wall time, strict build and re-execution rates,
  unevaluable cases and all declared strata. [Comparative protocol](README.md)

The pilot completed both stock baselines. Running the model-enabled candidate
requires an authorized configured provider and a run budget. The held-out
campaign also needs an independent evaluator and a qualified research baseline.

## Angerona candidate on the pilot (2026-12-16, development run)

The model-enabled candidate ran on the same frozen pilot plan (same `plan_sha256`, target
bytes and evaluation suites as the baselines above). Runner:
`benchmarks/reconstruction_bench/angerona_pilot.py`. The repair loop saw only separate dev
inputs; all three evaluation inputs per target stayed held out until the rebuilt binary was
final. Ghidra 12.1.3 export, Cloudflare Workers AI `@cf/deepseek-ai/deepseek-v4.1-flash-1214`
at `reasoning_effort=max`, no wall-clock or cost cap, 4 functions reconstructed concurrently
per call-graph wave, GCC 13.3.0 `-std=gnu11 -O2` strict link, sandboxed re-execution.

| Target | Raw Ghidra | Raw IDA | Angerona | Functions | Wall | Model calls / est. cost |
| --- | --- | --- | --- | --- | --- | --- |
| `rev` (util-linux, bsdextrautils) | strict link failed, 0/3 | strict link failed, 0/3 | **strict link passed, 3/3 matched** | 5/5 structurally verified | 104 min | 16 / $7.81 |
| `basename` (coreutils), DeepSeek V4.1 Flash max | strict link failed, 0/3 | strict link failed, 0/3 | **strict link passed, 3/3 matched** | 14/14 reconstructed | multi-session* | n/a* |
| `basename` (coreutils), GLM-5.3 max, serial | strict link failed, 0/3 | strict link failed, 0/3 | **strict link passed, 3/3 matched** | 14/14 reconstructed | multi-session* | n/a* |

\* Interrupted by a WSL restart and resumed from the reconstruction journal, so wall time and
cost are not comparable. `basename` first failed to link: Ghidra names PIE data at
`0x100000 + vaddr`, so global recovery matched nothing. Fixed by detecting the decompiler load
bias, defining referenced `.rodata` objects from the binary, filling `PTR_DAT_*` slots from
`R_*_RELATIVE` relocations, keeping the model's type with the binary's initial bytes when the
two disagree, and aliasing globals the model renamed (`exit_failure`) to the object they
replaced. One symbol (`program_name`) had no mapping and was zero-initialised; the held-out
suite still matched because `main` sets it before use.

Post-review hardening (landed after these dev runs; does not change their
recorded results): the candidate runner now asserts the evaluation-suite
digest and count against the frozen plan and records the executed-suite
digest per row; resume selects the most complete journal instead of the
newest; infrastructure build failures (`not_run_no_compiler`,
`no_entrypoint`) are recorded as `unavailable` rather than
`strict_link_failed`; the evaluation step is failure-isolated per case.

This is one development target, not a claim: the held-out study, the remaining pilot
targets and an independent evaluator are still required (see the preregistration above).
