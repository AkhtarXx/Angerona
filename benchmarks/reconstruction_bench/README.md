# Reconstruction quality benchmark

The benchmark measures whether strictly linked reconstructions reproduce a declared set of observations on the same target bytes and inputs used for the baselines. It compares exit status, stdout and stderr. Unevaluable cases stay in the denominator.

## Public controls

Run on Linux x86-64 with GCC, Clang, bubblewrap and util-linux prlimit.

```bash
python -m benchmarks.reconstruction_bench.smoke_quality --output ./quality-smoke
python -m benchmarks.reconstruction_bench.compare_quality ./quality-smoke/plan.json ./quality-smoke/matching_control.json ./quality-smoke/divergent_control.json
```

The output directory must be new. It contains the fixtures, frozen plan, observations and comparison. The matching control uses another implementation of the arithmetic operation. The changed control differs on one input per compiler and optimization variant. Both controls exercise strict compilation and real sandboxed execution. The four variants are one independent project. With `--require-criteria`, the public smoke comparison exits 1. Invalid evidence exits 2.

## Comparative study

[Campaign kickoff and pilot results](CAMPAIGN.md) records the real CLI pilot and the draft preregistration.

- Define the claim's scope before the run. An initial scope is whole-program CLI reconstruction of stripped Linux x86-64 ELF. Its results cover the declared input/output observations.
- Freeze target revisions, compiler variants, suite digests, baseline revisions, run budgets, minimum meaningful gain and statistical threshold. Use a sample-size calculation based on expected discordant project pairs. Group variants and related forks by project.
- Hold evaluation inputs and reference outputs until each candidate artifact is final. Keep separate development and evaluation projects. Give every system the same target bytes, compiler/link policy, environment and declared observables.
- Compare against raw Ghidra, raw IDA and the strongest reproducible contemporary research baseline applicable to the scope. Record exact tool and model versions. Record strict-link failures in every system. Publish elapsed time and model cost when making efficiency claims.
- Score every paired observation. A project passes when every declared variant strictly links and matches every input. Compare each baseline using the one-sided exact binomial test on discordant project pairs. The scorer checks observed gain, significance, candidate unevaluable rate, and variant-level regressions in each declared stratum.
- Reproduce a passing comparison independently before publishing the claim. Publish the protocol, results, supported scope, dates and exceptions. A framework-wide claim also requires evidence for the advertised architectures, formats and workflows.

The protocol draws on independent compilation and re-execution measurements, held-out binary evaluation, and paired binary-outcome statistics. [LLM4Decompile](https://aclanthology.org/2024.emnlp-main.203/) · [Decompile-Bench](https://proceedings.neurips.cc/paper_files/paper/2025/hash/079cf13ae174c31f148207d94d213bdc-Abstract-Datasets_and_Benchmarks_Track.html) · [Exact paired binary-outcome tests](https://pmc.ncbi.nlm.nih.gov/articles/PMC3716987/)

## Report format

Use the smoke outputs as complete examples of the JSON shapes. Set `kind` to `comparative` for a comparative study. The plan's `criteria` contains `min_projects`, `alpha`, `min_gain`, and `max_unevaluable_rate`. A `min_gain` of `0.05` means five percentage points of observed improvement.

Each system report includes `schema`, `system`, `system_revision`, `plan_sha256`, and `observations`. Each row binds its target, suite and strictly linked output by SHA-256 and records matched, divergent and unevaluable inputs plus elapsed seconds. The existing reconstruction benchmark emits its held-out rows as `quality_observation`.

The scorer validates pairing, revisions, digests and counts supplied in reports. The study artifacts and an independent evaluator establish the underlying results. Record the plan digest independently before any runs if you intend to claim preregistration.

```bash
python -m benchmarks.reconstruction_bench.compare_quality plan.json angerona.json ghidra.json ida.json research-baseline.json --require-criteria
```
