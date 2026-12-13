# Data Engineering / Graph & ML Infrastructure Review — Wave 1

Reviewer: data/graph/ML-infrastructure lens. Read-only review, 2026-12-13.
Evidence: [V] verified by code/artifact reading; [V-M] measured on the real
21,982-function export or the 1,096-node graph; [I] inference.

## 0. Measured ground truth

| Artifact | Measured value | Notes |
|---|---:|---|
| `functions.csv` | 21,983 rows | 21,982 functions; 21,828 decompiled `.c` |
| `analysis.json` | 54.6 MB | 21,982 functions, 65,280 xrefs, 34,515 caller records, 51,598 callee records |
| `analysis_graph.json` (small run) | **1,096 nodes / 3,261 edges** | `graph_summary.json` reports 1,846 edges |
| NetworkX projection | **1,846 edges** | 1,415 edges lost (43.4%): 1,414 duplicates + 1 kind collision |
| AnalysisGraph from 21,982-function export | **34,922 nodes / 170,087 edges** | 6.9 s build; **76,018 duplicate edges (44.7%)** |
| NetworkX projection at 22k | **94,005 edges** | 76,082 lost (44.7%); 64 multi-kind edges collapse |
| Graph JSON at 22k | 66.8 MB compact / 89.1 MB indent=2 | 12.7 s serialize |
| Similarity ingest | **6.35 s/file -> 38.5 h** for 21,828 files | measured with module's own loop |
| Similarity query budget | **1,000,000 dot products** | 21,828² = 476M; cap allows ~45 query functions |
| Token quality | avg 34.7, **median 5** tokens/function | `minimum_tokens=6` skips >50% |
| Windows test suite | **217 failed, 942 passed, 62 skipped, 30 errors** | 82 `ModuleNotFoundError: fcntl` |
| CFG cache capacity | 2,048 entries | vs 21,828 functions |

## 1. What is done well

- Address->function interval index with page bucketing and
  smallest-range-first ordering (`analysis_graph.py:737-762`).
- String/symbol IDs disambiguated by address + name (`_node_id` 119-136).
- Xref type normalization orders "unconditional" before "conditional"
  (`_xref_kind_from_type` 904-919).
- Tail calls and startup callbacks normalized into `calls`; unique
  `libc_start_main` argument evidence (280-316, 394-415).
- Cold exception-handler recovery with conjunction evidence
  (`_recover_cold_exception_edges` 669-720).
- Deterministic construction order; same input -> same graph.
- Atomic `RunWorkspace._save_meta` (temp, flush, fsync, replace, dir fsync)
  (`workspace.py:390-418`).
- `batch_resume_receipt` binds target + every resume artifact hash; authority
  verified against ledger sequence/component/action/trust/attributes
  (`batch_spine.py:75-142`).
- `ObservabilityLedger`: hash-chained append-only, BEGIN IMMEDIATE,
  synchronous=FULL, WAL, contiguous sequence, predecessor SHA-256, full
  verify, external authority, secret redaction, untrusted child spools
  (`observability.py:441-1089`).
- `similarity_corpus`: TOCTOU-safe `_open_beneath`, bounded reads,
  duplicate-key/non-finite/depth/node/string limits, read-only
  content-addressed snapshots, architecture mismatch rejection
  (`similarity_corpus.py`).
- `simindex` save/load avoids pickle; schema version, vocabulary, IDF, SVD,
  document metadata, identity; temp+replace (`simindex.py:651-775`).
- `CFGCache` content-addressed key over function properties and contained
  instruction/block payload; lock-protected LRU (`cfg_cache.py:79-141`).
- Strong benchmark discipline in `complex_fixture` and `CAMPAIGN.md`
  (preregistration, frozen digests, paired test, power analysis, honest
  0/3 baseline result).

## 2. Critical/high findings

### D1. Similarity ingest is O(F^2) with per-file regex compilation
`SimilarityIndex.add_corpus` builds a names map, then for each file iterates
every entry and compiles a new regex (`simindex.py:325-352`). With 21,828
files and 21,982 entries: ~476M regex searches. Measured **6.35 s/file** ->
**38.5 h** for one corpus ingest. Unit tests never ingest more than a handful.

### D2. 44.7% of graph edges are exact duplicates; NetworkX silently drops them
`from_engine_json` adds `calls` for every callee and every caller
(`analysis_graph.py:324-333`); `add_edge` appends unconditionally (175-181).
Measured 170,087 edges, 76,018 duplicates, 94,005 unique `(src,dst)` pairs.
`XrefGraph` projects into `nx.DiGraph`, which cannot represent multi-edges, so
45% of edge multiplicity disappears. Metrics/paths/degree are computed on a
graph missing 45% of edges. Fix: dedupe on insert; use `MultiDiGraph` or merge
`kinds`+`count`.

### D3. No instruction/block nodes; "CFG" is synthesized from decompiled C text
The schema declares instruction/block/fall_through/data_read/data_write/
symbolic edges (`analysis_graph.py:35-63`), but the real graph has **zero
instruction and zero block nodes**. `CFGSpine.build_function_cfg` falls back to
`_synthetic_blocks`, which parses `properties["disassembly"] or
properties["decompiled"]` as if it were disassembly (`cfg_spine.py:517-565`).
Real `cfgs.json` has `{"mnemonic": "void", "operands": "FUN_004018f0(...)"}`,
`{"mnemonic": "{"}`, fabricated addresses incremented from function entry.
Any CFG/taint/slice built on this is measuring a fiction. Fix: populate
instruction/block nodes from the engine, or remove them from the schema and
mark synthetic blocks explicitly.

### D4. 1M dot-product cap forbids the flagship use case
`query`/`query_ties` reject when `len(query_docs)*len(index_docs) > 1_000_000`
(`simindex.py:519-522,592-595`). For 21,828 functions, self-query is 476M and
even 1,000 query functions is 21.8M. Maximum allowed: ~45 query functions. The
cap is off by ~500x; 1M dot products at 512 dims is ~0.5 GFLOP. Also
`_cosine_top_k` loops a BLAS `gemv` per query row instead of one GEMM, and
`query` rebuilds a FAISS index every call despite `self._index` existing.

### D5. Graph persistence is a write-only 89 MB JSON document store
`to_json` has no schema_version (`856-861`); `save_json` is non-atomic and
89.1 MB at 22k (12.7 s). `save_jsonl`/`load_jsonl` have no callers.
`load_json` has no production caller; every consumer rebuilds from the 54.6 MB
`analysis.json`. No index on kind/src/dst/name/address; no incremental update;
no way to ask "which functions call CreateFileA" without loading everything.
Web truncates at 2 MB.

### D6. Core is POSIX-only; native Windows is broken
`ObservabilityLedger.__init__` imports `fcntl` unconditionally
(`observability.py:445`); mirror/spool use `flock`; `_open_mirror_dir` uses
`dir_fd`/`O_DIRECTORY`; `_save_meta` fsyncs a directory. Windows: 217 failed
tests, 82 `fcntl` failures. `RunWorkspace.create` emits observability
immediately, so workspace creation fails on Windows. `CheckpointDB` also
calls `ledger_for_workspace`. This is an adoption blocker, not a doc nit.

### D7. Checkpointing is real schema, dead integration
`CheckpointDB` defines mutations/checkpoints/rollback/revert/diff
(`checkpoint_db.py:95-388`), but grep shows **zero production callers** of
`record_mutation*`, `checkpoint_scope`, `rollback`, `revert_to`; only tests.
`BatchSpine` creates one empty final checkpoint, contradicting the docstring
"checkpoint before each mutating stage". Rollback of an insert writes JSON
`"null"` instead of deleting the row (`317-330`). No WAL/busy_timeout; no
schema version/migration.

### D8. Observability is excellent in design, dangerous at stream scale
`agents/runtime.py:3526-3539` emits a ledger event for **every provider stdout
line**. Each emit is BEGIN IMMEDIATE + INSERT + COMMIT with synchronous=FULL,
then JSONL mirror + fsync file + dir (~4 fsyncs/line). A 3-worker swarm can
produce 100k+ events; 1M cap then fails closed. Web `/trace` calls
`ledger.verify()` on every poll by default and re-reads child spools
(`web/server.py:1169-1191`), recomputing SHA-256 over the entire ledger.
Fix: batch/aggregate stream events; verify on demand; rotate rather than
fail-closed at 1M.

### D9. BatchSpine leaks state across runs
`BatchSpine.__init__` initializes `_analysis_graph`, `_engine_analysis`,
`_xref_graph` (`253-262`), but `_run_pipeline` never resets them. Run 2's
analyze fails -> run 1's graph is reused; later stages report success on stale
data. `_stage_graph` checks `if self._engine_analysis is None`, but it is `{}`
and never None (`743`), so the guard is dead.

### D10. Benchmark matrix is largely vacuous
- All `benchmarks/corpus_matrix/oracles/*.json` have `"cfg_edges": []`;
  `MatrixEvaluator.set_metrics` returns recall 1.0 when wanted is empty
  (`benchmark_matrix.py:111-117`), so the `cfg_edge_recall >= 0.85` gate is
  vacuously satisfied.
- Set-based name matching, not address-based one-to-one; no precision penalty.
- Token-substring matching in `complex_fixture`; a name in a comment passes.
- n=1 fixture; not run in CI.
- Credit: complex fixture ABI/vtable checks and CAMPAIGN preregistration are
  strong; the matrix layer is a toy.

### D11. Address normalization misses zero-padded hex
`XrefGraph._normalize_address` does `int(text,0)` and falls back to
`text.replace("0x","")` (`145-153`). `int("00403f00",0)` raises ValueError in
Python 3, so `"00403f00"` stays zero-padded while the index stores `"403f00"`.
Measured: `0x403f00` and `403f00` resolve; `00403f00` -> None. IDA/Ghidra
exports routinely use zero-padded hex. Fix: `int(text,16)` after optional
`0x`.

### D12. CFG cache cannot hold a real binary
`CFGCache` maxsize 2,048 (`cfg_cache.py:67`), one process-wide instance
(`cfg_spine.py:225-227`); 21,828 functions -> ~90% eviction per pass.
`key_for` re-serializes full properties/instructions on every lookup.

### D13. Schema drift and dead vocabulary
`EDGE_KINDS` lacks `aliases`/`resolves`, but they are emitted (real graph:
2,963 aliases, 1 resolves). `NODE_KINDS`/`EDGE_KINDS` never validated despite
docs claiming validation. Two ID conventions (`function:` vs `func:`).
Import IDs ignore source module. `save_json` uses `default=str`, losing type
fidelity.

### D14. Feature extractor is weak on the flagship export
No `asm/`, so fallback to `decompiled/*.c`; `_function_tokens` treats first C
identifier per line as a mnemonic (`simindex.py:78-99`). Measured 300 random
functions: avg 34.7, median 5, max 1,307 tokens; `minimum_tokens=6` skips
>50%. Signal is C keyword/type n-grams, not instruction semantics.

### D15. IDs are not stable across rebases or binaries
`_node_id` uses absolute address (`119-136`); PIE rebasing changes every ID;
multi-binary `function:0x401000` collides. No program namespace, RVA field, or
content hash. Cross-binary joins/incremental updates/Neo4j import unsafe.

### D16. Smaller issues
- `cost.py` hardcodes stale prices, silently falls back to Haiku for unknown
  models, optimistic 4-chars/token.
- `XrefGraph.find_reachable_sinks` O(S*T*(V+E)); `parallel_all_*` GIL-bound.
- `semantic_shortest_path` stores full path tuples in heap; memory hazard.
- `save_json` non-atomic; crash leaves truncated 89 MB graph.
- Web `_json` indent=2 doubles payload; `_send_file` reads whole files;
  file picker exposes `/`, home, `/tmp` metadata in remote-token mode.
- `re_analysis.ir_norm` computes per-function signatures then discards;
  deobfuscation only first 200 functions; struct recovery truncates to 50.
- `RunWorkspace.log` fsyncs every line; `_save_meta` reads run.json twice and
  rewrites every round (O(n^2)).
- Checkpoint DB no schema version/migration/index on (row_key, field).

## 3. Daily/big-project verdict

**Daily: no, not on Windows; conditionally on Linux/WSL for small binaries.**
On Windows workspace creation fails; on Linux/WSL small/medium samples work,
graph build is fast, audit trail is strong. For 21,828 functions, similarity
ingest 38.5 h, ~45-function query cap, 89 MB graph, web 2 MB truncation.

**Big real project: no.** Structural blockers:
1. No instruction-level data; CFG synthesized from C text.
2. No persistent queryable store; rebuild from 54.6 MB analysis.json.
3. Scale caps below the flagship sample.
4. Benchmark evidence n=1 and partly vacuous.
5. Checkpointing unwired; no undo for agent mutations.

**Recommend the patterns, not the platform:** ObservabilityLedger,
similarity_corpus, batch_resume_receipt, complex fixture/CAMPAIGN. Do not use
AnalysisGraph/XrefGraph as a graph database at 22k+, SimilarityIndex on a large
corpus, checkpoint/rollback, or native Windows.

## 4. Top 10 fixes (impact vs effort)

1. **Dedupe edges on insert; preserve multiplicity** (MultiDiGraph or merged
   kinds+count; stop adding both callees and callers). Critical, S (1-2 days).
2. **Replace O(F^2) corpus canonicalization with a single address->name map**
   built once + one regex per filename (or parse address suffix directly).
   Critical, S (1 day). 38.5 h -> seconds.
3. **Remove/raise 1M dot-product cap; batch cosine as `X_query @ X_train.T`;
   reuse built FAISS index.** Critical, S-M (2-3 days).
4. **Stop embedding decompiled text/adjacency in node properties; move text to
   a content-addressed side store; compact JSON/JSONL with schema_version and
   atomic writes.** High, M (1 week). 89 MB -> ~10 MB.
5. **Add a real query/persistence layer** (SQLite tables with indexes on
   kind/src/dst/name/address, or Parquet/DuckDB; load_json and incremental
   upsert). High, M-L (1-2 weeks).
6. **Populate instruction/block nodes from the engine, or remove them from the
   schema and stop synthesizing CFGs from C text; mark synthetic blocks.**
   High, M (1 week) or S for honesty fix.
7. **Wire checkpointing** (checkpoint per mutating stage, record real old/new,
   fix state_kv rollback to delete on old=None). Medium-High, S-M (3-5 days).
8. **Portability** (abstract file locking fcntl/msvcrt/portalocker, replace
   dir_fd/O_NOFOLLOW with cross-platform safe-open or gate POSIX-only, add
   Windows CI). High for this user, M (1 week).
9. **Fix address normalization (`int(text,16)`), namespace node IDs by
   program hash/RVA, add graph/checkpoint schema versions + migrations.**
   Medium, S-M (3-5 days).
10. **Benchmark rigor** (non-empty CFG oracles, address-based one-to-one
    matching with precision/recall/F1, N>=30 binaries, repeated runs with CIs,
    run CorpusMatrix in CI against real engines). High credibility, M-L
    (2-3 weeks).

Honorable mentions: batch/aggregate stream_line events and make verify
on-demand; raise CFGCache maxsize or make it proportional; remove indent=2
from API responses and add a paginated graph endpoint.

## 5. Competitive gap

Angerona is genuinely ahead on auditability and corpus integrity. It is behind
on:
- Neo4j: no query language, ACID graph store, indexes, multi-hop at scale.
- NetworkX: wraps DiGraph, loses multiedges, duplicates adjacency 3x, no
  scalable analytics.
- Joern/CPG: no AST, PDG, instruction/def-use, query language (category gap).
- BinExport/BinDiff/Diaphora: no instruction-level export, versioned schema,
  proven corpus workflow.
- Ghidra/IDA native DBs: lossy snapshot, no incremental analysis, no
  transactional mutation, no typed program model.
- SOTA ML data systems: no vector DB, experiment tracking, learned
  embeddings, calibration.

Closing the gap is a 6-12 month data-platform roadmap: real store, typed
schema, indexes, instruction/CFG/PDG fidelity, query API, multi-binary
namespacing, incremental updates, N>=30 benchmark campaign.

## 6. Score: 4/10 as a data/graph platform

| Dimension | Score /5 |
|---|---:|
| Data model correctness | 2 |
| Indexing/query at 22k | 2 |
| Persistence/checkpointing | 2 |
| Concurrency | 3 |
| Reproducibility | 4 |
| Schema evolution | 2 |
| Graph/relational tradeoffs | 2 |
| Benchmark design | 2 |
| Data quality | 2 |
| Observability | 4 |
| **Overall** | **4/10** |

Adoption verdict: do not adopt as the data/graph layer for a big project.
Adopt as an audited RE orchestration prototype on Linux/WSL, with the top 4
fixes applied first. Green light for a 2-4 week pilot on small/medium Linux
ELF (<=5k functions); yellow light for borrowing observability/corpus/receipt
patterns; red light for native Windows, 20k+ corpora, similarity-based variant
analysis at scale, multi-binary graph queries, instruction-level slicing, or
checkpoint/rollback-dependent workflows.

## 7. Reproduction commands

```powershell
# Graph cardinality and duplicate edges (small graph)
python -c "import json,collections; d=json.load(open(r'workspaces/runs/20261212-233031-380743__idman643build20-c3c6d6eb/raw/analysis_graph.json')); e=d['edges']; p=collections.Counter((x['src'],x['dst'],x['kind']) for x in e); print(len(d['nodes']),len(e),sum(c-1 for c in p.values() if c>1))"

# 22k graph build/serialization
python -c "import json,time,sys; sys.path.insert(0,'.'); from src.models.analysis_graph import AnalysisGraph; d=json.load(open(r'reversed/IDM5_installer_full/code/analysis.json')); g=AnalysisGraph(); t=time.perf_counter(); g.from_engine_json(d); print(time.perf_counter()-t,g.node_count,g.edge_count,len(json.dumps(g.to_json(),indent=2,default=str))/1e6)"

# Similarity canonicalization cost
python -c "import csv,re,time; names={r['entry']:r['name'] for r in csv.DictReader(open(r'reversed/IDM5_installer_full/code/functions.csv',encoding='utf-8',errors='replace'))}; stems=['Abort_0069b9a3']*3; t=time.perf_counter(); [re.search(rf'(?<![0-9a-f])(?:0x)?0*{re.escape(e.lower().removeprefix(\"0x\").lstrip(\"0\") or \"0\")}(?![0-9a-f])',s,re.I) for s in stems for e in names]; print((time.perf_counter()-t)/3)"

# Token quality
python -c "import sys,glob,statistics,random; sys.path.insert(0,'.'); from src.analysis.simindex import _function_tokens; f=sorted(glob.glob(r'reversed/IDM5_installer_full/code/decompiled/*.c')); random.seed(0); c=[len(_function_tokens(open(x,encoding='utf-8',errors='ignore').read())) for x in random.sample(f,300)]; print(statistics.mean(c),statistics.median(c),max(c))"
```

**Bottom line:** Angerona is a well-intentioned, unusually honest RE
orchestration prototype with best-in-class audit plumbing and a weak data
layer. The 21,828-function export proves it: 45% of the graph is duplicate
edges, the "CFG" is synthesized from C text, the similarity index takes 38.5
hours to ingest and then refuses to query itself, and the only persisted graph
is an 89 MB JSON file that nothing reads. Fix the top four items and it becomes
interesting; leave them and it remains a demo.
