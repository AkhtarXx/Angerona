"""Reproducible stripped-binary reconstruction smoke benchmark.

Compiles known-source C programs with GCC and/or Clang, strips ALL symbols
(``strip --strip-all``), runs ``src.analysis.reconstructor.reconstruct_binary``
with real Ghidra/IDA + Cloudflare Workers AI max-thinking models, and evaluates:
  1. Per-function compilation rate
  2. Compiled-binary structural similarity (Native StructDiff / Google BinDiff)
  3. Function-level Unicorn/GDB behavioral equivalence vs. the stripped binary
  4. Whole-project build & sandboxed CLI byte-for-byte behavioral equivalence
  5. Post-reconstruction CLI comparison on cases withheld from the repair loop
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

from src.analysis.binary_bequiv import BinaryEquivalenceResult, program_cli_diff
from src.analysis.reconstructor import ReconstructConfig, reconstruct_binary

from benchmarks.reconstruction_bench.compare_quality import digest


BENCH_DIR = Path(__file__).resolve().parent

BENCH_TARGETS: dict[str, dict[str, Any]] = {
    "crackme": {
        "source": BENCH_DIR.parent.parent / "samples" / "crackme.c",
        "compiler": "gcc",
        "flags": ["-O0", "-fno-builtin", "-fno-stack-protector", "-no-pie"],
        "cli_cases": [
            {"args": [], "stdin": ""},
            {"args": ["test-input"], "stdin": ""},
            {"args": ["wrong-input"], "stdin": ""},
            {"args": ["a", "b"], "stdin": ""},
        ],
    },
    "crypto_auth_server": {
        "source": BENCH_DIR / "crypto_auth_server.c",
        "compiler": "gcc",
        "flags": ["-O1", "-fno-stack-protector", "-no-pie"],
        "cli_cases": [
            {"args": [], "stdin": ""},
            {"args": ["hash", "alice"], "stdin": ""},
            {"args": ["hash", "test"], "stdin": ""},
            {"args": ["license", "1", "0"], "stdin": ""},
            {"args": ["license", "42", "0x3293155a"], "stdin": ""},
            {"args": ["auth", "debug_admin", "0"], "stdin": ""},
            {"args": ["auth", "alice", "deadbeef"], "stdin": ""},
            {"args": ["auth", "alice", "64204155"], "stdin": ""},
            {"args": ["unknown"], "stdin": ""},
        ],
    },
    "mini_protocol_vm": {
        "source": BENCH_DIR / "mini_protocol_vm.c",
        "compiler": "clang",
        "flags": ["-O1", "-fno-stack-protector", "-no-pie"],
        "cli_cases": [
            {"args": [], "stdin": ""},
            {"args": ["cksum", "01020304"], "stdin": ""},
            {"args": ["eval", "010a040205ff"], "stdin": ""},
            {"args": ["eval", "010a0303ff"], "stdin": ""},
            {"args": ["eval", "01"], "stdin": ""},
            {"args": ["eval", "99"], "stdin": ""},
            {"args": ["bad", "00"], "stdin": ""},
        ],
    },
}


def compile_and_strip(target_key: str, out_dir: Path, *, strip_binary: bool = True) -> Path:
    spec = BENCH_TARGETS[target_key]
    cc = spec["compiler"]
    if shutil.which(cc) is None:
        raise RuntimeError(f"benchmark compiler unavailable: {cc}")
    out_bin = out_dir / (f"{target_key}_stripped" if strip_binary else target_key)
    cmd = [cc, *spec["flags"], str(spec["source"]), "-o", str(out_bin)]
    subprocess.run(cmd, check=True, capture_output=True, text=True)
    if strip_binary:
        if shutil.which("strip") is None:
            raise RuntimeError("strip is required for a stripped benchmark run")
        subprocess.run(["strip", "--strip-all", str(out_bin)], check=True, capture_output=True, text=True)
    return out_bin


def run_benchmark(
    targets: list[str],
    *,
    engine: str = "ghidra",
    model: str = "@cf/zai-org/glm-5.3",
    reviewer_model: str = "@cf/deepseek-ai/deepseek-v4.1-flash-1017",
    repair_model: str = "@cf/qwen/qwen3.8-27b",
    thinking: str = "max",
    max_rounds: int = 3,
    creds_file: str | None = None,
    output_dir: str | None = None,
    strip_binary: bool = True,
) -> dict[str, Any]:
    root = Path(output_dir).expanduser().resolve() if output_dir else Path(tempfile.mkdtemp(prefix="angerona_bench_"))
    root.mkdir(parents=True, exist_ok=True)
    bin_dir = root / "binaries"
    bin_dir.mkdir(parents=True, exist_ok=True)

    results: dict[str, Any] = {}
    for key in targets:
        spec = BENCH_TARGETS[key]
        target_bin = compile_and_strip(key, bin_dir, strip_binary=strip_binary)
        repair_cases = spec["cli_cases"][::2]
        held_out_cases = spec["cli_cases"][1::2]
        if not repair_cases or not held_out_cases:
            raise ValueError(f"{key} needs distinct repair and held-out cases")
        if {json.dumps(case, sort_keys=True) for case in repair_cases} & {
            json.dumps(case, sort_keys=True) for case in held_out_cases
        }:
            raise ValueError(f"{key} has duplicate cases across the repair and held-out sets")
        rcfg = ReconstructConfig(
            engine=engine,
            primary_model=model,
            reviewer_model=reviewer_model,
            repair_model=repair_model,
            thinking=thinking,
            max_rounds=max_rounds,
            verify_behavior=True,
            run_security_review=False,
            creds_file=creds_file,
            output_dir=str(root / "runs"),
            cli_test_cases=repair_cases,
        )
        started = time.monotonic()
        res = reconstruct_binary(target_bin, rcfg, progress_cb=lambda m: print(f"[{key}] {m}", flush=True))

        held_out = (
            program_cli_diff(target_bin, res.rebuilt_binary, held_out_cases)
            if res.whole_project_compiled and res.rebuilt_binary
            else BinaryEquivalenceResult(
                backend="cli_bwrap", status="unverifiable",
                cases_total=len(held_out_cases), cases_unevaluable=len(held_out_cases),
                detail="strict whole-project build unavailable",
            )
        )

        observed = held_out.as_dict()
        with target_bin.open("rb") as stream:
            target_digest = hashlib.file_digest(stream, "sha256").hexdigest()
        artifact_digest = None
        if res.whole_project_compiled and res.rebuilt_binary:
            with Path(res.rebuilt_binary).open("rb") as stream:
                artifact_digest = hashlib.file_digest(stream, "sha256").hexdigest()
        build_status = (
            "strict_link_passed" if res.whole_project_compiled
            else getattr(res, "whole_build_status", "strict_link_failed")
        )
        observation = {
            "case_id": key, "target_sha256": target_digest,
            "suite_sha256": digest(held_out_cases), "artifact_sha256": artifact_digest,
            "build_status": build_status, "matched": observed["cases_passed"],
            "diverged": observed["cases_diverged"], "unevaluable": observed["cases_unevaluable"],
            "seconds": time.monotonic() - started,
        }

        results[key] = {
            "stripped": strip_binary,
            "summary_metrics": res.summary_metrics,
            "whole_project_compiled": res.whole_project_compiled,
            "repair_suite_behavior": res.whole_program_behavior,
            "held_out_behavior": observed,
            "quality_observation": observation,
            "compiler": spec["compiler"],
            "compiler_flags": spec["flags"],
            "whole_binary_structdiff": {
                "average_similarity": res.whole_binary_structdiff.get("average_similarity", 0.0),
                "verified_count": res.whole_binary_structdiff.get("verified_count", 0),
                "matched_count": res.whole_binary_structdiff.get("matched_count", 0),
            },
            "ai_usage": res.ai_usage,
            "project_dir": res.project_dir,
            "duration_seconds": round(res.duration_seconds, 2),
        }

    summary_path = root / "benchmark_summary.json"
    summary_path.write_text(json.dumps(results, indent=2), encoding="utf-8")
    return results


def main() -> int:
    ap = argparse.ArgumentParser(description="Run Angerona stripped-binary reconstruction benchmark.")
    ap.add_argument("--targets", nargs="+", default=["crackme", "crypto_auth_server", "mini_protocol_vm"],
                    choices=list(BENCH_TARGETS.keys()))
    ap.add_argument("--engine", default="ghidra", choices=["ghidra", "ida"])
    ap.add_argument("--model", default="@cf/zai-org/glm-5.3")
    ap.add_argument("--reviewer-model", default="@cf/deepseek-ai/deepseek-v4.1-flash-1017")
    ap.add_argument("--repair-model", default="@cf/qwen/qwen3.8-27b")
    ap.add_argument("--thinking", default="max")
    ap.add_argument("--max-rounds", type=int, default=3)
    ap.add_argument("--cf-creds", default=None)
    ap.add_argument("--output-dir", default=None)
    ap.add_argument("--no-strip", action="store_true")
    ns = ap.parse_args()
    out = run_benchmark(
        ns.targets,
        engine=ns.engine,
        model=ns.model,
        reviewer_model=ns.reviewer_model,
        repair_model=ns.repair_model,
        thinking=ns.thinking,
        max_rounds=ns.max_rounds,
        creds_file=ns.cf_creds,
        output_dir=ns.output_dir,
        strip_binary=not ns.no_strip,
    )
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
