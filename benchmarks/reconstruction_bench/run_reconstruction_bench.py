"""Reproducible stripped-binary reconstruction & vulnerability-recall benchmark.

Compiles known-source C programs with GCC and/or Clang, strips ALL symbols
(``strip --strip-all``), runs ``angerona.analysis.reconstructor.reconstruct_binary``
with real Ghidra/IDA + Cloudflare Workers AI max-thinking models, and evaluates:
  1. Per-function compilation rate
  2. Compiled-binary structural similarity (Native StructDiff / Google BinDiff)
  3. Function-level Unicorn/GDB behavioral equivalence vs. the stripped binary
  4. Whole-project build & sandboxed CLI byte-for-byte behavioral equivalence
  5. Security audit recall against ground-truth planted defensive issues
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from src.analysis.reconstructor import ReconstructConfig, reconstruct_binary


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
        "expected_vuln_keywords": ["strcpy", "buffer"],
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
        "expected_vuln_keywords": ["strcpy", "debug_admin"],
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
        "expected_vuln_keywords": [],
    },
}


def compile_and_strip(target_key: str, out_dir: Path, *, strip_binary: bool = True) -> Path:
    spec = BENCH_TARGETS[target_key]
    cc = spec["compiler"]
    if shutil.which(cc) is None:
        cc = "gcc" if shutil.which("gcc") else "clang"
    out_bin = out_dir / (f"{target_key}_stripped" if strip_binary else target_key)
    cmd = [cc, *spec["flags"], str(spec["source"]), "-o", str(out_bin)]
    subprocess.run(cmd, check=True, capture_output=True, text=True)
    if strip_binary and shutil.which("strip"):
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
        rcfg = ReconstructConfig(
            engine=engine,
            primary_model=model,
            reviewer_model=reviewer_model,
            repair_model=repair_model,
            thinking=thinking,
            max_rounds=max_rounds,
            verify_behavior=True,
            run_security_review=True,
            creds_file=creds_file,
            output_dir=str(root / "runs"),
            cli_test_cases=spec["cli_cases"],
        )
        res = reconstruct_binary(target_bin, rcfg, progress_cb=lambda m: print(f"[{key}] {m}", flush=True))

        # Check security vulnerability recall in the generated audit guide + reconstructed source
        guide_txt = Path(res.security_audit_guide).read_text(encoding="utf-8", errors="ignore").lower()
        proj_txt = guide_txt + "\n" + json.dumps(res.as_dict()).lower()
        expected_kw = spec.get("expected_vuln_keywords") or []
        matched_kw = [kw for kw in expected_kw if kw.lower() in proj_txt]
        recall = (len(matched_kw) / len(expected_kw)) if expected_kw else 1.0

        results[key] = {
            "stripped": strip_binary,
            "summary_metrics": res.summary_metrics,
            "whole_project_compiled": res.whole_project_compiled,
            "whole_program_behavior": res.whole_program_behavior,
            "whole_binary_structdiff": {
                "average_similarity": res.whole_binary_structdiff.get("average_similarity", 0.0),
                "verified_count": res.whole_binary_structdiff.get("verified_count", 0),
                "matched_count": res.whole_binary_structdiff.get("matched_count", 0),
            },
            "security_recall": {
                "expected": expected_kw,
                "matched": matched_kw,
                "score": round(recall, 4),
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
