"""Run Angerona's language/packing/stripping detection over the CTF corpus.

Machine-graded: each row carries explicit expected values; any mismatch
(missing binary, detection error, wrong language, wrong protection family)
fails the run with exit code 1.
"""

from __future__ import annotations

import hashlib
import json
import sys
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.analysis.compiler_matcher import detect_build_profile
from src.analysis.packing_detect import detect_packing_file

CORPUS = ROOT / "benchmarks" / "ctf_corpus"

# name, path, expected language, allowed protection families, expected format/arch
TARGETS = [
    ("frog", CORPUS / "flare_frog" / "frog.exe", "python", {"pyinstaller"}, "pe/i386"),
    ("checksum", CORPUS / "flare_checksum" / "checksum.exe", "go", {"", "go-runtime"}, "pe/x86_64"),
    ("fullspeed", CORPUS / "flare_fullspeed" / "fullspeed.exe", "csharp", {"", "dotnet-aot"}, "pe/x86_64"),
    ("x86perm", CORPUS / "google_x86perm.bin", "c", {"encrypted"}, "elf/x86_64"),
    ("aray", CORPUS / "flare_aray" / "aray.yara", "yara", {""}, "text/unknown"),
    ("mememaker", CORPUS / "flare_mememaker3000" / "mememaker3000.html", "html", {""}, "text/unknown"),
    ("clearlyfake", CORPUS / "flare_clearlyfake" / "clearlyfake.js", "javascript", {""}, "text/unknown"),
    ("ilovecrackmes", CORPUS / "gctf_ilovecrackmes", "cpp", {""}, "elf/x86_64"),
]


def _fmt_bool(value) -> str:
    if value is None:
        return "N/A"
    return "true" if value else "false"


def main() -> int:
    rows = []
    failures: list[str] = []
    for name, path, expected_lang, allowed_protection, expected_fmt_arch in TARGETS:
        if not path.is_file():
            rows.append({
                "name": name,
                "missing": str(path),
                "expected_language": expected_lang,
                "expected_format_arch": expected_fmt_arch,
            })
            failures.append(f"{name}:missing")
            continue
        try:
            data = path.read_bytes()
            profile = detect_build_profile(path)
            packing = detect_packing_file(path)
        except Exception as exc:  # noqa: BLE001 — one bad binary must not kill the report
            rows.append({
                "name": name,
                "error": f"{type(exc).__name__}: {exc}",
                "traceback": traceback.format_exc(limit=3),
                "expected_language": expected_lang,
                "expected_format_arch": expected_fmt_arch,
            })
            failures.append(f"{name}:error")
            continue
        detected_lang = str(profile.language).split("/")[0].strip().lower()
        detected_prot = str(packing.family).strip().lower()
        detected_fmt_arch = f"{profile.binary_format}/{profile.architecture}"
        language_pass = detected_lang == expected_lang
        protection_pass = detected_prot in allowed_protection
        format_pass = detected_fmt_arch == expected_fmt_arch
        rows.append({
            "name": name,
            "path": path.relative_to(ROOT).as_posix(),
            "sha256": hashlib.sha256(data).hexdigest(),
            "bytes": len(data),
            "expected_language": expected_lang,
            "expected_protection": sorted(allowed_protection),
            "expected_format_arch": expected_fmt_arch,
            "detected_format": profile.binary_format,
            "detected_arch": profile.architecture,
            "detected_language": profile.language,
            "detected_compiler": profile.compiler_family,
            "detected_stripped": profile.is_stripped,
            "packing_strength": round(packing.strength, 3),
            "packing_family": packing.family,
            "packing_signals": [
                {"name": s.name, "note": s.note} for s in packing.signals
            ],
            "evidence": list(profile.evidence),
            "language_pass": language_pass,
            "protection_pass": protection_pass,
            "format_pass": format_pass,
        })
        if not language_pass:
            failures.append(f"{name}:language")
        if not protection_pass:
            failures.append(f"{name}:protection")
        if not format_pass:
            failures.append(f"{name}:format")

    CORPUS.mkdir(parents=True, exist_ok=True)
    (CORPUS / "detection_report.json").write_text(
        json.dumps(rows, indent=2), encoding="utf-8"
    )
    passed = sum(
        1 for r in rows
        if r.get("language_pass") and r.get("protection_pass")
        and r.get("format_pass")
    )
    lines = [
        "# CTF corpus detection report",
        "",
        f"**PASS {passed}/{len(TARGETS)}**" + (
            f" — failures: {', '.join(failures)}" if failures else ""
        ),
        "",
        "| Name | Expected | Format/arch | Language | Compiler/runtime | Stripped | Packing | Family | Pass |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for row in rows:
        if row.get("missing"):
            lines.append(f"| {row['name']} | {row['expected_language']} | MISSING | | | | | | FAIL |")
            continue
        if row.get("error"):
            lines.append(f"| {row['name']} | {row['expected_language']} | ERROR: {row['error']} | | | | | | FAIL |")
            continue
        ok = (
            bool(row["language_pass"])
            and bool(row["protection_pass"])
            and bool(row.get("format_pass"))
        )
        lines.append(
            f"| {row['name']} | {row['expected_language']} | "
            f"{row['detected_format']}/{row['detected_arch']} | "
            f"{row['detected_language']} | {row['detected_compiler']} | "
            f"{_fmt_bool(row['detected_stripped'])} | "
            f"{row['packing_strength']} | "
            f"{row['packing_family'] or '-'} | {'PASS' if ok else 'FAIL'} |"
        )
    (CORPUS / "detection_report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    if failures:
        print(f"\nFAILURES: {', '.join(failures)}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
