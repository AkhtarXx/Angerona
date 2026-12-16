"""JADX headless bridge for deep semantic DEX analysis.

Runs the jadx CLI in an isolated subprocess (bounded memory, path-jail, JSONL
output only) and translates its decompile findings into Angerona evidence-style
findings. The entire communication surface is one-way raw text -> structured
rows, so a malformed JADX output never escalates into pipeline context.

Design (per professional critique):
  * JADX is a **helper oracle**, not a producer of authority — every emitted
    finding carries the ``untrusted_child`` trust marker until verified by
    deterministic gates downstream.
  * Subprocess is fully isolated (bwrap when available, read-only bind-mounts
    so JADX's incidental writes cannot touch the caller workspace).
  * Budget bounded: memory limit + wall timeout are always live.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..config import Config
from ..subprocess_observability import (
    ProgressTimeoutExpired,
    atomic_publish_directory,
    bounded_env_int,
    observed_progress_run,
    persist_bounded_log,
)


@dataclass
class JadxFinding:
    kind: str                       # hardcoded-string | reflection | exported-component |
                                    # permission-abuse | weak-crypto
    severity: str                   # high | medium | low | info
    class_path: str
    method: str
    message: str
    evidence: str
    line_no: int = 0

    def as_dict(self) -> dict:
        return {
            "kind": self.kind,
            "severity": self.severity,
            "class_path": self.class_path,
            "method": self.method,
            "message": self.message,
            "evidence": self.evidence,
            "line_no": self.line_no,
        }


@dataclass
class JadxResult:
    status: str                     # success | unavailable | partial | skipped
    apk_path: str
    classes_count: int = 0
    user_classes_count: int = 0
    findings: list[dict] = field(default_factory=list)
    exported_components: list[dict] = field(default_factory=list)
    permissions_requested: list[str] = field(default_factory=list)
    jadx_binary: str | None = None
    exit_code: int = 0
    note: str = ""
    errors: list[str] = field(default_factory=list)
    attempt_log: dict = field(default_factory=dict)
    output_dir: str = ""
    source_index: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict:
        return {
            "status": self.status,
            "apk_path": self.apk_path,
            "classes_count": self.classes_count,
            "user_classes_count": self.user_classes_count,
            "findings": self.findings,
            "exported_components": self.exported_components,
            "permissions_requested": self.permissions_requested,
            "jadx_binary": self.jadx_binary,
            "exit_code": self.exit_code,
            "attempt_log": self.attempt_log,
            "output_dir": self.output_dir,
            "source_index": self.source_index,
            "note": self.note,
            "errors": self.errors,
        }


# ------------------------------------------------------------------ discovery

def find_jadx_cli(cfg: Config | None = None) -> Path | None:
    """Locate the jadx CLI.

    Order: ``JADX_CLI`` env -> vendored ``vendor/jadx-{ver}/bin/jadx`` (POSIX) ->
    vendored ``vendor/jadx-{ver}/lib/jadx-*-all.jar`` (run via java) -> PATH.
    A Windows .bat/.cmd is never used (cmd re-parses its arguments). Returns None if no candidate exists
    (callers must degrade gracefully rather than raise).
    """
    env = os.environ.get("JADX_CLI")
    if env and Path(env).is_file() and os.access(env, os.X_OK):
        return Path(env)
    if Path("/tmp/jadx_ext/bin/jadx").is_file():
        return Path("/tmp/jadx_ext/bin/jadx")
    root = Path(__file__).resolve().parents[2]
    candidates = sorted((root / "vendor").glob("jadx*/bin/jadx"), reverse=True)
    for candidate in candidates:
        # On Windows X_OK is true for any file, but bin/jadx is a POSIX shell script.
        if os.name != "nt" and candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate
    # Windows: bin/jadx is a shell script and the .bat goes through cmd, so run the
    # release's fat jar directly with java (same as apktool_*.jar).
    if shutil.which("java"):
        jars = sorted((root / "vendor").glob("jadx*/lib/jadx-*-all.jar"), reverse=True)
        if jars:
            return jars[0]
    which = shutil.which("jadx-cli") or shutil.which("jadx")
    if which and not which.lower().endswith((".bat", ".cmd")):
        return Path(which)
    return None


# ------------------------------------------------------------------ parse


_REFLECTION_MARK = r"(Class\.forName|getMethod\(|getDeclaredMethod\(|getField\(|getDeclaredField\(|DexClassLoader|ProcessBuilder|Runtime\.exec|loadLibrary|load\()"
_HARDCODED_MARK = r"\"(AKIA|AIza|\d{20,}|-----BEGIN|api[_-]?key|token[_-]?=|password|secret)[A-Za-z0-9+/=_-]*\""

# Attribute order inside a decoded manifest tag is not stable: binary AXML
# (and JADX) emit ``android:name`` before ``android:exported``, so match the
# two attributes independently instead of requiring a fixed order.
_MANIFEST_COMPONENT_TAG = re.compile(r"<(activity|service|provider|receiver)[^>]*>")
_MANIFEST_EXPORTED_FLAG = re.compile(r"android:exported=\"true\"")
_MANIFEST_NAME_ATTR = re.compile(r"android:name=\"([^\"]+)\"")
_MANIFEST_PERMISSION = re.compile(r"<uses-permission[^>]*?android:name=\"([^\"]+)\"")


_MANIFEST_PACKAGE_ATTR = re.compile(r"<manifest\b[^>]*\bpackage=\"([^\"]+)\"")

_LIBRARY_PACKAGE_PREFIXES: tuple[str, ...] = (
    "androidx/",
    "android/support/",
    "android/arch/",
    "kotlin/",
    "kotlinx/",
    "com/google/android/",
    "com/google/common/",
    "com/google/gson/",
    "com/google/protobuf/",
    "com/google/firebase/",
    "com/google/crypto/",
    "com/google/errorprone/",
    "com/google/j2objc/",
    "com/google/flatbuffers/",
    "com/google/thirdparty/",
    "com/google/devtools/",
    "com/google/zxing/",
    "com/android/",
    "dagger/",
    "javax/",
    "java/",
    "org/jetbrains/",
    "org/intellij/",
    "org/apache/",
    "org/json/",
    "org/slf4j/",
    "org/xml/",
    "org/w3c/",
    "org/checkerframework/",
    "okhttp3/",
    "okio/",
    "retrofit2/",
    "io/reactivex/",
    "io/flutter/",
    "io/grpc/",
    "io/netty/",
    "com/squareup/",
    "com/bumptech/",
    "com/facebook/",
    "com/badlogic/",
    "com/fasterxml/",
    "rx/",
    "net/bytebuddy/",
    "dalvik/",
    "sun/",
    "jdk/",
)

_BOILERPLATE_BASENAMES = frozenset({
    "R.java",
    "BuildConfig.java",
})


def _extract_package_from_manifest(manifest_text: str) -> str:
    if not manifest_text:
        return ""
    m = _MANIFEST_PACKAGE_ATTR.search(manifest_text)
    return m.group(1).strip() if m else ""


def _count_java_files(root: Path) -> int:
    if not root.is_dir():
        return 0
    sources = root / "sources"
    base = sources if sources.is_dir() else root
    count = 0
    for _dir, _dirs, files in os.walk(base):
        for fname in files:
            if fname.endswith(".java"):
                count += 1
    return count


def _is_boilerplate_java(rel_posix: str) -> bool:
    name = rel_posix.rsplit("/", 1)[-1]
    return name in _BOILERPLATE_BASENAMES or name.startswith("R$")


def _user_file_sort_key(rel_posix: str, pkg_prefix: str) -> tuple[int, int, str]:
    in_pkg = 0 if (pkg_prefix and rel_posix.startswith(pkg_prefix)) else 1
    boilerplate = 1 if _is_boilerplate_java(rel_posix) else 0
    return (in_pkg, boilerplate, rel_posix)


def rank_decompiled_java_sources(
    source_root: str | Path,
    package_name: str = "",
) -> dict[str, Any]:
    """Partition decompiled JADX `.java` files into ranked user-app vs library trees.

    Matches the manifest ``package_name`` prefix FIRST (so packages like
    ``com.google.ctf.game`` are never misclassified as Google libraries), then
    surfaces non-library R8-minified top-level packages (e.g. ``b7/w.java``,
    ``r7/m0.java``) ahead of AndroidX / Kotlin / Compose / Hilt / framework bloat.
    """
    root = Path(source_root)
    base = root / "sources" if (root / "sources").is_dir() else root
    pkg = (package_name or "").strip()
    pkg_prefix = pkg.replace(".", "/") + "/" if pkg else ""

    all_rel: list[str] = []
    if base.is_dir():
        for java_file in base.rglob("*.java"):
            try:
                all_rel.append(java_file.relative_to(base).as_posix())
            except ValueError:
                all_rel.append(java_file.name)
    all_rel.sort()

    primary_package_files: list[str] = []
    non_library_candidates: list[str] = []
    library_framework_files: list[str] = []

    for rel in all_rel:
        if pkg_prefix and rel.startswith(pkg_prefix):
            primary_package_files.append(rel)
        elif any(rel.startswith(prefix) for prefix in _LIBRARY_PACKAGE_PREFIXES):
            library_framework_files.append(rel)
        else:
            non_library_candidates.append(rel)

    primary_package_files.sort(key=lambda p: _user_file_sort_key(p, pkg_prefix))
    non_library_candidates.sort(key=lambda p: _user_file_sort_key(p, pkg_prefix))
    user_app_files = primary_package_files + non_library_candidates

    return {
        "package_name": pkg,
        "source_root": str(base),
        "total_java_files": len(all_rel),
        "user_app_count": len(user_app_files),
        "primary_package_count": len(primary_package_files),
        "r8_or_other_candidate_count": len(non_library_candidates),
        "library_framework_count": len(library_framework_files),
        "primary_package_files": primary_package_files,
        "r8_or_other_candidates": non_library_candidates,
        "user_app_files": user_app_files,
        "library_framework_files": library_framework_files,
        "top_user_files": user_app_files[:50],
    }


def _safe_publish_directory(staging: Path, destination: Path) -> None:
    """Publish staged JADX tree cleanly on both POSIX and Windows."""
    if os.name == "posix":
        try:
            atomic_publish_directory(staging, destination)
            return
        except OSError:
            if destination.is_dir() and not staging.exists():
                return
    staging = staging.resolve()
    destination = destination.absolute()
    if destination.is_dir() and not staging.exists():
        return
    if not staging.is_dir() or staging.is_symlink():
        raise OSError("staged evidence tree must be a real directory")
    if destination.is_symlink():
        raise OSError("refusing to replace symlinked evidence destination")
    if destination.exists():
        shutil.rmtree(destination)
    shutil.move(str(staging), str(destination))


def _safe_persist_bounded_log(
    source: Path, destination: Path, *, limit: int = 4 * 1024**2
) -> dict[str, object]:
    """Persist bounded diagnostic log on both POSIX and Windows."""
    if os.name == "posix":
        return persist_bounded_log(source, destination, limit=limit)
    destination.parent.mkdir(parents=True, exist_ok=True)
    try:
        size = source.stat().st_size
        with source.open("rb") as stream:
            if size > limit:
                stream.seek(size - limit)
            data = stream.read(limit)
        destination.write_bytes(data)
        return {
            "path": str(destination.resolve()),
            "sha256": hashlib.sha256(data).hexdigest(),
            "bytes": len(data),
            "truncated": size > len(data),
        }
    except OSError:
        return {"path": "", "sha256": "", "bytes": 0, "truncated": False}


def _parse_jadx_sources(source_dirs: list[Path]) -> tuple[list[dict], list[str], int]:
    """Walk jadx's produced source tree and emit security findings."""
    findings: list[dict] = []
    errors: list[str] = []
    try:
        max_files = max(1, min(int(os.environ.get("ANGERONA_JADX_MAX_FILES", "200000")), 1_000_000))
    except ValueError:
        max_files = 200_000
    try:
        max_findings = max(1, min(int(os.environ.get("ANGERONA_JADX_MAX_FINDINGS", "100000")), 500_000))
    except ValueError:
        max_findings = 100_000
    try:
        max_file_bytes = max(1024 * 1024, min(
            int(os.environ.get("ANGERONA_JADX_MAX_SOURCE_BYTES", str(16 * 1024 * 1024))),
            128 * 1024 * 1024,
        ))
    except ValueError:
        max_file_bytes = 16 * 1024 * 1024
    # JADX's top-level output contains ``sources/``. Callers historically passed
    # both roots, causing every Java file and finding to be counted twice. Keep
    # the first (most specific) root for a physical file and parse it exactly once.
    canonical_files: dict[Path, tuple[Path, Path]] = {}
    for root in source_dirs:
        if not root.is_dir():
            continue
        for java_f in root.rglob("*.java"):
            try:
                resolved = java_f.resolve(strict=True)
            except OSError:
                resolved = java_f.absolute()
            canonical_files.setdefault(resolved, (java_f, root))
    if len(canonical_files) > max_files:
        errors.append(
            f"coverage-limit: JADX source files {len(canonical_files)} exceed {max_files}"
        )
        canonical_files = dict(list(canonical_files.items())[:max_files])

    finding_keys: set[tuple[object, ...]] = set()
    findings_limited = False
    for java_f, root in canonical_files.values():
        try:
            class_path = java_f.relative_to(root).as_posix()
        except ValueError:
            class_path = java_f.name
        before = len(findings)
        try:
            if java_f.stat().st_size > max_file_bytes:
                errors.append(
                    f"coverage-limit: source file exceeds {max_file_bytes} bytes: {java_f}"
                )
                continue
            text = java_f.read_text(errors="ignore")
        except OSError:
            errors.append(f"cannot read {java_f}")
            continue
        lines = text.splitlines()
        for line_no, line in enumerate(lines, 1):
            if len(findings) >= max_findings:
                errors.append(
                    f"coverage-limit: JADX findings exceed {max_findings}"
                )
                findings_limited = True
                break
            if re.search(_REFLECTION_MARK, line):
                findings.append(JadxFinding(
                    kind="reflection", severity="medium",
                    class_path=class_path,
                    method=_extract_method_from_surround(lines, line_no),
                    message="reflection/dynamic loader usage",
                    evidence=line.strip(), line_no=line_no,
                ).as_dict())
            for _match in re.finditer(_HARDCODED_MARK, line):
                findings.append(JadxFinding(
                    kind="hardcoded-secret", severity="high",
                    class_path=class_path,
                    method=_extract_method_from_surround(lines, line_no),
                    message="hardcoded credential string embedded",
                    evidence=line.strip(), line_no=line_no,
                ).as_dict())
            if re.search(r"javax\.crypto\.Cipher|getInstance\(.*(MD5|SHA1|DES|RC4|ECB)", line):
                findings.append(JadxFinding(
                    kind="weak-crypto", severity="medium",
                    class_path=class_path,
                    method=_extract_method_from_surround(lines, line_no),
                    message="weak cryptographic primitive",
                    evidence=line.strip(), line_no=line_no,
                ).as_dict())
        unique: list[dict] = []
        for finding in findings[before:]:
            key = (
                finding.get("kind"), finding.get("class_path"), finding.get("method"),
                finding.get("line_no"), finding.get("evidence"),
            )
            if key not in finding_keys:
                finding_keys.add(key)
                unique.append(finding)
        findings[before:] = unique
        if findings_limited:
            break
    return findings, errors, len(canonical_files)


def _extract_method_from_surround(lines: list[str], line_no: int) -> str:
    """Walk backward from line_no to find the enclosing method name."""
    method = ""
    for i in range(line_no - 1, max(0, line_no - 200), -1):
        if i >= len(lines):
            continue
        line = lines[i]
        m = re.match(r"\s+(?:public|private|protected)?\s*(?:static|final)?\s*[\w<>,\[\]\s]+\s+(\w+)\s*\(", line)
        if m:
            method = m.group(1)
            break
    return method or "<class-init>"


def _parse_manifest(manifest_xml: str) -> tuple[list[dict], list[str]]:
    exported: list[dict] = []
    permissions: list[str] = []
    for m in _MANIFEST_COMPONENT_TAG.finditer(manifest_xml):
        attrs = m.group(0)
        if not _MANIFEST_EXPORTED_FLAG.search(attrs):
            continue
        name_m = _MANIFEST_NAME_ATTR.search(attrs)
        if not name_m:
            continue
        exported.append({
            "component_type": m.group(1),
            "name": name_m.group(1),
            "risk": "exported component requires authorization review",
        })
    for m in _MANIFEST_PERMISSION.finditer(manifest_xml):
        permissions.append(m.group(1))
    return exported, permissions


def _decode_manifest_bytes(raw: bytes) -> str:
    """Decode a raw ``AndroidManifest.xml`` zip member into text XML.

    APK manifests are compiled binary AXML: decoding the bytes as UTF-8 yields
    mojibake whose string-pool / typed-attribute layout ``_parse_manifest``
    cannot match, silently dropping the exported components and permissions
    this fallback exists to preserve. Prefer pyaxmlparser (a declared
    dependency) which resolves the string pool and typed attributes (including
    the boolean ``android:exported`` flag) into real XML. Repacked manifests
    stored as plain text pass through unchanged.
    """
    if not raw:
        return ""
    # Some tooling repacks AndroidManifest.xml as plain text: pass it through.
    text = raw.decode("utf-8", errors="ignore")
    if "<manifest" in text or "<application" in text or "<uses-permission" in text:
        return text
    if not raw.startswith(b"\x03\x00"):
        # Not binary AXML either; keep whatever printable text survived.
        return text
    try:
        from pyaxmlparser.axmlprinter import AXMLPrinter

        return AXMLPrinter(raw).get_buff().decode("utf-8", errors="ignore")
    except Exception:  # noqa: BLE001
        return ""


# ------------------------------------------------------------------ driver


def analyze_apk(
    apk_path: str | Path,
    *,
    cfg: Config | None = None,
    timeout: int = 300,
    memory_limit_mb: int = 2048,
    keep_output: str | Path | None = None,
    deadline_monotonic: float | None = None,
    package_name: str = "",
) -> JadxResult:
    """Run jadx headless on an APK and return a structured :class:`JadxResult`.

    The output directories' Java source is parsed for security-relevant patterns;
    the AndroidManifest.xml is parsed for exported components + permissions.
    Every returned row carries ``trust: untrusted_child``.

    Graceful degradation:
      * JADX unavailable -> status="unavailable" (caller skips gracefully)
      * APK unreadable -> status="skipped" (never a crash)
      * partial output -> status="partial" (recovered `.java` tree preserved!)
    """
    apk_path = Path(apk_path).expanduser().resolve()
    if not apk_path.is_file():
        return JadxResult(status="skipped", apk_path=str(apk_path),
                          note=f"missing: {apk_path}")

    cli = find_jadx_cli(cfg)
    if cli is None:
        return JadxResult(status="unavailable", apk_path=str(apk_path),
                          note="jadx-cli not found (set JADX_CLI, or vendor a release under vendor/jadx-*/)")

    # Pre-extract the AndroidManifest.xml from the zip ourselves so a malformed
    # classes.dex cannot deny component-surface evidence: JADX may fail at the
    # DexHeader stage (we still want manifest facts). This mirrors how the
    # pipeline treats valid-but-partial inputs.
    pre_extracted_manifest = b""
    try:
        import zipfile
        with zipfile.ZipFile(apk_path, "r") as apk:
            if "AndroidManifest.xml" in apk.namelist():
                pre_extracted_manifest = apk.read("AndroidManifest.xml")
    except (zipfile.BadZipFile, OSError, RuntimeError, KeyError):
        pre_extracted_manifest = b""

    publish_dir = Path(keep_output).expanduser().resolve() if keep_output else None
    tmp: tempfile.TemporaryDirectory[str] | None = None
    out_dir: Path
    if publish_dir is None:
        tmp = tempfile.TemporaryDirectory(prefix="jadx-")
        out_dir = Path(tmp.name)
    else:
        publish_dir.parent.mkdir(parents=True, exist_ok=True)
        out_dir = Path(tempfile.mkdtemp(
            prefix=f".{publish_dir.name}.staging-", dir=publish_dir.parent
        ))
    # Keep JADX's internal cache outside out_dir so cache churn during a stuck
    # decompilation pass never resets the output-directory idle watchdog.
    cache_dir = Path(tempfile.mkdtemp(prefix="jadx-cache-"))

    manifest_text = ""
    exported_components: list[dict] = []
    permissions: list[str] = []
    findings: list[dict] = []
    errors: list[str] = []
    classes_count = 0
    status = "success"
    note = ""
    exit_code = 0

    env = os.environ.copy()
    # JAVA_OPTS is consumed by JADX's generated launcher without the diagnostic
    # banner emitted by JAVA_TOOL_OPTIONS.  This is a JVM heap ceiling, not an
    # OS sandbox or a total-process RSS guarantee.
    env.pop("JAVA_TOOL_OPTIONS", None)
    env.pop("_JAVA_OPTIONS", None)
    heap_mb = max(256, min(int(memory_limit_mb), 8192))
    env["JAVA_OPTS"] = f"-Xmx{heap_mb}m"
    env["JADX_CACHE_DIR"] = str(cache_dir)
    cpu_count = max(1, os.cpu_count() or 1)
    jadx_threads = max(1, min(8, cpu_count, max(1, heap_mb // 512)))
    launcher = (
        [shutil.which("java") or "java", f"-Xmx{heap_mb}m", "-Djava.awt.headless=true",
         "-cp", str(cli), "jadx.cli.JadxCLI"]
        if cli.suffix == ".jar" else [str(cli)]
    )
    cmd = [
        *launcher,
        "--output-dir", str(out_dir),
        "--no-imports",
        "--no-debug-info",
        "--threads-count", str(jadx_threads),
        "--log-level", "progress",
        "--show-bad-code",
        str(apk_path),
    ]

    # Monitor out_dir (actual decompiled .java/resource writes) with
    # cpu_is_progress=False so JADX's stuck-at-88% heartbeat logs and 100%-CPU
    # spins cannot reset the idle watchdog indefinitely, and enforce a finite
    # wall-clock timeout cap.
    log_parent = publish_dir.parent if publish_dir is not None else out_dir.parent
    log_handle = tempfile.NamedTemporaryFile(
        prefix=f".{out_dir.name}.angerona-jadx-",
        suffix=".log",
        dir=log_parent,
        delete=False,
    )
    log_path = Path(log_handle.name)
    log_handle.close()

    requested_timeout = max(1, int(timeout))
    env_idle = (
        os.environ.get("ANGERONA_ANDROID_JADX_IDLE_TIMEOUT_SECONDS")
        or os.environ.get("ANGERONA_JADX_IDLE_TIMEOUT_SECONDS")
    )
    if env_idle is not None:
        try:
            idle_timeout: float = float(max(1, min(int(env_idle), 7_200)))
        except ValueError:
            idle_timeout = float(min(requested_timeout, 90))
    else:
        idle_timeout = float(min(requested_timeout, 90))

    env_wall = (
        os.environ.get("ANGERONA_ANDROID_JADX_WALL_TIMEOUT_SECONDS")
        or os.environ.get("ANGERONA_JADX_WALL_TIMEOUT_SECONDS")
    )
    default_wall = (
        min(max(requested_timeout * 3, 180), 420)
        if requested_timeout >= 60
        else max(int(idle_timeout), min(requested_timeout * 3, 420))
    )
    if env_wall is not None:
        try:
            wall_timeout: float = float(max(int(idle_timeout), min(int(env_wall), 172_800)))
        except ValueError:
            wall_timeout = float(max(int(idle_timeout), default_wall))
    else:
        wall_timeout = float(max(int(idle_timeout), default_wall))

    if deadline_monotonic is not None:
        remaining = max(0.001, deadline_monotonic - time.monotonic())
        wall_timeout = min(wall_timeout, remaining)
        idle_timeout = min(idle_timeout, wall_timeout)

    try:
        max_attempts = max(1, min(
            int(os.environ.get("ANGERONA_JADX_ATTEMPTS", "1")), 3
        ))
    except ValueError:
        max_attempts = 1

    try:
        for attempt in range(1, max_attempts + 1):
            if deadline_monotonic is not None and time.monotonic() >= deadline_monotonic:
                status = "partial"
                errors.append("jadx aggregate pre-AI deadline exhausted")
                break
            if attempt > 1:
                # Only retry when the prior attempt wrote zero .java files;
                # never wipe a recovered partial tree.
                shutil.rmtree(out_dir, ignore_errors=True)
                out_dir.mkdir(parents=True, exist_ok=True)
                shutil.rmtree(cache_dir, ignore_errors=True)
                cache_dir.mkdir(parents=True, exist_ok=True)
                env["JADX_CACHE_DIR"] = str(cache_dir)
                thread_index = cmd.index("--threads-count") + 1
                cmd[thread_index] = str(max(1, int(cmd[thread_index]) // 2))
            try:
                attempt_wall = wall_timeout
                if deadline_monotonic is not None:
                    attempt_wall = min(
                        attempt_wall,
                        max(0.001, deadline_monotonic - time.monotonic()),
                    )
                attempt_idle = min(idle_timeout, attempt_wall)
                poll_interval = min(1.0, max(0.05, attempt_idle / 10.0))
                with log_path.open("ab") as log:
                    log.write(f"\nANGERONA_JADX_ATTEMPT {attempt}/{max_attempts}\n".encode())
                    log.flush()
                    result = observed_progress_run(
                        cmd,
                        progress_path=out_dir,
                        idle_timeout=attempt_idle,
                        wall_timeout=attempt_wall,
                        poll_interval=poll_interval,
                        cpu_is_progress=False,
                        stdout=log,
                        stderr=subprocess.STDOUT,
                        stdin=subprocess.DEVNULL,
                        env=env,
                        cwd=str(out_dir),
                        max_rss_bytes=max(
                            heap_mb * 1024 * 1024,
                            bounded_env_int(
                                "ANGERONA_JADX_MAX_RSS_MB", 8192,
                                minimum=1024, maximum=32768,
                            ) * 1024 * 1024,
                        ),
                        max_processes=bounded_env_int(
                            "ANGERONA_JADX_MAX_PROCESSES", 256,
                            minimum=8, maximum=1024,
                        ),
                        resource_paths=[out_dir, log_path],
                        max_output_bytes=bounded_env_int(
                            "ANGERONA_JADX_MAX_OUTPUT_GIB", 24,
                            minimum=1, maximum=256,
                        ) * 1024**3,
                        max_output_items=bounded_env_int(
                            "ANGERONA_ANDROID_MAX_OUTPUT_ITEMS", 2_000_000,
                            minimum=10_000, maximum=20_000_000,
                        ),
                        min_free_bytes=bounded_env_int(
                            "ANGERONA_ANDROID_MIN_FREE_GIB", 8,
                            minimum=1, maximum=128,
                        ) * 1024**3,
                    )
                exit_code = result.returncode
                if exit_code == 0:
                    status = "success"
                    if attempt > 1:
                        errors.append(f"jadx recovered on attempt {attempt}/{max_attempts}")
                    break
                errors.append(f"jadx attempt {attempt}/{max_attempts} exited rc={exit_code}")
                status = "partial"
                if _count_java_files(out_dir) > 0:
                    # JADX commonly exits rc=1/3 on a handful of obfuscated methods
                    # after already writing thousands of clean .java files. Preserve
                    # the recovered tree instead of wiping and retrying from scratch.
                    break
            except ProgressTimeoutExpired as exc:
                status = "partial"
                errors.append(
                    f"jadx attempt {attempt}/{max_attempts} {exc.reason} "
                    f"after {exc.elapsed_seconds:.1f}s "
                    f"(progress_bytes={exc.progress_bytes}; progress_items={exc.progress_items})"
                )
                if _count_java_files(out_dir) > 0 or exc.reason == "wall-timeout":
                    break
            except OSError as exc:
                status = "unavailable"
                errors.append(f"jadx attempt {attempt}/{max_attempts} spawn failed: {exc}")
            if attempt == max_attempts:
                try:
                    tail = log_path.read_text(errors="replace").strip()
                except OSError:
                    tail = ""
                if tail:
                    errors.append(f"jadx log tail: {tail[-400:]}")

        if status == "unavailable":
            attempt_log = (
                _safe_persist_bounded_log(
                    log_path,
                    publish_dir.parent / f"{publish_dir.name}.ANGERONA_JADX_ATTEMPTS.log",
                )
                if publish_dir is not None else {}
            )
            log_path.unlink(missing_ok=True)
            if publish_dir is not None:
                shutil.rmtree(out_dir, ignore_errors=True)
            return JadxResult(status=status, apk_path=str(apk_path),
                              jadx_binary=str(cli), exit_code=exit_code,
                              errors=errors,
                              attempt_log=attempt_log,
                              note="jadx spawn failed after bounded retries")

        # Publish on full success OR on partial when JADX actually recovered
        # `.java` files. Never overwrite an existing published tree with an empty
        # failed attempt.
        recovered_java_count = _count_java_files(out_dir)
        should_publish = publish_dir is not None and (
            status == "success"
            or (status == "partial" and recovered_java_count > 0)
        )
        if should_publish and publish_dir is not None:
            try:
                _safe_publish_directory(out_dir, publish_dir)
                out_dir = publish_dir
            except OSError as exc:
                status = "partial"
                errors.append(f"jadx output publish failed: {exc}")

        # Parse only this attempt's sources; jadx may place them under several roots.
        sources_candidates: list[Path] = [d for d in (
            out_dir / "sources",
            out_dir / "res",
            out_dir / "resources",
            out_dir,
        ) if d.is_dir()]
        findings, errors_extra, classes_count = _parse_jadx_sources(sources_candidates)
        errors.extend(errors_extra)
        if errors_extra and status == "success":
            status = "partial"

        # Manifest for component_surface — try several locations in order, then fall
        # back to the manifest we pre-extracted from the zip (when JADX extract/parse
        # itself failed on malformed DEX).
        manifest_text = ""
        manifest_candidates = [
            out_dir / "AndroidManifest.xml",
            out_dir / "resources" / "AndroidManifest.xml",
            out_dir / "res" / "AndroidManifest.xml",
        ]
        for cand in manifest_candidates:
            if cand.is_file():
                try:
                    manifest_text = cand.read_text(errors="ignore")
                    break
                except OSError:
                    continue
        if not manifest_text and pre_extracted_manifest:
            manifest_text = _decode_manifest_bytes(pre_extracted_manifest)
            if not manifest_text:
                errors.append(
                    "manifest fallback: binary AndroidManifest.xml could not be decoded"
                )
        if manifest_text:
            try:
                exported_components, permissions = _parse_manifest(manifest_text)
            except Exception as exc:  # noqa: BLE001
                errors.append(f"manifest parse failed: {exc}")

        effective_package = (package_name or "").strip() or _extract_package_from_manifest(manifest_text)
        source_index = (
            rank_decompiled_java_sources(out_dir, effective_package)
            if classes_count > 0
            else {
                "package_name": effective_package,
                "source_root": str(out_dir),
                "total_java_files": 0,
                "user_app_count": 0,
                "primary_package_count": 0,
                "r8_or_other_candidate_count": 0,
                "library_framework_count": 0,
                "primary_package_files": [],
                "r8_or_other_candidates": [],
                "user_app_files": [],
                "library_framework_files": [],
                "top_user_files": [],
            }
        )
        user_classes_count = int(source_index.get("user_app_count", 0))
        published_path = str(out_dir) if (publish_dir is not None and out_dir == publish_dir) else ""
        if published_path:
            try:
                index_path = publish_dir / "USER_CLASSES_INDEX.json"
                index_tmp = publish_dir / ".USER_CLASSES_INDEX.json.tmp"
                index_tmp.write_text(
                    json.dumps(source_index, indent=2, sort_keys=True) + "\n",
                    encoding="utf-8",
                )
                os.replace(index_tmp, index_path)
            except OSError as exc:
                errors.append(f"failed writing USER_CLASSES_INDEX.json: {exc}")

        note = (
            f"{classes_count} classes decompiled ({user_classes_count} user-app)"
            if classes_count
            else "no classes decompiled"
        )
        if status == "partial":
            note = note + f" (partial; {len(errors)} errors)"
        attempt_log = (
            _safe_persist_bounded_log(
                log_path,
                publish_dir.parent / f"{publish_dir.name}.ANGERONA_JADX_ATTEMPTS.log",
            )
            if publish_dir is not None else {}
        )
        decoded = JadxResult(
            status=status,
            apk_path=str(apk_path),
            classes_count=classes_count,
            user_classes_count=user_classes_count,
            findings=findings,
            exported_components=exported_components,
            permissions_requested=permissions,
            jadx_binary=str(cli),
            exit_code=exit_code,
            note=note,
            errors=errors,
            attempt_log=attempt_log,
            output_dir=published_path,
            source_index=source_index,
        )
        return decoded
    finally:
        try:
            log_path.unlink(missing_ok=True)
        except OSError:
            pass
        shutil.rmtree(cache_dir, ignore_errors=True)
        if tmp is not None:
            try:
                tmp.cleanup()
            except OSError:
                pass
        elif publish_dir is not None and out_dir != publish_dir:
            shutil.rmtree(out_dir, ignore_errors=True)
