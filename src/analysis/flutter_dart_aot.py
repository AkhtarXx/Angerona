"""Pure-Python Flutter / Dart AOT snapshot inspector.

Flutter release APKs compile 100% of application Dart logic into an AOT
snapshot embedded inside ``lib/<abi>/libapp.so``, leaving only a tiny
``MainActivity`` Java stub in ``classes.dex``. Standard Java/JADX and C/Ghidra
passes miss Dart AOT completely.

This module provides fast, zero-dependency, fail-closed static inspection of
Flutter APKs and Dart AOT ``libapp.so`` binaries:
  * Detects Flutter APKs (``libapp.so``, ``libflutter.so``, ``flutter_assets``,
    ``flutterEmbedding``) and Dart AOT ELF symbols (``_kDartVmSnapshotData``,
    ``_kDartIsolateSnapshotData``, ``_kDartIsolateSnapshotInstructions``,
    ``_kDartVmSnapshotInstructions``, ``_kDartSnapshotBuildId``).
  * Parses the Dart AOT snapshot header (magic ``0xf5f5dcdc``, snapshot size,
    snapshot kind, 32-hex Dart snapshot version hash, and feature flags).
  * Extracts and partitions ``package:<pkg>/<path>.dart`` library URIs into
    user-owned app packages vs Flutter/Dart ecosystem packages.
  * Mines high-signal Dart object-pool strings, user symbol hints, URLs, and
    crypto/encoding alphabets while suppressing Flutter framework noise.
  * Reports ``blutter`` availability and an exact next-step command for full
    Dart AOT assembly/pseudocode lifting.

Trust: parsed from untrusted binary — ``TRUST_TAG = "untrusted_child"``.
"""

from __future__ import annotations

import re
import shutil
import struct
import zipfile
from pathlib import Path
from typing import Any

from src.analysis.native_elf import parse_elf

TRUST_TAG = "untrusted_child"

DART_SNAPSHOT_MAGIC = b"\xf5\xf5\xdc\xdc"

_DART_SNAPSHOT_KINDS: dict[int, str] = {
    0: "kFull",
    1: "kFullCore",
    2: "kFullJIT",
    3: "kFullAOT",
    4: "kModule",
    5: "kNone",
}

_ELF_ARCH_NAMES: dict[int, str] = {
    3: "x86",
    40: "arm",
    62: "x86_64",
    183: "arm64",
    243: "riscv64",
}

_DART_EXPORT_SYMBOLS: tuple[str, ...] = (
    "_kDartVmSnapshotData",
    "_kDartVmSnapshotInstructions",
    "_kDartIsolateSnapshotData",
    "_kDartIsolateSnapshotInstructions",
    "_kDartSnapshotBuildId",
)

_ABI_PREFERENCE: tuple[str, ...] = (
    "arm64-v8a",
    "x86_64",
    "armeabi-v7a",
    "x86",
)

_FRAMEWORK_DART_PACKAGES: frozenset[str] = frozenset({
    "flutter",
    "flutter_test",
    "flutter_web_plugins",
    "flutter_localizations",
    "flutter_driver",
    "sky_engine",
    "material_color_utilities",
    "vector_math",
    "characters",
    "collection",
    "typed_data",
    "meta",
    "async",
    "boolean_selector",
    "clock",
    "convert",
    "crypto",
    "cupertino_icons",
    "fake_async",
    "fixnum",
    "ffi",
    "http",
    "http_parser",
    "intl",
    "logging",
    "matcher",
    "path",
    "path_provider",
    "path_provider_android",
    "path_provider_foundation",
    "path_provider_linux",
    "path_provider_platform_interface",
    "path_provider_windows",
    "plugin_platform_interface",
    "protobuf",
    "provider",
    "shared_preferences",
    "shared_preferences_android",
    "shared_preferences_platform_interface",
    "source_span",
    "sqflite",
    "stack_trace",
    "stream_channel",
    "string_scanner",
    "term_glyph",
    "test_api",
    "url_launcher",
    "vm_service",
    "win32",
    "xdg_directories",
    "args",
    "dio",
    "firebase_core",
    "firebase_core_platform_interface",
    "google_fonts",
    "grpc",
    "permission_handler",
    "device_info_plus",
    "package_info_plus",
})

_PACKAGE_URI_RE = re.compile(rb"package:([A-Za-z_][A-Za-z0-9_]*)/([A-Za-z0-9_./-]+\.dart)")
_PRINTABLE_STR_RE = re.compile(rb"[ -~]{5,160}")
_URL_RE = re.compile(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,}")
_USER_SYMBOL_RE = re.compile(
    r"^[A-Za-z_][A-Za-z0-9_]{3,60}$"
)
_HIGH_SIGNAL_KEYWORDS = (
    "encrypt", "decrypt", "cipher", "secret", "token", "flag", "ctf",
    "auth", "hmac", "sha256", "aes", "rsa", "xor",
    "base62", "base64", "verify", "license", "unlock", "vault",
    "admin", "password", "passwd", "credential", "signature",
)
_BOUNDARY_KEYWORDS_RE = re.compile(
    r"(?:^|_|(?<=[a-z]))(?:Pin|Key|Hash|Check|Sign)(?:$|_|(?=[A-Z0-9]))"
)
_SYMBOL_NOISE_PREFIXES = (
    "UIKeyInput", "GtkKey", "RawKey", "KeyUp", "KeyDown", "LogicalKey",
    "PhysicalKey", "HardwareKey", "SpellCheck", "RootIsolate",
    "initLicenses", "decompressLicenses", "checkNotNegative",
)
_HASH_NUM_RE = re.compile(r"^hash\d+$")
_FRAMEWORK_NOISE_SUBSTRINGS = (
    "flutter/",
    "dart:",
    "package:flutter",
    "package:material",
    "package:vector_math",
    "package:characters",
    "package:collection",
    "RenderObject",
    "Semantics",
    "Cupertino",
    "MaterialLocalizations",
    "TextSelection",
    "ScrollPhysics",
    "AnimationController",
    "BoxConstraints",
    "EdgeInsets",
    "FocusNode",
    "MediaQuery",
    "Diagnostic",
    "WidgetInspector",
    "no-code_comments",
    "no-dwarf_stack_traces",
    "dedup_instructions",
    "http://www.w3.org/",
    "https://flutter.dev/",
    "https://api.flutter.dev/",
    "https://github.com/flutter/",
)

_MAX_LIBAPP_BYTES = 128 * 1024 * 1024


def _parse_snapshot_header(data: bytes, offset: int) -> dict[str, Any] | None:
    """Parse a Dart AOT snapshot header at ``offset``."""
    if offset < 0 or offset + 56 > len(data):
        return None
    if data[offset : offset + 4] != DART_SNAPSHOT_MAGIC:
        return None
    snap_size, snap_kind = struct.unpack_from("<QQ", data, offset + 4)
    raw_hash = data[offset + 20 : offset + 52]
    try:
        version_hash = raw_hash.decode("ascii")
    except UnicodeDecodeError:
        version_hash = ""
    if not re.fullmatch(r"[0-9a-fA-F]{32}", version_hash):
        version_hash = ""
    feat_end = data.find(b"\x00", offset + 52, min(offset + 512, len(data)))
    if feat_end < 0:
        feat_end = min(offset + 256, len(data))
    features_raw = data[offset + 52 : feat_end].decode("ascii", errors="ignore").strip()
    feature_flags = [tok for tok in features_raw.split() if tok]
    return {
        "offset": offset,
        "magic": "0xf5f5dcdc",
        "snapshot_size": snap_size,
        "snapshot_kind_id": snap_kind,
        "snapshot_kind": _DART_SNAPSHOT_KINDS.get(snap_kind, f"unknown({snap_kind})"),
        "version_hash": version_hash.lower(),
        "features": features_raw,
        "feature_flags": feature_flags,
    }


def _extract_package_uris(blob: bytes) -> dict[str, Any]:
    """Extract and partition Dart ``package:*`` URIs into user vs framework."""
    user_uris: set[str] = set()
    framework_uris: set[str] = set()
    user_packages: set[str] = set()
    framework_packages: set[str] = set()

    for m in _PACKAGE_URI_RE.finditer(blob):
        pkg = m.group(1).decode("ascii", errors="ignore")
        rel = m.group(2).decode("ascii", errors="ignore")
        uri = f"package:{pkg}/{rel}"
        if pkg in _FRAMEWORK_DART_PACKAGES or pkg.startswith(("flutter_", "firebase_", "google_")):
            framework_packages.add(pkg)
            framework_uris.add(uri)
        else:
            user_packages.add(pkg)
            user_uris.add(uri)

    return {
        "user_packages": sorted(user_packages),
        "user_package_uris": sorted(user_uris),
        "framework_packages": sorted(framework_packages),
        "framework_uri_count": len(framework_uris),
        "total_package_uris": len(user_uris) + len(framework_uris),
    }


def _extract_object_pool_hints(
    blob: bytes,
    user_packages: list[str],
    user_uris: list[str],
    *,
    max_symbols: int = 80,
    max_strings: int = 120,
) -> tuple[list[str], list[str], list[str]]:
    """Mine high-signal user identifiers, crypto/flag strings, and URLs from Dart AOT data."""
    # Derive user stem tokens from user package/file names (e.g. "fluffy", "token_gen").
    user_tokens: set[str] = {p.lower() for p in user_packages if len(p) >= 3}
    for uri in user_uris:
        stem = uri.rsplit("/", 1)[-1].removesuffix(".dart").lower()
        if len(stem) >= 4 and stem not in ("main", "home", "util", "utils", "helper", "model", "config"):
            user_tokens.add(stem)

    user_symbols: list[str] = []
    seen_symbols: set[str] = set()
    interesting: list[str] = []
    seen_interesting: set[str] = set()
    urls: list[str] = []
    seen_urls: set[str] = set()

    # Cap scan window to 8 MiB of isolate snapshot data so inspection stays < 0.2s.
    scan_blob = blob[: 8 * 1024 * 1024]

    for m in _PRINTABLE_STR_RE.finditer(scan_blob):
        raw = m.group(0)
        if b"package:" in raw or b"dart:" in raw:
            continue
        text = raw.decode("ascii", errors="ignore").strip()
        if len(text) < 5:
            continue
        if any(noise in text for noise in _FRAMEWORK_NOISE_SUBSTRINGS):
            continue
        # Skip Dart closure/private mangled names like _fooBar@12345678
        if "@" in text and re.search(r"@[0-9]{5,}", text):
            continue

        lower = text.lower()

        # 1. Non-framework HTTP/HTTPS endpoints
        if "http://" in lower or "https://" in lower:
            for url_match in _URL_RE.finditer(text):
                u = url_match.group(0)
                if not any(n in u for n in _FRAMEWORK_NOISE_SUBSTRINGS) and u not in seen_urls:
                    seen_urls.add(u)
                    urls.append(u)
                    if len(urls) >= 50:
                        break
            continue

        # 2. High-signal encoding/crypto alphabets (Base62/Base64/custom)
        if (
            ("0123456789" in text and "abcdef" in lower)
            or ("abcdefghijklmnopqrstuvwxyz" in lower and len(text) >= 26)
        ):
            if text not in seen_interesting and len(interesting) < max_strings:
                seen_interesting.add(text)
                interesting.append(text)
            continue

        # 3. CTF / flag / token prefix literals (e.g. "gctf25_", "FLAG{", "CTF{")
        if (
            re.search(r"(?:ctf|flag|secret|token)[A-Za-z0-9_]*[{_:-]", lower)
            or (text.endswith("_") and 5 <= len(text) <= 24 and re.fullmatch(r"[A-Za-z0-9_]+", text))
        ):
            if text not in seen_interesting and len(interesting) < max_strings:
                seen_interesting.add(text)
                interesting.append(text)
            continue

        # 4. User-relevant symbol / class / method hints
        if _USER_SYMBOL_RE.fullmatch(text):
            if text.startswith("_"):
                continue
            if text.startswith(_SYMBOL_NOISE_PREFIXES) or _HASH_NUM_RE.match(text):
                continue
            has_keyword = any(kw in lower for kw in _HIGH_SIGNAL_KEYWORDS) or bool(
                _BOUNDARY_KEYWORDS_RE.search(text)
            )
            has_user_tok = any(tok in lower for tok in user_tokens)
            # Exclude noisy generic framework camelCase symbols unless tied to user tokens or crypto
            if (has_keyword or has_user_tok) and text not in seen_symbols:
                # Filter out super-common Dart/Flutter UI words
                if not any(
                    fw in text
                    for fw in (
                        "Widget", "Render", "Paint", "Canvas", "Layout",
                        "Theme", "Color", "Font", "Icon", "Text", "Button",
                        "Scroll", "Gesture", "Pointer", "Keyboard", "KeyEvent",
                        "Shortcut", "Focus", "Ticker", "Curve", "Tween",
                        "Animation", "Semantics", "Selection", "Overlay",
                    )
                ):
                    seen_symbols.add(text)
                    user_symbols.append(text)
            continue

        # 5. Interesting short user-facing strings referencing app tokens/crypto/flags
        if (
            len(text) <= 100
            and text.count(" ") <= 8
            and (
                any(tok in lower for tok in user_tokens)
                or any(
                    kw in lower
                    for kw in (
                        "flag", "secret", "encrypt", "decrypt", "token", "pin ",
                        "invalid pin", "wrong pin", "master key", "passphrase",
                    )
                )
            )
            and text not in seen_interesting
            and len(interesting) < max_strings
        ):
            seen_interesting.add(text)
            interesting.append(text)

    def _sym_priority(sym: str) -> tuple[int, int, str]:
        low = sym.lower()
        tier0 = 0 if any(tok in low for tok in user_tokens) else 1
        tier1 = 0 if any(
            kw in low for kw in ("encrypt", "decrypt", "secret", "token", "flag", "base62", "cipher")
        ) else 1
        return (tier0, tier1, sym)

    user_symbols.sort(key=_sym_priority)
    return user_symbols[:max_symbols], interesting[:max_strings], urls[:50]


def _render_dart_aot_markdown(info: dict[str, Any]) -> str:
    """Render an analyst-friendly Markdown summary of a Dart AOT inspection."""
    lines: list[str] = ["# Flutter / Dart AOT Inspection Summary", ""]
    if not info.get("is_dart_aot"):
        lines.append(f"- **Status:** `{info.get('status', 'not_dart_aot')}`")
        if info.get("note"):
            lines.append(f"- **Note:** {info['note']}")
        return "\n".join(lines) + "\n"

    lines.append(f"- **Source:** `{info.get('source', '')}`")
    lines.append(f"- **Architecture:** `{info.get('arch', 'unknown')}` ({info.get('bits', 0)}-bit)")
    if info.get("snapshot_version_hash"):
        lines.append(f"- **Dart Snapshot Hash:** `{info['snapshot_version_hash']}`")
    if info.get("snapshot_kind"):
        lines.append(f"- **Snapshot Kind:** `{info['snapshot_kind']}`")
    if info.get("dart_build_id"):
        lines.append(f"- **Build ID:** `{info['dart_build_id']}`")
    if info.get("features"):
        lines.append(f"- **Snapshot Features:** `{info['features']}`")

    user_pkgs = info.get("user_packages", [])
    user_uris = info.get("user_package_uris", [])
    lines.append(
        f"- **Dart Packages:** {len(user_pkgs)} user package(s) ({len(user_uris)} `.dart` files), "
        f"{len(info.get('framework_packages', []))} framework package(s)"
    )
    lines.append("")

    if user_uris:
        lines.append("## User Application Dart Libraries")
        for uri in user_uris[:60]:
            lines.append(f"- `{uri}`")
        if len(user_uris) > 60:
            lines.append(f"- ... (+{len(user_uris) - 60} more)")
        lines.append("")

    sym_hints = info.get("user_symbol_hints", [])
    if sym_hints:
        lines.append("## High-Signal Dart Symbol / Class Hints")
        lines.append(", ".join(f"`{s}`" for s in sym_hints[:40]))
        lines.append("")

    pool_strings = info.get("interesting_strings", [])
    if pool_strings:
        lines.append("## High-Signal Object-Pool Strings")
        for s in pool_strings[:40]:
            lines.append(f"- `{s}`")
        lines.append("")

    urls = info.get("urls", [])
    if urls:
        lines.append("## Non-Framework Endpoints / URLs")
        for u in urls[:25]:
            lines.append(f"- `{u}`")
        lines.append("")

    lines.append("## Recommended Next Step (Full Dart AOT Lifting)")
    lines.append(f"- `blutter` installed on PATH: `{bool(info.get('blutter_available'))}`")
    lines.append(f"- Command: `{info.get('recommended_blutter_command', '')}`")
    return "\n".join(lines) + "\n"


def inspect_dart_aot_bytes(data: bytes, *, source: str = "libapp.so") -> dict[str, Any]:
    """Inspect a Flutter/Dart AOT ``libapp.so`` ELF buffer in pure Python."""
    elf = parse_elf(data)
    if elf is None:
        return {
            "status": "not_elf",
            "is_dart_aot": False,
            "source": source,
            "note": "input is not a valid ELF binary",
            "trust": TRUST_TAG,
        }

    sym_map: dict[str, dict[str, int]] = {}
    for sym in elf.symbols:
        if sym.name in _DART_EXPORT_SYMBOLS and not sym.imported:
            off = elf.vaddr_to_offset(sym.addr)
            sym_map[sym.name] = {
                "addr": sym.addr,
                "offset": off if off is not None else -1,
                "size": sym.size,
            }

    vm_header: dict[str, Any] | None = None
    isolate_header: dict[str, Any] | None = None
    if "_kDartVmSnapshotData" in sym_map and sym_map["_kDartVmSnapshotData"]["offset"] >= 0:
        vm_header = _parse_snapshot_header(data, sym_map["_kDartVmSnapshotData"]["offset"])
    if "_kDartIsolateSnapshotData" in sym_map and sym_map["_kDartIsolateSnapshotData"]["offset"] >= 0:
        isolate_header = _parse_snapshot_header(
            data, sym_map["_kDartIsolateSnapshotData"]["offset"]
        )

    # Fallback magic scan when dynamic symbols are stripped/absent.
    if not sym_map and vm_header is None and isolate_header is None:
        first_magic = data.find(DART_SNAPSHOT_MAGIC)
        if first_magic >= 0:
            candidate = _parse_snapshot_header(data, first_magic)
            if candidate and candidate.get("version_hash"):
                vm_header = candidate
                second_magic = data.find(DART_SNAPSHOT_MAGIC, first_magic + 64)
                if second_magic >= 0:
                    cand2 = _parse_snapshot_header(data, second_magic)
                    if cand2 and cand2.get("version_hash"):
                        isolate_header = cand2

    is_dart_aot = bool(
        {"_kDartVmSnapshotData", "_kDartIsolateSnapshotData", "_kDartIsolateSnapshotInstructions"}
        & set(sym_map)
        or (vm_header is not None and vm_header.get("version_hash"))
        or (isolate_header is not None and isolate_header.get("version_hash"))
    )

    if not is_dart_aot:
        return {
            "status": "not_dart_aot",
            "is_dart_aot": False,
            "source": source,
            "arch": _ELF_ARCH_NAMES.get(elf.machine, f"machine-{elf.machine}"),
            "bits": 64 if elf.is64 else 32,
            "snapshot_symbols": {},
            "note": "no Dart AOT snapshot symbols or header found",
            "trust": TRUST_TAG,
        }

    # Build ID
    build_id = ""
    if "_kDartSnapshotBuildId" in sym_map:
        boff = sym_map["_kDartSnapshotBuildId"]["offset"]
        bsz = sym_map["_kDartSnapshotBuildId"]["size"]
        if boff >= 0 and bsz > 0 and boff + bsz <= len(data):
            raw_bid = data[boff : boff + min(bsz, 64)]
            # Build ID may be ASCII hex or raw bytes
            try:
                bid_txt = raw_bid.rstrip(b"\x00").decode("ascii")
                build_id = bid_txt if re.fullmatch(r"[0-9a-fA-F]{8,64}", bid_txt) else raw_bid.hex()
            except UnicodeDecodeError:
                build_id = raw_bid.hex()

    # Slice the isolate snapshot data region for package URI + object pool mining.
    iso_info = sym_map.get("_kDartIsolateSnapshotData")
    if iso_info and iso_info["offset"] >= 0 and iso_info["size"] > 0:
        iso_start = iso_info["offset"]
        iso_end = min(len(data), iso_start + iso_info["size"])
        isolate_blob = data[iso_start:iso_end]
    elif isolate_header is not None:
        iso_start = isolate_header["offset"]
        iso_sz = isolate_header.get("snapshot_size") or (len(data) - iso_start)
        isolate_blob = data[iso_start : min(len(data), iso_start + max(iso_sz, 65536))]
    else:
        isolate_blob = data

    pkg_info = _extract_package_uris(isolate_blob)
    if not pkg_info["total_package_uris"] and isolate_blob is not data:
        pkg_info = _extract_package_uris(data)

    user_symbols, interesting_strings, urls = _extract_object_pool_hints(
        isolate_blob,
        pkg_info["user_packages"],
        pkg_info["user_package_uris"],
    )

    primary_hdr = isolate_header or vm_header or {}
    blutter_bin = shutil.which("blutter") or shutil.which("blutter.py")
    arch = _ELF_ARCH_NAMES.get(elf.machine, f"machine-{elf.machine}")

    result: dict[str, Any] = {
        "status": "detected",
        "is_dart_aot": True,
        "source": source,
        "arch": arch,
        "bits": 64 if elf.is64 else 32,
        "bytes": len(data),
        "snapshot_symbols": sym_map,
        "vm_snapshot_header": vm_header,
        "isolate_snapshot_header": isolate_header,
        "snapshot_version_hash": primary_hdr.get("version_hash", ""),
        "snapshot_kind": primary_hdr.get("snapshot_kind", ""),
        "features": primary_hdr.get("features", ""),
        "feature_flags": primary_hdr.get("feature_flags", []),
        "dart_build_id": build_id,
        "user_packages": pkg_info["user_packages"],
        "user_package_uris": pkg_info["user_package_uris"],
        "framework_packages": pkg_info["framework_packages"],
        "framework_uri_count": pkg_info["framework_uri_count"],
        "total_package_uris": pkg_info["total_package_uris"],
        "user_symbol_hints": user_symbols,
        "interesting_strings": interesting_strings,
        "urls": urls,
        "blutter_available": bool(blutter_bin),
        "blutter_binary": blutter_bin or "",
        "recommended_blutter_command": f"blutter {Path(source).parent} ./blutter_out",
        "trust": TRUST_TAG,
    }
    result["summary_markdown"] = _render_dart_aot_markdown(result)
    return result


def inspect_dart_aot_so(so_path: str | Path) -> dict[str, Any]:
    """Inspect a Flutter/Dart AOT ``libapp.so`` file on disk."""
    path = Path(so_path).expanduser().resolve()
    if not path.is_file():
        return {
            "status": "missing",
            "is_dart_aot": False,
            "source": str(path),
            "note": f"file not found: {path}",
            "trust": TRUST_TAG,
        }
    try:
        if path.stat().st_size > _MAX_LIBAPP_BYTES:
            return {
                "status": "too_large",
                "is_dart_aot": False,
                "source": str(path),
                "note": f"exceeds {_MAX_LIBAPP_BYTES // (1024 * 1024)} MiB inspection budget",
                "trust": TRUST_TAG,
            }
        data = path.read_bytes()
    except OSError as exc:
        return {
            "status": "error",
            "is_dart_aot": False,
            "source": str(path),
            "note": str(exc),
            "trust": TRUST_TAG,
        }
    return inspect_dart_aot_bytes(data, source=str(path))


def _abi_sort_key(member_name: str) -> tuple[int, str]:
    parts = member_name.split("/")
    abi = parts[1] if len(parts) >= 3 else ""
    try:
        rank = _ABI_PREFERENCE.index(abi)
    except ValueError:
        rank = len(_ABI_PREFERENCE)
    return (rank, member_name)


def inspect_flutter_apk(apk_path: str | Path) -> dict[str, Any]:
    """Detect and inspect a Flutter APK (Dart AOT ``libapp.so`` or JIT assets)."""
    apk = Path(apk_path).expanduser().resolve()
    if not apk.is_file():
        return {
            "status": "missing",
            "is_flutter": False,
            "mode": "none",
            "apk_path": str(apk),
            "note": f"APK not found: {apk}",
            "trust": TRUST_TAG,
        }
    try:
        zf = zipfile.ZipFile(apk, "r")
    except (zipfile.BadZipFile, OSError) as exc:
        return {
            "status": "error",
            "is_flutter": False,
            "mode": "none",
            "apk_path": str(apk),
            "note": f"unreadable APK: {exc}",
            "trust": TRUST_TAG,
        }

    with zf:
        names = zf.namelist()
        libapp_members = sorted(
            [n for n in names if n.startswith("lib/") and n.endswith("/libapp.so")],
            key=_abi_sort_key,
        )
        libflutter_members = sorted(
            [n for n in names if n.startswith("lib/") and n.endswith("/libflutter.so")],
            key=_abi_sort_key,
        )
        flutter_assets = [n for n in names if n.startswith("assets/flutter_assets/")]
        has_kernel_blob = any(
            n.endswith("flutter_assets/kernel_blob.bin") for n in flutter_assets
        )
        manifest_flutter_hint = False
        if "AndroidManifest.xml" in names:
            try:
                manifest_raw = zf.read("AndroidManifest.xml")
                manifest_flutter_hint = (
                    b"flutterEmbedding" in manifest_raw
                    or b"f\x00l\x00u\x00t\x00t\x00e\x00r\x00E\x00m\x00b\x00e\x00d\x00d\x00i\x00n\x00g" in manifest_raw
                    or b"io.flutter" in manifest_raw
                )
            except (OSError, RuntimeError, KeyError, zipfile.BadZipFile):
                pass

        is_flutter = bool(
            libapp_members or libflutter_members or flutter_assets or manifest_flutter_hint
        )
        if not is_flutter:
            return {
                "status": "not_flutter",
                "is_flutter": False,
                "mode": "none",
                "apk_path": str(apk),
                "abis": [],
                "primary_abi": "",
                "primary_libapp": "",
                "libflutter_present": False,
                "flutter_assets_count": 0,
                "dart_aot": {},
                "user_packages": [],
                "user_package_uris": [],
                "snapshot_version_hash": "",
                "summary_markdown": "",
                "trust": TRUST_TAG,
            }

        abis = sorted({
            n.split("/")[1]
            for n in (*libapp_members, *libflutter_members)
            if len(n.split("/")) >= 3
        })
        primary_libapp = libapp_members[0] if libapp_members else ""
        primary_abi = primary_libapp.split("/")[1] if primary_libapp else (abis[0] if abis else "")
        dart_aot: dict[str, Any] = {}
        if primary_libapp:
            info = zf.getinfo(primary_libapp)
            if info.file_size <= _MAX_LIBAPP_BYTES:
                with zf.open(info) as stream:
                    blob = stream.read(_MAX_LIBAPP_BYTES + 1)
                if len(blob) <= _MAX_LIBAPP_BYTES:
                    dart_aot = inspect_dart_aot_bytes(blob, source=primary_libapp)

    mode = (
        "aot"
        if dart_aot.get("is_dart_aot")
        else ("jit" if has_kernel_blob else "flutter-other")
    )
    blutter_cmd = (
        f"blutter <unpacked_apk>/lib/{primary_abi or 'arm64-v8a'} ./blutter_out"
        if mode == "aot"
        else ""
    )
    if dart_aot and blutter_cmd:
        dart_aot["recommended_blutter_command"] = blutter_cmd
        dart_aot["summary_markdown"] = _render_dart_aot_markdown(dart_aot)

    summary_md = dart_aot.get("summary_markdown", "")
    if not summary_md:
        summary_md = (
            f"# Flutter APK Summary\n\n"
            f"- **APK:** `{apk.name}`\n"
            f"- **Mode:** `{mode}`\n"
            f"- **ABIs:** `{', '.join(abis) or 'none'}`\n"
            f"- **Flutter Assets:** {len(flutter_assets)}\n"
        )

    return {
        "status": "detected",
        "is_flutter": True,
        "mode": mode,
        "apk_path": str(apk),
        "abis": abis,
        "primary_abi": primary_abi,
        "primary_libapp": primary_libapp,
        "libapp_members": libapp_members,
        "libflutter_members": libflutter_members,
        "libflutter_present": bool(libflutter_members),
        "flutter_assets_count": len(flutter_assets),
        "has_kernel_blob": has_kernel_blob,
        "manifest_flutter_hint": manifest_flutter_hint,
        "dart_aot": dart_aot,
        "snapshot_version_hash": dart_aot.get("snapshot_version_hash", ""),
        "snapshot_kind": dart_aot.get("snapshot_kind", ""),
        "features": dart_aot.get("features", ""),
        "user_packages": dart_aot.get("user_packages", []),
        "user_package_uris": dart_aot.get("user_package_uris", []),
        "user_symbol_hints": dart_aot.get("user_symbol_hints", []),
        "interesting_strings": dart_aot.get("interesting_strings", []),
        "urls": dart_aot.get("urls", []),
        "blutter_available": bool(dart_aot.get("blutter_available", False)),
        "recommended_blutter_command": blutter_cmd,
        "summary_markdown": summary_md,
        "trust": TRUST_TAG,
    }


def inspect_flutter_dart_aot(path: str | Path) -> dict[str, Any]:
    """Unified entry point: inspect either a Flutter APK or a Dart AOT ``libapp.so``."""
    target = Path(path).expanduser().resolve()
    if not target.is_file():
        return {
            "status": "missing",
            "is_flutter": False,
            "is_dart_aot": False,
            "source": str(target),
            "note": f"target not found: {target}",
            "trust": TRUST_TAG,
        }
    try:
        with target.open("rb") as fh:
            magic = fh.read(4)
    except OSError as exc:
        return {
            "status": "error",
            "is_flutter": False,
            "is_dart_aot": False,
            "source": str(target),
            "note": str(exc),
            "trust": TRUST_TAG,
        }
    if magic.startswith(b"PK\x03\x04") or target.suffix.lower() == ".apk":
        return inspect_flutter_apk(target)
    return inspect_dart_aot_so(target)
