"""Native .so secrets hunter (Android SOTA priority 7).

Research basis (CWE-798 "Use of Hard-coded Credentials"; MobSF's native
strings pass; the "API keys in libfoo.so" incident pattern from the NowSecure
and Appthority disclosures): native libraries are the second-favorite place
to hide keys after BuildConfig, and strings(1)-style extraction plus a crypto
co-location hint (AES/EVP symbols nearby) is the deterministic way to rank
what a human should look at first.

String claims from an untrusted .so are tagged ``untrusted_child``; entropy
and crypto-hint are scoring signals, not proof of key usage.
"""

from __future__ import annotations

import math
import re
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

TRUST_TAG = "untrusted_child"

_SECRET_PATTERNS: tuple[tuple[re.Pattern, str], ...] = (
    (re.compile(rb"AKIA[0-9A-Z]{16}"), "aws-access-key"),
    (re.compile(rb"AIza[0-9A-Za-z_\-]{35}"), "google-api-key"),
    (re.compile(rb"sk_live_[0-9A-Za-z]{20,}"), "stripe-live-key"),
    (re.compile(rb"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "pem-private-key"),
    (re.compile(rb"(?i)(api[_-]?key|apikey|secret[_-]?key|access[_-]?token)"
                rb"[\x00-\x20]*[=:][\x00-\x20]*[A-Za-z0-9+/=_\-]{8,}"), "labeled-secret"),
    (re.compile(rb"(?i)bearer [A-Za-z0-9._\-]{20,}"), "bearer-token"),
    (re.compile(rb"[0-9a-fA-F]{64}"), "hex-64-secret"),
)

_CRYPTO_HINTS = (b"AES_set_encrypt_key", b"EVP_EncryptInit", b"RSA_public_encrypt",
                 b"mbedtls_aes", b"EVP_BytesToKey", b"DES_ecb_encrypt",
                 b"CCKeyDerivationPBKDF", b"pkcs5")
_STR_RE = re.compile(rb"[ -~]{6,}")
_DART_CLOSURE_RE = re.compile(rb"@[0-9]{5,}")
_THIRD_PARTY_ENGINE_NAMES = frozenset({
    "libflutter.so",
    "libskia.so",
    "libicudata.so",
    "libpdfium.so",
    "libcronet.so",
    "libmonochrome.so",
    "libwebviewchromium.so",
    "libhermes.so",
    "libjsc.so",
})
_MAX_INDICATOR_HITS_PER_LIB = 10
_MAX_DART_AOT_INDICATORS = 3


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts if c)


def _is_sequential_hex_table(raw: bytes) -> bool:
    """Reject ascending/descending or small-period lookup tables (e.g. 00010203...)."""
    if len(raw) < 16:
        return False
    diffs = {((raw[i + 1] - raw[i]) & 0xFF) for i in range(len(raw) - 1)}
    return len(diffs) <= 4


def _elf_symbol_string_ranges(data: bytes) -> list[tuple[int, int]]:
    """Return file-offset intervals for ELF symbol/section string tables."""
    if not data.startswith(b"\x7fELF"):
        return []
    try:
        from src.analysis.native_elf import parse_elf

        elf = parse_elf(data)
    except Exception:  # noqa: BLE001
        return []
    if elf is None:
        return []
    return [
        (sec.offset, sec.offset + sec.size)
        for sec in elf.sections
        if sec.size > 0 and sec.name in (".dynstr", ".strtab", ".shstrtab")
    ]


def _offset_in_ranges(offset: int, ranges: list[tuple[int, int]]) -> bool:
    for start, end in ranges:
        if start <= offset < end:
            return True
    return False


def _detect_runtime_noise_profile(data: bytes, source: str) -> tuple[bool, bool]:
    """Identify third-party engine binaries (Flutter/Skia/ICU) and Dart AOT snapshots."""
    leaf = Path(source).name.lower() if source else ""
    is_dart_aot = (
        b"_kDartVmSnapshotData" in data
        or b"_kDartIsolateSnapshotData" in data
        or b"_kDartIsolateSnapshotInstructions" in data
    )
    is_third_party_engine = leaf in _THIRD_PARTY_ENGINE_NAMES or (
        not is_dart_aot
        and b"FlutterEngine" in data
        and (b"Skia" in data or b"BoringSSL" in data or b"icudt" in data)
    )
    return is_third_party_engine, is_dart_aot


# Severity tiers (professional framing): a *named-pattern hit* (AKIA, AIza,
# labeled-secret, bearer, PEM) is ALARM — a specific attacker-usable shape.
# A *generic entropy* hit is just an INDICATOR — Rust release binaries contain
# hundreds of high-entropy symbol bytes with no attacker value; raising an
# alarm on each one drowns real findings.
_ALARM_KINDS = frozenset({
    "aws-access-key", "google-api-key", "stripe-live-key",
    "pem-private-key", "labeled-secret", "bearer-token",
})


@dataclass
class SecretHit:
    kind: str
    offset: int
    preview: str            # redacted preview, never the full secret
    crypto_hint: bool
    score: float
    severity: str = "alarm"     # "alarm" for named shapes, "indicator" for entropy
    trust: str = TRUST_TAG

    def as_dict(self) -> dict:
        return {
            "kind": self.kind,
            "offset": self.offset,
            "preview": self.preview,
            "crypto_hint": self.crypto_hint,
            "score": round(self.score, 3),
            "severity": self.severity,
            "trust": self.trust,
        }


@dataclass
class SecretScanResult:
    status: str
    hits: list[dict] = field(default_factory=list)
    members_scanned: int = 0
    note: str = ""
    trust: str = TRUST_TAG

    def as_dict(self) -> dict:
        return {
            "status": self.status,
            "hits": self.hits,
            "members_scanned": self.members_scanned,
            "note": self.note,
            "trust": self.trust,
            "policy": "previews redacted; crypto_hint is a ranking signal only",
        }


def _redact(token: bytes) -> str:
    s = token.decode("utf-8", errors="ignore")
    if len(s) <= 10:
        return s[:3] + "..."
    return s[:6] + "..." + s[-3:]


def scan_so_bytes(data: bytes, *, source: str = "buffer") -> list[SecretHit]:
    """Scan one native-library buffer for embedded secrets."""
    if not data:
        return []
    is_third_party_engine, is_dart_aot = _detect_runtime_noise_profile(data, source)
    crypto_hint = any(h in data for h in _CRYPTO_HINTS)
    sym_ranges = _elf_symbol_string_ranges(data)
    alarm_hits: list[SecretHit] = []
    indicator_hits: list[SecretHit] = []
    for pattern, kind in _SECRET_PATTERNS:
        if is_third_party_engine and kind not in _ALARM_KINDS:
            continue
        for m in pattern.finditer(data):
            if sym_ranges and kind not in _ALARM_KINDS and _offset_in_ranges(m.start(), sym_ranges):
                continue
            # Rust / protobuf / packed struct binaries contain tons of 64-char
            # "hex" strings that are actually little-endian length prefixes
            # (e.g. "4000...0") or sequential lookup tables ("00010203...").
            if kind == "hex-64-secret":
                raw = bytes.fromhex(m.group().decode("ascii", errors="ignore"))
                if _entropy(raw) < 3.5 or _is_sequential_hex_table(raw):
                    continue
            score = 0.7 + (0.2 if crypto_hint else 0.0)
            if kind in ("aws-access-key", "google-api-key", "stripe-live-key", "pem-private-key"):
                score += 0.1
            hit = SecretHit(
                kind=kind, offset=m.start(), preview=_redact(m.group()),
                crypto_hint=crypto_hint, score=min(1.0, score),
                severity="alarm" if kind in _ALARM_KINDS else "indicator",
            )
            if hit.severity == "alarm":
                alarm_hits.append(hit)
            else:
                indicator_hits.append(hit)

    # Third-party engine binaries (libflutter.so, Skia, ICU, BoringSSL,
    # Chromium) contain thousands of high-entropy C++ symbols, lookup tables,
    # and localization strings. Keep high-signal alarm patterns above and skip
    # generic high-entropy indicator noise on those engines.
    if not is_third_party_engine:
        # High-entropy printable runs of 40+ chars are candidate keys only when
        # they match no named pattern AND are not well-known not-secrets:
        # JNI exports (Java_com_*, Java_org_signal_libsignal_internal_Native_*),
        # Rust symbol mangling, Dart snapshot metadata/URIs, ELF section names,
        # and protobuf field descriptors.
        _NOT_SECRETS = (
            b"Java_",                       # JNI Java_* convention
            b"Dyld",                        # Mach-O loader hints
            b"_ZN",                         # Rust/C++ Itanium mangling start
            b"/vendor/", b"/system/",
            b"AndroidRuntime",              # runtime symbol
            b".text.", b".rodata.", b".data.rel.ro",
            b"GooglePlay", b"crashpad_",    # crash reporting helper libs
            b"package:", b"dart:", b".dart",
            b"no-code_comments", b"no-dwarf_stack_traces",
            b"dedup_instructions", b"null-safety",
            b"flutter/", b"Flutter", b"Skia", b"BoringSSL", b"icudt",
            b"http://schemas.", b"https://schemas.", b"http://www.w3.org/",
        )
        seen_offsets = {h.offset for h in alarm_hits} | {h.offset for h in indicator_hits}
        for m in _STR_RE.finditer(data):
            s = m.group()
            if len(s) < 40 or m.start() in seen_offsets:
                continue
            if sym_ranges and _offset_in_ranges(m.start(), sym_ranges):
                continue
            if any(ns in s for ns in _NOT_SECRETS):
                continue
            # Real secrets/keys do not contain 3+ spaces (error messages,
            # Dart snapshot feature flags, log prose).
            if s.count(b" ") >= 3:
                continue
            if is_dart_aot and (_DART_CLOSURE_RE.search(s) or b"/" in s or b"_" in s[:2]):
                continue
            ent = _entropy(s)
            if ent <= 4.2:
                continue
            # High hex-letter density at 40+ chars + moderate entropy = usually
            # a Rust symbol or generic identifier, not a user-supplied secret.
            hex_chars = sum(1 for c in s if chr(c) in "0123456789abcdefABCDEF")
            if hex_chars > len(s) * 0.7 and ent < 5.0:
                continue
            # CamelCased concatenated English words (Rust enum field dumps,
            # protobuf field lists, HTTP headers) are NOT secrets.  Real
            # secrets are mostly hex/base64/random with LOW fraction of
            # dictionary-shape letters.
            alpha_chars = sum(1 for c in s if 65 <= c <= 90 or 97 <= c <= 122)
            if alpha_chars > 0:
                transitions = sum(
                    1 for i in range(1, len(s))
                    if 97 <= s[i - 1] <= 122 and 65 <= s[i] <= 90
                )
                if alpha_chars / len(s) > 0.85 and transitions >= 2:
                    continue
                rust_marks = (b"D2_", b"G_y", b"i128", b"u128", b"::", b"dyn ")
                rust_score = sum(1 for m_ in rust_marks if m_ in s)
                if rust_score >= 2:
                    continue
            indicator_hits.append(SecretHit(
                kind="high-entropy-string", offset=m.start(),
                preview=_redact(s), crypto_hint=crypto_hint,
                score=0.4 + (0.2 if crypto_hint else 0.0),
                severity="indicator",
            ))
            seen_offsets.add(m.start())

    alarm_hits.sort(key=lambda h: h.score, reverse=True)
    indicator_hits.sort(key=lambda h: h.score, reverse=True)
    indicator_cap = _MAX_DART_AOT_INDICATORS if is_dart_aot else _MAX_INDICATOR_HITS_PER_LIB
    hits = alarm_hits + indicator_hits[:indicator_cap]
    hits.sort(key=lambda h: h.score, reverse=True)
    return hits


# zip-bomb guard: refuse to decompress lib members whose declared uncompressed
# size exceeds this cap, and never read more than cap + 1 bytes even if a
# malformed member lies about its size (ZipExtFile.read does not apply the
# extract-only _MAX_EXTRACT_SIZE).
_MAX_LIB_BYTES = 256 * 1024 * 1024


def scan_apk_native_libs(apk_path: str | Path) -> SecretScanResult:
    """Scan every ``lib/**.so`` member of an APK."""
    apk_path = Path(apk_path)
    if not apk_path.is_file():
        return SecretScanResult(status="skipped", note=f"missing: {apk_path}")
    try:
        zf = zipfile.ZipFile(apk_path)
    except (zipfile.BadZipFile, OSError) as exc:
        return SecretScanResult(status="error", note=f"not a zip/apk: {exc}")
    hits: list[SecretHit] = []
    scanned = 0
    with zf:
        for name in zf.namelist():
            if not (name.startswith("lib/") and name.endswith(".so")):
                continue
            info = zf.getinfo(name)
            if info.file_size > _MAX_LIB_BYTES:
                continue  # zip-bomb guard (declared decompressed size)
            try:
                with zf.open(info) as handle:
                    blob = handle.read(_MAX_LIB_BYTES + 1)
            except (OSError, RuntimeError, KeyError, zipfile.BadZipFile):
                continue
            if len(blob) > _MAX_LIB_BYTES:
                continue  # read-budget guard (declared size understated)
            scanned += 1
            for hit in scan_so_bytes(blob, source=name):
                row = hit.as_dict()
                row["member"] = name
                hits.append(row)
    return SecretScanResult(
        status="success" if scanned else "empty",
        hits=hits,
        members_scanned=scanned,
        note=f"{len(hits)} secret hit(s) in {scanned} native lib(s)",
    )
