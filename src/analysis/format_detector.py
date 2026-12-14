"""Universal format detector — the front door of Angerona's agnostic pipeline.

Resolves any byte sequence to a single immutable :class:`FormatProfile` — the
boundary type every downstream layer (router, lifter, agent loop) consumes.
No layer above reads raw bytes; every layer below works off FormatProfile.

Resolution order (per MASTER_PLAN §2.2):
  1. Magic signature lookup (strongest, confidence = signature's confidence)
  2. Polyglot multi-offset scan (returns *set* of interpretations)
  3. Format-specific structural probes (e.g. .pyc heuristic)
  4. Statistical sniff fallback (family-only, capped confidence)

The profile is NEVER silent: ``unresolved`` lists exactly which facts the detector
could not establish.
"""

from __future__ import annotations

import io
import re
import struct
import zipfile
from dataclasses import dataclass
from pathlib import Path

from .formats.detect import Identification, identify
from .formats.loader import load_signatures
from .formats.polyglot import is_valid_pe_clr, scan_polyglot
from .formats.sniff import FamilyProposal, sniff


_DOTNET_BUNDLE_SIG = bytes.fromhex(
    "8b1202b96a612038727b930214d7a03213f5b9e6efae3318ee3b2dce24b36aae"
)
_PYINSTALLER_COOKIE = b"MEI\x0c\x0b\x0a\x0b\x0e"
_IHEX_LINE_RE = re.compile(rb"^:([0-9A-Fa-f]{2})[0-9A-Fa-f]{8,}$")
_SREC_LINE_RE = re.compile(rb"^S[0-9]([0-9A-Fa-f]{2})[0-9A-Fa-f]{4,}$")


@dataclass(frozen=True)
class FormatProfile:
    """The one immutable boundary type the rest of the pipeline consumes."""

    family: str                # elf|pe|macho|apk|dex|jvm|cil|pyc|lua|wasm|beam|
                               # v8|zip|squashfs|uimage|fit|ihex|srec|...|blob
    variant: str               # "pe64", "android-apk", "pyinstaller-pe", "lua54", ...
    confidence: float          # 0..1; magic-hit=signature.confidence, sniff<=0.62
    polyglot: tuple[str, ...]  # alternative format ids (max 3), by polyrank
    container: bool            # needs L1 unwrap
    packed_family: str = ""    # e.g. "upx" | "themida" — filled by L1 packing_detect
    blob_facts: tuple = ()     # filled by L1 blob_fingerprint when family=="raw"
    primary_preference_rank: int = 50
    recommended_engine: str = ""
    recommended_processor: str | None = None
    evidence: tuple = ()       # tuple of evidence dicts
    unresolved: tuple[str, ...] = ()
    embedded_artifacts: tuple = ()  # verified embedded binary headers (offset/format/arch)

    def as_dict(self) -> dict:
        return {
            "family": self.family,
            "variant": self.variant,
            "confidence": round(self.confidence, 3),
            "polyglot": list(self.polyglot),
            "container": self.container,
            "packed_family": self.packed_family,
            "primary_preference_rank": self.primary_preference_rank,
            "recommended_engine": self.recommended_engine,
            "recommended_processor": self.recommended_processor,
            "evidence": list(self.evidence),
            "unresolved": list(self.unresolved),
            "embedded_artifacts": list(self.embedded_artifacts),
        }


_CONTAINER_FAMILIES = {
    "apk", "zip", "gzip", "squashfs", "ubifs", "uimage", "fit",
    "ole2", "wim", "iso9660", "android_sparse", "lz4", "bz2", "lzo",
    "pgp_armor",
}
_BYTECODE_PROCESSORS = {
    "dex": "dex", "jvm": "jvm", "cil": "cil", "pyc": "pyc",
    "wasm": "wasm", "beam": "beam",
    # Lua resolves per-version at detect-time (lua51/lua53/lua54).
    "lua": None,
}
_ENGINE_HINTS = {
    "elf": "ida|ghidra", "pe": "ida", "macho": "ida", "macho_fat": "ida",
    "apk": "android-audit",
    "dex": "processor:dex", "jvm": "processor:jvm", "cil": "processor:cil",
    "pyc": "processor:pyc", "lua": "processor:lua", "wasm": "processor:wasm",
    "beam": "processor:beam", "zip": "unpack-then-reroute",
}


def _route_hint(ident: Identification) -> tuple[str, str | None]:
    """Return (engine_hint, processor_key) for an identification."""
    family = ident.signature.family
    proc = _BYTECODE_PROCESSORS.get(family)
    if proc:
        return f"processor:{proc}", proc
    engine = _ENGINE_HINTS.get(family, "")
    return engine, None


# Lua bytecode carries its version at byte 4 of the file (0x51/0x52/0x53/0x54).
# The signature table only matches "\x1bLua" (4 bytes); the variant byte is
# resolved at detect time so we route to lua51 / lua53 / lua54 processors that
# actually exist in the registry (ProcessorRegistry keys lua51/lua53/lua54).
_LUA_VERSION_TAG = {0x51: "lua51", 0x52: "lua53", 0x53: "lua53", 0x54: "lua54"}


def _lua_processors(data: bytes) -> tuple[str, str | None]:
    if len(data) < 5 or data[:4] != b"\x1bLua":
        return ("processor:lua51", "lua51")      # generic fallback
    v = data[4]
    key = _LUA_VERSION_TAG.get(v)
    if key:
        return (f"processor:{key}", key)
    return ("processor:lua51", "lua51")


def _is_valid_ihex(data: bytes) -> bool:
    head = data[:512].splitlines()
    for line in head:
        s = line.strip()
        if not s:
            continue
        m = _IHEX_LINE_RE.match(s)
        if not m:
            return False
        byte_count = int(m.group(1), 16)
        return len(s) == 11 + 2 * byte_count
    return False


def _is_valid_srec(data: bytes) -> bool:
    head = data[:512].splitlines()
    for line in head:
        s = line.strip()
        if not s:
            continue
        m = _SREC_LINE_RE.match(s)
        if not m:
            return False
        byte_count = int(m.group(1), 16)
        return len(s) == 4 + 2 * byte_count
    return False


def _is_android_apk(data: bytes) -> bool:
    """Return True if ZIP payload contains AndroidManifest.xml + DEX/resources."""
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            names = set(zf.namelist())
    except (zipfile.BadZipFile, OSError, ValueError):
        return False
    if "AndroidManifest.xml" not in names:
        return False
    return (
        any(n.startswith("classes") and n.endswith(".dex") for n in names)
        or "resources.arsc" in names
    )


def _find_embedded_cab(data: bytes) -> dict | None:
    """Locate and structurally validate an embedded Microsoft CAB (MSCF) archive."""
    sig = b"MSCF\x00\x00\x00\x00"
    pos = 1
    n = len(data)
    limit = min(n, 64 * 1024 * 1024)
    while pos < limit:
        pos = data.find(sig, pos, limit)
        if pos < 0:
            return None
        if pos + 36 <= n:
            cb_cab, res2, coff_files, res3 = struct.unpack_from("<IIII", data, pos + 8)
            ver_min, ver_maj, c_folders, c_files = struct.unpack_from("<BBHH", data, pos + 24)
            if (
                res2 == 0
                and res3 == 0
                and ver_maj == 1
                and ver_min == 3
                and cb_cab >= 36
                and coff_files >= 36
                and c_folders >= 1
                and c_files >= 1
            ):
                return {
                    "format": "cab",
                    "offset": pos,
                    "offset_hex": hex(pos),
                    "size": cb_cab,
                    "files": c_files,
                    "arch": "",
                }
        pos += 4
    return None


def _validate_forward_hits(data: bytes, hits: list[Identification]) -> list[Identification]:
    """Filter out weak 1-byte / magic-collision false positives at offset 0."""
    valid: list[Identification] = []
    for hit in hits:
        fam = hit.signature.family
        if fam == "ihex" and not _is_valid_ihex(data):
            continue
        if fam == "srec" and not _is_valid_srec(data):
            continue
        if fam == "com" and len(data) > 65280:
            continue
        valid.append(hit)

    fams = {h.signature.family for h in valid}
    if "pe" in fams and "cil" in fams:
        # Defer PE vs CIL promotion to structured PE refinement below; keep PE entry.
        valid = [h for h in valid if h.signature.family != "cil"]
    if "macho_fat" in fams and "jvm" in fams and len(data) >= 8:
        nfat = int.from_bytes(data[4:8], "big")
        major = int.from_bytes(data[6:8], "big")
        if 1 <= nfat <= 20:
            valid = [h for h in valid if h.signature.family != "jvm"]
        elif 45 <= major <= 72:
            valid = [h for h in valid if h.signature.family != "macho_fat"]
    return valid


def detect(source: bytes | str | Path) -> FormatProfile:
    """Resolve ``source`` (bytes or path) into a FormatProfile.

    Never raises: missing file, malformed bytes, and unsupported formats all degrade
    to a blob-family profile with an honest ``unresolved`` list.
    """
    if isinstance(source, (str, Path)):
        try:
            data = Path(source).read_bytes()
        except OSError as exc:
            return FormatProfile(
                family="missing", variant="", confidence=0.0, polyglot=(),
                container=False, unresolved=(f"cannot read: {exc}",),
            )
    else:
        data = bytes(source)

    signatures = load_signatures()
    if not data:
        return FormatProfile(
            family="empty", variant="", confidence=0.0, polyglot=(),
            container=False, unresolved=("zero bytes",),
        )

    forward = _validate_forward_hits(data, identify(data, signatures))
    if not forward:
        # fallback: statistical family sniff, never label a specific format
        proposal = sniff(data)
        sniff_family = (
            "empty" if proposal.family == "empty"
            else proposal.family if proposal.family.startswith("blob-")
            else f"blob-{proposal.family}"
        )
        return FormatProfile(
            family=sniff_family,
            variant="",
            confidence=proposal.confidence,
            polyglot=(),
            container=False,
            evidence=(proposal.evidence,),
            unresolved=(f"no magic match; sniff family={proposal.family} "
                        f"(confidence={proposal.confidence})",),
        )

    primary = forward[0]
    family = primary.signature.family
    variant = primary.signature.variant
    if family == "lua":
        engine, processor = _lua_processors(data)
        if processor is not None:
            variant = processor
    else:
        engine, processor = _route_hint(primary)
    container = family in _CONTAINER_FAMILIES

    poly = scan_polyglot(data, signatures)
    embedded_artifacts: list[dict] = list(poly.embedded_artifacts)
    evidence_list: list[dict] = [
        {
            "signature": hit.signature.name,
            "puid": hit.signature.puid,
            "offset": hit.offset,
            "confidence": hit.confidence,
        }
        for hit in forward
    ]
    unresolved: list[str] = []

    # ---- Structural refinements ----
    if family == "zip" and _is_android_apk(data):
        family = "apk"
        variant = "android-apk"
        engine = "android-audit"
        processor = None
        container = True
        evidence_list.append({
            "kind": "structural",
            "subtype": "android-apk",
            "marker": "AndroidManifest.xml",
        })
    elif family in {"pe", "cil"}:
        if _PYINSTALLER_COOKIE in data[-262144:]:
            family = "pe"
            variant = "pyinstaller-pe"
            container = True
            engine = "pyinstaller-extract"
            processor = None
            evidence_list.append({
                "kind": "container",
                "subtype": "pyinstaller-pe",
                "marker": "MEI cookie",
            })
        elif _DOTNET_BUNDLE_SIG in data:
            family = "pe"
            variant = "dotnet-singlefile-pe"
            container = True
            engine = "dotnet-unpack"
            processor = None
            evidence_list.append({
                "kind": "container",
                "subtype": "dotnet-singlefile-pe",
                "marker": ".NET BundleHeader SHA-256 signature",
            })
        else:
            cab_meta = _find_embedded_cab(data)
            if cab_meta is not None:
                family = "pe"
                variant = "iexpress-cab-pe"
                container = True
                engine = "unpack-then-reroute"
                processor = None
                embedded_artifacts.append(cab_meta)
                evidence_list.append({
                    "kind": "container",
                    "subtype": "iexpress-cab-pe",
                    "offset": cab_meta["offset"],
                    "offset_hex": cab_meta["offset_hex"],
                })
            elif is_valid_pe_clr(data, 0):
                family = "cil"
                variant = "dotnet-pe"
                container = False
                engine = "processor:cil"
                processor = "cil"
                evidence_list.append({
                    "kind": "structural",
                    "subtype": "dotnet-pe",
                    "marker": "PE CLR header",
                })

    # Surface verified embedded binary artifacts (e.g. eBPF ELF at 0xcf00) cleanly in evidence
    for art in embedded_artifacts:
        evidence_list.append({
            "kind": "embedded",
            **art,
        })

    alts_list = [
        p.signature.family
        for p in poly.interpretations[1:]
        if p.signature.family != family and not (family == "pe" and p.signature.family == "cil")
    ]
    # Preserve order and deduplicate
    alts = tuple(dict.fromkeys(alts_list))

    if len(forward) == 1 and primary.confidence < 0.9:
        unresolved.append(
            f"single structural hit at confidence {primary.confidence}; "
            "ambiguous classification")

    return FormatProfile(
        family=family,
        variant=variant,
        confidence=primary.confidence,
        polyglot=alts,
        container=container,
        primary_preference_rank=primary.signature.polyrank,
        recommended_engine=engine if engine else "blob-lane",
        recommended_processor=processor,
        evidence=tuple(evidence_list),
        unresolved=tuple(unresolved),
        embedded_artifacts=tuple(embedded_artifacts),
    )


def detect_file(path: str | Path) -> FormatProfile:
    """Alias for :func:`detect` accepting a path lazily."""
    return detect(path)
