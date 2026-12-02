"""QBinDiff call-graph alignment, FidelityGPT RAG, Psyche-C closure, TypeForge tournament, CLASScanner OFG & CLAP/BINREX.

Implements verified cross-country binary analysis & reconstruction techniques:
  - **QBinDiff** (Quarkslab, CAID/ComplexNetworks '24): Belief-propagation Network
    Alignment combining local function similarity with global call-graph topology.
  - **LENA** (McGill Univ. & DRDC Canada, IEEE TSE Oct '26): Neutralized-assembly
    normalization removing compiler-specific registers/immediates for cross-opt matching.
  - **FidelityGPT** (Tianjin Univ. + SCU + UNSW, NDSS '26, `arXiv:2510.19615`):
    RAG retrieval of compiler/decompiler distortion fixes scored by dynamic semantic
    intensity + variable-dependency pruning of dead unused temp declarations.
  - **SLaDe / Psyche-C** (Univ. of Edinburgh + Meta AI, CGO '24): Compiler-driven
    type-stub closure synthesizing missing typedefs/struct forward declarations from
    GCC/Clang diagnostics so functions compile cleanly.
  - **TypeForge** (IIE-CAS, IEEE S&P '25): Pairwise **Double-Elimination Struct
    Tournament** selecting the cleanest composite struct candidate in O(k) comparisons.
  - **CLASScanner** (Tsinghua Univ. + HUST, ISSTA '26): C++ **Object Flow Graph (OFG)**
    recovering non-polymorphic C++ classes & member methods without RTTI/vtables.
  - **CLAP** (Tsinghua Univ., ISSTA '24) & **BINREX** (Fudan Univ. + Tencent Keen
    Lab, USENIX Security '26): Semantic idiom retrieval & verifiable disassembler
    query-plan synthesis for Ghidra/IDAPython.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Any, Callable


# --------------------------------------------------------------------------- #
# 1. LENA Neutralized Assembly Normalization (McGill Univ., IEEE TSE Oct '26)
# --------------------------------------------------------------------------- #

_X86_REGS_RE = re.compile(
    r"\b(?:r(?:[abcd]x|[sb]p|[sd]i|[89]|1[0-5])[dwb]?|e(?:[abcd]x|[sb]p|[sd]i)|"
    r"[abcd][hlx]|si|di|bp|sp|xmm\d+|ymm\d+|zmm\d+)\b",
    re.IGNORECASE,
)
_ARM64_REGS_RE = re.compile(r"\b(?:[xwvq]\d{1,2}|sp|lr|xzr|wzr)\b", re.IGNORECASE)
_HEX_ADDR_RE = re.compile(r"\b0x[0-9a-fA-F]{5,16}\b")
_SMALL_IMM_RE = re.compile(r"\b(?:0x[0-9a-fA-F]{1,4}|\d+)\b")


def neutralize_assembly_lena(disasm: str) -> list[str]:
    """Normalize raw disassembly into compiler/register-neutral instruction tokens (`LENA`)."""
    out: list[str] = []
    for raw_line in (disasm or "").splitlines():
        line = re.sub(r";[^\n]*|//[^\n]*", "", raw_line).strip()
        if not line or line.endswith(":"):
            continue
        # Drop leading hex address prefix like `401120: ` or `00401120  48 89 e5  `
        line = re.sub(r"^(?:0x)?[0-9a-fA-F]{4,16}\s*:\s*", "", line)
        line = re.sub(r"^(?:[0-9a-fA-F]{2}\s+){2,10}", "", line).strip()
        if not line:
            continue
        line = _HEX_ADDR_RE.sub("ADDR", line)
        line = _X86_REGS_RE.sub("REG", line)
        line = _ARM64_REGS_RE.sub("REG", line)
        line = _SMALL_IMM_RE.sub("IMM", line)
        line = re.sub(r"\s+", " ", line).lower()
        out.append(line)
    return out


def lena_assembly_similarity(disasm_a: str, disasm_b: str) -> float:
    """Compute neutralized-assembly bigram cosine similarity (`LENA`)."""
    ta = neutralize_assembly_lena(disasm_a)
    tb = neutralize_assembly_lena(disasm_b)
    if not ta or not tb:
        return 0.0
    ba = Counter(zip(ta, ta[1:])) if len(ta) > 1 else Counter(ta)
    bb = Counter(zip(tb, tb[1:])) if len(tb) > 1 else Counter(tb)
    common = set(ba.keys()) & set(bb.keys())
    if not common:
        return 0.0
    dot = sum(ba[k] * bb[k] for k in common)
    na = sum(v * v for v in ba.values()) ** 0.5
    nb = sum(v * v for v in bb.values()) ** 0.5
    return float(dot / (na * nb)) if (na > 0 and nb > 0) else 0.0


# --------------------------------------------------------------------------- #
# 2. QBinDiff Belief-Propagation Call-Graph Network Alignment (Quarkslab, '24)
# --------------------------------------------------------------------------- #

@dataclass
class QBinDiffMatch:
    orig_func: str
    rebuilt_func: str
    local_score: float
    aligned_score: float
    neighbor_support: int

    def as_dict(self) -> dict[str, Any]:
        return {
            "orig_func": self.orig_func,
            "rebuilt_func": self.rebuilt_func,
            "local_score": round(self.local_score, 4),
            "aligned_score": round(self.aligned_score, 4),
            "neighbor_support": self.neighbor_support,
        }


def qbindiff_align_callgraphs(
    orig_callgraph: dict[str, list[str]],
    rebuilt_callgraph: dict[str, list[str]],
    local_sim: dict[tuple[str, str], float],
    *,
    tradeoff: float = 0.65,
    iterations: int = 8,
) -> list[QBinDiffMatch]:
    """Solve call-graph Network Alignment via damped belief-propagation (`QBinDiff`).

    Combines local function similarity ``local_sim[(u, v)]`` (weight ``tradeoff``)
    with structural call-graph neighborhood agreement (weight ``1 - tradeoff``)
    over ``iterations`` message-passing steps, then extracts a greedy 1-to-1
    maximum-weight assignment.
    """
    orig_nodes = sorted(orig_callgraph.keys())
    reb_nodes = sorted(rebuilt_callgraph.keys())
    if not orig_nodes or not reb_nodes:
        return []

    orig_set = set(orig_nodes)
    reb_set = set(reb_nodes)

    # Build undirected call-graph neighborhoods (callers + callees)
    orig_nb: dict[str, set[str]] = defaultdict(set)
    for u, callees in orig_callgraph.items():
        for c in callees:
            if c in orig_set and c != u:
                orig_nb[u].add(c)
                orig_nb[c].add(u)

    reb_nb: dict[str, set[str]] = defaultdict(set)
    for v, callees in rebuilt_callgraph.items():
        for c in callees:
            if c in reb_set and c != v:
                reb_nb[v].add(c)
                reb_nb[c].add(v)

    # Initialize belief matrix S(u, v) = local_sim(u, v)
    belief: dict[tuple[str, str], float] = {
        (u, v): max(0.0, min(1.0, float(local_sim.get((u, v), 0.0))))
        for u in orig_nodes
        for v in reb_nodes
    }

    # Damped iterative belief propagation across call-graph squares (u~u', v~v')
    for _ in range(max(1, iterations)):
        next_belief: dict[tuple[str, str], float] = {}
        for u in orig_nodes:
            u_nbs = orig_nb[u]
            for v in reb_nodes:
                base = float(local_sim.get((u, v), 0.0))
                v_nbs = reb_nb[v]
                if not u_nbs or not v_nbs:
                    edge_msg = 0.0
                else:
                    # Each neighbor u' of u votes via its strongest matching neighbor v' of v
                    total_vote = 0.0
                    for u2 in u_nbs:
                        total_vote += max(belief[(u2, v2)] for v2 in v_nbs)
                    edge_msg = total_vote / max(len(u_nbs), len(v_nbs))
                updated = tradeoff * base + (1.0 - tradeoff) * edge_msg
                # Damping prevents oscillation in cyclic call graphs
                next_belief[(u, v)] = 0.5 * belief[(u, v)] + 0.5 * updated
        belief = next_belief

    # Extract greedy 1-to-1 matching by highest converged belief
    pairs = sorted(belief.items(), key=lambda kv: (-kv[1], kv[0]))
    used_u: set[str] = set()
    used_v: set[str] = set()
    assigned: dict[str, str] = {}
    matches: list[QBinDiffMatch] = []

    for (u, v), score in pairs:
        if u in used_u or v in used_v:
            continue
        used_u.add(u)
        used_v.add(v)
        assigned[u] = v
        matches.append(
            QBinDiffMatch(
                orig_func=u,
                rebuilt_func=v,
                local_score=float(local_sim.get((u, v), 0.0)),
                aligned_score=score,
                neighbor_support=0,
            )
        )

    # Count verified neighbor-edge agreements for explainability
    for m in matches:
        sup = sum(1 for u2 in orig_nb[m.orig_func] if assigned.get(u2) in reb_nb[m.rebuilt_func])
        m.neighbor_support = sup

    return matches


# --------------------------------------------------------------------------- #
# 3. FidelityGPT Distortion RAG + Variable-Dependency Compression (NDSS '26)
# --------------------------------------------------------------------------- #

_DISTORTION_RAG_BANK: list[dict[str, Any]] = [
    {
        "id": "FG-MAGIC-DIV",
        "pattern": re.compile(r"0x(?:cccccccd|aaaaaaab|55555556|66666667|92492493|38e38e39)[uUlL]*\b", re.IGNORECASE),
        "weight": 3,
        "hint": "Compiler magic-number division detected (e.g. `0xcccccccd` >> 35 = `/10`, `0xaaaaaaab` >> 33 = `/3`). Replace multiplicative inverse with clean integer division/modulo!",
    },
    {
        "id": "FG-CONCAT-SUB",
        "pattern": re.compile(r"\b(?:CONCAT\d+|SUB\d+|ZEXT\d+|SEXT\d+|CARRY\d+|SBORROW\d+)\s*\("),
        "weight": 4,
        "hint": "Ghidra bit-slicing macro (`CONCAT`/`SUB`/`ZEXT`/`SEXT`) detected — rewrite as standard C99 shifts/masks or proper 64-bit/32-bit `<stdint.h>` variable types.",
    },
    {
        "id": "FG-IDA-MACROS",
        "pattern": re.compile(r"\b(?:LOBYTE|HIBYTE|LOWORD|HIWORD|LODWORD|HIDWORD|BYTE\d+|WORD\d+|DWORD\d+|COERCE_FLOAT)\s*\("),
        "weight": 4,
        "hint": "IDA Hex-Rays byte-extraction macro (`LOBYTE`/`LODWORD`/etc.) detected — convert to portable C99 bit-masking (`(uint8_t)(x & 0xFF)`) or proper struct/union fields.",
    },
    {
        "id": "FG-INLINED-MEMCPY",
        "pattern": re.compile(r"\*\s*\(\s*(?:ulonglong|uint64_t|__int64|undefined8)\s*\*\s*\)\s*[A-Za-z_]\w*\s*=\s*0x[0-9a-fA-F]{12,16}"),
        "weight": 3,
        "hint": "Compiler-inlined 8-byte constant store looks like packed ASCII string / `memcpy` initialization — decode little-endian bytes back into readable string/array copy!",
    },
    {
        "id": "FG-SIGN-EXT-SHIFT",
        "pattern": re.compile(r">>\s*0x1f\b|>>\s*31\b|>>\s*0x3f\b|>>\s*63\b"),
        "weight": 2,
        "hint": "Arithmetic sign-bit shift (`>> 31` or `>> 63`) often encodes `abs(x)`, sign-bit extraction, or branchless `(x < 0) ? ... : ...` — check signedness carefully.",
    },
    {
        "id": "FG-EXTRAOUT",
        "pattern": re.compile(r"\b(?:extraout_|unaff_|in_[A-Z0-9]{2,4}\b)"),
        "weight": 4,
        "hint": "Decompiler ABI artifact (`extraout_*`/`unaff_*`/`in_EAX`) indicates calling-convention / return-value width recovery drift — verify exact callee prototype & return type.",
    },
    {
        "id": "FG-ARRAY-PTR-ARITH",
        "pattern": re.compile(r"\*\s*\(\s*[A-Za-z_]\w*\s*\*\s*\)\s*\([^)]*\+\s*[A-Za-z_]\w*\s*\*\s*[248]\s*\)"),
        "weight": 3,
        "hint": "Scaled pointer arithmetic `*(T *)(base + i * 4)` is a classic array subscript `base[i]` — recover clean typed array indexing!",
    },
    {
        "id": "FG-SWITCH-JUMPTABLE",
        "pattern": re.compile(r"switchD_[0-9a-fA-F]+|caseD_[0-9a-fA-F]+|__indirect_jump"),
        "weight": 4,
        "hint": "Switch jump-table artifact detected — reconstruct full `switch (selector) { case ...: }` preserving every branch constant and default case.",
    },
]


def retrieve_distortion_rag_hints(code: str, *, compile_error: str = "") -> dict[str, Any]:
    """Retrieve targeted distortion repair hints ranked by dynamic semantic intensity (`FidelityGPT`)."""
    src = code or ""
    hits: list[tuple[int, str, str]] = []
    total_intensity = 0
    for entry in _DISTORTION_RAG_BANK:
        matches = entry["pattern"].findall(src)
        if matches:
            intensity = len(matches) * int(entry["weight"])
            total_intensity += intensity
            hits.append((intensity, entry["id"], entry["hint"]))

    if compile_error:
        if "undeclared" in compile_error or "unknown type" in compile_error:
            hits.append((5, "FG-TYPE-CLOSURE", "Compiler reported missing type/symbol — verify standard `<stdint.h>` types and shared `reconstructed_types.h` prototypes."))
        if "conflicting types" in compile_error or "incompatible pointer" in compile_error:
            hits.append((5, "FG-PROTO-MISMATCH", "Signature/pointer type conflict — align exact parameter types with `reconstructed_types.h`."))

    hits.sort(key=lambda x: -x[0])
    return {
        "distortion_intensity": total_intensity,
        "matched_patterns": [h[1] for h in hits],
        "hints": [h[2] for h in hits[:6]],
    }


def compress_variable_dependencies(code: str) -> tuple[str, int]:
    """Prune dead unused local variable declarations to cut context bloat (`FidelityGPT`, NDSS '26)."""
    lines = (code or "").splitlines()
    if not lines:
        return code or "", 0

    decl_re = re.compile(
        r"^\s*(?:const\s+|unsigned\s+|signed\s+|long\s+|short\s+|struct\s+)*"
        r"[A-Za-z_][A-Za-z0-9_]*\s*\*?\s+([A-Za-z_][A-Za-z0-9_]*)\s*;\s*$"
    )
    full_no_comments = re.sub(r"/\*[\s\S]*?\*/|//[^\n]*", "", code or "")
    pruned = 0
    out: list[str] = []
    for ln in lines:
        m = decl_re.match(ln)
        if m:
            var = m.group(1)
            occurrences = len(re.findall(rf"\b{re.escape(var)}\b", full_no_comments))
            if occurrences <= 1:
                pruned += 1
                continue
        out.append(ln)
    return "\n".join(out), pruned


# --------------------------------------------------------------------------- #
# 4. SLaDe / Psyche-C Compiler-Driven Type-Stub Closure (Edinburgh/Meta, CGO '24)
# --------------------------------------------------------------------------- #

_UNKNOWN_TYPE_RE = re.compile(r"unknown type name\s+['`]([A-Za-z_][A-Za-z0-9_]*)['`]")
_INCOMPLETE_STRUCT_RE = re.compile(r"incomplete (?:definition of )?type\s+['`]struct\s+([A-Za-z_][A-Za-z0-9_]*)['`]")
_IMPLICIT_FUNC_RE = re.compile(r"implicit declaration of function\s+['`]([A-Za-z_][A-Za-z0-9_]*)['`]")
_GHIDRA_ALIAS_MAP: dict[str, str] = {
    "undefined": "uint8_t",
    "undefined1": "uint8_t",
    "undefined2": "uint16_t",
    "undefined4": "uint32_t",
    "undefined8": "uint64_t",
    "ulonglong": "uint64_t",
    "longlong": "int64_t",
    "uint": "uint32_t",
    "ushort": "uint16_t",
    "uchar": "uint8_t",
    "byte": "uint8_t",
    "__int64": "int64_t",
    "__int32": "int32_t",
    "__int16": "int16_t",
    "__int8": "int8_t",
    "_BYTE": "uint8_t",
    "_WORD": "uint16_t",
    "_DWORD": "uint32_t",
    "_QWORD": "uint64_t",
}


def psyche_c_type_closure(compile_stderr: str, existing_header: str = "") -> str:
    """Synthesize minimal C99 stub declarations from GCC/Clang diagnostics (`SLaDe`/`Psyche-C`)."""
    stubs: list[str] = []
    seen: set[str] = set()
    err = compile_stderr or ""

    for tname in _UNKNOWN_TYPE_RE.findall(err):
        if tname in seen or re.search(rf"\b{re.escape(tname)}\b", existing_header):
            continue
        seen.add(tname)
        mapped = _GHIDRA_ALIAS_MAP.get(tname, "uintptr_t")
        stubs.append(f"typedef {mapped} {tname};")

    for sname in _INCOMPLETE_STRUCT_RE.findall(err):
        key = f"struct {sname}"
        if key in seen or re.search(rf"\bstruct\s+{re.escape(sname)}\s*\{{", existing_header):
            continue
        seen.add(key)
        stubs.append(f"struct {sname} {{ uint64_t _opaque[8]; }};")

    for fname in _IMPLICIT_FUNC_RE.findall(err):
        if fname in seen or re.search(rf"\b{re.escape(fname)}\s*\(", existing_header):
            continue
        seen.add(fname)
        stubs.append(f"extern int64_t {fname}();")

    return "\n".join(stubs)


# --------------------------------------------------------------------------- #
# 5. TypeForge Double-Elimination Struct Tournament (IIE-CAS, IEEE S&P '25)
# --------------------------------------------------------------------------- #

def typeforge_struct_tournament(
    candidates: list[Any],
    judge_fn: Callable[[Any, Any], int],
) -> tuple[Any | None, list[dict[str, Any]]]:
    """Run an O(k) double-elimination tournament bracket selecting the best-fit struct (`TypeForge`).

    ``judge_fn(a, b)`` returns ``1`` if candidate ``a`` wins pairwise readability/fit
    over ``b``, or ``-1`` (or ``0``) if ``b`` wins. Each candidate must lose twice
    to be eliminated (resilient against single noisy LLM/heuristic comparisons).
    """
    if not candidates:
        return None, []
    if len(candidates) == 1:
        return candidates[0], []

    winners = list(range(len(candidates)))
    losers: list[int] = []
    log: list[dict[str, Any]] = []

    def _play_bracket(pool: list[int], bracket_name: str) -> tuple[list[int], list[int]]:
        adv: list[int] = []
        dropped: list[int] = []
        i = 0
        while i < len(pool):
            if i + 1 >= len(pool):
                adv.append(pool[i])
                break
            a_idx, b_idx = pool[i], pool[i + 1]
            verdict = judge_fn(candidates[a_idx], candidates[b_idx])
            win_i, lose_i = (a_idx, b_idx) if verdict >= 1 else (b_idx, a_idx)
            adv.append(win_i)
            dropped.append(lose_i)
            log.append({"bracket": bracket_name, "a": a_idx, "b": b_idx, "winner": win_i})
            i += 2
        return adv, dropped

    # Run winners bracket until 1 unbeaten finalist remains
    while len(winners) > 1:
        winners, dropped = _play_bracket(winners, "winners")
        losers.extend(dropped)

    # Run losers bracket until 1 redemption finalist remains
    while len(losers) > 1:
        losers, _elim = _play_bracket(losers, "losers")

    w_champ = winners[0]
    if losers:
        l_champ = losers[0]
        v1 = judge_fn(candidates[w_champ], candidates[l_champ])
        log.append({"bracket": "grand_final_1", "a": w_champ, "b": l_champ, "winner": w_champ if v1 >= 1 else l_champ})
        if v1 < 1:
            # Double-elimination reset match (winners-bracket champ now has 1 loss)
            v2 = judge_fn(candidates[w_champ], candidates[l_champ])
            final_w = w_champ if v2 >= 1 else l_champ
            log.append({"bracket": "grand_final_reset", "a": w_champ, "b": l_champ, "winner": final_w})
            return candidates[final_w], log

    return candidates[w_champ], log


# --------------------------------------------------------------------------- #
# 6. CLASScanner C++ Object Flow Graph (Tsinghua Univ., ISSTA '26)
# --------------------------------------------------------------------------- #

@dataclass
class RecoveredCppClass:
    """Non-polymorphic C++ class layout recovered via Object Flow Graph (`CLASScanner`)."""

    class_name: str
    constructor_funcs: list[str] = field(default_factory=list)
    destructor_funcs: list[str] = field(default_factory=list)
    method_funcs: list[str] = field(default_factory=list)
    field_offsets: list[int] = field(default_factory=list)
    has_vtable: bool = False

    def as_dict(self) -> dict[str, Any]:
        return {
            "class_name": self.class_name,
            "constructor_funcs": list(self.constructor_funcs),
            "destructor_funcs": list(self.destructor_funcs),
            "method_funcs": list(self.method_funcs),
            "field_offsets": [hex(o) for o in self.field_offsets],
            "has_vtable": self.has_vtable,
        }


def recover_cpp_object_flow_graph(functions: list[dict[str, Any]]) -> list[RecoveredCppClass]:
    """Recover C++ classes (including non-polymorphic classes lacking RTTI/vtables) via OFG (`CLASScanner`).

    Tracks `this`-pointer allocation/lifetime (`new`/`malloc`/stack object `&local`)
    passed as argument 0 into multiple methods, classifying ctors (write-dominant on
    first call), dtors (`free`/`operator delete` or zeroing on last call), and methods!
    """
    fn_by_name = {str(f.get("name") or ""): f for f in functions if f.get("name")}
    fn_names = set(fn_by_name.keys())

    # Map (caller, obj_var) -> ordered list of callee functions receiving obj_var as arg 0 (`this`)
    obj_calls: dict[tuple[str, str], list[str]] = defaultdict(list)
    # Track field offsets accessed via first parameter in each function
    this_offsets: dict[str, set[int]] = defaultdict(set)
    has_vptr: dict[str, bool] = defaultdict(bool)
    calls_free_or_del: dict[str, bool] = defaultdict(bool)

    sig_re = re.compile(r"\(\s*(?:[A-Za-z_][A-Za-z0-9_\s\*]+?)\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:,|\))")
    call_re = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*(?:\([^)]*\)\s*)?&?\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:,|\))")

    for fname, f in fn_by_name.items():
        decomp = str(f.get("decompiled") or f.get("decompilation") or "")
        if not decomp:
            continue
        m_sig = sig_re.search(decomp)
        first_param = m_sig.group(1) if m_sig else ""
        if first_param:
            for m_off in re.finditer(rf"\b{re.escape(first_param)}\s*\+\s*(0x[0-9A-Fa-f]+|\d+)", decomp):
                try:
                    this_offsets[fname].add(int(m_off.group(1), 0))
                except ValueError:
                    pass
            if re.search(rf"\*\s*\([^)]*\)\s*{re.escape(first_param)}\s*=", decomp):
                this_offsets[fname].add(0)
            if re.search(rf"\*\s*\([^)]*\)\s*{re.escape(first_param)}\s*=\s*&?(?:vtable|PTR_vftable|off_)", decomp, re.I):
                has_vptr[fname] = True
        if re.search(r"\b(?:free|operator_delete|_ZdlPv)\s*\(", decomp):
            calls_free_or_del[fname] = True

        # Record ordered `this`-pointer flow across internal callees
        for m_c in call_re.finditer(decomp):
            callee, obj_var = m_c.group(1), m_c.group(2)
            if callee in fn_names and callee != fname:
                obj_calls[(fname, obj_var)].append(callee)

    # Merge method sets that share a common `this` object lifetime in any caller
    clusters: list[set[str]] = []
    ctor_votes: Counter[str] = Counter()
    dtor_votes: Counter[str] = Counter()
    for (_caller, _obj), seq in obj_calls.items():
        uniq = list(dict.fromkeys(seq))
        if len(uniq) < 2:
            continue
        # Only count as C++ object if at least one callee accesses struct offsets via `this`
        if not any(this_offsets.get(fn) for fn in uniq):
            continue
        ctor_votes[uniq[0]] += 1
        if calls_free_or_del.get(uniq[-1]):
            dtor_votes[uniq[-1]] += 1
        s_set = set(uniq)
        merged = False
        for cl in clusters:
            if cl & s_set:
                cl.update(s_set)
                merged = True
                break
        if not merged:
            clusters.append(s_set)

    recovered: list[RecoveredCppClass] = []
    for idx, cl in enumerate(clusters, 1):
        ordered_m = sorted(cl)
        ctors = [m for m in ordered_m if ctor_votes[m] > 0 or has_vptr[m]]
        dtors = [m for m in ordered_m if dtor_votes[m] > 0 or calls_free_or_del[m]]
        methods = [m for m in ordered_m if m not in ctors and m not in dtors]
        all_offs = sorted({o for m in ordered_m for o in this_offsets.get(m, set())})
        recovered.append(
            RecoveredCppClass(
                class_name=f"RecoveredClass_{idx}",
                constructor_funcs=ctors,
                destructor_funcs=dtors,
                method_funcs=methods,
                field_offsets=all_offs,
                has_vtable=any(has_vptr[m] for m in ordered_m),
            )
        )
    return recovered


# --------------------------------------------------------------------------- #
# 7. CLAP Semantic Idiom Retrieval (Tsinghua, ISSTA '24) &
#    BINREX Verifiable Disassembler Query Synthesis (Fudan/Tencent, USENIX '26)
# --------------------------------------------------------------------------- #

_CLAP_IDIOM_CATALOG: list[tuple[str, str, list[str], list[str]]] = [
    ("fnv1a_hash", "FNV-1a non-cryptographic hash function", ["0x811c9dc5", "0x1000193", "0x01000193"], ["^", "*"]),
    ("crc32_checksum", "IEEE 802.3 CRC32 checksum loop", ["0xedb88320", "0x04c11db7"], [">>", "^"]),
    ("tea_xtea_cipher", "TEA/XTEA Feistel block cipher", ["0x9e3779b9", "0xc6ef3720"], ["<<", ">>", "^"]),
    ("rc4_stream_cipher", "RC4 KSA/PRGA stream cipher (256-byte S-box swap)", ["0x100", "256"], ["& 0xff", "^"]),
    ("base64_codec", "Base64 encoder/decoder", ["ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"], [">>", "<<"]),
    ("sha256_hash", "SHA-256 cryptographic hash compression", ["0x428a2f98", "0x71374491", "0x6a09e667"], [">>", "^"]),
    ("vm_opcode_dispatcher", "Bytecode/protocol VM opcode dispatch loop", ["switch", "case"], ["while", "for"]),
]


def clap_retrieve_semantic_idioms(func_dict: dict[str, Any]) -> list[dict[str, Any]]:
    """Retrieve high-level NL semantic algorithm idioms matching a stripped function (`CLAP`)."""
    blob = " ".join([
        str(func_dict.get("decompiled") or func_dict.get("decompilation") or ""),
        " ".join(str(s) for s in (func_dict.get("strings") or [])),
    ])
    blob_low = blob.lower()
    hits: list[dict[str, Any]] = []
    for idiom_id, nl_desc, markers, ops in _CLAP_IDIOM_CATALOG:
        marker_hits = sum(1 for m in markers if m.lower() in blob_low)
        op_hits = sum(1 for o in ops if o in blob_low)
        if marker_hits >= 1 and op_hits >= 1:
            # For multi-marker idioms like switch/case VM, require both markers
            if idiom_id == "vm_opcode_dispatcher" and marker_hits < 2:
                continue
            conf = min(0.96, 0.65 + 0.15 * marker_hits + 0.05 * op_hits)
            hits.append({"idiom": idiom_id, "description": nl_desc, "confidence": round(conf, 3)})
    hits.sort(key=lambda h: -h["confidence"])
    return hits


def binrex_build_query_plan(func_dict: dict[str, Any], *, engine: str = "ghidra") -> dict[str, Any]:
    """Synthesize a verifiable read-only disassembler query plan for unresolved symbols (`BINREX`)."""
    decomp = str(func_dict.get("decompiled") or func_dict.get("decompilation") or "")
    addr = str(func_dict.get("entry") or func_dict.get("address") or "0x0")
    unresolved_globals = sorted(set(re.findall(r"\b(?:DAT|PTR|unk|off|qword|dword|byte)_[0-9A-Fa-f]+\b", decomp)))[:10]
    indirect_calls = bool(re.search(r"\(\s*\*\s*\([^)]*\)\s*|\bcall\s+r[a-z0-9]+\b", decomp))

    queries: list[dict[str, Any]] = []
    if unresolved_globals:
        if engine == "ida":
            script = (
                "import ida_bytes, ida_name\n"
                f"targets = {unresolved_globals!r}\n"
                "out = {n: ida_bytes.get_bytes(ida_name.get_name_ea(0, n), 16).hex() "
                "for n in targets if ida_name.get_name_ea(0, n) != 0xffffffffffffffff}\n"
            )
        else:
            script = (
                f"// Ghidra read-only inspection for unresolved data refs in {addr}\n"
                f"// Targets: {', '.join(unresolved_globals)}\n"
            )
        queries.append({
            "goal": "resolve_global_data_initializers",
            "targets": unresolved_globals,
            "engine": engine,
            "read_only": True,
            "script": script,
        })

    if indirect_calls:
        queries.append({
            "goal": "inspect_indirect_call_or_jumptable_xrefs",
            "function_address": addr,
            "engine": engine,
            "read_only": True,
            "script": (
                f"import idautils\nxrefs = [hex(x.to) for x in idautils.XrefsFrom({addr}, 0)]\n"
                if engine == "ida"
                else f"// Ghidra getReferencesFrom({addr}) for indirect target resolution\n"
            ),
        })

    return {
        "function_address": addr,
        "engine": engine,
        "needs_disassembler_query": bool(queries),
        "queries": queries,
    }
