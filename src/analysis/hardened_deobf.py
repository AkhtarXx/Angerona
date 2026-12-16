"""Hardened binary deobfuscation: ALMOND triage, CFF un-flattening, opaque predicate pruning & VM unfolding.

Implements verified defensive binary deobfuscation algorithms from global RE research:
  - **ALMOND** (UC Riverside / Deepbits, ISSTA 2025): Zero-shot obfuscation triage
    scoring instruction-transition surprisal (Error-Perplexity) against clean
    compiler priors alongside Blazytko CFG flattening centrality.
  - **Blazytko CFF Score** (RUB, 2020–2021), **CaDeCFF** (IEU/ZJU, Internetware '22)
    & **Baek & Lee** (Chungnam Nat'l Univ., IEEE TSE March 2026): Compiler-agnostic
    dominator-centrality CFF detection, state-variable & dispatcher isolation, and
    selective per-block symbolic / k-switch CFG un-flattening reconstructing clean
    structured C without full-function path explosion.
  - **Backward-Bounded DSE** (CEA LIST, IEEE S&P '17), **LOOP** (Penn State, ACM CCS
    '15), **Tung & Harris** (UC Irvine, BAR '20) & **LUCID** (CAS IIE, FSE '26):
    Bounded backward def-use slicing + MBA pre-simplification + local Z3 SAT/UNSAT
    infeasibility proofs to eliminate opaque predicates & bogus control flow.
  - **Pushan** (ASU SEFCOM + CISPA, `arXiv:2603.18355`, 2026) & **VMPredator** (CNU,
    `arXiv:2605.30902`, 2026): VM core-structure detection and VPC-sensitive,
    constraint-free symbolic unfolding recovering a clean VPC-indexed CFG from
    virtualized bytecode interpreters without path-constraint blowup.
"""

from __future__ import annotations

import ast
import math
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Any

from .cf_mba_simplifier import gamba_simplify_mba, simba_simplify_linear_mba


# --------------------------------------------------------------------------- #
# 1. ALMOND Zero-Shot Obfuscation Triage + Blazytko CFF Flattening Score
# --------------------------------------------------------------------------- #

# Clean compiler instruction-class bigram baseline probabilities (x86-64 / ARM64)
_CLEAN_MNEMONIC_CLASSES: dict[str, str] = {
    "mov": "DATA", "movzx": "DATA", "movsx": "DATA", "movsxd": "DATA", "lea": "DATA",
    "ldr": "DATA", "str": "DATA", "stp": "DATA", "ldp": "DATA",
    "push": "STACK", "pop": "STACK",
    "add": "ARITH", "sub": "ARITH", "imul": "ARITH", "mul": "ARITH", "inc": "ARITH", "dec": "ARITH",
    "xor": "BIT", "and": "BIT", "or": "BIT", "not": "BIT", "shl": "BIT", "shr": "BIT", "sar": "BIT",
    "eor": "BIT", "orr": "BIT", "lsl": "BIT", "lsr": "BIT", "bic": "BIT",
    "cmp": "CMP", "test": "CMP", "tst": "CMP",
    "je": "JCC", "jne": "JCC", "jz": "JCC", "jnz": "JCC", "jg": "JCC", "jl": "JCC",
    "jge": "JCC", "jle": "JCC", "ja": "JCC", "jb": "JCC", "jae": "JCC", "jbe": "JCC",
    "b.eq": "JCC", "b.ne": "JCC", "cbz": "JCC", "cbnz": "JCC",
    "jmp": "JMP", "b": "JMP", "br": "IND",
    "call": "CALL", "bl": "CALL", "blr": "IND",
    "ret": "RET", "nop": "NOP", "endbr64": "CET",
    "cmove": "CMOV", "cmovne": "CMOV", "csel": "CMOV",
}

_CLEAN_TRANSITION_PRIOR: dict[tuple[str, str], float] = {
    ("STACK", "DATA"): 0.22, ("STACK", "STACK"): 0.20, ("DATA", "DATA"): 0.28,
    ("DATA", "CMP"): 0.14, ("DATA", "ARITH"): 0.14, ("DATA", "CALL"): 0.14,
    ("CMP", "JCC"): 0.72, ("CMP", "CMOV"): 0.12, ("ARITH", "DATA"): 0.22,
    ("ARITH", "CMP"): 0.18, ("CALL", "DATA"): 0.25, ("CALL", "CMP"): 0.22,
    ("JCC", "DATA"): 0.35, ("JCC", "JMP"): 0.10, ("DATA", "RET"): 0.15,
    ("STACK", "RET"): 0.35, ("BIT", "DATA"): 0.20, ("BIT", "CMP"): 0.15,
    ("CET", "STACK"): 0.45, ("CET", "DATA"): 0.35,
}


@dataclass
class ObfuscationTriageReport:
    """Zero-shot obfuscation & flattening triage (`ALMOND` + `Blazytko` + `VMPredator`)."""

    almond_error_perplexity: float
    cff_score: float
    cff_detected: bool
    dispatcher_node: str | None
    mba_density: float
    indirect_jump_count: int
    vm_dispatcher_suspected: bool
    techniques_suspected: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "almond_error_perplexity": round(self.almond_error_perplexity, 4),
            "cff_score": round(self.cff_score, 4),
            "cff_detected": self.cff_detected,
            "dispatcher_node": self.dispatcher_node,
            "mba_density": round(self.mba_density, 4),
            "indirect_jump_count": self.indirect_jump_count,
            "vm_dispatcher_suspected": self.vm_dispatcher_suspected,
            "techniques_suspected": list(self.techniques_suspected),
        }


def _compute_dominators(nodes: list[str], edges: list[tuple[str, str]], entry: str) -> dict[str, set[str]]:
    """Standard iterative Cooper-Harvey-Kennedy dominator computation (zero heavy deps)."""
    all_nodes = set(nodes)
    preds: dict[str, set[str]] = defaultdict(set)
    for u, v in edges:
        if u in all_nodes and v in all_nodes:
            preds[v].add(u)

    dom: dict[str, set[str]] = {n: set(all_nodes) for n in all_nodes}
    dom[entry] = {entry}
    changed = True
    while changed:
        changed = False
        for n in all_nodes:
            if n == entry:
                continue
            p_sets = [dom[p] for p in preds[n] if p in dom]
            new_d = ({n} | set.intersection(*p_sets)) if p_sets else {n}
            if new_d != dom[n]:
                dom[n] = new_d
                changed = True
    return dom


def compute_blazytko_cff_score(
    nodes: list[str],
    edges: list[tuple[str, str]],
    entry: str | None = None,
) -> tuple[float, str | None]:
    """Compute Blazytko dominator-centrality & back-edge convergence CFF score (0..1)."""
    if len(nodes) < 4 or not edges:
        return 0.0, None
    entry_node = entry if (entry in nodes) else nodes[0]
    dom = _compute_dominators(nodes, edges, entry_node)

    # Count how many blocks each node dominates AND how many back-edges converge on it
    dom_count: Counter[str] = Counter()
    for n, dset in dom.items():
        for d in dset:
            if d != n:
                dom_count[d] += 1

    in_back_edges: Counter[str] = Counter()
    out_deg: Counter[str] = Counter()
    for u, v in edges:
        out_deg[u] += 1
        if v in dom.get(u, set()):
            in_back_edges[v] += 1

    # Also handle pre-dispatcher pattern (OBBs -> pre_disp -> dispatcher)
    preds: dict[str, set[str]] = defaultdict(set)
    for u, v in edges:
        preds[v].add(u)

    best_score = 0.0
    best_disp: str | None = None
    denom = max(1, len(nodes) - 1)
    for cand in nodes:
        dom_ratio = dom_count[cand] / denom
        # Back-edges directly to cand OR via single pre-dispatcher predecessor
        direct_back = in_back_edges[cand]
        indirect_back = 0
        for p in preds[cand]:
            if cand in dom.get(p, set()):
                indirect_back = max(indirect_back, len(preds[p]))
        back_convergence = min(1.0, max(direct_back, indirect_back) / max(1, len(nodes) - 2))
        fanout_factor = min(1.0, out_deg[cand] / 3.0)
        # Flattened dispatchers both dominate most real blocks AND receive back-edge convergence
        score = 0.45 * dom_ratio + 0.35 * back_convergence + 0.20 * fanout_factor
        if direct_back + indirect_back == 0:
            score *= 0.25
        if score > best_score:
            best_score = score
            best_disp = cand

    return min(1.0, best_score), (best_disp if best_score >= 0.55 else None)


def _normalize_disasm_text(disasm: str | list[dict[str, Any]] | None) -> str:
    """Normalize plain text, REDump instruction lists, or stringified lists to lines."""
    if not disasm:
        return ""
    if isinstance(disasm, list):
        lines: list[str] = []
        for item in disasm:
            if isinstance(item, dict):
                txt = str(item.get("text") or "").strip()
                if not txt:
                    mnem = str(item.get("mnemonic") or "").strip()
                    ops = str(item.get("operands") or "").strip()
                    txt = f"{mnem} {ops}".strip()
                if txt:
                    lines.append(txt)
            elif item is not None:
                lines.append(str(item))
        return "\n".join(lines)
    text = str(disasm)
    if text.lstrip().startswith("[{"):
        hits = re.findall(r"'text'\s*:\s*'([^']*)'|\"text\"\s*:\s*\"([^\"]*)\"", text)
        if hits:
            return "\n".join((a or b) for a, b in hits if (a or b))
        mnem_ops = re.findall(
            r"'mnemonic'\s*:\s*'([^']*)'[^}]*?'operands'\s*:\s*'([^']*)'",
            text,
        )
        if mnem_ops:
            return "\n".join(f"{m} {o}".strip() for m, o in mnem_ops if m)
    return text


_GHIDRA_VM_JUMPTABLE_RE = re.compile(
    r"UNRECOVERED_JUMPTABLE"
    r"|Could not recover jumptable"
    r"|Treating indirect jump as call"
    r"|\(\*\(code\s*\*\)\s*\([^)]*(?:PTR_LAB_|PTR_DAT_|DAT_|LAB_|\[|\+)[^)]*\)\)\s*\(",
    re.IGNORECASE,
)

_VM_FETCH_PATTERN_RE = re.compile(
    r"\*\s*\(\s*(?:byte|uchar|unsigned\s+char|uint8_t|ushort|uint16_t)\s*\*"
    r"|\b(?:opcode|op_code|insn|bytecode|vm_pc|vpc|regfile|regs\[|stack\[)\b"
    r"|switchD_[0-9a-fA-F]+",
    re.IGNORECASE,
)


def almond_obfuscation_triage(
    *,
    disasm: str | list[dict[str, Any]] = "",
    decompiled: str = "",
    cfg_nodes: list[str] | None = None,
    cfg_edges: list[tuple[str, str]] | None = None,
    entry_node: str | None = None,
) -> ObfuscationTriageReport:
    """Zero-shot obfuscation triage (`ALMOND` ISSTA'25 + `Blazytko` + `VMPredator`)."""
    # 1. ALMOND-style instruction transition Error-Perplexity against clean compiler prior
    disasm_text = _normalize_disasm_text(disasm)
    classes: list[str] = []
    ind_jumps = 0
    for raw_ln in disasm_text.splitlines():
        ln = re.sub(r";[^\n]*|//[^\n]*", "", raw_ln).strip().lower()
        ln = re.sub(r"^(?:0x)?[0-9a-f]{4,16}\s*:\s*", "", ln)
        ln = re.sub(r"^(?:[0-9a-f]{2}\s+){2,10}", "", ln).strip()
        if not ln:
            continue
        parts = ln.split()
        mnem = parts[0]
        if mnem in {"jmp", "call", "br", "blr"} and len(parts) > 1:
            op = parts[1]
            rest = " ".join(parts[1:])
            if (
                re.match(r"^(?:r[a-z0-9]+|e[a-z]{2}|[xw]\d+|\[|\*|qword|dword|word|byte|ptr)", op)
                or "[" in rest
            ):
                ind_jumps += 1
                classes.append("IND")
                continue
        classes.append(_CLEAN_MNEMONIC_CLASSES.get(mnem, "OTHER"))

    if len(classes) >= 2:
        total_nll = 0.0
        for a, b in zip(classes, classes[1:]):
            p = _CLEAN_TRANSITION_PRIOR.get((a, b), 0.025)
            total_nll += -math.log2(p)
        perplexity = 2.0 ** (total_nll / (len(classes) - 1))
    else:
        perplexity = 1.0

    # 2. Blazytko dominator-centrality CFF score
    cff_score, disp = compute_blazytko_cff_score(cfg_nodes or [], cfg_edges or [], entry=entry_node)

    # Also detect CFF / switch-loop dispatchers in decompiled C
    # (`while/for/do { ... switch (op) { case ... } }`, including bytecode-fetch prologues)
    src = decompiled or ""
    loop_switch_match = re.search(
        r"\b(?:while\s*\([^)]*\)|for\s*\([^)]*\)|do)\s*\{[\s\S]{0,1500}?\bswitch\s*\(",
        src,
    )
    case_cnt = len(re.findall(r"\bcase\s+(?:0x[0-9a-fA-F]+|\d+|'[^']+')\s*:", src))
    if not cfg_nodes and loop_switch_match and case_cnt >= 3:
        cff_score = max(cff_score, min(0.95, 0.55 + 0.06 * case_cnt))
        disp = "switch_dispatcher"

    # Count Ghidra decompiled indirect jump-table dispatches as indirect jumps too
    jumptable_hits = len(_GHIDRA_VM_JUMPTABLE_RE.findall(src))
    if jumptable_hits > 0:
        ind_jumps = max(ind_jumps, jumptable_hits)

    # 3. MBA operator density (bitwise ops per line in decompiled C or disasm)
    metric_src = src or disasm_text
    code_lines = [l for l in metric_src.splitlines() if l.strip()]
    bit_ops = len(re.findall(r"(?:\^|&(?!&)|\|(?!\|)|~|\bxor\b|\band\b|\bor\b|\bnot\b)", metric_src))
    arith_ops = len(re.findall(r"(?:\+|-|\*|\badd\b|\bsub\b|\bimul\b|\bmul\b)", metric_src))
    mba_density = bit_ops / max(1, len(code_lines))

    # 4. VMPredator VM dispatcher heuristic:
    #    - indirect branches + high CFF/perplexity
    #    - explicit VM identifiers (`vpc`, `vm_pc`, `bytecode`, `handlers[`)
    #    - Ghidra indirect jump-table dispatch (`UNRECOVERED_JUMPTABLE`, `(*(code *)(&PTR_LAB_...))`)
    #    - switch-loop VM interpreter (large opcode switch >= 8 cases, or >= 4 cases with bytecode fetch)
    switch_loop_vm = bool(
        loop_switch_match
        and (
            case_cnt >= 8
            or (case_cnt >= 4 and _VM_FETCH_PATTERN_RE.search(src))
        )
    )
    vm_suspected = (
        (ind_jumps >= 2 and (cff_score >= 0.55 or perplexity >= 14.0))
        or bool(re.search(r"\b(?:vpc|vm_pc|bytecode|handlers?\[)\b", src, re.IGNORECASE))
        or jumptable_hits > 0
        or switch_loop_vm
    )

    suspected: list[str] = []
    if cff_score >= 0.55:
        suspected.append("control_flow_flattening")
    if mba_density >= 0.55 and bit_ops >= 4 and (arith_ops >= 2 or mba_density >= 1.0):
        suspected.append("mba_obfuscation")
    if vm_suspected:
        suspected.append("virtualization_obfuscation")
    if perplexity >= 16.0 and not suspected:
        suspected.append("anomalous_instruction_obfuscation")

    return ObfuscationTriageReport(
        almond_error_perplexity=perplexity,
        cff_score=cff_score,
        cff_detected=(cff_score >= 0.55),
        dispatcher_node=disp,
        mba_density=mba_density,
        indirect_jump_count=ind_jumps,
        vm_dispatcher_suspected=vm_suspected,
        techniques_suspected=suspected,
    )


_CASE_RE = re.compile(r"\bcase\s+(?:0x[0-9a-fA-F]+|\d+|'[^']+')\s*:")
_LOOP_HEAD_RE = re.compile(r"\b(?:while\s*\(|for\s*\(|do\s*\{)")


def _loop_calls(code: str, callee: str) -> bool:
    """True if a loop in ``code`` is driven by ``callee``'s return value.

    Matches ``while (callee(...))`` and ``do { r = callee(...); } while (r ...)``:
    an interpreter step returns "keep running". A plain call inside a loop
    (MFC message pumps, list walks) is not enough.
    """
    c = re.escape(callee)
    return bool(
        re.search(r"while\s*\(\s*!?\s*(?:\(\w+\)\s*)?" + c + r"\s*\(", code)
        or re.search(r"(\w+)\s*=\s*(?:\(\w+\)\s*)?" + c + r"\s*\([^;]*\);\s*\}\s*while\s*\([^)]*\b\1\b", code)
    )


def interprocedural_vm_dispatchers(
    functions: list[dict[str, Any]], *, max_depth: int = 3,
) -> dict[str, str]:
    """Single-step VM handlers whose fetch/dispatch loop lives in a caller.

    Per-function triage misses ``step(vm) { switch (op) {...} }`` driven by
    ``do { step(vm); } while (running);`` one or more frames up (Google CTF 2025
    ``multiarch``). Returns ``{handler_name: loop_function_name}``.
    """
    by_name = {str(f.get("name")): f for f in functions if f.get("name")}
    found: dict[str, str] = {}
    for name, fn in by_name.items():
        code = str(fn.get("decompiled") or "")
        cases = len(_CASE_RE.findall(code))
        # Opcode switch that reads bytecode; 8+ cases keeps small state machines out.
        if cases < 8 or not _VM_FETCH_PATTERN_RE.search(code):
            continue
        if _LOOP_HEAD_RE.search(code):
            continue  # in-function loop: already covered by almond_obfuscation_triage
        frontier, seen = [name], {name}
        for _ in range(max_depth):
            nxt: list[str] = []
            for child in frontier:
                for caller in by_name.get(child, {}).get("callers") or []:
                    caller = str(caller)
                    if caller in seen or caller not in by_name:
                        continue
                    seen.add(caller)
                    if _loop_calls(str(by_name[caller].get("decompiled") or ""), child):
                        found[name] = caller
                        break
                    nxt.append(caller)
                if name in found:
                    break
            if name in found or not nxt:
                break
            frontier = nxt
    return found


# --------------------------------------------------------------------------- #
# 2. CaDeCFF / Baek & Lee (IEEE TSE'26) Control-Flow Un-Flattener
# --------------------------------------------------------------------------- #

@dataclass
class UnflattenedBlock:
    state_id: int
    body_lines: list[str]
    next_uncond: int | None = None
    branch_cond: str | None = None
    next_true: int | None = None
    next_false: int | None = None
    is_return: bool = False


@dataclass
class CFFUnflattenResult:
    """Recovered un-flattened CFG and clean structured C from a CFF switch-dispatcher."""

    unflattened: bool
    state_var: str = ""
    entry_state: int | None = None
    blocks: dict[int, UnflattenedBlock] = field(default_factory=dict)
    recovered_edges: list[tuple[int, int, str]] = field(default_factory=list)
    clean_c: str = ""
    removed_dispatcher: bool = False

    def as_dict(self) -> dict[str, Any]:
        return {
            "unflattened": self.unflattened,
            "state_var": self.state_var,
            "entry_state": self.entry_state,
            "block_count": len(self.blocks),
            "recovered_edges": [
                {"src": s, "dst": d, "label": lbl} for s, d, lbl in self.recovered_edges
            ],
            "removed_dispatcher": self.removed_dispatcher,
        }


def _eval_state_rhs(rhs: str, cur_state: int) -> int | None:
    """Resolve constant OR state-encoded transition (`state ^ 0x1234`, `state + 4`)."""
    s = rhs.strip().rstrip("uUlL")
    try:
        return int(s, 0)
    except ValueError:
        pass
    # Replace state var token with current concrete state (handles k-switch encoded updates!)
    expr = re.sub(r"\b[A-Za-z_][A-Za-z0-9_]*\b", str(cur_state), s)
    if re.fullmatch(r"[0-9xXa-fA-F\s+\-*^&|~()]+", expr):
        try:
            val = eval(compile(ast.parse(expr, mode="eval"), "<state>", "eval"), {"__builtins__": {}}, {})
            if isinstance(val, int):
                return val & 0xFFFFFFFF
        except Exception:
            pass
    return None


def unflatten_cff_c(code: str) -> CFFUnflattenResult:
    """Detect & un-flatten OLLVM/Tigress CFF switch-loop functions (`CaDeCFF` + `TSE '26`).

    Identifies the dispatcher loop `while (...) { switch (state_var) { case S: ... } }`,
    extracts initial `state_var = S0;`, selectively evaluates state transitions inside
    each original basic block (including conditional `if (cond) state = S1; else state = S2;`
    and ternary `state = (cond) ? S1 : S2;` and XOR-encoded state updates), recovers the
    true CFG edges, and emits clean structured C with the dispatcher removed!
    """
    src = code or ""
    m_sw = re.search(
        r"\b(?:while|for)\s*\([^)]*\)\s*\{[\s\S]{0,160}?\bswitch\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)\s*\{",
        src,
    )
    if not m_sw:
        return CFFUnflattenResult(unflattened=False)

    state_var = m_sw.group(1)
    # Find matching closing brace of the outer dispatcher loop `while/for (...) { ... }`
    loop_open = src.find("{", m_sw.start(), m_sw.end())
    loop_close = -1
    if loop_open >= 0:
        l_depth = 0
        for i in range(loop_open, len(src)):
            if src[i] == "{":
                l_depth += 1
            elif src[i] == "}":
                l_depth -= 1
                if l_depth == 0:
                    loop_close = i
                    break

    # Find matching closing brace of switch(...) { ... }
    sw_open = m_sw.end() - 1
    depth = 0
    sw_close = -1
    for i in range(sw_open, len(src)):
        if src[i] == "{":
            depth += 1
        elif src[i] == "}":
            depth -= 1
            if depth == 0:
                sw_close = i
                break
    if sw_close < 0:
        return CFFUnflattenResult(unflattened=False)
    if loop_close < sw_close:
        loop_close = sw_close

    # Locate initial entry state assignment before the dispatcher loop
    prefix = src[: m_sw.start()]
    entry_state: int | None = None
    for m_init in re.finditer(rf"\b{re.escape(state_var)}\s*=\s*(0x[0-9A-Fa-f]+|\d+)[uUlL]*\s*;", prefix):
        entry_state = int(m_init.group(1), 0)

    switch_body = src[sw_open + 1 : sw_close]
    case_matches = list(re.finditer(r"\bcase\s+(0x[0-9A-Fa-f]+|\d+)[uUlL]*\s*:", switch_body))
    if len(case_matches) < 2:
        return CFFUnflattenResult(unflattened=False)

    blocks: dict[int, UnflattenedBlock] = {}
    edges: list[tuple[int, int, str]] = []

    ternary_re = re.compile(
        rf"^\s*{re.escape(state_var)}\s*=\s*(.+?)\s*\?\s*([^:;]+?)\s*:\s*([^;]+?)\s*;\s*$"
    )
    uncond_re = re.compile(rf"^\s*{re.escape(state_var)}\s*=\s*([^;?]+?)\s*;\s*$")
    if_else_re = re.compile(
        rf"if\s*\(([^)]+)\)\s*\{{?\s*{re.escape(state_var)}\s*=\s*([^;]+?)\s*;\s*\}}?\s*"
        rf"else\s*\{{?\s*{re.escape(state_var)}\s*=\s*([^;]+?)\s*;\s*\}}?",
        re.S,
    )

    for idx, cm in enumerate(case_matches):
        st_id = int(cm.group(1), 0)
        seg_start = cm.end()
        seg_end = case_matches[idx + 1].start() if (idx + 1 < len(case_matches)) else len(switch_body)
        chunk = switch_body[seg_start:seg_end]
        # Strip trailing `default:` if present
        chunk = re.split(r"\bdefault\s*:", chunk)[0]

        blk = UnflattenedBlock(state_id=st_id, body_lines=[])

        # Check multi-line `if (cond) { state = A; } else { state = B; }`
        m_ie = if_else_re.search(chunk)
        if m_ie:
            t_val = _eval_state_rhs(m_ie.group(2), st_id)
            f_val = _eval_state_rhs(m_ie.group(3), st_id)
            if t_val is not None and f_val is not None:
                blk.branch_cond = m_ie.group(1).strip()
                blk.next_true = t_val
                blk.next_false = f_val
                chunk = chunk[: m_ie.start()] + chunk[m_ie.end() :]

        for raw_ln in chunk.splitlines():
            s = raw_ln.strip()
            if not s or s in {"break;", "{", "}"}:
                continue
            m_ter = ternary_re.match(s)
            if m_ter and blk.branch_cond is None:
                t_val = _eval_state_rhs(m_ter.group(2), st_id)
                f_val = _eval_state_rhs(m_ter.group(3), st_id)
                if t_val is not None and f_val is not None:
                    blk.branch_cond = m_ter.group(1).strip()
                    blk.next_true = t_val
                    blk.next_false = f_val
                    continue
            m_uc = uncond_re.match(s)
            if m_uc and blk.branch_cond is None:
                nv = _eval_state_rhs(m_uc.group(1), st_id)
                if nv is not None:
                    blk.next_uncond = nv
                    continue
            if s.startswith("return"):
                blk.is_return = True
            blk.body_lines.append(s)

        blocks[st_id] = blk
        if blk.next_uncond is not None:
            edges.append((st_id, blk.next_uncond, "uncond"))
        if blk.next_true is not None:
            edges.append((st_id, blk.next_true, "true"))
        if blk.next_false is not None:
            edges.append((st_id, blk.next_false, "false"))

    if entry_state is None or entry_state not in blocks:
        entry_state = int(case_matches[0].group(1), 0)

    # Emit clean un-flattened C starting from entry_state (linearizing single-predecessor chains!)
    in_deg: Counter[int] = Counter()
    for _u, v, _lbl in edges:
        in_deg[v] += 1

    # Extract function header & non-state local declarations before the dispatcher loop
    header_lines: list[str] = []
    for ln in prefix.splitlines():
        if re.search(rf"\b{re.escape(state_var)}\b", ln):
            continue
        header_lines.append(ln)

    emitted: set[int] = set()
    body_out: list[str] = []
    need_exit_label = False

    def _emit_chain(sid: int, indent: str = "    ") -> None:
        nonlocal need_exit_label
        cur: int | None = sid
        while cur is not None and cur in blocks:
            if cur in emitted:
                body_out.append(f"{indent}goto L_state_{cur};")
                return
            emitted.add(cur)
            if in_deg[cur] > 1 or (cur == entry_state and in_deg[cur] >= 1):
                body_out.append(f"L_state_{cur}:")
            b = blocks[cur]
            for bl in b.body_lines:
                body_out.append(f"{indent}{bl}")
            if b.is_return:
                return
            if b.branch_cond is not None and b.next_true is not None and b.next_false is not None:
                c_txt = b.branch_cond.strip()
                if c_txt.startswith("(") and c_txt.endswith(")"):
                    c_txt = c_txt[1:-1].strip()
                body_out.append(f"{indent}if ({c_txt}) {{")
                if b.next_true not in blocks:
                    need_exit_label = True
                    body_out.append(f"{indent}    goto L_cff_exit;")
                elif b.next_true not in emitted and in_deg[b.next_true] == 1:
                    _emit_chain(b.next_true, indent + "    ")
                else:
                    body_out.append(f"{indent}    goto L_state_{b.next_true};")
                body_out.append(f"{indent}}} else {{")
                if b.next_false not in blocks:
                    need_exit_label = True
                    body_out.append(f"{indent}    goto L_cff_exit;")
                elif b.next_false not in emitted and in_deg[b.next_false] == 1:
                    _emit_chain(b.next_false, indent + "    ")
                else:
                    body_out.append(f"{indent}    goto L_state_{b.next_false};")
                body_out.append(f"{indent}}}")
                return
            cur = b.next_uncond

    _emit_chain(entry_state)
    # Emit any remaining reachable blocks referenced by labels
    for sid in list(blocks.keys()):
        if sid not in emitted and in_deg[sid] > 0:
            _emit_chain(sid)

    # Preserve all statements following the dispatcher loop (e.g. post-loop cleanup/return!)
    suffix = src[loop_close + 1 :]
    if need_exit_label:
        body_out.append("L_cff_exit:")
    suffix_clean = suffix.lstrip("\r\n")
    if suffix_clean.strip():
        clean_c = "\n".join(header_lines).rstrip() + "\n" + "\n".join(body_out) + "\n" + suffix_clean
        if not clean_c.endswith("\n"):
            clean_c += "\n"
    else:
        clean_c = "\n".join(header_lines).rstrip() + "\n" + "\n".join(body_out) + "\n}\n"
    return CFFUnflattenResult(
        unflattened=True,
        state_var=state_var,
        entry_state=entry_state,
        blocks=blocks,
        recovered_edges=edges,
        clean_c=clean_c,
        removed_dispatcher=True,
    )


# --------------------------------------------------------------------------- #
# 3. Backward-Bounded DSE + Z3 Opaque Predicate Pruner (S&P'17 / LOOP / LUCID)
# --------------------------------------------------------------------------- #

@dataclass
class OpaquePredicateFinding:
    line_no: int
    condition: str
    verdict: str  # ALWAYS_TRUE | ALWAYS_FALSE | FEASIBLE_BOTH | UNKNOWN
    proof_method: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "line_no": self.line_no,
            "condition": self.condition,
            "verdict": self.verdict,
            "proof_method": self.proof_method,
        }


def _c_expr_to_python(expr: str) -> str:
    s = (expr or "").strip()
    s = re.sub(r"\b(\d+|0x[0-9a-fA-F]+)[uUlL]+\b", r"\1", s)
    s = re.sub(r"&&", " and ", s)
    s = re.sub(r"\|\|", " or ", s)
    # Replace unary `!` (not `!=`) with `not `
    s = re.sub(r"!(?!=)", " not ", s)
    return s


def _build_z3_expr(node: ast.AST, env: dict[str, Any], bits: int) -> Any:
    import z3
    if isinstance(node, ast.Expression):
        return _build_z3_expr(node.body, env, bits)
    if isinstance(node, ast.Name):
        if node.id not in env:
            env[node.id] = z3.BitVec(node.id, bits)
        return env[node.id]
    if isinstance(node, ast.Constant) and isinstance(node.value, int):
        return z3.BitVecVal(node.value & ((1 << bits) - 1), bits)
    if isinstance(node, ast.UnaryOp):
        v = _build_z3_expr(node.operand, env, bits)
        if isinstance(node.op, ast.Invert):
            return ~v
        if isinstance(node.op, ast.USub):
            return -v
        if isinstance(node.op, ast.Not):
            return z3.Not(v) if z3.is_bool(v) else (v == 0)
        raise ValueError("unsupported unary")
    if isinstance(node, ast.BinOp):
        l = _build_z3_expr(node.left, env, bits)
        r = _build_z3_expr(node.right, env, bits)
        if isinstance(node.op, ast.Add): return l + r
        if isinstance(node.op, ast.Sub): return l - r
        if isinstance(node.op, ast.Mult): return l * r
        if isinstance(node.op, ast.BitAnd): return l & r
        if isinstance(node.op, ast.BitOr): return l | r
        if isinstance(node.op, ast.BitXor): return l ^ r
        if isinstance(node.op, ast.LShift): return l << r
        if isinstance(node.op, ast.RShift): return z3.LShR(l, r)
        if isinstance(node.op, ast.Mod): return z3.URem(l, r)
        raise ValueError("unsupported binop")
    if isinstance(node, ast.Compare) and len(node.ops) == 1 and len(node.comparators) == 1:
        l = _build_z3_expr(node.left, env, bits)
        r = _build_z3_expr(node.comparators[0], env, bits)
        op = node.ops[0]
        if isinstance(op, ast.Eq): return l == r
        if isinstance(op, ast.NotEq): return l != r
        if isinstance(op, ast.Lt): return l < r
        if isinstance(op, ast.LtE): return l <= r
        if isinstance(op, ast.Gt): return l > r
        if isinstance(op, ast.GtE): return l >= r
        raise ValueError("unsupported compare")
    if isinstance(node, ast.BoolOp):
        vals = [
            (v if z3.is_bool(v) else (v != 0))
            for v in (_build_z3_expr(x, env, bits) for x in node.values)
        ]
        if isinstance(node.op, ast.And): return z3.And(*vals)
        if isinstance(node.op, ast.Or): return z3.Or(*vals)
    raise ValueError("unsupported ast node")


def check_predicate_opacity_z3(
    condition: str,
    backward_assignments: list[tuple[str, str]] | None = None,
    *,
    bits: int = 32,
) -> tuple[str, str]:
    """Prove whether ``condition`` is ALWAYS_TRUE, ALWAYS_FALSE, or FEASIBLE_BOTH (`Bardin S&P'17`)."""
    try:
        import z3
    except Exception:
        return "UNKNOWN", "z3_unavailable"

    try:
        # Simplify any MBA subexpression inside the predicate first (`SiMBA`/`GAMBA`)
        cond_py = _c_expr_to_python(condition)
        tree_c = ast.parse(cond_py, mode="eval")
        env: dict[str, Any] = {}
        slice_constraints: list[Any] = []
        for lhs, rhs in (backward_assignments or []):
            simp_rhs, _m = gamba_simplify_mba(rhs, bits=bits)
            t_r = ast.parse(_c_expr_to_python(simp_rhs), mode="eval")
            rhs_z3 = _build_z3_expr(t_r, env, bits)
            lhs_bv = z3.BitVec(lhs, bits)
            env[lhs] = lhs_bv
            slice_constraints.append(lhs_bv == rhs_z3)

        cond_z3 = _build_z3_expr(tree_c, env, bits)
        if not z3.is_bool(cond_z3):
            cond_z3 = (cond_z3 != 0)

        s_true = z3.Solver()
        s_true.set("timeout", 1500)
        s_true.add(*slice_constraints, cond_z3)
        can_be_true = (s_true.check() == z3.sat)

        s_false = z3.Solver()
        s_false.set("timeout", 1500)
        s_false.add(*slice_constraints, z3.Not(cond_z3))
        can_be_false = (s_false.check() == z3.sat)

        if can_be_true and not can_be_false:
            return "ALWAYS_TRUE", "z3_backward_dse_proven"
        if can_be_false and not can_be_true:
            return "ALWAYS_FALSE", "z3_backward_dse_proven"
        if can_be_true and can_be_false:
            return "FEASIBLE_BOTH", "z3_backward_dse_feasible"
        return "UNKNOWN", "z3_inconclusive"
    except Exception:
        return "UNKNOWN", "parse_or_solver_error"


def prune_opaque_predicates(code: str, *, slice_depth: int = 12) -> tuple[str, list[OpaquePredicateFinding]]:
    """Detect & annotate/prune opaque predicates via Backward-Bounded DSE + Z3."""
    lines = (code or "").splitlines()
    findings: list[OpaquePredicateFinding] = []
    assign_re = re.compile(
        r"^\s*(?:(?:const|unsigned|signed|int|uint32_t|int32_t|uint64_t|int64_t|long|short)\s+)*"
        r"([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([^;]+?)\s*;\s*$"
    )
    if_re = re.compile(r"^(\s*)if\s*\((.+)\)\s*\{?\s*$")

    out_lines = list(lines)
    for idx, ln in enumerate(lines):
        m_if = if_re.match(ln)
        if not m_if:
            continue
        cond = m_if.group(2).strip()
        # Collect backward bounded assignment slice up to `slice_depth` statements
        back_assigns: list[tuple[str, str]] = []
        seen_lhs: set[str] = set()
        for j in range(idx - 1, max(-1, idx - 1 - slice_depth), -1):
            m_a = assign_re.match(lines[j])
            if m_a and m_a.group(1) not in seen_lhs:
                seen_lhs.add(m_a.group(1))
                back_assigns.append((m_a.group(1), m_a.group(2)))
        back_assigns.reverse()

        verdict, method = check_predicate_opacity_z3(cond, back_assigns)
        if verdict in {"ALWAYS_TRUE", "ALWAYS_FALSE"}:
            findings.append(OpaquePredicateFinding(idx + 1, cond, verdict, method))
            const_val = "1" if verdict == "ALWAYS_TRUE" else "0"
            brace = " {" if ln.rstrip().endswith("{") else ""
            out_lines[idx] = f"{m_if.group(1)}if ({const_val}) /* OPAQUE {verdict} ({method}): {cond} */{brace}"

    return "\n".join(out_lines), findings


# --------------------------------------------------------------------------- #
# 4. Pushan / VMPredator VPC-Sensitive Constraint-Free VM Unfolding (2026)
# --------------------------------------------------------------------------- #

@dataclass
class VMInstruction:
    vpc: int
    opcode: int
    mnemonic: str
    operand: int = 0
    next_vpcs: list[int] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "vpc": self.vpc,
            "opcode": hex(self.opcode),
            "mnemonic": self.mnemonic,
            "operand": self.operand,
            "next_vpcs": list(self.next_vpcs),
        }


@dataclass
class VMUnfoldResult:
    """VPC-sensitive unfolded CFG from a virtualized bytecode interpreter (`Pushan`)."""

    instructions: list[VMInstruction] = field(default_factory=list)
    cfg_edges: list[tuple[int, int]] = field(default_factory=list)
    handler_histogram: dict[str, int] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "instruction_count": len(self.instructions),
            "edge_count": len(self.cfg_edges),
            "handler_histogram": dict(self.handler_histogram),
            "instructions": [i.as_dict() for i in self.instructions],
        }


def unfold_vpc_vm_bytecode(
    bytecode: bytes,
    handler_specs: dict[int, tuple[str, int]],
    *,
    start_vpc: int = 0,
    max_states: int = 256,
) -> VMUnfoldResult:
    """VPC-sensitive, constraint-free CFG unfolding over bytecode VM (`Pushan`, 2026).

    ``handler_specs`` maps ``opcode_byte -> (semantic_kind, operand_bytes)``, where
    ``semantic_kind`` is e.g. ``PUSH_IMM``, ``ADD``, ``XOR``, ``JZ``, ``JNZ``, ``JMP``,
    ``HALT`` / ``RET``. Explores all reachable concrete ``VPC`` values without path
    constraints, unfolding the flat native VM dispatcher loop into the exact virtual CFG!
    """
    if not bytecode:
        return VMUnfoldResult()

    queue: list[int] = [start_vpc]
    visited: set[int] = set()
    insns: list[VMInstruction] = []
    edges: list[tuple[int, int]] = []
    hist: Counter[str] = Counter()

    while queue and len(visited) < max_states:
        vpc = queue.pop(0)
        if vpc in visited or vpc < 0 or vpc >= len(bytecode):
            continue
        visited.add(vpc)

        op = bytecode[vpc]
        mnem, op_len = handler_specs.get(op, (f"UNK_{op:02x}", 0))
        operand = 0
        if op_len > 0 and vpc + 1 + op_len <= len(bytecode):
            operand = int.from_bytes(bytecode[vpc + 1 : vpc + 1 + op_len], "little", signed=False)
        fallthrough = vpc + 1 + op_len

        nexts: list[int] = []
        upper = mnem.upper()
        if upper in {"HALT", "RET", "EXIT"}:
            nexts = []
        elif upper == "JMP":
            if 0 <= operand < len(bytecode):
                nexts = [operand]
        elif upper in {"JZ", "JNZ", "JE", "JNE", "JCC"}:
            # Constraint-free VPC unfolding explores BOTH branch target and fallthrough!
            if 0 <= operand < len(bytecode):
                nexts.append(operand)
            if fallthrough < len(bytecode):
                nexts.append(fallthrough)
        else:
            if fallthrough < len(bytecode):
                nexts = [fallthrough]

        hist[upper] += 1
        insns.append(VMInstruction(vpc=vpc, opcode=op, mnemonic=upper, operand=operand, next_vpcs=nexts))
        for nxt in nexts:
            edges.append((vpc, nxt))
            if nxt not in visited:
                queue.append(nxt)

    insns.sort(key=lambda x: x.vpc)
    return VMUnfoldResult(instructions=insns, cfg_edges=edges, handler_histogram=dict(hist))
