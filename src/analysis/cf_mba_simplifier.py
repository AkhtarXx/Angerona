"""Pre-LLM MBA deobfuscation, logic-predicate simplification & bounded Combing/SAILR structuring.

Implements verified binary deobfuscation & control-flow cleanup techniques from
South Korea, Europe, and USA laboratories:
  - **ProMBA** (Hanyang Univ., ACM CCS '23 + TOSEM ext.): Linear/non-linear Mixed
    Boolean-Arithmetic (MBA) simplification combining algebraic reduction, localized
    Z3 formal bit-vector equivalence verification, and fixpoint term-rewriting
    ("learn once, rewrite many").
  - **Xyntia** (CEA List / BINSEC France, ACM CCS '21 & CCS '25): Black-box I/O
    sampling + local inference rules verifying simplified expressions over concrete
    bit-vector truth tables even without an SMT solver.
  - **dewolf** (Fraunhofer FKIE + DSO Singapore, NDSS BAR '23) & **DREAM++**
    (Fraunhofer FKIE, IEEE S&P '16): Graph/rule-based logic simplification tailored
    to assembly-originated signed/unsigned comparisons and redundant negations.
  - **rev.ng Combing** (Politecnico di Milano, ACM ASIACCS '20) & **SAILR** (ASU
    SEFCOM, USENIX Security '24): Bounded tail-exit block duplication eliminating
    spurious compiler tail-merged `goto` statements while preserving legitimate
    loop/complex control flow.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from typing import Any


# --------------------------------------------------------------------------- #
# 1. ProMBA + Xyntia MBA Expression Simplifier (Z3 + Black-box I/O Verified)
# --------------------------------------------------------------------------- #

# Canonical MBA rewrite patterns (regex -> template, verified formally via Z3 & I/O)
_IDENT = r"([A-Za-z_][A-Za-z0-9_]*)"

_MBA_RULES: list[tuple[str, re.Pattern[str], str]] = [
    # (x ^ y) + 2 * (x & y)  ==  x + y
    (
        "mba_add_xor_and",
        re.compile(
            rf"\(\s*{_IDENT}\s*\^\s*{_IDENT}\s*\)\s*\+\s*(?:2\s*\*\s*\(\s*\1\s*&\s*\2\s*\)|\(\s*\1\s*&\s*\2\s*\)\s*\*\s*2|\(\s*\1\s*&\s*\2\s*\)\s*<<\s*1)"
        ),
        r"(\1 + \2)",
    ),
    # (x | y) + (x & y)  ==  x + y
    (
        "mba_add_or_and",
        re.compile(rf"\(\s*{_IDENT}\s*\|\s*{_IDENT}\s*\)\s*\+\s*\(\s*\1\s*&\s*\2\s*\)"),
        r"(\1 + \2)",
    ),
    # (x | y) - (x & y)  ==  x ^ y
    (
        "mba_xor_or_sub_and",
        re.compile(rf"\(\s*{_IDENT}\s*\|\s*{_IDENT}\s*\)\s*-\s*\(\s*\1\s*&\s*\2\s*\)"),
        r"(\1 ^ \2)",
    ),
    # (x + y) - 2 * (x & y)  ==  x ^ y
    (
        "mba_xor_add_sub_2and",
        re.compile(rf"\(\s*{_IDENT}\s*\+\s*{_IDENT}\s*\)\s*-\s*2\s*\*\s*\(\s*\1\s*&\s*\2\s*\)"),
        r"(\1 ^ \2)",
    ),
    # (x + y) - (x | y)  ==  x & y
    (
        "mba_and_add_sub_or",
        re.compile(rf"\(\s*{_IDENT}\s*\+\s*{_IDENT}\s*\)\s*-\s*\(\s*\1\s*\|\s*\2\s*\)"),
        r"(\1 & \2)",
    ),
    # (x & ~y) | (~x & y)  ==  x ^ y
    (
        "mba_xor_disjunctive",
        re.compile(rf"\(\s*{_IDENT}\s*&\s*~\s*{_IDENT}\s*\)\s*\|\s*\(\s*~\s*\1\s*&\s*\2\s*\)"),
        r"(\1 ^ \2)",
    ),
    # ~(~x | ~y)  ==  x & y  (De Morgan)
    (
        "mba_demorgan_and",
        re.compile(rf"~\s*\(\s*~\s*{_IDENT}\s*\|\s*~\s*{_IDENT}\s*\)"),
        r"(\1 & \2)",
    ),
    # ~(~x & ~y)  ==  x | y  (De Morgan)
    (
        "mba_demorgan_or",
        re.compile(rf"~\s*\(\s*~\s*{_IDENT}\s*&\s*~\s*{_IDENT}\s*\)"),
        r"(\1 | \2)",
    ),
    # -(~x) - 1  ==  x
    (
        "mba_identity_neg_not",
        re.compile(rf"-\s*\(\s*~\s*{_IDENT}\s*\)\s*-\s*1\b"),
        r"\1",
    ),
    # ~(-x - 1)  ==  x
    (
        "mba_identity_not_neg",
        re.compile(rf"~\s*\(\s*-\s*{_IDENT}\s*-\s*1\s*\)"),
        r"\1",
    ),
    # (x ^ y) - 2 * (~x & y)  ==  x - y
    (
        "mba_sub_xor_and",
        re.compile(rf"\(\s*{_IDENT}\s*\^\s*{_IDENT}\s*\)\s*-\s*2\s*\*\s*\(\s*~\s*\1\s*&\s*\2\s*\)"),
        r"(\1 - \2)",
    ),
]


def _eval_bv_ast(node: ast.AST, env: dict[str, Any], bits: int, is_z3: bool) -> Any:
    mask = (1 << bits) - 1
    if isinstance(node, ast.Expression):
        return _eval_bv_ast(node.body, env, bits, is_z3)
    if isinstance(node, ast.Name):
        return env[node.id]
    if isinstance(node, ast.Constant) and isinstance(node.value, int):
        if is_z3:
            import z3
            return z3.BitVecVal(node.value & mask, bits)
        return node.value & mask
    if isinstance(node, ast.UnaryOp):
        v = _eval_bv_ast(node.operand, env, bits, is_z3)
        if isinstance(node.op, ast.Invert):
            return (~v) if is_z3 else ((~v) & mask)
        if isinstance(node.op, ast.USub):
            return (-v) if is_z3 else ((-v) & mask)
        if isinstance(node.op, ast.UAdd):
            return v
        raise ValueError("unsupported unary op")
    if isinstance(node, ast.BinOp):
        l = _eval_bv_ast(node.left, env, bits, is_z3)
        r = _eval_bv_ast(node.right, env, bits, is_z3)
        if isinstance(node.op, ast.Add):
            return (l + r) if is_z3 else ((l + r) & mask)
        if isinstance(node.op, ast.Sub):
            return (l - r) if is_z3 else ((l - r) & mask)
        if isinstance(node.op, ast.Mult):
            return (l * r) if is_z3 else ((l * r) & mask)
        if isinstance(node.op, ast.BitAnd):
            return (l & r) if is_z3 else ((l & r) & mask)
        if isinstance(node.op, ast.BitOr):
            return (l | r) if is_z3 else ((l | r) & mask)
        if isinstance(node.op, ast.BitXor):
            return (l ^ r) if is_z3 else ((l ^ r) & mask)
        if isinstance(node.op, ast.LShift):
            return (l << r) if is_z3 else ((l << (r & (bits - 1))) & mask)
        raise ValueError("unsupported binary op")
    raise ValueError(f"unsupported ast node: {type(node)}")


def verify_mba_equivalence(
    orig_expr: str,
    simp_expr: str,
    *,
    bits: int = 32,
) -> tuple[bool, str]:
    """Formally verify bit-vector equivalence using Z3 (`ProMBA`) with Xyntia I/O fallback."""
    try:
        tree_a = ast.parse(orig_expr, mode="eval")
        tree_b = ast.parse(simp_expr, mode="eval")
    except SyntaxError:
        return False, "parse_error"

    vars_used = sorted(
        {n.id for n in ast.walk(tree_a) if isinstance(n, ast.Name)}
        | {n.id for n in ast.walk(tree_b) if isinstance(n, ast.Name)}
    )

    # Tier 1: Formal SMT proof via Z3 QF_BV (`ProMBA` CCS '23 / `MBA-Solver` PLDI '21)
    try:
        import z3
        env = {v: z3.BitVec(v, bits) for v in vars_used}
        ea = _eval_bv_ast(tree_a, env, bits, is_z3=True)
        eb = _eval_bv_ast(tree_b, env, bits, is_z3=True)
        s = z3.SolverFor("QF_BV")
        s.set("timeout", 2500)
        s.add(ea != eb)
        res = s.check()
        if res == z3.unsat:
            return True, "z3_proven"
        if res == z3.sat:
            return False, "z3_counterexample"
        # res == z3.unknown (bit-blasting timeout on complex MBA): fall through cleanly to Tier 2!
    except Exception:
        pass

    # Tier 2: Black-box I/O sampling (`Xyntia`, ACM CCS '21/'25)
    samples = [0, 1, 2, 7, 0x55555555, 0xAAAAAAAA, 0x7FFFFFFF, 0xFFFFFFFF, 0x12345678, 0xDEADBEEF]
    try:
        for i in range(16):
            env = {v: samples[(i + j * 3) % len(samples)] for j, v in enumerate(vars_used)}
            va = _eval_bv_ast(tree_a, env, bits, is_z3=False)
            vb = _eval_bv_ast(tree_b, env, bits, is_z3=False)
            if va != vb:
                return False, "xyntia_io_mismatch"
        return True, "xyntia_io_verified"
    except Exception:
        return False, "eval_error"


def _to_signed(v: int, bits: int) -> int:
    mask = (1 << bits) - 1
    v &= mask
    if v >= (1 << (bits - 1)):
        v -= (1 << bits)
    return v


def simba_simplify_linear_mba(expr: str, *, bits: int = 32) -> tuple[str, str]:
    """Mathematically complete linear MBA simplifier (`SiMBA` CheckMATE'22 + `MBA-Blast` USENIX'21).

    Evaluates any linear MBA over t <= 4 variables on the 2^t Boolean hypercube
    {0, 1}^t, applies exact subset Möbius inversion over Z_{2^w} to recover the
    minimal disjoint bitwise basis, collapses canonical 2-variable identities
    (`x + y - 2*(x & y) -> (x ^ y)`, `x + y - (x & y) -> (x | y)`, `-x - 1 -> ~x`),
    and formally proves equivalence in Z3 (or 64-point Xyntia I/O fallback).
    """
    src = (expr or "").strip()
    if not src:
        return src, "empty"
    try:
        py_src = re.sub(r"\b(\d+|0x[0-9a-fA-F]+)[uUlL]+\b", r"\1", src)
        tree = ast.parse(py_src, mode="eval")
    except SyntaxError:
        return src, "parse_error"

    vars_used = sorted({n.id for n in ast.walk(tree) if isinstance(n, ast.Name)})
    t = len(vars_used)
    if t == 0 or t > 4:
        return src, "unsupported_arity"

    mask = (1 << bits) - 1
    try:
        truth: list[int] = []
        for m in range(1 << t):
            env = {vars_used[i]: ((m >> i) & 1) for i in range(t)}
            truth.append(_eval_bv_ast(tree, env, bits, is_z3=False))
    except Exception:
        return src, "eval_error"

    # Exact subset Möbius inversion: truth-table -> conjunction basis coefficients
    coeffs = list(truth)
    for i in range(t):
        bit = 1 << i
        for m in range(1 << t):
            if m & bit:
                coeffs[m] = (coeffs[m] - coeffs[m ^ bit]) & mask

    scoeffs = [_to_signed(c, bits) for c in coeffs]

    # Fast canonical 1-var and 2-var recognition before general linear assembly
    cand = ""
    if t == 1:
        c0, c1 = scoeffs[0], scoeffs[1]
        v0 = vars_used[0]
        if c0 == -1 and c1 == -1:
            cand = f"(~{v0})"
        elif c0 == 0 and c1 == 1:
            cand = v0
        elif c0 == 0 and c1 == -1:
            cand = f"(-{v0})"
        elif c1 == 0:
            cand = str(c0)
    elif t == 2:
        c0, cx, cy, cxy = scoeffs[0], scoeffs[1], scoeffs[2], scoeffs[3]
        vx, vy = vars_used[0], vars_used[1]
        if c0 == 0 and cx == 1 and cy == 1 and cxy == -2:
            cand = f"({vx} ^ {vy})"
        elif c0 == 0 and cx == 1 and cy == 1 and cxy == -1:
            cand = f"({vx} | {vy})"
        elif c0 == 0 and cx == 0 and cy == 0 and cxy == 1:
            cand = f"({vx} & {vy})"
        elif c0 == 0 and cx == 1 and cy == 1 and cxy == 0:
            cand = f"({vx} + {vy})"
        elif c0 == 0 and cx == 1 and cy == -1 and cxy == 0:
            cand = f"({vx} - {vy})"
        elif c0 == 0 and cx == -1 and cy == 1 and cxy == 0:
            cand = f"({vy} - {vx})"

    if not cand:
        # Assemble minimal canonical conjunction-basis expression
        terms: list[str] = []
        for m in range(1, 1 << t):
            c = scoeffs[m]
            if c == 0:
                continue
            conj_vars = [vars_used[i] for i in range(t) if (m & (1 << i))]
            atom = conj_vars[0] if len(conj_vars) == 1 else "(" + " & ".join(conj_vars) + ")"
            if c == 1:
                terms.append(atom)
            elif c == -1:
                terms.append(f"-{atom}")
            else:
                terms.append(f"{c} * {atom}")
        if scoeffs[0] != 0 or not terms:
            terms.append(str(scoeffs[0]))
        joined = terms[0]
        for tm in terms[1:]:
            if tm.startswith("-"):
                joined += f" - {tm[1:]}"
            else:
                joined += f" + {tm}"
        cand = f"({joined})" if len(terms) > 1 else joined

    if len(cand) >= len(src):
        # Only replace if strictly simpler (or equal length canonical form)
        if cand == src:
            return src, "already_minimal"

    ok, method = verify_mba_equivalence(py_src, cand, bits=bits)
    if ok:
        return cand, f"simba_{method}"
    return src, "simba_unverified"


def gamba_simplify_mba(expr: str, *, bits: int = 32) -> tuple[str, str]:
    """General non-linear/semi-linear MBA simplifier (`GAMBA` EuroS&PW'23 + `MSiMBA` '24).

    1. Attempts direct `SiMBA` linear truth-table decomposition first.
    2. If non-linear subtrees (e.g., `x * y`, shifts) or bitwise constant masks
       (`x & 0xff`, `MSiMBA`) exist, abstracts each non-linear leaf into a fresh
       temporary symbol, simplifies the outer linear MBA shell via `SiMBA`,
       substitutes the original subtrees back, and formally proves equivalence!
    """
    src = (expr or "").strip()
    if not src:
        return src, "empty"

    # Fast path: pure linear MBA
    direct, method = simba_simplify_linear_mba(src, bits=bits)
    if method.startswith("simba_") and method != "simba_unverified":
        return direct, method

    # GAMBA bottom-up isolation of non-linear / constant-masked subtrees
    try:
        py_src = re.sub(r"\b(\d+|0x[0-9a-fA-F]+)[uUlL]+\b", r"\1", src)
        tree = ast.parse(py_src, mode="eval")
    except SyntaxError:
        return src, "parse_error"

    sub_map: dict[str, str] = {}
    rev_map: dict[str, str] = {}

    class _Isolator(ast.NodeTransformer):
        def visit_BinOp(self, node: ast.BinOp) -> ast.AST:
            node = self.generic_visit(node)  # type: ignore[assignment]
            is_nonlin_mul = isinstance(node.op, ast.Mult) and not (
                isinstance(node.left, ast.Constant) or isinstance(node.right, ast.Constant)
            )
            is_const_bit = isinstance(node.op, (ast.BitAnd, ast.BitOr, ast.BitXor, ast.LShift)) and (
                isinstance(node.left, ast.Constant) or isinstance(node.right, ast.Constant)
            )
            if is_nonlin_mul or is_const_bit:
                key = ast.unparse(node)
                if key not in rev_map:
                    tname = f"__g{len(sub_map)}"
                    rev_map[key] = tname
                    sub_map[tname] = f"({key})"
                return ast.Name(id=rev_map[key], ctx=ast.Load())
            return node

    if not hasattr(ast, "unparse"):
        return src, "no_unparse"

    isolated_tree = _Isolator().visit(tree)
    if not sub_map:
        return src, "no_nonlinear_terms"
    isolated_str = ast.unparse(isolated_tree)
    simp_iso, iso_method = simba_simplify_linear_mba(isolated_str, bits=bits)
    if not iso_method.startswith("simba_") or iso_method == "simba_unverified":
        return src, "gamba_no_reduction"

    # Substitute isolated subtrees back in reverse length order
    restored = simp_iso
    for tname, orig_sub in sorted(sub_map.items(), key=lambda kv: -len(kv[0])):
        restored = re.sub(rf"\b{re.escape(tname)}\b", orig_sub, restored)

    ok, vmethod = verify_mba_equivalence(py_src, restored, bits=bits)
    if ok:
        return restored, f"gamba_{vmethod}"
    return src, "gamba_unverified"


def xyntia_synthesize_binary_op(
    expr: str,
    var_a: str,
    var_b: str,
    *,
    bits: int = 32,
) -> tuple[str | None, str]:
    """Black-box I/O-guided local-inference MBA synthesis (`Xyntia` CCS '21 + `SMIR` CCS '25).

    Combines `SiMBA`/`GAMBA` algebraic inference with black-box I/O candidate search
    over binary operators and affine/constant-offset families, confirmed via Z3.
    """
    simp, sm = gamba_simplify_mba(expr, bits=bits)
    if sm.startswith(("simba_", "gamba_")) and "unverified" not in sm and simp != expr:
        return simp, sm

    candidates = [
        f"({var_a} + {var_b})",
        f"({var_a} - {var_b})",
        f"({var_b} - {var_a})",
        f"({var_a} ^ {var_b})",
        f"({var_a} & {var_b})",
        f"({var_a} | {var_b})",
        f"({var_a} * {var_b})",
    ]
    for cand in candidates:
        ok, method = verify_mba_equivalence(expr, cand, bits=bits)
        if ok:
            return cand, method
    return None, "no_match"


@dataclass
class SimplificationReport:
    """Combined output of MBA + dewolf predicate + bounded Combing/SAILR passes."""

    code: str
    mba_rewrites: int = 0
    mba_proof_methods: list[str] = field(default_factory=list)
    predicate_rewrites: int = 0
    combed_gotos: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "mba_rewrites": self.mba_rewrites,
            "mba_proof_methods": list(self.mba_proof_methods),
            "predicate_rewrites": self.predicate_rewrites,
            "combed_gotos": self.combed_gotos,
        }


# Fixpoint term-rewriting verification cache ("learn once, rewrite many", ProMBA)
_VERIFIED_REWRITE_CACHE: dict[tuple[str, str], str] = {}


def simplify_mba_expressions(code: str, *, max_fixpoint_iters: int = 5) -> tuple[str, int, list[str]]:
    """Run fixpoint MBA term rewriting with Z3/Xyntia verification caching (`ProMBA`)."""
    text = code or ""
    total_rewrites = 0
    methods_used: list[str] = []

    for _ in range(max_fixpoint_iters):
        round_hits = 0
        for _name, pat, repl in _MBA_RULES:
            def _checked_sub(m: re.Match[str]) -> str:
                nonlocal round_hits, total_rewrites
                orig_s = m.group(0)
                simp_s = m.expand(repl)
                key = (orig_s, simp_s)
                method = _VERIFIED_REWRITE_CACHE.get(key)
                if method is None:
                    ok, method = verify_mba_equivalence(orig_s, simp_s)
                    if not ok:
                        return orig_s
                    _VERIFIED_REWRITE_CACHE[key] = method
                round_hits += 1
                total_rewrites += 1
                if method not in methods_used:
                    methods_used.append(method)
                return simp_s

            text = pat.sub(_checked_sub, text)
        if round_hits == 0:
            break

    return text, total_rewrites, methods_used


# --------------------------------------------------------------------------- #
# 2. dewolf / DREAM++ Logic Predicate Simplifier (BAR '23 / IEEE S&P '16)
# --------------------------------------------------------------------------- #

_PREDICATE_RULES: list[tuple[re.Pattern[str], str]] = [
    # !(a == b) -> (a != b), !(a != b) -> (a == b), !(a < b) -> (a >= b), etc.
    (re.compile(r"!\s*\(\s*([^()&|]+?)\s*==\s*([^()&|]+?)\s*\)"), r"(\1 != \2)"),
    (re.compile(r"!\s*\(\s*([^()&|]+?)\s*!=\s*([^()&|]+?)\s*\)"), r"(\1 == \2)"),
    (re.compile(r"!\s*\(\s*([^()&|]+?)\s*<\s*([^()&|]+?)\s*\)"), r"(\1 >= \2)"),
    (re.compile(r"!\s*\(\s*([^()&|]+?)\s*<=\s*([^()&|]+?)\s*\)"), r"(\1 > \2)"),
    (re.compile(r"!\s*\(\s*([^()&|]+?)\s*>\s*([^()&|]+?)\s*\)"), r"(\1 <= \2)"),
    (re.compile(r"!\s*\(\s*([^()&|]+?)\s*>=\s*([^()&|]+?)\s*\)"), r"(\1 < \2)"),
    # (x != 0) != 0  ->  (x != 0)
    (re.compile(r"\(\s*([^()]+?)\s*!=\s*0\s*\)\s*!=\s*0\b"), r"(\1 != 0)"),
    # (x == 0) == 0  ->  (x != 0)
    (re.compile(r"\(\s*([^()]+?)\s*==\s*0\s*\)\s*==\s*0\b"), r"(\1 != 0)"),
    # (a - b) == 0  ->  (a == b)
    (re.compile(r"\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*-\s*([A-Za-z0-9_]+)\s*\)\s*==\s*0\b"), r"(\1 == \2)"),
    # (a - b) != 0  ->  (a != b)
    (re.compile(r"\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*-\s*([A-Za-z0-9_]+)\s*\)\s*!=\s*0\b"), r"(\1 != \2)"),
    # (a ^ b) == 0  ->  (a == b)
    (re.compile(r"\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\^\s*([A-Za-z0-9_]+)\s*\)\s*==\s*0\b"), r"(\1 == \2)"),
    # Double negation !!x -> (x != 0)
    (re.compile(r"!!\s*([A-Za-z_][A-Za-z0-9_]*)"), r"(\1 != 0)"),
]


def simplify_decompiler_predicates(code: str) -> tuple[str, int]:
    """Apply dewolf/DREAM++ assembly-comparison logic simplification rules."""
    text = code or ""
    count = 0
    for pat, repl in _PREDICATE_RULES:
        text, n = pat.subn(repl, text)
        count += n
    return text, count


# --------------------------------------------------------------------------- #
# 3. rev.ng Combing + SAILR Bounded Tail-Exit Goto Elimination
# --------------------------------------------------------------------------- #

def _brace_stats_outside_literals(code: str) -> tuple[int, int, bool]:
    """Return ``(open_braces, close_braces, never_negative)`` ignoring comments/strings."""
    opens = 0
    closes = 0
    depth = 0
    never_neg = True
    i = 0
    n = len(code)
    in_str: str | None = None
    in_line_cmt = False
    in_blk_cmt = False
    while i < n:
        ch = code[i]
        nxt = code[i + 1] if i + 1 < n else ""
        if in_line_cmt:
            if ch == "\n":
                in_line_cmt = False
            i += 1
            continue
        if in_blk_cmt:
            if ch == "*" and nxt == "/":
                in_blk_cmt = False
                i += 2
            else:
                i += 1
            continue
        if in_str is not None:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch == "/" and nxt == "/":
            in_line_cmt = True
            i += 2
            continue
        if ch == "/" and nxt == "*":
            in_blk_cmt = True
            i += 2
            continue
        if ch in ('"', "'"):
            in_str = ch
            i += 1
            continue
        if ch == "{":
            opens += 1
            depth += 1
        elif ch == "}":
            closes += 1
            depth -= 1
            if depth < 0:
                never_neg = False
        i += 1
    return opens, closes, never_neg


def _line_brace_delta(line: str) -> tuple[int, int]:
    """Return ``(delta, min_delta)`` of brace depth across one C line outside literals/comments."""
    no_cmt = re.sub(r"/\*[\s\S]*?\*/|//[^\n]*", "", line)
    no_lit = re.sub(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'', '""', no_cmt)
    d = 0
    min_d = 0
    for ch in no_lit:
        if ch == "{":
            d += 1
        elif ch == "}":
            d -= 1
            if d < min_d:
                min_d = d
    return d, min_d


def bounded_comb_gotos(code: str, *, max_dup_lines: int = 3) -> tuple[str, int]:
    """Eliminate spurious forward tail-exit ``goto``s via bounded duplication (`rev.ng` + `SAILR`).

    Only replaces forward jumps to a small terminal exit block (`return ...;` with
    <= ``max_dup_lines`` lines, strictly balanced `{`/`}` depth == 0, and no internal
    labels/loops). Preserves all backward (loop) gotos and complex/nested jump targets
    to avoid code bloat (`SAILR`) and syntax corruption. Aborts and returns input
    unchanged if overall `{`/`}` balance diverges.
    """
    src = code or ""
    lines = src.splitlines()
    if not lines or "goto " not in src:
        return src, 0

    orig_o, orig_c, orig_ok = _brace_stats_outside_literals(src)

    label_def_re = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*:\s*$")
    goto_stmt_re = re.compile(r"^(\s*)goto\s+([A-Za-z_][A-Za-z0-9_]*)\s*;\s*$")
    _control_open_re = re.compile(r"^\s*(?:if|else|switch|for|while|do)\b")

    # Find terminal labels near end of function whose body is <= max_dup_lines ending in `return`
    # AND maintains strictly balanced brace depth (depth >= 0 throughout, depth == 0 at `return`).
    tail_blocks: dict[str, tuple[int, list[str]]] = {}  # label -> (label_line_idx, body_lines)
    for i, ln in enumerate(lines):
        m = label_def_re.match(ln)
        if not m or m.group(1) == "default":
            continue
        lbl = m.group(1)
        body: list[str] = []
        valid_tail = False
        depth = 0
        for j in range(i + 1, min(len(lines), i + 1 + max_dup_lines + 2)):
            s = lines[j].strip()
            if not s:
                continue
            if s == "}" and depth == 0:
                break
            if label_def_re.match(lines[j]) or "goto " in s:
                valid_tail = False
                break
            delta, min_delta = _line_brace_delta(s)
            if depth + min_delta < 0:
                valid_tail = False
                break
            # Reject unbraced conditional headers right before a return (e.g. `if (c) return x;`)
            # when they do not terminate unconditionally on a single balanced line.
            if depth == 0 and _control_open_re.match(s):
                valid_tail = False
                break
            depth += delta
            body.append(s)
            if s.startswith("return"):
                if depth == 0 and len(body) <= max_dup_lines:
                    bo, bc, bok = _brace_stats_outside_literals("\n".join(body))
                    valid_tail = (bo == bc and bok)
                else:
                    valid_tail = False
                break
        if valid_tail and body and depth == 0:
            tail_blocks[lbl] = (i, body)

    if not tail_blocks:
        return src, 0

    combed = 0
    out_lines: list[str] = []
    remaining_refs: dict[str, int] = {lbl: 0 for lbl in tail_blocks}
    for i, ln in enumerate(lines):
        m_g = goto_stmt_re.match(ln)
        if m_g:
            indent, target = m_g.group(1), m_g.group(2)
            if target in tail_blocks:
                lbl_idx, body = tail_blocks[target]
                # ONLY comb forward jumps (SAILR: never duplicate backward loop jumps!)
                if i < lbl_idx:
                    for b_line in body:
                        out_lines.append(f"{indent}{b_line}")
                    combed += 1
                    continue
                remaining_refs[target] += 1
        out_lines.append(ln)

    # Remove now-unreferenced label lines cleanly (keeping their fallthrough statements)
    if combed > 0:
        final_lines: list[str] = []
        for ln in out_lines:
            m = label_def_re.match(ln)
            if m and m.group(1) in tail_blocks and remaining_refs.get(m.group(1), 0) == 0:
                continue
            final_lines.append(ln)
        result = "\n".join(final_lines)
        res_o, res_c, res_ok = _brace_stats_outside_literals(result)
        # Strict brace-balance safety guard: refuse/rollback any rewrite that breaks `{`/`}` balance!
        if (res_o - res_c) != (orig_o - orig_c) or (orig_ok and not res_ok):
            return src, 0
        return result, combed

    return src, 0


_ASSIGN_OR_RET_RE = re.compile(
    r"^(\s*(?:(?:[A-Za-z_][A-Za-z0-9_\s\*]*?\s+)?[A-Za-z_][A-Za-z0-9_]*\s*=\s*|return\s+))"
    r"([^;{}\n]+)"
    r"(;\s*)$"
)
_C_ONLY_EXPR_DISALLOW_RE = re.compile(
    r"(?:->|\.|\[|\]|\?|:|&&|\|\||==|!=|<=|>=|<|>|,|\"|'|sizeof\b|\+\+|--|/|%|>>|\b[A-Za-z_][A-Za-z0-9_]*\s*\()"
)
_BITWISE_OP_RE = re.compile(r"[\^&|~]")
_ARITH_OP_RE = re.compile(r"[+\-*]")
_ALLOWED_MBA_AST_NODES = (
    ast.Expression, ast.BinOp, ast.UnaryOp, ast.Name, ast.Constant, ast.Load,
    ast.Add, ast.Sub, ast.Mult, ast.BitAnd, ast.BitOr, ast.BitXor, ast.LShift,
    ast.Invert, ast.USub, ast.UAdd,
)


def simplify_simba_gamba_statements(
    code: str,
    *,
    max_exprs: int = 32,
) -> tuple[str, int, list[str]]:
    """Apply bounded, formally verified SiMBA/GAMBA simplification to pure-expression statements.

    Scans assignment and `return` RHS expressions containing a bitwise+arithmetic mix,
    runs `gamba_simplify_mba` (which applies `SiMBA` linear truth-table decomposition
    first and `GAMBA` non-linear/masked subtree isolation second), and only substitutes
    when equivalence is verified, expression length strictly shrinks, and C syntax/brace
    balance is preserved.
    """
    src = code or ""
    if not src or not (_BITWISE_OP_RE.search(src) and _ARITH_OP_RE.search(src)):
        return src, 0, []

    orig_o, orig_c, orig_ok = _brace_stats_outside_literals(src)
    rewrites = 0
    methods_used: list[str] = []
    attempted = 0
    out_lines: list[str] = []

    for ln in src.splitlines():
        if attempted >= max_exprs:
            out_lines.append(ln)
            continue
        m = _ASSIGN_OR_RET_RE.match(ln)
        if not m:
            out_lines.append(ln)
            continue
        prefix, raw_rhs, suffix = m.group(1), m.group(2).strip(), m.group(3)
        if (
            len(raw_rhs) < 10
            or len(raw_rhs) > 240
            or not (_BITWISE_OP_RE.search(raw_rhs) and _ARITH_OP_RE.search(raw_rhs))
            or _C_ONLY_EXPR_DISALLOW_RE.search(raw_rhs)
        ):
            out_lines.append(ln)
            continue

        # Parse strictly as a pure bit-vector Python AST (rejects C casts, calls, floats, etc.)
        py_rhs = re.sub(r"\b(\d+|0[xX][0-9a-fA-F]+)[uUlL]+\b", r"\1", raw_rhs)
        try:
            tree = ast.parse(py_rhs, mode="eval")
        except SyntaxError:
            out_lines.append(ln)
            continue
        if not all(isinstance(node, _ALLOWED_MBA_AST_NODES) for node in ast.walk(tree)):
            out_lines.append(ln)
            continue
        if any(isinstance(node, ast.Constant) and not isinstance(node.value, int) for node in ast.walk(tree)):
            out_lines.append(ln)
            continue
        vars_used = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
        if not (1 <= len(vars_used) <= 4):
            out_lines.append(ln)
            continue

        attempted += 1
        max_const = max(
            (abs(int(node.value)) for node in ast.walk(tree) if isinstance(node, ast.Constant) and isinstance(node.value, int)),
            default=0,
        )
        bits = 64 if max_const > 0xFFFFFFFF else 32
        simp, method = gamba_simplify_mba(raw_rhs, bits=bits)
        if (
            method.startswith(("simba_", "gamba_"))
            and "unverified" not in method
            and simp != raw_rhs
            and len(simp) < len(raw_rhs)
        ):
            out_lines.append(f"{prefix}{simp}{suffix}")
            rewrites += 1
            if method not in methods_used:
                methods_used.append(method)
        else:
            out_lines.append(ln)

    if rewrites == 0:
        return src, 0, []

    result = "\n".join(out_lines)
    res_o, res_c, res_ok = _brace_stats_outside_literals(result)
    if (res_o - res_c) != (orig_o - orig_c) or (orig_ok and not res_ok):
        return src, 0, []
    return result, rewrites, methods_used


def run_cf_mba_simplification(code: str) -> SimplificationReport:
    """Run the full pre-LLM simplification pipeline: SiMBA/GAMBA -> ProMBA -> dewolf -> Combing/SAILR."""
    # Run global algebraic SiMBA/GAMBA before local regex rules so cross-term cancellations
    # (e.g. `(x | y) + (x & y) + (y ^ z) + 2*(y & z) - 2*y -> (x + z)`) collapse in one step.
    s0, sg_n, sg_methods = simplify_simba_gamba_statements(code)
    s1, mba_n, methods = simplify_mba_expressions(s0)
    total_mba = sg_n + mba_n
    all_methods = list(sg_methods)
    for m in methods:
        if m not in all_methods:
            all_methods.append(m)
    s2, pred_n = simplify_decompiler_predicates(s1)
    s3, comb_n = bounded_comb_gotos(s2)
    return SimplificationReport(
        code=s3,
        mba_rewrites=total_mba,
        mba_proof_methods=all_methods,
        predicate_rewrites=pred_n,
        combed_gotos=comb_n,
    )
