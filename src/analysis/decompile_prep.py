"""Pre-LLM decompilation normalization, complexity routing, readability & semantic guards.

Synthesizes verified techniques from global reverse-engineering research labs:
  - **DEFLATE-D** (Fraunhofer FKIE / Univ. of Bonn, SURE '26): Deterministic
    decompiler-output token compression stripping boilerplate comments, stack-canary
    noise, excess whitespace, and redundant casts with zero semantic loss.
  - **Halstead Complexity Routing** (Univ. of Zaragoza + Ruhr Univ. Bochum, NDSS
    BAR '26): Halstead difficulty/volume predicts LLM decompilation difficulty far
    better than cyclomatic complexity, enabling adaptive model routing.
  - **Structured Loop & Jump Pre-Hints** (SJTU/Tsinghua ALT4Decompile '25, HIT
    ReF Decompile '25, ASU SAILR USENIX Sec '24): Extracts loop hierarchy, branch
    structure, goto polarity (forward exit vs. backward loop), and magic constants.
  - **R2I Readability Metric** (SKKU, ACM FSE '24): Decompilation-specific
    structural readability scorer penalizing raw decompiler artifacts (`param_`,
    `uVar`, `FUN_`, `goto`, pointer-cast chains) and rewarding clean idiomatic C.
  - **D-LiFT Lexicographic D-Score** (Purdue + ASU, NDSS '26): Strict accuracy-gated
    candidate ranking (Compile -> Behavioral Equivalence -> Structural Diff -> R2I
    Readability) so prettier rewrites can NEVER outrank semantically faithful code.
  - **DeGPT MSSC Semantic Guard** (IIE-CAS, NDSS '24) for **SK²Decompile** (SUSTech
    + HKPolyU, ICLR '26) Phase-2 naming: checks token order and consistent identifier
    substitutions before further independent behavioral comparison.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any


# --------------------------------------------------------------------------- #
# String/Comment-safe tokenization helpers
# --------------------------------------------------------------------------- #

_C_KEYWORDS = frozenset({
    "auto", "break", "case", "char", "const", "continue", "default", "do",
    "double", "else", "enum", "extern", "float", "for", "goto", "if",
    "inline", "int", "long", "register", "restrict", "return", "short",
    "signed", "sizeof", "static", "struct", "switch", "typedef", "union",
    "unsigned", "void", "volatile", "while", "_Bool",
})

_CF_KEYWORDS = frozenset({
    "if", "else", "for", "while", "do", "switch", "case", "default",
    "return", "break", "continue", "goto",
})

_MULTI_OPS = (
    "<<=", ">>=", "==", "!=", "<=", ">=", "&&", "||", "<<", ">>",
    "->", "++", "--", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=",
)

_TOKEN_RE = re.compile(
    r'"(?:\\.|[^"\\])*"'          # string literal
    r"|'(?:\\.|[^'\\])*'"         # char literal
    r"|/\*[\s\S]*?\*/"            # block comment
    r"|//[^\n]*"                  # line comment
    r"|0[xX][0-9a-fA-F]+[uUlL]*"  # hex literal
    r"|\b\d+(?:\.\d+)?[uUlLfF]*"  # dec/float literal
    r"|[A-Za-z_][A-Za-z0-9_]*"    # identifier / keyword
    r"|<<=|>>=|==|!=|<=|>=|&&|\|\||<<|>>|->|\+\+|--|\+=|-=|\*=|/=|%=|&=|\|=|\^="
    r"|[+\-*/%&|^~!<>=?:,;()\[\]{}.]"
)

_DECOMPILER_WARNING_COMMENT_RE = re.compile(
    r"/\*\s*(?:WARNING:|Function start|Frame size|Stack frame|DWARF|Decompiled by)[\s\S]*?\*/",
    re.IGNORECASE,
)
_IDA_BANNER_LINE_RE = re.compile(r"^\s*//-+\s*\([0-9A-Fa-f]+\)\s*-+\s*$")
_CANARY_INIT_RE = re.compile(
    r"^\s*(?:.*(?:in_FS_OFFSET|__readfsqword|__readgsqword)\s*(?:\+\s*0x28|\(\s*0x28u?\s*\)).*|"
    r"(?:unsigned\s+)?(?:long|int64_t|uint64_t|__int64)\s+in_[FG]S_OFFSET)\s*;\s*$"
)
_CANARY_CHECK_BLOCK_RE = re.compile(
    r"if\s*\([^\n]*(?:in_FS_OFFSET|in_GS_OFFSET|__readfsqword|__readgsqword)[^\n]*\)\s*\{?\s*"
    r"(?:/\*[\s\S]*?\*/\s*)?__stack_chk_fail\s*\(\s*\)\s*;\s*\}?",
    re.S,
)
_STACK_CHK_LINE_RE = re.compile(r"^\s*(?:/\*.*?\*/\s*)?__stack_chk_fail\s*\(\s*\)\s*;\s*$")
_REDUNDANT_CAST_RE = re.compile(
    r"\(\s*(int|uint|long|ulong|char|byte|short|uint32_t|int32_t|uint64_t|int64_t|size_t)\s*\)\s*\(\s*\1\s*\)"
)
_NOOP_STMT_RE = re.compile(r"^\s*\(\s*void\s*\)\s*0\s*;\s*$")

# Decompiler artifact identifier patterns (Ghidra + IDA Pro)
_ARTIFACT_IDENT_RE = re.compile(
    r"^(?:FUN_[0-9A-Fa-f]+|sub_[0-9A-Fa-f]+|DAT_[0-9A-Fa-f]+|PTR_[0-9A-Fa-f]+|"
    r"LAB_[0-9A-Fa-f]+|loc_[0-9A-Fa-f]+|unk_[0-9A-Fa-f]+|byte_[0-9A-Fa-f]+|"
    r"dword_[0-9A-Fa-f]+|qword_[0-9A-Fa-f]+|off_[0-9A-Fa-f]+|"
    r"param_\d+|local_[0-9A-Fa-f]+|extraout_\w+|in_[A-Z0-9_]+|"
    r"[iuclpbdfsu]Var\d+|auStack_\w+|abStack_\w+|acStack_\w+|"
    r"undefined\d*|ulonglong|longlong|uint|ushort|uchar|byte|"
    r"CONCAT\d+|SUB\d+|ZEXT\d+|SEXT\d+|CARRY\d+|SBORROW\d+|"
    r"__int64|__int32|__int16|__int8|_BYTE|_WORD|_DWORD|_QWORD|"
    r"v\d+|a\d+|result)$"
)

_UGLY_PTR_CAST_RE = re.compile(
    r"\*\s*\(\s*[A-Za-z_][A-Za-z0-9_\s]*\*\s*\)\s*\([^)]*[+-][^)]*\)"
)
_RAW_LABEL_RE = re.compile(r"\b(?:LAB|loc|code_r)_[0-9A-Fa-f]+\b")


# --------------------------------------------------------------------------- #
# 1. DEFLATE-D Deterministic Pre-LLM Token Compression
# --------------------------------------------------------------------------- #

@dataclass
class DeflateResult:
    """Result of deterministic DEFLATE-D compression on raw decompiler output."""

    code: str
    original_chars: int
    deflated_chars: int
    original_est_tokens: int
    deflated_est_tokens: int
    saved_pct: float
    removed_warnings: int = 0
    removed_canary_snippets: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "original_chars": self.original_chars,
            "deflated_chars": self.deflated_chars,
            "original_est_tokens": self.original_est_tokens,
            "deflated_est_tokens": self.deflated_est_tokens,
            "saved_pct": round(self.saved_pct, 2),
            "removed_warnings": self.removed_warnings,
            "removed_canary_snippets": self.removed_canary_snippets,
        }


def _est_tokens(text: str) -> int:
    if not text:
        return 0
    return max(1, (len(text) + 3) // 4)


def _collapse_spaces_outside_strings(line: str) -> str:
    """Collapse internal horizontal whitespace runs without touching string/char literals."""
    leading = len(line) - len(line.lstrip(" \t"))
    indent_units = leading // 2 if leading else 0
    # Normalize verbose 4/8-space decompiler indents down to compact 2-space indents
    if line[:leading].count("\t") > 0:
        indent = " " * (line[:leading].count("\t") * 2)
    else:
        indent = " " * min(indent_units, 12)
    body = line[leading:].rstrip()
    if not body:
        return ""

    out: list[str] = []
    i = 0
    n = len(body)
    in_str: str | None = None
    prev_space = False
    while i < n:
        ch = body[i]
        if in_str is not None:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                i += 1
                out.append(body[i])
            elif ch == in_str:
                in_str = None
            prev_space = False
        else:
            if ch in ('"', "'"):
                in_str = ch
                out.append(ch)
                prev_space = False
            elif ch in (" ", "\t"):
                if not prev_space:
                    out.append(" ")
                    prev_space = True
            else:
                out.append(ch)
                prev_space = False
        i += 1
    return indent + "".join(out)


def deflate_decompiled_c(code: str) -> DeflateResult:
    """Apply deterministic DEFLATE-D compression to Ghidra/IDA pseudocode.

    Preserves 100% of executable semantics, numeric constants, string literals,
    and variable/type widths while stripping non-semantic token overhead:
      1. Ghidra/IDA warning/banner comments
      2. Stack-canary boilerplate (`in_FS_OFFSET + 0x28`, `__stack_chk_fail`)
      3. Redundant identical casts `(int)(int)` and `(void)0;` no-ops
      4. Redundant blank lines & excessive indentation/horizontal whitespace
    """
    orig = code or ""
    if not orig.strip():
        return DeflateResult(
            code=orig,
            original_chars=len(orig),
            deflated_chars=len(orig),
            original_est_tokens=_est_tokens(orig),
            deflated_est_tokens=_est_tokens(orig),
            saved_pct=0.0,
        )

    removed_warnings = 0
    removed_canaries = 0

    text, n_warn = _DECOMPILER_WARNING_COMMENT_RE.subn("", orig)
    removed_warnings += n_warn

    text, n_can_blk = _CANARY_CHECK_BLOCK_RE.subn("", text)
    removed_canaries += n_can_blk

    text = _REDUNDANT_CAST_RE.sub(r"(\1)", text)

    cleaned_lines: list[str] = []
    prev_blank = False
    for raw_line in text.splitlines():
        if _IDA_BANNER_LINE_RE.match(raw_line):
            removed_warnings += 1
            continue
        if _CANARY_INIT_RE.match(raw_line) or _STACK_CHK_LINE_RE.match(raw_line):
            removed_canaries += 1
            continue
        if _NOOP_STMT_RE.match(raw_line):
            continue
        compact = _collapse_spaces_outside_strings(raw_line)
        if not compact:
            if not prev_blank and cleaned_lines:
                cleaned_lines.append("")
                prev_blank = True
            continue
        cleaned_lines.append(compact)
        prev_blank = False

    deflated = "\n".join(cleaned_lines).strip()
    orig_chars = len(orig)
    new_chars = len(deflated)
    orig_toks = _est_tokens(orig)
    new_toks = _est_tokens(deflated)
    saved = ((orig_chars - new_chars) / orig_chars * 100.0) if orig_chars > 0 else 0.0

    return DeflateResult(
        code=deflated,
        original_chars=orig_chars,
        deflated_chars=new_chars,
        original_est_tokens=orig_toks,
        deflated_est_tokens=new_toks,
        saved_pct=max(0.0, saved),
        removed_warnings=removed_warnings,
        removed_canary_snippets=removed_canaries,
    )


# --------------------------------------------------------------------------- #
# 2. Halstead Complexity Metrics & Adaptive Model Routing (NDSS BAR '26)
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class HalsteadMetrics:
    """Halstead software science metrics for a decompiled C function."""

    distinct_operators: int
    distinct_operands: int
    total_operators: int
    total_operands: int
    vocabulary: int
    length: int
    volume: float
    difficulty: float
    effort: float
    tier: str  # simple | moderate | complex

    def as_dict(self) -> dict[str, Any]:
        return {
            "n1": self.distinct_operators,
            "n2": self.distinct_operands,
            "N1": self.total_operators,
            "N2": self.total_operands,
            "vocabulary": self.vocabulary,
            "length": self.length,
            "volume": round(self.volume, 2),
            "difficulty": round(self.difficulty, 2),
            "effort": round(self.effort, 2),
            "tier": self.tier,
        }


def compute_halstead_metrics(code: str) -> HalsteadMetrics:
    """Compute Halstead complexity metrics over a C function body."""
    operators: list[str] = []
    operands: list[str] = []

    for tok in _TOKEN_RE.findall(code or ""):
        if tok.startswith("//") or tok.startswith("/*"):
            continue
        if tok.startswith('"') or tok.startswith("'"):
            operands.append(tok)
        elif tok[0].isdigit():
            operands.append(tok)
        elif tok in _C_KEYWORDS:
            operators.append(tok)
        elif tok[0].isalpha() or tok[0] == "_":
            operands.append(tok)
        else:
            operators.append(tok)

    n1 = len(set(operators))
    n2 = len(set(operands))
    N1 = len(operators)
    N2 = len(operands)
    vocab = n1 + n2
    length = N1 + N2
    volume = float(length) * math.log2(max(vocab, 2)) if length > 0 else 0.0
    difficulty = (n1 / 2.0) * (N2 / max(n2, 1)) if n1 > 0 else 0.0
    effort = difficulty * volume

    if difficulty < 14.0 and volume < 350.0:
        tier = "simple"
    elif difficulty < 32.0 and volume < 1400.0:
        tier = "moderate"
    else:
        tier = "complex"

    return HalsteadMetrics(
        distinct_operators=n1,
        distinct_operands=n2,
        total_operators=N1,
        total_operands=N2,
        vocabulary=vocab,
        length=length,
        volume=volume,
        difficulty=difficulty,
        effort=effort,
        tier=tier,
    )


def select_model_for_complexity(
    metrics: HalsteadMetrics,
    *,
    primary_model: str,
    fast_model: str,
    default_thinking: str = "max",
    adaptive_routing: bool = False,
    is_main: bool = False,
) -> tuple[str, str]:
    """Select (model_id, thinking_effort) guided by Halstead complexity tier.

    Per NDSS BAR '26 (*Does Representation Matter?*), Halstead difficulty/volume
    accurately predicts LLM decompilation difficulty: trivial leaf functions can
    be reconstructed rapidly by the fast open reasoning model while high-Halstead
    crypto/parser/main logic always gets the flagship max-thinking model.
    """
    if not adaptive_routing or is_main or not fast_model:
        return primary_model, default_thinking
    if metrics.tier == "simple":
        fast_thinking = "high" if default_thinking == "max" else default_thinking
        return fast_model, fast_thinking
    return primary_model, default_thinking


# --------------------------------------------------------------------------- #
# 3. Structured Loop & Jump Pre-Hints (ALT4Decompile / ReF / SAILR)
# --------------------------------------------------------------------------- #

def extract_loop_and_jump_hints(code: str) -> dict[str, Any]:
    """Extract a concise structural loop/jump summary (`ALT` + goto polarity + magic constants)."""
    src = code or ""
    lines = src.splitlines()
    label_line: dict[str, int] = {}
    goto_sites: list[tuple[int, str]] = []
    loop_headers: list[dict[str, Any]] = []
    switch_count = 0
    max_depth = 0
    cur_depth = 0
    magic_constants: list[str] = []
    seen_consts: set[str] = set()

    label_def_re = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(?://.*)?$")
    goto_use_re = re.compile(r"\bgoto\s+([A-Za-z_][A-Za-z0-9_]*)\s*;")
    loop_re = re.compile(r"\b(for|while|do)\b")
    hex_re = re.compile(r"\b0[xX][0-9A-Fa-f]{2,16}\b")

    for ln_no, line in enumerate(lines, 1):
        # Strip inline comments for structure counting
        no_cmt = re.sub(r"//[^\n]*", "", line)
        no_str = re.sub(r'"(?:\\.|[^"\\])*"', '""', no_cmt)
        m_lbl = label_def_re.match(no_str)
        if m_lbl and m_lbl.group(1) not in {"default"}:
            label_line[m_lbl.group(1)] = ln_no
        for m_g in goto_use_re.finditer(no_str):
            goto_sites.append((ln_no, m_g.group(1)))
        for m_l in loop_re.finditer(no_str):
            loop_headers.append({"kind": m_l.group(1), "line": ln_no, "depth": cur_depth})
        if re.search(r"\bswitch\s*\(", no_str):
            switch_count += 1
        for m_h in hex_re.finditer(no_str):
            hx = m_h.group(0).lower()
            try:
                val = int(hx, 16)
            except ValueError:
                continue
            if val >= 0x10 and hx not in seen_consts and len(magic_constants) < 16:
                seen_consts.add(hx)
                magic_constants.append(hx)
        cur_depth += no_str.count("{") - no_str.count("}")
        if cur_depth > max_depth:
            max_depth = cur_depth
        if cur_depth < 0:
            cur_depth = 0

    backward_gotos: list[str] = []
    forward_gotos: list[str] = []
    for ln_no, target in goto_sites:
        t_ln = label_line.get(target)
        if t_ln is not None and t_ln < ln_no:
            backward_gotos.append(f"L{ln_no}->L{t_ln} ({target}, likely loop back-edge)")
        else:
            forward_gotos.append(f"L{ln_no}->{f'L{t_ln}' if t_ln else '?'} ({target}, likely early-exit/cleanup)")

    hints: list[str] = []
    if loop_headers:
        kinds = Counter(h["kind"] for h in loop_headers)
        max_loop_d = max(h["depth"] for h in loop_headers)
        hints.append(
            f"Loop tree: {len(loop_headers)} explicit loop(s) ({dict(kinds)}), max nesting depth={max_loop_d}."
        )
    if backward_gotos:
        hints.append(
            f"Backward goto(s) detected ({len(backward_gotos)}): {', '.join(backward_gotos[:4])} "
            "— restructure into idiomatic `while`/`do-while`/`for` loop while preserving exact exit condition."
        )
    if forward_gotos:
        hints.append(
            f"Forward goto(s) detected ({len(forward_gotos)}): {', '.join(forward_gotos[:4])} "
            "— convert to clean `if`/`return`/`break` or keep minimal cleanup goto if faithful."
        )
    if switch_count:
        hints.append(f"Contains {switch_count} switch/jump-table dispatch block(s) — preserve every case value exactly.")
    if magic_constants:
        hints.append(f"Exact non-trivial hex constants to preserve: {', '.join(magic_constants[:12])}.")

    return {
        "loop_count": len(loop_headers),
        "switch_count": switch_count,
        "max_brace_depth": max_depth,
        "backward_gotos": backward_gotos,
        "forward_gotos": forward_gotos,
        "magic_constants": magic_constants,
        "prompt_hints": hints,
    }


# --------------------------------------------------------------------------- #
# 4. R2I Decompilation Readability Metric (SKKU, ACM FSE '24)
# --------------------------------------------------------------------------- #

@dataclass
class R2IReport:
    """Quantitative decompiled-C readability report inspired by SKKU R2I (FSE '24)."""

    score: float  # 0.0 (unreadable raw decompiler noise) .. 1.0 (clean idiomatic C)
    artifact_ident_count: int
    meaningful_ident_ratio: float
    goto_count: int
    ugly_ptr_cast_count: int
    max_nesting_depth: int
    structured_cf_count: int
    struct_member_accesses: int
    lines_of_code: int

    def as_dict(self) -> dict[str, Any]:
        return {
            "score": round(self.score, 4),
            "artifact_ident_count": self.artifact_ident_count,
            "meaningful_ident_ratio": round(self.meaningful_ident_ratio, 4),
            "goto_count": self.goto_count,
            "ugly_ptr_cast_count": self.ugly_ptr_cast_count,
            "max_nesting_depth": self.max_nesting_depth,
            "structured_cf_count": self.structured_cf_count,
            "struct_member_accesses": self.struct_member_accesses,
            "lines_of_code": self.lines_of_code,
        }


def compute_r2i_readability(code: str) -> R2IReport:
    """Score reconstructed C readability using decompilation-specific structural features."""
    src = code or ""
    if not src.strip():
        return R2IReport(0.0, 0, 0.0, 0, 0, 0, 0, 0, 0)

    # Strip comments & strings for clean identifier/syntax analysis
    no_comments = re.sub(r"/\*[\s\S]*?\*/|//[^\n]*", "", src)
    no_strings = re.sub(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'', '""', no_comments)

    loc = sum(1 for ln in no_comments.splitlines() if ln.strip())
    idents: list[str] = []
    artifact_hits = 0
    meaningful_hits = 0
    goto_count = 0
    structured_cf = 0

    for tok in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", no_strings):
        if tok in _C_KEYWORDS:
            if tok == "goto":
                goto_count += 1
            elif tok in {"for", "while", "do", "switch", "if"}:
                structured_cf += 1
            continue
        idents.append(tok)
        if _ARTIFACT_IDENT_RE.match(tok):
            artifact_hits += 1
        elif len(tok) >= 3 or tok in {"i", "j", "k", "n", "ch", "fd", "id", "ok", "rc", "ip", "sp", "pc"}:
            meaningful_hits += 1

    total_idents = max(len(idents), 1)
    artifact_ratio = artifact_hits / total_idents
    meaningful_ratio = meaningful_hits / total_idents

    ugly_casts = len(_UGLY_PTR_CAST_RE.findall(no_strings))
    raw_labels = len(_RAW_LABEL_RE.findall(no_strings))
    struct_accesses = len(re.findall(r"->|\.[A-Za-z_]", no_strings))

    # Max brace nesting depth (subtract 1 for outer function body)
    cur_d = 0
    max_d = 0
    for ch in no_strings:
        if ch == "{":
            cur_d += 1
            if cur_d > max_d:
                max_d = cur_d
        elif ch == "}":
            cur_d = max(0, cur_d - 1)
    nesting = max(0, max_d - 1)

    # Start from a balanced base and apply bounded feature penalties/bonuses
    score = 0.72
    # Reward descriptive naming & structured control flow / member access
    score += 0.22 * meaningful_ratio
    if structured_cf > 0 and goto_count == 0:
        score += 0.04
    if struct_accesses > 0:
        score += min(0.04, 0.01 * struct_accesses)

    # Penalize raw decompiler artifacts aggressively (main readability killer)
    score -= min(0.45, artifact_ratio * 0.90)
    score -= min(0.22, goto_count * 0.06 + raw_labels * 0.04)
    score -= min(0.25, ugly_casts * 0.07)
    if nesting > 4:
        score -= min(0.12, (nesting - 4) * 0.03)
    if loc > 250:
        score -= min(0.08, (loc - 250) / 1000.0)

    score = max(0.0, min(1.0, score))
    return R2IReport(
        score=score,
        artifact_ident_count=artifact_hits,
        meaningful_ident_ratio=meaningful_ratio,
        goto_count=goto_count,
        ugly_ptr_cast_count=ugly_casts,
        max_nesting_depth=nesting,
        structured_cf_count=structured_cf,
        struct_member_accesses=struct_accesses,
        lines_of_code=loc,
    )


# --------------------------------------------------------------------------- #
# 5. D-LiFT Lexicographic Accuracy-Gated D-Score (Purdue + ASU, NDSS '26)
# --------------------------------------------------------------------------- #

def compute_d_score(
    *,
    compiled: bool,
    behavioral_equivalent: bool,
    behavioral_status: str,
    structural_verified: bool,
    structural_score: float,
    r2i_score: float,
    vuln_erasure_detected: bool = False,
) -> tuple[tuple[int, int, int, int, float, float], float]:
    """Return ``(lexicographic_rank_tuple, scalar_d_score)``.

    Strict accuracy-first lexicographic hierarchy (`D-LiFT`, NDSS '26 +
    `Decompile-Diverge`, Sep '26):
      1. Compilation gate (1 > 0)
      2. Behavioral equivalence gate (2=equivalent > 1=unverifiable/deferred > 0=diverged)
      3. Vulnerability-preservation gate (1=preserved > 0=silently erased!)
      4. Structural verification gate (1=verified > 0)
      5. Structural similarity score (0.0..1.0)
      6. R2I Readability score — STRICTLY GATED on compiled & non-diverged & non-erased!
    """
    compile_gate = 1 if compiled else 0
    behav_gate = 2 if behavioral_equivalent else (0 if behavioral_status == "diverged" else 1)
    vuln_gate = 0 if vuln_erasure_detected else 1
    struct_gate = 1 if structural_verified else 0

    gated_r2i = (
        round(max(0.0, min(1.0, r2i_score)), 4)
        if (compile_gate == 1 and behav_gate != 0 and vuln_gate == 1)
        else 0.0
    )
    rank_tuple = (
        compile_gate,
        behav_gate,
        vuln_gate,
        struct_gate,
        round(max(0.0, min(1.0, structural_score)), 4),
        gated_r2i,
    )

    # Human-readable scalar summary in [0.0, 1.0] respecting hard accuracy caps
    if not compiled:
        scalar = 0.05 * max(0.0, min(1.0, r2i_score))
    elif behavioral_status == "diverged":
        scalar = min(0.25, 0.15 + 0.10 * max(0.0, min(1.0, structural_score)))
    elif vuln_erasure_detected:
        scalar = min(0.45, 0.30 + 0.15 * max(0.0, min(1.0, structural_score)))
    else:
        behav_bonus = 1.0 if behavioral_equivalent else (0.75 if structural_verified else 0.55)
        acc_part = 0.50 * behav_bonus + 0.50 * max(0.0, min(1.0, structural_score))
        scalar = 0.78 * acc_part + 0.22 * max(0.0, min(1.0, r2i_score))

    return rank_tuple, round(max(0.0, min(1.0, scalar)), 4)


# --------------------------------------------------------------------------- #
# 6. DeGPT MSSC Semantic Invariant Check (IIE-CAS, NDSS '24)
#    for SK²Decompile Phase-2 AST-Locked Naming (ICLR '26)
# --------------------------------------------------------------------------- #

@dataclass
class MSSCReport:
    """Micro-Snippet Semantic Calculation invariance check between two C snippets."""

    preserved: bool
    diffs: list[str] = field(default_factory=list)
    constants_before: int = 0
    constants_after: int = 0
    strings_before: int = 0
    strings_after: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "preserved": self.preserved,
            "diffs": list(self.diffs),
            "constants_before": self.constants_before,
            "constants_after": self.constants_after,
            "strings_before": self.strings_before,
            "strings_after": self.strings_after,
        }


def _extract_mssc_signature(code: str) -> dict[str, Counter[Any]]:
    """Extract invariant semantic multiset signatures from a C function snippet."""
    strings: Counter[str] = Counter()
    numbers: Counter[int] = Counter()
    cf_counts: Counter[str] = Counter()
    calls: Counter[str] = Counter()

    tokens = [token for token in _TOKEN_RE.findall(code or "") if not token.startswith(("//", "/*"))]
    for idx, tok in enumerate(tokens):
        if tok.startswith("//") or tok.startswith("/*"):
            continue
        if tok.startswith('"'):
            strings[tok] += 1
        elif tok.startswith("0x") or tok.startswith("0X"):
            try:
                numbers[int(tok.rstrip("uUlL"), 16)] += 1
            except ValueError:
                pass
        elif tok[0].isdigit() and "." not in tok:
            try:
                numbers[int(tok.rstrip("uUlL"), 10)] += 1
            except ValueError:
                pass
        elif tok in _CF_KEYWORDS:
            cf_counts[tok] += 1
        elif (
            (tok[0].isalpha() or tok[0] == "_")
            and tok not in _C_KEYWORDS
            and idx + 1 < len(tokens)
            and tokens[idx + 1] == "("
        ):
            # Ignore function definition header itself (preceded by return type at start)
            if idx >= 2 and tokens[idx - 1] not in {"=", "(", ",", "!", "~", "+", "-", "*", "/", "&", "|", "^", "?", ":", ";", "{", "}", "return"}:
                # Could be definition header; check if matching ')' is followed by '{'
                depth = 0
                j = idx + 1
                is_def = False
                while j < len(tokens):
                    if tokens[j] == "(":
                        depth += 1
                    elif tokens[j] == ")":
                        depth -= 1
                        if depth == 0:
                            is_def = (j + 1 < len(tokens) and tokens[j + 1] == "{")
                            break
                    j += 1
                if is_def:
                    continue
            calls[tok] += 1

    return {
        "strings": strings,
        "numbers": numbers,
        "cf": cf_counts,
        "calls": calls,
    }


def _consistent_cosmetic_tokens(before: str, after: str) -> bool:
    """Screen out changes to operators, structure, literals and external names."""
    lexer = re.compile(_TOKEN_RE.pattern + r"|[^\s]")

    def tokens(code: str) -> list[str]:
        return [part for part in lexer.findall(code) if not part.startswith(("//", "/*"))]

    original, modified = tokens(before), tokens(after)
    if len(original) != len(modified) or "#" in original or "#" in modified:
        return False

    identifier = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
    forward: dict[str, str] = {}
    reverse: dict[str, str] = {}
    for index, (left, right) in enumerate(zip(original, modified, strict=True)):
        previous = original[index - 1] if index else ""
        following = original[index + 1] if index + 1 < len(original) else ""
        renameable = (
            identifier.fullmatch(left) and identifier.fullmatch(right)
            and left not in _C_KEYWORDS and right not in _C_KEYWORDS
            and previous not in {".", "->", "struct", "union", "enum", "goto"}
            and following not in {"(", ":"}
        )
        if not renameable:
            if left != right:
                return False
            continue
        if forward.setdefault(left, right) != right or reverse.setdefault(right, left) != left:
            return False
    return True


def mssc_semantic_check(skeleton_code: str, skinned_code: str) -> MSSCReport:
    """Verify that a Phase-2 naming/cosmetic edit preserved MSSC invariants.

    Checks exact preservation of:
      1. String literals (exact multiset)
      2. Numeric constants (exact multiset)
      3. Control-flow branch/loop/return counts
      4. External/callee call invocation counts
    """
    sig_a = _extract_mssc_signature(skeleton_code)
    sig_b = _extract_mssc_signature(skinned_code)
    diffs: list[str] = []

    if sig_a["strings"] != sig_b["strings"]:
        missing = list((sig_a["strings"] - sig_b["strings"]).keys())[:3]
        added = list((sig_b["strings"] - sig_a["strings"]).keys())[:3]
        diffs.append(f"string literals changed (missing={missing}, added={added})")

    if sig_a["numbers"] != sig_b["numbers"]:
        missing = [hex(k) if k >= 16 else k for k in (sig_a["numbers"] - sig_b["numbers"]).keys()][:5]
        added = [hex(k) if k >= 16 else k for k in (sig_b["numbers"] - sig_a["numbers"]).keys()][:5]
        diffs.append(f"numeric constants changed (missing={missing}, added={added})")

    for kw in ("if", "for", "while", "do", "switch", "case", "return"):
        if sig_a["cf"][kw] != sig_b["cf"][kw]:
            diffs.append(f"control-flow `{kw}` count changed: {sig_a['cf'][kw]} -> {sig_b['cf'][kw]}")

    if sig_a["calls"] != sig_b["calls"]:
        missing_c = dict(sig_a["calls"] - sig_b["calls"])
        added_c = dict(sig_b["calls"] - sig_a["calls"])
        diffs.append(f"function call multiset changed (missing={missing_c}, added={added_c})")

    if not _consistent_cosmetic_tokens(skeleton_code, skinned_code):
        diffs.append("token sequence or identifier usage changed beyond a consistent rename")

    return MSSCReport(
        preserved=(len(diffs) == 0),
        diffs=diffs,
        constants_before=sum(sig_a["numbers"].values()),
        constants_after=sum(sig_b["numbers"].values()),
        strings_before=sum(sig_a["strings"].values()),
        strings_after=sum(sig_b["strings"].values()),
    )
