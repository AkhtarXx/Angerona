"""Cloudflare Workers AI open-source reasoning client for Angerona.

Provides a zero-dependency (stdlib HTTP) OpenAI-compatible client targeting
Cloudflare Workers AI's flagship open-source reasoning & coding models with
explicit max-thinking (``reasoning_effort``) controls, automatic multi-model
fallback, cost/token/neuron accounting, and strict secret hygiene.

Security & Privacy Invariants:
  * Credentials are loaded ONLY from environment variables or an explicit
    external credentials file path (``ANGERONA_CF_CREDS_FILE``); secrets are
    never hardcoded, never written into workspaces, and always redacted in
    reprs, errors, and telemetry.
  * All binary-derived input passed to models is wrapped inside explicit
    ``<untrusted_binary_data>`` boundaries so strings inside hostile binaries
    cannot hijack instructions.
"""

from __future__ import annotations

import json
import os
import re
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


CLOUDFLARE_API_BASE = "https://api.cloudflare.com/client/v4"
_ACCOUNT_ID_RE = re.compile(r"^[0-9a-fA-F]{32}$")
_ACCOUNT_URL_RE = re.compile(r"/accounts/([0-9a-fA-F]{32})/")
_BEARER_RE = re.compile(r"Bearer\s+([A-Za-z0-9_\-\.]{20,})")
# Redact every common provider key shape, not just Cloudflare's: sk- (OpenAI
# style, used by many gateways), gsk_ (Groq), xai- (xAI), Google AIza keys,
# generic api_key assignments, and Cloudflare tokens.
_SECRET_TOKEN_RE = re.compile(
    r"(cfat_[A-Za-z0-9_\-\.]{10,}"
    r"|sk-[A-Za-z0-9_\-]{10,}"
    r"|gsk_[A-Za-z0-9_\-]{10,}"
    r"|xai-[A-Za-z0-9_\-]{10,}"
    r"|AIza[A-Za-z0-9_\-]{10,}"
    r"|Bearer\s+[A-Za-z0-9_\-\.]{10,}"
    r"|api[_-]?key[\"' _=:]{0,4}[A-Za-z0-9_\-\.]{16,})"
)
_CODE_FENCE_RE = re.compile(r"```(?:[a-zA-Z0-9_+-]+)?\s*\n(.*?)```", re.DOTALL)


@dataclass(frozen=True)
class ModelSpec:
    """Metadata and thinking-effort capabilities for a Workers AI model."""

    model_id: str
    alias: str
    family: str
    context_window: int
    supports_reasoning: bool = True
    supported_efforts: tuple[str, ...] = ("max", "high", "low")
    max_effort: str = "max"
    supports_max_tokens: bool = True
    role_strength: str = "reconstructor"
    price_per_m_in: float = 0.0
    price_per_m_out: float = 0.0
    description: str = ""

    def resolve_effort(self, requested: str | None = "max") -> str | None:
        """Map a logical thinking tier ('max', 'high', 'medium', 'low', 'none')
        onto the exact effort string accepted by this model."""
        if not self.supports_reasoning or not self.supported_efforts:
            return None
        req = (requested or "max").strip().lower()
        if req in ("none", "off", "disabled"):
            return "none" if "none" in self.supported_efforts else self.supported_efforts[-1]
        if req in ("max", "xhigh", "highest", "deep"):
            return self.max_effort
        if req in self.supported_efforts:
            return req
        if req == "high":
            for cand in ("high", "xhigh", "max", "medium"):
                if cand in self.supported_efforts:
                    return cand
        if req == "medium":
            for cand in ("medium", "high", "low"):
                if cand in self.supported_efforts:
                    return cand
        if req == "low":
            for cand in ("low", "minimal", "medium"):
                if cand in self.supported_efforts:
                    return cand
        return self.max_effort


# Curated open-source reasoning & coding models verified on Cloudflare Workers AI.
# Ordered by reconstruction capability (coding fidelity + deep thinking + context).
CLOUDFLARE_REASONING_MODELS: tuple[ModelSpec, ...] = (
    ModelSpec(
        model_id="@cf/zai-org/glm-5.3",
        alias="glm-5.3",
        family="glm",
        context_window=1_048_576,
        supports_reasoning=True,
        supported_efforts=("max", "high", "low"),
        max_effort="max",
        supports_max_tokens=True,
        role_strength="reconstructor",
        price_per_m_in=1.40,
        price_per_m_out=4.40,
        description="Z.ai flagship agentic coding model with 1M context and max reasoning.",
    ),
    ModelSpec(
        model_id="@cf/deepseek-ai/deepseek-v4.1-flash-1017",
        alias="deepseek-v4.1-flash",
        family="deepseek",
        context_window=1_048_576,
        supports_reasoning=True,
        supported_efforts=("max", "high", "low", "none"),
        max_effort="max",
        supports_max_tokens=True,
        role_strength="reviewer",
        price_per_m_in=0.30,
        price_per_m_out=1.20,
        description="DeepSeek-V4.1-Flash 552B MoE with 1M context and max reasoning.",
    ),
    ModelSpec(
        # Newer snapshot of the same model (live on Workers AI 2026-12-15); same effort range.
        model_id="@cf/deepseek-ai/deepseek-v4.1-flash-1214",
        alias="deepseek-v4.1-flash-1214",
        family="deepseek",
        context_window=1_048_576,
        supports_reasoning=True,
        supported_efforts=("max", "high", "low", "none"),
        max_effort="max",
        supports_max_tokens=True,
        role_strength="reviewer",
        price_per_m_in=0.30,
        price_per_m_out=1.20,
        description="DeepSeek-V4.1-Flash (1214 snapshot) with 1M context and max reasoning.",
    ),
    ModelSpec(
        model_id="@cf/qwen/qwen3.8-27b",
        alias="qwen3.8-27b",
        family="qwen",
        context_window=262_144,
        supports_reasoning=True,
        supported_efforts=("xhigh", "medium", "low"),
        max_effort="xhigh",
        supports_max_tokens=False,
        role_strength="repair",
        price_per_m_in=0.45,
        price_per_m_out=3.20,
        description="Alibaba Qwen 3.8 27B with xhigh reasoning and 262K context.",
    ),
    ModelSpec(
        model_id="@cf/thinkingmachines/inkling-2-small",
        alias="inkling-2-small",
        family="inkling",
        context_window=1_048_576,
        supports_reasoning=True,
        supported_efforts=("max", "high", "medium", "low", "minimal", "none"),
        max_effort="max",
        supports_max_tokens=True,
        role_strength="reviewer",
        price_per_m_in=0.30,
        price_per_m_out=1.00,
        description="Thinking Machines Lab 594B MoE (18B active) with 1M context and max reasoning.",
    ),
    ModelSpec(
        model_id="@cf/openai/gpt-oss-120b",
        alias="gpt-oss-120b",
        family="gpt-oss",
        context_window=128_000,
        supports_reasoning=True,
        supported_efforts=("high", "medium", "low"),
        max_effort="high",
        supports_max_tokens=True,
        role_strength="reconstructor",
        price_per_m_in=0.35,
        price_per_m_out=0.75,
        description="OpenAI open-weight 120B reasoning model with 128K context.",
    ),
    ModelSpec(
        model_id="@cf/qwen/qwen2.5-coder-32b-instruct",
        alias="qwen2.5-coder-32b",
        family="qwen-coder",
        context_window=32_768,
        supports_reasoning=False,
        supported_efforts=(),
        max_effort="",
        supports_max_tokens=True,
        role_strength="fast",
        price_per_m_in=0.66,
        price_per_m_out=1.00,
        description="Qwen2.5-Coder 32B code-specialized model.",
    ),
)

DEFAULT_PRIMARY_MODEL = "@cf/zai-org/glm-5.3"
DEFAULT_REVIEWER_MODEL = "@cf/deepseek-ai/deepseek-v4.1-flash-1017"
DEFAULT_REPAIR_MODEL = "@cf/qwen/qwen3.8-27b"

_MODELS_BY_KEY: dict[str, ModelSpec] = {}
for _spec in CLOUDFLARE_REASONING_MODELS:
    _MODELS_BY_KEY[_spec.model_id.lower()] = _spec
    _MODELS_BY_KEY[_spec.alias.lower()] = _spec


def resolve_model_spec(model: str | None) -> ModelSpec:
    """Resolve a model alias or full ``@cf/...`` id to a :class:`ModelSpec`."""
    key = (model or DEFAULT_PRIMARY_MODEL).strip()
    found = _MODELS_BY_KEY.get(key.lower())
    if found is not None:
        return found
    return ModelSpec(
        model_id=key,
        alias=key.split("/")[-1],
        family="custom",
        context_window=128_000,
        supports_reasoning=True,
        supported_efforts=("max", "high", "medium", "low"),
        max_effort="high",
        supports_max_tokens=True,
        role_strength="custom",
        description="Custom Cloudflare Workers AI model.",
    )


def redact_secrets(text: str) -> str:
    """Strip Cloudflare bearer / API tokens from log or error messages."""
    if not text:
        return ""
    return _SECRET_TOKEN_RE.sub("[REDACTED_CF_TOKEN]", text)


@dataclass(frozen=True)
class CloudflareCredentials:
    """Secret-safe container for Cloudflare Workers AI credentials."""

    account_id: str
    api_token: str
    source: str = "env"

    def __repr__(self) -> str:
        acct_preview = f"{self.account_id[:4]}...{self.account_id[-4:]}" if len(self.account_id) >= 8 else "***"
        return f"CloudflareCredentials(account_id={acct_preview!r}, api_token='***', source={self.source!r})"

    @property
    def chat_completions_url(self) -> str:
        return f"{CLOUDFLARE_API_BASE}/accounts/{self.account_id}/ai/v1/chat/completions"

    @property
    def models_search_url(self) -> str:
        return f"{CLOUDFLARE_API_BASE}/accounts/{self.account_id}/ai/models/search"


def parse_cloudflare_creds_text(text: str, *, source: str = "file") -> CloudflareCredentials:
    """Parse Account ID and Workers AI API token from a credentials text file.

    Accepts:
      * ``CLOUDFLARE_ACCOUNT_ID=...`` / ``CLOUDFLARE_API_TOKEN=...``
      * Cloudflare dashboard export blocks containing ``Account ID`` / ``Your API Token``
      * Example curl snippets containing ``/accounts/<32-hex>/`` and ``Bearer <token>``
    """
    lines = [line.strip() for line in (text or "").splitlines()]
    account_id = ""
    api_token = ""

    # 1. Explicit KEY=VALUE or KEY: VALUE pairs
    for line in lines:
        if not line or line.startswith("#"):
            continue
        if "=" in line and not line.lower().startswith("curl "):
            key, val = line.split("=", 1)
            k = key.strip().upper()
            v = val.strip().strip('"').strip("'")
            if k in {"CLOUDFLARE_ACCOUNT_ID", "ANGERONA_CF_ACCOUNT_ID", "CF_ACCOUNT_ID", "ACCOUNT_ID"}:
                if _ACCOUNT_ID_RE.fullmatch(v):
                    account_id = v
            elif k in {"CLOUDFLARE_API_TOKEN", "ANGERONA_CF_API_TOKEN", "CF_API_TOKEN", "API_TOKEN"}:
                if len(v) >= 20:
                    api_token = v

    # 2. Label-followed-by-value blocks (e.g. Cloudflare dashboard copy-paste)
    for idx, line in enumerate(lines):
        prev = lines[idx - 1].lower() if idx > 0 else ""
        if not account_id and _ACCOUNT_ID_RE.fullmatch(line) and "account" in prev:
            account_id = line
        if not api_token and (line.startswith("cfat_") or (len(line) >= 35 and " " not in line and "token" in prev)):
            api_token = line

    # 3. URL / Bearer fallbacks
    if not account_id:
        match = _ACCOUNT_URL_RE.search(text or "")
        if match:
            account_id = match.group(1)
    if not api_token:
        match = _BEARER_RE.search(text or "")
        if match:
            api_token = match.group(1).strip('"').strip("'")

    if not account_id or not api_token:
        raise ValueError(
            "Could not parse both Cloudflare Account ID and API token. "
            "Set CLOUDFLARE_ACCOUNT_ID and CLOUDFLARE_API_TOKEN or provide a valid credentials file."
        )
    return CloudflareCredentials(account_id=account_id, api_token=api_token, source=source)


def load_cloudflare_credentials(creds_file: str | Path | None = None) -> CloudflareCredentials:
    """Load Cloudflare Workers AI credentials from env vars or an external file.

    Precedence:
      1. Explicit ``creds_file`` argument (if provided).
      2. Environment variables ``CLOUDFLARE_ACCOUNT_ID`` / ``ANGERONA_CF_ACCOUNT_ID``
         and ``CLOUDFLARE_API_TOKEN`` / ``ANGERONA_CF_API_TOKEN``.
      3. ``ANGERONA_CF_CREDS_FILE`` environment variable pointing to an external file.
    """
    if creds_file is not None:
        path = Path(creds_file).expanduser()
        if not path.is_file():
            raise FileNotFoundError(f"Cloudflare credentials file not found: {path}")
        return parse_cloudflare_creds_text(path.read_text(encoding="utf-8", errors="replace"), source=str(path))

    acct = (os.environ.get("CLOUDFLARE_ACCOUNT_ID") or os.environ.get("ANGERONA_CF_ACCOUNT_ID") or "").strip()
    token = (os.environ.get("CLOUDFLARE_API_TOKEN") or os.environ.get("ANGERONA_CF_API_TOKEN") or "").strip()
    if acct and token:
        if not _ACCOUNT_ID_RE.fullmatch(acct):
            raise ValueError("Invalid Cloudflare Account ID format (expected 32 hex chars).")
        return CloudflareCredentials(account_id=acct, api_token=token, source="env")

    env_file = (os.environ.get("ANGERONA_CF_CREDS_FILE") or "").strip()
    if env_file:
        path = Path(env_file).expanduser()
        if not path.is_file():
            raise FileNotFoundError(f"ANGERONA_CF_CREDS_FILE not found: {path}")
        return parse_cloudflare_creds_text(path.read_text(encoding="utf-8", errors="replace"), source="ANGERONA_CF_CREDS_FILE")

    raise RuntimeError(
        "Cloudflare Workers AI credentials not configured. "
        "Set CLOUDFLARE_ACCOUNT_ID + CLOUDFLARE_API_TOKEN or ANGERONA_CF_CREDS_FILE."
    )


def wrap_untrusted_binary_context(label: str, text: str, *, max_chars: int = 80_000) -> str:
    """Enclose binary-derived artifacts inside an explicit untrusted-data fence."""
    cleaned = (text or "").replace("</untrusted_binary_data>", "<\\/untrusted_binary_data>")
    truncated = False
    if len(cleaned) > max_chars:
        cleaned = cleaned[:max_chars] + "\n... [TRUNCATED FOR CONTEXT BUDGET] ..."
        truncated = True
    return (
        f'<untrusted_binary_data label="{label}" truncated="{str(truncated).lower()}">\n'
        f"{cleaned}\n"
        f"</untrusted_binary_data>"
    )


def extract_code_block(text: str, *, preferred_langs: tuple[str, ...] = ("c", "cpp", "c++", "h")) -> str:
    """Extract the primary C/C++ code block from an LLM response."""
    raw = (text or "").strip()
    if not raw:
        return ""
    blocks: list[tuple[str, str]] = []
    for match in re.finditer(r"```([a-zA-Z0-9_+-]*)\s*\n(.*?)```", raw, re.DOTALL):
        blocks.append((match.group(1).strip().lower(), match.group(2).strip()))
    if blocks:
        for lang, code in blocks:
            if lang in preferred_langs and code and not code.lstrip().startswith(("{", "[")):
                return code
        candidates = [
            code for _, code in blocks
            if code and not code.lstrip().startswith(("{", "["))
        ]
        if candidates:
            return max(candidates, key=len)
        return ""
    return raw


def extract_json_object(text: str) -> dict[str, Any]:
    """Robustly parse a JSON object from model output (handles fences & preamble)."""
    raw = (text or "").strip()
    if not raw:
        raise ValueError("Empty model response; expected JSON object.")
    # Model output occasionally contains raw control characters inside code
    # strings; JSON forbids them. Strip them before parsing.
    raw = "".join(
        ch for ch in raw if ch in "\n\r\t" or ord(ch) >= 0x20
    )

    # Direct parse
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass

    # Fenced JSON block
    for match in _CODE_FENCE_RE.finditer(raw):
        candidate = match.group(1).strip()
        try:
            parsed = json.loads(candidate)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            continue

    # Outermost balanced {...} slice
    start = raw.find("{")
    end = raw.rfind("}")
    if start != -1 and end > start:
        try:
            parsed = json.loads(raw[start : end + 1])
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            pass

    raise ValueError(f"Could not extract valid JSON object from model response ({raw[:180]!r}).")


@dataclass
class AIResponse:
    """Normalized response from a Cloudflare Workers AI reasoning call."""

    model: str
    reasoning_effort: str | None
    content: str
    reasoning_content: str = ""
    finish_reason: str = ""
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    cached_tokens: int = 0
    neurons: float = 0.0
    estimated_cost_usd: float = 0.0
    latency_seconds: float = 0.0
    attempts: int = 1
    fallback_used: bool = False

    def as_dict(self) -> dict[str, Any]:
        return {
            "model": self.model,
            "reasoning_effort": self.reasoning_effort,
            "content_chars": len(self.content),
            "reasoning_chars": len(self.reasoning_content),
            "finish_reason": self.finish_reason,
            "prompt_tokens": self.prompt_tokens,
            "completion_tokens": self.completion_tokens,
            "total_tokens": self.total_tokens,
            "cached_tokens": self.cached_tokens,
            "neurons": round(self.neurons, 4),
            "estimated_cost_usd": round(self.estimated_cost_usd, 6),
            "latency_seconds": round(self.latency_seconds, 3),
            "attempts": self.attempts,
            "fallback_used": self.fallback_used,
        }


@dataclass
class UsageLedger:
    """Tracks aggregate token, neuron, and cost usage across a reconstruction run."""

    calls: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    cached_tokens: int = 0
    neurons: float = 0.0
    estimated_cost_usd: float = 0.0
    by_model: dict[str, dict[str, Any]] = field(default_factory=dict)

    def record(self, resp: AIResponse) -> None:
        self.calls += 1
        self.prompt_tokens += resp.prompt_tokens
        self.completion_tokens += resp.completion_tokens
        self.total_tokens += resp.total_tokens
        self.cached_tokens += resp.cached_tokens
        self.neurons += resp.neurons
        self.estimated_cost_usd += resp.estimated_cost_usd
        entry = self.by_model.setdefault(
            resp.model,
            {"calls": 0, "prompt_tokens": 0, "completion_tokens": 0, "neurons": 0.0, "estimated_cost_usd": 0.0},
        )
        entry["calls"] += 1
        entry["prompt_tokens"] += resp.prompt_tokens
        entry["completion_tokens"] += resp.completion_tokens
        entry["neurons"] = round(entry["neurons"] + resp.neurons, 4)
        entry["estimated_cost_usd"] = round(entry["estimated_cost_usd"] + resp.estimated_cost_usd, 6)

    def as_dict(self) -> dict[str, Any]:
        return {
            "calls": self.calls,
            "prompt_tokens": self.prompt_tokens,
            "completion_tokens": self.completion_tokens,
            "total_tokens": self.total_tokens,
            "cached_tokens": self.cached_tokens,
            "neurons": round(self.neurons, 4),
            "estimated_cost_usd": round(self.estimated_cost_usd, 6),
            "by_model": self.by_model,
        }


DEFAULT_STALL_SECONDS = 600.0
# Ceiling when max reasoning used every token and returned no answer (retry doubles up to this).
MAX_OUTPUT_TOKENS = 131_072


def read_openai_stream(resp: Any, *, wall_budget: float = 0.0, max_chars: int = 16_000_000,
                       token_stall: float = 0.0) -> dict[str, Any]:
    """Collect an OpenAI-style SSE chat stream into a non-streaming response dict.

    There is no wall-clock limit unless ``wall_budget`` > 0: long max-effort reasoning
    is allowed to finish. Stall detection is the socket read timeout set by the caller.
    A JSON (non-stream) body is returned as-is.
    """
    ctype = (resp.headers.get("Content-Type") or "").lower()
    if "application/json" in ctype:
        return json.loads(resp.read().decode("utf-8"))
    t_start = time.monotonic()
    content_parts: list[str] = []
    reasoning_parts: list[str] = []
    finish_reason = ""
    usage: dict[str, Any] = {}
    model = ""
    streamed = 0
    last_token = time.monotonic()
    lines = iter(resp)
    while True:
        try:
            raw_line = next(lines)
        except StopIteration:
            break
        except TimeoutError as exc:  # socket read timeout = the stream stalled
            exc.streamed_chars = streamed
            raise
        if wall_budget > 0 and time.monotonic() - t_start > wall_budget:
            exc = TimeoutError(f"SSE stream exceeded wall budget ({wall_budget:.0f}s)")
            exc.streamed_chars = streamed
            raise exc
        # Keepalive/ping lines reset the socket timer but carry no tokens: judge stalls on tokens.
        if token_stall > 0 and time.monotonic() - last_token > token_stall:
            exc = TimeoutError(f"no tokens for {token_stall:.0f}s (stream alive but idle)")
            exc.streamed_chars = streamed
            raise exc
        streamed += len(raw_line)
        if streamed > max_chars:
            raise RuntimeError(f"AI stream exceeded {max_chars} bytes")
        line = raw_line.decode("utf-8", errors="replace").strip()
        if not line or not line.startswith("data:"):
            continue
        body = line[5:].strip()
        if body == "[DONE]":
            break
        try:
            chunk = json.loads(body)
        except json.JSONDecodeError:
            continue
        model = model or str(chunk.get("model") or "")
        if isinstance(chunk.get("usage"), dict) and chunk["usage"]:
            usage = chunk["usage"]
        for ch in chunk.get("choices") or []:
            if ch.get("finish_reason"):
                finish_reason = str(ch["finish_reason"])
            delta = ch.get("delta") or {}
            for key in ("reasoning_content", "reasoning"):
                if isinstance(delta.get(key), str) and delta[key]:
                    reasoning_parts.append(delta[key])
                    last_token = time.monotonic()
            if delta.get("content"):
                content_parts.append(str(delta["content"]))
                last_token = time.monotonic()
    return {
        "model": model,
        "choices": [{
            "finish_reason": finish_reason or "stop",
            "message": {"role": "assistant", "content": "".join(content_parts),
                        "reasoning_content": "".join(reasoning_parts)},
        }],
        "usage": usage,
    }


class CloudflareAIClient:
    """OpenAI-compatible Cloudflare Workers AI client with max-thinking & fallback."""

    def __init__(
        self,
        credentials: CloudflareCredentials | None = None,
        *,
        creds_file: str | Path | None = None,
        primary_model: str = DEFAULT_PRIMARY_MODEL,
        fallback_models: tuple[str, ...] = (
            DEFAULT_REVIEWER_MODEL,
            DEFAULT_REPAIR_MODEL,
            "@cf/thinkingmachines/inkling-2-small",
            "@cf/openai/gpt-oss-120b",
        ),
        default_thinking: str = "max",
        timeout: int = 120,
        sse_wall_budget: float = 0.0,
        max_retries: int = 2,
        stall_timeout: float = DEFAULT_STALL_SECONDS,
        base_backoff: float = 1.5,
    ) -> None:
        self.credentials = credentials or load_cloudflare_credentials(creds_file)
        self.primary_model = resolve_model_spec(primary_model).model_id
        self.fallback_models = tuple(resolve_model_spec(m).model_id for m in fallback_models)
        self.default_thinking = default_thinking
        self.timeout = max(10, int(timeout))
        # 0 = no wall-clock cap: a streaming model may think as long as it keeps sending bytes.
        self.sse_wall_budget = max(0.0, float(sse_wall_budget or 0.0))
        # Abort only when the stream is silent this long (dead connection / hung server).
        self.stall_timeout = max(30.0, float(stall_timeout))
        self.max_retries = max(1, int(max_retries))
        self.base_backoff = max(0.1, float(base_backoff))
        self.usage = UsageLedger()

    def _post_json(self, url: str, payload: dict[str, Any]) -> dict[str, Any]:
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=data,
            headers={
                "Authorization": f"Bearer {self.credentials.api_token}",
                "Content-Type": "application/json",
                "User-Agent": "Angerona/0.1.0",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def _post_sse_chat(self, url: str, payload: dict[str, Any], *, wall_budget: float | None = None) -> dict[str, Any]:
        """Stream an SSE chat completion to avoid Cloudflare non-streaming TTFB timeouts on max thinking."""
        budget = self.sse_wall_budget if wall_budget is None else float(wall_budget)
        stream_payload = dict(payload)
        stream_payload["stream"] = True
        stream_payload["stream_options"] = {"include_usage": True}
        data = json.dumps(stream_payload).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=data,
            headers={
                "Authorization": f"Bearer {self.credentials.api_token}",
                "Content-Type": "application/json",
                "Accept": "text/event-stream",
                "User-Agent": "Angerona/0.1.0",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.stall_timeout) as resp:
            return read_openai_stream(resp, wall_budget=budget, token_stall=self.stall_timeout)

    def _record_failed_spend(self, spec: ModelSpec, effort: str | None, *, prompt_tokens: int,
                             completion_tokens: int, elapsed: float, attempt: int, fallback: bool) -> None:
        """Bill tokens of a call that produced no usable answer, so cost caps still see them."""
        cost = (prompt_tokens / 1_000_000.0) * spec.price_per_m_in + (completion_tokens / 1_000_000.0) * spec.price_per_m_out
        self.usage.record(AIResponse(
            model=spec.model_id, reasoning_effort=effort, content="", finish_reason="failed",
            prompt_tokens=prompt_tokens, completion_tokens=completion_tokens,
            total_tokens=prompt_tokens + completion_tokens, estimated_cost_usd=cost,
            latency_seconds=elapsed, attempts=attempt, fallback_used=fallback,
        ))

    def list_available_models(self, *, task: str = "Text Generation") -> list[dict[str, Any]]:
        """Query the live Cloudflare Workers AI catalog for available models."""
        query = urllib.parse.urlencode({"per_page": 100, "task": task})
        url = f"{self.credentials.models_search_url}?{query}"
        req = urllib.request.Request(
            url,
            headers={
                "Authorization": f"Bearer {self.credentials.api_token}",
                "User-Agent": "Angerona/0.1.0",
            },
            method="GET",
        )
        with urllib.request.urlopen(req, timeout=30) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        out: list[dict[str, Any]] = []
        for item in payload.get("result") or []:
            props = {p.get("property_id"): p.get("value") for p in item.get("properties") or []}
            out.append(
                {
                    "name": item.get("name", ""),
                    "context_window": int(props.get("context_window") or 0),
                    "reasoning": str(props.get("reasoning", "")).lower() == "true",
                    "reasoning_effort": props.get("reasoning_effort"),
                    "function_calling": str(props.get("function_calling", "")).lower() == "true",
                    "description": (item.get("description") or "").strip(),
                }
            )
        return sorted(out, key=lambda row: row["name"])

    def chat(
        self,
        messages: list[dict[str, str]],
        *,
        model: str | None = None,
        thinking: str | None = None,
        temperature: float = 0.1,
        max_tokens: int | None = 16384,
        allow_fallback: bool = True,
        stream: bool = True,
    ) -> AIResponse:
        """Send a chat completion request with max-thinking, SSE streaming, & bounded retry/fallback."""
        primary = resolve_model_spec(model or self.primary_model).model_id
        chain: list[str] = [primary]
        if allow_fallback:
            for fb in self.fallback_models:
                if fb not in chain:
                    chain.append(fb)

        # If caller/test monkeypatched _post_json on this instance, honor it seamlessly.
        use_sse = stream and ("_post_json" not in self.__dict__)

        last_error: str = "unknown error"
        for chain_idx, model_id in enumerate(chain):
            spec = resolve_model_spec(model_id)
            effort = spec.resolve_effort(thinking or self.default_thinking)
            cur_max_tokens = int(max_tokens) if max_tokens is not None else None

            for attempt in range(1, self.max_retries + 1):
                payload: dict[str, Any] = {
                    "model": spec.model_id,
                    "messages": messages,
                    "temperature": temperature,
                }
                if effort:
                    payload["reasoning_effort"] = effort
                if cur_max_tokens is not None and spec.supports_max_tokens:
                    payload["max_tokens"] = cur_max_tokens

                t0 = time.monotonic()
                try:
                    raw = (
                        self._post_sse_chat(self.credentials.chat_completions_url, payload)
                        if use_sse
                        else self._post_json(self.credentials.chat_completions_url, payload)
                    )
                    elapsed = time.monotonic() - t0
                    choices = raw.get("choices") or []
                    if not choices:
                        raise RuntimeError(f"Empty choices in Workers AI response: {str(raw)[:200]}")
                    choice = choices[0]
                    msg = choice.get("message") or {}
                    content = str(msg.get("content") or "")
                    reasoning_content = str(msg.get("reasoning_content") or msg.get("reasoning") or "")
                    finish_reason = str(choice.get("finish_reason") or "")
                    usage = raw.get("usage") or {}
                    pt = int(usage.get("prompt_tokens") or 0)
                    ct = int(usage.get("completion_tokens") or 0)
                    tt = int(usage.get("total_tokens") or (pt + ct))
                    cached = int((usage.get("prompt_tokens_details") or {}).get("cached_tokens") or 0)
                    neurons = float(usage.get("neurons") or 0.0)
                    cost = (
                        (pt / 1_000_000.0) * spec.price_per_m_in
                        + (ct / 1_000_000.0) * spec.price_per_m_out
                    )
                    if not content.strip() and reasoning_content.strip():
                        # Thinking exhausted max_tokens before emitting final content:
                        # expand budget cleanly before retrying instead of repeating a starved call.
                        if cur_max_tokens is not None and cur_max_tokens < MAX_OUTPUT_TOKENS:
                            cur_max_tokens = min(MAX_OUTPUT_TOKENS, cur_max_tokens * 2)
                        self._record_failed_spend(spec, effort, prompt_tokens=pt, completion_tokens=ct,
                                                  elapsed=elapsed, attempt=attempt, fallback=chain_idx > 0)
                        raise RuntimeError(
                            f"Model {spec.model_id} produced empty content (finish_reason={finish_reason!r}, "
                            f"reasoning_chars={len(reasoning_content)}, next_max_tokens={cur_max_tokens})."
                        )
                    resp = AIResponse(
                        model=spec.model_id,
                        reasoning_effort=effort,
                        content=content,
                        reasoning_content=reasoning_content,
                        finish_reason=finish_reason,
                        prompt_tokens=pt,
                        completion_tokens=ct,
                        total_tokens=tt,
                        cached_tokens=cached,
                        neurons=neurons,
                        estimated_cost_usd=cost,
                        latency_seconds=elapsed,
                        attempts=attempt,
                        fallback_used=chain_idx > 0,
                    )
                    self.usage.record(resp)
                    return resp
                except urllib.error.HTTPError as exc:
                    body = redact_secrets(exc.read().decode("utf-8", errors="replace")[:400])
                    last_error = f"HTTP {exc.code} from {spec.model_id}: {body}"
                    retryable = exc.code in {408, 429, 500, 502, 503, 504}
                    if retryable and attempt < self.max_retries:
                        time.sleep(self.base_backoff * (2 ** (attempt - 1)))
                        continue
                    break  # move to next fallback model
                except (TimeoutError, socket.timeout) as exc:
                    streamed = int(getattr(exc, "streamed_chars", 0) or 0)
                    if streamed:
                        # shortcut: ~4 chars/token estimate; the real count never arrives on a cut stream.
                        self._record_failed_spend(
                            spec, effort, prompt_tokens=len(json.dumps(messages)) // 4,
                            completion_tokens=streamed // 4, elapsed=time.monotonic() - t0,
                            attempt=attempt, fallback=chain_idx > 0)
                    last_error = redact_secrets(f"{spec.model_id} attempt {attempt}: {exc}")
                    break  # fail over immediately instead of re-stalling on a timed-out model
                except (urllib.error.URLError, OSError, RuntimeError, ValueError) as exc:
                    if isinstance(exc, urllib.error.URLError) and isinstance(getattr(exc, "reason", None), (TimeoutError, socket.timeout)):
                        last_error = redact_secrets(f"{spec.model_id} attempt {attempt}: {exc}")
                        break
                    last_error = redact_secrets(f"{spec.model_id} attempt {attempt}: {exc}")
                    if attempt < self.max_retries:
                        time.sleep(self.base_backoff * (2 ** (attempt - 1)))
                        continue
                    break

        raise RuntimeError(f"Cloudflare Workers AI request failed across all models: {redact_secrets(last_error)}")
