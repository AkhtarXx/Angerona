"""Provider abstraction for reconstruction and agent AI calls.

Cloudflare Workers AI remains the default.  An OpenAI-compatible endpoint can
be used for local models (llama.cpp, vLLM, Ollama's OpenAI API, LM Studio) or
another hosted provider without changing the reconstruction pipeline.

Security posture: the compatible client disables proxies and redirects, caps
response bodies, and refuses non-loopback endpoints unless explicitly allowed.
"""

from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Protocol

from .cloudflare_ai import DEFAULT_STALL_SECONDS, AIResponse, CloudflareAIClient, UsageLedger, read_openai_stream

_MAX_RESPONSE_BYTES = 4 * 1024 * 1024


class AIProvider(Protocol):
    usage: UsageLedger

    def chat(
        self,
        conversation: list[dict[str, Any]],
        *,
        model: str,
        thinking: str = "max",
        temperature: float = 0.1,
        max_tokens: int = 16384,
    ) -> AIResponse: ...


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None


def _is_loopback_host(host: str) -> bool:
    normalized = (host or "").strip().lower().strip("[]")
    return normalized in {"localhost", "127.0.0.1", "::1"} or normalized.startswith(
        "127."
    )


@dataclass
class OpenAICompatibleProvider:
    """Minimal OpenAI `/chat/completions` client for local/self-hosted models."""

    base_url: str
    api_key: str = field(repr=False)
    model: str
    timeout: int = 120          # non-streaming fallback only
    allow_remote: bool = False
    effort_style: str = "none"
    stall_timeout: float = DEFAULT_STALL_SECONDS  # abort only after this long with no bytes
    wall_budget: float = 0.0    # 0 = let the model think as long as it streams  # "top" | "openrouter" | "none" (see ai_profiles.PRESETS)

    def __post_init__(self) -> None:
        parsed = urllib.parse.urlsplit(self.base_url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError("AI base URL must be an http(s) URL with a host")
        if parsed.username or parsed.password:
            raise ValueError("AI base URL must not contain credentials")
        if not self.allow_remote and not _is_loopback_host(parsed.hostname):
            raise ValueError(
                "non-loopback AI endpoint refused; pass --allow-remote-ai or use "
                "a loopback endpoint"
            )
        self.base_url = self.base_url.rstrip("/")
        self.usage = UsageLedger()

    def chat(
        self,
        conversation: list[dict[str, Any]],
        *,
        model: str,
        thinking: str = "max",
        temperature: float = 0.1,
        max_tokens: int = 16384,
    ) -> AIResponse:
        payload: dict[str, Any] = {
            "model": model or self.model,
            "messages": conversation,
            "temperature": temperature,
            "max_tokens": max_tokens,
        }
        effort = (thinking or "").strip().lower()
        if effort and effort != "none":
            if self.effort_style == "top":
                payload["reasoning_effort"] = effort
            elif self.effort_style == "openrouter":
                payload["reasoning"] = {"effort": effort}
        try:
            return self._send(payload, model=model, thinking=thinking)
        except RuntimeError as exc:
            # Some models reject an effort value they do not support: retry once without it.
            if ("reasoning" in payload or "reasoning_effort" in payload) and " 400:" in str(exc):
                payload.pop("reasoning", None)
                payload.pop("reasoning_effort", None)
                return self._send(payload, model=model, thinking="")
            raise

    def _send(self, payload: dict[str, Any], *, model: str, thinking: str) -> AIResponse:
        # Stream so a long max-effort answer is never cut by a socket timeout; servers that
        # ignore "stream" answer with JSON, which read_openai_stream passes through.
        payload = {**payload, "stream": True}
        request = urllib.request.Request(
            f"{self.base_url}/chat/completions",
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json",
                "User-Agent": "Angerona/0.1.0",
            },
            method="POST",
        )
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            _NoRedirectHandler(),
        )
        started = time.monotonic()
        try:
            # The socket timeout is the stall detector: it only fires when no byte arrives.
            with opener.open(request, timeout=self.stall_timeout) as response:
                data = read_openai_stream(response, wall_budget=self.wall_budget,
                                          max_chars=_MAX_RESPONSE_BYTES * 4,
                                          token_stall=self.stall_timeout)
        except urllib.error.HTTPError as exc:
            body = exc.read(500).decode("utf-8", errors="replace")
            body = re.sub(r"Bearer\s+\S+", "Bearer <redacted>", body)
            body = re.sub(r"sk-[A-Za-z0-9_\-]{10,}", "<redacted>", body)
            body = re.sub(r"gsk_[A-Za-z0-9_\-]{10,}", "<redacted>", body)
            body = re.sub(r"xai-[A-Za-z0-9_\-]{10,}", "<redacted>", body)
            body = re.sub(r"AIza[A-Za-z0-9_\-]{10,}", "<redacted>", body)
            body = re.sub(r"(api[_-]?key[\"' _=:]{0,4})[A-Za-z0-9_\-\.]{16,}", r"\1<redacted>", body)
            body = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", " ", body)
            raise RuntimeError(
                f"OpenAI-compatible provider HTTP {exc.code}: {body}"
            ) from exc
        choices = data.get("choices") or []
        if not choices:
            raise RuntimeError("OpenAI-compatible provider returned no choices")
        message = choices[0].get("message") or {}
        content = message.get("content") or ""
        usage = data.get("usage") or {}
        result = AIResponse(
            model=str(data.get("model") or model or self.model),
            reasoning_effort=thinking,
            content=content,
            finish_reason=str(choices[0].get("finish_reason") or ""),
            prompt_tokens=int(usage.get("prompt_tokens") or 0),
            completion_tokens=int(usage.get("completion_tokens") or 0),
            total_tokens=int(usage.get("total_tokens") or 0),
            latency_seconds=round(time.monotonic() - started, 3),
            attempts=1,
        )
        self.usage.record(result)
        return result


def resolve_ai_provider(
    *,
    provider: str = "cloudflare",
    model: str,
    thinking: str = "max",
    creds_file: str | None = None,
    timeout: int = 120,
    sse_wall_budget: float = 0.0,
    stall_timeout: float = DEFAULT_STALL_SECONDS,
    api_base: str | None = None,
    api_key_env: str = "ANGERONA_AI_API_KEY",
    allow_remote: bool = False,
) -> AIProvider:
    """Build the configured provider.

    ``local``/``openai``/``openai-compatible`` require no Cloudflare account and
    are the air-gapped path.  The default remains Cloudflare.
    """
    normalized = (provider or "cloudflare").strip().lower()
    if normalized in {"local", "openai", "openai-compatible", "compatible"}:
        base = (
            api_base
            or os.environ.get("ANGERONA_AI_BASE_URL")
            or "http://127.0.0.1:8080/v1"
        )
        key = os.environ.get(api_key_env) or "local"
        return OpenAICompatibleProvider(
            base_url=base,
            api_key=key,
            model=model,
            timeout=timeout,
            allow_remote=allow_remote,
            stall_timeout=stall_timeout,
            wall_budget=sse_wall_budget,
        )
    if normalized not in {"cloudflare", "cf"}:
        raise ValueError(f"unknown AI provider: {provider!r}")
    return CloudflareAIClient(
        creds_file=creds_file,
        primary_model=model,
        default_thinking=thinking,
        timeout=timeout,
        sse_wall_budget=sse_wall_budget,
        stall_timeout=stall_timeout,
    )
