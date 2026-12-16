"""Bring-your-own-model AI profiles.

A *profile* names one AI "mind" a user can plug into Angerona:

* ``cloudflare``        Workers AI with an account ID + API token (creds file or env)
* ``openai-compatible`` any ``/chat/completions`` API: OpenAI, OpenRouter, Perplexity,
                        Groq, DeepSeek, a local Ollama/LM Studio/vLLM server, ...
* ``claude-cli``        the user's Claude subscription through the ``claude`` CLI
* ``codex-cli``         the user's ChatGPT/Codex subscription through the ``codex`` CLI

Profiles live in ``<state_dir>/config/ai_profiles.json``. That file never holds a
secret: API keys stay in environment variables (``api_key_env``) or in the user's
own credentials file (``creds_file``), which is read only when a call is made.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .cloudflare_ai import AIResponse, UsageLedger

KINDS = ("cloudflare", "openai-compatible", "claude-cli", "codex-cli")

# OpenAI-compatible presets from each vendor's official docs (checked 2026-12-15):
# base URL, documented key variable, and how the API takes reasoning effort
# ("top" = top-level reasoning_effort, "openrouter" = reasoning.effort, "none" = not documented).
PRESETS: dict[str, dict[str, str]] = {
    "openai": {"base_url": "https://api.openai.com/v1", "api_key_env": "OPENAI_API_KEY", "effort_style": "top"},
    "openrouter": {"base_url": "https://openrouter.ai/api/v1", "api_key_env": "OPENROUTER_API_KEY",
                   "effort_style": "openrouter"},
    "perplexity": {"base_url": "https://api.perplexity.ai", "api_key_env": "PERPLEXITY_API_KEY",
                   "effort_style": "none"},
    "groq": {"base_url": "https://api.groq.com/openai/v1", "api_key_env": "GROQ_API_KEY", "effort_style": "top"},
    "together": {"base_url": "https://api.together.ai/v1", "api_key_env": "TOGETHER_API_KEY", "effort_style": "top"},
    "deepseek": {"base_url": "https://api.deepseek.com", "api_key_env": "DEEPSEEK_API_KEY", "effort_style": "top"},
    "mistral": {"base_url": "https://api.mistral.ai/v1", "api_key_env": "MISTRAL_API_KEY", "effort_style": "top"},
    "xai": {"base_url": "https://api.x.ai/v1", "api_key_env": "XAI_API_KEY", "effort_style": "top"},
    "gemini": {"base_url": "https://generativelanguage.googleapis.com/v1beta/openai",
               "api_key_env": "GEMINI_API_KEY", "effort_style": "top"},
    "ollama": {"base_url": "http://127.0.0.1:11434/v1", "api_key_env": "", "effort_style": "top"},
    "lmstudio": {"base_url": "http://127.0.0.1:1234/v1", "api_key_env": "", "effort_style": "none"},
}
EFFORT_STYLES = ("top", "openrouter", "none")

CLAUDE_EFFORTS = ("low", "medium", "high", "xhigh", "max")
CODEX_EFFORTS = ("low", "medium", "high", "xhigh", "max", "ultra")
_SAFE_TOKEN = re.compile(r"^[A-Za-z0-9._:/@\[\]\-]{1,200}$")  # model ids, never shell text
_NAME = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


@dataclass
class AIProfile:
    name: str
    kind: str
    model: str
    effort: str = "max"
    base_url: str = ""
    api_key_env: str = ""
    creds_file: str = ""
    reviewer_model: str = ""   # optional second model for review passes
    repair_model: str = ""     # optional model for the last repair round
    effort_style: str = "top"  # openai-compatible only: see PRESETS
    stall_seconds: int = 600   # give up only after this long with no output at all
    wall_seconds: int = 0      # 0 = no wall-clock cap: let max-effort reasoning finish

    def validate(self) -> None:
        if not _NAME.fullmatch(self.name):
            raise ValueError("profile name: letters, digits, '-' and '_' only")
        if self.kind not in KINDS:
            raise ValueError(f"kind must be one of {', '.join(KINDS)}")
        for value in (self.model, self.reviewer_model, self.repair_model):
            if value and not _SAFE_TOKEN.fullmatch(value):
                raise ValueError(f"unsafe model id: {value!r}")
        if not self.model and self.kind in ("cloudflare", "openai-compatible"):
            raise ValueError("model is required for API profiles")
        if self.kind == "openai-compatible" and not self.base_url:
            raise ValueError("base_url is required for openai-compatible profiles")
        if self.kind == "claude-cli" and self.effort and self.effort not in CLAUDE_EFFORTS:
            raise ValueError(f"claude effort must be one of {CLAUDE_EFFORTS}")
        if self.kind == "codex-cli" and self.effort and self.effort not in CODEX_EFFORTS:
            raise ValueError(f"codex effort must be one of {CODEX_EFFORTS}")
        if self.stall_seconds < 30 or self.wall_seconds < 0:
            raise ValueError("stall_seconds must be >= 30 and wall_seconds >= 0 (0 = no limit)")
        if self.effort_style not in EFFORT_STYLES:
            raise ValueError(f"effort_style must be one of {EFFORT_STYLES}")
        if self.api_key_env and not re.fullmatch(r"[A-Z_][A-Z0-9_]*", self.api_key_env):
            raise ValueError("api_key_env must be an environment variable NAME, not a key")


# ------------------------------------------------------------------ store

def profiles_path() -> Path:
    from ..config import state_home

    return state_home() / "config" / "ai_profiles.json"


def load_store(path: Path | None = None) -> dict[str, Any]:
    path = path or profiles_path()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"active": "", "profiles": {}}
    data.setdefault("active", "")
    data.setdefault("profiles", {})
    return data


def save_store(store: dict[str, Any], path: Path | None = None) -> None:
    path = path or profiles_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(store, indent=2, sort_keys=True), encoding="utf-8")
    os.replace(tmp, path)


def add_profile(profile: AIProfile, *, make_active: bool = False, path: Path | None = None) -> None:
    profile.validate()
    store = load_store(path)
    store["profiles"][profile.name] = asdict(profile)
    if make_active or not store["active"]:
        store["active"] = profile.name
    save_store(store, path)


def get_profile(name: str | None = None, path: Path | None = None) -> AIProfile:
    store = load_store(path)
    key = name or os.environ.get("ANGERONA_AI_PROFILE") or store["active"]
    if not key:
        raise ValueError("no AI profile configured: run `angerona ai add ...` first")
    raw = store["profiles"].get(key)
    if raw is None:
        raise ValueError(f"unknown AI profile {key!r}; have: {', '.join(store['profiles']) or 'none'}")
    try:
        profile = AIProfile(**raw)
    except TypeError as exc:
        # Unknown keys in the store (newer/older format) must surface as a
        # clear profile error, not escape the ValueError handlers callers write.
        known = {f for f in AIProfile.__dataclass_fields__}
        unknown = sorted(set(raw) - known)
        raise ValueError(
            f"AI profile {key!r} has unsupported fields {unknown} "
            f"(known: {sorted(known)}); edit or re-add the profile"
        ) from exc
    profile.validate()
    return profile


# ------------------------------------------------------------------ subscription CLIs as chat

def _flatten(conversation: list[dict[str, Any]]) -> tuple[str, str]:
    """Split OpenAI-style messages into (system prompt, transcript prompt)."""
    system = "\n\n".join(str(m.get("content") or "") for m in conversation if m.get("role") == "system")
    turns = [m for m in conversation if m.get("role") != "system"]
    if len(turns) == 1:
        return system, str(turns[0].get("content") or "")
    body = "\n\n".join(f"[{m.get('role', 'user')}]\n{m.get('content') or ''}" for m in turns)
    return system, body


def _cli(name: str) -> str:
    found = shutil.which(name)
    if not found:
        raise RuntimeError(f"`{name}` CLI not found on PATH; install it and log in first")
    from .runtime import _windows_native_argv

    return _windows_native_argv([found])[0]  # native .exe on Windows: no cmd.exe argument parsing


@dataclass
class ClaudeCLIChatProvider:
    """One-shot, tool-less calls to the user's Claude subscription via ``claude -p``."""

    model: str = ""
    effort: str = "max"
    timeout: int | None = None  # None = wait for the answer however long max effort takes
    usage: UsageLedger = field(default_factory=UsageLedger)

    def chat(self, conversation, *, model: str = "", thinking: str = "", temperature: float = 0.1,
             max_tokens: int = 16384) -> AIResponse:
        system, prompt = _flatten(conversation)
        effort = thinking if thinking in CLAUDE_EFFORTS else self.effort
        args = [_cli("claude"), "-p", "--output-format", "json",
                # dontAsk + no allowed tools: every tool call is denied, so this is pure chat.
                "--permission-mode", "dontAsk", "--no-session-persistence"]
        if model or self.model:
            args += ["--model", model or self.model]
        if effort:
            args += ["--effort", effort]
        if system:
            args += ["--system-prompt", system]
        started = time.monotonic()
        with tempfile.TemporaryDirectory(prefix="angerona-claude-") as cwd:  # no project context
            proc = subprocess.run(args, input=prompt, capture_output=True, text=True,
                                  encoding="utf-8", errors="replace", timeout=self.timeout, cwd=cwd)
        try:
            data = json.loads(proc.stdout.strip().splitlines()[-1]) if proc.stdout.strip() else {}
        except ValueError:
            data = {}
        if proc.returncode != 0 or data.get("is_error") or "result" not in data:
            raise RuntimeError(f"claude CLI failed (rc={proc.returncode}): "
                               f"{(data.get('result') or proc.stderr or proc.stdout)[-600:]}")
        usage = data.get("usage") or {}
        result = AIResponse(
            model=str(model or self.model or "claude-subscription"),
            reasoning_effort=effort or None,
            content=str(data.get("result") or ""),
            finish_reason=str(data.get("subtype") or "success"),
            prompt_tokens=int(usage.get("input_tokens") or 0),
            completion_tokens=int(usage.get("output_tokens") or 0),
            total_tokens=int(usage.get("input_tokens") or 0) + int(usage.get("output_tokens") or 0),
            cached_tokens=int(usage.get("cache_read_input_tokens") or 0),
            estimated_cost_usd=float(data.get("total_cost_usd") or 0.0),
            latency_seconds=round(time.monotonic() - started, 3),
        )
        self.usage.record(result)
        return result


@dataclass
class CodexCLIChatProvider:
    """One-shot calls to the user's Codex subscription via ``codex exec`` (read-only sandbox)."""

    model: str = ""
    effort: str = "xhigh"
    timeout: int | None = None
    usage: UsageLedger = field(default_factory=UsageLedger)

    def chat(self, conversation, *, model: str = "", thinking: str = "", temperature: float = 0.1,
             max_tokens: int = 16384) -> AIResponse:
        from .runtime import _codex_final_text

        system, prompt = _flatten(conversation)
        if system:
            prompt = f"{system}\n\n{prompt}"
        effort = thinking if thinking in CODEX_EFFORTS else self.effort
        started = time.monotonic()
        with tempfile.TemporaryDirectory(prefix="angerona-codex-") as cwd:
            args = [_cli("codex"), "--ask-for-approval", "never", "exec", "--json",
                    "--color", "never", "--skip-git-repo-check", "--ephemeral",
                    # The user's ~/.codex/config.toml may pin a model their plan cannot use;
                    # the profile is the source of truth (same as the agent runtime).
                    "--ignore-user-config", "--ignore-rules",
                    "--sandbox", "read-only", "--cd", cwd]
            if model or self.model:
                args += ["--model", model or self.model]
            if effort:
                args += ["-c", f"model_reasoning_effort={effort}"]
            args.append("-")
            proc = subprocess.run(args, input=prompt, capture_output=True, text=True,
                                  encoding="utf-8", errors="replace", timeout=self.timeout, cwd=cwd)
        events: list[dict] = []
        for line in proc.stdout.splitlines():
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            if isinstance(ev, dict):
                events.append(ev)
        text = _codex_final_text(events)
        if proc.returncode != 0 or not text:
            errors = [str((e.get("error") or {}).get("message") or e.get("message") or "")
                      for e in events if e.get("type") in ("error", "turn.failed")]
            raise RuntimeError(f"codex CLI failed (rc={proc.returncode}): "
                               f"{'; '.join(x for x in errors if x)[-600:] or proc.stderr[-600:]}")
        usage: dict[str, Any] = {}
        for ev in events:
            if ev.get("type") == "turn.completed" and isinstance(ev.get("usage"), dict):
                usage = ev["usage"]
        prompt_tokens = int(usage.get("input_tokens") or 0)
        completion_tokens = int(usage.get("output_tokens") or 0)
        result = AIResponse(
            model=str(model or self.model or "codex-subscription"),
            reasoning_effort=effort or None,
            content=text,
            finish_reason="stop",
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            total_tokens=prompt_tokens + completion_tokens,
            cached_tokens=int(usage.get("cached_input_tokens") or 0),
            latency_seconds=round(time.monotonic() - started, 3),
        )
        self.usage.record(result)
        return result


# ------------------------------------------------------------------ build

def build_chat_provider(profile: AIProfile, *, timeout: int | None = None):
    """Return an object with ``chat(conversation, model=, thinking=, ...)`` for ``profile``.

    Time policy for every kind: no wall-clock cap unless ``wall_seconds`` (or ``timeout``)
    is set; API streams are abandoned only after ``stall_seconds`` without a byte.
    """
    profile.validate()
    wall = timeout if timeout is not None else (profile.wall_seconds or None)
    if profile.kind == "claude-cli":
        return ClaudeCLIChatProvider(model=profile.model, effort=profile.effort, timeout=wall)
    if profile.kind == "codex-cli":
        return CodexCLIChatProvider(model=profile.model, effort=profile.effort, timeout=wall)
    from .ai_provider import resolve_ai_provider

    common = dict(model=profile.model, thinking=profile.effort, timeout=300,
                  sse_wall_budget=float(wall or 0), stall_timeout=float(profile.stall_seconds))
    if profile.kind == "cloudflare":
        return resolve_ai_provider(provider="cloudflare", creds_file=profile.creds_file or None, **common)
    key_env = profile.api_key_env or "ANGERONA_AI_API_KEY"
    if profile.api_key_env and not os.environ.get(profile.api_key_env):
        raise ValueError(f"set the {profile.api_key_env} environment variable for profile {profile.name!r}")
    # The user configured this endpoint explicitly, so a remote host is intended.
    provider = resolve_ai_provider(provider="openai-compatible", api_base=profile.base_url,
                                   api_key_env=key_env, allow_remote=True, **common)
    provider.effort_style = profile.effort_style
    return provider
