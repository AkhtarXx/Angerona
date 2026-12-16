"""BYO-model AI profiles: storage hygiene, presets, provider payloads, CLI wiring."""

from __future__ import annotations

import json
import types
from pathlib import Path

import pytest

from src.agents import ai_profiles as ap
from src.agents.ai_provider import OpenAICompatibleProvider


def test_profiles_store_no_secrets_and_switch_active(tmp_path):
    path = tmp_path / "ai.json"
    ap.add_profile(ap.AIProfile("cf", "cloudflare", "@cf/zai-org/glm-5.3", creds_file="C:/x/creds.txt"), path=path)
    ap.add_profile(ap.AIProfile("px", "openai-compatible", "sonar-pro", base_url="https://api.perplexity.ai",
                                api_key_env="PERPLEXITY_API_KEY", effort_style="none"), make_active=True, path=path)
    store = json.loads(path.read_text())
    assert store["active"] == "px"
    assert ap.get_profile(path=path).model == "sonar-pro"
    assert ap.get_profile("cf", path=path).kind == "cloudflare"
    assert "sk-" not in path.read_text()


@pytest.mark.parametrize("bad", [
    dict(name="x y", kind="claude-cli", model=""),                       # bad name
    dict(name="a", kind="openai-compatible", model="m"),                 # no base_url
    dict(name="a", kind="claude-cli", model="opus; rm -rf /"),           # shell text as model
    dict(name="a", kind="claude-cli", model="opus", effort="ultra"),     # claude has no ultra
    dict(name="a", kind="openai-compatible", model="m", base_url="https://x", api_key_env="sk-live-123"),
])
def test_profile_validation_rejects(bad):
    with pytest.raises(ValueError):
        ap.AIProfile(**bad).validate()


def test_presets_match_official_docs_snapshot():
    assert ap.PRESETS["together"]["base_url"] == "https://api.together.ai/v1"
    assert ap.PRESETS["openrouter"]["effort_style"] == "openrouter"
    assert ap.PRESETS["perplexity"]["effort_style"] == "none"
    assert all(v["effort_style"] in ap.EFFORT_STYLES for v in ap.PRESETS.values())


def _capture_payloads(monkeypatch, provider, fail_first=False):
    sent = []

    def fake_send(payload, *, model, thinking):
        sent.append(dict(payload))
        if fail_first and len(sent) == 1:
            raise RuntimeError("OpenAI-compatible provider HTTP 400: unsupported reasoning_effort")
        return types.SimpleNamespace(content="ok")

    monkeypatch.setattr(provider, "_send", fake_send)
    return sent


@pytest.mark.parametrize("style,key", [("top", "reasoning_effort"), ("openrouter", "reasoning"), ("none", None)])
def test_effort_style_shapes_payload(monkeypatch, style, key):
    p = OpenAICompatibleProvider(base_url="https://api.example.com/v1", api_key="k", model="m",
                                 allow_remote=True, effort_style=style)
    sent = _capture_payloads(monkeypatch, p)
    p.chat([{"role": "user", "content": "hi"}], model="m", thinking="max")
    body = sent[0]
    if key is None:
        assert "reasoning_effort" not in body and "reasoning" not in body
    elif key == "reasoning":
        assert body["reasoning"] == {"effort": "max"}
    else:
        assert body["reasoning_effort"] == "max"


def test_effort_rejected_by_model_retries_without_it(monkeypatch):
    p = OpenAICompatibleProvider(base_url="https://api.example.com/v1", api_key="k", model="m",
                                 allow_remote=True, effort_style="top")
    sent = _capture_payloads(monkeypatch, p, fail_first=True)
    p.chat([{"role": "user", "content": "hi"}], model="m", thinking="max")
    assert "reasoning_effort" in sent[0] and "reasoning_effort" not in sent[1]


def test_claude_cli_chat_builds_tool_less_max_effort_call(monkeypatch):
    seen = {}

    def fake_run(args, **kw):
        seen["args"], seen["input"] = args, kw["input"]
        out = json.dumps({"type": "result", "result": "int f(void);", "is_error": False,
                          "usage": {"input_tokens": 5, "output_tokens": 3}, "total_cost_usd": 0.01})
        return types.SimpleNamespace(returncode=0, stdout=out, stderr="")

    monkeypatch.setattr(ap.shutil, "which", lambda n: f"/bin/{n}")
    monkeypatch.setattr(ap.subprocess, "run", fake_run)
    r = ap.ClaudeCLIChatProvider(model="opus", effort="max").chat(
        [{"role": "system", "content": "be terse"}, {"role": "user", "content": "clean this"}])
    a = seen["args"]
    assert a[a.index("--effort") + 1] == "max" and a[a.index("--model") + 1] == "opus"
    assert a[a.index("--permission-mode") + 1] == "dontAsk" and "--allowedTools" not in a
    assert a[a.index("--system-prompt") + 1] == "be terse" and seen["input"] == "clean this"
    assert r.content == "int f(void);" and r.completion_tokens == 3


def test_codex_cli_chat_ignores_user_config_and_reads_final_message(monkeypatch):
    seen = {}
    events = [{"type": "item.completed", "item": {"type": "agent_message", "text": "ANGERONA_OK"}},
              {"type": "turn.completed", "usage": {"input_tokens": 10, "output_tokens": 2}}]

    def fake_run(args, **kw):
        seen["args"] = args
        return types.SimpleNamespace(returncode=0, stdout="\n".join(map(json.dumps, events)), stderr="")

    monkeypatch.setattr(ap.shutil, "which", lambda n: f"/bin/{n}")
    monkeypatch.setattr(ap.subprocess, "run", fake_run)
    r = ap.CodexCLIChatProvider(effort="xhigh").chat([{"role": "user", "content": "hi"}])
    a = seen["args"]
    assert "--ignore-user-config" in a and "model_reasoning_effort=xhigh" in a
    assert a[a.index("--sandbox") + 1] == "read-only"
    assert r.content == "ANGERONA_OK" and r.prompt_tokens == 10


def test_run_profile_maps_to_agent_and_effort(tmp_path, monkeypatch):
    from src import cli

    path = tmp_path / "ai.json"
    ap.add_profile(ap.AIProfile("cx", "codex-cli", "", effort="xhigh"), path=path)
    ap.add_profile(ap.AIProfile("cf", "cloudflare", "@cf/zai-org/glm-5.3"), path=path)
    monkeypatch.setattr(ap, "profiles_path", lambda: path)
    monkeypatch.delenv("ANGERONA_AGENT_EFFORT", raising=False)
    ns = types.SimpleNamespace(ai_profile="cx", agent="claude", model=None)
    assert cli._apply_ai_profile_to_agents(ns) is None
    assert ns.agent == "codex"
    import os
    assert os.environ["ANGERONA_AGENT_EFFORT"] == "xhigh"
    err = cli._apply_ai_profile_to_agents(types.SimpleNamespace(ai_profile="cf", agent="claude", model=None))
    assert err and "tool-using harness" in err


def test_cloudflare_bills_timed_out_and_empty_calls(monkeypatch):
    from src.agents import cloudflare_ai as cf

    creds = cf.CloudflareCredentials(account_id="a" * 32, api_token="t" * 40, source="test")
    client = cf.CloudflareAIClient(credentials=creds, max_retries=1)
    calls = {"n": 0}

    def fake_sse(url, payload, wall_budget=None):
        calls["n"] += 1
        if payload["model"] == "@cf/zai-org/glm-5.3":
            exc = TimeoutError("SSE stream exceeded wall budget (900s)")
            exc.streamed_chars = 40_000          # ~10k reasoning tokens thrown away
            raise exc
        if calls["n"] == 2:                       # first fallback: thinking used every token
            return {"choices": [{"finish_reason": "length", "message": {"content": "", "reasoning_content": "x"}}],
                    "usage": {"prompt_tokens": 1000, "completion_tokens": 16000}}
        return {"choices": [{"finish_reason": "stop", "message": {"content": "int f(void);"}}],
                "usage": {"prompt_tokens": 1000, "completion_tokens": 200}}

    monkeypatch.setattr(client, "_post_sse_chat", fake_sse)
    monkeypatch.setattr(cf.time, "sleep", lambda s: None)
    r = client.chat([{"role": "user", "content": "clean"}], model="@cf/zai-org/glm-5.3")
    assert r.content == "int f(void);"
    ledger = client.usage.as_dict()
    assert ledger["calls"] == 3                       # failed attempts are counted
    assert ledger["completion_tokens"] >= 10_000 + 16_000 + 200
    assert ledger["estimated_cost_usd"] > r.estimated_cost_usd


class _FakeStream:
    def __init__(self, lines, ctype="text/event-stream", stall_after=None):
        self.headers = {"Content-Type": ctype}
        self._lines, self._stall_after = list(lines), stall_after

    def __iter__(self):
        for i, line in enumerate(self._lines):
            if self._stall_after is not None and i == self._stall_after:
                raise TimeoutError("timed out")
            yield line

    def read(self):
        return b"".join(self._lines)


def _sse(obj):
    return b"data: " + json.dumps(obj).encode() + b"\n"


def test_stream_has_no_wall_cap_and_reports_stalls(monkeypatch):
    from src.agents import cloudflare_ai as cf

    chunks = [_sse({"choices": [{"delta": {"reasoning_content": "think " * 50}}]}) for _ in range(20)]
    chunks += [_sse({"choices": [{"delta": {"content": "int f(void);"}, "finish_reason": "stop"}],
                     "usage": {"prompt_tokens": 5, "completion_tokens": 9}}), b"data: [DONE]\n"]
    clock = iter(range(0, 10_000_000, 600))      # every line "takes" 10 minutes
    monkeypatch.setattr(cf.time, "monotonic", lambda: next(clock))
    out = cf.read_openai_stream(_FakeStream(chunks))            # default: no wall cap
    assert out["choices"][0]["message"]["content"] == "int f(void);"
    assert out["usage"]["completion_tokens"] == 9

    with pytest.raises(TimeoutError) as stalled:
        cf.read_openai_stream(_FakeStream(chunks, stall_after=5))
    assert stalled.value.streamed_chars > 0                      # billed by the caller


def test_stream_passes_through_plain_json():
    from src.agents import cloudflare_ai as cf

    body = json.dumps({"choices": [{"message": {"content": "ok"}}]}).encode()
    out = cf.read_openai_stream(_FakeStream([body], ctype="application/json"))
    assert out["choices"][0]["message"]["content"] == "ok"


def test_profile_time_policy_defaults_to_no_wall_cap():
    p = ap.AIProfile("c", "cloudflare", "@cf/zai-org/glm-5.3", creds_file="x")
    assert p.wall_seconds == 0 and p.stall_seconds == 600
    with pytest.raises(ValueError):
        ap.AIProfile("c", "claude-cli", "opus", stall_seconds=5).validate()


def test_keepalive_only_stream_counts_as_stalled(monkeypatch):
    from src.agents import cloudflare_ai as cf

    pings = [b": keepalive\n"] * 50 + [_sse({"choices": [{"delta": {"content": "late"}}]})]
    clock = iter(range(0, 100_000, 60))           # each line = 1 minute
    monkeypatch.setattr(cf.time, "monotonic", lambda: next(clock))
    with pytest.raises(TimeoutError, match="no tokens"):
        cf.read_openai_stream(_FakeStream(pings), token_stall=600)
    clock2 = iter(range(0, 100_000, 60))
    monkeypatch.setattr(cf.time, "monotonic", lambda: next(clock2))
    think = [_sse({"choices": [{"delta": {"reasoning_content": "x"}}]})] * 50
    out = cf.read_openai_stream(_FakeStream(think + [b"data: [DONE]\n"]), token_stall=600)
    assert len(out["choices"][0]["message"]["reasoning_content"]) == 50   # long thinking is fine
