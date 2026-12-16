# Bring your own AI

Angerona does not ship a model. You plug in the one you already pay for, as a
named **profile**. Profiles are saved in `workspaces/config/ai_profiles.json`
(or `$ANGERONA_HOME/config/`). That file never contains a key: it stores the
*name* of an environment variable, or the path to your own credentials file.

| Kind | What it uses | Good for |
|---|---|---|
| `claude-cli` | your Claude subscription through the `claude` CLI | agents (`run`, `full-re`) and `reconstruct` |
| `codex-cli` | your ChatGPT/Codex subscription through the `codex` CLI | agents (`run`, `full-re`) and `reconstruct` |
| `cloudflare` | Workers AI account ID + API token | `reconstruct` |
| `openai-compatible` | any `/chat/completions` API | `reconstruct` |

Supervisor and worker agents read files, edit code and run tools, so they need
a tool-using harness (`claude` or `codex`). API-only profiles drive the
single-call stages.

## Add a profile

```bash
# Subscriptions (log in to the CLI first: `claude` then /login, or `codex login`)
angerona ai add claude-max --kind claude-cli --model opus --effort max --use
angerona ai add codex-max  --kind codex-cli  --effort xhigh

# Cloudflare Workers AI (file with "Account ID" / "Your API Token", or set
# CLOUDFLARE_ACCOUNT_ID + CLOUDFLARE_API_TOKEN)
angerona ai add cf --kind cloudflare --model @cf/zai-org/glm-5.3 --effort max --creds-file ~/cloudflare_creds.txt

# Any OpenAI-compatible provider: pick a preset, export its key variable
angerona ai presets
export PERPLEXITY_API_KEY=...
angerona ai add px --preset perplexity --model sonar-reasoning-pro
export OPENROUTER_API_KEY=...
angerona ai add or --preset openrouter --model anthropic/claude-opus --effort max

# Self-hosted / custom endpoint
angerona ai add local --kind openai-compatible --base-url http://127.0.0.1:8000/v1 --model my-model
```

`--effort` is sent the way each vendor documents it (`--effort-style`):
`top` = top-level `reasoning_effort` (OpenAI, Groq, DeepSeek, Mistral, xAI,
Gemini, Ollama, Cloudflare), `openrouter` = `reasoning.effort`, `none` = not
sent (Perplexity Sonar, LM Studio). If a model rejects the value, the request
is retried once without it.

## Time and token policy

Quality comes first, so nothing is cut off on a clock by default:

- **No wall-clock cap.** A max-effort answer that takes 40 minutes is allowed to
  finish. API answers are streamed, so the call stays alive while the model sends
  reasoning or answer tokens.
- **Stall detection instead.** A call is abandoned only when *no byte* arrives for
  `--stall-seconds` (default 600), which means a dead connection or a hung
  server. It is then retried or handed to the next fallback model.
- **Token room grows.** `reconstruct` asks for 32,768 output tokens; if max
  reasoning uses them all and returns no answer, the limit doubles up to
  131,072 and the call is retried.
- **Every attempt is billed.** Tokens from failed or abandoned attempts are
  recorded too, so an optional `--max-cost-usd` sees the real spend.
- **Agents** (`run`, `full-re`): `--wall-timeout` and `--audit-wall-timeout`
  default to 0 (no limit), `--idle-timeout` (600 s) catches a silent agent, and
  the agent-call cap defaults to 10,000.

Set a limit only if you want one: `angerona ai add ... --wall-seconds 3600`,
`reconstruct --max-wall-seconds`, `--max-cost-usd`, or `run --wall-timeout`.

## Check and use it

```bash
angerona ai list                 # * marks the active profile
angerona ai test px              # one real request; prints tokens and latency
angerona ai use px               # change the active profile

angerona reconstruct ./target --ai-profile cf
angerona run ./target --ai-profile claude-max
ANGERONA_AI_PROFILE=codex-max angerona full-re ./target
```

With a profile, `reconstruct` uses its model for every role unless the profile
sets `--reviewer-model` / `--repair-model`. For agents, the profile chooses the
harness (`claude`/`codex`), the model and the effort (`--effort` for Claude,
`model_reasoning_effort` for Codex).

## Data egress

The deterministic Ghidra/IDA export path never sends data anywhere. Every AI
profile sends the same material: per-function decompilation, strings, callee
names, recovered type hints, `.rodata` hex samples and the prompts. Raw binary
bytes are not uploaded as a file. `claude-cli` sends it to Anthropic and
`codex-cli` to OpenAI under your subscription terms; API profiles send it to the
endpoint you configured. For air-gapped work use a loopback
`openai-compatible` endpoint. Profiles created with `angerona ai add` are
treated as an explicit opt-in to their (possibly remote) endpoint, the same as
`--allow-remote-ai`.

## Flag-only usage (no profile)

### Cloudflare Workers AI (default)

```bash
export CLOUDFLARE_ACCOUNT_ID=...
export CLOUDFLARE_API_TOKEN=...
angerona reconstruct target.exe --analysis-json code/analysis.json \
  --provider cloudflare --model @cf/openai/gpt-oss-120b \
  --max-cost-usd 5 --max-wall-seconds 3600
```

Data sent: per-function decompilation, strings, callee names, recovered type
hints, `.rodata` hex samples used as globals hints, and the prompts. Raw binary
bytes are not uploaded as a file. Credentials are read from the environment or
`--cf-creds`; they are never written into a workspace.

### OpenAI-compatible / local

```bash
# llama.cpp, vLLM, Ollama OpenAI API, LM Studio, or a self-hosted gateway
export ANGERONA_AI_API_KEY=local
angerona reconstruct target.exe --analysis-json code/analysis.json \
  --provider openai-compatible \
  --api-base http://127.0.0.1:8080/v1 \
  --model local-model \
  --max-wall-seconds 3600
```

`--api-key-env` selects the environment variable holding the key. The default
base URL is `http://127.0.0.1:8080/v1`; `ANGERONA_AI_BASE_URL` is also honored.
Loopback endpoints are accepted by default. A non-loopback endpoint requires
`--allow-remote-ai`; the client refuses credentials in the URL, disables
environment/registry proxies, disables redirects, and caps response bodies.
This is the air-gapped path when the endpoint is local.

## Budgets

- `--max-cost-usd N` is supported only for Cloudflare, which reports an
  estimated USD cost. With an OpenAI-compatible/local endpoint the run fails
  closed instead of silently treating cost as zero; use `--max-wall-seconds`.
- `--max-wall-seconds N` stops before the next AI call when wall time reaches
  N. It is checked before function rounds, DDPF, skin, CLI repair, and the
  security review; a budget stop exits non-zero and leaves the run incomplete.
- The run remains `incomplete`; it does not pretend skipped functions were
  reconstructed.

## Honest limits

- The OpenAI-compatible client is a minimal `/chat/completions` client: it sends
  reasoning effort as the vendor documents it (see `effort_style`) but does not
  stream or count tokens itself; it reports what the server returns.
- Cost estimates for OpenAI-compatible and subscription profiles are zero; that is why `--max-cost-usd` is
  refused for them.
- Cloudflare remains the only provider with the curated fallback model chain.
- Model output is still validated as C before it can enter `src/`; a provider
  returning JSON or malformed code is rejected and counted as `DRAFT`, not
  `compiled`.
- Compiler/CLI diagnostics may contain host paths. Run untrusted or
  semi-trusted models against a local endpoint; do not point a remote endpoint
  at a host whose compiler/CLI output you are unwilling to share.
