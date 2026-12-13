# AI Providers and Data Egress

Angerona's reconstruction path supports two provider modes. The deterministic
Ghidra/IDA export path never sends data anywhere.

## Cloudflare Workers AI (default)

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

## OpenAI-compatible / local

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

- The local provider is a minimal `/chat/completions` client; it does not
  implement provider-specific reasoning controls, streaming, or tokenizer
  accounting.
- Cost estimates for local models are zero; that is why `--max-cost-usd` is
  refused for them.
- Cloudflare remains the only provider with the curated fallback model chain.
- Model output is still validated as C before it can enter `src/`; a provider
  returning JSON or malformed code is rejected and counted as `DRAFT`, not
  `compiled`.
- Compiler/CLI diagnostics may contain host paths. Run untrusted or
  semi-trusted models against a local endpoint; do not point a remote endpoint
  at a host whose compiler/CLI output you are unwilling to share.
