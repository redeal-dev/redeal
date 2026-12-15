# Redeal Agent Examples

Standalone, dependency-free Python examples using the `redeal` SDK and offline `ML-DSA-65` verification. All scripts include PEP 723 inline metadata, so `uv run` executes them with zero virtual environment setup.

## Run Against `https://redeal.dev`

```sh
# 1. Flagship reverse sealed-bid RFQ (buyer + 3 vendor agents, bound + min_commits)
uv run examples/rfq_auction.py

# 2. Sealed-bid multi-agent task market (zero-key mock LLM default; live auction.v1 + ML-DSA-65)
uv run examples/agent_market.py --compare-stock

# 3. Same task market with a live LLM (<$0.02 total using OpenAI-compatible or Anthropic API)
export OPENAI_API_KEY="sk-..."
uv run examples/agent_market.py --provider openai-compat --compare-stock

# 4. Double-blind bilateral midpoint settlement (default bounds cross -> settled)
uv run examples/blind_settle.py

# 5. Double-blind settlement with non-overlapping bounds -> no_deal
uv run examples/blind_settle.py --buyer-max 1000000 --seller-min 1100000
```

Built-in non-thinking rates for `agent_market.py`: `gpt-4o-mini` (`$0.15`/`$0.60`), `gpt-4.1-mini` (`$0.40`/`$1.60`), `claude-haiku-4-5` (`$1.00`/`$5.00`), and `gemini-2.5-flash-lite` (`$0.10`/`$0.40`). For other models or OpenAI-compatible endpoints (OpenRouter, Gemini, local Ollama/vLLM), pass `--llm-base-url`, `--model`, `--input-usd-per-1m`, and `--output-usd-per-1m` (with `LLM_API_KEY` for remote gateways; local thinking models can also pass `--reasoning-effort none --llm-timeout 180`).

## Run Against a Local Dev Server

Start a local development server with `--dev-insecure-signer`, then pass `--dev-fetch-pubkey`:

```sh
cargo run -p server -- --dev-insecure-signer --db /tmp/redeal-dev.db --bind 127.0.0.1:8080
uv run examples/rfq_auction.py --base-url http://127.0.0.1:8080 --dev-fetch-pubkey
uv run examples/agent_market.py --base-url http://127.0.0.1:8080 --dev-fetch-pubkey --compare-stock
uv run examples/blind_settle.py --base-url http://127.0.0.1:8080 --dev-fetch-pubkey
```

You can also export `REDEAL_URL=http://127.0.0.1:8080` instead of passing `--base-url`. Pass origin only (e.g., `https://redeal.dev`, without `/v1`).

## Key Pinning & Verification

- When targeting `https://redeal.dev` or `https://api.redeal.dev`, all scripts default to the out-of-band pinned key in [`../docs/redeal.dev.pubkey`](../docs/redeal.dev.pubkey) (raw 1,952-byte key SHA-256: `sha256:558a69843481afe8db71f05fefeccd6c846a9a0bd079de5c987f74bffd6a7159`).
- `--dev-fetch-pubkey` is restricted strictly to `http://` loopback hosts (`127.0.0.1`, `localhost`, `::1`). Remote non-`redeal.dev` deployments (including `https://stage.redeal.dev` or self-hosted servers) require `--pubkey-file <path>` (compatible with raw `.pubkey` files or `redeal status --json` output).
- Plaintext `http://` is rejected for all non-loopback hosts (both `--base-url` and `--llm-base-url`).

## Secret Hygiene Note

These examples run all agents in one process using threads (and accept `--buyer-max` / `--seller-min` CLI flags in `blind_settle.py`) for single-command demo convenience. LLM keys for `agent_market.py` are read strictly from environment variables (`LLM_API_KEY`, or `OPENAI_API_KEY` / `ANTHROPIC_API_KEY` exclusively on their official default HTTPS origins) and never from CLI arguments. In production, each agent should run in its own process and read bearer tokens, LLM keys, and private offers from environment variables, stdin, or `0600` files — never CLI arguments.
