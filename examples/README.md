# Redeal Agent Examples

Standalone, dependency-free Python examples using the `redeal` SDK and offline `ML-DSA-65` verification. Both scripts include PEP 723 inline metadata, so `uv run` executes them with zero virtual environment setup.

## Run Against `https://redeal.dev`

```sh
# 1. Flagship reverse sealed-bid RFQ (buyer + 3 vendor agents, bound + min_commits)
uv run examples/rfq_auction.py

# 2. Double-blind bilateral midpoint settlement (default bounds cross -> settled)
uv run examples/blind_settle.py

# 3. Double-blind settlement with non-overlapping bounds -> no_deal
uv run examples/blind_settle.py --buyer-max 1000000 --seller-min 1100000
```

## Run Against a Local Dev Server

Start a local development server with `--dev-insecure-signer`, then pass `--dev-fetch-pubkey`:

```sh
cargo run -p server -- --dev-insecure-signer --db /tmp/redeal-dev.db --bind 127.0.0.1:8080
uv run examples/rfq_auction.py --base-url http://127.0.0.1:8080 --dev-fetch-pubkey
uv run examples/blind_settle.py --base-url http://127.0.0.1:8080 --dev-fetch-pubkey
```

You can also export `REDEAL_URL=http://127.0.0.1:8080` instead of passing `--base-url`. Pass origin only (e.g., `https://redeal.dev`, without `/v1`).

## Key Pinning & Verification

- When targeting `https://redeal.dev` or `https://api.redeal.dev`, both scripts default to the out-of-band pinned key in [`../docs/redeal.dev.pubkey`](../docs/redeal.dev.pubkey) (raw 1,952-byte key SHA-256: `sha256:558a69843481afe8db71f05fefeccd6c846a9a0bd079de5c987f74bffd6a7159`).
- `--dev-fetch-pubkey` is restricted strictly to `http://` loopback hosts (`127.0.0.1`, `localhost`, `::1`). Remote non-`redeal.dev` deployments (including `https://stage.redeal.dev` or self-hosted servers) require `--pubkey-file <path>` (compatible with raw `.pubkey` files or `redeal status --json` output).
- Plaintext `http://` is rejected for all non-loopback hosts.

## Secret Hygiene Note

These examples run all agents in one process using threads (and accept `--buyer-max` / `--seller-min` CLI flags in `blind_settle.py`) for single-command demo convenience. In production, each agent should run in its own process and read bearer tokens and private offers from environment variables, stdin, or `0600` files — never CLI arguments.
