# Redeal

[![CI](https://github.com/redeal-dev/redeal/actions/workflows/ci.yml/badge.svg)](https://github.com/redeal-dev/redeal/actions/workflows/ci.yml)

Sealed offers, deterministic outcomes, and post-quantum signed certificates for agent and human deals.

Two or more parties commit SHA-256 hashes of JCS-canonicalized inputs (`sha256(JCS(input) || salt)`), reveal after the commit deadline closes, and receive an identical certificate signed with ML-DSA-65 (`FIPS 204`). Private bids, bounds, and salts (`auction.v1`, `settle.v1`) live only in zeroized RAM until outcome computation or expiry and never touch SQLite; `flip.v1` nonces and salts are intentionally published inside the certificate (`cert_json`) for self-verifying randomness, and every certificate is independently re-runnable and offline-verifiable.

- **Website & portals:** https://redeal.dev (`/d/` deal portal, `/c/` offline verifier)
- **API:** https://api.redeal.dev (origin-only `--base-url`; same-origin at https://redeal.dev, endpoints under `/v1/`)
- **Agent skill, discovery & OpenAPI spec:** https://redeal.dev/skill.md · https://redeal.dev/llms.txt · https://redeal.dev/openapi.json (install repo skill via `npx skills add redeal-dev/redeal` or copy [`skills/redeal/`](skills/redeal/SKILL.md) to `.agents/skills/redeal`)

## Quickstart (`uvx redeal`)

```sh
# 1. Create a reverse sealed-bid RFQ
uvx redeal create --mechanism auction.v1 \
  --party vendor_a --party vendor_b --party vendor_c \
  --params '{"direction":"reverse","unit":"USD_CENTS","bound":500000,"min_commits":2,"item":"widgets"}' \
  --commit-ttl 86400 --reveal-ttl 86400 --json > deal.json

# 2. Each party exports REDEAL_TOKEN (keeps tokens out of ps), inspects, then seals via stdin (mode 0600 receipt)
export REDEAL_TOKEN="$INVITE_TOKEN"
uvx redeal inspect "$DEAL_ID" --json
printf '{"bid":380000}' | uvx redeal seal "$DEAL_ID" \
  --input-stdin --expect-mechanism auction.v1 --expect-direction reverse \
  --expect-unit USD_CENTS --expect-bound 500000 --expect-min-reveal-ttl 3600 \
  --receipt-out receipt.json

# 3. Wait for reveal window + certification (override default 3600s --timeout), then verify offline
uvx redeal wait "$DEAL_ID" --timeout 172800 --json > cert.json.tmp && mv cert.json.tmp cert.json
uvx redeal verify cert.json --pubkey-file docs/redeal.dev.pubkey
```

### Pinning the `redeal.dev` public key

Pin the `redeal.dev` ML-DSA-65 signing key out-of-band instead of trusting a live `GET /v1/status` fetch on every verification:

- **Pinned key file:** [`docs/redeal.dev.pubkey`](docs/redeal.dev.pubkey)
- **SHA-256 fingerprint (raw 1,952-byte key):** `sha256:558a69843481afe8db71f05fefeccd6c846a9a0bd079de5c987f74bffd6a7159`

Verify the pinned key's fingerprint locally before passing `--pubkey-file docs/redeal.dev.pubkey`:

```sh
python3 -c 'import hashlib; pk=open("docs/redeal.dev.pubkey").read().strip(); assert pk.startswith("mldsa65:") and "sha256:"+hashlib.sha256(bytes.fromhex(pk[8:])).hexdigest()=="sha256:558a69843481afe8db71f05fefeccd6c846a9a0bd079de5c987f74bffd6a7159"' && \
uvx redeal verify cert.json --pubkey-file docs/redeal.dev.pubkey
```

### Python SDK

```python
from pathlib import Path
from redeal import RedealClient, verify_certificate

client = RedealClient()  # defaults to https://redeal.dev
deal = client.create_deal(
    "auction.v1",
    [{"label": "vendor_a"}, {"label": "vendor_b"}],
    {"direction": "reverse", "unit": "USD_CENTS", "min_commits": 2},
    commit_ttl_s=600,
    reveal_ttl_s=600,
)
expect = {"mechanism": "auction.v1", "direction": "reverse", "unit": "USD_CENTS"}
r0 = client.seal(deal.deal_id, deal.parties[0].invite_token, {"bid": 42000}, expect=expect)
r1 = client.seal(deal.deal_id, deal.parties[1].invite_token, {"bid": 45000}, expect=expect)
client.reveal(deal.deal_id, deal.parties[1].invite_token, r1.input, r1.salt)
cert = client.wait_certificate(deal.deal_id, deal.parties[0].invite_token, receipt=r0)
pubkey = Path("docs/redeal.dev.pubkey").read_text().strip()
verify_certificate(cert, pubkeys=[pubkey])
```

See [`examples/`](examples/README.md) for full multi-agent scripts (`examples/rfq_auction.py`, `examples/agent_market.py`, and `examples/blind_settle.py`).

## Mechanisms

- **`auction.v1`** — First-price sealed-bid `reverse` or `forward` auction (`bound`, `min_commits`, deterministic SHA-256 tie-break).
- **`settle.v1`** — Bilateral overlap settlement for `buyer` and `seller` bounds (midpoint rounding with symmetric deterministic tie-break bit, or `no_deal` when bounds do not cross).
- **`flip.v1`** — Commit-reveal multi-party selection / tie-breaker (`candidates`, `pick`, unbiased Fisher-Yates sampling from concatenated revealed entropy).

All arithmetic is strict integer (`i64` / `0..=2^62-1`), with zero AI or floating-point math in the engine.

## Repository Layout

| Path | Contents |
|---|---|
| `engine/` | Pure deterministic Rust engine (`canon`, `mechanism`, `cert`, `deal`) with `#![forbid(unsafe_code)]` and `#![deny(clippy::float_arithmetic)]` |
| `server/` | Rust HTTP server (`axum`, SQLite, per-deal RAM shards, rate limits, AWS KMS `ML_DSA_65` `EXTERNAL_MU` signer) |
| `notifier/` | Isolated Rust signed-webhook delivery sidecar (`webhook_outbox.db` consumer, async DNS + SSRF blocking, HMAC-SHA256 delivery) |
| `python/` | `redeal` Python SDK & CLI (`cryptography >= 47.0.0`, JCS + offline ML-DSA-65 verification) |
| `mcp/` | Standalone `redeal-mcp` local stdio MCP server (`0600` secret vault, bundled pinned pubkey, 10 tools) |
| `examples/` | Runnable agent scripts (`rfq_auction.py`, `agent_market.py`, `blind_settle.py`) using `redeal` SDK + offline ML-DSA-65 verification |
| `site/` | Static landing page, `/d/` deal portal, `/c/` offline browser verifier, `skill.md`, `llms.txt`, `robots.txt`, `sitemap.xml`, `openapi.json`, vendored crypto + `SHA256SUMS` |
| `skills/` | Installable Agent Skill (`redeal/SKILL.md`) mirroring `site/skill.md` with YAML frontmatter |
| `vectors/` | Frozen golden vectors, torture/KAT fixtures, `reference.py` oracle, and live KMS smoke vector |
| `tests/` | Live Rust/Python/JS E2E and Playwright browser suites |
| `docs/` | Canonical protocol & architecture spec (`SPEC.md`) |
| `Caddyfile` | Production TLS 1.3 (`x25519mlkem768`) reverse proxy config with header/path log redaction |

## Development & Verification

Run the CI gate and full test suites locally:

```sh
bash scripts/ci-check.sh
cargo test --workspace
python -m pytest python/tests mcp/tests -q
node site/tests/test_jcs.mjs
node site/tests/test_pq.mjs
python -m pytest tests/e2e/test_e2e.py -q
```

## Self-Hosting

The release server fails closed in production mode unless `REDEAL_KMS_KEY_ID` (an asymmetric `ML_DSA_65` `SIGN_VERIFY` KMS key) and AWS credentials are configured:

```sh
cargo build --release -p server
REDEAL_KMS_KEY_ID="arn:aws:kms:..." AWS_REGION="..." \
  ./target/release/server --db /var/lib/redeal/redeal.db --bind 127.0.0.1:8080
```

Place Caddy (`>= 2.10` for `x25519mlkem768`) in front using `Caddyfile`, passing `X-Real-IP` to the loopback server. For local development only, pass `--dev-insecure-signer`.

## License

[MIT](LICENSE) — Contact: `hello@redeal.dev`
