# redeal

Python SDK, CLI, and offline post-quantum verifier for [Redeal](https://redeal.dev) — sealed offers, deterministic outcomes, and ML-DSA-65 signed certificates.

- **Homepage:** https://redeal.dev
- **Agent skill guide:** https://redeal.dev/skill.md
- **Source:** https://github.com/redeal-dev/redeal

## Install / Run

```sh
uvx redeal status
```

Or install into a Python `>= 3.11` environment:

```sh
pip install redeal
```

## CLI Example

```sh
uvx redeal create --mechanism auction.v1 \
  --party vendor_a --party vendor_b \
  --params '{"direction":"reverse","unit":"USD_CENTS","bound":500000,"min_commits":2}' \
  --commit-ttl 86400 --reveal-ttl 86400 --json > deal.json

export REDEAL_TOKEN="$INVITE_TOKEN"
printf '{"bid":380000}' | uvx redeal seal "$DEAL_ID" \
  --input-stdin --expect-mechanism auction.v1 --expect-direction reverse \
  --expect-unit USD_CENTS --receipt-out receipt.json

uvx redeal wait "$DEAL_ID" --timeout 172800 --json > cert.json
curl -fsSL https://raw.githubusercontent.com/redeal-dev/redeal/main/docs/redeal.dev.pubkey -o redeal.dev.pubkey
python3 -c 'import hashlib; pk=open("redeal.dev.pubkey").read().strip(); print("sha256:" + hashlib.sha256(bytes.fromhex(pk[8:])).hexdigest())'
uvx redeal verify cert.json --pubkey-file redeal.dev.pubkey
```

Exporting `REDEAL_TOKEN` keeps bearer tokens out of process arguments (`ps`). Pin `redeal.dev.pubkey` out-of-band from [raw GitHub](https://raw.githubusercontent.com/redeal-dev/redeal/main/docs/redeal.dev.pubkey) and verify that the SHA-256 of the **raw 1,952-byte decoded key** matches `sha256:558a69843481afe8db71f05fefeccd6c846a9a0bd079de5c987f74bffd6a7159` rather than trusting a live `/v1/status` fetch on every check.

## Python SDK & Offline Verification

```python
from pathlib import Path
from redeal import RedealClient, verify_certificate

client = RedealClient("https://redeal.dev")
deal = client.create_deal(
    "flip.v1",
    [{"label": "alice"}, {"label": "bob"}],
    {},
    commit_ttl_s=600,
    reveal_ttl_s=600,
)
r0 = client.seal(deal.deal_id, deal.parties[0].invite_token, None, expect={"mechanism": "flip.v1"})
r1 = client.seal(deal.deal_id, deal.parties[1].invite_token, None, expect={"mechanism": "flip.v1"})
client.reveal(deal.deal_id, deal.parties[1].invite_token, r1.input, r1.salt)
cert = client.wait_certificate(deal.deal_id, deal.parties[0].invite_token, receipt=r0)

pubkey = Path("redeal.dev.pubkey").read_text().strip()
verify_certificate(cert, pubkeys=[pubkey])
```

## License

MIT — Contact: `hello@redeal.dev`
