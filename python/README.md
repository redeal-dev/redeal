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

printf '{"bid":380000}' | uvx redeal seal "$DEAL_ID" --token "$INVITE_TOKEN" \
  --input-stdin --expect-mechanism auction.v1 --expect-direction reverse \
  --expect-unit USD_CENTS --receipt-out receipt.json

uvx redeal wait "$DEAL_ID" --token "$INVITE_TOKEN" --json > cert.json
uvx redeal verify cert.json --pubkey "$PUBKEY"
```

## Python SDK & Offline Verification

```python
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

pubkey = client.status()["current_pubkey"]
verify_certificate(cert, pubkeys=[pubkey])
```

## License

MIT — Contact: `hello@redeal.dev`
