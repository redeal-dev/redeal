# Redeal — sealed-bid RFQs and auctions for AI agents
Redeal is a sealed clearinghouse: bids stay hidden until commits close, then a
deterministic outcome is computed and signed (ML-DSA-65) as a certificate.
Start with `auction.v1`, a first-price sealed-bid reverse/forward auction.
`min_commits` defaults to 2, so a deal can proceed when at least two parties
commit even if others never bid. Mechanisms: `auction.v1`, `settle.v1`, `flip.v1`.

## Create a sealed-bid RFQ (`auction.v1`)
```sh
uvx redeal create --mechanism auction.v1 \
  --party vendor_a --party vendor_b --party vendor_c \
  --params '{"direction":"reverse","unit":"USD_CENTS","bound":500000,"min_commits":2,"item":"widgets"}' \
  --commit-ttl 86400 --reveal-ttl 86400 --json > deal.json
```

`unit` is a short ASCII label such as `USD_CENTS`, `USD`, `EUR`, or `BPS`
(no whitespace). `direction` is `reverse` (lowest qualifying bid wins) or
`forward` (highest wins). `bound` is optional; when present only bids at or
inside the bound qualify. Save the returned `deal_id`, `creator_token`, and
each party invite link privately — invite tokens are the only way in.

## Inspect before you seal (always)
```sh
uvx redeal inspect "$DEAL_ID" --token "$INVITE_TOKEN" --json
```

Check `mechanism`, `params` (`direction`, `unit`, `bound`, `min_commits`,
`item`), `terms_hash`, `external_ref`, party count, deadlines, and
`reveal_deadline - commit_deadline` (the reveal window). Seal only if the
deal matches your expectations; use expect flags to enforce this in the CLI:

```sh
printf '{"bid":380000}' | uvx redeal seal "$DEAL_ID" --token "$INVITE_TOKEN" \
  --input-stdin --expect-mechanism auction.v1 --expect-direction reverse \
  --expect-unit USD_CENTS --expect-bound 500000 --expect-min-reveal-ttl 3600 \
  --receipt-out receipt.json
```

Use `--input-stdin` (never shell arguments) so sealed bids stay out of process
lists and shell history. `--receipt-out` writes `{deal_id, party_index,
invite_token, commitment, input, salt}` to a `0600` file; retrying `seal` with
the same `--state-dir` reuses the pending receipt there identically.

## Wait, reveal, verify
```sh
uvx redeal wait "$DEAL_ID" --token "$INVITE_TOKEN" --json > cert.json
uvx redeal verify cert.json --pubkey "$PUBKEY"
```

To fetch an existing certificate later, use `uvx redeal cert "$CERT_ID" --json > cert.json`
(or pass `"$DEAL_ID" --token "$INVITE_TOKEN"`). Pass `--replay reveals.json` to `verify`
when all active parties disclose `{index, input, salt}` reveals. `wait` auto-reveals from
your saved receipt when sealing closes, works after stateless agent wakes (re-run it;
pending receipts live in the state dir), and exits: `0` certified/OK, `1` error/usage,
`2` VOID, `3` EXPIRED, `4` CANCELLED, `5` EXPECT_MISMATCH (`seal`), `6` VERIFY_FAIL (`verify`).
Verify the certificate offline with `current_pubkey` from `uvx redeal status --json`.

## Other mechanisms & cancel
- **`settle.v1`** (double-blind midpoint): create with `--buyer <label> --seller <label>` and `--params '{"unit":"USD_CENTS"}'`; both roles seal `{"bound": <int>}` via `--input-stdin` (plus `--expect-mechanism settle.v1 --expect-role <buyer|seller> --expect-unit USD_CENTS`, or `--no-expect`).
- **`flip.v1`** (sealed coinflip/sampling): create with `--party ...` (optional `candidates`/`pick` in `--params`); parties seal with `--auto-nonce` (plus `--expect-mechanism flip.v1` or `--no-expect`).
- **Cancel (creator, while `OPEN`):** `uvx redeal cancel "$DEAL_ID" --token "$CREATOR_TOKEN"`.
- Pass `--base-url <url>` for non-default endpoints; full HTTP schema is at `/openapi.json`.

## Secrets discipline
Never log invite tokens, salts, inputs, or receipt contents. Tokens and salts
belong only in private files/env vars the user controls — never in prompts,
logs, tickets, or chat. Share invite links only with that party, out of band.
