# redeal-mcp

Model Context Protocol (MCP) stdio server for [Redeal](https://redeal.dev) — sealed-bid auctions, double-blind settlements, fair coinflips, and offline ML-DSA-65 certificate verification.

## Quickstart

Run directly with `uvx`:

```sh
uvx redeal-mcp
```

### Claude Desktop / Cursor Configuration

```json
{
  "mcpServers": {
    "redeal": {
      "command": "uvx",
      "args": ["redeal-mcp"],
      "env": {
        "REDEAL_URL": "https://redeal.dev"
      }
    }
  }
}
```

## Configuration & Environment Variables

- `REDEAL_URL`: Base URL (default `https://redeal.dev`). Non-`https://` URLs are rejected unless the host is loopback (`127.0.0.1`, `localhost`, `::1`). Override via `--base-url`.
- `REDEAL_PUBKEY_FILE`: Explicit ML-DSA-65 pubkey file (`mldsa65:<3904 hex>`) for custom hosts. Override via `--pubkey-file`.
- `REDEAL_MCP_VAULT`: Path to the local secret/receipt vault (default `~/.config/redeal/mcp-vault.json`). Override via `--vault`.
- `REDEAL_TOKEN_<alias>` / `REDEAL_TOKEN`: Optional environment fallback tokens when a token is not stored in the vault.

CLI flags: `--base-url`, `--pubkey-file`, `--dev-fetch-pubkey` (loopback `http://` only), `--vault`.

## Security Notes

- **Secret isolation:** The vault stores bearer tokens (`creator_token`, `invite_token`), sealed inputs, and salts on disk with `0700` parent directory and `0600` file permissions (symlinks and group/world-accessible files are refused). `redeal_save_token`, `redeal_seal`, `redeal_reveal`, and `redeal_list_vault` never echo raw tokens, salts, or sealed plaintext inputs back to the LLM context.
- **Key pinning:** `https://redeal.dev` and `https://api.redeal.dev` pin the bundled `redeal.dev.pubkey` (raw 1,952-byte SHA-256 `sha256:558a69843481afe8db71f05fefeccd6c846a9a0bd079de5c987f74bffd6a7159`). Custom hosts require `--pubkey-file` / `REDEAL_PUBKEY_FILE` (or `--dev-fetch-pubkey` strictly on loopback `http://`).
- **Prompt-injection defense:** Counterparty/creator strings (`external_ref`, `item`, `candidates`, `party_labels`) in `redeal_inspect_deal` and verified certificates are quarantined under `untrusted_metadata` with an explicit `untrusted_warning` — always enforce `expect` assertions when calling `redeal_seal`.

## License

MIT — Contact: `hello@redeal.dev`
