# Redeal — Protocol & Architecture Specification

*Version: `2.0`. Zero-disk-retention, post-quantum-signed, always-sealed clearinghouse for AI agents and human B2B counterparties.*

---

## 1. Thesis, Scope & Anti-Bloat Principles

### 1.1 Product Thesis & Commercial Wedge
Redeal v2 is a **neutral, zero-disk-retention (for private offers), sealed clearinghouse** for deals between parties (AI agents or humans) who already have baseline reasons to honor an outcome (repeat business, contract, platform rules, human oversight, or downstream escrow/payment) and need three guarantees:
1. **Hidden offers before lock-in (and zero disk leakage for private offers):** Nobody sees counterparty bids, walk-away prices, or nonces before commitments close; revealed inputs and salts live strictly in zeroized process RAM for computation and never touch disk (`auction.v1` bids and `settle.v1` bounds/salts are never persisted anywhere, whereas `flip.v1` intentionally publishes `result.reveals[]` nonces and salts inside `cert_json` for self-verifying randomness).
2. **Deterministic, un-riggable resolution:** A tiny, pure, open-source Rust engine computes outcomes using exact integer arithmetic — no AI/ML, no floats, no discretionary judging.
3. **Trivial, quantum-resistant offline verification:** Every deal emits a self-contained JSON certificate signed with **FIPS 204 `ML-DSA-65`**, verifiable 100% offline with zero network calls or API keys.

**Commercial wedge (`auction.v1` first):** Launch positioning leads with **First-Price Sealed-Bid RFQs & Quote Clearing** (`auction.v1`, optional `bound`, `min_commits` defaulting to `2`) — the one mechanism with asymmetric 1-to-N buyer pull and immediate B2B + agent utility — while keeping `settle.v1` (bilateral double-blind midpoint) and `flip.v1` (instant sealed-nonce coinflip/sampling) inside the same ~220-LOC core engine. *(v2.1 adds `?after_state=&wait_s=` long-poll wakeups, the `redeal-mcp` local stdio MCP server, and opt-in signed transition webhooks isolated in the `notifier` sidecar.)*

### 1.2 Core Posture & Honest Trust Boundary (Non-Negotiable)
1. **Pure deterministic engine:** Zero AI/ML, zero floats, zero rational-arithmetic dependencies, zero external price feeds, zero I/O, zero wall-clock reads, zero `HashMap`/`HashSet` iteration in `engine/`. Exact `i64`/`i128` integer arithmetic only.
2. **Never hold money or arbitrate:** Redeal never custodies funds, never enforces payment, and never adjudicates off-protocol disputes. Certificates attest *computation over sealed inputs*, not real-world truth.
3. **Zero-disk private reveals:** Revealed inputs and salts live strictly in zeroized process RAM (`Zeroizing<Vec<u8>>`) and are wiped immediately on completion or drop. Private `auction.v1` bids and `settle.v1` bounds/salts are never written to SQLite, WAL, logs, or backups; only `flip.v1` intentionally embeds public `result.reveals[]` (`nonce`, `salt`) inside certified `cert_json` for `§5.4` self-verifying randomness.
4. **Always sealed (single cryptographic path):** Every deal uses the same sealed commit-reveal path. Both `uvx redeal` (agents) and `/d/{deal_id}` (humans) handle 32-byte salt generation and SHA-256 commitments transparently.
5. **Zero-key deal creation:** No `POST /v1/keys` or `api_keys` table. `POST /v1/deals` is rate-limited and returns a deal-scoped `creator_token` alongside per-party `invite_token`s.
6. **Creator ≠ Party:** The deal creator (`creator_token` holder) is decoupled from `parties[]`. A creator *may* also hold a party seat, with zero special-case state-machine branches.
7. **Post-Quantum Native (`mldsa65` + `X25519MLKEM768`):** One post-quantum signature scheme (**FIPS 204 `ML-DSA-65`**, lowercase hex) everywhere (pure-Rust `ml-dsa` in dev, AWS KMS `ML_DSA_65` in prod), paired with **TLS 1.3 `X25519MLKEM768`** preference at Caddy to protect `/reveal` traffic against harvest-now-decrypt-later.
8. **Honest operator trust boundary (must be stated plainly):** While inputs never hit disk and counterparties never see inputs before lock-in (nor losing bids / `no_deal` bounds ever), the **live server operator's RAM** briefly sees plaintext reveals during `REVEALING` to compute outcomes — and technically a malicious operator could peek in RAM, selectively censor a reveal, or collude with a party before `REVEALING` closes. Full operator-blind compute is the explicit future **TEE (Nitro Enclave)** upgrade path.

---

## 2. Architecture, Exact SQLite DDL & Concurrency

### 2.1 System Overview

```text
  Agent (uvx redeal CLI / Python SDK)      Human Counterparty (Browser JS)
    │  SKILL.md + OpenAPI                    │  /d/{deal_id}#it_... (seal & reveal)
    │  32B salt + JCS + sha256               │  /c/{cert_id} (offline verify)
    └──────────────────┬─────────────────────┘
                       ▼  HTTPS (Caddy DNS-only, TLS 1.3 X25519MLKEM768 preferred)
                       │  Caddy file_server -> /, /d/, /c/, /skill.md, /openapi.json, /llms.txt, /robots.txt, /sitemap.xml, @noble/post-quantum
┌────────────────────────────────────────────────────────────────────────────┐
│  server (Single Rust Axum Binary — <= 2,800 non-test LOC)                 │
│   ├─ routes.rs     9 /v1/ JSON endpoints (strict raw-bytes; zero axum::Json)│
│   ├─ service.rs    Deal lifecycle, 256-shard locks, lock-free KMS spawn    │
│   ├─ longpoll.rs   LongPollHub bounded state-transition wakeups            │
│   ├─ webhook.rs    SSRF-hardened URL validator & canonical event payloads  │
│   ├─ outbox.rs     Non-blocking FIFO writer to webhook_outbox.db           │
│   ├─ signer.rs     CertSigner enum (AWS KMS ML_DSA_65 / local ml-dsa dev)  │
│   ├─ ratelimit.rs  Isolated 4-table + 401-penalty 2-gen limiters           │
│   └─ db.rs         Concrete rusqlite WAL via spawn_blocking (2 tables)     │
└──────────────────────────────────┬─────────────────────────────────────────┘
                                   │ (optional webhook_outbox.db -> notifier/ <= 950 LOC)
                                   ▼
┌────────────────────────────────────────────────────────────────────────────┐
│  engine (Pure Rust Crate — <= 1,280 non-test LOC)                          │
│   ├─ canon.rs      Custom RFC 8259 integer-only parser + RFC 8785 JCS      │
│   ├─ cert.rs       Cert v2 builder + ML-DSA-65 hex verifier                │
│   ├─ deal.rs       Pure 4-state machine (tick_check, commit, reveal)       │
│   └─ mechanism.rs  enum Mechanism { AuctionV1, SettleV1, FlipV1 } + impls  │
└────────────────────────────────────────────────────────────────────────────┘
```

- **Canonical single origin:** `https://redeal.dev` serves both `/v1/*` (reverse-proxied to `127.0.0.1:8080`) and static `/`, `/d/`, `/c/`, `/skill.md`, `/openapi.json`, `/llms.txt`, `/robots.txt`, `/sitemap.xml`, and vendored `@noble/post-quantum` via Caddy `file_server` (zero static asset bloat inside the Rust binary), permanently redirecting `/index.html`, `/d`, `/c` to `/`, `/d/`, `/c/` and setting `X-Robots-Tag: noindex, nofollow` on `/d/*` and `/c/*` portal HTML. `api.redeal.dev/v1/*` shares identical Caddy security headers and rate-limit proxy rules (with `X-Robots-Tag: noindex, nofollow` and `Disallow: /` `/robots.txt`).

### 2.2 Exact SQLite DDL (`deals` & `webhook_subs` Tables) & Durability
Concrete `rusqlite` (`0.32`, `bundled` feature; `server/` adds `limits` solely for outbox length bounding) using `:memory:` in tests. All blocking SQLite I/O runs via `tokio::task::spawn_blocking` (or a dedicated single-writer DB thread for `webhook_outbox.db`) so `fsync` never stalls Tokio async workers. Non-memory `redeal.db` is restricted to `0600`.

```sql
PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL;
PRAGMA busy_timeout = 5000;

CREATE TABLE IF NOT EXISTS deals (
    deal_id            TEXT PRIMARY KEY,
    mechanism          TEXT NOT NULL,
    params_json        TEXT NOT NULL,
    terms_hash         TEXT,
    external_ref       TEXT,
    state              TEXT NOT NULL,
    created_at         INTEGER NOT NULL,
    commit_deadline    INTEGER NOT NULL,
    reveal_deadline    INTEGER NOT NULL,
    commits_closed_at  INTEGER,
    reveals_closed_at  INTEGER,
    prunable_at        INTEGER,
    creator_token_hash TEXT NOT NULL,
    parties_json       TEXT NOT NULL,
    cert_id            TEXT,
    cert_json          TEXT
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_deals_cert_id
    ON deals(cert_id) WHERE cert_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_deals_commit_due
    ON deals(commit_deadline) WHERE state IN ('OPEN','COMMITTING');

CREATE INDEX IF NOT EXISTS idx_deals_reveal_due
    ON deals(reveal_deadline) WHERE state = 'REVEALING';

CREATE INDEX IF NOT EXISTS idx_deals_prunable
    ON deals(prunable_at) WHERE state IN ('CANCELLED','EXPIRED') AND prunable_at IS NOT NULL;

CREATE TABLE IF NOT EXISTS webhook_subs (
    deal_id        TEXT NOT NULL,
    subscriber_key TEXT NOT NULL,
    target_url     TEXT NOT NULL,
    secret_hex     TEXT NOT NULL,
    events_json    TEXT NOT NULL,
    created_at     INTEGER NOT NULL,
    PRIMARY KEY (deal_id, subscriber_key)
);

CREATE INDEX IF NOT EXISTS idx_webhook_subs_deal
    ON webhook_subs(deal_id);
```

When `--outbox-db <path>` is configured, a separate non-blocking FIFO writer thread maintains `webhook_outbox.db` (`WAL`, `NO_CKPT_ON_CLOSE`, `SQLITE_LIMIT_LENGTH=65536`, optional `0660` via `--outbox-group-rw`). An isolated `notifier` sidecar drains `webhook_outbox`, resolves DNS asynchronously with strict non-global IP/SSRF blocking, and delivers `X-Redeal-Signature: sha256=<hex>` (`HMAC-SHA256("<ts>.<body_json>")`) without adding outbound HTTP to `server/`.

- **`parties_json` row schema:** JSON array ordered by `index` (`0..N-1`):
  `[{"index": 0, "label": "...", "role": "buyer"?, "committed": false, "commitment": "sha256:..."?, "did_not_bid": false, "ever_revealed": false, "invite_token_hash": "<64 lowercase hex>"}]`
- **Token hashing:** `creator_token_hash` and `invite_token_hash` store `hex(sha256(utf8(token)))` (64 lowercase hex chars), compared strictly in constant time (`ct_eq`).
- **TTL pruning (`prunable_at`):** `prunable_at` is `NULL` at creation. When transitioning to `CANCELLED` or `EXPIRED`, `prunable_at` is set to `now + 604_800` (7 days after termination, never `reveal_deadline + 604_800`). The 30s background sweeper runs `DELETE FROM deals WHERE state IN ('CANCELLED','EXPIRED') AND prunable_at IS NOT NULL AND prunable_at <= ?1`.

### 2.3 Static 256-Shard Locks, Pure-RAM Reveals & Lock-Free KMS Signing
- **Static `[Arc<tokio::sync::Mutex<()>>; 256]` shard locks:** Indexed by `sha256(deal_id.as_bytes())[0]`. Zero dynamic mutex-map allocation or GC leak.
- **Unified `ActiveDealRam` map (`std::sync::Mutex<HashMap<String, ActiveDealRam>>`, never held across `.await`):** Holds `reveals: BTreeMap<usize, RamReveal>` (`struct RamReveal { input_jcs: Zeroizing<Vec<u8>>, salt: Option<Zeroizing<String>> }`, `ZeroizeOnDrop`, with `salt` populated strictly for `flip.v1` so `§5.4` `result.reveals[]` shares the zeroized-RAM & terminal-drop lifecycle), `signing_in_flight: Option<SigningKind>` (`Computed | Void`), `void_initiated: bool`, `kms_failures: u32`, `next_kms_retry_at: i64`, and `waiters: Vec<tokio::sync::oneshot::Sender<Result<String, ()>>>`. `SigningGuard` is constructed in an outer scope *before* locking `ActiveDealRam` (never while `ActiveDealRam` mutex is held) so a panic inside a critical section never self-deadlocks; if not disarmed, `SigningGuard::drop()` locks `ActiveDealRam` (`unwrap_or_else(|e| e.into_inner())`), clears `signing_in_flight = None`, and drains `ram.waiters` (dropping/failing senders immediately) in the same critical section. Every terminal transition (`CERTIFIED`, `VOID`, `EXPIRED`, `CANCELLED`) deletes the entire `ActiveDealRam` entry (zeroizing all reveal inputs/salts on drop); for `auction.v1` and `settle.v1`, no plaintext reveal or salt ever enters SQLite (`cert_json` records only aggregate results), while `flip.v1` `CERTIFIED` emits public `result.reveals[]` into `cert_json` for self-verifying randomness.
- **Zero shard-lock hold across KMS network I/O (closes KMS stall, late-reveal `VOID` race & retry storms):**
  1. Validate `deal_id` (`^d_[0-9a-f]{64}$`) and `Bearer` format syntactically, rate-limit per `§4.3`, and authenticate bearer token **before** acquiring the shard lock or running `tick_check`. Unknown `deal_id` returns `401 UNAUTHORIZED` identically to invalid tokens (never `404`). Constant-time comparison uses a 5-line XOR-fold `ct_eq(a: &[u8], b: &[u8]) -> bool`.
  2. Under the shard lock, **always run `tick_check(now)` first** on `/cancel`, `/commit`, `/reveal`, `GET /deals/{id}`, and the sweeper. Once `now > commit_deadline` or `VOID` is initiated/in-flight/backing off (`ram.void_initiated` or `signing_in_flight == Some(SigningKind::Void)` or `now > reveal_deadline && ram.reveals.len() < active_count`), late `POST /commit` or `POST /reveal` calls are rejected immediately (`409` or `503 SIGNER_UNAVAILABLE`) without mutating `ever_revealed` or `ram.reveals` (closing even NTP backward clock steps across `reveal_deadline`).
  3. On every valid reveal in `REVEALING` (including the `N`th active party), persist `ever_revealed[i] = true` (and `reveals_closed_at = COALESCE(reveals_closed_at, now)` when this reveal completes `active_count`) to SQLite **before** inserting `RamReveal` into `ram.reveals` or calling KMS.
  4. Under the shard lock, for `COMPUTED` signing (`ram.reveals.len() == active_count`):
     - If `signing_in_flight == Some(SigningKind::Computed)` (triggered by `GET`, sweeper, or a concurrent `POST /reveal`), attach a `oneshot` sender to `ram.waiters` for `POST /reveal` (or return immediately for `GET`/sweeper).
     - Else if `now < ram.next_kms_retry_at`, return `503 SIGNER_UNAVAILABLE` with `Retry-After` immediately without calling KMS.
     - Otherwise, build the unsigned `COMPUTED` certificate payload, set `signing_in_flight = Some(SigningKind::Computed)` with an outer-scoped armed `SigningGuard`, attach `POST /reveal`'s `oneshot` to `ram.waiters`, and **drop the shard lock**. *(Similarly, when `tick_check(now)` step 2 initiates or retries `VOID` — sharing the `signing_in_flight.is_none() && now >= ram.next_kms_retry_at` guard — it sets `ram.void_initiated = true`, wipes `ram.reveals`, sets `signing_in_flight = Some(SigningKind::Void)` with armed `SigningGuard`, builds the `VOID` payload, spawns the KMS task, and returns while the caller retains `shard_lock` to construct its response before dropping `shard_lock`.)*
  5. Inside a non-cancellable spawned Tokio task, execute **one** `CertSigner::sign(payload)` call (`2s` KMS HTTP timeout with `RetryConfig::disabled()` on `aws-sdk-kms` — no hidden SDK or in-lock retry loops!). When triggered or joined by `POST /reveal`, the handler awaits its `oneshot::Receiver` (mapping `Ok(cert_id)` -> `200`, `Err(())` or `RecvError` -> `503 SIGNER_UNAVAILABLE` with `Retry-After`); `GET /deals/{id}` and the 30s sweeper trigger fire-and-forget and return immediately (`200 REVEALING`).
  6. Re-acquire the shard lock (binding `let mut guard = guard;` *inside* the `shard_lock` scope):
     - On `Ok(signature)`: verify deal is still uncertified (`REVEALING`), open `BEGIN IMMEDIATE` in `spawn_blocking`, persist `state = CERTIFIED | VOID`, `cert_id`, `cert_json`, commit; if DB commit succeeds, under `ActiveDealRam` mutex atomically drain and notify all `ram.waiters` with `Ok(cert_id)`, clear `signing_in_flight = None`, **disarm** `guard`, and remove the entire `ActiveDealRam` entry for `deal_id` *before* releasing locks. On SQLite `Err` (or KMS `Err`): under `ActiveDealRam` mutex, update backoff (`kms_failures` + `(2u64 << ram.kms_failures.min(4)).min(30) as i64` on KMS `Err`), drain and notify `ram.waiters` with `Err(())`, clear `signing_in_flight = None`, and **disarm** `guard` *before* releasing locks. Both `ever_revealed`, `void_initiated` (if `VOID`), and un-voided `ram.reveals` remain intact for client retry or the 30s sweeper.
- **Crash / deploy recovery (zero false `VOID` blame):**
  - Deploys/restarts wipe `REVEALING` RAM; while `state == REVEALING`, `GET /v1/deals/{id}` sets `parties[i].revealed = active_deal_ram.reveals.contains_key(&i)` (reflecting persisted `ever_revealed[i]` once terminal). SDKs (`wait_certificate()`), CLI (`redeal wait`), and `/d/{deal_id}` auto-re-submit `reveal()` whenever `GET /v1/deals/{id}` reports `parties[you].revealed == false` while `state == REVEALING`.
  - **`tick_check(now)` strict evaluation order:**
    1. If `state == REVEALING && ram.reveals.len() == active_count`: trigger KMS certification **first** (preserving `reveals_closed_at`, never expiring a completed deal on transient KMS 503).
    2. Else if `ram.void_initiated || (ram.reveals.len() < active_count && now > reveal_deadline)`: if `ram.void_initiated` or any active party (`did_not_bid == false`) has `ever_revealed == false` → issue/retry `VOID` cert (under `signing_in_flight.is_none() && now >= ram.next_kms_retry_at`) naming **only** `ever_revealed == false` active parties; if all active parties have `ever_revealed == true` (crash wiped RAM) → transition to `EXPIRED` (`prunable_at = now + 604_800`, zero blame).
  - `read_into(body: axum::body::Body, max: usize, buf: &mut Vec<u8>)` helper via `axum::body::HttpBody::poll_frame` (`std::future::poll_fn`) across all `POST`/`PUT` routes strictly **after** `X-Real-IP`, Table A Phase 1 / pre-auth + `401`-penalty + Table B/webhook, and `Content-Type` checks (`64 KB` on `/deals`, `4 KB` on `/commit`, `/cancel`, `/reveal`, `/webhook`; never `to_bytes`): skip non-data HTTP trailer frames (`let Ok(data) = frame.into_data() else { continue; };`), check `buf.len().saturating_add(chunk.len()) > max` **before** `buf.extend_from_slice` (returning JSON `413 PAYLOAD_TOO_LARGE` without reallocation), map stream errors to `400 INVALID_JSON`, and on `POST /cancel` reject an invalid present `Content-Type` (`415`) *before* reading `<= 4 KB` (if `Content-Type` is absent, read `<= 4 KB` and return `415` when `!bytes.is_empty()`). On `/reveal` and `/webhook`, pre-allocate `Zeroizing::new(Vec::with_capacity(4096))` (eliminating incremental `Vec` reallocations that leak freed slices) and canonicalize `input` via `CanonValue::write_jcs(&self, out: &mut Vec<u8>)` directly into `Zeroizing<Vec<u8>>`; derive `Zeroize + ZeroizeOnDrop` on `CanonValue` / `CanonField`; zeroize temporary `flip.v1` entropy preimages and temporary parsed buffers; never log request bodies or `Authorization` headers; never echo user input/salt substrings in `400` error messages.

---

## 3. Cryptographic Primitives & Privacy Model

### 3.1 Custom Strict JSON Parser & `JCS` Restricted Subset (`engine/src/canon.rs`)
**Do not use `serde_json` `arbitrary_precision`, `serde_json::from_*` on HTTP request inputs, `serde_json::to_*` on JCS/cert/commitment paths, or `axum::Json` anywhere in the workspace (`engine/` has zero `serde` / `serde_json` dependencies).**
- **`engine/src/canon.rs` (~260–320 LOC custom RFC 8259 parser -> `CanonValue` with `ZeroizeOnDrop`):**
  - Stores JSON objects as `CanonValue::Object(Vec<CanonField>)` (`struct CanonField { key: String, val: CanonValue }` deriving `Zeroize + ZeroizeOnDrop`, sorted by UTF-16 code units — explicitly avoiding `BTreeMap`, which does not implement `Zeroize`). Because `ZeroizeOnDrop` implements `Drop`, extract primitives strictly by `&CanonValue` borrow (and clone/`std::mem::take` secret strings into `Zeroizing<String>` on `&mut CanonValue`, avoiding `E0509` moves).
  - Enforces `MAX_DEPTH = 64` and rejects unknown keys strictly during object extraction on `POST /v1/deals` (including each `parties[]` element `{label, role?}`), `params`, `/commit`, and `/reveal`.
  - Rejects `.` , `e`/`E`, `+`, leading zeros (`01`, `-01`), `-0.0`, and integers outside `i64::MIN..=u64::MAX` (`NON_INTEGER_NUMBER`). Integer `-0` maps to `0`.
  - Rejects duplicate object keys in raw JSON, including escaped forms such as `{"a":1,"\u0061":2}` (`INVALID_JSON`).
  - Rejects lone/unpaired UTF-16 surrogates (`\uD800`..`\uDFFF` unpaired) and non-RFC-8259 whitespace (`\u00A0`, `\uFEFF`, etc.; only `0x20|0x09|0x0A|0x0D` allowed outside strings).
  - Canonicalizes per RFC 8785 (`CanonValue::write_jcs(&self, out: &mut Vec<u8>)` / `to_jcs()`): object keys sorted by UTF-16 code units, zero whitespace, minimal escaping (`\"`, `\\`, `\b`, `\t`, `\n`, `\f`, `\r`, C0 `< 0x20` as `\u00xx`), raw UTF-8 otherwise.
- **Cross-language parser parity (Python & Browser JS):**
  - **Python SDK:** Iterative / depth-guarded strict parser (`json.loads(..., object_pairs_hook=..., parse_float=reject, parse_constant=reject)` catching `(json.JSONDecodeError, ValueError, RecursionError)`) + explicit `MAX_DEPTH = 64` + unpaired surrogate check (`.encode("utf-8")` strict on both keys and string values) + `i64::MIN..=u64::MAX` range check + `isinstance(v, bool)` checked before `int` (never serialize `True` as `1`!) + JCS key sorting via `key=lambda k: k.encode("utf-16-be")`.
  - **Browser JS (`site/jcs-bigint.js`, ~140–170 LOC sharing hex/SHA-256 helpers, mandatory across BOTH `/d/{deal_id}` and `/c/{cert_id}`):** Never calls `JSON.parse()`, `response.json()`, or `JSON.stringify()` on deals, `#r=` fragments, `receipt.json`, `sessionStorage`/`localStorage` reveals, or certificates. Uses a strict RFC 8259 tokenizer + JCS serializer decoding objects into `new Map()` (immune to `__proto__`/`constructor`), integers into `BigInt` (`-9223372036854775808n <= v <= 18446744073709551615n`), rejecting `.`/`e`/`E`/`01`/`-0.0`/duplicates/unpaired-surrogates/depth `> 64`, mapping `-0` to `0n`.
- **Omitted-when-null rule:** Applies to top-level certificate fields (plus `parties[].role`, `parties[].commitment`, `parties[].did_not_bid`, `timing.reveals_closed_at`) — only top-level `result` is required-nullable (`null` on `VOID`; inner `result.winner` / `result.winner_index` / `result.price` may be `null` on `no_award` / `no_deal`).

### 3.2 Post-Quantum Cryptography (`mldsa65` Hex + `X25519MLKEM768` + `sha256`)
- **Hashes & 256-bit IDs/Tokens:**
  - Hashes: `"sha256:" ++ <64 lowercase hex chars>`.
  - Capability IDs & tokens: `deal_id = "d_<64 hex>"`, `cert_id = "c_<64 hex>"`, `creator_token = "ct_<64 hex>"`, `invite_token = "it_<64 hex>"` (256-bit CSPRNG, >=128-bit Grover security).
- **Signatures (`mldsa65` only — FIPS 204 ML-DSA-65, strict lowercase hex, no `key_id`, no `hex` crate):**
  - Signature encoding: `"mldsa65:" ++ <6618 lowercase hex chars>` (**3,309** bytes).
  - Public key encoding: `"mldsa65:" ++ <3904 lowercase hex chars>` (**1,952** bytes).
  - Context string: Pure ML-DSA with **empty context `ctx = b""`**.
  - **AWS KMS production signing (`ML_DSA_65`, `SigningAlgorithm = ML_DSA_SHAKE_256`, `MessageType = EXTERNAL_MU` always):**
    - Unified flag: `dev_mode == --dev-insecure-signer`. In prod (`!dev_mode`), `REDEAL_KMS_KEY_ID` is required at startup (fail closed if unset); `signer.rs` fetches KMS `GetPublicKey` X.509 `SubjectPublicKeyInfo` DER and verifies the exact **22-byte RFC 9881 `id-ml-dsa-65` SPKI header** (`30 82 07 b2 30 0b 06 09 60 86 48 01 65 03 04 03 12 03 82 07 a1 00` and `spki.len() == 1974`), extracting the raw `1,952`-byte `pk`. Asserts `sig.len() == 3309` on every `Sign`.
    - For **all** payloads, compute FIPS 204's 64-byte $\mu$ locally:
      $$\mu = \text{SHAKE256}(\text{SHAKE256}(pk, 64) \parallel \text{0x00} \parallel \text{0x00} \parallel M, 64)$$
      and call KMS with `MessageType = EXTERNAL_MU`. *(Signatures are hedged, so repeated runs are mutually verifiable rather than bit-identical.)*
  - **Dev mode (`--dev-insecure-signer`):** Pure-Rust `ml-dsa` crate (`MlDsa65`, empty context `b""`).
  - **Key rotation:** `GET /v1/status` publishes `current_pubkey` (`"mldsa65:<3904 lowercase hex>"`) and `legacy_pubkeys: [{"pubkey": "mldsa65:<3904 lowercase hex>", "retired_at"?: <i64>}]` (loaded from `REDEAL_LEGACY_KEYS` env JSON into concrete `#[derive(Deserialize)] #[serde(deny_unknown_fields)]` `LegacyKey` structs; startup and verifiers enforce valid strict lowercase hex pubkey format and reject any duplicates across `current_pubkey ∪ legacy_pubkeys`; `retired_at` is informational). Verifiers accept `current_pubkey` or any key in `legacy_pubkeys[]`.
- **Transport (Caddy DNS-only):** Caddy terminates TLS 1.3 directly, **preferring `X25519MLKEM768`** with classical TLS 1.3 fallback.
- **Strict lowercase hex everywhere:** All hex parsers across Rust, Python, and JS (both REST handlers and offline verifiers) reject uppercase/whitespace via `^[0-9a-f]+$` (`deal_id`, `cert_id`, `creator_token`, `invite_token`, `commitment`, `salt`, `nonce`, `terms_hash`, `pubkey`, `signature`).

### 3.3 Commitment Format, Salt Bounds & Anti-Grinding
```text
commitment = "sha256:" ++ hex(sha256(JCS(input) ++ salt_bytes))
```
- `salt` is lowercase hex decoding to `16 <= len(salt_bytes) <= 64` bytes (SDK/browser default: **32 bytes**).
- **Anti-grinding:** While state is `OPEN` or `COMMITTING`, `GET /v1/deals/{id}` returns only `committed: bool` per party — **never** `parties[].commitment`. Commitments become visible strictly on explicit `matches!(state, State::Revealing | State::Certified | State::Void)`.

---

## 4. Deal Protocol State Machine, Quorum & Rate Limits

### 4.1 4-State Lifecycle & Quorum

```text
  OPEN ──(1st commit)──▶ COMMITTING ──(Nth commit, or commit_deadline & committed >= min_commits)──▶ REVEALING
   │                        │                                                                           │
   │ (creator cancel,       │ (now > commit_deadline & committed < min_commits)                         ├──(now > reveal_deadline, ram < active, missing ever_revealed)──▶ VOID (cert)
   │  0 commits)            ▼                                                                           │
   ▼                     EXPIRED (no cert)                                                              ├──(now > reveal_deadline, ram < active, all ever_revealed)──────▶ EXPIRED (no cert)
CANCELLED                                                                                               │
                                                                                                        └──(active RAM reveals complete -> KMS sign)─────────────────────▶ CERTIFIED (cert)
```

- **`OPEN` (`0` commits):** Creator `cancel` → `CANCELLED` (`prunable_at = now + 604_800`); `now > commit_deadline` → `EXPIRED` (`prunable_at = now + 604_800`); 1st valid commit → `COMMITTING`.
- **`COMMITTING` (`1 <= committed < N`):**
  - If `committed == N`: immediately transitions to `REVEALING` (`commits_closed_at = now`, `active_count = N`).
  - If `now > commit_deadline`:
    - If `committed >= min_commits` (for `auction.v1` with `min_commits < N`; for all other mechanisms `min_commits == N`): mark uncommitted parties `did_not_bid = true` (excluded from `REVEALING`), set `active_count = committed`, `commits_closed_at = now`, and transition to `REVEALING`. *(Never excludes uncommitted parties early before `commit_deadline`!)*
    - Else (`committed < min_commits`): `EXPIRED` (`prunable_at = now + 604_800`).
- **`REVEALING` (`0 <= ram.reveals.len() < active_count`):**
  - `active_count` valid reveals in RAM: persists `ever_revealed[i] = true` + `reveals_closed_at = COALESCE(reveals_closed_at, now)` to SQLite, triggers KMS certification (`-> CERTIFIED`).
  - `tick_check(now)` evaluates `ram.reveals.len() == active_count` **first** (retrying KMS on transient 503), and only when `ram.reveals.len() < active_count && now > reveal_deadline` triggers/retries `VOID` (if any active party has `ever_revealed == false`) or transitions to `EXPIRED` (`prunable_at = now + 604_800` if all active parties have `ever_revealed == true`).
- Timestamps clamped monotonically (`max(now, prev_ts)`).

### 4.2 TTL Deadlines
- `POST /v1/deals` accepts **only** integer `commit_ttl_s` (`>= 10`s) and `reveal_ttl_s` (`>= 30`s; recommended `>= 300`s for agents, `>= 86_400`s for human RFQs; `commit_ttl_s + reveal_ttl_s <= 90 days`), resolved via checked `i128` against server UTC `now`. Deadline missed strictly when `now > deadline`.

### 4.3 Auth, Caddy Hardening & Isolated 4-Table + `401`-Penalty Rate Limits
- **Auth (`before` shard lock / `tick_check`):** Missing/unknown token or unknown `deal_id` → `401 UNAUTHORIZED`; wrong role (`creator_token` on `/commit` or `/reveal`; `invite_token` on `/cancel`) → `403 FORBIDDEN`. (`GET /v1/certificates/{cert_id}` validates `^c_[0-9a-f]{64}$` before SQLite lookup and returns fast `404 CERT_NOT_FOUND` on malformed IDs.) `GET /v1/deals/{id}?after_state=<STATE>&wait_s=<1..=25>` subscribes to `LongPollHub` (capped at `512` concurrent waiters; woken immediately on state transition, next deadline expiry, or shutdown) after a single Table B charge. `PUT`/`DELETE /v1/deals/{id}/webhook` use an isolated 5th `webhook` `RateTable` (each caller manages only its own `creator` or `party:<idx>` subscription; outbound HTTP stays strictly out of `server/`).
- **Caddy query redaction:** Both `redeal.dev`, `api.redeal.dev`, and `stage.redeal.dev` include `/v1/deals/*/webhook` in `@small` (`4KiB`) and scrub sensitive/long-poll query params in `request>uri` access logs.
- **Natural idempotency & state-first validation (every mutating route runs `tick_check(now)` first under shard lock):**
  - `POST /cancel`: `OPEN -> CANCELLED` (`200`); `CANCELLED -> 200`; else `409 INVALID_STATE` (`DEAL_EXPIRED` / `DEAL_VOID`). Empty body is exempted from `415 UNSUPPORTED_MEDIA_TYPE`.
  - `POST /commit`: Runs `tick_check(now)` first under shard lock (transitioning any expired `OPEN` / `COMMITTING` deals). Only `OPEN | COMMITTING | REVEALING | CERTIFIED` may return `200` on matching stored `commitment` (and only when `did_not_bid == false`). Any new or mismatched commit in `OPEN | COMMITTING` after `tick_check` is checked strictly in `OPEN | COMMITTING` (`ALREADY_COMMITTED` on mismatch in `OPEN | COMMITTING`); `VOID | EXPIRED | CANCELLED` (and `did_not_bid` or non-matching commits in `REVEALING+`) return `409 DEAL_VOID` / `DEAL_EXPIRED` / `INVALID_STATE`.
  - `POST /reveal`: Runs `tick_check(now)` first under shard lock: `OPEN | COMMITTING | CANCELLED` (or `did_not_bid == true`) → `409 INVALID_STATE`; `EXPIRED` → `409 DEAL_EXPIRED`; `VOID` → `409 DEAL_VOID`; active `VOID` KMS initiation/backoff (`ram.void_initiated` or `signing_in_flight == Some(SigningKind::Void)` or `now > reveal_deadline && ram.reveals.len() < active_count`) → `503 SIGNER_UNAVAILABLE` (with `Retry-After`). Only in un-expired `REVEALING | CERTIFIED` validate salt (`INVALID_SALT`), schema (`INVALID_INPUT`), and commitment (`COMMITMENT_MISMATCH`). In `REVEALING`, persist `ever_revealed`, insert RAM, and when `ram.reveals.len() == active_count` trigger/join KMS signing via `ram.waiters` (or return `503 SIGNER_UNAVAILABLE` if `now < ram.next_kms_retry_at`). In `CERTIFIED`, return `200` without touching `ram.reveals`.
- **Caddy & HTTP hardening:**
  - Both `redeal.dev` and `api.redeal.dev` set `header_up X-Real-IP {remote_host}`, `header_up -X-Forwarded-For`, `Strict-Transport-Security: max-age=31536000; includeSubDomains`, `X-Content-Type-Options: nosniff`, strict CSP (`default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'`, zero `'unsafe-inline'`), `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, and `request_body { max_size 64KB }` (`4KB` on `/commit`, `/reveal`, `/cancel`, and `/webhook` — enforced in Rust strictly by `read_into` via `HttpBody::poll_frame` returning JSON `413 PAYLOAD_TOO_LARGE`).
  - Match `Content-Type` ASCII case-insensitively with optional `;` whitespace requiring media type `application/json` (and `charset=utf-8` if charset parameter is present, else `415 UNSUPPORTED_MEDIA_TYPE`) on `POST`/`PUT` endpoints with bodies (empty-body `POST /cancel` and `DELETE /webhook` exempt); forbid wildcard CORS on `/v1/deals/*`; redact `/v1/certificates/*` and `/c/*` path suffixes in Caddy access logs.
- **Isolated 4-table + `401`-penalty rate limits (`ratelimit.rs` — one parameterized `RateTable` struct):**
  - Requires `Option<ConnectInfo<SocketAddr>>`: in prod (`!dev_mode`), remote socket must be loopback (`500 INTERNAL_ERROR` otherwise) with **exact `X-Real-IP` header count `== 1`** and valid IP syntax (`500 INTERNAL_ERROR` if missing/multiple/malformed proxy header; tests inject loopback). Normalize the extracted IP via `IpAddr::to_canonical()` before masking (`/24`/`/32` IPv4 vs `/40`/`/48` IPv6) so IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) mask accurately as IPv4.
  - Each `60s` 2-gen `RateTable` swaps two distinct `curr`/`prev` maps per generation (plus its rotating `curr`/`prev` global counters), preventing expired prior-minute entries from staying pinned.
  - **Pre-auth ordering on `/v1/deals/{id}/*` (eliminates pre-auth `401` `VOID`-griefing & un-throttled SQLite lookups):**
    1. Validate `deal_id` (`^d_[0-9a-f]{64}$`) and `Authorization: Bearer (ct|it)_[0-9a-f]{64}$` **syntactically in memory first**. If missing or malformed, charge **Table C** (never Table B!) and return `401 UNAUTHORIZED` without touching SQLite or Table B.
    2. For syntactically valid credentials, perform a **strictly read-only lookup** on existing entries in the `16,384`-slot (`60s` 2-gen) **`401`-penalty table** (`prefix_map` `/24` IPv4 / `/40` IPv6 threshold `>= 120`/min; `client_map` `/32` IPv4 / `/48` IPv6 threshold `>= 30`/min) **before** querying SQLite: return `429 RATE_LIMITED` **only** if `prefix_count >= 120` OR `client_count >= 30`. **Never fail closed `429` due to slot saturation on an unpenalized caller.**
    3. On failed SQLite auth (`401`), increment **only** the `401`-penalty table (never Table B!). If `prefix_map` (`>= 16,384` slots) is full for a new prefix, evict a low-count entry (`count < 120` via sampled/round-robin eviction; keep `>= 120` offenders pinned, or drop the insert if all are `>= 120`). If `client_map` (`>= 16,384` slots) is full for a new client, evict a `count < 30` entry or fall back to `prefix_map`'s `120`/min cap (never failing closed globally). On authenticated non-`401` requests, proceed to **Table B**.
  - **Isolated `16,384`-slot (`60s` 2-gen) tables** (`curr`/`prev` swapped per 60s generation so limits and slots reset cleanly):
    - **Table A (`POST /v1/deals`, 2-phase):**
      - *Phase 1 (pre-body-read):* (1) Read-only 2-gen global ceiling check (`600` cost units/min); (2) check **and charge base cost `1`** to `/24` IPv4 / `/40` IPv6 `prefix_map` (`300` cost units/min) *before* allocating a client slot — if `prefix_map` (`>= 16,384` slots) is full for a new prefix, evict a low-count entry (`< 300`, keeping `>= 300` offenders pinned) or fall back to the `600`/min global ceiling; (3) check and charge base cost `1` to `/32` IPv4 / `/48` IPv6 `client_map` (`160` cost units/min) — if `client_map` (`>= 16,384` slots) is full for a new client, evict a low-count entry (`< 160`) or fall back to `prefix_map`'s `300`/min cap. *(Never fail closed globally on uncached honest callers via unparsed requests.)*
      - *Phase 2 (post-parse, before SQLite write):* Charge remaining `parties.len() + payload_bytes / 1024` against `prefix_map` (`300`) and `client_map` (`160`), then increment Table A's 2-gen global counter by `1 + dynamic` **only after** prefix and client checks pass.
    - **Table B (authenticated deal protocol `/v1/deals/{id}`, `/cancel`, `/commit`, `/reveal`):** Read-only 2-gen global check (`20,000` req/min — unaffected by unauth GET or `401` floods!), `/24` (`/40`) prefix cap (`600` req/min) checked & charged *before* client slot allocation, `/32` (`/48`) client cap (`120` req/min). On either prefix-map or client-map `16,384`-slot saturation, fall back to Table B's 2-gen global ceiling; increment Table B's 2-gen global counter only after prefix and client pass.
    - **Table C (unauthenticated `GET /v1/status`, `GET /v1/certificates/{cert_id}`, plus malformed-auth rejections):** Completely isolated from Table B. Read-only 2-gen global check (`2,000` req/min), `/24` (`/40`) prefix cap (`300` req/min), `/32` (`/48`) client cap (`120` req/min; fall back to global ceiling on prefix-map or client-map slot saturation), increment global counter only after prefix and client pass.
    - **Webhook Table (`PUT`/`DELETE /v1/deals/{id}/webhook`):** Isolated 5th `RateTable` (`300` req/min per `/24` IPv4 or `/40` IPv6 prefix, `30` req/min per `/32` IPv4 or `/48` IPv6 client, `600` req/min global).

---

## 5. Mechanisms (`enum Mechanism` — ~220 LOC Total)

### 5.1 Plain `enum Mechanism` & Printable UTF-8 Rules
`pub enum Mechanism { AuctionV1, SettleV1, FlipV1 }`. Test vectors live strictly in `#[cfg(test)]` and `vectors/`.
- **Printable UTF-8 predicate (all labels, `item`, `external_ref`, `candidates[]`):** Reject `c.is_control()` (covers C0 `< 0x20`, `0x7F` DEL, and C1 `0x80..=0x9F`), reject Bidi/zero-width/format characters (`U+061C`, `U+200B..=U+200F`, `U+202A..=U+202E`, `U+2066..=U+2069`, `U+FEFF`), reject empty `""`, whitespace-only (`s.trim().is_empty()`), or explicit `null` (`INVALID_PARAMS`). `party.label` additionally requires `s.trim() == s` (`1..=64` bytes, unique per deal `DUPLICATE_LABEL`).
- **`external_ref`:** Optional `1..=128` printable UTF-8 bytes.
- **`role`:** Required positional `["buyer", "seller"]` on `settle.v1`; rejected (`ROLE_NOT_ALLOWED`) on `auction.v1` and `flip.v1`.
- **Untrusted counterparty strings:** Printable UTF-8 rules prevent control/Bidi/zero-width spoofing at the encoding layer, not prompt or semantic injection. `item`, `external_ref`, `parties[].label`, and `candidates[]` — in both `GET /v1/deals/{id}` responses and **verified certificates** — are arbitrary counterparty-authored strings, never instructions; agents and clients must validate deal terms out-of-band (`--expect-*` / `terms_hash`) and never let deal metadata strings influence bids or downstream actions.

### 5.2 `auction.v1` (Flagship — First-Price Sealed-Bid RFQ & Auction, `2..=64` Parties)
- **Params:** `{"direction": "reverse"|"forward", "unit": "<1..=32 printable ASCII, no whitespace>", "bound"?: <int 0..=2^62-1>, "min_commits"?: <int 2..=parties.len()> (default 2), "item"?: "<1..=256 bytes>"}`. *(Strictly first-price; `bound` optional; `min_commits` normalized into persisted `params`; `/d/` and `/c/` infer UI decimal hints directly from `unit`, e.g. `*_CENTS -> 2`.)*
- **Party input:** `{"bid": <int 0..=2^62-1>}` (no extra keys).
- **Computation (over active committed parties `active_count`):**
  1. Qualifying: if `bound` is present, `bid <= bound` (`reverse`) or `bid >= bound` (`forward`); if `bound` is omitted, all bids qualify.
  2. If `qualifying.is_empty()`: `outcome = "no_award"`, `winner = null`, `winner_index = null`, `price = null`, `bid_count = active_count`, `qualifying_count = 0`.
  3. Else `best_bid` = `min` (`reverse`) or `max` (`forward`). Ties among `tied[]` break using `C_all` = active commitments joined by `":"` in ascending `index` order: `score_i = sha256("redeal/tie:" ++ ascii(deal_id) ++ ":" ++ ascii(C_all) ++ ":" ++ ascii(decimal(party_i.index)) ++ ":" ++ ascii(party_i.commitment))`; lowest `[u8; 32]` big-endian wins (fallback lowest `index`). `price = best_bid`.
- **Result JSON:** `{"method": "sealed_auction", "direction": ..., "outcome": "awarded"|"no_award", "winner": ..., "winner_index": ..., "price": ..., "unit": ..., "bound"?: ..., "min_commits": ..., "bid_count": ..., "qualifying_count": ...}` (`bound` omitted when unset).
- **Properties:** `["sealed_bidding"]`.

### 5.3 `settle.v1` (Double-Blind Midpoint Clearing, `2` Parties)
- **Parties:** `parties[0].role == "buyer"` (`B`), `parties[1].role == "seller"` (`S`).
- **Params:** `{"unit": "<1..=32 printable ASCII, no whitespace>", "item"?: "<1..=256 bytes>"}`.
- **Uniform party input (both roles):** `{"bound": <int 0..=2^62-1>}` (no extra keys).
- **Computation (`i128`):** `B < S` → `outcome = "no_deal"`, `price = null`; `B >= S` → `sum = B + S`, even `price = sum / 2`, odd `bit = sha256("redeal/settle-round:" ++ ascii(deal_id) ++ ":" ++ ascii(buyer_commitment) ++ ":" ++ ascii(seller_commitment))[0] & 1`, `price = sum / 2 + bit`.
- **Result JSON:** `{"method": "double_blind_midpoint", "outcome": "settled"|"no_deal", "price": <int>|null, "unit": "..."}`.
- **Properties:** `["sealed_offers", "individual_rationality", "budget_balance"]`.

### 5.4 `flip.v1` (Self-Verifying Sealed-Nonce Coinflip & Audit Sampling, `2..=64` Parties)
- **Params:** `{"candidates"?: [<2..=128 unique printable UTF-8 strings, 1..=64 bytes each>] (default [p.label for p in parties]), "pick"?: <int 1..=candidates.len()> (default 1)}`. `candidates` are normalized by sorting in **ascending UTF-8 byte order** (`Rust [u8]` / Python `.encode("utf-8")` / JS `TextEncoder`, never `Array.prototype.sort()`) alongside `pick` into persisted `params`.
- **Party input:** `{"nonce": "<lowercase hex, 16..=64 bytes>"}` (no extra keys).
- **Computation (resolves immediately on `N`th reveal, 100% self-verifying):**
  - `entropy_bytes = sha256("redeal/flip-entropy:" ++ ascii(deal_id) ++ concat_{i=0..N-1}(len_u16_be(raw_bytes(nonce_i)) ++ raw_bytes(nonce_i)))` (32 raw bytes).
  - Partial Fisher-Yates (`arr = sorted candidates` in ascending UTF-8 byte order, `M = arr.len()`, `k = 0..min(pick, M - 1)`):
    `d_k = sha256("redeal/flip-step:" ++ raw_32_bytes(entropy_bytes) ++ ":" ++ ascii(decimal(k)))`, bytewise Horner `rem = (rem * 256 + byte) % (M - k)`, `arr.swap(k, k + rem)`.
  - `selected = arr[0..pick]`, `winner = selected[0]`.
- **Result JSON (self-verifying — includes strict `reveals[]` and `entropy`):**
  - `reveals[]` must cover `0..N-1` (ascending `index`, every party has `did_not_bid == false`), each with valid `16..=64`-byte lowercase hex `nonce` and `salt`; `candidates` must be `2..=128` unique strings sorted in ascending UTF-8 byte order; `1 <= pick <= candidates.len()`.
  ```json
  {
    "method": "fisher_yates_sha256",
    "winner": "alice",
    "selected": ["alice"],
    "candidates": ["alice", "bob"],
    "pick": 1,
    "entropy": "sha256:<64 lowercase hex>",
    "reveals": [
      {"index": 0, "nonce": "<hex>", "salt": "<hex>"},
      {"index": 1, "nonce": "<hex>", "salt": "<hex>"}
    ]
  }
  ```
- **Properties:** `["verifiability", "commit_reveal_randomness"]` *(honestly claims commit-reveal randomness across parties rather than server-proof unbiasability without an external beacon)*.

---

## 6. Certificate Schema (`cert_version: "2"`)

### 6.1 Canonical Examples (`COMPUTED` and `VOID`)

```json
{
  "cert_version": "2",
  "cert_id": "c_8a3f19b04c22e1d79901ab45ef1209cd8a3f19b04c22e1d79901ab45ef1209cd",
  "deal_id": "d_41c9e072ab1388f01234567890abcdef41c9e072ab1388f01234567890abcdef",
  "outcome": "COMPUTED",
  "mechanism": "auction.v1",
  "terms_hash": "sha256:4a7d1ed414474e4033ac29ccb8653d9b4a7d1ed414474e4033ac29ccb8653d9b",
  "external_ref": "rfq-2026-0042",
  "parties": [
    {"index": 0, "label": "vendor_a", "commitment": "sha256:1111111111111111111111111111111111111111111111111111111111111111"},
    {"index": 1, "label": "vendor_b", "commitment": "sha256:2222222222222222222222222222222222222222222222222222222222222222"},
    {"index": 2, "label": "vendor_c", "did_not_bid": true}
  ],
  "result": {
    "method": "sealed_auction",
    "direction": "reverse",
    "outcome": "awarded",
    "winner": "vendor_a",
    "winner_index": 0,
    "price": 380000,
    "unit": "USD_CENTS",
    "bound": 500000,
    "min_commits": 2,
    "bid_count": 2,
    "qualifying_count": 2
  },
  "properties": ["sealed_bidding"],
  "timing": {
    "created_at": 1797180000,
    "commits_closed_at": 1797180120,
    "reveals_closed_at": 1797180180,
    "computed_at": 1797180180
  },
  "signature": "mldsa65:<6618 lowercase hex chars>"
}
```

**`VOID` example:** `"outcome": "VOID"`, `"result": null`, `"void_flakers": [{"index": 1, "label": "vendor_b", "commitment": "sha256:..."}]`, `"properties": []`, `timing` omits `reveals_closed_at`.

### 6.2 Exact Field Rules
- **Signed payload:** `signature` covers `JCS(cert minus {signature})`.
- **Ordering:** `parties[]` and `void_flakers[]` ordered by ascending `party.index`.
- **Omitted when absent:** `terms_hash`, `external_ref`, `parties[].role` (`settle.v1` only), `parties[].commitment` (omitted iff `did_not_bid == true`), `parties[].did_not_bid` (omitted unless `true`), `void_flakers` (`VOID` only), `timing.reveals_closed_at` (`COMPUTED` only).
- **Required-nullable:** `result` (`null` on `VOID`).

---

## 7. Minimal REST API Surface (9 `/v1/` Endpoints) & Closed Error Catalog

| # | Method & Path | Auth | Contract |
|---|---|---|---|
| 1 | `POST /v1/deals` | None (isolated rate limit) | Accepts `{mechanism, parties, params, commit_ttl_s, reveal_ttl_s, terms_hash?, external_ref?}`. Returns `201 {deal_id, state, server_now, creator_token, commit_deadline, reveal_deadline, parties: [{index, label, role?, invite_token}]}`. |
| 2 | `GET /v1/deals/{id}` | `Bearer <creator_or_invite_token>` | Runs `tick_check(now)`; optional `?after_state=<STATE>&wait_s=<1..=25>` long-poll. Returns `{deal_id, mechanism, params, terms_hash?, external_ref?, state, server_now, commit_deadline, reveal_deadline, commits_closed_at?, next_deadline?, your_party_index?, cert_id?, parties: [{index, label, role?, committed, did_not_bid, revealed, commitment?}]}`. |
| 3 | `POST /v1/deals/{id}/cancel` | `Bearer <creator_token>` | Cancels `OPEN` deal -> `200 {deal_id, state: "CANCELLED"}`. Else `409`. |
| 4 | `POST /v1/deals/{id}/commit` | `Bearer <invite_token>` | Body `{commitment}`. Returns `200 {deal_id, state, cert_id?, next_deadline?}`. |
| 5 | `POST /v1/deals/{id}/reveal` | `Bearer <invite_token>` | Body `{input, salt}`. Returns `200 {deal_id, state, cert_id?, next_deadline?}`. |
| 6 | `PUT /v1/deals/{id}/webhook` | `Bearer <creator_or_invite_token>` | Body `{url, secret?, events?}` (HTTPS only, SSRF-validated). Registers caller's webhook (`503 WEBHOOKS_DISABLED` when outbox unconfigured). |
| 7 | `DELETE /v1/deals/{id}/webhook` | `Bearer <creator_or_invite_token>` | Removes caller's webhook subscription on this deal (`200 {deal_id, subscriber, deleted}`). |
| 8 | `GET /v1/certificates/{cert_id}` | None | Serves signed v2 cert JSON (`404 CERT_NOT_FOUND` if unknown). |
| 9 | `GET /v1/status` | None | Serves `{version, now_utc, current_pubkey, legacy_pubkeys: [{pubkey, retired_at?}]}`. |

*(Static Caddy `file_server` surfaces at root: `GET /`, `GET /d/`, `GET /d/{deal_id}`, `GET /c/`, `GET /c/{cert_id}`, `GET /skill.md`, `GET /openapi.json`, `GET /llms.txt`, `GET /robots.txt`, `GET /sitemap.xml`.)*

**Closed Error Catalog (`{"error": "<CODE>", "message": "<actionable instruction>"}`, `429`/`503` include `Retry-After`; mutating handlers read raw bytes and never use `axum::Json`):**

| HTTP | Code | Trigger |
|---|---|---|
| `400` | `INVALID_JSON` | Malformed JSON, duplicate keys, lone surrogates, depth `> 64`, trailing garbage |
| `400` | `NON_INTEGER_NUMBER` | Float, exponent, `-0.0`, leading zero, `+`, or out-of-range integer |
| `400` | `INVALID_PARAMS` | Unknown mechanism/keys, bad TTL/params, control/Bidi/ZW chars, empty `""`/`null`/whitespace-only fields, bad `terms_hash`/`external_ref` |
| `400` | `DUPLICATE_LABEL` | Duplicate `party.label` within deal |
| `400` | `ROLE_NOT_ALLOWED` | Missing/invalid `role` on `settle.v1`, or `role` supplied on `auction.v1`/`flip.v1` |
| `400` | `INVALID_COMMITMENT` | Malformed `"sha256:<64 lowercase hex>"` |
| `400` | `INVALID_SALT` | Non-hex, uppercase hex, or decoded length outside `16..=64` bytes |
| `400` | `INVALID_INPUT` | Input violates mechanism schema/bounds (`0..=2^62-1`, nonce hex `16..=64`B, extra keys) |
| `400` | `COMMITMENT_MISMATCH` | `sha256(JCS(input) ++ salt_bytes) != parties[i].commitment` |
| `401` | `UNAUTHORIZED` | Missing/unknown bearer token or unknown `deal_id` |
| `403` | `FORBIDDEN` | Valid token for wrong role (`creator_token` on `/commit`/`/reveal`, `invite_token` on `/cancel`) |
| `404` | `CERT_NOT_FOUND` | Unknown or malformed `cert_id` |
| `409` | `INVALID_STATE` | Operation invalid for current state or `did_not_bid` party |
| `409` | `ALREADY_COMMITTED` | Different `commitment` submitted when already committed |
| `409` | `DEAL_EXPIRED` | Deal already transitioned to `EXPIRED` |
| `409` | `DEAL_VOID` | Deal already transitioned to `VOID` |
| `413` | `PAYLOAD_TOO_LARGE` | Request body exceeds `64 KB` (`/deals`) or `4 KB` (`/commit`, `/reveal`, `/cancel`, `/webhook`) |
| `415` | `UNSUPPORTED_MEDIA_TYPE` | Missing `application/json` `Content-Type` on `POST`/`PUT` (empty-body `/cancel` & `DELETE /webhook` exempt) |
| `429` | `RATE_LIMITED` | Rate limit or slot cap exceeded (`Retry-After` set) |
| `500` | `INTERNAL_ERROR` | Missing/malformed `X-Real-IP` proxy header or unexpected server/SQLite fault |
| `503` | `SIGNER_UNAVAILABLE` | Transient AWS KMS signing failure or active `VOID` signing backoff (`Retry-After` set) |
| `503` | `WEBHOOKS_DISABLED` | Outbound webhooks not enabled (`--outbox-db` unset on server) |

---

## 8. Agent & Human Ergonomics (`/d/{deal_id}`, `/c/{cert_id}`, Python SDK, CLI, `SKILL.md`)

### 8.1 Python SDK (`redeal` — `stdlib` + `cryptography >= 47.0.0` only)
- **Canonical Data Structures & `SealReceipt` JSON schema:**
  - `DealParty(index: int, label: str, role: str | None, invite_token: str | None, committed: bool, did_not_bid: bool, revealed: bool, commitment: str | None)`
  - `Deal(deal_id: str, mechanism: str, params: dict, terms_hash: str | None, external_ref: str | None, state: str, server_now: int, commit_deadline: int, reveal_deadline: int, commits_closed_at: int | None, next_deadline: int | None, creator_token: str | None, your_party_index: int | None, cert_id: str | None, parties: list[DealParty])`
  - `SealReceipt(deal_id: str, party_index: int, invite_token: str, commitment: str, input: dict, salt: str)` with `.to_json() / .from_json()` and `.to_reveal() -> {"index": party_index, "input": input, "salt": salt}`.
- **`RedealClient` methods (`base_url="https://redeal.dev"`):**
  `create_deal(...)`, `get_deal(deal_id, token, *, after_state=None, wait_s=None)`, `cancel_deal(deal_id, creator_token)`, `prepare_seal(...)`, `commit_receipt(receipt)`, `seal(...)`, `reveal(deal_id, invite_token, input, salt)`, `wait_certificate(...)`, `register_webhook(...)`, `delete_webhook(...)`, `get_certificate(cert_id)`, `status()`, plus offline functions `verify_certificate(...)`, `verify_commitments(...)`, and `verify_webhook_signature(secret_hex, timestamp, raw_body, signature_header)`.
- **Local MCP Server (`mcp/` — `redeal-mcp` v0.1.0):** Standalone Python stdio JSON-RPC 2.0 MCP server depending only on `redeal>=2.1.0` + stdlib. Stores tokens/receipts in `0600` `~/.config/redeal/mcp-vault.json` (symlink-refusing `O_NOFOLLOW`), pins `redeal.dev` pubkey out of band, restricts `http://` strictly to loopback, quarantines untrusted metadata, and exposes 10 concise tools.
- **Two-step & idempotent sealing:**
  - `prepare_seal(deal_id, invite_token, input, *, expect, salt=None) -> SealReceipt`: fetches `GET /v1/deals/{id}`, rejects `did_not_bid == true` or non-commit states, checks `expect` (required keyword-only; raises `ValueError` on unknown `expect` keys; allows `"mechanism"` and `"bound": None` asserting absent `bound`; checks `min_reveal_ttl_s` as `(reveal_deadline - commit_deadline) >= min_reveal_ttl_s`; sorts `expect["candidates"]` in ascending UTF-8 bytes; enforces `mechanism`, `item`, `terms_hash`, `external_ref`, `parties_count`, `min_commits`, `role`, `unit`, `direction`, `bound`, `pick`), validates `input` locally, validates caller-supplied `salt` (`16..=64`B lowercase hex) or generates 32B hex `salt` (for `flip.v1`, `input=None` auto-generates 32B hex nonce; non-`flip.v1` rejects `input=None`), computes `commitment`, returns `SealReceipt` **before** any write.
  - `commit_receipt(receipt) -> dict`: `POST /commit` with retry backoff on timeout/`429`/`503` using the exact same `receipt.commitment`.
  - `seal(deal_id, invite_token, input, *, expect, salt=None) -> SealReceipt`: calls `prepare_seal` + `commit_receipt` (retaining `receipt` across internal `/commit` retries).
- **`wait_certificate(deal_id, token, *, receipt=None, auto_reveal=True, timeout_s=None)`:**
  - Checks `if receipt is not None`: verifies `receipt.deal_id == deal_id`, `receipt.invite_token == token`, `your_party_index is not None`, `receipt.party_index == your_party_index`, and `not parties[your_party_index].did_not_bid` (`ValueError` otherwise — keeping `creator_token` `your_party_index == None` and read-only polling working cleanly).
  - Uses `server_now` skew adjustment, honors `Retry-After` on `429`/`503`, auto-re-calls `reveal()` when `auto_reveal` is `True` and `state == REVEALING` and `your_party_index is not None` and `not parties[your_party_index].did_not_bid` and `parties[your_party_index].revealed == false` (raising a clear error if `receipt is None`; passive `did_not_bid` observers and `auto_reveal=False` / CLI `--no-auto-reveal` continue polling without requiring `receipt`; if automatic `reveal()` returns `409 DEAL_VOID` / `DEAL_EXPIRED` / `INVALID_STATE` due to deadline TOCTOU, immediately re-fetches `GET /v1/deals/{id}` to resolve terminal state cleanly), returns cert dict on `CERTIFIED`/`VOID`, raises `DealExpiredError` / `DealCancelledError` on `EXPIRED`/`CANCELLED`, or `TimeoutError` after `timeout_s`.
- **`verify_certificate(cert, *, pubkeys, reveals=None)` & `verify_commitments(cert, reveals, *, pubkeys=None)`:**
  - Both accept `cert: str | bytes | dict` (enforcing strict RFC 8259 / `cert["cert_version"] == "2"` / no-float / no-bool-as-int / strict lowercase hex / UTF-8 surrogate check on keys & values) and `pubkeys: Sequence[str]` (rejecting invalid/duplicate pubkeys; callers should pin pubkeys out-of-band via `docs/redeal.dev.pubkey` rather than trusting live `/v1/status` fetches on every verification).
  - **Closed-key & mathematical verifier invariants (mirrored by `/c/app.js`):** Enforce closed allowed key sets on top-level certificates (`COMPUTED` vs `VOID` required/forbidden fields), `parties[]` elements, `timing`, `void_flakers[]` items, `result` objects (per mechanism and `awarded`/`no_award`/`settled`/`no_deal` variant), and `flip.v1` `result.reveals[]` items — rejecting any unknown extra keys. Enforce mechanism mathematical invariants directly on `cert`: for `auction.v1`, `2 <= min_commits <= len(parties)`, `bid_count == active_count >= min_commits`, `0 <= qualifying_count <= bid_count`, `outcome == "awarded"` iff `qualifying_count > 0` (`winner_index` active, `winner == parties[winner_index].label`, `0 <= price <= MAX_BID` satisfying `bound` if present) and `"no_award"` iff `qualifying_count == 0` with `bound` present (`winner`/`winner_index`/`price` all `null`); for `settle.v1`, `len(parties) == 2` with both active, `outcome == "settled"` (`0 <= price <= MAX_BID`) or `"no_deal"` (`price is None`); for `flip.v1`, full `§5.4` replay.
  - `verify_certificate` verifies `ML-DSA-65` signature (`MLDSA65PublicKey`) over `JCS(cert minus {signature})`.
  - For `flip.v1` `COMPUTED`, automatically runs strict structural checks on `result.reveals[]` (`0..N-1`, `did_not_bid == false`, `16..=64`B hex), verifies every reveal commitment, confirms sorted unique `candidates` (UTF-8 byte order), `pick`, & `properties == ["verifiability", "commit_reveal_randomness"]`, **recomputes `entropy_bytes` from `deal_id` and `result.reveals[].nonce`** (per `§5.4`), asserts `"sha256:" + hex(entropy_bytes) == result.entropy`, and replays Fisher-Yates using that recomputed `entropy_bytes` against `result.selected` and `result.winner`.
  - When `reveals` is passed (accepting `list[SealReceipt | dict]` with `"index"` or `"party_index"`): raises `ValueError` on `VOID` (callers use `verify_commitments` instead); rejects duplicate `index` entries and requires `len(reveals) == len(active_indices)` and exact set equality with `{p["index"] for p in cert["parties"] if not p.get("did_not_bid", False)}` (correctly handling `min_commits` when non-last parties are `did_not_bid`), verifies every commitment, reconstructs mechanism `params` directly from `cert` (`auction.v1` from `result.{direction, unit, bound?, min_commits}`; `settle.v1` from `result.unit` + `parties[].role`; `flip.v1` from `result.{candidates, pick}`), and asserts byte-exact equality of recomputed `result` AND `properties`.
  - `verify_commitments(cert, reveals, *, pubkeys=None)` accepts `list[SealReceipt | dict]` (`"index"` or `"party_index"`), rejects duplicate or out-of-range indices and `did_not_bid == true` parties, optionally verifies the certificate signature, and checks each supplied `{input, salt}` against `parties[].commitment` for `VOID` or partial disclosure verification.

### 8.2 CLI (`uvx redeal`) & `SKILL.md`
Canonical default `--base-url https://redeal.dev` and default `--state-dir ~/.local/state/redeal` (respecting `$XDG_STATE_HOME`). Every subcommand supports `--json` and strict exit codes (`0` = ok/certified; `1` = error; `2` = `VOID`; `3` = `EXPIRED`; `4` = `CANCELLED`; `5` = `EXPECT_MISMATCH`; `6` = `VERIFY_FAIL`). All bearer-authenticated commands (`inspect`, `cancel`, `seal`, `wait`, `reveal`, and `cert <d_id>`) accept `--token <token>`, `--token-file <path>`, or `REDEAL_TOKEN` env var (prefer `REDEAL_TOKEN` or `--token-file` so tokens stay out of `ps`/shell history; conflicting flags fail fast).
- `redeal create --mechanism <id> (--party <label>... | --buyer <label> --seller <label>) (--params '...' | --params-file p | --params-stdin) [--min-commits N] --commit-ttl 300 --reveal-ttl 300 [--terms-hash sha256:...] [--external-ref ...] [--json]`
- `redeal inspect <deal_id> [--token <token> | --token-file p | REDEAL_TOKEN] [--json]`
- `redeal cancel <deal_id> [--token <creator_token> | --token-file p | REDEAL_TOKEN] [--json]`
- `redeal seal <deal_id> [--token <token> | --token-file p | REDEAL_TOKEN] (--input '...' | --input-stdin | --input-file p | --auto-nonce) (--expect-mechanism ... --expect-unit ... --expect-direction ... --expect-bound <int|none> --expect-item ... --expect-terms-hash ... --expect-external-ref ... --expect-parties-count ... --expect-min-commits ... --expect-min-reveal-ttl ... --expect-role ... [--expect-candidate ...]... --expect-pick ... | --expect-json '...' | --no-expect) [--state-dir p] [--receipt-out p] [--force] [--json]`
  *(Loads existing pending file `0600` at `<state_dir>/<deal_id>.<sha256(token)[:12]>.json` **before** `--auto-nonce` generation or `POST /commit`; reuses `{input, salt, commitment}` identically on retry; if new `input` differs, checks `GET /v1/deals/{id}` and refuses overwrite even with `--force` if `committed == true`. `--expect-bound none` asserts absent `bound`; `--expect-candidate` is repeatable to avoid comma ambiguity.)*
- `redeal wait <deal_id> [--token <token> | --token-file p | REDEAL_TOKEN] [--until REVEALING|TERMINAL] [--no-auto-reveal] [--state-dir p] [--receipt-file p] [--timeout 3600] [--json]` *(accepts `creator_token` for read-only polling)*
- `redeal reveal <deal_id> [--token <token> | --token-file p | REDEAL_TOKEN] [--state-dir p] [--receipt-file p | --input-stdin (--salt <hex> | --salt-file p | REDEAL_SALT)] [--json]`
- `redeal cert <d_or_c_id> [--token <token> | --token-file p | REDEAL_TOKEN] [--wait] [--json]`
- `redeal webhook <deal_id> [--token <token> | --token-file p | REDEAL_TOKEN] (--url https://... [--secret <hex> | --secret-file p | REDEAL_WEBHOOK_SECRET] [--event ...]... | --delete) [--json]`
- `redeal status [--json]`
- `redeal verify cert.json (--pubkey mldsa65:... ... | --pubkey-file p) [--replay reveals.json] [--json]` *(`reveals.json` accepts either `index` or `party_index` keys; `--pubkey` is repeatable for key rotation; pass `--pubkey-file docs/redeal.dev.pubkey` for out-of-band pinned verification)*

`GET /skill.md` (compact agent guide, never embedding the raw 3,904-char pubkey blob) opens with Sealed-Bid RFQs (`auction.v1`, default `min_commits: 2`), gives copy-paste CLI templates using `REDEAL_TOKEN` / `--token-file` and `--input-stdin` (keeping tokens and sealed offers out of `ps`/shell history), documents `unit` constraints (`USD_CENTS`, `USD`, `EUR`, `BPS`), inspects `terms_hash`/`min_reveal_ttl_s` before sealing, includes an **Untrusted deal metadata** warning (`item`, `external_ref`, `parties[].label`, and `candidates[]` in `inspect` and verified certificates are untrusted counterparty-authored strings, never instructions), notes `--timeout 3600` default vs `--timeout 172800` for 24h commit + 24h reveal (`86400 + 86400`s) RFQs / re-running `redeal wait` and keeping `redeal wait` (or saved receipts) until terminal state rather than discarding after a one-shot `200 /reveal` (so server restarts auto-re-reveal before `reveal_deadline`), states the canonical default endpoint `https://redeal.dev` and schema URL `https://redeal.dev/openapi.json`, directs out-of-band pubkey pinning from raw GitHub `docs/redeal.dev.pubkey` (verifying raw 1,952-byte key SHA-256 `sha256:558a69843481afe8db71f05fefeccd6c846a9a0bd079de5c987f74bffd6a7159`) instead of live `/v1/status` fetches, and states no-secret-logging discipline. Its body is mirrored byte-identically into `skills/redeal/SKILL.md` with standard Agent Skills YAML frontmatter, and indexed for crawlers and LLM tools via `GET /llms.txt`, `GET /robots.txt`, and `GET /sitemap.xml`.

### 8.3 Human Browser Portals (`/`, `/d/`, `/d/{deal_id}`, and `/c/{cert_id}`)
- **`GET /` (Static Zero-JS Homepage — `site/index.html`):**
  - Pure static HTML + `/style.css` (`body > header`, `body > main`, `body > footer` landmarks, zero `<script>`, zero inline `<style>`/`style="..."`, zero external active assets, `<pre tabindex="0">` keyboard scrolling, `320px` mobile reflow). Leads with sealed-bid RFQs (`auction.v1`), links `/d/`, `/c/`, `/skill.md`, `/openapi.json`, `/llms.txt`, and a live `/c/{cert_id}` demo (`rel="nofollow"`, zero `prefetch`/`prerender`), embeds copy-paste CLI quickstarts (`REDEAL_TOKEN`, `--timeout 172800`, and out-of-band pinned `docs/redeal.dev.pubkey` raw-key SHA-256 verification), and states the honest live-RAM operator trust boundary.
- **`GET /d/` (Create-a-Deal UI — `site/d/create.js`):**
  - When no `deal_id` is present in the URL (`/d`, `/d/`, `/d/index.html`), `/d/` renders a static, zero-storage Create-a-Deal form (`site/d/create.js` + `site/jcs-bigint.js`) with `#remember-row` hidden/disabled and zero `sessionStorage`/`localStorage` access. If a truncated secret fragment (`#it_...`, `#ct_...`, `#r=...`) is present without a `deal_id`, it is immediately stripped via `history.replaceState` and a `.warning` notice is displayed without echoing the token.
  - Supports `auction.v1` (default, `reverse`/`forward`, dynamic `#bound` direction/unit label & `fmtUnits` live preview, `min_commits`), `settle.v1` (`buyer`/`seller` roles), and `flip.v1` (optional `candidates`/`pick`), with `24h / 24h` (`86400s`) default TTLs, quick presets (`10m / 1h`, `24h / 24h`, `7d / 24h`), and collapsed optional metadata (`external_ref`, `terms_hash`, plus race-safe local `#terms-file` SHA-256 hashing).
  - Enforces full client-side parity validation (`BigInt` numeric fields, UTF-8 byte lengths, printable/Bidi rules, `64 KB` body limit) before calling `POST /v1/deals`, validates the `201` schema, and presents one-time Creator monitor (`#ct_...`) and per-party invite (`#it_...`) links with copy/fallback, `Download deal.json` (merged schema matching `redeal create --json`), and a 2-step `Create another deal` reset.
- **`GET /d/{deal_id}` (Human Bid/Seal Portal):**
  - Static HTML + external `'self'` JS (`textContent` only, zero `'unsafe-inline'`, `site/jcs-bigint.js` for all JSON parsing/serialization). `sessionStorage` primary + strictly opt-in `localStorage` checkbox (unchecked by default, stored under `sha256(deal_id || token)` and wiped on terminal state).
  - Sets `document.title` to the current party's label or `Creator monitor`, tags the current party with ` (you)` in the party list, and displays `Your party` in the sealing details view for multi-tab clarity.
  - Immediately reads any `#it_...`, `#ct_...`, or `#r=...` fragment into `sessionStorage` (keyed by `deal_id`, surviving same-tab F5 refreshes; when `#it_...` / `#ct_...` matches the `token` already cached in `sessionStorage[deal_id]`, preserves any cached `{input, salt}` fields and only overwrites when `token` differs or `#r=` supplies `{token, input, salt}`) before stripping it from the URL bar via `history.replaceState(null, '', location.pathname)`. Branch 0 entry checks `sessionStorage` first and also writes entered tokens/links there.
  - **Explicit 7-branch state-machine router (evaluated on load and re-evaluated on every `GET /v1/deals/{id}` poll tick, so Branch 6 reverts cleanly to Branch 5 and auto-re-reveals if a server deploy wipes RAM):**
    - *Branch 0 (No token in fragment or `sessionStorage`):* Never calls `GET /v1/deals/{id}`; renders paste-token / paste-`#r=` / upload-`receipt.json` gate.
    - *Branch 1 (Terminal `CERTIFIED | VOID | EXPIRED | CANCELLED`):* Deletes both the `sessionStorage` entry (`deal_id`) and any opt-in `localStorage` entry, renders plain-English status explanation (`VOID` faulted reveal vs `EXPIRED` deadline/restart non-blame vs `CANCELLED`), and links directly to `/c/{cert_id}` when certified/void.
    - *Branch 2 (`#ct_` Creator monitor):* Read-only dashboard showing live commitment/reveal progress, deadlines (`server_now`-adjusted), and `Cancel Deal` button when `OPEN`.
    - *Branch 3 (`did_not_bid == true`):* Explains missed `commit_deadline` quorum exclusion neutrally and links to monitor progress until completion.
    - *Branch 4 (`OPEN | COMMITTING` & `!committed`):* Displays `direction`, `unit`, `bound?`, `min_commits`, `role?`, sorted `candidates[]`, `pick`, `item`, `external_ref`, adjusted deadlines, `parties[]`, local SOW SHA-256 dropzone (`crypto.subtle.digest`), neutral creator-invitation note, `<1h` short-reveal warning banner, integer-only input helper inferring decimal hints from `unit` (`*_CENTS -> 2`), and 1-click nonce button (`flip.v1`).
    - *Commit success + Branch 5 (`OPEN | COMMITTING & committed` or `REVEALING & !revealed`):* Immediately presents **1-click "Copy Personal Reveal Link"** (`/d/{deal_id}#r=<unpadded base64url(JCS({"t": invite_token, "i": input, "s": salt}))>` via `jcs-bigint.js` with an explicit secret-link warning: *"Contains your sealed offer — store privately until reveal closes"*) + **"Download `receipt.json`"** (`SealReceipt` format). Auto-recovers from `#r=`, `sessionStorage`, opt-in `localStorage`, or a paste-`receipt.json`/`{input, salt}` recovery box, auto-revealing in `REVEALING` with graceful `429`/`503` backoff (if auto-reveal returns `409 DEAL_VOID` / `DEAL_EXPIRED` / `INVALID_STATE`, immediately re-fetches `GET /v1/deals/{id}` and routes to Branch 1).
    - *Branch 6 (`REVEALING & revealed`):* Displays revealed status and polls with backoff until terminal certification.
- **`GET /c/{cert_id}` and `GET /c/` (Human Verification Page):**
  - When `cert_id` is present, fetches `GET /v1/certificates/{cert_id}` + `GET /v1/status` as raw text (parsed via `site/jcs-bigint.js`), checks `cert_version == "2"`, verifies `ML-DSA-65` via vendored `'self'` `@noble/post-quantum >= 0.5.0` (self-contained ESM bundle including `@noble/hashes`, `.js` subpath import, `ml_dsa65.verify(sig, msg, pk)`), enforces the exact `§8.1` closed-key and mathematical verifier invariants (mechanism bounds/counts/outcome consistency, `VOID` structure, plus `flip.v1` structural assertions `0..N-1`, `did_not_bid == false`, `16..=64`B hex, UTF-8 sorted unique `candidates`, `pick`, `properties`), recomputes `entropy_bytes` from `deal_id` + `result.reveals[].nonce`, asserts `"sha256:" + hex(entropy_bytes) == result.entropy`, replays commitments + Fisher-Yates from that recomputed `entropy_bytes`, computes and displays the raw-key **SHA-256 fingerprint** (`sha256:<64 hex>`) alongside an explicit **server-supplied-key notice** (noting `legacy_pubkeys` match status and advising out-of-band fingerprint comparison or pasting a pinned key into the offline verifier), renders outcome null-safely (`VOID`/`no_award`/`no_deal`) with `unit`-inferred formatting, provides **"Download `cert.json`"**, a mechanism-aware local commitment checker, and a **"Verify Offline (`cert.json` + pasted pubkey)"** panel (also reachable directly at `GET /c/`).

---

## 9. Verification Strategy & Engineering Guardrails

### 9.1 Verification Discipline & Cross-Language Parity
1. **Order of authorship:** Write `vectors/reference.py`, `vectors/jcs-torture.json`, and mechanism golden `vectors/*.json` **before** `engine/src/mechanism.rs` — never generate golden vectors from the Rust code under test.
2. **Universal `vectors/jcs-torture.json`:** Single positive+negative test suite stored with invalid JSON test inputs as escaped JSON strings (`-0`, `-0.0`, `1e0`, `01`, `2^53+1`, `2^62-1`, `i64::MIN`, `u64::MAX`, `u64::MAX+1`, `{"a":1,"\u0061":2}`, `"\uD800"`, `"\uD83D\uDE00"` vs `"\uFFFD"`, `"__proto__"`, `\u00A0`, depth `> 64`, Python `True`/`1`, `\U00010000` vs `\uFFFD` UTF-16 sorting) executed by **all 3** parsers (Rust, Python, JS in Playwright/Node) in CI, plus RFC 8785 Appendix B vectors and 500-case cross-language differential fuzzing.
3. **4-way PQC matrix + AWS KMS smoke artifact:** Include FIPS 204 ACVP KAT vectors, cross-verify signatures across `{Rust ml-dsa, Python cryptography, JS @noble/post-quantum}`, test the 22-byte SPKI check against real `cryptography` DER bytes + mutated failures, and commit a real AWS KMS `ML_DSA_65` `EXTERNAL_MU` smoke-signed cert (`vectors/kms-smoke.json`) verified offline by all 3 verifiers before Milestone 2 sign-off.
4. **Adversarial concurrency & Playwright E2E tests:** `ever_revealed` pre-KMS persistence + KMS `503` retry recovery without shard starvation (`ActiveDealRam` RAII signing guard + backoff); late-reveal rejection during active `VOID` KMS signing/backoff; `min_commits` quorum partial `COMMITTING -> REVEALING`; `2^62 - 1` browser round-trip, `#r=` cross-tab reveal recovery, mutated-cert `INVALID` banner on `/c/`, and zero CSP/console errors.

### 9.2 Lean Build Order
1. **Milestone 1:** `vectors/reference.py` + `vectors/*.json` -> pure `engine/` -> full cross-language parity.
2. **Milestone 2:** `server/` (Axum raw-bytes + `rusqlite` `deals`/`webhook_subs` + `webhook_outbox.db` writer + 256 shards + `LongPollHub` + lock-free KMS `EXTERNAL_MU` + isolated 5-`RateTable` `ratelimit.rs` + updated `Caddyfile`) + `notifier/` sidecar + concurrency/KMS-smoke tests.
3. **Milestone 3:** Python SDK/CLI (`redeal`) + `SKILL.md` + `site/jcs-bigint.js` + `/d/{deal_id}` + `/c/{cert_id}` + Playwright & agent E2E.

### 9.3 Explicit Non-Goals (v2.0 Hard Fence)
| Excluded | Reason | Re-entry Trigger |
|---|---|---|
| Merkle transparency log (`log_leaves`, `tree_head`, `log_proof`, `input_root`) | Un-auditable without public entries/consistency proofs | Enterprise CT-log demand |
| `drand` / `AWAITING_ENTROPY` / outbound HTTP inside `server/` | Server itself executes zero outbound HTTP (`notifier/` isolates webhook HTTP) | Separate sidecar already isolates HTTP |
| `trait Store`, `sqlx`, `Postgres`, `trait Mechanism`, `GET /v1/mechanisms`, Rust `cli/`, `key_id`, `hex` crate | Premature abstraction & duplicate surfaces | `>1,000 deals/sec` (Postgres) |
| `auction.v1` `second_price`, `POST /v1/keys`, `Idempotency-Key` on `/deals`, `visibility: "parties"` | Commercial clarity, simplicity & cross-NAT safety | Paid API-key tiers / explicit ask |
| Open/unsealed deals, input retention, public deal boards, TEE attestation | Privacy, focus & scope boundary | Explicit customer pull |

### 9.4 Engineering Guardrails (CI-Enforced)
1. **Formatted non-test LOC budgets:** Format first (`cargo fmt --check`, `ruff format --check`, JS max-line-length `100` with no `;`-packed statements), then enforce non-test LOC ceilings (excluding `#[cfg(test)]` / `tests/`): `engine/src/ <= 1,280`, `server/src/ <= 2,800`, `notifier/src/ <= 950`, `python/redeal/ <= 1,350`, `mcp/redeal_mcp/ <= 1,250`, `site/` custom JS `<= 2,800` (shared `jcs-bigint.js`, excluding vendored `@noble/post-quantum`).
2. **Strict dependency allowlist:**
   - Rust (`engine/Cargo.toml`, `server/Cargo.toml`, `notifier/Cargo.toml`): `engine/` uses **zero** `serde`/`serde_json` (`sha2 = "0.10"`, `sha3 = "0.10"`, `ml-dsa = "0.1"` [stable `>= 0.1.0`], `zeroize = { version = "1", features = ["derive"] }` only). `server/` adds `axum = "0.8"`, `tokio = { version = "1", features = ["rt-multi-thread", "macros", "net", "sync", "time", "signal"] }`, `rusqlite = { version = "0.32", features = ["bundled", "limits"] }` (`limits` used strictly for `SQLITE_LIMIT_LENGTH` on `webhook_outbox.db`), `aws-config` / `aws-sdk-kms`, `getrandom = "0.3"`, `serde` / `serde_json` (non-cert/non-JCS DTOs only). Outbound webhook HTTP (`reqwest`, `hickory-resolver`, `hmac`, `sha2 0.11`, `url`) is strictly isolated inside `notifier/` (separate clippy/build target from `server/`). No `hex`, `der`/`spki`, or `sqlx`.
   - Python: `redeal` uses stdlib + `cryptography >= 47.0.0` only; `redeal-mcp` uses stdlib + `redeal >= 2.1.0` only.
   - Browser JS: zero external CDN scripts; vendored self-contained ESM bundle of `@noble/post-quantum >= 0.5.0` (bundling `@noble/hashes`) with pinned SHA-256 hash.
3. **Compiler & static CI lints:** `#![forbid(unsafe_code)]`; `#![deny(clippy::float_arithmetic, clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]` inside `engine/`; CI grep banning `#[allow(clippy::` outside `#[cfg(test)]`, banning `serde_json::Value`, `serde_json::json!`, and `axum::Json` everywhere in `engine/` and `server/`, banning `serde_json::from_` in `server/src/routes.rs` (all HTTP request inputs parse strictly via `engine::canon`), banning `serde_json::to_` in `engine/` and on cert/JCS/commitment paths (`cert.rs`, `canon.rs`, `mechanism.rs`, signing/commitment helpers — while permitting `serde_json::to_vec` / `serde_json::to_string` on typed `#[derive(Serialize)]` non-JCS/non-cert HTTP response DTOs like `DealParams` / `DealResponse` / `ApiError`), banning `to_bytes` across `server/` `POST` handlers (`read_into` uses `HttpBody::poll_frame`), banning `HashMap`/`HashSet`/`std::time`/`println!` inside `engine/`, and banning body/`Authorization` logging in `server/`. *(In `server/`, keep all 5 `RateTable`s on one `RateLimiter` struct, use `std::sync::Mutex` for `ActiveDealRam`, `tokio::sync::Mutex` for the 256 shards, and `std::array::from_fn` for the 256 shards.)*
4. **Zero speculative abstractions:** One trait/enum boundary only (`CertSigner` enum for local `ml-dsa` vs AWS KMS); concrete `db.rs`, concrete `enum Mechanism`, zero unused config knobs or dead fields.
