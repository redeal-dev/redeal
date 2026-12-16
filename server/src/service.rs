//! Deal lifecycle service: shard locks, RAM reveals, lock-free signing.

use crate::db::{ct_eq, sha256_hex, Db};
use crate::longpoll::LongPollHub;
use crate::ratelimit::RateLimiter;
use crate::signer::{CertSigner, LegacyKey};
use engine::canon::{hex_encode, is_lower_hex_sha256, parse, CanonField, CanonValue};
use engine::cert::{unsigned_cert, with_cert_id, with_signature};
use engine::deal::{clamp_ts, tick_check, Deal, Party, State, TickAction};
use engine::mechanism::{
    commitment as engine_commitment, compute, decode_salt, is_printable, validate_input,
    validate_params, validate_parties, ComputeParty, EngineError, Mechanism,
};
use engine::zeroize::Zeroizing;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::{oneshot, Mutex as TokioMutex};

pub fn now_s() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

#[derive(Clone, Debug)]
pub struct ApiError {
    pub status: u16,
    pub code: &'static str,
    pub message: String,
    pub retry_after: Option<i64>,
}

macro_rules! api_errs {
    ($($fn:ident => $st:expr, $c:expr, $m:expr;)*) => {
        $(pub fn $fn() -> Self { Self::new($st, $c, $m) })*
    };
}

impl ApiError {
    fn err(s: u16, c: &'static str, m: &str, r: Option<i64>) -> Self {
        ApiError {
            status: s,
            code: c,
            message: m.to_string(),
            retry_after: r,
        }
    }
    fn new(status: u16, code: &'static str, message: &str) -> Self {
        Self::err(status, code, message, None)
    }
    api_errs! {
        unauthorized => 401, "UNAUTHORIZED", "supply a valid bearer token";
        forbidden => 403, "FORBIDDEN", "token role cannot do this";
        invalid_state => 409, "INVALID_STATE", "invalid state for this operation";
        already_committed => 409, "ALREADY_COMMITTED", "already committed differently";
        deal_expired => 409, "DEAL_EXPIRED", "deal has expired";
        deal_void => 409, "DEAL_VOID", "deal is void";
        internal => 500, "INTERNAL_ERROR", "internal error";
        cert_not_found => 404, "CERT_NOT_FOUND", "certificate not found";
        payload_too_large => 413, "PAYLOAD_TOO_LARGE", "request body too large";
        unsupported_media_type => 415, "UNSUPPORTED_MEDIA_TYPE", "expected application/json";
    }
    pub fn rate_limited(ra: i64) -> Self {
        Self::err(
            429,
            "RATE_LIMITED",
            "rate limited: retry later",
            Some(ra.max(1)),
        )
    }
    pub fn signer_unavailable(ra: i64) -> Self {
        Self::err(
            503,
            "SIGNER_UNAVAILABLE",
            "signer unavailable: retry later",
            Some(ra.max(1)),
        )
    }
    pub fn from_engine(code: &'static str) -> Self {
        let msg = match code {
            "INVALID_JSON" => "invalid JSON",
            "NON_INTEGER_NUMBER" => "non-integer number not allowed",
            "INVALID_PARAMS" => "invalid parameters",
            "DUPLICATE_LABEL" => "duplicate party label",
            "ROLE_NOT_ALLOWED" => "role not allowed for this mechanism",
            "INVALID_COMMITMENT" => "invalid commitment format",
            "INVALID_SALT" => "invalid salt",
            "INVALID_INPUT" => "invalid party input",
            "COMMITMENT_MISMATCH" => "reveal does not match commitment",
            _ => "invalid request",
        };
        Self::new(400, code, msg)
    }
    pub fn invalid_params() -> Self {
        Self::from_engine("INVALID_PARAMS")
    }
}

impl From<EngineError> for ApiError {
    fn from(e: EngineError) -> Self {
        Self::from_engine(e.code())
    }
}
impl From<engine::canon::CanonError> for ApiError {
    fn from(e: engine::canon::CanonError) -> Self {
        Self::from_engine(e.code())
    }
}

#[derive(Clone, Serialize)]
pub struct CreateParty {
    pub index: usize,
    pub label: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    pub invite_token: String,
}

impl fmt::Debug for CreateParty {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateParty")
            .field("index", &self.index)
            .field("label", &self.label)
            .field("role", &self.role)
            .field("invite_token", &"<redacted>")
            .finish()
    }
}

#[derive(Clone, Serialize)]
pub struct CreateOutcome {
    pub deal_id: String,
    pub state: String,
    pub server_now: i64,
    pub creator_token: String,
    pub commit_deadline: i64,
    pub reveal_deadline: i64,
    pub parties: Vec<CreateParty>,
}

impl fmt::Debug for CreateOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateOutcome")
            .field("deal_id", &self.deal_id)
            .field("state", &self.state)
            .field("server_now", &self.server_now)
            .field("creator_token", &"<redacted>")
            .field("commit_deadline", &self.commit_deadline)
            .field("reveal_deadline", &self.reveal_deadline)
            .field("parties", &self.parties)
            .finish()
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct DealAckData {
    pub deal_id: String,
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cert_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_deadline: Option<i64>,
}

pub const MAX_ACTIVE_RAM_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_OVERLAP_RAM_BYTES: usize = 24 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthKind {
    Creator,
    Party(usize),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthContext {
    pub kind: AuthKind,
    pub mechanism: Mechanism,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SigningKind {
    Computed,
    Void,
}

#[derive(Clone)]
pub struct RamReveal {
    pub input_jcs: Zeroizing<Vec<u8>>,
    pub salt: Option<Zeroizing<String>>,
}

impl RamReveal {
    pub fn bytes(&self) -> usize {
        self.input_jcs
            .len()
            .saturating_add(self.salt.as_ref().map_or(0, |s| s.len()))
    }
}

impl fmt::Debug for RamReveal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RamReveal")
            .field("input_jcs", &"<redacted>")
            .field("salt", &self.salt.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

#[derive(Default)]
pub struct ActiveDealRam {
    pub is_overlap: bool,
    pub reveals: BTreeMap<usize, RamReveal>,
    pub signing: Option<SigningKind>,
    pub void_initiated: bool,
    pub kms_failures: u32,
    pub next_kms_retry_at: i64,
    pub waiters: Vec<oneshot::Sender<Result<String, ()>>>,
}

#[derive(Default)]
pub struct RamStore {
    pub deals: HashMap<String, ActiveDealRam>,
    pub total_bytes: usize,
    pub overlap_bytes: usize,
    pub reserved_total: usize,
    pub reserved_overlap: usize,
}

impl RamStore {
    pub fn can_admit(&self, is_overlap: bool, new_bytes: usize) -> bool {
        self.total_bytes
            .saturating_add(self.reserved_total)
            .saturating_add(new_bytes)
            <= MAX_ACTIVE_RAM_BYTES
            && (!is_overlap
                || self
                    .overlap_bytes
                    .saturating_add(self.reserved_overlap)
                    .saturating_add(new_bytes)
                    <= MAX_OVERLAP_RAM_BYTES)
    }

    pub fn insert_reveal(
        &mut self,
        deal_id: &str,
        is_overlap: bool,
        idx: usize,
        rev: RamReveal,
    ) -> usize {
        let new_bytes = rev.bytes();
        let entry = self.deals.entry(deal_id.to_string()).or_default();
        entry.is_overlap = is_overlap;
        let prev_bytes = entry.reveals.insert(idx, rev).map_or(0, |old| old.bytes());
        self.total_bytes = self
            .total_bytes
            .saturating_sub(prev_bytes)
            .saturating_add(new_bytes);
        if is_overlap {
            self.overlap_bytes = self
                .overlap_bytes
                .saturating_sub(prev_bytes)
                .saturating_add(new_bytes);
        }
        entry.reveals.len()
    }

    pub fn clear_reveals(&mut self, deal_id: &str) {
        if let Some(entry) = self.deals.get_mut(deal_id) {
            let dropped: usize = entry.reveals.values().map(RamReveal::bytes).sum();
            entry.reveals.clear();
            self.total_bytes = self.total_bytes.saturating_sub(dropped);
            if entry.is_overlap {
                self.overlap_bytes = self.overlap_bytes.saturating_sub(dropped);
            }
        }
    }

    pub fn remove_deal(&mut self, deal_id: &str) -> Option<ActiveDealRam> {
        let removed = self.deals.remove(deal_id)?;
        let dropped: usize = removed.reveals.values().map(RamReveal::bytes).sum();
        self.total_bytes = self.total_bytes.saturating_sub(dropped);
        if removed.is_overlap {
            self.overlap_bytes = self.overlap_bytes.saturating_sub(dropped);
        }
        Some(removed)
    }
}

/// RAII reservation across `save_deal().await` so concurrent non-completing
/// reveals across distinct shards cannot overshoot RAM limits.
struct RamReservation {
    ram: Arc<Mutex<RamStore>>,
    is_overlap: bool,
    bytes: usize,
    armed: bool,
}

impl RamReservation {
    fn try_acquire(ram: &Arc<Mutex<RamStore>>, is_overlap: bool, bytes: usize) -> Option<Self> {
        let mut store = ram.lock().unwrap_or_else(|e| e.into_inner());
        if !store.can_admit(is_overlap, bytes) {
            return None;
        }
        store.reserved_total = store.reserved_total.saturating_add(bytes);
        if is_overlap {
            store.reserved_overlap = store.reserved_overlap.saturating_add(bytes);
        }
        Some(RamReservation {
            ram: ram.clone(),
            is_overlap,
            bytes,
            armed: true,
        })
    }

    fn release_from(&mut self, store: &mut RamStore) {
        if self.armed {
            store.reserved_total = store.reserved_total.saturating_sub(self.bytes);
            if self.is_overlap {
                store.reserved_overlap = store.reserved_overlap.saturating_sub(self.bytes);
            }
            self.armed = false;
        }
    }
}

impl Drop for RamReservation {
    fn drop(&mut self) {
        if self.armed {
            let ram = Arc::clone(&self.ram);
            let mut store = ram.lock().unwrap_or_else(|e| e.into_inner());
            self.release_from(&mut store);
        }
    }
}

/// RAII guard: constructed before locking RAM; if still armed on drop it
/// clears signing state and fails waiters so a panic cannot wedge a deal.
pub struct SigningGuard {
    ram: Arc<Mutex<RamStore>>,
    deal_id: String,
    armed: bool,
}

impl SigningGuard {
    pub fn new(ram: Arc<Mutex<RamStore>>, deal_id: String) -> Self {
        SigningGuard {
            ram,
            deal_id,
            armed: true,
        }
    }
    pub fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for SigningGuard {
    fn drop(&mut self) {
        if self.armed {
            let mut store = self.ram.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = store.deals.get_mut(&self.deal_id) {
                entry.signing = None;
                entry.waiters.clear();
            }
        }
    }
}

pub enum TriggerOutcome {
    Spawned,
    Joined,
    Backoff(i64),
    NotReady,
}

pub struct AppState {
    pub db: Db,
    pub signer: Arc<CertSigner>,
    pub legacy: Vec<LegacyKey>,
    pub ram: Arc<Mutex<RamStore>>,
    pub shards: Arc<[Arc<TokioMutex<()>>; 256]>,
    pub limiter: Arc<RateLimiter>,
    pub longpoll: Arc<LongPollHub>,
    pub dev_mode: bool,
}

fn shard_for(shards: &[Arc<TokioMutex<()>>; 256], deal_id: &str) -> Arc<TokioMutex<()>> {
    use engine::sha2::{Digest, Sha256};
    let digest = Sha256::digest(deal_id.as_bytes());
    let idx = digest.first().copied().unwrap_or(0) as usize;
    shards[idx].clone()
}

fn rand_bytes32() -> Result<[u8; 32], ApiError> {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).map_err(|_| ApiError::internal())?;
    Ok(b)
}

fn rand_token(prefix: &str) -> Result<String, ApiError> {
    Ok(format!("{prefix}_{}", hex_encode(&rand_bytes32()?)))
}

fn valid_commitment(s: &str) -> bool {
    s.strip_prefix("sha256:")
        .map(is_lower_hex_sha256)
        .unwrap_or(false)
}

fn next_deadline_of(deal: &Deal) -> Option<i64> {
    match deal.state {
        State::Open | State::Committing => Some(deal.commit_deadline),
        State::Revealing => Some(deal.reveal_deadline),
        _ => None,
    }
}

fn ack_of(deal: &Deal) -> DealAckData {
    DealAckData {
        deal_id: deal.deal_id.clone(),
        state: deal.state.as_str().to_string(),
        cert_id: deal.cert_id.clone(),
        next_deadline: next_deadline_of(deal),
    }
}

fn cf(f: &mut Vec<CanonField>, key: &str, val: CanonValue) {
    f.push(CanonField::new(key, val));
}

fn cf_s(f: &mut Vec<CanonField>, key: &str, val: impl Into<String>) {
    cf(f, key, CanonValue::string(val));
}

fn cf_i(f: &mut Vec<CanonField>, key: &str, val: i64) {
    cf(f, key, CanonValue::int(val as i128));
}

fn retry_secs(next: i64, now: i64) -> i64 {
    if next > now {
        next - now
    } else {
        5
    }
}

fn build_payload(
    deal: &Deal,
    kind: SigningKind,
    snapshot: &BTreeMap<usize, RamReveal>,
    now: i64,
) -> Option<(CanonValue, Zeroizing<Vec<u8>>, String)> {
    let unsigned = match kind {
        SigningKind::Computed => {
            let active: Vec<&Party> = deal.parties.iter().filter(|p| !p.did_not_bid).collect();
            if snapshot.len() != active.len() || active.is_empty() {
                return None;
            }
            let mut inputs = Vec::new();
            let mut salts: Vec<Option<&str>> = Vec::new();
            let mut cps = Vec::new();
            for p in &active {
                let r = snapshot.get(&p.index)?;
                inputs.push(parse(r.input_jcs.as_slice()).ok()?);
                salts.push(match deal.mechanism {
                    Mechanism::FlipV1 => r.salt.as_ref().map(|s| s.as_str()),
                    _ => None,
                });
                cps.push(ComputeParty {
                    index: p.index,
                    label: p.label.clone(),
                    commitment: p.commitment.clone()?,
                });
            }
            let (result, props) = compute(
                deal.mechanism,
                &deal.deal_id,
                &deal.params,
                &cps,
                &inputs,
                &salts,
            )
            .ok()?;
            unsigned_cert(deal, "COMPUTED", Some(result), &props, &[], now)
        }
        SigningKind::Void => unsigned_cert(deal, "VOID", None, &[], &deal.void_flakers(), now),
    };
    let cert_id = rand_token("c").ok()?;
    let payload = with_cert_id(&unsigned, &cert_id);
    let mut payload_jcs = Zeroizing::new(Vec::with_capacity(payload.jcs_len()));
    payload.write_jcs(&mut payload_jcs);
    Some((payload, payload_jcs, cert_id))
}

fn cf_opt_s(f: &mut Vec<CanonField>, key: &str, val: Option<&String>) {
    if let Some(v) = val {
        cf_s(f, key, v);
    }
}

fn cf_opt_i(f: &mut Vec<CanonField>, key: &str, val: Option<i64>) {
    if let Some(v) = val {
        cf_i(f, key, v);
    }
}

fn deal_response(deal: &Deal, auth: AuthKind, now: i64, ram_keys: &[usize]) -> CanonValue {
    let mut f: Vec<CanonField> = Vec::new();
    cf_s(&mut f, "deal_id", deal.deal_id.clone());
    cf_s(&mut f, "mechanism", deal.mechanism.as_str());
    cf(&mut f, "params", deal.params.clone());
    cf_opt_s(&mut f, "terms_hash", deal.terms_hash.as_ref());
    cf_opt_s(&mut f, "external_ref", deal.external_ref.as_ref());
    cf_s(&mut f, "state", deal.state.as_str());
    cf_i(&mut f, "server_now", now);
    cf_i(&mut f, "commit_deadline", deal.commit_deadline);
    cf_i(&mut f, "reveal_deadline", deal.reveal_deadline);
    cf_opt_i(&mut f, "commits_closed_at", deal.commits_closed_at);
    cf_opt_i(&mut f, "next_deadline", next_deadline_of(deal));
    if let AuthKind::Party(idx) = auth {
        cf_i(&mut f, "your_party_index", idx as i64);
    }
    cf_opt_s(&mut f, "cert_id", deal.cert_id.as_ref());
    let terminal = deal.state.terminal();
    let visible = matches!(
        deal.state,
        State::Revealing | State::Certified | State::Void
    );
    let parties: Vec<CanonValue> = deal
        .parties
        .iter()
        .map(|p| {
            let mut pf: Vec<CanonField> = Vec::new();
            cf_i(&mut pf, "index", p.index as i64);
            cf_s(&mut pf, "label", &p.label);
            if let Some(role) = &p.role {
                cf_s(&mut pf, "role", role);
            }
            cf(&mut pf, "committed", CanonValue::Bool(p.committed));
            cf(&mut pf, "did_not_bid", CanonValue::Bool(p.did_not_bid));
            let rev = if terminal {
                p.ever_revealed
            } else {
                ram_keys.contains(&p.index)
            };
            cf(&mut pf, "revealed", CanonValue::Bool(rev));
            if visible && !p.did_not_bid && p.committed {
                if let Some(c) = &p.commitment {
                    cf_s(&mut pf, "commitment", c);
                }
            }
            CanonValue::object(pf)
        })
        .collect();
    cf(&mut f, "parties", CanonValue::Array(parties));
    CanonValue::object(f)
}

impl AppState {
    pub fn new(db: Db, signer: Arc<CertSigner>, legacy: Vec<LegacyKey>, dev_mode: bool) -> Self {
        AppState {
            db,
            signer,
            legacy,
            ram: Arc::new(Mutex::new(RamStore::default())),
            shards: Arc::new(std::array::from_fn(|_| Arc::new(TokioMutex::new(())))),
            limiter: Arc::new(RateLimiter::new(now_s())),
            longpoll: LongPollHub::new(),
            dev_mode,
        }
    }

    fn on_transition(&self, deal: &Deal, from_state: State) {
        if deal.state != from_state {
            self.longpoll.notify_deal(&deal.deal_id);
        }
    }

    fn ram_lock(&self) -> MutexGuard<'_, RamStore> {
        self.ram.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn shard(&self, deal_id: &str) -> Arc<TokioMutex<()>> {
        shard_for(&self.shards, deal_id)
    }

    fn ram_info(&self, deal_id: &str) -> (usize, bool, Option<SigningKind>, i64) {
        let store = self.ram_lock();
        match store.deals.get(deal_id) {
            Some(e) => (
                e.reveals.len(),
                e.void_initiated,
                e.signing,
                e.next_kms_retry_at,
            ),
            None => (0, false, None, 0),
        }
    }

    fn ram_keys(&self, deal_id: &str) -> Vec<usize> {
        let store = self.ram_lock();
        store
            .deals
            .get(deal_id)
            .map(|e| e.reveals.keys().copied().collect())
            .unwrap_or_default()
    }

    fn ram_remove(&self, deal_id: &str) {
        self.ram_lock().remove_deal(deal_id);
    }

    async fn load_deal(&self, deal_id: &str) -> Result<Deal, ApiError> {
        self.db
            .load(deal_id)
            .await
            .map_err(|_| ApiError::internal())?
            .ok_or_else(ApiError::unauthorized)
    }

    async fn save_deal(&self, deal: &Deal) -> Result<(), ApiError> {
        self.db.update(deal).await.map_err(|_| ApiError::internal())
    }

    pub fn authenticate(&self, deal: &Deal, token: &str) -> Result<AuthKind, ApiError> {
        let hash = sha256_hex(token.as_bytes());
        // Full scan (no early return) so timing does not leak credential class.
        let creator = ct_eq(hash.as_bytes(), deal.creator_token_hash.as_bytes());
        let mut found: Option<AuthKind> = if creator {
            Some(AuthKind::Creator)
        } else {
            None
        };
        for p in &deal.parties {
            if ct_eq(hash.as_bytes(), p.invite_token_hash.as_bytes()) && found.is_none() {
                found = Some(AuthKind::Party(p.index));
            }
        }
        found.ok_or_else(ApiError::unauthorized)
    }

    /// Pre-auth for deal routes (spec 4.3 steps 1-3): strictly read-only
    /// 401-penalty check, load + authenticate (recording failures), then
    /// charge Table B on success. Runs before any body read.
    pub async fn preauth_auth(
        &self,
        deal_id: &str,
        token: &str,
        client: &(String, String),
    ) -> Result<AuthContext, ApiError> {
        let now = now_s();
        if !self.limiter.penalty_allowed(now, client) {
            return Err(ApiError::rate_limited(5));
        }
        let deal = self
            .db
            .load(deal_id)
            .await
            .map_err(|_| ApiError::internal())?;
        let Some(deal) = deal else {
            self.limiter.penalty_record(now, client);
            return Err(ApiError::unauthorized());
        };
        let Ok(kind) = self.authenticate(&deal, token) else {
            self.limiter.penalty_record(now, client);
            return Err(ApiError::unauthorized());
        };
        if !self.limiter.charge_b(now, client) {
            return Err(ApiError::rate_limited(5));
        }
        Ok(AuthContext {
            kind,
            mechanism: deal.mechanism,
        })
    }

    /// Run tick_check under caller-held shard; handles COMMITTING -> REVEALING ->
    /// VOID/EXPIRED cascades when both deadlines passed, and triggers signing.
    pub async fn tick_and_maybe_trigger(&self, deal: &mut Deal, now: i64) -> Result<(), ApiError> {
        for _ in 0..2 {
            let prev = deal.state;
            let (ram_len, void_initiated, _, _) = self.ram_info(&deal.deal_id);
            let mut action = tick_check(now, deal, ram_len, void_initiated);
            // VOID with no flakers (all ever_revealed after a RAM wipe) is a
            // no-blame EXPIRED, never a VOID cert naming nobody (spec 4.1).
            if action == TickAction::StartVoid && deal.void_flakers().is_empty() {
                deal.state = State::Expired;
                deal.prunable_at = Some(now.saturating_add(604_800));
                action = TickAction::ExpiredNoBlame;
            }
            match action {
                TickAction::BecameExpired | TickAction::ExpiredNoBlame => {
                    self.save_deal(deal).await?;
                    self.ram_remove(&deal.deal_id);
                    self.on_transition(deal, prev);
                }
                TickAction::BecameRevealing => {
                    self.save_deal(deal).await?;
                    self.on_transition(deal, prev);
                    if now > deal.reveal_deadline {
                        continue;
                    }
                }
                TickAction::CertifiedReady => {
                    _ = self.try_trigger(deal, SigningKind::Computed, None, now)
                }
                TickAction::StartVoid => _ = self.try_trigger(deal, SigningKind::Void, None, now),
                TickAction::Nothing => {}
            }
            break;
        }
        Ok(())
    }

    /// Trigger-or-join signing. Caller holds the shard lock; the RAM lock
    /// is only held briefly to latch/check state and snapshot reveals
    /// (cloned Zeroizing values). Payload build happens outside the RAM
    /// lock; the spawned task re-acquires the shard to persist.
    pub fn try_trigger(
        &self,
        deal: &Deal,
        kind: SigningKind,
        waiter: Option<oneshot::Sender<Result<String, ()>>>,
        now: i64,
    ) -> TriggerOutcome {
        let deal_id = deal.deal_id.clone();
        let mut guard = SigningGuard::new(self.ram.clone(), deal_id.clone());
        let snapshot: BTreeMap<usize, RamReveal>;
        {
            let mut store = self.ram_lock();
            if kind == SigningKind::Void {
                store.clear_reveals(&deal_id);
            }
            let entry = store.deals.entry(deal_id.clone()).or_default();
            entry.is_overlap = deal.mechanism == Mechanism::OverlapV1;
            if kind == SigningKind::Void {
                entry.void_initiated = true;
            }
            if let Some(existing) = entry.signing {
                let joined = existing == SigningKind::Computed && kind == SigningKind::Computed;
                if joined {
                    if let Some(w) = waiter {
                        entry.waiters.push(w);
                    }
                }
                guard.disarm();
                return if joined {
                    TriggerOutcome::Joined
                } else {
                    TriggerOutcome::NotReady
                };
            }
            if now < entry.next_kms_retry_at {
                let retry_after = (entry.next_kms_retry_at - now).max(1);
                guard.disarm();
                return TriggerOutcome::Backoff(retry_after);
            }
            snapshot = entry.reveals.clone();
        }
        let Some(built) = build_payload(deal, kind, &snapshot, now) else {
            guard.disarm();
            return TriggerOutcome::NotReady;
        };
        {
            let mut store = self.ram_lock();
            let entry = store.deals.entry(deal_id.clone()).or_default();
            entry.signing = Some(kind);
            if let Some(w) = waiter {
                entry.waiters.push(w);
            }
        }
        let (payload, payload_jcs, cert_id) = built;
        self.spawn_signing(deal_id, kind, payload, payload_jcs, cert_id, guard);
        TriggerOutcome::Spawned
    }

    fn spawn_signing(
        &self,
        deal_id: String,
        kind: SigningKind,
        payload: CanonValue,
        payload_jcs: Zeroizing<Vec<u8>>,
        cert_id: String,
        guard: SigningGuard,
    ) {
        let db = self.db.clone();
        let signer = self.signer.clone();
        let ram = self.ram.clone();
        let shards = self.shards.clone();
        let longpoll = self.longpoll.clone();
        tokio::spawn(async move {
            let sig_result = signer.sign(&payload_jcs).await;
            let sign_failed = sig_result.is_err();
            let shard = shard_for(&shards, &deal_id);
            let _shard_guard = shard.lock().await;
            let mut guard = guard;
            let mut success = false;
            let mut drop_ram = false;
            let mut transitioned: Option<Deal> = None;
            if let Ok(sig) = &sig_result {
                if sig.len() == 3309 {
                    if let Ok(Some(mut d)) = db.load(&deal_id).await {
                        if d.state == State::Revealing {
                            let cert = with_signature(&payload, sig);
                            if let Ok(json) = String::from_utf8(cert.to_jcs()) {
                                d.cert_json = Some(json);
                                d.cert_id = Some(cert_id.clone());
                                d.state = if kind == SigningKind::Computed {
                                    State::Certified
                                } else {
                                    State::Void
                                };
                                success = db.update(&d).await.is_ok();
                                if success {
                                    transitioned = Some(d);
                                }
                            }
                        } else if d.state.terminal() {
                            drop_ram = true;
                        }
                    }
                }
            }
            if transitioned.is_some() {
                longpoll.notify_deal(&deal_id);
            }
            let waiters = {
                let mut store = ram.lock().unwrap_or_else(|e| e.into_inner());
                if success || drop_ram {
                    store
                        .remove_deal(&deal_id)
                        .map(|mut e| std::mem::take(&mut e.waiters))
                        .unwrap_or_default()
                } else if let Some(e) = store.deals.get_mut(&deal_id) {
                    // KMS failures use spec backoff; a post-sig DB error retries fast (LOW-8).
                    let delay = if sign_failed {
                        let d = (2u64 << e.kms_failures.min(4)).min(30) as i64;
                        e.kms_failures = e.kms_failures.saturating_add(1);
                        d
                    } else {
                        2
                    };
                    e.next_kms_retry_at = now_s().saturating_add(delay);
                    e.signing = None;
                    std::mem::take(&mut e.waiters)
                } else {
                    Vec::new()
                }
            };
            let res = if success { Ok(cert_id) } else { Err(()) };
            for w in waiters {
                let _ = w.send(res.clone());
            }
            guard.disarm();
        });
    }

    pub async fn create_deal(&self, req: &CanonValue) -> Result<CreateOutcome, ApiError> {
        let fields = req.as_object().ok_or_else(ApiError::invalid_params)?;
        const ALLOWED: &str =
            "mechanism parties params commit_ttl_s reveal_ttl_s terms_hash external_ref";
        for f in fields {
            if !ALLOWED.split_whitespace().any(|w| w == f.key.as_str()) {
                return Err(ApiError::invalid_params());
            }
        }
        let gs = |k: &str| {
            req.get(k)
                .and_then(|v| v.as_str())
                .ok_or_else(ApiError::invalid_params)
        };
        let gi = |k: &str| {
            req.get(k)
                .and_then(|v| v.as_int())
                .and_then(|n| i64::try_from(n).ok())
                .ok_or_else(ApiError::invalid_params)
        };
        let mech = Mechanism::parse(gs("mechanism")?)?;
        let parties_raw = req
            .get("parties")
            .and_then(|v| v.as_array())
            .ok_or_else(ApiError::invalid_params)?;
        let specs = validate_parties(mech, parties_raw)?;
        let params = validate_params(
            mech,
            &specs,
            req.get("params").ok_or_else(ApiError::invalid_params)?,
        )?;
        let (commit_ttl_i, reveal_ttl_i) = (gi("commit_ttl_s")?, gi("reveal_ttl_s")?);
        if commit_ttl_i < 10
            || reveal_ttl_i < 30
            || commit_ttl_i.saturating_add(reveal_ttl_i) > 90 * 86_400
        {
            return Err(ApiError::invalid_params());
        }
        let opt_s = |k: &str, pred: &dyn Fn(&str) -> bool| -> Result<Option<String>, ApiError> {
            req.get(k)
                .map(|v| {
                    v.as_str()
                        .filter(|s| pred(s))
                        .ok_or_else(ApiError::invalid_params)
                        .map(str::to_string)
                })
                .transpose()
        };
        let terms_hash = opt_s("terms_hash", &valid_commitment)?;
        let external_ref = opt_s("external_ref", &|s| {
            (1..=128).contains(&s.len()) && is_printable(s)
        })?;
        let now = now_s();
        let creator_token = rand_token("ct")?;
        let creator_token_hash = sha256_hex(creator_token.as_bytes());
        let deal_id = rand_token("d")?;
        let mut parties = Vec::new();
        let mut outcome_parties = Vec::new();
        for (i, spec) in specs.iter().enumerate() {
            let invite_token = rand_token("it")?;
            parties.push(Party {
                index: i,
                label: spec.label.clone(),
                role: spec.role.clone(),
                invite_token_hash: sha256_hex(invite_token.as_bytes()),
                ..Default::default()
            });
            outcome_parties.push(CreateParty {
                index: i,
                label: spec.label.clone(),
                role: spec.role.clone(),
                invite_token,
            });
        }
        let deal = Deal {
            deal_id: deal_id.clone(),
            mechanism: mech,
            params,
            terms_hash,
            external_ref,
            state: State::Open,
            created_at: now,
            commit_deadline: now.saturating_add(commit_ttl_i),
            reveal_deadline: now
                .saturating_add(commit_ttl_i)
                .saturating_add(reveal_ttl_i),
            commits_closed_at: None,
            reveals_closed_at: None,
            prunable_at: None,
            creator_token_hash,
            parties,
            cert_id: None,
            cert_json: None,
        };
        let outcome = CreateOutcome {
            deal_id: deal_id.clone(),
            state: deal.state.as_str().to_string(),
            server_now: now,
            creator_token,
            commit_deadline: deal.commit_deadline,
            reveal_deadline: deal.reveal_deadline,
            parties: outcome_parties,
        };
        self.db
            .insert(&deal)
            .await
            .map_err(|_| ApiError::internal())?;
        Ok(outcome)
    }

    pub async fn get_deal(&self, deal_id: &str, auth: AuthKind) -> Result<CanonValue, ApiError> {
        let shard = self.shard(deal_id);
        let _guard = shard.lock().await;
        let mut deal = self.load_deal(deal_id).await?;
        self.tick_and_maybe_trigger(&mut deal, now_s()).await?;
        let keys = self.ram_keys(deal_id);
        Ok(deal_response(&deal, auth, now_s(), &keys))
    }

    pub async fn get_deal_wait(
        &self,
        deal_id: &str,
        auth: AuthKind,
        after_state: State,
        wait_s: u64,
    ) -> Result<CanonValue, ApiError> {
        let end = tokio::time::Instant::now() + std::time::Duration::from_secs(wait_s);
        let (mut waiter, mut step) = {
            let shard = self.shard(deal_id);
            let _guard = shard.lock().await;
            let now = now_s();
            let mut deal = self.load_deal(deal_id).await?;
            self.tick_and_maybe_trigger(&mut deal, now).await?;
            if deal.state != after_state || deal.state.terminal() {
                let keys = self.ram_keys(deal_id);
                return Ok(deal_response(&deal, auth, now_s(), &keys));
            }
            let waiter = self
                .longpoll
                .try_subscribe(deal_id)
                .ok_or_else(|| ApiError::rate_limited(1))?;
            if *waiter.shutdown.borrow() {
                let keys = self.ram_keys(deal_id);
                return Ok(deal_response(&deal, auth, now_s(), &keys));
            }
            let rem = end.saturating_duration_since(tokio::time::Instant::now());
            let step = match next_deadline_of(&deal) {
                Some(dl) => {
                    let secs = u64::try_from((dl - now + 1).max(1)).unwrap_or(1);
                    rem.min(std::time::Duration::from_secs(secs))
                }
                None => rem,
            };
            (waiter, step)
        };
        loop {
            tokio::select! {
                _ = waiter.rx.changed() => {}
                _ = waiter.shutdown.changed() => {
                    let shard = self.shard(deal_id);
                    let _guard = shard.lock().await;
                    let mut deal = self.load_deal(deal_id).await?;
                    self.tick_and_maybe_trigger(&mut deal, now_s()).await?;
                    let keys = self.ram_keys(deal_id);
                    return Ok(deal_response(&deal, auth, now_s(), &keys));
                }
                () = tokio::time::sleep(step) => {}
            }
            let shard = self.shard(deal_id);
            let _guard = shard.lock().await;
            let now = now_s();
            let mut deal = self.load_deal(deal_id).await?;
            self.tick_and_maybe_trigger(&mut deal, now).await?;
            if deal.state != after_state
                || deal.state.terminal()
                || tokio::time::Instant::now() >= end
                || *waiter.shutdown.borrow()
            {
                let keys = self.ram_keys(deal_id);
                return Ok(deal_response(&deal, auth, now_s(), &keys));
            }
            let rem = end.saturating_duration_since(tokio::time::Instant::now());
            step = match next_deadline_of(&deal) {
                Some(dl) => {
                    let secs = u64::try_from((dl - now + 1).max(1)).unwrap_or(1);
                    rem.min(std::time::Duration::from_secs(secs))
                }
                None => rem,
            };
        }
    }

    pub async fn cancel(&self, deal_id: &str, auth: AuthKind) -> Result<DealAckData, ApiError> {
        if auth != AuthKind::Creator {
            return Err(ApiError::forbidden());
        }
        let shard = self.shard(deal_id);
        let _guard = shard.lock().await;
        let now = now_s();
        let mut deal = self.load_deal(deal_id).await?;
        self.tick_and_maybe_trigger(&mut deal, now).await?;
        match deal.state {
            State::Open => {
                deal.state = State::Cancelled;
                deal.prunable_at = Some(now.saturating_add(604_800));
                self.save_deal(&deal).await?;
                self.ram_remove(deal_id);
                self.on_transition(&deal, State::Open);
                Ok(ack_of(&deal))
            }
            State::Cancelled => Ok(ack_of(&deal)),
            State::Expired => Err(ApiError::deal_expired()),
            State::Void => Err(ApiError::deal_void()),
            _ => Err(ApiError::invalid_state()),
        }
    }

    pub async fn commit(
        &self,
        deal_id: &str,
        auth: AuthKind,
        req: &CanonValue,
    ) -> Result<DealAckData, ApiError> {
        let AuthKind::Party(idx) = auth else {
            return Err(ApiError::forbidden());
        };
        let shard = self.shard(deal_id);
        let _guard = shard.lock().await;
        let now = now_s();
        let mut deal = self.load_deal(deal_id).await?;
        self.tick_and_maybe_trigger(&mut deal, now).await?;
        let party = deal
            .parties
            .iter()
            .find(|p| p.index == idx)
            .ok_or_else(ApiError::internal)?
            .clone();
        if party.did_not_bid {
            return Err(ApiError::invalid_state());
        }
        match deal.state {
            State::Open | State::Committing => {}
            State::Revealing | State::Certified => {
                let exact = req.as_object().is_some_and(|fs| fs.len() == 1);
                let c_str = exact
                    .then(|| req.get("commitment").and_then(|v| v.as_str()))
                    .flatten();
                if party.committed
                    && c_str.is_some_and(valid_commitment)
                    && party.commitment.as_deref() == c_str
                {
                    let (_, void_initiated, signing, next) = self.ram_info(deal_id);
                    if void_initiated || signing == Some(SigningKind::Void) {
                        return Err(ApiError::signer_unavailable(retry_secs(next, now)));
                    }
                    return Ok(ack_of(&deal));
                }
                return Err(ApiError::invalid_state());
            }
            State::Expired => return Err(ApiError::deal_expired()),
            State::Void => return Err(ApiError::deal_void()),
            State::Cancelled => return Err(ApiError::invalid_state()),
        }
        let fields = req.as_object().ok_or_else(ApiError::invalid_params)?;
        if !fields.iter().all(|f| f.key == "commitment") {
            return Err(ApiError::invalid_params());
        }
        let c_str = req
            .get("commitment")
            .and_then(|v| v.as_str())
            .filter(|s| valid_commitment(s))
            .ok_or_else(|| ApiError::from_engine("INVALID_COMMITMENT"))?;
        if party.committed {
            return if party.commitment.as_deref() == Some(c_str) {
                Ok(ack_of(&deal))
            } else {
                Err(ApiError::already_committed())
            };
        }
        for p in &mut deal.parties {
            if p.index == idx {
                p.committed = true;
                p.commitment = Some(c_str.to_string());
            }
        }
        let prev_state = deal.state;
        if deal.state == State::Open {
            deal.state = State::Committing;
        }
        if deal.committed_count() == deal.parties.len() {
            deal.state = State::Revealing;
            deal.commits_closed_at = Some(clamp_ts(now, Some(deal.created_at)));
        }
        self.save_deal(&deal).await?;
        self.on_transition(&deal, prev_state);
        Ok(ack_of(&deal))
    }

    pub async fn reveal(
        &self,
        deal_id: &str,
        auth: AuthKind,
        req: &CanonValue,
    ) -> Result<DealAckData, ApiError> {
        let AuthKind::Party(idx) = auth else {
            return Err(ApiError::forbidden());
        };
        let shard = self.shard(deal_id);
        let guard = shard.lock().await;
        let now = now_s();
        let mut deal = self.load_deal(deal_id).await?;
        self.tick_and_maybe_trigger(&mut deal, now).await?;
        let party = deal
            .parties
            .iter()
            .find(|p| p.index == idx)
            .ok_or_else(ApiError::internal)?
            .clone();
        if party.did_not_bid {
            return Err(ApiError::invalid_state());
        }
        // State first (spec 4.3): only REVEALING | CERTIFIED validate content.
        match deal.state {
            State::Open | State::Committing | State::Cancelled => {
                return Err(ApiError::invalid_state())
            }
            State::Expired => return Err(ApiError::deal_expired()),
            State::Void => return Err(ApiError::deal_void()),
            State::Revealing | State::Certified => {}
        }
        let (ram_len, void_initiated, signing, next) = self.ram_info(deal_id);
        let active = deal.active_count();
        if deal.state == State::Revealing
            && (void_initiated
                || signing == Some(SigningKind::Void)
                || (now > deal.reveal_deadline && ram_len < active))
        {
            return Err(ApiError::signer_unavailable(retry_secs(next, now)));
        }
        let fields = req.as_object().ok_or_else(ApiError::invalid_params)?;
        if !fields.iter().all(|f| f.key == "input" || f.key == "salt") {
            return Err(ApiError::invalid_params());
        }
        let salt_hex = req
            .get("salt")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ApiError::from_engine("INVALID_SALT"))?;
        decode_salt(salt_hex)?;
        let input = req
            .get("input")
            .ok_or_else(|| ApiError::from_engine("INVALID_INPUT"))?;
        validate_input(deal.mechanism, &deal.params, input)?;
        let computed = engine_commitment(input, salt_hex)?;
        if party.commitment.as_deref() != Some(computed.as_str()) {
            return Err(ApiError::from_engine("COMMITMENT_MISMATCH"));
        }
        if deal.state == State::Certified {
            return Ok(ack_of(&deal));
        }
        let already = self.ram_keys(deal_id).contains(&idx);
        let completes = if already {
            ram_len == active
        } else {
            ram_len + 1 == active
        };
        let is_overlap = deal.mechanism == Mechanism::OverlapV1;
        let salt_len = if deal.mechanism == Mechanism::FlipV1 {
            salt_hex.len()
        } else {
            0
        };
        let new_bytes = input.jcs_len().saturating_add(salt_len);
        let mut reservation = if !already && !completes {
            Some(
                RamReservation::try_acquire(&self.ram, is_overlap, new_bytes)
                    .ok_or_else(|| ApiError::rate_limited(5))?,
            )
        } else {
            None
        };
        for p in &mut deal.parties {
            if p.index == idx {
                p.ever_revealed = true;
            }
        }
        if completes && deal.reveals_closed_at.is_none() {
            deal.reveals_closed_at = Some(clamp_ts(
                now,
                deal.commits_closed_at.or(Some(deal.created_at)),
            ));
        }
        self.save_deal(&deal).await?;
        let mut input_jcs = Zeroizing::new(Vec::with_capacity(input.jcs_len()));
        input.write_jcs(&mut input_jcs);
        let salt =
            (deal.mechanism == Mechanism::FlipV1).then(|| Zeroizing::from(salt_hex.to_string()));
        let ram_len_after = {
            let mut store = self.ram_lock();
            if let Some(res) = reservation.as_mut() {
                res.release_from(&mut store);
            }
            store.insert_reveal(deal_id, is_overlap, idx, RamReveal { input_jcs, salt })
        };
        if ram_len_after < active {
            return Ok(ack_of(&deal));
        }
        let (tx, rx) = oneshot::channel();
        match self.try_trigger(&deal, SigningKind::Computed, Some(tx), now) {
            TriggerOutcome::Spawned | TriggerOutcome::Joined => {
                drop(guard);
                match rx.await {
                    Ok(Ok(_cid)) => match self.db.load(deal_id).await {
                        Ok(Some(d)) => Ok(ack_of(&d)),
                        _ => Err(ApiError::signer_unavailable(5)),
                    },
                    _ => {
                        let (_, _, _, next) = self.ram_info(deal_id);
                        Err(ApiError::signer_unavailable(
                            next.saturating_sub(now_s()).max(1),
                        ))
                    }
                }
            }
            TriggerOutcome::Backoff(ra) => Err(ApiError::signer_unavailable(ra)),
            _ => Err(ApiError::signer_unavailable(5)),
        }
    }

    pub async fn get_certificate(&self, cert_id: &str) -> Result<String, ApiError> {
        let ok = cert_id
            .strip_prefix("c_")
            .map(is_lower_hex_sha256)
            .unwrap_or(false);
        if !ok {
            return Err(ApiError::cert_not_found());
        }
        self.db
            .cert_by_id(cert_id)
            .await
            .map_err(|_| ApiError::internal())?
            .ok_or_else(ApiError::cert_not_found)
    }

    pub fn status(&self) -> CanonValue {
        let legacy: Vec<CanonValue> = self
            .legacy
            .iter()
            .map(|k| {
                let mut f: Vec<CanonField> = Vec::new();
                cf_s(&mut f, "pubkey", &k.pubkey);
                if let Some(v) = k.retired_at {
                    cf_i(&mut f, "retired_at", v);
                }
                CanonValue::object(f)
            })
            .collect();
        let mut f: Vec<CanonField> = Vec::new();
        cf_s(&mut f, "version", "2");
        cf_i(&mut f, "now_utc", now_s());
        cf_s(&mut f, "current_pubkey", self.signer.current_pubkey_str());
        cf(&mut f, "legacy_pubkeys", CanonValue::Array(legacy));
        CanonValue::object(f)
    }

    pub async fn sweeper_once(&self) {
        let now = now_s();
        let mut ids: BTreeSet<String> = self
            .db
            .list_due_ids(now)
            .await
            .unwrap_or_default()
            .into_iter()
            .collect();
        ids.extend(self.ram_lock().deals.keys().cloned());
        for id in &ids {
            let shard = self.shard(id);
            let _guard = shard.lock().await;
            if let Ok(Some(mut deal)) = self.db.load(id).await {
                let _ = self.tick_and_maybe_trigger(&mut deal, now_s()).await;
            }
        }
        let _ = self.db.delete_prunable(now_s()).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU32;

    fn dummy_client() -> (String, String) {
        ("203.0.113.7".to_string(), "203.0.113.0".to_string())
    }

    async fn auth_of(state: &AppState, deal_id: &str, token: &str) -> AuthKind {
        state
            .preauth_auth(deal_id, token, &dummy_client())
            .await
            .expect("auth")
            .kind
    }

    async fn make_state() -> Arc<AppState> {
        let remaining = Arc::new(AtomicU32::new(2));
        let signer = Arc::new(CertSigner::flaky(remaining));
        let db = Db::open(":memory:").expect("db");
        Arc::new(AppState::new(db, signer, Vec::new(), false))
    }

    async fn settle_signing(state: &AppState, deal_id: &str) {
        for _ in 0..200 {
            let (_, _, signing, _) = state.ram_info(deal_id);
            if signing.is_none() {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("signing never settled");
    }

    fn set_retry_zero(state: &AppState, deal_id: &str) {
        let mut store = state.ram_lock();
        if let Some(e) = store.deals.get_mut(deal_id) {
            e.next_kms_retry_at = 0;
        }
    }

    #[tokio::test]
    async fn kms_multi_tick_recovery() {
        let state = make_state().await;
        let req = parse(
            br#"{"mechanism":"flip.v1","parties":[{"label":"alice"},{"label":"bob"}],"params":{},"commit_ttl_s":600,"reveal_ttl_s":600}"#,
        )
        .expect("req");
        let out = state.create_deal(&req).await.expect("create");
        let deal_id = out.deal_id.clone();
        let salt = "aa".repeat(32);
        let nonces = ["11".repeat(32), "22".repeat(32)];
        let mut invites = Vec::new();
        for (i, p) in out.parties.iter().enumerate() {
            let input = parse(format!(r#"{{"nonce":"{}"}}"#, nonces[i]).as_bytes()).expect("input");
            let c = engine_commitment(&input, &salt).expect("commitment");
            invites.push(p.invite_token.clone());
            let cb = parse(format!(r#"{{"commitment":"{c}"}}"#).as_bytes()).expect("cb");
            state
                .commit(
                    &deal_id,
                    auth_of(&state, &deal_id, &p.invite_token).await,
                    &cb,
                )
                .await
                .expect("commit");
        }
        let r0 =
            parse(format!(r#"{{"input":{{"nonce":"{}"}},"salt":"{salt}"}}"#, nonces[0]).as_bytes())
                .expect("r0");
        state
            .reveal(&deal_id, auth_of(&state, &deal_id, &invites[0]).await, &r0)
            .await
            .expect("reveal0");
        let r1 =
            parse(format!(r#"{{"input":{{"nonce":"{}"}},"salt":"{salt}"}}"#, nonces[1]).as_bytes())
                .expect("r1");
        let err = state
            .reveal(&deal_id, auth_of(&state, &deal_id, &invites[1]).await, &r1)
            .await
            .expect_err("first signing must fail");
        assert_eq!(err.status, 503);
        assert_eq!(err.code, "SIGNER_UNAVAILABLE");
        settle_signing(&state, &deal_id).await;
        // ever_revealed persisted before signing even though signing failed.
        let d = state.db.load(&deal_id).await.expect("db").expect("loaded");
        assert!(d.parties.iter().all(|p| p.ever_revealed));
        assert_eq!(d.state, State::Revealing);

        // Backoff check before window expires must fail 503 with Retry-After without invoking signer.
        let backoff_err = state
            .reveal(&deal_id, auth_of(&state, &deal_id, &invites[1]).await, &r1)
            .await
            .expect_err("must still be in KMS backoff");
        assert_eq!(backoff_err.status, 503);
        assert!(backoff_err.retry_after.unwrap_or(0) >= 1);

        // Tick 2: retry fires and fails again.
        set_retry_zero(&state, &deal_id);
        state
            .get_deal(
                &deal_id,
                auth_of(&state, &deal_id, &out.creator_token).await,
            )
            .await
            .expect("get2");
        settle_signing(&state, &deal_id).await;
        let d = state.db.load(&deal_id).await.expect("db").expect("loaded");
        assert_eq!(d.state, State::Revealing);

        // Tick 3: retry succeeds.
        set_retry_zero(&state, &deal_id);
        state
            .get_deal(
                &deal_id,
                auth_of(&state, &deal_id, &out.creator_token).await,
            )
            .await
            .expect("get3");
        settle_signing(&state, &deal_id).await;
        let mut certified = None;
        for _ in 0..100 {
            if let Ok(Some(dd)) = state.db.load(&deal_id).await {
                if dd.state == State::Certified {
                    certified = Some(dd);
                    break;
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let d = certified.expect("certified after tick3");
        let cert_id = d.cert_id.clone().expect("cert_id");
        let cert_json = d.cert_json.clone().expect("cert_json");
        let cert = parse(cert_json.as_bytes()).expect("cert parses");
        assert!(engine::cert::verify_cert(&cert, state.signer.pubkey()));
        let resp = state
            .get_deal(
                &deal_id,
                auth_of(&state, &deal_id, &out.creator_token).await,
            )
            .await
            .expect("get certified");
        assert_eq!(
            resp.get("cert_id").and_then(|v| v.as_str()),
            Some(cert_id.as_str())
        );
        assert_eq!(
            resp.get("state").and_then(|v| v.as_str()),
            Some("CERTIFIED")
        );
        let served = state.get_certificate(&cert_id).await.expect("cert served");
        assert_eq!(served, cert_json);
    }

    #[tokio::test]
    async fn signing_guard_drop_drains_waiters() {
        let state = make_state().await;
        let deal_id = format!("d_{}", "00".repeat(32));
        let (tx, rx) = oneshot::channel::<Result<String, ()>>();
        {
            let mut store = state.ram_lock();
            let e = store.deals.entry(deal_id.clone()).or_default();
            e.signing = Some(SigningKind::Computed);
            e.waiters.push(tx);
        }
        let guard = SigningGuard::new(state.ram.clone(), deal_id.clone());
        drop(guard);
        let (_, _, signing, _) = state.ram_info(&deal_id);
        assert_eq!(signing, None);
        let got = rx.await;
        assert!(got.is_err());
    }

    async fn make_dev_state() -> Arc<AppState> {
        let signer = Arc::new(CertSigner::dev([9u8; 32]));
        Arc::new(AppState::new(
            Db::open(":memory:").expect("db"),
            signer,
            Vec::new(),
            false,
        ))
    }

    async fn backdate_reveal_deadline(state: &AppState, deal_id: &str) {
        let mut d = state.db.load(deal_id).await.expect("db").expect("load");
        d.reveal_deadline = now_s() - 1;
        state.db.update(&d).await.expect("update");
    }

    async fn wait_for_state(state: &AppState, deal_id: &str, want: State) -> Deal {
        for _ in 0..200 {
            if let Ok(Some(d)) = state.db.load(deal_id).await {
                if d.state == want {
                    return d;
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("never reached {want:?}");
    }

    #[tokio::test]
    async fn void_on_flaker_after_deadline() {
        let state = make_dev_state().await;
        let req = parse(br#"{"mechanism":"auction.v1","parties":[{"label":"a"},{"label":"b"}],"params":{"direction":"reverse","unit":"USD"},"commit_ttl_s":600,"reveal_ttl_s":600}"#).expect("req");
        let out = state.create_deal(&req).await.expect("create");
        let deal_id = out.deal_id.clone();
        let salt = "aa".repeat(32);
        for (i, p) in out.parties.iter().enumerate() {
            let bid = 100 + i as i64;
            let input = parse(format!(r#"{{"bid":{bid}}}"#).as_bytes()).expect("input");
            let c = engine_commitment(&input, &salt).expect("c");
            let cb = parse(format!(r#"{{"commitment":"{c}"}}"#).as_bytes()).expect("cb");
            state
                .commit(
                    &deal_id,
                    auth_of(&state, &deal_id, &p.invite_token).await,
                    &cb,
                )
                .await
                .expect("commit");
        }
        let r0 =
            parse(format!(r#"{{"input":{{"bid":100}},"salt":"{salt}"}}"#).as_bytes()).expect("r0");
        state
            .reveal(
                &deal_id,
                auth_of(&state, &deal_id, &out.parties[0].invite_token).await,
                &r0,
            )
            .await
            .expect("reveal0");
        backdate_reveal_deadline(&state, &deal_id).await;
        state
            .get_deal(
                &deal_id,
                auth_of(&state, &deal_id, &out.creator_token).await,
            )
            .await
            .expect("get triggers void");
        let d = wait_for_state(&state, &deal_id, State::Void).await;
        let cert = parse(d.cert_json.expect("cert").as_bytes()).expect("parse cert");
        assert_eq!(cert.get("outcome").and_then(|v| v.as_str()), Some("VOID"));
        let flakers = cert
            .get("void_flakers")
            .and_then(|v| v.as_array())
            .expect("flakers");
        assert_eq!(flakers.len(), 1);
        assert_eq!(flakers[0].get("index").and_then(|v| v.as_int()), Some(1));
        assert!(engine::cert::verify_cert(&cert, state.signer.pubkey()));
    }

    #[tokio::test]
    async fn expired_no_blame_when_ram_wiped_after_all_reveals() {
        let state = make_dev_state().await;
        let req = parse(br#"{"mechanism":"auction.v1","parties":[{"label":"a"},{"label":"b"}],"params":{"direction":"reverse","unit":"USD"},"commit_ttl_s":600,"reveal_ttl_s":600}"#).expect("req");
        let out = state.create_deal(&req).await.expect("create");
        let deal_id = out.deal_id.clone();
        let salt = "aa".repeat(32);
        // Persist ever_revealed for both parties directly, as a crash after
        // the pre-signing persist would leave it, with RAM wiped.
        let mut d = state.db.load(&deal_id).await.expect("db").expect("load");
        d.state = State::Revealing;
        d.commits_closed_at = Some(now_s());
        for (i, p) in d.parties.iter_mut().enumerate() {
            let input = parse(format!(r#"{{"bid":{}}}"#, 100 + i).as_bytes()).expect("input");
            p.commitment = Some(engine_commitment(&input, &salt).expect("c"));
            p.committed = true;
            p.ever_revealed = true;
        }
        d.reveals_closed_at = Some(now_s());
        d.reveal_deadline = now_s() - 1;
        state.db.update(&d).await.expect("seed");
        let resp = state
            .get_deal(
                &deal_id,
                auth_of(&state, &deal_id, &out.creator_token).await,
            )
            .await
            .expect("get");
        assert_eq!(resp.get("state").and_then(|v| v.as_str()), Some("EXPIRED"));
        let d = state.db.load(&deal_id).await.expect("db").expect("load");
        assert_eq!(d.state, State::Expired);
        assert!(d.prunable_at.is_some());
        assert!(d.cert_id.is_none());
    }

    #[tokio::test]
    async fn committing_to_revealing_to_void_cascade_and_partial_quorum() {
        let state = make_dev_state().await;
        let req = parse(br#"{"mechanism":"auction.v1","parties":[{"label":"a"},{"label":"b"},{"label":"c"}],"params":{"direction":"reverse","unit":"USD","min_commits":2},"commit_ttl_s":600,"reveal_ttl_s":600}"#).expect("req");
        let out = state.create_deal(&req).await.expect("create");
        let deal_id = out.deal_id.clone();
        let salt = "aa".repeat(32);
        for idx in [1usize, 2usize] {
            let input = parse(br#"{"bid":100}"#).expect("in");
            let c = engine_commitment(&input, &salt).expect("c");
            let cb = parse(format!(r#"{{"commitment":"{c}"}}"#).as_bytes()).expect("cb");
            state
                .commit(
                    &deal_id,
                    auth_of(&state, &deal_id, &out.parties[idx].invite_token).await,
                    &cb,
                )
                .await
                .expect("commit");
        }
        let mut d = state.db.load(&deal_id).await.expect("db").expect("load");
        d.commit_deadline = now_s() - 10;
        d.reveal_deadline = now_s() - 5;
        state.db.update(&d).await.expect("backdate");
        let cb = parse(
            format!(
                r#"{{"commitment":"{}"}}"#,
                engine_commitment(&parse(br#"{"bid":100}"#).expect("i"), &salt).expect("c")
            )
            .as_bytes(),
        )
        .expect("cb");
        let e = state
            .commit(
                &deal_id,
                auth_of(&state, &deal_id, &out.parties[1].invite_token).await,
                &cb,
            )
            .await
            .expect_err("must cascade to void");
        assert_eq!(e.status, 503);
        let d_void = wait_for_state(&state, &deal_id, State::Void).await;
        assert!(d_void.parties[0].did_not_bid);
        let cert = parse(
            d_void
                .cert_json
                .as_deref()
                .expect("void cert json")
                .as_bytes(),
        )
        .expect("cert");
        let flakers: Vec<i128> = cert
            .get("void_flakers")
            .and_then(|v| v.as_array())
            .expect("flakers")
            .iter()
            .filter_map(|f| f.get("index").and_then(|v| v.as_int()))
            .collect();
        assert_eq!(flakers, vec![1, 2]);
    }

    #[tokio::test]
    async fn sweeper_once_handles_due_and_prunable_deals() {
        let state = make_dev_state().await;
        let req = parse(br#"{"mechanism":"auction.v1","parties":[{"label":"a"},{"label":"b"}],"params":{"direction":"reverse","unit":"USD"},"commit_ttl_s":600,"reveal_ttl_s":600}"#).expect("req");
        let out = state.create_deal(&req).await.expect("create");
        let mut d = state
            .db
            .load(&out.deal_id)
            .await
            .expect("db")
            .expect("load");
        d.commit_deadline = now_s() - 5;
        state.db.update(&d).await.expect("backdate");
        state.sweeper_once().await;
        let expired = state
            .db
            .load(&out.deal_id)
            .await
            .expect("db")
            .expect("load");
        assert_eq!(expired.state, State::Expired);
        let mut gone = expired;
        gone.prunable_at = Some(now_s() - 1);
        state.db.update(&gone).await.expect("prune ts");
        state.sweeper_once().await;
        assert!(state.db.load(&out.deal_id).await.expect("db").is_none());
    }

    #[tokio::test]
    async fn partial_quorum_certified_with_terms_and_ref() {
        let state = make_dev_state().await;
        let terms = format!("sha256:{}", "33".repeat(32));
        let req_json = format!(
            r#"{{"mechanism":"auction.v1","parties":[{{"label":"a"}},{{"label":"b"}},{{"label":"c"}}],"params":{{"direction":"reverse","unit":"USD","min_commits":2}},"commit_ttl_s":600,"reveal_ttl_s":600,"terms_hash":"{terms}","external_ref":"rfq-99"}}"#
        );
        let out = state
            .create_deal(&parse(req_json.as_bytes()).expect("req"))
            .await
            .expect("create");
        let deal_id = out.deal_id.clone();
        let salt = "aa".repeat(32);
        for idx in [1usize, 2usize] {
            let input = parse(format!(r#"{{"bid":{}}}"#, 100 + idx).as_bytes()).expect("in");
            let c = engine_commitment(&input, &salt).expect("c");
            state
                .commit(
                    &deal_id,
                    auth_of(&state, &deal_id, &out.parties[idx].invite_token).await,
                    &parse(format!(r#"{{"commitment":"{c}"}}"#).as_bytes()).expect("cb"),
                )
                .await
                .expect("commit");
        }
        let mut d = state.db.load(&deal_id).await.expect("db").expect("load");
        d.commit_deadline = now_s() - 1;
        state.db.update(&d).await.expect("backdate");
        // Excluded party 0 cannot commit or reveal after partial quorum lock.
        let e = state
            .commit(
                &deal_id,
                auth_of(&state, &deal_id, &out.parties[0].invite_token).await,
                &parse(format!(r#"{{"commitment":"sha256:{}"}}"#, "11".repeat(32)).as_bytes())
                    .expect("cb"),
            )
            .await
            .expect_err("dnb commit rejected");
        assert_eq!(e.code, "INVALID_STATE");
        for idx in [1usize, 2usize] {
            let rb =
                parse(format!(r#"{{"input":{{"bid":{}}},"salt":"{salt}"}}"#, 100 + idx).as_bytes())
                    .expect("rb");
            let _ = state
                .reveal(
                    &deal_id,
                    auth_of(&state, &deal_id, &out.parties[idx].invite_token).await,
                    &rb,
                )
                .await
                .expect("reveal");
        }
        let d_cert = wait_for_state(&state, &deal_id, State::Certified).await;
        assert!(d_cert.parties[0].did_not_bid);
        let cert = parse(d_cert.cert_json.as_deref().expect("cert json").as_bytes()).expect("cert");
        assert!(engine::cert::verify_cert(&cert, state.signer.pubkey()));
        assert_eq!(
            cert.get("terms_hash").and_then(|v| v.as_str()),
            Some(terms.as_str())
        );
        assert_eq!(
            cert.get("external_ref").and_then(|v| v.as_str()),
            Some("rfq-99")
        );
        let parties = cert
            .get("parties")
            .and_then(|v| v.as_array())
            .expect("parties");
        assert_eq!(
            parties[0].get("did_not_bid").and_then(|v| v.as_bool()),
            Some(true)
        );
        assert!(parties[0].get("commitment").is_none());
        // did_not_bid reveal is rejected; bad salt/mismatch on CERTIFIED reveal is also rejected.
        let bad_r =
            parse(format!(r#"{{"input":{{"bid":101}},"salt":"{salt}"}}"#).as_bytes()).expect("rb");
        let e_dnb = state
            .reveal(
                &deal_id,
                auth_of(&state, &deal_id, &out.parties[0].invite_token).await,
                &bad_r,
            )
            .await
            .expect_err("dnb");
        assert_eq!(e_dnb.code, "INVALID_STATE");
        let e_bad = state
            .reveal(
                &deal_id,
                auth_of(&state, &deal_id, &out.parties[1].invite_token).await,
                &parse(br#"{"input":{"bid":101},"salt":"zz"}"#).expect("b"),
            )
            .await
            .expect_err("salt");
        assert_eq!(e_bad.code, "INVALID_SALT");
    }

    #[tokio::test]
    async fn committing_expired_legacy_status_and_joined_waiter() {
        let db = Db::open(":memory:").expect("db");
        let legacy = vec![LegacyKey {
            pubkey: format!(
                "mldsa65:{}",
                engine::canon::hex_encode(&engine::cert::pubkey_from_seed(&[1u8; 32]))
            ),
            retired_at: Some(1700000000),
        }];
        let state = AppState::new(db, Arc::new(CertSigner::dev([0u8; 32])), legacy, true);
        let st = state.status();
        let legs = st
            .get("legacy_pubkeys")
            .and_then(|v| v.as_array())
            .expect("leg");
        assert_eq!(legs.len(), 1);

        // COMMITTING -> EXPIRED when committed < min_commits and commit_deadline passed.
        let req = parse(br#"{"mechanism":"auction.v1","parties":[{"label":"a"},{"label":"b"},{"label":"c"}],"params":{"direction":"reverse","unit":"USD","min_commits":2},"commit_ttl_s":600,"reveal_ttl_s":600}"#).expect("req");
        let out = state.create_deal(&req).await.expect("create");
        let c =
            engine_commitment(&parse(br#"{"bid":10}"#).expect("b"), &"aa".repeat(32)).expect("c");
        state
            .commit(
                &out.deal_id,
                auth_of(&state, &out.deal_id, &out.parties[0].invite_token).await,
                &parse(format!(r#"{{"commitment":"{c}"}}"#).as_bytes()).expect("cb"),
            )
            .await
            .expect("c0");
        let mut d = state.db.load(&out.deal_id).await.expect("db").expect("d");
        d.commit_deadline = now_s() - 1;
        state.db.update(&d).await.expect("upd");
        let resp = state
            .get_deal(
                &out.deal_id,
                auth_of(&state, &out.deal_id, &out.creator_token).await,
            )
            .await
            .expect("get");
        assert_eq!(resp.get("state").and_then(|v| v.as_str()), Some("EXPIRED"));

        // Joined waiter on in-flight SigningKind::Computed resolves cleanly.
        let out2 = state.create_deal(&req).await.expect("c2");
        let d2 = state.db.load(&out2.deal_id).await.expect("db").expect("d2");
        {
            let mut store = state.ram_lock();
            store.deals.insert(
                out2.deal_id.clone(),
                ActiveDealRam {
                    signing: Some(SigningKind::Computed),
                    ..Default::default()
                },
            );
        }
        let (tx, rx) = tokio::sync::oneshot::channel();
        assert!(matches!(
            state.try_trigger(&d2, SigningKind::Computed, Some(tx), now_s()),
            TriggerOutcome::Joined
        ));
        state.ram_remove(&out2.deal_id);
        assert!(rx.await.is_err());

        // Calling get_deal_wait after trigger_shutdown returns immediately without sleeping wait_s.
        let out3 = state.create_deal(&req).await.expect("c3");
        let creator_auth = auth_of(&state, &out3.deal_id, &out3.creator_token).await;
        state.longpoll.trigger_shutdown();
        let t0 = std::time::Instant::now();
        let waited = state
            .get_deal_wait(&out3.deal_id, creator_auth, State::Open, 25)
            .await
            .expect("shutdown wait");
        assert_eq!(waited.get("state").and_then(|v| v.as_str()), Some("OPEN"));
        assert!(t0.elapsed() < std::time::Duration::from_secs(2));
    }

    #[tokio::test]
    async fn ram_store_bounds_floor_bypass_and_cleanup() {
        // 1. Unit accounting: shrink-on-overwrite, clear_reveals, remove_deal.
        let mut store = RamStore::default();
        store.insert_reveal(
            "d_a",
            true,
            0,
            RamReveal {
                input_jcs: Zeroizing::new(vec![b'x'; 100]),
                salt: None,
            },
        );
        assert_eq!(store.total_bytes, 100);
        assert_eq!(store.overlap_bytes, 100);
        store.insert_reveal(
            "d_a",
            true,
            0,
            RamReveal {
                input_jcs: Zeroizing::new(vec![b'y'; 40]),
                salt: None,
            },
        );
        assert_eq!(store.total_bytes, 40);
        assert_eq!(store.overlap_bytes, 40);
        store.clear_reveals("d_a");
        assert_eq!(store.total_bytes, 0);
        assert_eq!(store.overlap_bytes, 0);
        store.insert_reveal(
            "d_b",
            false,
            0,
            RamReveal {
                input_jcs: Zeroizing::new(vec![b'z'; 25]),
                salt: Some(Zeroizing::new("a".repeat(32))),
            },
        );
        assert_eq!(store.total_bytes, 57);
        assert_eq!(store.overlap_bytes, 0);
        assert!(store.remove_deal("d_b").is_some());
        assert_eq!(store.total_bytes, 0);

        // 2. Overlap 24 MiB cap rejects non-completing overlap reveal (without
        // mutating ever_revealed), preserves 8 MiB floor for auction.v1, and
        // allows completing overlap reveal to certify and free RAM.
        let state = make_dev_state().await;
        let o_req = parse(br#"{"mechanism":"overlap.v1","parties":[{"label":"a"},{"label":"b"}],"params":{"mode":"count","max_items":10},"commit_ttl_s":600,"reveal_ttl_s":600}"#).expect("oreq");
        let o_out = state.create_deal(&o_req).await.expect("oc");
        let a_req = parse(br#"{"mechanism":"auction.v1","parties":[{"label":"a"},{"label":"b"}],"params":{"direction":"reverse","unit":"USD"},"commit_ttl_s":600,"reveal_ttl_s":600}"#).expect("areq");
        let a_out = state.create_deal(&a_req).await.expect("ac");
        let salt = "aa".repeat(32);
        let t1 = format!("{:064x}", 1);
        let t2 = format!("{:064x}", 2);
        let o_in = parse(format!(r#"{{"tags":["{t1}","{t2}"]}}"#).as_bytes()).expect("oi");
        let o_cm = engine_commitment(&o_in, &salt).expect("ocm");
        for p in &o_out.parties {
            state
                .commit(
                    &o_out.deal_id,
                    auth_of(&state, &o_out.deal_id, &p.invite_token).await,
                    &parse(format!(r#"{{"commitment":"{o_cm}"}}"#).as_bytes()).expect("cb"),
                )
                .await
                .expect("commit o");
        }
        let a_in = parse(br#"{"bid":100}"#).expect("ai");
        let a_cm = engine_commitment(&a_in, &salt).expect("acm");
        for p in &a_out.parties {
            state
                .commit(
                    &a_out.deal_id,
                    auth_of(&state, &a_out.deal_id, &p.invite_token).await,
                    &parse(format!(r#"{{"commitment":"{a_cm}"}}"#).as_bytes()).expect("cb"),
                )
                .await
                .expect("commit a");
        }
        // Fill overlap RAM near the 24 MiB ceiling with a dummy entry.
        {
            let mut s = state.ram_lock();
            s.insert_reveal(
                "d_dummy",
                true,
                0,
                RamReveal {
                    input_jcs: Zeroizing::new(vec![b'a'; MAX_OVERLAP_RAM_BYTES - 10]),
                    salt: None,
                },
            );
        }
        let o_rev =
            parse(format!(r#"{{"input":{{"tags":["{t1}","{t2}"]}},"salt":"{salt}"}}"#).as_bytes())
                .expect("or");
        let err = state
            .reveal(
                &o_out.deal_id,
                auth_of(&state, &o_out.deal_id, &o_out.parties[0].invite_token).await,
                &o_rev,
            )
            .await
            .expect_err("must hit 24 MiB overlap RAM cap");
        assert_eq!(err.status, 429);
        assert_eq!(err.code, "RATE_LIMITED");
        // ever_revealed must remain false on admission rejection.
        let od = state
            .db
            .load(&o_out.deal_id)
            .await
            .expect("db")
            .expect("od");
        assert!(!od.parties[0].ever_revealed);

        // auction.v1 still admits inside the 8 MiB floor and completes cleanly.
        let a_rev =
            parse(format!(r#"{{"input":{{"bid":100}},"salt":"{salt}"}}"#).as_bytes()).expect("ar");
        state
            .reveal(
                &a_out.deal_id,
                auth_of(&state, &a_out.deal_id, &a_out.parties[0].invite_token).await,
                &a_rev,
            )
            .await
            .expect("auction fits in 8 MiB floor");
        let ack_a = state
            .reveal(
                &a_out.deal_id,
                auth_of(&state, &a_out.deal_id, &a_out.parties[1].invite_token).await,
                &a_rev,
            )
            .await
            .expect("auction completes");
        assert_eq!(ack_a.state, "CERTIFIED");

        // Free overlap dummy, reveal party 0, re-fill to 24 MiB, verify completing reveal bypasses cap!
        state.ram_remove("d_dummy");
        state
            .reveal(
                &o_out.deal_id,
                auth_of(&state, &o_out.deal_id, &o_out.parties[0].invite_token).await,
                &o_rev,
            )
            .await
            .expect("overlap p0");
        {
            let mut s = state.ram_lock();
            s.insert_reveal(
                "d_dummy2",
                true,
                0,
                RamReveal {
                    input_jcs: Zeroizing::new(vec![b'b'; MAX_OVERLAP_RAM_BYTES]),
                    salt: None,
                },
            );
        }
        let ack_o = state
            .reveal(
                &o_out.deal_id,
                auth_of(&state, &o_out.deal_id, &o_out.parties[1].invite_token).await,
                &o_rev,
            )
            .await
            .expect("completing overlap reveal bypasses cap");
        assert_eq!(ack_o.state, "CERTIFIED");
        assert_eq!(state.ram_lock().total_bytes, MAX_OVERLAP_RAM_BYTES);
        state.ram_remove("d_dummy2");
        assert_eq!(state.ram_lock().total_bytes, 0);
        assert_eq!(state.ram_lock().overlap_bytes, 0);

        // 3. Global 32 MiB MAX_ACTIVE_RAM_BYTES rejects non-completing auction.v1
        // reveal (ever_revealed stays false) while completing auction.v1 succeeds,
        // and RamReservation blocks concurrent cross-shard overshoot & releases on Drop.
        let a2_out = state.create_deal(&a_req).await.expect("ac2");
        for p in &a2_out.parties {
            state
                .commit(
                    &a2_out.deal_id,
                    auth_of(&state, &a2_out.deal_id, &p.invite_token).await,
                    &parse(format!(r#"{{"commitment":"{a_cm}"}}"#).as_bytes()).expect("cb"),
                )
                .await
                .expect("commit a2");
        }
        {
            let mut s = state.ram_lock();
            s.insert_reveal(
                "d_global_fill",
                false,
                0,
                RamReveal {
                    input_jcs: Zeroizing::new(vec![b'g'; MAX_ACTIVE_RAM_BYTES - 5]),
                    salt: None,
                },
            );
        }
        let g_err = state
            .reveal(
                &a2_out.deal_id,
                auth_of(&state, &a2_out.deal_id, &a2_out.parties[0].invite_token).await,
                &a_rev,
            )
            .await
            .expect_err("32 MiB global ceiling blocks non-completing auction reveal");
        assert_eq!(g_err.status, 429);
        assert!(
            !state
                .db
                .load(&a2_out.deal_id)
                .await
                .expect("db")
                .expect("d")
                .parties[0]
                .ever_revealed
        );
        state.ram_remove("d_global_fill");
        state
            .reveal(
                &a2_out.deal_id,
                auth_of(&state, &a2_out.deal_id, &a2_out.parties[0].invite_token).await,
                &a_rev,
            )
            .await
            .expect("a2 p0");
        {
            let mut s = state.ram_lock();
            s.insert_reveal(
                "d_global_fill2",
                false,
                0,
                RamReveal {
                    input_jcs: Zeroizing::new(vec![b'g'; MAX_ACTIVE_RAM_BYTES]),
                    salt: None,
                },
            );
        }
        let ack_a2 = state
            .reveal(
                &a2_out.deal_id,
                auth_of(&state, &a2_out.deal_id, &a2_out.parties[1].invite_token).await,
                &a_rev,
            )
            .await
            .expect("completing auction reveal bypasses global cap");
        assert_eq!(ack_a2.state, "CERTIFIED");
        state.ram_remove("d_global_fill2");

        // Reservation blocks concurrent second admission and releases on drop.
        {
            let res = RamReservation::try_acquire(&state.ram, true, MAX_OVERLAP_RAM_BYTES - 5)
                .expect("first reservation");
            assert!(RamReservation::try_acquire(&state.ram, true, 10).is_none());
            drop(res);
            assert_eq!(state.ram_lock().reserved_total, 0);
            assert_eq!(state.ram_lock().reserved_overlap, 0);
        }
    }
}
