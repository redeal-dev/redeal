//! Mechanisms: auction.v1, settle.v1, flip.v1, overlap.v1 (spec section 5).

use crate::canon::{
    decode_hex_lower_zeroizing, hex_encode, is_lower_hex_sha256, CanonError, CanonField, CanonValue,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub const MAX_BID: i128 = (1i128 << 62) - 1;
pub const MAX_OVERLAP_ITEMS: usize = 1_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EngineError {
    InvalidJson,
    NonIntegerNumber,
    InvalidParams,
    DuplicateLabel,
    RoleNotAllowed,
    InvalidCommitment,
    InvalidSalt,
    InvalidInput,
    CommitmentMismatch,
}

impl EngineError {
    pub fn code(self) -> &'static str {
        match self {
            EngineError::InvalidJson => "INVALID_JSON",
            EngineError::NonIntegerNumber => "NON_INTEGER_NUMBER",
            EngineError::InvalidParams => "INVALID_PARAMS",
            EngineError::DuplicateLabel => "DUPLICATE_LABEL",
            EngineError::RoleNotAllowed => "ROLE_NOT_ALLOWED",
            EngineError::InvalidCommitment => "INVALID_COMMITMENT",
            EngineError::InvalidSalt => "INVALID_SALT",
            EngineError::InvalidInput => "INVALID_INPUT",
            EngineError::CommitmentMismatch => "COMMITMENT_MISMATCH",
        }
    }
}

impl From<CanonError> for EngineError {
    fn from(e: CanonError) -> EngineError {
        match e {
            CanonError::InvalidJson => EngineError::InvalidJson,
            CanonError::NonIntegerNumber => EngineError::NonIntegerNumber,
        }
    }
}

pub type EResult<T> = Result<T, EngineError>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mechanism {
    AuctionV1,
    SettleV1,
    FlipV1,
    OverlapV1,
}

impl Mechanism {
    pub fn parse(name: &str) -> EResult<Mechanism> {
        match name {
            "auction.v1" => Ok(Mechanism::AuctionV1),
            "settle.v1" => Ok(Mechanism::SettleV1),
            "flip.v1" => Ok(Mechanism::FlipV1),
            "overlap.v1" => Ok(Mechanism::OverlapV1),
            _ => Err(EngineError::InvalidParams),
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Mechanism::AuctionV1 => "auction.v1",
            Mechanism::SettleV1 => "settle.v1",
            Mechanism::FlipV1 => "flip.v1",
            Mechanism::OverlapV1 => "overlap.v1",
        }
    }
}

/// Party facts needed for validation/computation.
#[derive(Clone, Debug)]
pub struct PartySpec {
    pub label: String,
    pub role: Option<String>,
}

fn is_bidi_or_format(c: char) -> bool {
    let u = c as u32;
    u == 0x061C
        || (0x200B..=0x200F).contains(&u)
        || (0x202A..=0x202E).contains(&u)
        || (0x2066..=0x2069).contains(&u)
        || u == 0xFEFF
}

/// Spec 5.1 printable predicate (excl. count/trim rules).
pub fn is_printable(s: &str) -> bool {
    if s.is_empty() || s.trim().is_empty() {
        return false;
    }
    s.chars().all(|c| !c.is_control() && !is_bidi_or_format(c))
}

pub fn valid_unit(s: &str) -> bool {
    !s.is_empty() && s.len() <= 32 && s.bytes().all(|b| (0x21..=0x7E).contains(&b))
}

fn valid_label(s: &str) -> bool {
    s.len() <= 64 && s.trim() == s && is_printable(s)
}

fn valid_deal_id(deal_id: &str) -> bool {
    deal_id.strip_prefix("d_").is_some_and(is_lower_hex_sha256)
}

fn valid_bound(v: &CanonValue) -> EResult<i128> {
    match v.as_int() {
        Some(n) if (0..=MAX_BID).contains(&n) => Ok(n),
        _ => Err(EngineError::InvalidInput),
    }
}

fn obj_only<'a>(
    v: &'a CanonValue,
    allowed: &[&str],
    err: EngineError,
) -> EResult<&'a [CanonField]> {
    let fields = v.as_object().ok_or(err)?;
    if fields.len() > allowed.len() {
        return Err(err);
    }
    for (i, f) in fields.iter().enumerate() {
        if !allowed.contains(&f.key.as_str())
            || fields
                .get(..i)
                .is_some_and(|prev| prev.iter().any(|p| p.key == f.key))
        {
            return Err(err);
        }
    }
    Ok(fields)
}

fn check_item(params: &CanonValue) -> EResult<Option<&str>> {
    let Some(item) = params.get("item") else {
        return Ok(None);
    };
    let s = item.as_str().ok_or(EngineError::InvalidParams)?;
    if s.len() > 256 || !is_printable(s) {
        return Err(EngineError::InvalidParams);
    }
    Ok(Some(s))
}

fn check_unit(params: &CanonValue) -> EResult<&str> {
    params
        .get("unit")
        .and_then(|v| v.as_str())
        .filter(|s| valid_unit(s))
        .ok_or(EngineError::InvalidParams)
}

struct AuctionParams<'a> {
    direction: &'a str,
    unit: &'a str,
    item: Option<&'a str>,
    min_commits: i128,
    bound: Option<i128>,
}

fn check_auction_params(params: &CanonValue, max_parties: usize) -> EResult<AuctionParams<'_>> {
    obj_only(
        params,
        &["direction", "unit", "bound", "min_commits", "item"],
        EngineError::InvalidParams,
    )?;
    let direction = params
        .get("direction")
        .and_then(|v| v.as_str())
        .filter(|s| *s == "reverse" || *s == "forward")
        .ok_or(EngineError::InvalidParams)?;
    let unit = check_unit(params)?;
    let item = check_item(params)?;
    let n = max_parties as i128;
    let min_commits = match params.get("min_commits") {
        Some(v) => v
            .as_int()
            .filter(|m| (2..=n).contains(m))
            .ok_or(EngineError::InvalidParams)?,
        None => 2,
    };
    let bound = match params.get("bound") {
        Some(v) => v
            .as_int()
            .filter(|b| (0..=MAX_BID).contains(b))
            .map(Some)
            .ok_or(EngineError::InvalidParams)?,
        None => None,
    };
    Ok(AuctionParams {
        direction,
        unit,
        item,
        min_commits,
        bound,
    })
}

fn check_settle_params(params: &CanonValue) -> EResult<(&str, Option<&str>)> {
    obj_only(params, &["unit", "item"], EngineError::InvalidParams)?;
    let unit = check_unit(params)?;
    let item = check_item(params)?;
    Ok((unit, item))
}

fn check_overlap_params(params: &CanonValue) -> EResult<(&str, usize, Option<&str>)> {
    obj_only(
        params,
        &["mode", "max_items", "item"],
        EngineError::InvalidParams,
    )?;
    let mode = params
        .get("mode")
        .and_then(|v| v.as_str())
        .filter(|s| matches!(*s, "exists" | "count" | "tags"))
        .ok_or(EngineError::InvalidParams)?;
    let max_items = params
        .get("max_items")
        .and_then(|v| v.as_int())
        .and_then(|m| usize::try_from(m).ok())
        .filter(|&m| (1..=MAX_OVERLAP_ITEMS).contains(&m))
        .ok_or(EngineError::InvalidParams)?;
    let item = check_item(params)?;
    Ok((mode, max_items, item))
}

fn check_candidates(arr: &[CanonValue]) -> EResult<Vec<&str>> {
    if !(2..=128).contains(&arr.len()) {
        return Err(EngineError::InvalidParams);
    }
    let mut out = Vec::with_capacity(arr.len());
    for c in arr {
        let s = c
            .as_str()
            .filter(|s| (1..=64).contains(&s.len()) && is_printable(s))
            .ok_or(EngineError::InvalidParams)?;
        if out.contains(&s) {
            return Err(EngineError::InvalidParams);
        }
        out.push(s);
    }
    Ok(out)
}

fn check_pick(params: &CanonValue, max_pick: usize) -> EResult<usize> {
    match params.get("pick") {
        Some(v) => v
            .as_int()
            .and_then(|p| usize::try_from(p).ok())
            .filter(|&p| (1..=max_pick).contains(&p))
            .ok_or(EngineError::InvalidParams),
        None => Ok(1),
    }
}

/// Validate raw party labels (spec 5.1). Returns specs in order.
pub fn validate_parties(mech: Mechanism, raw: &[CanonValue]) -> EResult<Vec<PartySpec>> {
    let count_ok = match mech {
        Mechanism::SettleV1 | Mechanism::OverlapV1 => raw.len() == 2,
        _ => (2..=64).contains(&raw.len()),
    };
    if !count_ok {
        return Err(EngineError::InvalidParams);
    }
    let mut specs: Vec<PartySpec> = Vec::with_capacity(raw.len());
    for el in raw {
        obj_only(el, &["label", "role"], EngineError::InvalidParams)?;
        let label = el
            .get("label")
            .and_then(|v| v.as_str())
            .ok_or(EngineError::InvalidParams)?;
        if !valid_label(label) {
            return Err(EngineError::InvalidParams);
        }
        if specs.iter().any(|s| s.label == label) {
            return Err(EngineError::DuplicateLabel);
        }
        let role = match el.get("role") {
            Some(r) => Some(r.as_str().ok_or(EngineError::RoleNotAllowed)?.to_string()),
            None => None,
        };
        specs.push(PartySpec {
            label: label.to_string(),
            role,
        });
    }
    match mech {
        Mechanism::SettleV1 => {
            let ok = specs.len() == 2
                && specs.first().and_then(|p| p.role.as_deref()) == Some("buyer")
                && specs.get(1).and_then(|p| p.role.as_deref()) == Some("seller");
            if !ok {
                return Err(EngineError::RoleNotAllowed);
            }
        }
        _ => {
            if specs.iter().any(|p| p.role.is_some()) {
                return Err(EngineError::RoleNotAllowed);
            }
        }
    }
    Ok(specs)
}

/// Validate params and return the normalized persisted params.
pub fn validate_params(
    mech: Mechanism,
    parties: &[PartySpec],
    params: &CanonValue,
) -> EResult<CanonValue> {
    match mech {
        Mechanism::AuctionV1 => {
            let ap = check_auction_params(params, parties.len())?;
            let mut fields = vec![
                CanonField::new("direction", CanonValue::string(ap.direction)),
                CanonField::new("min_commits", CanonValue::int(ap.min_commits)),
                CanonField::new("unit", CanonValue::string(ap.unit)),
            ];
            if let Some(b) = ap.bound {
                fields.push(CanonField::new("bound", CanonValue::int(b)));
            }
            if let Some(s) = ap.item {
                fields.push(CanonField::new("item", CanonValue::string(s)));
            }
            Ok(CanonValue::object(fields))
        }
        Mechanism::SettleV1 => {
            let (unit, item) = check_settle_params(params)?;
            let mut fields = vec![CanonField::new("unit", CanonValue::string(unit))];
            if let Some(s) = item {
                fields.push(CanonField::new("item", CanonValue::string(s)));
            }
            Ok(CanonValue::object(fields))
        }
        Mechanism::FlipV1 => {
            obj_only(params, &["candidates", "pick"], EngineError::InvalidParams)?;
            let mut candidates: Vec<&str> = match params.get("candidates") {
                Some(v) => check_candidates(v.as_array().ok_or(EngineError::InvalidParams)?)?,
                None => parties.iter().map(|p| p.label.as_str()).collect(),
            };
            candidates.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
            let pick = check_pick(params, candidates.len())?;
            let cand_vals: Vec<CanonValue> =
                candidates.into_iter().map(CanonValue::string).collect();
            Ok(CanonValue::object(vec![
                CanonField::new("candidates", CanonValue::Array(cand_vals)),
                CanonField::new("pick", CanonValue::int(pick as i128)),
            ]))
        }
        Mechanism::OverlapV1 => {
            let (mode, max_items, item) = check_overlap_params(params)?;
            let mut fields = vec![
                CanonField::new("max_items", CanonValue::int(max_items as i128)),
                CanonField::new("mode", CanonValue::string(mode)),
            ];
            if let Some(s) = item {
                fields.push(CanonField::new("item", CanonValue::string(s)));
            }
            Ok(CanonValue::object(fields))
        }
    }
}

/// Effective quorum for the mechanism (normalized params).
pub fn min_commits_of(mech: Mechanism, params: &CanonValue, party_count: usize) -> usize {
    match mech {
        Mechanism::AuctionV1 => params
            .get("min_commits")
            .and_then(|v| v.as_int())
            .and_then(|m| usize::try_from(m).ok())
            .filter(|&m| (1..=party_count).contains(&m))
            .unwrap_or(2.min(party_count)),
        _ => party_count,
    }
}

/// Validate a party input against the mechanism schema.
pub fn validate_input(mech: Mechanism, params: &CanonValue, input: &CanonValue) -> EResult<()> {
    match mech {
        Mechanism::AuctionV1 => {
            obj_only(input, &["bid"], EngineError::InvalidInput)?;
            let bid = input.get("bid").ok_or(EngineError::InvalidInput)?;
            valid_bound(bid)?;
            Ok(())
        }
        Mechanism::SettleV1 => {
            obj_only(input, &["bound"], EngineError::InvalidInput)?;
            let bound = input.get("bound").ok_or(EngineError::InvalidInput)?;
            valid_bound(bound)?;
            Ok(())
        }
        Mechanism::FlipV1 => {
            obj_only(input, &["nonce"], EngineError::InvalidInput)?;
            let nonce = input
                .get("nonce")
                .and_then(|v| v.as_str())
                .ok_or(EngineError::InvalidInput)?;
            let raw = decode_hex_lower_zeroizing(nonce).ok_or(EngineError::InvalidInput)?;
            if !(16..=64).contains(&raw.len()) {
                return Err(EngineError::InvalidInput);
            }
            Ok(())
        }
        Mechanism::OverlapV1 => {
            let max_items = params
                .get("max_items")
                .and_then(|v| v.as_int())
                .and_then(|m| usize::try_from(m).ok())
                .filter(|&m| (1..=MAX_OVERLAP_ITEMS).contains(&m))
                .ok_or(EngineError::InvalidParams)?;
            obj_only(input, &["tags"], EngineError::InvalidInput)?;
            let tags = input
                .get("tags")
                .and_then(|v| v.as_array())
                .ok_or(EngineError::InvalidInput)?;
            if tags.len() > max_items {
                return Err(EngineError::InvalidInput);
            }
            let mut prev: Option<&str> = None;
            for item in tags {
                let s = item.as_str().ok_or(EngineError::InvalidInput)?;
                if !is_lower_hex_sha256(s) {
                    return Err(EngineError::InvalidInput);
                }
                if prev.is_some_and(|p| p.as_bytes() >= s.as_bytes()) {
                    return Err(EngineError::InvalidInput);
                }
                prev = Some(s);
            }
            Ok(())
        }
    }
}

pub fn decode_salt(salt_hex: &str) -> EResult<Zeroizing<Vec<u8>>> {
    let raw = decode_hex_lower_zeroizing(salt_hex).ok_or(EngineError::InvalidSalt)?;
    if !(16..=64).contains(&raw.len()) {
        return Err(EngineError::InvalidSalt);
    }
    Ok(raw)
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// commitment = "sha256:" ++ hex(sha256(JCS(input) ++ salt_bytes))
pub fn commitment(input: &CanonValue, salt_hex: &str) -> EResult<String> {
    let salt = decode_salt(salt_hex)?;
    let mut data = Zeroizing::new(Vec::with_capacity(
        input.jcs_len().saturating_add(salt.len()),
    ));
    input.write_jcs(&mut data);
    data.extend_from_slice(&salt);
    Ok(format!("sha256:{}", hex_encode(&sha256(&data))))
}

pub struct ComputeParty {
    pub index: usize,
    pub label: String,
    pub commitment: String,
}

fn validate_compute_inputs(
    mech: Mechanism,
    params: &CanonValue,
    parties: &[ComputeParty],
    inputs: &[CanonValue],
) -> EResult<()> {
    let count_ok = match mech {
        Mechanism::SettleV1 | Mechanism::OverlapV1 => parties.len() == 2,
        Mechanism::AuctionV1 | Mechanism::FlipV1 => (2..=64).contains(&parties.len()),
    };
    if !count_ok || parties.len() != inputs.len() {
        return Err(EngineError::InvalidInput);
    }
    let mut seen_labels: Vec<&str> = Vec::with_capacity(parties.len());
    let mut prev_idx: Option<usize> = None;
    for (i, p) in parties.iter().enumerate() {
        if !valid_label(&p.label) {
            return Err(EngineError::InvalidParams);
        }
        if seen_labels.contains(&p.label.as_str()) {
            return Err(EngineError::DuplicateLabel);
        }
        seen_labels.push(&p.label);
        if !p
            .commitment
            .strip_prefix("sha256:")
            .is_some_and(is_lower_hex_sha256)
        {
            return Err(EngineError::InvalidCommitment);
        }
        match mech {
            Mechanism::SettleV1 | Mechanism::FlipV1 | Mechanism::OverlapV1 => {
                if p.index != i {
                    return Err(EngineError::InvalidInput);
                }
            }
            Mechanism::AuctionV1 => {
                if p.index >= 64 || prev_idx.is_some_and(|prev| p.index <= prev) {
                    return Err(EngineError::InvalidInput);
                }
                prev_idx = Some(p.index);
            }
        }
    }
    for inp in inputs {
        validate_input(mech, params, inp)?;
    }
    Ok(())
}

/// Compute `(result, properties)` for active parties.
pub fn compute(
    mech: Mechanism,
    deal_id: &str,
    params: &CanonValue,
    parties: &[ComputeParty],
    inputs: &[CanonValue],
    salts: &[Option<&str>],
) -> EResult<(CanonValue, Vec<String>)> {
    if !valid_deal_id(deal_id) {
        return Err(EngineError::InvalidInput);
    }
    validate_compute_inputs(mech, params, parties, inputs)?;
    match mech {
        Mechanism::AuctionV1 => auction(deal_id, params, parties, inputs),
        Mechanism::SettleV1 => settle(deal_id, params, parties, inputs),
        Mechanism::FlipV1 => flip(deal_id, params, parties, inputs, salts),
        Mechanism::OverlapV1 => overlap(params, inputs),
    }
}

fn auction(
    deal_id: &str,
    params: &CanonValue,
    parties: &[ComputeParty],
    inputs: &[CanonValue],
) -> EResult<(CanonValue, Vec<String>)> {
    let ap = check_auction_params(params, parties.len())?;
    let reverse = ap.direction == "reverse";
    let mut qualifying: Zeroizing<Vec<(usize, i128)>> =
        Zeroizing::new(Vec::with_capacity(inputs.len()));
    for (i, inp) in inputs.iter().enumerate() {
        let bid = inp
            .get("bid")
            .and_then(|v| v.as_int())
            .ok_or(EngineError::InvalidInput)?;
        let ok = match ap.bound {
            None => true,
            Some(b) if reverse => bid <= b,
            Some(b) => bid >= b,
        };
        if ok {
            qualifying.push((i, bid));
        }
    }
    let active_count = inputs.len();
    let (outcome, winner, winner_index, price) = if qualifying.is_empty() {
        (
            "no_award",
            CanonValue::Null,
            CanonValue::Null,
            CanonValue::Null,
        )
    } else {
        let best = qualifying
            .iter()
            .map(|&(_, b)| b)
            .fold(None::<i128>, |acc, b| {
                Some(match acc {
                    None => b,
                    Some(a) if reverse => a.min(b),
                    Some(a) => a.max(b),
                })
            })
            .ok_or(EngineError::InvalidInput)?;
        let tied: Vec<usize> = qualifying
            .iter()
            .filter(|&&(_, b)| b == best)
            .map(|&(i, _)| i)
            .collect();
        let mut winner_idx = tied.first().copied().unwrap_or_default();
        if tied.len() > 1 {
            let c_all = parties
                .iter()
                .map(|p| p.commitment.as_str())
                .collect::<Vec<_>>()
                .join(":");
            let mut best_score: Option<[u8; 32]> = None;
            for &i in &tied {
                let party = parties.get(i).ok_or(EngineError::InvalidInput)?;
                let pre = format!(
                    "redeal/tie:{deal_id}:{c_all}:{}:{}",
                    party.index, party.commitment
                );
                let score = sha256(pre.as_bytes());
                if best_score.is_none_or(|bs| score < bs) {
                    best_score = Some(score);
                    winner_idx = i;
                }
            }
        }
        let winner_party = parties.get(winner_idx).ok_or(EngineError::InvalidInput)?;
        (
            "awarded",
            CanonValue::string(winner_party.label.clone()),
            CanonValue::int(winner_party.index as i128),
            CanonValue::int(best),
        )
    };
    let mut fields = vec![
        CanonField::new("method", CanonValue::string("sealed_auction")),
        CanonField::new("direction", CanonValue::string(ap.direction)),
        CanonField::new("outcome", CanonValue::string(outcome)),
        CanonField::new("winner", winner),
        CanonField::new("winner_index", winner_index),
        CanonField::new("price", price),
        CanonField::new("unit", CanonValue::string(ap.unit)),
        CanonField::new("min_commits", CanonValue::int(ap.min_commits)),
        CanonField::new("bid_count", CanonValue::int(active_count as i128)),
        CanonField::new(
            "qualifying_count",
            CanonValue::int(qualifying.len() as i128),
        ),
    ];
    if let Some(b) = ap.bound {
        fields.push(CanonField::new("bound", CanonValue::int(b)));
    }
    Ok((
        CanonValue::object(fields),
        vec!["sealed_bidding".to_string()],
    ))
}

fn settle(
    deal_id: &str,
    params: &CanonValue,
    parties: &[ComputeParty],
    inputs: &[CanonValue],
) -> EResult<(CanonValue, Vec<String>)> {
    let (unit, _) = check_settle_params(params)?;
    let buyer = inputs
        .first()
        .and_then(|v| v.get("bound"))
        .and_then(|v| v.as_int())
        .ok_or(EngineError::InvalidInput)?;
    let seller = inputs
        .get(1)
        .and_then(|v| v.get("bound"))
        .and_then(|v| v.as_int())
        .ok_or(EngineError::InvalidInput)?;
    let (outcome, price) = if buyer < seller {
        ("no_deal", CanonValue::Null)
    } else {
        let total = buyer.checked_add(seller).ok_or(EngineError::InvalidInput)?;
        let mut p = total / 2;
        if total % 2 != 0 {
            let bc = parties
                .first()
                .ok_or(EngineError::InvalidInput)?
                .commitment
                .as_str();
            let sc = parties
                .get(1)
                .ok_or(EngineError::InvalidInput)?
                .commitment
                .as_str();
            let pre = format!("redeal/settle-round:{deal_id}:{bc}:{sc}");
            let digest = sha256(pre.as_bytes());
            if (digest.first().copied().unwrap_or_default() & 1) == 1 {
                p += 1;
            }
        }
        ("settled", CanonValue::int(p))
    };
    let fields = vec![
        CanonField::new("method", CanonValue::string("double_blind_midpoint")),
        CanonField::new("outcome", CanonValue::string(outcome)),
        CanonField::new("price", price),
        CanonField::new("unit", CanonValue::string(unit)),
    ];
    Ok((
        CanonValue::object(fields),
        vec![
            "sealed_offers".to_string(),
            "individual_rationality".to_string(),
            "budget_balance".to_string(),
        ],
    ))
}

/// entropy_bytes per spec 5.4 (also used by verifiers to recompute).
pub fn flip_entropy(deal_id: &str, nonces_hex: &[&str]) -> EResult<Zeroizing<Vec<u8>>> {
    if !valid_deal_id(deal_id) || nonces_hex.len() > 64 {
        return Err(EngineError::InvalidInput);
    }
    for nonce in nonces_hex {
        if !(32..=128).contains(&nonce.len()) {
            return Err(EngineError::InvalidInput);
        }
    }
    let prefix = b"redeal/flip-entropy:";
    let est =
        prefix.len() + deal_id.len() + nonces_hex.iter().map(|n| 2 + n.len() / 2).sum::<usize>();
    let mut pre = Zeroizing::new(Vec::with_capacity(est));
    pre.extend_from_slice(prefix);
    pre.extend_from_slice(deal_id.as_bytes());
    for nonce in nonces_hex {
        let raw = decode_hex_lower_zeroizing(nonce).ok_or(EngineError::InvalidInput)?;
        if !(16..=64).contains(&raw.len()) {
            return Err(EngineError::InvalidInput);
        }
        pre.extend_from_slice(&(raw.len() as u16).to_be_bytes());
        pre.extend_from_slice(&raw);
    }
    Ok(Zeroizing::new(sha256(&pre).to_vec()))
}

fn flip(
    deal_id: &str,
    params: &CanonValue,
    parties: &[ComputeParty],
    inputs: &[CanonValue],
    salts: &[Option<&str>],
) -> EResult<(CanonValue, Vec<String>)> {
    obj_only(params, &["candidates", "pick"], EngineError::InvalidParams)?;
    let arr_in = params
        .get("candidates")
        .and_then(|v| v.as_array())
        .ok_or(EngineError::InvalidParams)?;
    let candidates = check_candidates(arr_in)?;
    if !candidates
        .iter()
        .zip(candidates.iter().skip(1))
        .all(|(a, b)| a.as_bytes() < b.as_bytes())
    {
        return Err(EngineError::InvalidParams);
    }
    let pick = check_pick(params, candidates.len())?;
    if salts.len() != parties.len() {
        return Err(EngineError::InvalidInput);
    }
    for s_opt in salts {
        let s = (*s_opt).ok_or(EngineError::InvalidInput)?;
        decode_salt(s)?;
    }
    let mut nonces: Vec<&str> = Vec::with_capacity(inputs.len());
    for inp in inputs {
        nonces.push(
            inp.get("nonce")
                .and_then(|v| v.as_str())
                .ok_or(EngineError::InvalidInput)?,
        );
    }
    let entropy = flip_entropy(deal_id, &nonces)?;
    let mut arr = candidates.clone();
    let m = arr.len();
    for k in 0..pick.min(m.saturating_sub(1)) {
        let mut pre = Zeroizing::new(Vec::with_capacity(64));
        pre.extend_from_slice(b"redeal/flip-step:");
        pre.extend_from_slice(&entropy);
        pre.extend_from_slice(b":");
        pre.extend_from_slice(k.to_string().as_bytes());
        let digest = sha256(&pre);
        let mut rem: usize = 0;
        for &byte in &digest {
            rem = (rem * 256 + byte as usize) % (m - k);
        }
        arr.swap(k, k + rem);
    }
    let selected: Vec<CanonValue> = arr
        .iter()
        .take(pick)
        .map(|&s| CanonValue::string(s))
        .collect();
    let winner = arr.first().copied().ok_or(EngineError::InvalidInput)?;
    let mut reveals = Vec::with_capacity(parties.len());
    for ((party, &nonce), &salt_opt) in parties.iter().zip(&nonces).zip(salts) {
        let salt = salt_opt.ok_or(EngineError::InvalidInput)?;
        reveals.push(CanonValue::object(vec![
            CanonField::new("index", CanonValue::int(party.index as i128)),
            CanonField::new("nonce", CanonValue::string(nonce)),
            CanonField::new("salt", CanonValue::string(salt)),
        ]));
    }
    let cand_vals: Vec<CanonValue> = candidates.into_iter().map(CanonValue::string).collect();
    let fields = vec![
        CanonField::new("method", CanonValue::string("fisher_yates_sha256")),
        CanonField::new("winner", CanonValue::string(winner)),
        CanonField::new("selected", CanonValue::Array(selected)),
        CanonField::new("candidates", CanonValue::Array(cand_vals)),
        CanonField::new("pick", CanonValue::int(pick as i128)),
        CanonField::new(
            "entropy",
            CanonValue::string(format!("sha256:{}", hex_encode(&entropy))),
        ),
        CanonField::new("reveals", CanonValue::Array(reveals)),
    ];
    Ok((
        CanonValue::object(fields),
        vec![
            "verifiability".to_string(),
            "commit_reveal_randomness".to_string(),
        ],
    ))
}

fn overlap(params: &CanonValue, inputs: &[CanonValue]) -> EResult<(CanonValue, Vec<String>)> {
    let (mode, max_items, _) = check_overlap_params(params)?;
    let tags0 = inputs
        .first()
        .and_then(|v| v.get("tags"))
        .and_then(|v| v.as_array())
        .ok_or(EngineError::InvalidInput)?;
    let tags1 = inputs
        .get(1)
        .and_then(|v| v.get("tags"))
        .and_then(|v| v.as_array())
        .ok_or(EngineError::InvalidInput)?;
    let mut it0 = tags0.iter().peekable();
    let mut it1 = tags1.iter().peekable();
    let mut overlap_count: usize = 0;
    let collect = mode == "tags";
    let mut matched: Vec<CanonValue> = Vec::new();
    while let (Some(v0), Some(v1)) = (it0.peek(), it1.peek()) {
        let s0 = v0.as_str().ok_or(EngineError::InvalidInput)?;
        let s1 = v1.as_str().ok_or(EngineError::InvalidInput)?;
        match s0.as_bytes().cmp(s1.as_bytes()) {
            std::cmp::Ordering::Less => {
                let _ = it0.next();
            }
            std::cmp::Ordering::Greater => {
                let _ = it1.next();
            }
            std::cmp::Ordering::Equal => {
                overlap_count += 1;
                if collect {
                    matched.push(CanonValue::string(s0));
                }
                let _ = it0.next();
                let _ = it1.next();
            }
        }
    }
    let mut fields = vec![
        CanonField::new("method", CanonValue::string("sealed_overlap")),
        CanonField::new("mode", CanonValue::string(mode)),
        CanonField::new("max_items", CanonValue::int(max_items as i128)),
        CanonField::new("overlap", CanonValue::Bool(overlap_count > 0)),
    ];
    if mode == "count" || mode == "tags" {
        fields.push(CanonField::new(
            "overlap_count",
            CanonValue::int(overlap_count as i128),
        ));
    }
    if mode == "tags" {
        fields.push(CanonField::new("matched_tags", CanonValue::Array(matched)));
    }
    Ok((CanonValue::object(fields), vec!["sealed_sets".to_string()]))
}
