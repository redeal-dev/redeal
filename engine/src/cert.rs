//! Certificate construction, SPKI handling and ML-DSA-65 verify (spec 3.2/6).

use crate::canon::{decode_hex_lower, hex_encode, CanonField, CanonValue};
use crate::deal::{clamp_ts, Deal};
use ml_dsa::{MlDsa65, Signature, SigningKey, VerifyingKey};
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::Shake256;

pub const SPKI_HEADER: [u8; 22] = [
    0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
    0x12, 0x03, 0x82, 0x07, 0xa1, 0x00,
];
pub const PK_LEN: usize = 1_952;
pub const SIG_LEN: usize = 3_309;

/// Extract the raw 1,952-byte key from 1,974-byte SPKI DER (exact header).
pub fn pubkey_from_spki(der: &[u8]) -> Option<Vec<u8>> {
    if der.len() != 1_974 {
        return None;
    }
    let (header, rest) = der.split_at(22);
    if header != SPKI_HEADER {
        return None;
    }
    Some(rest.to_vec())
}

fn shake256(out_len: usize, parts: &[&[u8]]) -> Vec<u8> {
    let mut hasher = Shake256::default();
    for part in parts {
        hasher.update(part);
    }
    let mut reader = hasher.finalize_xof();
    let mut out = vec![0u8; out_len];
    reader.read(&mut out);
    out
}

/// FIPS 204 external mu: SHAKE256(SHAKE256(pk,64) || 0x00 || 0x00 || M, 64).
pub fn external_mu(pk_raw: &[u8], msg: &[u8]) -> Vec<u8> {
    let inner = shake256(64, &[pk_raw]);
    shake256(64, &[&inner, &[0u8, 0u8], msg])
}

/// Verify `sig` over `msg` (empty context) against a raw 1,952-byte key.
pub fn verify_raw(pk_raw: &[u8], msg: &[u8], sig_raw: &[u8]) -> bool {
    if pk_raw.len() != PK_LEN || sig_raw.len() != SIG_LEN {
        return false;
    }
    let enc = match ml_dsa::EncodedVerifyingKey::<MlDsa65>::try_from(pk_raw) {
        Ok(e) => e,
        Err(_) => return false,
    };
    let vk = VerifyingKey::<MlDsa65>::decode(&enc);
    let sig = match Signature::<MlDsa65>::try_from(sig_raw) {
        Ok(s) => s,
        Err(_) => return false,
    };
    vk.verify_with_context(msg, b"", &sig)
}

/// Dev-mode deterministic signing from a 32-byte seed (empty context).
pub fn sign_dev(seed: &[u8; 32], msg: &[u8]) -> Option<Vec<u8>> {
    let key = SigningKey::<MlDsa65>::from_seed(&(*seed).into());
    let sig = key.expanded_key().sign_deterministic(msg, b"").ok()?;
    Some(sig.encode().to_vec())
}

pub fn pubkey_from_seed(seed: &[u8; 32]) -> Vec<u8> {
    let key = SigningKey::<MlDsa65>::from_seed(&(*seed).into());
    key.expanded_key().verifying_key().encode().to_vec()
}

fn opt_field(fields: &mut Vec<CanonField>, key: &str, value: &Option<String>) {
    if let Some(v) = value {
        fields.push(CanonField::new(key, CanonValue::string(v.clone())));
    }
}

/// Build the unsigned COMPUTED/VOID cert (without cert_id/signature).
pub fn unsigned_cert(
    deal: &Deal,
    outcome: &str,
    result: Option<CanonValue>,
    properties: &[String],
    void_flakers: &[usize],
    computed_at: i64,
) -> CanonValue {
    let mut fields = vec![
        CanonField::new("cert_version", CanonValue::string("2")),
        CanonField::new("deal_id", CanonValue::string(&deal.deal_id)),
        CanonField::new("outcome", CanonValue::string(outcome)),
        CanonField::new("mechanism", CanonValue::string(deal.mechanism.as_str())),
    ];
    opt_field(&mut fields, "terms_hash", &deal.terms_hash);
    opt_field(&mut fields, "external_ref", &deal.external_ref);
    let mut parties = Vec::new();
    for p in &deal.parties {
        let mut pf = vec![
            CanonField::new("index", CanonValue::int(p.index as i128)),
            CanonField::new("label", CanonValue::string(&p.label)),
        ];
        if let Some(role) = &p.role {
            pf.push(CanonField::new("role", CanonValue::string(role)));
        }
        if p.did_not_bid {
            pf.push(CanonField::new("did_not_bid", CanonValue::Bool(true)));
        } else if let Some(c) = &p.commitment {
            pf.push(CanonField::new("commitment", CanonValue::string(c)));
        }
        parties.push(CanonValue::object(pf));
    }
    fields.push(CanonField::new("parties", CanonValue::Array(parties)));
    fields.push(CanonField::new(
        "result",
        result.unwrap_or(CanonValue::Null),
    ));
    if outcome == "VOID" {
        let mut flakers = Vec::new();
        for &idx in void_flakers {
            if let Some(p) = deal.parties.iter().find(|p| p.index == idx) {
                let mut f = vec![
                    CanonField::new("index", CanonValue::int(p.index as i128)),
                    CanonField::new("label", CanonValue::string(&p.label)),
                ];
                if let Some(c) = &p.commitment {
                    f.push(CanonField::new("commitment", CanonValue::string(c)));
                }
                flakers.push(CanonValue::object(f));
            }
        }
        fields.push(CanonField::new("void_flakers", CanonValue::Array(flakers)));
    }
    let props: Vec<CanonValue> = properties.iter().map(CanonValue::string).collect();
    fields.push(CanonField::new("properties", CanonValue::Array(props)));
    let commits_closed = deal.commits_closed_at.unwrap_or(deal.created_at);
    let mut timing = vec![
        CanonField::new("created_at", CanonValue::int(deal.created_at as i128)),
        CanonField::new("commits_closed_at", CanonValue::int(commits_closed as i128)),
    ];
    if outcome == "COMPUTED" {
        if let Some(r) = deal.reveals_closed_at {
            timing.push(CanonField::new(
                "reveals_closed_at",
                CanonValue::int(r as i128),
            ));
        }
    }
    let prev_ts = if outcome == "COMPUTED" {
        deal.reveals_closed_at.or(deal.commits_closed_at)
    } else {
        deal.commits_closed_at
    }
    .unwrap_or(deal.created_at);
    let computed_at = clamp_ts(computed_at, Some(prev_ts));
    timing.push(CanonField::new(
        "computed_at",
        CanonValue::int(computed_at as i128),
    ));
    fields.push(CanonField::new("timing", CanonValue::object(timing)));
    CanonValue::object(fields)
}

/// Insert cert_id into an unsigned cert (pure, no signature yet).
/// Borrows because `CanonValue` is `ZeroizeOnDrop` (no moves out).
pub fn with_cert_id(unsigned: &CanonValue, cert_id: &str) -> CanonValue {
    let mut fields = clone_fields(unsigned);
    fields.push(CanonField::new("cert_id", CanonValue::string(cert_id)));
    CanonValue::object(fields)
}

fn clone_fields(v: &CanonValue) -> Vec<CanonField> {
    v.as_object()
        .map(|fs| {
            fs.iter()
                .map(|f| CanonField::new(f.key.clone(), f.val.clone()))
                .collect()
        })
        .unwrap_or_default()
}

/// Add the `mldsa65:` signature field to a payload cert.
pub fn with_signature(payload: &CanonValue, sig_raw: &[u8]) -> CanonValue {
    let mut fields = clone_fields(payload);
    fields.push(CanonField::new(
        "signature",
        CanonValue::string(format!("mldsa65:{}", hex_encode(sig_raw))),
    ));
    CanonValue::object(fields)
}

/// Cert minus signature (the signed payload).
pub fn payload_of(cert: &CanonValue) -> CanonValue {
    let fields: Vec<CanonField> = cert
        .as_object()
        .map(|fs| {
            fs.iter()
                .filter(|f| f.key != "signature")
                .map(|f| CanonField::new(f.key.clone(), f.val.clone()))
                .collect()
        })
        .unwrap_or_default();
    CanonValue::object(fields)
}

/// Verify a cert CanonValue against a raw pubkey. Checks signature only;
/// structural checks remain the caller's (Python/JS verifiers mirror).
pub fn verify_cert(cert: &CanonValue, pk_raw: &[u8]) -> bool {
    let sig_hex = match cert.get("signature").and_then(|v| v.as_str()) {
        Some(s) => s,
        None => return false,
    };
    let sig_str = match sig_hex.strip_prefix("mldsa65:") {
        Some(s) => s,
        None => return false,
    };
    let sig = match decode_hex_lower(sig_str) {
        Some(s) => s,
        None => return false,
    };
    let payload = payload_of(cert);
    verify_raw(pk_raw, &payload.to_jcs(), &sig)
}
