//! Vector-driven tests: frozen vectors/*.json are the oracle.

use engine::canon::{decode_hex_lower, parse, CanonValue};
use engine::cert::{external_mu, pubkey_from_seed, pubkey_from_spki, sign_dev, verify_raw};
use engine::mechanism::{
    compute, decode_salt, validate_input, validate_params, validate_parties, ComputeParty,
    Mechanism,
};

fn load(name: &str) -> CanonValue {
    let path = format!("{}/../vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("read {path}: {e}"));
    parse(&bytes).unwrap_or_else(|e| panic!("parse {path}: {}", e.code()))
}

fn cases(name: &str) -> Vec<CanonValue> {
    load(name)
        .get("cases")
        .and_then(|v| v.as_array())
        .expect("cases array")
        .to_vec()
}

fn text(v: &CanonValue, key: &str) -> String {
    v.get(key)
        .and_then(|x| x.as_str())
        .unwrap_or_default()
        .to_string()
}

fn check_torture(name: &str) {
    for case in cases(name) {
        let input = text(&case, "input");
        let ok = case.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
        let result = parse(input.as_bytes());
        if ok {
            let expected = text(&case, "jcs");
            let value =
                result.unwrap_or_else(|e| panic!("{name} {input:?} should parse: {}", e.code()));
            let jcs = String::from_utf8(value.to_jcs()).unwrap_or_default();
            assert_eq!(jcs, expected, "{name} input {input:?}");
        } else {
            let expected = text(&case, "error");
            let err = result
                .err()
                .unwrap_or_else(|| panic!("{name} {input:?} should fail"));
            assert_eq!(err.code(), expected, "{name} input {input:?}");
        }
    }
}

#[test]
fn jcs_torture() {
    check_torture("jcs-torture.json");
}

#[test]
fn fuzz500() {
    check_torture("fuzz500.json");
}

fn run_mechanism(name: &str, mech: Mechanism) {
    for case in cases(name) {
        let deal_id = text(&case, "deal_id");
        let params = case.get("params").cloned().unwrap_or(CanonValue::Null);
        let parties_json: Vec<CanonValue> = case
            .get("parties")
            .and_then(|v| v.as_array())
            .unwrap_or(&[])
            .to_vec();
        let parties: Vec<ComputeParty> = parties_json
            .iter()
            .map(|p| ComputeParty {
                index: p.get("index").and_then(|v| v.as_int()).unwrap_or_default() as usize,
                label: text(p, "label"),
                commitment: text(p, "commitment"),
            })
            .collect();
        // Flip inputs carry salt via case.salts; others pass none.
        let salts: Vec<Option<&str>> = case
            .get("salts")
            .and_then(|v| v.as_array())
            .map(|arr| arr.iter().map(|s| s.as_str()).collect())
            .unwrap_or_else(|| vec![None; parties.len()]);
        let inputs: Vec<CanonValue> = case
            .get("inputs")
            .and_then(|v| v.as_array())
            .unwrap_or(&[])
            .to_vec();
        let (result, props) = compute(mech, &deal_id, &params, &parties, &inputs, &salts)
            .unwrap_or_else(|e| panic!("{name} compute: {}", e.code()));
        let expected = case.get("result").cloned().unwrap_or(CanonValue::Null);
        assert_eq!(
            result.to_jcs(),
            expected.to_jcs(),
            "{name} case {}",
            text(&case, "name")
        );
        let expected_props: Vec<String> = case
            .get("properties")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        assert_eq!(props, expected_props, "{name} properties");
    }
}

#[test]
fn auction_golden() {
    run_mechanism("auction_v1.json", Mechanism::AuctionV1);
}

#[test]
fn settle_golden() {
    run_mechanism("settle_v1.json", Mechanism::SettleV1);
}

#[test]
fn flip_golden() {
    run_mechanism("flip_v1.json", Mechanism::FlipV1);
}

#[test]
fn mldsa_kat_and_spki() {
    let kat = load("mldsa65-kat.json");
    let seed_vec = decode_hex_lower(&text(&kat, "seed_hex")).unwrap_or_default();
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&seed_vec[..32.min(seed_vec.len())]);
    let pubkey = decode_hex_lower(&text(&kat, "pubkey_hex")).unwrap_or_default();
    assert_eq!(pubkey_from_seed(&seed), pubkey);

    let der = decode_hex_lower(&text(&kat, "spki_der_hex")).unwrap_or_default();
    assert_eq!(pubkey_from_spki(&der), Some(pubkey.clone()));

    let mutations = kat
        .get("spki_mutations")
        .and_then(|v| v.as_array())
        .map(|a| a.to_vec())
        .unwrap_or_default();
    for m in &mutations {
        let mut mutated = der.clone();
        if let Some(idx) = m.get("byte_index").and_then(|v| v.as_int()) {
            let x = m.get("xor").and_then(|v| v.as_int()).unwrap_or_default() as u8;
            if let Some(b) = mutated.get_mut(idx as usize) {
                *b ^= x;
            }
        }
        if let Some(n) = m.get("truncate_to").and_then(|v| v.as_int()) {
            mutated.truncate(n as usize);
        }
        if m.get("append_byte").is_some() {
            mutated.push(0);
        }
        assert_eq!(
            pubkey_from_spki(&mutated),
            None,
            "mutation {}",
            text(m, "name")
        );
    }

    let msg = decode_hex_lower(&text(&kat, "msg_hex")).unwrap_or_default();
    let sig = decode_hex_lower(&text(&kat, "signature_hex")).unwrap_or_default();
    let mu = external_mu(&pubkey, &msg);
    assert_eq!(
        engine::canon::hex_encode(&mu),
        "19adc933e52213818306153a936672ae4e81dc0d9c2f62214cf0bd51d3302572b77908ea7119e786dbfa4df8b0c4a016d797bc2f64472d0bbc7a5ff229951aa0",
        "external_mu KAT must match reference.py"
    );
    assert!(verify_raw(&pubkey, &msg, &sig), "KAT signature verifies");
    let ours = sign_dev(&seed, &msg).unwrap_or_default();
    assert!(verify_raw(&pubkey, &msg, &ours), "Rust signature verifies");
    assert!(!verify_raw(&pubkey, b"tampered", &sig));
}

#[test]
fn auction_partial_quorum_uses_party_index() {
    // Parties 1 and 2 active (0 did_not_bid): winner_index must be the
    // party index, never the active-list ordinal.
    let parties = vec![
        ComputeParty {
            index: 1,
            label: "b".to_string(),
            commitment: format!("sha256:{}", "11".repeat(32)),
        },
        ComputeParty {
            index: 2,
            label: "c".to_string(),
            commitment: format!("sha256:{}", "22".repeat(32)),
        },
    ];
    let params = parse(br#"{"direction":"reverse","unit":"USD","min_commits":2}"#)
        .unwrap_or(CanonValue::Null);
    let inputs = vec![
        parse(br#"{"bid":100}"#).unwrap_or(CanonValue::Null),
        parse(br#"{"bid":100}"#).unwrap_or(CanonValue::Null),
    ];
    let (result, _) = compute(
        Mechanism::AuctionV1,
        "d_41c9e072ab1388f01234567890abcdef41c9e072ab1388f01234567890abcdef",
        &params,
        &parties,
        &inputs,
        &[None, None],
    )
    .unwrap_or_else(|e| panic!("compute: {}", e.code()));
    let winner_index = result
        .get("winner_index")
        .and_then(|v| v.as_int())
        .unwrap_or(-1);
    let winner = result
        .get("winner")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    // Independent oracle: vectors/reference.py auction_result on the same
    // inputs yields winner_index=2, winner="c".
    assert_eq!((winner_index, winner), (2, "c"));
}

proptest::proptest! {
    #[test]
    fn jcs_roundtrip_int_string(
        n in proptest::num::i64::ANY,
        u in proptest::num::u64::ANY,
        s in ".{0,20}",
    ) {
        let value = match n.rem_euclid(3) {
            0 => CanonValue::int(n as i128),
            1 => CanonValue::int(u as i128),
            _ => CanonValue::string(s),
        };
        let jcs = value.to_jcs();
        let back = parse(&jcs).expect("jcs parses");
        proptest::prop_assert_eq!(back.to_jcs(), jcs);
    }
}

#[test]
fn validation_boundaries_and_settle_bit1() {
    let dup = parse(br#"[{"label":"a"},{"label":"a"}]"#).expect("arr");
    assert_eq!(
        validate_parties(Mechanism::AuctionV1, dup.as_array().expect("a"))
            .err()
            .map(|e| e.code()),
        Some("DUPLICATE_LABEL")
    );
    let role_bad = parse(br#"[{"label":"a","role":"buyer"},{"label":"b"}]"#).expect("arr");
    assert_eq!(
        validate_parties(Mechanism::AuctionV1, role_bad.as_array().expect("a"))
            .err()
            .map(|e| e.code()),
        Some("ROLE_NOT_ALLOWED")
    );
    let settle_swap =
        parse(br#"[{"label":"a","role":"seller"},{"label":"b","role":"buyer"}]"#).expect("arr");
    assert!(validate_parties(Mechanism::SettleV1, settle_swap.as_array().expect("a")).is_err());

    let two = validate_parties(
        Mechanism::FlipV1,
        parse(br#"[{"label":"a"},{"label":"b"}]"#)
            .expect("p")
            .as_array()
            .expect("a"),
    )
    .expect("two");
    assert!(validate_params(
        Mechanism::FlipV1,
        &two,
        &parse(br#"{"candidates":["x","x"]}"#).expect("j")
    )
    .is_err());
    assert!(validate_params(
        Mechanism::FlipV1,
        &two,
        &parse(br#"{"candidates":["x","y"],"pick":3}"#).expect("j")
    )
    .is_err());
    assert!(validate_params(
        Mechanism::AuctionV1,
        &two,
        &parse(br#"{"direction":"reverse","unit":"US$","min_commits":2}"#).expect("j")
    )
    .is_ok());
    assert!(validate_params(
        Mechanism::AuctionV1,
        &two,
        &parse(br#"{"direction":"reverse","unit":"USD ","min_commits":2}"#).expect("j")
    )
    .is_err());
    assert!(validate_params(
        Mechanism::AuctionV1,
        &two,
        &parse(br#"{"direction":"reverse","unit":"USD","min_commits":3}"#).expect("j")
    )
    .is_err());
    assert!(decode_salt(&"aa".repeat(15)).is_err());
    assert!(validate_input(
        Mechanism::AuctionV1,
        &parse(br#"{"bid":4611686018427387904}"#).expect("j")
    )
    .is_err());
    assert!(validate_input(Mechanism::FlipV1, &parse(br#"{"nonce":"AA"}"#).expect("j")).is_err());

    let p = vec![
        ComputeParty {
            index: 0,
            label: "b".into(),
            commitment: format!("sha256:{}", "11".repeat(32)),
        },
        ComputeParty {
            index: 1,
            label: "s".into(),
            commitment: format!("sha256:{}", "22".repeat(32)),
        },
    ];
    let (res, _) = compute(
        Mechanism::SettleV1,
        "d_0000000000000000000000000000000000000000000000000000000000000001",
        &parse(br#"{"unit":"USD"}"#).expect("u"),
        &p,
        &[
            parse(br#"{"bound":5}"#).expect("b0"),
            parse(br#"{"bound":2}"#).expect("b1"),
        ],
        &[None, None],
    )
    .expect("settle bit1");
    assert_eq!(res.get("price").and_then(|v| v.as_int()), Some(4));
}
