//! Vector-driven tests: frozen vectors/*.json are the oracle.

use engine::canon::{decode_hex_lower, parse, CanonField, CanonValue};
use engine::cert::{external_mu, pubkey_from_seed, pubkey_from_spki, sign_dev, verify_raw};
use engine::mechanism::{
    commitment, compute, decode_salt, flip_entropy, min_commits_of, validate_input,
    validate_params, validate_parties, ComputeParty, EngineError, Mechanism, MAX_BID,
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
fn overlap_golden() {
    run_mechanism("overlap_v1.json", Mechanism::OverlapV1);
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
        &CanonValue::Null,
        &parse(br#"{"bid":4611686018427387904}"#).expect("j")
    )
    .is_err());
    assert!(validate_input(
        Mechanism::FlipV1,
        &CanonValue::Null,
        &parse(br#"{"nonce":"AA"}"#).expect("j")
    )
    .is_err());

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

fn test_party(index: usize, label: &str, byte: &str) -> ComputeParty {
    ComputeParty {
        index,
        label: label.to_string(),
        commitment: format!("sha256:{}", byte.repeat(32)),
    }
}

fn assert_compute_err(
    mech: Mechanism,
    deal_id: &str,
    params: &CanonValue,
    parties: &[ComputeParty],
    inputs: &[CanonValue],
    salts: &[Option<&str>],
    expected: EngineError,
) {
    assert_eq!(
        compute(mech, deal_id, params, parties, inputs, salts).err(),
        Some(expected)
    );
}

#[test]
fn compute_settle_negative_cases() {
    let deal_id = "d_0000000000000000000000000000000000000000000000000000000000000001";
    let parties = vec![test_party(0, "buyer", "11"), test_party(1, "seller", "22")];
    let params = parse(br#"{"unit":"USD"}"#).expect("params");
    let ok_inputs = [
        parse(br#"{"bound":5}"#).expect("b0"),
        parse(br#"{"bound":2}"#).expect("b1"),
    ];

    for bad_inputs in [
        [
            CanonValue::object(vec![CanonField::new("bound", CanonValue::int(i128::MAX))]),
            CanonValue::object(vec![CanonField::new("bound", CanonValue::int(1))]),
        ],
        [
            CanonValue::object(vec![CanonField::new("bound", CanonValue::int(MAX_BID + 1))]),
            CanonValue::object(vec![CanonField::new("bound", CanonValue::int(0))]),
        ],
        [
            CanonValue::object(vec![CanonField::new("bound", CanonValue::int(-1))]),
            CanonValue::object(vec![CanonField::new("bound", CanonValue::int(-2))]),
        ],
    ] {
        assert_compute_err(
            Mechanism::SettleV1,
            deal_id,
            &params,
            &parties,
            &bad_inputs,
            &[None, None],
            EngineError::InvalidInput,
        );
    }

    for bad_p in [
        parse(br#"{"unit":"USD","extra":1}"#).expect("bad"),
        parse(br#"{"unit":"USD","item":""}"#).expect("empty_item"),
        parse(br#"{"unit":"US D"}"#).expect("space_unit"),
    ] {
        assert_compute_err(
            Mechanism::SettleV1,
            deal_id,
            &bad_p,
            &parties,
            &ok_inputs,
            &[None, None],
            EngineError::InvalidParams,
        );
    }

    assert_compute_err(
        Mechanism::SettleV1,
        deal_id,
        &params,
        &[test_party(0, "a", "11")],
        &[ok_inputs[0].clone()],
        &[None],
        EngineError::InvalidInput,
    );
    let three_parties = vec![
        test_party(0, "a", "11"),
        test_party(1, "b", "22"),
        test_party(2, "c", "33"),
    ];
    let three_inputs = [
        ok_inputs[0].clone(),
        ok_inputs[1].clone(),
        ok_inputs[1].clone(),
    ];
    assert_compute_err(
        Mechanism::SettleV1,
        deal_id,
        &params,
        &three_parties,
        &three_inputs,
        &[None, None, None],
        EngineError::InvalidInput,
    );
    assert_compute_err(
        Mechanism::SettleV1,
        deal_id,
        &params,
        &[test_party(0, "a", "11"), test_party(2, "b", "22")],
        &ok_inputs,
        &[None, None],
        EngineError::InvalidInput,
    );
    assert_compute_err(
        Mechanism::SettleV1,
        deal_id,
        &params,
        &parties,
        &[ok_inputs[0].clone()],
        &[None, None],
        EngineError::InvalidInput,
    );
}

#[test]
fn compute_auction_negative_cases() {
    let deal_id = "d_0000000000000000000000000000000000000000000000000000000000000002";
    let parties = vec![test_party(0, "a", "11"), test_party(1, "b", "22")];
    let params = parse(br#"{"direction":"reverse","unit":"USD","min_commits":2}"#).expect("p");
    let ok_inputs = [
        parse(br#"{"bid":10}"#).expect("i0"),
        parse(br#"{"bid":20}"#).expect("i1"),
    ];

    let bad_input_cases = [
        CanonValue::object(vec![CanonField::new("bid", CanonValue::int(-1))]),
        CanonValue::object(vec![CanonField::new("bid", CanonValue::int(MAX_BID + 1))]),
        parse(br#"{"bid":10,"extra":1}"#).expect("extra"),
    ];
    for bad in bad_input_cases {
        assert_compute_err(
            Mechanism::AuctionV1,
            deal_id,
            &params,
            &parties,
            &[bad, ok_inputs[1].clone()],
            &[None, None],
            EngineError::InvalidInput,
        );
    }

    let bad_param_cases = [
        parse(br#"{"direction":"reverse","unit":"USD","bound":"100"}"#).expect("non_int_bound"),
        parse(br#"{"direction":"reverse","unit":"USD","bound":null}"#).expect("null_bound"),
        parse(br#"{"direction":"reverse","unit":"USD","bound":-1}"#).expect("neg_bound"),
        CanonValue::object(vec![
            CanonField::new("direction", CanonValue::string("reverse")),
            CanonField::new("unit", CanonValue::string("USD")),
            CanonField::new("bound", CanonValue::int(MAX_BID + 1)),
        ]),
        parse(br#"{"direction":"reverse","unit":"USD","min_commits":1}"#).expect("min_lt_2"),
        parse(br#"{"direction":"reverse","unit":"USD","min_commits":3}"#).expect("min_gt_n"),
        parse(br#"{"direction":"reverse","unit":"USD","min_commits":"2"}"#).expect("non_int_mc"),
        parse(br#"{"direction":"reverse","unit":"USD","min_commits":null}"#).expect("null_mc"),
        parse(br#"{"direction":"reverse","unit":"USD","unknown":true}"#).expect("unknown"),
        parse(br#"{"direction":"sideways","unit":"USD"}"#).expect("dir"),
        parse(br#"{"direction":"reverse","unit":"USD","item":""}"#).expect("item"),
        parse(br#"{"direction":"reverse","unit":""}"#).expect("unit"),
    ];
    for bad_p in &bad_param_cases {
        assert_compute_err(
            Mechanism::AuctionV1,
            deal_id,
            bad_p,
            &parties,
            &ok_inputs,
            &[None, None],
            EngineError::InvalidParams,
        );
    }

    for bad_parties in [
        vec![test_party(1, "a", "11"), test_party(1, "b", "22")],
        vec![test_party(2, "a", "11"), test_party(1, "b", "22")],
        vec![test_party(0, "a", "11"), test_party(64, "b", "22")],
    ] {
        assert_compute_err(
            Mechanism::AuctionV1,
            deal_id,
            &params,
            &bad_parties,
            &ok_inputs,
            &[None, None],
            EngineError::InvalidInput,
        );
    }
    assert_compute_err(
        Mechanism::AuctionV1,
        deal_id,
        &params,
        &[test_party(0, "a", "11")],
        &[ok_inputs[0].clone()],
        &[None],
        EngineError::InvalidInput,
    );
    assert_compute_err(
        Mechanism::AuctionV1,
        deal_id,
        &params,
        &parties,
        &[ok_inputs[0].clone()],
        &[None, None],
        EngineError::InvalidInput,
    );

    assert_compute_err(
        Mechanism::AuctionV1,
        deal_id,
        &params,
        &[test_party(0, "a", "11"), test_party(1, "a", "22")],
        &ok_inputs,
        &[None, None],
        EngineError::DuplicateLabel,
    );
    for bad_lbl in ["", " a", &"a".repeat(65), "a\nb"] {
        assert_compute_err(
            Mechanism::AuctionV1,
            deal_id,
            &params,
            &[test_party(0, bad_lbl, "11"), test_party(1, "b", "22")],
            &ok_inputs,
            &[None, None],
            EngineError::InvalidParams,
        );
    }

    for bad_commit in [
        "11".repeat(32),
        format!("sha256:{}", "AA".repeat(32)),
        "sha256:deadbeef".to_string(),
    ] {
        let bad_parties = vec![
            ComputeParty {
                index: 0,
                label: "a".to_string(),
                commitment: bad_commit,
            },
            test_party(1, "b", "22"),
        ];
        assert_compute_err(
            Mechanism::AuctionV1,
            deal_id,
            &params,
            &bad_parties,
            &ok_inputs,
            &[None, None],
            EngineError::InvalidCommitment,
        );
    }
}

#[test]
fn compute_flip_negative_cases() {
    let deal_id = "d_0000000000000000000000000000000000000000000000000000000000000003";
    let parties = vec![test_party(0, "alice", "11"), test_party(1, "bob", "22")];
    let params = parse(br#"{"candidates":["alice","bob"],"pick":1}"#).expect("p");
    let inputs = [
        CanonValue::object(vec![CanonField::new(
            "nonce",
            CanonValue::string("11".repeat(32)),
        )]),
        CanonValue::object(vec![CanonField::new(
            "nonce",
            CanonValue::string("22".repeat(32)),
        )]),
    ];
    let s1 = "aa".repeat(32);
    let s2 = "bb".repeat(32);
    let ok_salts = [Some(s1.as_str()), Some(s2.as_str())];

    let utf8_too_long = "é".repeat(33); // 66 UTF-8 bytes > 64 bytes
    let too_many_cands: Vec<CanonValue> = (0..129)
        .map(|i| CanonValue::string(format!("c{i:03}")))
        .collect();
    let bad_param_cases = [
        parse(br#"{"candidates":["bob","alice"],"pick":1}"#).expect("unsorted"),
        parse(br#"{"candidates":["alice","alice"],"pick":1}"#).expect("dup"),
        parse(br#"{"candidates":["alice"],"pick":1}"#).expect("one"),
        parse(br#"{"candidates":["alice","bob"],"pick":"1"}"#).expect("str_pick"),
        parse(br#"{"candidates":["alice","bob"],"pick":null}"#).expect("null_pick"),
        parse(br#"{"candidates":["alice","bob"],"pick":0}"#).expect("pick0"),
        parse(br#"{"candidates":["alice","bob"],"pick":3}"#).expect("pick3"),
        parse(br#"{"pick":1}"#).expect("omitted_cands"),
        parse(br#"{"candidates":["","a"],"pick":1}"#).expect("empty_cand"),
        parse(br#"{"candidates":["a","b\nc"],"pick":1}"#).expect("ctrl_cand"),
        CanonValue::object(vec![
            CanonField::new(
                "candidates",
                CanonValue::Array(vec![
                    CanonValue::string("a"),
                    CanonValue::string(utf8_too_long),
                ]),
            ),
            CanonField::new("pick", CanonValue::int(1)),
        ]),
        CanonValue::object(vec![
            CanonField::new(
                "candidates",
                CanonValue::Array(vec![
                    CanonValue::string("a"),
                    CanonValue::string("b\u{202e}c"),
                ]),
            ),
            CanonField::new("pick", CanonValue::int(1)),
        ]),
        CanonValue::object(vec![CanonField::new(
            "candidates",
            CanonValue::Array(too_many_cands),
        )]),
    ];
    for bad_p in &bad_param_cases {
        assert_compute_err(
            Mechanism::FlipV1,
            deal_id,
            bad_p,
            &parties,
            &inputs,
            &ok_salts,
            EngineError::InvalidParams,
        );
    }

    for bad_salt in [
        "not-hex".to_string(),
        "aa".repeat(15),
        "aa".repeat(65),
        "AA".repeat(32),
    ] {
        assert_compute_err(
            Mechanism::FlipV1,
            deal_id,
            &params,
            &parties,
            &inputs,
            &[Some(bad_salt.as_str()), Some(s2.as_str())],
            EngineError::InvalidSalt,
        );
    }

    assert_compute_err(
        Mechanism::FlipV1,
        deal_id,
        &params,
        &parties,
        &inputs,
        &[None, Some(s2.as_str())],
        EngineError::InvalidInput,
    );
    assert_compute_err(
        Mechanism::FlipV1,
        deal_id,
        &params,
        &parties,
        &inputs,
        &[Some(s1.as_str())],
        EngineError::InvalidInput,
    );
    assert_compute_err(
        Mechanism::FlipV1,
        deal_id,
        &params,
        &parties,
        &inputs,
        &[Some(s1.as_str()), Some(s2.as_str()), Some(s1.as_str())],
        EngineError::InvalidInput,
    );
    assert_compute_err(
        Mechanism::FlipV1,
        deal_id,
        &params,
        &[test_party(0, "alice", "11"), test_party(2, "bob", "22")],
        &inputs,
        &ok_salts,
        EngineError::InvalidInput,
    );
    assert_compute_err(
        Mechanism::FlipV1,
        deal_id,
        &params,
        &[test_party(0, "alice", "11")],
        &[inputs[0].clone()],
        &[Some(s1.as_str())],
        EngineError::InvalidInput,
    );
    for bad_nonce in [
        "11".repeat(15),
        "11".repeat(65),
        "AA".repeat(32),
        "zz".repeat(16),
    ] {
        let bad_in = [
            CanonValue::object(vec![CanonField::new(
                "nonce",
                CanonValue::string(bad_nonce),
            )]),
            inputs[1].clone(),
        ];
        assert_compute_err(
            Mechanism::FlipV1,
            deal_id,
            &params,
            &parties,
            &bad_in,
            &ok_salts,
            EngineError::InvalidInput,
        );
    }

    let (res, _) = compute(
        Mechanism::FlipV1,
        deal_id,
        &parse(br#"{"candidates":["alice","bob"],"pick":2}"#).expect("pick_eq_len"),
        &parties,
        &inputs,
        &ok_salts,
    )
    .expect("pick == len");
    assert_eq!(
        res.get("selected")
            .and_then(|v| v.as_array())
            .map(|a| a.len()),
        Some(2)
    );
}

#[test]
fn auction_forward_with_bound_and_boundaries() {
    let deal_id = "d_0000000000000000000000000000000000000000000000000000000000000004";
    let two_parties = vec![test_party(0, "a", "11"), test_party(1, "b", "22")];
    let three_parties = vec![
        test_party(0, "a", "11"),
        test_party(1, "b", "22"),
        test_party(2, "c", "33"),
    ];

    let fwd_params = parse(br#"{"direction":"forward","unit":"USD","bound":100}"#).expect("fp");
    let mixed_inputs = [
        parse(br#"{"bid":50}"#).expect("b0"),
        parse(br#"{"bid":100}"#).expect("b1"),
        parse(br#"{"bid":150}"#).expect("b2"),
    ];
    let (res, _) = compute(
        Mechanism::AuctionV1,
        deal_id,
        &fwd_params,
        &three_parties,
        &mixed_inputs,
        &[None, None, None],
    )
    .expect("forward mixed");
    assert_eq!(res.get("outcome").and_then(|v| v.as_str()), Some("awarded"));
    assert_eq!(res.get("winner_index").and_then(|v| v.as_int()), Some(2));
    assert_eq!(res.get("price").and_then(|v| v.as_int()), Some(150));
    assert_eq!(res.get("bid_count").and_then(|v| v.as_int()), Some(3));
    assert_eq!(
        res.get("qualifying_count").and_then(|v| v.as_int()),
        Some(2)
    );

    let all_below = [
        parse(br#"{"bid":50}"#).expect("b0"),
        parse(br#"{"bid":99}"#).expect("b1"),
    ];
    let (no_award, _) = compute(
        Mechanism::AuctionV1,
        deal_id,
        &fwd_params,
        &two_parties,
        &all_below,
        &[None, None],
    )
    .expect("forward no_award");
    assert_eq!(
        no_award.get("outcome").and_then(|v| v.as_str()),
        Some("no_award")
    );
    assert_eq!(
        no_award.get("qualifying_count").and_then(|v| v.as_int()),
        Some(0)
    );
    assert_eq!(no_award.get("bid_count").and_then(|v| v.as_int()), Some(2));
    assert!(matches!(no_award.get("winner"), Some(CanonValue::Null)));
    assert!(matches!(no_award.get("price"), Some(CanonValue::Null)));

    let u_params = parse(br#"{"unit":"USD"}"#).expect("u");
    for b in [0, MAX_BID] {
        let s_in = [
            CanonValue::object(vec![CanonField::new("bound", CanonValue::int(b))]),
            CanonValue::object(vec![CanonField::new("bound", CanonValue::int(b))]),
        ];
        let (s_res, _) = compute(
            Mechanism::SettleV1,
            deal_id,
            &u_params,
            &two_parties,
            &s_in,
            &[None, None],
        )
        .expect("settle boundary");
        assert_eq!(s_res.get("price").and_then(|v| v.as_int()), Some(b));

        let a_p = CanonValue::object(vec![
            CanonField::new("direction", CanonValue::string("reverse")),
            CanonField::new("unit", CanonValue::string("USD")),
            CanonField::new("bound", CanonValue::int(b)),
        ]);
        let a_in = [
            CanonValue::object(vec![CanonField::new("bid", CanonValue::int(b))]),
            CanonValue::object(vec![CanonField::new("bid", CanonValue::int(b))]),
        ];
        let (a_res, _) = compute(
            Mechanism::AuctionV1,
            deal_id,
            &a_p,
            &two_parties,
            &a_in,
            &[None, None],
        )
        .expect("auction boundary");
        assert_eq!(a_res.get("price").and_then(|v| v.as_int()), Some(b));
    }
}

#[test]
fn validate_params_normalization_jcs() {
    let two = validate_parties(
        Mechanism::AuctionV1,
        parse(br#"[{"label":"a"},{"label":"b"}]"#)
            .expect("p")
            .as_array()
            .expect("a"),
    )
    .expect("two");

    let a_norm = validate_params(
        Mechanism::AuctionV1,
        &two,
        &parse(br#"{"direction":"forward","unit":"USD","bound":500,"item":"widget"}"#).expect("a"),
    )
    .expect("a_norm");
    assert_eq!(
        String::from_utf8(a_norm.to_jcs()).expect("utf8"),
        r#"{"bound":500,"direction":"forward","item":"widget","min_commits":2,"unit":"USD"}"#
    );

    let s_parties = validate_parties(
        Mechanism::SettleV1,
        parse(br#"[{"label":"buyer","role":"buyer"},{"label":"seller","role":"seller"}]"#)
            .expect("p")
            .as_array()
            .expect("a"),
    )
    .expect("s_parties");
    let s_norm = validate_params(
        Mechanism::SettleV1,
        &s_parties,
        &parse(br#"{"unit":"USD","item":"escrow"}"#).expect("s"),
    )
    .expect("s_norm");
    assert_eq!(
        String::from_utf8(s_norm.to_jcs()).expect("utf8"),
        r#"{"item":"escrow","unit":"USD"}"#
    );

    let f_parties = validate_parties(
        Mechanism::FlipV1,
        parse(r#"[{"label":"zoe"},{"label":"élan"},{"label":"amy"}]"#.as_bytes())
            .expect("p")
            .as_array()
            .expect("a"),
    )
    .expect("f_parties");
    let f_norm = validate_params(
        Mechanism::FlipV1,
        &f_parties,
        &parse(br#"{}"#).expect("empty"),
    )
    .expect("f_norm");
    assert_eq!(
        String::from_utf8(f_norm.to_jcs()).expect("utf8"),
        r#"{"candidates":["amy","zoe","élan"],"pick":1}"#
    );
}

#[test]
fn validate_parties_boundaries() {
    let one = parse(br#"[{"label":"a"}]"#).expect("one");
    let three = parse(br#"[{"label":"a"},{"label":"b"},{"label":"c"}]"#).expect("three");
    let sixty_five: Vec<CanonValue> = (0..65)
        .map(|i| {
            CanonValue::object(vec![CanonField::new(
                "label",
                CanonValue::string(format!("p{i}")),
            )])
        })
        .collect();

    for mech in [Mechanism::AuctionV1, Mechanism::SettleV1, Mechanism::FlipV1] {
        assert_eq!(
            validate_parties(mech, one.as_array().expect("a")).err(),
            Some(EngineError::InvalidParams)
        );
    }
    assert_eq!(
        validate_parties(Mechanism::SettleV1, three.as_array().expect("a")).err(),
        Some(EngineError::InvalidParams)
    );
    for mech in [Mechanism::AuctionV1, Mechanism::FlipV1] {
        assert_eq!(
            validate_parties(mech, &sixty_five).err(),
            Some(EngineError::InvalidParams)
        );
    }

    let missing_role = parse(br#"[{"label":"a"},{"label":"b"}]"#).expect("mr");
    let bad_role =
        parse(br#"[{"label":"a","role":"arbiter"},{"label":"b","role":"seller"}]"#).expect("br");
    for raw in [missing_role, bad_role] {
        assert_eq!(
            validate_parties(Mechanism::SettleV1, raw.as_array().expect("a")).err(),
            Some(EngineError::RoleNotAllowed)
        );
    }

    let too_long = "a".repeat(65);
    for bad in ["", "   ", " a", too_long.as_str(), "a\nb", "a\u{202e}b"] {
        let arr = vec![
            CanonValue::object(vec![CanonField::new("label", CanonValue::string(bad))]),
            CanonValue::object(vec![CanonField::new("label", CanonValue::string("ok"))]),
        ];
        assert_eq!(
            validate_parties(Mechanism::AuctionV1, &arr).err(),
            Some(EngineError::InvalidParams)
        );
    }
}

#[test]
fn min_commits_of_and_commitment() {
    assert_eq!(
        min_commits_of(
            Mechanism::AuctionV1,
            &parse(br#"{"min_commits":3}"#).expect("mc3"),
            4
        ),
        3
    );
    assert_eq!(
        min_commits_of(Mechanism::AuctionV1, &parse(br#"{}"#).expect("e"), 4),
        2
    );
    assert_eq!(
        min_commits_of(Mechanism::AuctionV1, &parse(br#"{}"#).expect("e"), 1),
        1
    );
    assert_eq!(
        min_commits_of(
            Mechanism::AuctionV1,
            &parse(br#"{"min_commits":0}"#).expect("mc0"),
            4
        ),
        2
    );
    assert_eq!(
        min_commits_of(
            Mechanism::AuctionV1,
            &parse(br#"{"min_commits":5}"#).expect("mc5"),
            4
        ),
        2
    );
    assert_eq!(
        min_commits_of(
            Mechanism::SettleV1,
            &parse(br#"{"min_commits":1}"#).expect("s"),
            2
        ),
        2
    );
    assert_eq!(
        min_commits_of(
            Mechanism::FlipV1,
            &parse(br#"{"min_commits":2}"#).expect("f"),
            5
        ),
        5
    );

    let flip_in = CanonValue::object(vec![CanonField::new(
        "nonce",
        CanonValue::string("11".repeat(32)),
    )]);
    assert_eq!(
        commitment(&flip_in, &"bb".repeat(32)).expect("commit"),
        "sha256:1b577ba35be69350195f6b13cd9e8f42050dc0b7590d62efb6af9ec1473877be"
    );
    for bad_salt in ["aa".repeat(15), "aa".repeat(65), "AA".repeat(32)] {
        assert_eq!(
            commitment(&flip_in, &bad_salt).err(),
            Some(EngineError::InvalidSalt)
        );
    }
}

#[test]
fn duplicate_keys_and_deal_id_guards() {
    let deal_id = "d_0000000000000000000000000000000000000000000000000000000000000005";
    let two_parties = vec![test_party(0, "a", "11"), test_party(1, "b", "22")];

    let dup_party_arr = vec![
        CanonValue::object(vec![
            CanonField::new("label", CanonValue::string("a")),
            CanonField::new("label", CanonValue::string("b")),
        ]),
        CanonValue::object(vec![CanonField::new("label", CanonValue::string("c"))]),
    ];
    assert_eq!(
        validate_parties(Mechanism::AuctionV1, &dup_party_arr).err(),
        Some(EngineError::InvalidParams)
    );

    let specs = validate_parties(
        Mechanism::AuctionV1,
        parse(br#"[{"label":"a"},{"label":"b"}]"#)
            .expect("p")
            .as_array()
            .expect("a"),
    )
    .expect("specs");
    let dup_params = CanonValue::object(vec![
        CanonField::new("unit", CanonValue::string("USD")),
        CanonField::new("unit", CanonValue::string("EUR")),
    ]);
    assert_eq!(
        validate_params(Mechanism::SettleV1, &specs, &dup_params).err(),
        Some(EngineError::InvalidParams)
    );
    let dup_input = CanonValue::object(vec![
        CanonField::new("bid", CanonValue::int(10)),
        CanonField::new("bid", CanonValue::int(20)),
    ]);
    assert_eq!(
        validate_input(Mechanism::AuctionV1, &CanonValue::Null, &dup_input).err(),
        Some(EngineError::InvalidInput)
    );

    let settle_ok_inputs = [
        CanonValue::object(vec![CanonField::new("bound", CanonValue::int(10))]),
        CanonValue::object(vec![CanonField::new("bound", CanonValue::int(5))]),
    ];
    assert_compute_err(
        Mechanism::SettleV1,
        deal_id,
        &dup_params,
        &two_parties,
        &settle_ok_inputs,
        &[None, None],
        EngineError::InvalidParams,
    );
    assert_compute_err(
        Mechanism::AuctionV1,
        deal_id,
        &parse(br#"{"direction":"reverse","unit":"USD"}"#).expect("p"),
        &two_parties,
        &[dup_input, parse(br#"{"bid":10}"#).expect("b")],
        &[None, None],
        EngineError::InvalidInput,
    );

    let n32 = "11".repeat(32);
    let u_params = parse(br#"{"unit":"USD"}"#).expect("u");
    for bad_id in [
        "0000000000000000000000000000000000000000000000000000000000000005",
        "d_1234",
        &format!("d_{}", "AA".repeat(32)),
    ] {
        assert_compute_err(
            Mechanism::SettleV1,
            bad_id,
            &u_params,
            &two_parties,
            &settle_ok_inputs,
            &[None, None],
            EngineError::InvalidInput,
        );
        assert_eq!(
            flip_entropy(bad_id, &[n32.as_str()]).err(),
            Some(EngineError::InvalidInput)
        );
    }

    let too_many_nonces = vec![n32.as_str(); 65];
    assert_eq!(
        flip_entropy(deal_id, &too_many_nonces).err(),
        Some(EngineError::InvalidInput)
    );
    let oversized_nonce = "aa".repeat(65);
    assert_eq!(
        flip_entropy(deal_id, &[oversized_nonce.as_str()]).err(),
        Some(EngineError::InvalidInput)
    );
}

#[test]
fn overlap_negative_and_jcs_len() {
    let two = parse(br#"[{"label":"a"},{"label":"b"}]"#)
        .expect("p")
        .as_array()
        .expect("a")
        .to_vec();
    let specs = validate_parties(Mechanism::OverlapV1, &two).expect("2 parties");
    assert_eq!(
        validate_parties(
            Mechanism::OverlapV1,
            parse(br#"[{"label":"a"},{"label":"b"},{"label":"c"}]"#)
                .expect("3")
                .as_array()
                .expect("arr")
        )
        .err(),
        Some(EngineError::InvalidParams)
    );
    assert_eq!(
        validate_parties(
            Mechanism::OverlapV1,
            parse(br#"[{"label":"a","role":"buyer"},{"label":"b"}]"#)
                .expect("r")
                .as_array()
                .expect("arr")
        )
        .err(),
        Some(EngineError::RoleNotAllowed)
    );
    for bad_p in [
        r#"{}"#,
        r#"{"mode":"all","max_items":10}"#,
        r#"{"mode":"exists","max_items":0}"#,
        r#"{"mode":"exists","max_items":1001}"#,
        r#"{"mode":"exists","max_items":10,"extra":1}"#,
    ] {
        assert_eq!(
            validate_params(
                Mechanism::OverlapV1,
                &specs,
                &parse(bad_p.as_bytes()).expect("p")
            )
            .err(),
            Some(EngineError::InvalidParams)
        );
    }
    let ok_p = parse(br#"{"mode":"count","max_items":2}"#).expect("okp");
    let norm = validate_params(Mechanism::OverlapV1, &specs, &ok_p).expect("norm");
    let item_p = validate_params(
        Mechanism::OverlapV1,
        &specs,
        &parse(br#"{"mode":"exists","max_items":2,"item":"conflict check"}"#).expect("ip"),
    )
    .expect("item ok");
    assert_eq!(
        item_p.get("item").and_then(|v| v.as_str()),
        Some("conflict check")
    );
    for bad_item in ["", "   ", "bad\x07item", "bad\u{202e}item"] {
        let raw = format!(
            r#"{{"mode":"exists","max_items":2,"item":{}}}"#,
            CanonValue::string(bad_item)
                .to_jcs()
                .iter()
                .map(|&b| b as char)
                .collect::<String>()
        );
        assert_eq!(
            validate_params(
                Mechanism::OverlapV1,
                &specs,
                &parse(raw.as_bytes()).expect("p")
            )
            .err(),
            Some(EngineError::InvalidParams)
        );
    }
    let long_item = format!(
        r#"{{"mode":"exists","max_items":2,"item":"{}"}}"#,
        "x".repeat(257)
    );
    assert_eq!(
        validate_params(
            Mechanism::OverlapV1,
            &specs,
            &parse(long_item.as_bytes()).expect("li")
        )
        .err(),
        Some(EngineError::InvalidParams)
    );
    let t1 = "00".repeat(31) + "01";
    let t2 = "00".repeat(31) + "02";
    let t3 = "00".repeat(31) + "03";
    for bad_in in [
        format!(r#"{{"tags":["{t2}","{t1}"]}}"#),
        format!(r#"{{"tags":["{t1}","{t1}"]}}"#),
        format!(r#"{{"tags":["{}"]}}"#, "AA".repeat(32)),
        format!(r#"{{"tags":["{}"]}}"#, "aa".repeat(31)),
        format!(r#"{{"tags":["{}"]}}"#, "aa".repeat(33)),
        format!(r#"{{"tags":["{t1}","{t2}","{t3}"]}}"#),
        r#"{"tags":[1]}"#.to_string(),
        format!(r#"{{"tags":["{t1}"],"extra":1}}"#),
    ] {
        assert_eq!(
            validate_input(
                Mechanism::OverlapV1,
                &norm,
                &parse(bad_in.as_bytes()).expect("in")
            )
            .err(),
            Some(EngineError::InvalidInput)
        );
    }
    let deal_id = "d_41c9e072ab1388f01234567890abcdef41c9e072ab1388f01234567890abcdef";
    let parties = vec![
        ComputeParty {
            index: 0,
            label: "a".into(),
            commitment: format!("sha256:{}", "11".repeat(32)),
        },
        ComputeParty {
            index: 1,
            label: "b".into(),
            commitment: format!("sha256:{}", "22".repeat(32)),
        },
    ];
    let bad_in = parse(format!(r#"{{"tags":["{t2}","{t1}"]}}"#).as_bytes()).expect("bad");
    assert_compute_err(
        Mechanism::OverlapV1,
        deal_id,
        &parse(br#"{"mode":"exists","max_items":0}"#).expect("bp"),
        &parties,
        &[bad_in.clone(), bad_in],
        &[None, None],
        EngineError::InvalidParams,
    );

    // Verify CanonValue::jcs_len() matches to_jcs().len() across all variants.
    for sample in [
        "null",
        "true",
        "false",
        "0",
        "-9223372036854775808",
        "18446744073709551615",
        r#""""#,
        r#""hello\n\t\b\f\r\"\\ \u0000\u001f \uD83D\uDE00""#,
        r#"[1,2,{"b":"é","a":[]}]"#,
        r#"{"z":1,"a":{"k":"v"}}"#,
    ] {
        let v = parse(sample.as_bytes()).expect("sample");
        assert_eq!(
            v.jcs_len(),
            v.to_jcs().len(),
            "jcs_len mismatch on {sample}"
        );
    }
}
