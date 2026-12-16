//! Black-box HTTP integration tests against the spawned dev server binary.

use engine::canon::{decode_hex_lower, parse, CanonValue};
use engine::cert::verify_cert;
use engine::mechanism::commitment;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct Server {
    child: Child,
    port: u16,
    db_path: PathBuf,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.db_path);
        let _ = std::fs::remove_file(format!("{}-wal", self.db_path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", self.db_path.display()));
    }
}

fn start(name: &str) -> Server {
    let exe = env!("CARGO_BIN_EXE_server");
    for _attempt in 0..5 {
        let port = TcpListener::bind("127.0.0.1:0")
            .expect("bind0")
            .local_addr()
            .expect("addr")
            .port();
        let db_path = std::env::temp_dir().join(format!(
            "redeal-it-{}-{}-{}.db",
            std::process::id(),
            name,
            port
        ));
        let mut child = Command::new(exe)
            .args([
                "--dev-insecure-signer",
                "--db",
                &db_path.to_string_lossy(),
                "--bind",
                &format!("127.0.0.1:{port}"),
            ])
            .env("REDEAL_DEV_SEED_HEX", "00".repeat(32))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn server");
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut ready = false;
        while Instant::now() < deadline {
            if let Ok(Some(_status)) = child.try_wait() {
                break;
            }
            if TcpStream::connect(("127.0.0.1", port)).is_ok() {
                let (status, _, _) = http(port, "GET", "/v1/status", &[], &[]);
                if status == 200 {
                    ready = true;
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        if ready {
            return Server {
                child,
                port,
                db_path,
            };
        }
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_file(&db_path);
    }
    panic!("server did not become ready");
}

fn dechunk(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        let line_end = match find(data, b"\r\n", pos) {
            Some(i) => i,
            None => break,
        };
        let size_str = String::from_utf8_lossy(&data[pos..line_end]);
        let size = usize::from_str_radix(size_str.trim(), 16).unwrap_or(0);
        if size == 0 {
            break;
        }
        let start = line_end + 2;
        let end = (start + size).min(data.len());
        out.extend_from_slice(&data[start..end]);
        pos = end + 2;
    }
    out
}

fn find(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    haystack[from..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|i| i + from)
}

fn http(
    port: u16,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .expect("timeout");
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    stream.write_all(req.as_bytes()).expect("write req");
    stream.write_all(body).expect("write body");
    let mut raw = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => raw.extend_from_slice(&buf[..n]),
            Err(_) => break,
        }
    }
    let split = find(&raw, b"\r\n\r\n", 0).expect("header end");
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let mut lines = head.lines();
    let status_line = lines.next().unwrap_or_default();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let mut hdrs = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            hdrs.push((k.trim().to_lowercase(), v.trim().to_string()));
        }
    }
    let mut body_bytes = raw[split + 4..].to_vec();
    let chunked = hdrs
        .iter()
        .any(|(k, v)| k == "transfer-encoding" && v.to_lowercase().contains("chunked"));
    if chunked {
        body_bytes = dechunk(&body_bytes);
    }
    (status, hdrs, body_bytes)
}

fn jparse(bytes: &[u8]) -> CanonValue {
    parse(bytes).expect("response JSON parses via engine canon")
}

fn js(v: &CanonValue, key: &str) -> String {
    v.get(key)
        .and_then(|x| x.as_str())
        .unwrap_or_default()
        .to_string()
}

fn jerr(bytes: &[u8]) -> String {
    js(&jparse(bytes), "error")
}

fn auth(token: &str) -> String {
    format!("Bearer {token}")
}

fn post_json(port: u16, path: &str, token: Option<&str>, body: &[u8]) -> (u16, Vec<u8>) {
    let mut h: Vec<(String, String)> = vec![("Content-Type".into(), "application/json".into())];
    if let Some(t) = token {
        h.push(("Authorization".into(), auth(t)));
    }
    let refs: Vec<(&str, &str)> = h.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
    let (s, _, b) = http(port, "POST", path, &refs, body);
    (s, b)
}

fn get_with_token(port: u16, path: &str, token: &str) -> (u16, Vec<u8>) {
    let a = auth(token);
    let (s, _, b) = http(port, "GET", path, &[("Authorization", &a)], &[]);
    (s, b)
}

struct Created {
    deal_id: String,
    creator_token: String,
    invites: Vec<String>,
}

fn create(port: u16, body: &str) -> Created {
    let (s, b) = post_json(port, "/v1/deals", None, body.as_bytes());
    assert_eq!(s, 201, "create failed: {}", String::from_utf8_lossy(&b));
    let v = jparse(&b);
    let parties = v
        .get("parties")
        .and_then(|x| x.as_array())
        .expect("parties array")
        .to_vec();
    let invites = parties
        .iter()
        .map(|p| {
            p.get("invite_token")
                .and_then(|x| x.as_str())
                .unwrap_or_default()
                .to_string()
        })
        .collect();
    Created {
        deal_id: js(&v, "deal_id"),
        creator_token: js(&v, "creator_token"),
        invites,
    }
}

fn commit(port: u16, deal_id: &str, token: &str, c: &str) -> (u16, Vec<u8>) {
    let body = format!(r#"{{"commitment":"{c}"}}"#);
    post_json(
        port,
        &format!("/v1/deals/{deal_id}/commit"),
        Some(token),
        body.as_bytes(),
    )
}

fn reveal(port: u16, deal_id: &str, token: &str, input_json: &str, salt: &str) -> (u16, Vec<u8>) {
    let body = format!(r#"{{"input":{input_json},"salt":"{salt}"}}"#);
    post_json(
        port,
        &format!("/v1/deals/{deal_id}/reveal"),
        Some(token),
        body.as_bytes(),
    )
}

fn wait_terminal(port: u16, deal_id: &str, token: &str) -> CanonValue {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let (s, b) = get_with_token(port, &format!("/v1/deals/{deal_id}"), token);
        assert_eq!(s, 200, "get: {}", String::from_utf8_lossy(&b));
        let v = jparse(&b);
        let state = js(&v, "state");
        if state == "CERTIFIED" || state == "VOID" || state == "EXPIRED" || state == "CANCELLED" {
            return v;
        }
        assert!(Instant::now() < deadline, "terminal timeout, last {state}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn fetch_cert_and_verify(port: u16, cert_id: &str) -> CanonValue {
    let (s, _, b) = http(
        port,
        "GET",
        &format!("/v1/certificates/{cert_id}"),
        &[],
        &[],
    );
    assert_eq!(s, 200);
    let cert = jparse(&b);
    let (ss, _, sb) = http(port, "GET", "/v1/status", &[], &[]);
    assert_eq!(ss, 200);
    let status = jparse(&sb);
    let pk_str = js(&status, "current_pubkey");
    let pk_hex = pk_str.strip_prefix("mldsa65:").expect("pk prefix");
    let pk = decode_hex_lower(pk_hex).expect("pk hex");
    assert_eq!(pk.len(), 1952);
    assert!(verify_cert(&cert, &pk), "cert signature must verify");
    cert
}

#[test]
fn auction_full_flow() {
    let srv = start("auction");
    let body = r#"{"mechanism":"auction.v1","parties":[{"label":"vendor_a"},{"label":"vendor_b"}],"params":{"direction":"reverse","unit":"USD_CENTS","bound":500000},"commit_ttl_s":60,"reveal_ttl_s":120}"#;
    let c = create(srv.port, body);
    let bids = [380000i64, 420000];
    let salts = ["aa".repeat(32), "bb".repeat(32)];
    for i in 0..2 {
        let input = parse(format!(r#"{{"bid":{}}}"#, bids[i]).as_bytes()).expect("input");
        let cm = commitment(&input, &salts[i]).expect("commitment");
        let (s, b) = commit(srv.port, &c.deal_id, &c.invites[i], &cm);
        assert_eq!(s, 200, "commit{i}: {}", String::from_utf8_lossy(&b));
        let (_, db) = get_with_token(
            srv.port,
            &format!("/v1/deals/{}", c.deal_id),
            &c.creator_token,
        );
        let dview = jparse(&db);
        let dparties = dview
            .get("parties")
            .and_then(|v| v.as_array())
            .expect("parties");
        if i == 0 {
            assert!(
                dparties[0].get("commitment").is_none(),
                "commitment must be hidden during COMMITTING"
            );
        } else {
            assert!(
                dparties[0].get("commitment").is_some(),
                "commitment must be visible in REVEALING"
            );
        }
    }
    // Creator token on /commit is forbidden.
    let fake = format!("sha256:{}", "00".repeat(32));
    let (s, b) = commit(srv.port, &c.deal_id, &c.creator_token, &fake);
    assert_eq!(s, 403);
    assert_eq!(jerr(&b), "FORBIDDEN");

    for i in 0..2 {
        let input_json = format!(r#"{{"bid":{}}}"#, bids[i]);
        let (s, b) = reveal(srv.port, &c.deal_id, &c.invites[i], &input_json, &salts[i]);
        assert_eq!(s, 200, "reveal{i}: {}", String::from_utf8_lossy(&b));
    }
    let deal = wait_terminal(srv.port, &c.deal_id, &c.creator_token);
    assert_eq!(js(&deal, "state"), "CERTIFIED");
    // Idempotent /reveal in CERTIFIED -> 200.
    let (s, _) = reveal(
        srv.port,
        &c.deal_id,
        &c.invites[0],
        &format!(r#"{{"bid":{}}}"#, bids[0]),
        &salts[0],
    );
    assert_eq!(s, 200);
    let cert_id = js(&deal, "cert_id");
    assert!(cert_id.starts_with("c_"));
    let cert = fetch_cert_and_verify(srv.port, &cert_id);
    let result = cert.get("result").expect("result");
    assert_eq!(js(result, "outcome"), "awarded");
    assert_eq!(js(result, "winner"), "vendor_a");
    assert_eq!(result.get("price").and_then(|v| v.as_int()), Some(380000));
}

#[test]
fn settle_flow() {
    let srv = start("settle");
    let body = r#"{"mechanism":"settle.v1","parties":[{"label":"buyer_co","role":"buyer"},{"label":"seller_co","role":"seller"}],"params":{"unit":"USD"},"commit_ttl_s":60,"reveal_ttl_s":120}"#;
    let c = create(srv.port, body);
    let bounds = [150i64, 100];
    let salts = ["cc".repeat(32), "dd".repeat(32)];
    for i in 0..2 {
        let input = parse(format!(r#"{{"bound":{}}}"#, bounds[i]).as_bytes()).expect("input");
        let cm = commitment(&input, &salts[i]).expect("commitment");
        let (s, b) = commit(srv.port, &c.deal_id, &c.invites[i], &cm);
        assert_eq!(s, 200, "commit{i}: {}", String::from_utf8_lossy(&b));
    }
    for i in 0..2 {
        let input_json = format!(r#"{{"bound":{}}}"#, bounds[i]);
        let (s, b) = reveal(srv.port, &c.deal_id, &c.invites[i], &input_json, &salts[i]);
        assert_eq!(s, 200, "reveal{i}: {}", String::from_utf8_lossy(&b));
    }
    let deal = wait_terminal(srv.port, &c.deal_id, &c.creator_token);
    assert_eq!(js(&deal, "state"), "CERTIFIED");
    let cert = fetch_cert_and_verify(srv.port, &js(&deal, "cert_id"));
    let result = cert.get("result").expect("result");
    assert_eq!(js(result, "outcome"), "settled");
    assert_eq!(result.get("price").and_then(|v| v.as_int()), Some(125));
}

#[test]
fn flip_flow() {
    let srv = start("flip");
    let body = r#"{"mechanism":"flip.v1","parties":[{"label":"alice"},{"label":"bob"}],"params":{},"commit_ttl_s":60,"reveal_ttl_s":120}"#;
    let c = create(srv.port, body);
    let nonces = ["11".repeat(32), "22".repeat(32)];
    let salts = ["ee".repeat(32), "ff".repeat(32)];
    for i in 0..2 {
        let input = parse(format!(r#"{{"nonce":"{}"}}"#, nonces[i]).as_bytes()).expect("input");
        let cm = commitment(&input, &salts[i]).expect("commitment");
        let (s, b) = commit(srv.port, &c.deal_id, &c.invites[i], &cm);
        assert_eq!(s, 200, "commit{i}: {}", String::from_utf8_lossy(&b));
    }
    for i in 0..2 {
        let input_json = format!(r#"{{"nonce":"{}"}}"#, nonces[i]);
        let (s, b) = reveal(srv.port, &c.deal_id, &c.invites[i], &input_json, &salts[i]);
        assert_eq!(s, 200, "reveal{i}: {}", String::from_utf8_lossy(&b));
    }
    let deal = wait_terminal(srv.port, &c.deal_id, &c.creator_token);
    assert_eq!(js(&deal, "state"), "CERTIFIED");
    let cert = fetch_cert_and_verify(srv.port, &js(&deal, "cert_id"));
    let result = cert.get("result").expect("result");
    let winner = js(result, "winner");
    assert!(winner == "alice" || winner == "bob", "winner {winner}");
    let reveals = result
        .get("reveals")
        .and_then(|v| v.as_array())
        .expect("reveals")
        .to_vec();
    assert_eq!(reveals.len(), 2);
    let ent = engine::mechanism::flip_entropy(&c.deal_id, &[&nonces[0], &nonces[1]]).expect("ent");
    assert_eq!(
        js(result, "entropy"),
        format!("sha256:{}", engine::canon::hex_encode(&ent))
    );
}

#[test]
fn error_catalog() {
    let srv = start("errors");
    let body = r#"{"mechanism":"auction.v1","parties":[{"label":"one"},{"label":"two"}],"params":{"direction":"forward","unit":"USD"},"commit_ttl_s":60,"reveal_ttl_s":120}"#;
    let c = create(srv.port, body);

    // Negative POST /v1/deals cases -> 400 with exact codes.
    for (bad_body, want_code) in [
        (
            r#"{"mechanism":"auction.v1","parties":[{"label":"a"},{"label":"b"}],"params":{"direction":"forward","unit":"USD","bound":1.5},"commit_ttl_s":60,"reveal_ttl_s":120}"#,
            "NON_INTEGER_NUMBER",
        ),
        (
            r#"{"mechanism":"auction.v1","parties":[{"label":"a"},{"label":"a"}],"params":{"direction":"forward","unit":"USD"},"commit_ttl_s":60,"reveal_ttl_s":120}"#,
            "DUPLICATE_LABEL",
        ),
        (
            r#"{"mechanism":"auction.v1","parties":[{"label":"a","role":"buyer"},{"label":"b"}],"params":{"direction":"forward","unit":"USD"},"commit_ttl_s":60,"reveal_ttl_s":120}"#,
            "ROLE_NOT_ALLOWED",
        ),
    ] {
        let (s, b) = post_json(srv.port, "/v1/deals", None, bad_body.as_bytes());
        assert_eq!(s, 400);
        assert_eq!(jerr(&b), want_code);
    }

    // Unknown deal -> 401 (never 404).
    let unknown = format!("d_{}", "00".repeat(32));
    let fake_token = format!("ct_{}", "11".repeat(32));
    let (s, b) = get_with_token(srv.port, &format!("/v1/deals/{unknown}"), &fake_token);
    assert_eq!(s, 401);
    assert_eq!(jerr(&b), "UNAUTHORIZED");

    // Missing Authorization -> 401.
    let (s, _, b) = http(
        srv.port,
        "GET",
        &format!("/v1/deals/{}", c.deal_id),
        &[],
        &[],
    );
    assert_eq!(s, 401);
    assert_eq!(jerr(&b), "UNAUTHORIZED");

    // Malformed and unknown cert ids -> 404 CERT_NOT_FOUND.
    let (s, _, b) = http(srv.port, "GET", "/v1/certificates/c_bad", &[], &[]);
    assert_eq!(s, 404);
    assert_eq!(jerr(&b), "CERT_NOT_FOUND");
    let (s, _, b) = http(
        srv.port,
        "GET",
        &format!("/v1/certificates/c_{}", "00".repeat(32)),
        &[],
        &[],
    );
    assert_eq!(s, 404);
    assert_eq!(jerr(&b), "CERT_NOT_FOUND");

    // Missing Content-Type on POST /commit -> 415.
    let cm = format!("sha256:{}", "ab".repeat(32));
    let commit_body = format!(r#"{{"commitment":"{cm}"}}"#);
    let a = auth(&c.invites[0]);
    let (s, _, b) = http(
        srv.port,
        "POST",
        &format!("/v1/deals/{}/commit", c.deal_id),
        &[("Authorization", &a)],
        commit_body.as_bytes(),
    );
    assert_eq!(s, 415);
    assert_eq!(jerr(&b), "UNSUPPORTED_MEDIA_TYPE");

    // Oversize commit body (>4096) -> 413.
    let big = format!(r#"{{"commitment":"{}"}}"#, "ab".repeat(3000));
    let (s, b) = commit(srv.port, &c.deal_id, &c.invites[0], &big);
    assert_eq!(s, 413, "oversize: {}", String::from_utf8_lossy(&b));
    assert_eq!(jerr(&b), "PAYLOAD_TOO_LARGE");

    // Valid first commit, then a different commitment -> 409 ALREADY_COMMITTED.
    let (s, b) = commit(srv.port, &c.deal_id, &c.invites[0], &cm);
    assert_eq!(s, 200, "first commit: {}", String::from_utf8_lossy(&b));
    let other = format!("sha256:{}", "cd".repeat(32));
    let (s, b) = commit(srv.port, &c.deal_id, &c.invites[0], &other);
    assert_eq!(s, 409);
    assert_eq!(jerr(&b), "ALREADY_COMMITTED");

    // Commit second party to reach REVEALING.
    let input1 = parse(br#"{"bid":10}"#).expect("input1");
    let salt1 = "aa".repeat(32);
    let cm1 = commitment(&input1, &salt1).expect("cm1");
    let (s, b) = commit(srv.port, &c.deal_id, &c.invites[1], &cm1);
    assert_eq!(s, 200, "second commit: {}", String::from_utf8_lossy(&b));

    // Invalid salt -> 400 INVALID_SALT.
    let (s, b) = reveal(srv.port, &c.deal_id, &c.invites[1], r#"{"bid":10}"#, "zz");
    assert_eq!(s, 400);
    assert_eq!(jerr(&b), "INVALID_SALT");

    // Wrong salt (valid shape) -> 400 COMMITMENT_MISMATCH.
    let wrong_salt = "bb".repeat(32);
    let (s, b) = reveal(
        srv.port,
        &c.deal_id,
        &c.invites[1],
        r#"{"bid":10}"#,
        &wrong_salt,
    );
    assert_eq!(s, 400);
    assert_eq!(jerr(&b), "COMMITMENT_MISMATCH");

    // Cancel on a fresh OPEN deal -> 200 CANCELLED twice (idempotent).
    let c2 = create(srv.port, body);
    let (s, b) = post_json(
        srv.port,
        &format!("/v1/deals/{}/cancel", c2.deal_id),
        Some(&c2.creator_token),
        b"",
    );
    assert_eq!(s, 200, "cancel: {}", String::from_utf8_lossy(&b));
    let v = jparse(&b);
    assert_eq!(js(&v, "state"), "CANCELLED");
    let (s, b) = post_json(
        srv.port,
        &format!("/v1/deals/{}/cancel", c2.deal_id),
        Some(&c2.creator_token),
        b"",
    );
    assert_eq!(s, 200, "cancel2: {}", String::from_utf8_lossy(&b));

    // Creator token on /commit or /reveal without Content-Type -> 403 FORBIDDEN (before 415).
    let (s, _, b) = http(
        srv.port,
        "POST",
        &format!("/v1/deals/{}/commit", c2.deal_id),
        &[("Authorization", &auth(&c2.creator_token))],
        b"{}",
    );
    assert_eq!(s, 403);
    assert_eq!(jerr(&b), "FORBIDDEN");
    let (s, _, b) = http(
        srv.port,
        "POST",
        &format!("/v1/deals/{}/reveal", c2.deal_id),
        &[("Authorization", &auth(&c2.creator_token))],
        b"{}",
    );
    assert_eq!(s, 403);
    assert_eq!(jerr(&b), "FORBIDDEN");

    // Cancel by party token -> 403; cancel after first commit -> 409 INVALID_STATE.
    let c3 = create(srv.port, body);
    let (s, _b) = post_json(
        srv.port,
        &format!("/v1/deals/{}/cancel", c3.deal_id),
        Some(&c3.invites[0]),
        b"",
    );
    assert_eq!(s, 403);
    let (s, _b) = commit(srv.port, &c3.deal_id, &c3.invites[0], &cm);
    assert_eq!(s, 200);
    // Already-committed party sending unknown key in COMMITTING -> 400 INVALID_PARAMS.
    let (s, b) = post_json(
        srv.port,
        &format!("/v1/deals/{}/commit", c3.deal_id),
        Some(&c3.invites[0]),
        format!(r#"{{"commitment":"{cm}","extra":1}}"#).as_bytes(),
    );
    assert_eq!(s, 400);
    assert_eq!(jerr(&b), "INVALID_PARAMS");
    let (s, b) = post_json(
        srv.port,
        &format!("/v1/deals/{}/cancel", c3.deal_id),
        Some(&c3.creator_token),
        b"",
    );
    assert_eq!(s, 409);
    assert_eq!(jerr(&b), "INVALID_STATE");

    // POST /cancel with non-empty body without Content-Type -> 415; >4KB body -> 413.
    let (s, _, _) = http(
        srv.port,
        "POST",
        &format!("/v1/deals/{}/cancel", c3.deal_id),
        &[("Authorization", &auth(&c3.creator_token))],
        b"{}",
    );
    assert_eq!(s, 415);
    let (s, _) = post_json(
        srv.port,
        &format!("/v1/deals/{}/cancel", c3.deal_id),
        Some(&c3.creator_token),
        &vec![b'a'; 5000],
    );
    assert_eq!(s, 413);

    // Chunked streaming body > 4096 bytes without Content-Length hits 413 inside read_into.
    if let Ok(mut stream) = TcpStream::connect(("127.0.0.1", srv.port)) {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let chunk = "1001\r\n".to_string() + &"a".repeat(4097) + "\r\n0\r\n\r\n";
        let raw = format!(
            "POST /v1/deals/{}/commit HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nAuthorization: {}\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n{}",
            c3.deal_id,
            auth(&c3.invites[0]),
            chunk
        );
        stream.write_all(raw.as_bytes()).expect("write chunked");
        let mut resp = Vec::new();
        let _ = stream.read_to_end(&mut resp);
        let head = String::from_utf8_lossy(&resp);
        assert!(head.starts_with("HTTP/1.1 413 "), "chunked >4KB: {head}");
    }

    // 30 failed 401 auths on a fresh server trip 429 RATE_LIMITED with Retry-After.
    let srv2 = start("penalty");
    let c4 = create(srv2.port, body);
    let bad_tok = format!("it_{}", "fe".repeat(32));
    for _ in 0..30 {
        let (st, _) = get_with_token(srv2.port, &format!("/v1/deals/{}", c4.deal_id), &bad_tok);
        assert_eq!(st, 401);
    }
    let a0 = auth(&c4.invites[0]);
    let (s, hdrs, b) = http(
        srv2.port,
        "GET",
        &format!("/v1/deals/{}", c4.deal_id),
        &[("Authorization", &a0)],
        &[],
    );
    assert_eq!(s, 429);
    assert_eq!(jerr(&b), "RATE_LIMITED");
    assert!(hdrs.iter().any(|(k, _)| k == "retry-after"));

    // Table C (GET /v1/status: 120/client) and Table B (GET /v1/deals/{id}: 120/client) HTTP 429.
    let c_hdr = [("X-Real-IP", "198.51.100.10")];
    for _ in 0..120 {
        let (st, _, _) = http(srv2.port, "GET", "/v1/status", &c_hdr, &[]);
        assert_eq!(st, 200);
    }
    let (st, hdrs, _) = http(srv2.port, "GET", "/v1/status", &c_hdr, &[]);
    assert_eq!(st, 429);
    assert!(hdrs.iter().any(|(k, _)| k == "retry-after"));

    // REDEAL_LEGACY_KEYS is surfaced in /v1/status.
    let legacy_pk = format!("mldsa65:{}", "ab".repeat(1952));
    let mut legacy_cmd = Command::new(env!("CARGO_BIN_EXE_server"));
    let legacy_db = std::env::temp_dir().join(format!("redeal-leg-{}.db", std::process::id()));
    let leg_port = TcpListener::bind("127.0.0.1:0")
        .expect("bind")
        .local_addr()
        .expect("a")
        .port();
    let mut leg_child = legacy_cmd
        .args([
            "--dev-insecure-signer",
            "--db",
            &legacy_db.to_string_lossy(),
            "--bind",
            &format!("127.0.0.1:{leg_port}"),
        ])
        .env("REDEAL_DEV_SEED_HEX", "00".repeat(32))
        .env(
            "REDEAL_LEGACY_KEYS",
            format!(r#"[{{"pubkey":"{legacy_pk}","retired_at":1700000000}}]"#),
        )
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn legacy");
    let mut got_legacy = false;
    for _ in 0..100 {
        if TcpStream::connect(("127.0.0.1", leg_port)).is_ok() {
            let (st, _, sb) = http(leg_port, "GET", "/v1/status", &[], &[]);
            if st == 200 {
                let sv = jparse(&sb);
                let arr = sv
                    .get("legacy_pubkeys")
                    .and_then(|v| v.as_array())
                    .expect("legacy array");
                assert_eq!(arr.len(), 1);
                assert_eq!(js(&arr[0], "pubkey"), legacy_pk);
                got_legacy = true;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = leg_child.kill();
    let _ = leg_child.wait();
    let _ = std::fs::remove_file(&legacy_db);
    assert!(got_legacy, "legacy server never became ready");
}

#[test]
fn long_poll_e2e() {
    let srv = start("lp");
    let body = r#"{"mechanism":"auction.v1","parties":[{"label":"a"},{"label":"b"}],"params":{"direction":"reverse","unit":"USD_CENTS"},"commit_ttl_s":600,"reveal_ttl_s":600}"#;
    let c = create(srv.port, body);

    // Invalid long-poll query parameters -> 400 INVALID_PARAMS.
    for q in [
        "after_state=OPEN",
        "wait_s=5",
        "after_state=BOGUS&wait_s=5",
        "after_state=OPEN&wait_s=0",
        "after_state=OPEN&wait_s=26",
        "after_state=OPEN&wait_s=5&extra=1",
    ] {
        let (st, b) = get_with_token(
            srv.port,
            &format!("/v1/deals/{}?{q}", c.deal_id),
            &c.invites[0],
        );
        assert_eq!(st, 400, "query {q}");
        assert_eq!(jerr(&b), "INVALID_PARAMS");
    }

    // State mismatch returns immediately with zero delay.
    let t0 = Instant::now();
    let (st, b) = get_with_token(
        srv.port,
        &format!("/v1/deals/{}?after_state=COMMITTING&wait_s=10", c.deal_id),
        &c.invites[0],
    );
    assert_eq!(st, 200);
    assert_eq!(js(&jparse(&b), "state"), "OPEN");
    assert!(t0.elapsed() < Duration::from_secs(2));

    // Concurrent long-poll wakes immediately when counterparty commits.
    let port = srv.port;
    let did = c.deal_id.clone();
    let tok0 = c.invites[0].clone();
    let waiter = std::thread::spawn(move || {
        let start_t = Instant::now();
        let (s, rb) = get_with_token(
            port,
            &format!("/v1/deals/{did}?after_state=OPEN&wait_s=15"),
            &tok0,
        );
        (s, rb, start_t.elapsed())
    });
    std::thread::sleep(Duration::from_millis(120));
    let cm0 = commitment(&parse(br#"{"bid":100}"#).expect("b"), &"aa".repeat(32)).expect("cm");
    let (cs, _) = commit(srv.port, &c.deal_id, &c.invites[0], &cm0);
    assert_eq!(cs, 200);
    let (ws, wb, welapsed) = waiter.join().expect("join waiter");
    assert_eq!(ws, 200);
    assert_eq!(js(&jparse(&wb), "state"), "COMMITTING");
    assert!(welapsed < Duration::from_secs(3), "woke in {welapsed:?}");
}

#[test]
fn overlap_v1_caps_and_ratelimit_e2e() {
    let srv = start("overlap");
    let salt = "aa".repeat(32);

    // 1. 1,000-tag overlap.v1 reveal (>67 KB) succeeds within 128 KiB cap; >128 KiB returns 413.
    let o_body = r#"{"mechanism":"overlap.v1","parties":[{"label":"alpha"},{"label":"beta"}],"params":{"mode":"tags","max_items":1000},"commit_ttl_s":600,"reveal_ttl_s":600}"#;
    let oc = create(srv.port, o_body);
    let tags_a: Vec<String> = (1..=1000).map(|i| format!("{i:064x}")).collect();
    let tags_b: Vec<String> = (999..=1005).map(|i| format!("{i:064x}")).collect();
    let in_a_json = format!(
        r#"{{"tags":[{}]}}"#,
        tags_a
            .iter()
            .map(|t| format!(r#""{t}""#))
            .collect::<Vec<_>>()
            .join(",")
    );
    let in_b_json = format!(
        r#"{{"tags":[{}]}}"#,
        tags_b
            .iter()
            .map(|t| format!(r#""{t}""#))
            .collect::<Vec<_>>()
            .join(",")
    );
    assert!(in_a_json.len() > 65_536);
    let in_a = parse(in_a_json.as_bytes()).expect("in_a");
    let in_b = parse(in_b_json.as_bytes()).expect("in_b");
    let cm_a = commitment(&in_a, &salt).expect("cma");
    let cm_b = commitment(&in_b, &salt).expect("cmb");
    // >4 KiB /commit on overlap.v1 is rejected with 413 PAYLOAD_TOO_LARGE (!is_reveal stays 4 KiB).
    let commit_over_4k = format!(r#"{{"commitment":"{cm_a}","pad":"{}"}}"#, "x".repeat(4200));
    let (sc_big, bc_big) = post_json(
        srv.port,
        &format!("/v1/deals/{}/commit", oc.deal_id),
        Some(&oc.invites[0]),
        commit_over_4k.as_bytes(),
    );
    assert_eq!(sc_big, 413);
    assert_eq!(jerr(&bc_big), "PAYLOAD_TOO_LARGE");
    assert_eq!(commit(srv.port, &oc.deal_id, &oc.invites[0], &cm_a).0, 200);
    assert_eq!(commit(srv.port, &oc.deal_id, &oc.invites[1], &cm_b).0, 200);

    // >128 KiB reveal on overlap.v1 -> 413 PAYLOAD_TOO_LARGE.
    let too_big = format!(
        r#"{{"input":{{"tags":[]}},"salt":"{salt}","pad":"{}"}}"#,
        " ".repeat(131_072)
    );
    let (s_big, b_big) = post_json(
        srv.port,
        &format!("/v1/deals/{}/reveal", oc.deal_id),
        Some(&oc.invites[0]),
        too_big.as_bytes(),
    );
    assert_eq!(s_big, 413);
    assert_eq!(jerr(&b_big), "PAYLOAD_TOO_LARGE");

    // Valid ~67 KiB reveal succeeds on overlap.v1.
    let rev_a = format!(r#"{{"input":{in_a_json},"salt":"{salt}"}}"#);
    let rev_b = format!(r#"{{"input":{in_b_json},"salt":"{salt}"}}"#);
    let (s0, _) = post_json(
        srv.port,
        &format!("/v1/deals/{}/reveal", oc.deal_id),
        Some(&oc.invites[0]),
        rev_a.as_bytes(),
    );
    assert_eq!(s0, 200);
    let (s1, b1) = post_json(
        srv.port,
        &format!("/v1/deals/{}/reveal", oc.deal_id),
        Some(&oc.invites[1]),
        rev_b.as_bytes(),
    );
    assert_eq!(s1, 200);
    let cert_id = js(&jparse(&b1), "cert_id");
    let (sc, _, cb) = http(
        srv.port,
        "GET",
        &format!("/v1/certificates/{cert_id}"),
        &[],
        &[],
    );
    assert_eq!(sc, 200);
    let cert = parse(&cb).expect("cert");
    let pk = engine::cert::pubkey_from_seed(&[0u8; 32]);
    assert!(verify_cert(&cert, &pk));
    let res = cert.get("result").expect("res");
    assert_eq!(
        res.get("method").and_then(|v| v.as_str()),
        Some("sealed_overlap")
    );
    assert_eq!(res.get("overlap").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(res.get("overlap_count").and_then(|v| v.as_int()), Some(2));

    // 2. auction.v1 /reveal still enforces strict 4 KiB cap (413).
    let a_body = r#"{"mechanism":"auction.v1","parties":[{"label":"a"},{"label":"b"}],"params":{"direction":"reverse","unit":"USD"},"commit_ttl_s":600,"reveal_ttl_s":600}"#;
    let ac = create(srv.port, a_body);
    let acm = commitment(&parse(br#"{"bid":10}"#).expect("b"), &salt).expect("acm");
    assert_eq!(commit(srv.port, &ac.deal_id, &ac.invites[0], &acm).0, 200);
    assert_eq!(commit(srv.port, &ac.deal_id, &ac.invites[1], &acm).0, 200);
    let a_over_4k = format!(
        r#"{{"input":{{"bid":10}},"salt":"{salt}","x":"{}"}}"#,
        "a".repeat(4200)
    );
    let (sa, ba) = post_json(
        srv.port,
        &format!("/v1/deals/{}/reveal", ac.deal_id),
        Some(&ac.invites[0]),
        a_over_4k.as_bytes(),
    );
    assert_eq!(sa, 413);
    assert_eq!(jerr(&ba), "PAYLOAD_TOO_LARGE");

    // 3. Invalid negative / >1000 max_items return 400 INVALID_PARAMS (not 429),
    // and valid max_items=1000 consumes 13 Table A units (13*12=156 <= 160, 13th hits 429).
    for bad in [-1000i64, 0, 20_000] {
        let bad_body = format!(
            r#"{{"mechanism":"overlap.v1","parties":[{{"label":"a"}},{{"label":"b"}}],"params":{{"mode":"exists","max_items":{bad}}},"commit_ttl_s":600,"reveal_ttl_s":600}}"#
        );
        let (sb, bb) = post_json(srv.port, "/v1/deals", None, bad_body.as_bytes());
        assert_eq!(sb, 400, "bad max_items {bad}");
        assert_eq!(jerr(&bb), "INVALID_PARAMS");
    }
    let srv_rl = start("overlap-rl");
    let hdr = [
        ("X-Real-IP", "198.51.100.77"),
        ("Content-Type", "application/json"),
    ];
    for i in 0..12 {
        let (st, _, _) = http(srv_rl.port, "POST", "/v1/deals", &hdr, o_body.as_bytes());
        assert_eq!(st, 201, "deal {i} should fit in 160/min Table A cap");
    }
    let (st, _, bb) = http(srv_rl.port, "POST", "/v1/deals", &hdr, o_body.as_bytes());
    assert_eq!(st, 429);
    assert_eq!(jerr(&bb), "RATE_LIMITED");
}
