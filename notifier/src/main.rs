#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod db;
mod deliver;
mod url_check;

use db::{unix_now, OutboxDb, OutboxRow};
use deliver::{deliver_once, DeliveryOutcome};
use std::time::Duration;
use tokio::task::JoinSet;
use url_check::DnsResolver;

const PRUNE_INTERVAL_SECS: i64 = 60;

struct Config {
    outbox_db: String,
    concurrency: usize,
    poll_ms: u64,
    group_rw: bool,
    allow_loopback: bool,
}

fn exit1() -> ! {
    std::process::exit(1)
}

fn parse_args<I: Iterator<Item = String>>(mut args: I) -> Result<Config, ()> {
    let mut cfg = Config {
        outbox_db: "webhook_outbox.db".to_string(),
        concurrency: 16,
        poll_ms: 250,
        group_rw: false,
        allow_loopback: false,
    };
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--outbox-db" => {
                let val = args.next().ok_or(())?;
                if val.is_empty() {
                    return Err(());
                }
                cfg.outbox_db = val;
            }
            "--concurrency" => {
                let val = args.next().ok_or(())?;
                let n: usize = val.parse().map_err(|_| ())?;
                if !(1..=256).contains(&n) {
                    return Err(());
                }
                cfg.concurrency = n;
            }
            "--poll-ms" => {
                let val = args.next().ok_or(())?;
                let ms: u64 = val.parse().map_err(|_| ())?;
                if !(10..=60_000).contains(&ms) {
                    return Err(());
                }
                cfg.poll_ms = ms;
            }
            "--outbox-group-rw" => {
                cfg.group_rw = true;
            }
            #[cfg(debug_assertions)]
            "--allow-loopback-webhooks" => {
                cfg.allow_loopback = true;
            }
            _ => return Err(()),
        }
    }
    Ok(cfg)
}

async fn process_row(db: OutboxDb, resolver: DnsResolver, row: OutboxRow, allow_loopback: bool) {
    let now = unix_now();
    match deliver_once(&row, &resolver, allow_loopback, now).await {
        DeliveryOutcome::Delivered => {
            let _ = db.mark_delivered(row.id, unix_now()).await;
        }
        DeliveryOutcome::Retry {
            retry_after_secs,
            reason,
        } => {
            let _ = db
                .record_retry_or_dead(row.id, row.attempts, unix_now(), retry_after_secs, reason)
                .await;
        }
        DeliveryOutcome::Dead { reason } => {
            let _ = db.mark_dead(row.id, unix_now(), reason).await;
        }
    }
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut term =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = term {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

async fn run_notifier(cfg: Config) -> Result<(), String> {
    let db = OutboxDb::open_with_mode(&cfg.outbox_db, cfg.group_rw)?;
    let resolver = DnsResolver::new()?;
    let poll_dur = Duration::from_millis(cfg.poll_ms);
    let mut in_flight: JoinSet<()> = JoinSet::new();
    let mut last_prune = unix_now();

    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);

    loop {
        let now = unix_now();
        if now.saturating_sub(last_prune) >= PRUNE_INTERVAL_SECS {
            let _ = db.prune_old(now).await;
            last_prune = now;
        }

        let avail = cfg.concurrency.saturating_sub(in_flight.len());
        if avail > 0 {
            if let Ok(rows) = db.claim_due(unix_now(), avail).await {
                for row in rows {
                    let db_c = db.clone();
                    let res_c = resolver.clone();
                    let allow = cfg.allow_loopback;
                    in_flight.spawn(async move {
                        process_row(db_c, res_c, row, allow).await;
                    });
                }
            }
        }

        if in_flight.is_empty() {
            tokio::select! {
                _ = &mut shutdown => break,
                _ = tokio::time::sleep(poll_dur) => {}
            }
        } else {
            tokio::select! {
                _ = &mut shutdown => break,
                _ = in_flight.join_next() => {}
                _ = tokio::time::sleep(poll_dur), if in_flight.len() < cfg.concurrency => {}
            }
        }
    }

    while in_flight.join_next().await.is_some() {}
    Ok(())
}

#[tokio::main]
async fn main() {
    let Ok(cfg) = parse_args(std::env::args().skip(1)) else {
        exit1();
    };
    if run_notifier(cfg).await.is_err() {
        exit1();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_arg_parsing() {
        let ok = parse_args(
            [
                "--outbox-db",
                "/tmp/test.db",
                "--concurrency",
                "8",
                "--poll-ms",
                "100",
            ]
            .into_iter()
            .map(String::from),
        );
        assert!(ok.is_ok());
        if let Ok(c) = ok {
            assert_eq!(c.outbox_db, "/tmp/test.db");
            assert_eq!(c.concurrency, 8);
            assert_eq!(c.poll_ms, 100);
            assert!(!c.allow_loopback);
        }

        assert!(parse_args(["--concurrency", "0"].into_iter().map(String::from)).is_err());
        assert!(parse_args(["--poll-ms", "5"].into_iter().map(String::from)).is_err());
        assert!(parse_args(["--unknown"].into_iter().map(String::from)).is_err());
    }

    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn loopback_delivery_hmac_retry_and_dead() {
        use rusqlite::params;
        use std::collections::HashMap;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener_res = TcpListener::bind("127.0.0.1:0").await;
        assert!(listener_res.is_ok());
        let Ok(listener) = listener_res else {
            return;
        };
        let addr_res = listener.local_addr();
        assert!(addr_res.is_ok());
        let Ok(addr) = addr_res else {
            return;
        };

        let secret_hex = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
        let flaky_hits = Arc::new(AtomicUsize::new(0));
        let verified_sigs = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&flaky_hits);
        let sigs_clone = Arc::clone(&verified_sigs);

        let server_task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let hits_c = Arc::clone(&hits_clone);
                let sigs_c = Arc::clone(&sigs_clone);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let header_end = loop {
                        let Ok(n) = sock.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
                    let mut lines = head.split("\r\n");
                    let req_line = lines.next().unwrap_or("");
                    let path = req_line.split_whitespace().nth(1).unwrap_or("");

                    let mut headers = HashMap::new();
                    for line in lines {
                        if let Some((k, v)) = line.split_once(':') {
                            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                        }
                    }
                    let content_len: usize = headers
                        .get("content-length")
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0);
                    while buf.len() < header_end + content_len {
                        let Ok(n) = sock.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    }
                    let body = String::from_utf8_lossy(
                        &buf[header_end..header_end.saturating_add(content_len)],
                    )
                    .to_string();

                    if let (Some(ts_str), Some(sig)) = (
                        headers.get("x-redeal-timestamp"),
                        headers.get("x-redeal-signature"),
                    ) {
                        if let Ok(ts) = ts_str.parse::<i64>() {
                            if let Ok(expected) = deliver::sign_payload(secret_hex, ts, &body) {
                                if sig == &expected
                                    && headers.contains_key("x-redeal-event")
                                    && headers.contains_key("x-redeal-deal-id")
                                    && headers.contains_key("x-redeal-delivery")
                                {
                                    sigs_c.fetch_add(1, Ordering::SeqCst);
                                }
                            }
                        }
                    }

                    let resp = if path.starts_with("/hook-flaky") {
                        let hit = hits_c.fetch_add(1, Ordering::SeqCst);
                        if hit == 0 {
                            "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\nConnection: close\r\n\r\noops"
                        } else {
                            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                        }
                    } else if path.starts_with("/hook-gone") {
                        "HTTP/1.1 410 Gone\r\nContent-Length: 4\r\nConnection: close\r\n\r\ngone"
                    } else if path.starts_with("/hook-redir") {
                        "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    } else if path.starts_with("/hook-429") {
                        "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 42\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    } else {
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    };
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let db_path =
            std::env::temp_dir().join(format!("redeal_notifier_e2e_{}.db", std::process::id()));
        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(format!("{}-wal", db_path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", db_path.display()));

        let db_path_str = db_path.to_string_lossy().to_string();
        let db_res = OutboxDb::open(&db_path_str);
        assert!(db_res.is_ok());
        let Ok(db) = db_res else {
            return;
        };

        let now = unix_now();
        let flaky_url = format!(
            "http://127.0.0.1:{}/hook-flaky?token=secret_query_tok",
            addr.port()
        );
        let gone_url = format!("http://127.0.0.1:{}/hook-gone", addr.port());
        let redir_url = format!("http://127.0.0.1:{}/hook-redir", addr.port());
        let rate_url = format!("http://127.0.0.1:{}/hook-429", addr.port());
        let ssrf_url = "https://169.254.169.254/latest/meta-data/?token=secret_meta";

        let seed = db.with_conn_sync(|conn| {
            for (did, deal, url) in [
                ("del_flaky", "d_flaky", flaky_url.as_str()),
                ("del_gone", "d_gone", gone_url.as_str()),
                ("del_redir", "d_redir", redir_url.as_str()),
                ("del_429", "d_429", rate_url.as_str()),
                ("del_ssrf", "d_ssrf", ssrf_url),
            ] {
                conn.execute(
                    "INSERT INTO webhook_outbox \
                     (delivery_id, deal_id, target_url, secret_hex, event, payload_json, attempts, next_attempt_at, lease_until, status, created_at) \
                     VALUES (?1, ?2, ?3, ?4, 'deal.revealed', '{\"deal_id\":\"d_1\"}', 0, ?5, 0, 'pending', ?5)",
                    params![did, deal, url, secret_hex, now],
                )
                .map_err(|e| e.to_string())?;
            }
            Ok(())
        });
        assert!(seed.is_ok());

        let resolver_res = DnsResolver::new();
        assert!(resolver_res.is_ok());
        let Ok(resolver) = resolver_res else {
            return;
        };

        // Pass 1: claims all 5; flaky -> retry(+1s), gone -> dead(http_410),
        // redir -> dead(http_302, never followed), 429 -> retry(+42s), ssrf -> dead(invalid_url).
        let rows1 = db.claim_due(unix_now(), 16).await;
        assert_eq!(rows1.as_ref().map(|r| r.len()), Ok(5));
        if let Ok(rows) = rows1 {
            for row in rows {
                process_row(db.clone(), resolver.clone(), row, true).await;
            }
        }

        // Wait >1s for backoff to become due for del_flaky (del_429 stays scheduled at +42s), then Pass 2.
        tokio::time::sleep(Duration::from_millis(1200)).await;
        let rows2 = db.claim_due(unix_now(), 16).await;
        assert_eq!(rows2.as_ref().map(|r| r.len()), Ok(1));
        if let Ok(rows) = rows2 {
            for row in rows {
                process_row(db.clone(), resolver.clone(), row, true).await;
            }
        }

        let summary = db.with_conn_sync(|conn| {
            let mut stmt = conn
                .prepare("SELECT delivery_id, status, attempts, last_error FROM webhook_outbox ORDER BY id")
                .map_err(|e| e.to_string())?;
            let mapped = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, Option<String>>(3)?,
                    ))
                })
                .map_err(|e| e.to_string())?;
            let mut out = Vec::new();
            for item in mapped {
                out.push(item.map_err(|e| e.to_string())?);
            }
            Ok(out)
        });
        assert_eq!(
            summary,
            Ok(vec![
                ("del_flaky".to_string(), "delivered".to_string(), 2, None),
                (
                    "del_gone".to_string(),
                    "dead".to_string(),
                    1,
                    Some("http_410".to_string())
                ),
                (
                    "del_redir".to_string(),
                    "dead".to_string(),
                    1,
                    Some("http_302".to_string())
                ),
                (
                    "del_429".to_string(),
                    "pending".to_string(),
                    1,
                    Some("http_429".to_string())
                ),
                (
                    "del_ssrf".to_string(),
                    "dead".to_string(),
                    1,
                    Some("invalid_url".to_string())
                ),
            ])
        );
        assert_eq!(flaky_hits.load(Ordering::SeqCst), 2);
        assert_eq!(verified_sigs.load(Ordering::SeqCst), 5);

        server_task.abort();
        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(format!("{}-wal", db_path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", db_path.display()));
    }
}
