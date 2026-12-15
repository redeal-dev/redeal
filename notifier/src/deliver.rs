use crate::db::OutboxRow;
use crate::url_check::{effective_allow_loopback, validate_webhook_url, DnsResolver, ResolveError};
use hmac::{Hmac, KeyInit, Mac};
use reqwest::{redirect::Policy, StatusCode};
use sha2::Sha256;
use std::net::IpAddr;
use std::time::Duration;

const REQUEST_TIMEOUT_SECS: u64 = 5;
const MAX_RESPONSE_DRAIN_BYTES: usize = 1024;
const USER_AGENT: &str = "redeal-notifier/2.1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeliveryOutcome {
    Delivered,
    Retry {
        retry_after_secs: Option<u64>,
        reason: String,
    },
    Dead {
        reason: String,
    },
}

pub fn decode_hex(hex: &str) -> Result<Vec<u8>, &'static str> {
    let bytes = hex.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(2) {
        return Err("invalid hex length");
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(pair[0]).ok_or("invalid hex char")?;
        let lo = hex_nibble(pair[1]).ok_or("invalid hex char")?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn sign_payload(
    secret_hex: &str,
    timestamp: i64,
    payload_json: &str,
) -> Result<String, &'static str> {
    let mut secret_bytes = decode_hex(secret_hex)?;
    let mac_res = <Hmac<Sha256> as KeyInit>::new_from_slice(&secret_bytes);
    secret_bytes.fill(0);
    std::hint::black_box(&secret_bytes);
    let mut mac = mac_res.map_err(|_| "invalid hmac key")?;

    let ts_str = timestamp.to_string();
    mac.update(ts_str.as_bytes());
    mac.update(b".");
    mac.update(payload_json.as_bytes());
    let tag = mac.finalize().into_bytes();
    Ok(format!("sha256={}", encode_hex_lower(&tag)))
}

pub async fn deliver_once(
    row: &OutboxRow,
    resolver: &DnsResolver,
    allow_loopback: bool,
    now: i64,
) -> DeliveryOutcome {
    let allow_loopback = effective_allow_loopback(allow_loopback);
    let validated = match validate_webhook_url(&row.target_url, allow_loopback) {
        Ok(v) => v,
        Err(_) => {
            return DeliveryOutcome::Dead {
                reason: "invalid_url".to_string(),
            }
        }
    };

    let pinned_addr = match resolver.resolve_and_pin(&validated, allow_loopback).await {
        Ok(addr) => addr,
        Err(ResolveError::NonGlobalIp) => {
            return DeliveryOutcome::Dead {
                reason: "ssrf_blocked_ip".to_string(),
            }
        }
        Err(ResolveError::DnsFailed) => {
            return DeliveryOutcome::Retry {
                retry_after_secs: None,
                reason: "dns_failed".to_string(),
            }
        }
    };

    let signature = match sign_payload(&row.secret_hex, now, &row.payload_json) {
        Ok(sig) => sig,
        Err(_) => {
            return DeliveryOutcome::Dead {
                reason: "invalid_secret".to_string(),
            }
        }
    };

    let mut builder = reqwest::Client::builder()
        .redirect(Policy::none())
        .no_proxy()
        .connect_timeout(Duration::from_secs(REQUEST_TIMEOUT_SECS))
        .timeout(Duration::from_secs(REQUEST_TIMEOUT_SECS))
        .user_agent(USER_AGENT);

    if validated.host.parse::<IpAddr>().is_err() {
        builder = builder.resolve(&validated.host, pinned_addr);
    }

    let client = match builder.build() {
        Ok(c) => c,
        Err(_) => {
            return DeliveryOutcome::Retry {
                retry_after_secs: None,
                reason: "client_build_error".to_string(),
            }
        }
    };

    let res = client
        .post(&validated.url)
        .header("Content-Type", "application/json")
        .header("X-Redeal-Event", &row.event)
        .header("X-Redeal-Deal-Id", &row.deal_id)
        .header("X-Redeal-Timestamp", now.to_string())
        .header("X-Redeal-Signature", &signature)
        .header("X-Redeal-Delivery", &row.delivery_id)
        .body(row.payload_json.clone())
        .send()
        .await;

    let mut resp = match res {
        Ok(r) => r,
        Err(e) => {
            if e.is_builder() {
                return DeliveryOutcome::Dead {
                    reason: "invalid_request".to_string(),
                };
            }
            let reason = if e.is_timeout() {
                "request_timeout"
            } else if e.is_connect() {
                "connect_error"
            } else {
                "transport_error"
            };
            return DeliveryOutcome::Retry {
                retry_after_secs: None,
                reason: reason.to_string(),
            };
        }
    };

    let status = resp.status();
    let retry_after_secs = if status == StatusCode::TOO_MANY_REQUESTS {
        parse_retry_after(resp.headers().get("retry-after"))
    } else {
        None
    };

    // Drain at most 1024 bytes to allow clean connection reuse/close without memory amplification.
    let mut drained = 0usize;
    while drained < MAX_RESPONSE_DRAIN_BYTES {
        match resp.chunk().await {
            Ok(Some(chunk)) => drained = drained.saturating_add(chunk.len()),
            Ok(None) | Err(_) => break,
        }
    }

    if status.is_success() {
        DeliveryOutcome::Delivered
    } else if status == StatusCode::REQUEST_TIMEOUT
        || status == StatusCode::TOO_MANY_REQUESTS
        || status.is_server_error()
    {
        DeliveryOutcome::Retry {
            retry_after_secs,
            reason: format!("http_{}", status.as_u16()),
        }
    } else {
        DeliveryOutcome::Dead {
            reason: format!("http_{}", status.as_u16()),
        }
    }
}

fn parse_retry_after(val: Option<&reqwest::header::HeaderValue>) -> Option<u64> {
    let raw = val?.to_str().ok()?.trim();
    let secs: u64 = raw.parse().ok()?;
    Some(secs.min(3600))
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::header::HeaderValue;

    #[test]
    fn hmac_sha256_signing_matches_reference() {
        // Key = "secret" -> hex "736563726574"
        // Message = "1700000000.{\"deal_id\":\"d_1\"}"
        let sig = sign_payload("736563726574", 1_700_000_000, "{\"deal_id\":\"d_1\"}");
        // Verify format and deterministic MAC verification.
        assert!(sig.is_ok());
        if let Ok(s) = sig {
            assert!(s.starts_with("sha256="));
            assert_eq!(s.len(), 7 + 64);
            // Cross-verify using hmac::Mac::verify_slice.
            let hex_part = &s[7..];
            let tag_bytes = decode_hex(hex_part);
            assert!(tag_bytes.is_ok());
            if let Ok(tag) = tag_bytes {
                let mac_res = <Hmac<Sha256> as KeyInit>::new_from_slice(b"secret");
                assert!(mac_res.is_ok());
                if let Ok(mut mac) = mac_res {
                    mac.update(b"1700000000.{\"deal_id\":\"d_1\"}");
                    assert!(mac.verify_slice(&tag).is_ok());
                }
            }
        }
        assert!(sign_payload("", 1, "{}").is_err());
        assert!(sign_payload("abc", 1, "{}").is_err());
        assert!(sign_payload("zzzz", 1, "{}").is_err());
    }

    #[test]
    fn retry_after_header_parsing_and_cap() {
        assert_eq!(
            parse_retry_after(HeaderValue::from_str("45").ok().as_ref()),
            Some(45)
        );
        assert_eq!(
            parse_retry_after(HeaderValue::from_str("99999").ok().as_ref()),
            Some(3600)
        );
        assert_eq!(
            parse_retry_after(HeaderValue::from_str("not-a-number").ok().as_ref()),
            None
        );
        assert_eq!(parse_retry_after(None), None);
    }
}
