//! Pure webhook URL/request validation and canonical event payload building (zero network I/O).

use crate::service::ApiError;
use engine::canon::{is_lower_hex_sha256, CanonField, CanonValue};
use engine::deal::Deal;
use std::net::{Ipv4Addr, Ipv6Addr};

pub const ALL_EVENTS: [&str; 6] = [
    "COMMITTING",
    "REVEALING",
    "CERTIFIED",
    "VOID",
    "EXPIRED",
    "CANCELLED",
];

const MAX_URL_BYTES: usize = 512;

fn is_loopback_host(host: &str) -> bool {
    host == "localhost" || host == "127.0.0.1" || host == "[::1]"
}

fn looks_like_ipv4_or_numeric(host: &str) -> bool {
    if host.parse::<Ipv4Addr>().is_ok() {
        return true;
    }
    let Some(last) = host.rsplit('.').next() else {
        return true;
    };
    if last.is_empty() || !last.chars().all(|c| c.is_ascii_alphabetic()) {
        return true;
    }
    for label in host.split('.') {
        if label.starts_with("0x") || label.starts_with("0X") {
            return true;
        }
        if label.len() > 1 && label.starts_with('0') && label.chars().all(|c| c.is_ascii_digit()) {
            return true;
        }
    }
    false
}

fn valid_hostname(host: &str, allow_loopback: bool) -> bool {
    if host.is_empty() || host.len() > 253 || host.ends_with('.') || host.contains("..") {
        return false;
    }
    if host == "localhost" {
        return allow_loopback;
    }
    if host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host.ends_with(".localdomain")
        || host.ends_with(".arpa")
    {
        return false;
    }
    if looks_like_ipv4_or_numeric(host) {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    let tld = labels.last().copied().unwrap_or("");
    if tld.len() < 2 || !tld.chars().all(|c| c.is_ascii_alphabetic()) {
        return false;
    }
    labels.iter().all(|lbl| {
        !lbl.is_empty()
            && lbl.len() <= 63
            && !lbl.starts_with('-')
            && !lbl.ends_with('-')
            && lbl
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

/// Validates and canonicalizes an outbound webhook URL without performing DNS or network I/O.
pub fn validate_webhook_url(raw: &str, allow_loopback: bool) -> Result<String, ApiError> {
    #[cfg(not(debug_assertions))]
    let allow_loopback = false;

    if raw.is_empty()
        || raw.len() > MAX_URL_BYTES
        || raw.bytes().any(|b| b <= 0x20 || b >= 0x7f)
        || raw.contains('#')
    {
        return Err(ApiError::invalid_params());
    }

    let (scheme, after_scheme) = if let Some(s) = raw.strip_prefix("https://") {
        ("https", s)
    } else if allow_loopback {
        if let Some(s) = raw.strip_prefix("http://") {
            ("http", s)
        } else {
            return Err(ApiError::invalid_params());
        }
    } else {
        return Err(ApiError::invalid_params());
    };

    let split_idx = after_scheme.find(['/', '?']).unwrap_or(after_scheme.len());
    let (authority, rest) = after_scheme.split_at(split_idx);
    if authority.is_empty() || authority.contains('@') {
        return Err(ApiError::invalid_params());
    }

    let (host_lower, port_str) = if authority.starts_with('[') {
        let Some(end_bracket) = authority.find(']') else {
            return Err(ApiError::invalid_params());
        };
        let ip_inner = &authority[1..end_bracket];
        let Ok(v6) = ip_inner.parse::<Ipv6Addr>() else {
            return Err(ApiError::invalid_params());
        };
        if !(allow_loopback && v6.is_loopback()) {
            return Err(ApiError::invalid_params());
        }
        let tail = &authority[end_bracket + 1..];
        let p = parse_port_tail(tail, true, true)?;
        ("[::1]".to_string(), p)
    } else {
        let (h, tail) = match authority.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        };
        let h_lower = h.to_ascii_lowercase();
        let is_lb = allow_loopback && (h_lower == "localhost" || h_lower == "127.0.0.1");
        if scheme == "http" && !is_lb {
            return Err(ApiError::invalid_params());
        }
        if !is_lb && !valid_hostname(&h_lower, allow_loopback) {
            return Err(ApiError::invalid_params());
        }
        let p = match tail {
            Some(ps) => parse_port_tail(&format!(":{ps}"), allow_loopback, is_lb)?,
            None => String::new(),
        };
        (h_lower, p)
    };

    if scheme == "http" && !(allow_loopback && is_loopback_host(&host_lower)) {
        return Err(ApiError::invalid_params());
    }

    let suffix = if rest.starts_with('?') {
        format!("/{rest}")
    } else {
        rest.to_string()
    };
    let out = format!("{scheme}://{host_lower}{port_str}{suffix}");
    if out.len() > MAX_URL_BYTES {
        return Err(ApiError::invalid_params());
    }
    Ok(out)
}

fn parse_port_tail(tail: &str, allow_loopback: bool, is_lb: bool) -> Result<String, ApiError> {
    if tail.is_empty() {
        return Ok(String::new());
    }
    let Some(digits) = tail.strip_prefix(':') else {
        return Err(ApiError::invalid_params());
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ApiError::invalid_params());
    }
    let port: u16 = digits.parse().map_err(|_| ApiError::invalid_params())?;
    if port == 0 {
        return Err(ApiError::invalid_params());
    }
    let allowed = port == 443 || port >= 1024 || (allow_loopback && is_lb);
    if !allowed {
        return Err(ApiError::invalid_params());
    }
    Ok(format!(":{port}"))
}

/// Parses and validates `PUT /v1/deals/{id}/webhook` request body.
pub fn parse_webhook_req(
    req: &CanonValue,
    allow_loopback: bool,
) -> Result<(String, Option<String>, Vec<String>), ApiError> {
    let fields = req.as_object().ok_or_else(ApiError::invalid_params)?;
    for f in fields {
        if !matches!(f.key.as_str(), "url" | "secret" | "events") {
            return Err(ApiError::invalid_params());
        }
    }
    let url_raw = req
        .get("url")
        .and_then(|v| v.as_str())
        .ok_or_else(ApiError::invalid_params)?;
    let url = validate_webhook_url(url_raw, allow_loopback)?;

    let secret = match req.get("secret") {
        None => None,
        Some(v) => {
            let s = v.as_str().ok_or_else(ApiError::invalid_params)?;
            if !is_lower_hex_sha256(s) {
                return Err(ApiError::invalid_params());
            }
            Some(s.to_string())
        }
    };

    let events = match req.get("events") {
        None => ALL_EVENTS.iter().map(|s| (*s).to_string()).collect(),
        Some(v) => {
            let arr = v.as_array().ok_or_else(ApiError::invalid_params)?;
            if arr.is_empty() || arr.len() > ALL_EVENTS.len() {
                return Err(ApiError::invalid_params());
            }
            let mut out = Vec::with_capacity(arr.len());
            for el in arr {
                let s = el.as_str().ok_or_else(ApiError::invalid_params)?;
                if !ALL_EVENTS.contains(&s) || out.iter().any(|x| x == s) {
                    return Err(ApiError::invalid_params());
                }
                out.push(s.to_string());
            }
            out
        }
    };

    Ok((url, secret, events))
}

/// Builds a canonical webhook transition payload containing zero reveals or secrets.
pub fn build_payload_json(deal: &Deal, from_state: &str, ts: i64) -> Result<String, String> {
    let mut f: Vec<CanonField> = Vec::new();
    if let Some(cid) = &deal.cert_id {
        f.push(CanonField::new("cert_id", CanonValue::string(cid.clone())));
    }
    f.push(CanonField::new(
        "deal_id",
        CanonValue::string(deal.deal_id.clone()),
    ));
    f.push(CanonField::new(
        "event",
        CanonValue::string("deal.transition".to_string()),
    ));
    f.push(CanonField::new(
        "from_state",
        CanonValue::string(from_state.to_string()),
    ));
    f.push(CanonField::new(
        "state",
        CanonValue::string(deal.state.as_str().to_string()),
    ));
    f.push(CanonField::new("timestamp", CanonValue::int(ts as i128)));
    String::from_utf8(CanonValue::object(f).to_jcs()).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_basic_https_and_rejects_ssrf_shapes() {
        assert_eq!(
            validate_webhook_url("https://Hooks.Example.COM/cb?a=1", false).expect("valid"),
            "https://hooks.example.com/cb?a=1"
        );
        for bad in [
            "http://hooks.example.com/cb",
            "https://user:pass@hooks.example.com/cb",
            "https://hooks.example.com/cb#frag",
            "https://hooks.example.com./cb",
            "https://localhost/cb",
            "https://foo.local/cb",
            "https://metadata.internal/latest",
            "https://127.0.0.1/cb",
            "https://169.254.169.254/latest",
            "https://[::1]/cb",
            "https://2130706433/cb",
            "https://0x7f.0.0.1/cb",
            "https://hooks.example.com:80/cb",
            "https://hooks.example.com:0/cb",
        ] {
            assert!(
                validate_webhook_url(bad, false).is_err(),
                "expected reject: {bad}"
            );
        }
        let q_512 = format!(
            "https://hooks.example.com?{}",
            "a".repeat(512 - "https://hooks.example.com?".len())
        );
        assert_eq!(q_512.len(), 512);
        assert!(validate_webhook_url(&q_512, false).is_err());
    }

    #[cfg(debug_assertions)]
    #[test]
    fn loopback_allowed_only_when_flag_set_in_debug() {
        assert!(validate_webhook_url("http://127.0.0.1:9000/hook", true).is_ok());
        assert!(validate_webhook_url("http://localhost:9000/hook", true).is_ok());
        assert!(validate_webhook_url("http://[::1]:9000/hook", true).is_ok());
        assert!(validate_webhook_url("http://hooks.example.com/hook", true).is_err());
    }

    #[test]
    fn shared_webhook_url_vectors_match() {
        let raw = std::fs::read("../vectors/webhook-urls.json").expect("read webhook vectors");
        let v = engine::canon::parse(&raw).expect("parse webhook vectors");
        let accept = v
            .get("accept")
            .and_then(|x| x.as_array())
            .expect("accept array");
        for item in accept {
            let url = item.as_str().expect("accept url");
            assert!(
                validate_webhook_url(url, false).is_ok(),
                "expected accept vector to pass: {url}"
            );
        }
        let reject = v
            .get("reject")
            .and_then(|x| x.as_array())
            .expect("reject array");
        for item in reject {
            let url = item
                .get("url")
                .and_then(|x| x.as_str())
                .expect("reject url");
            let reason = item
                .get("reason")
                .and_then(|x| x.as_str())
                .unwrap_or_default();
            assert!(
                validate_webhook_url(url, false).is_err(),
                "expected reject vector ({reason}) to fail: {url}"
            );
        }
    }
}
