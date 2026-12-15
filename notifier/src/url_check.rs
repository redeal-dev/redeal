use hickory_resolver::TokioResolver;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use url::Url;

const MAX_WEBHOOK_URL_LEN: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedUrl {
    pub url: String,
    pub host: String,
    pub port: u16,
    pub is_loopback: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolveError {
    NonGlobalIp,
    DnsFailed,
}

#[derive(Clone)]
pub struct DnsResolver {
    inner: TokioResolver,
}

impl DnsResolver {
    pub fn new() -> Result<Self, String> {
        let inner = TokioResolver::builder_tokio()
            .map_err(|_| "failed to build dns resolver".to_string())?
            .build();
        Ok(Self { inner })
    }

    /// Resolve `validated.host` via Hickory DNS, verify every returned IP passes
    /// `!is_non_global_ip(ip, allow_loopback)`, and return a single pinned `SocketAddr`.
    pub async fn resolve_and_pin(
        &self,
        validated: &ValidatedUrl,
        allow_loopback: bool,
    ) -> Result<SocketAddr, ResolveError> {
        let allow_loopback = effective_allow_loopback(allow_loopback);

        if let Ok(ip) = validated.host.parse::<IpAddr>() {
            if is_non_global_ip(ip, allow_loopback) {
                return Err(ResolveError::NonGlobalIp);
            }
            return Ok(SocketAddr::new(ip, validated.port));
        }

        // Trailing dot forces FQDN lookup and prevents search-domain suffix expansion.
        let fqdn = format!("{}.", validated.host);
        let lookup_res = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            self.inner.lookup_ip(fqdn),
        )
        .await;
        let lookup = match lookup_res {
            Ok(Ok(res)) => res,
            Ok(Err(_)) | Err(_) => {
                if allow_loopback && validated.host.eq_ignore_ascii_case("localhost") {
                    return Ok(SocketAddr::new(
                        IpAddr::V4(Ipv4Addr::LOCALHOST),
                        validated.port,
                    ));
                }
                return Err(ResolveError::DnsFailed);
            }
        };

        let ips: Vec<IpAddr> = lookup.iter().collect();
        if ips.is_empty() {
            return Err(ResolveError::DnsFailed);
        }

        for &ip in &ips {
            if is_non_global_ip(ip, allow_loopback) {
                return Err(ResolveError::NonGlobalIp);
            }
        }

        let chosen = ips
            .iter()
            .copied()
            .find(IpAddr::is_ipv4)
            .or_else(|| ips.first().copied())
            .ok_or(ResolveError::DnsFailed)?;

        Ok(SocketAddr::new(chosen, validated.port))
    }
}

#[inline]
pub const fn effective_allow_loopback(allow_loopback: bool) -> bool {
    #[cfg(debug_assertions)]
    {
        allow_loopback
    }
    #[cfg(not(debug_assertions))]
    {
        let _ = allow_loopback;
        false
    }
}

pub fn validate_webhook_url(raw: &str, allow_loopback: bool) -> Result<ValidatedUrl, String> {
    let allow_loopback = effective_allow_loopback(allow_loopback);

    if raw.is_empty() || raw.len() > MAX_WEBHOOK_URL_LEN {
        return Err("invalid url length".to_string());
    }
    if !raw.is_ascii() {
        return Err("url must be ascii".to_string());
    }
    if raw.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err("url contains whitespace or control char".to_string());
    }
    if raw.contains('#') {
        return Err("url fragment disallowed".to_string());
    }

    let (scheme, rest) = if let Some(r) = raw.strip_prefix("https://") {
        ("https", r)
    } else if allow_loopback {
        if let Some(r) = raw.strip_prefix("http://") {
            ("http", r)
        } else {
            return Err("unsupported scheme".to_string());
        }
    } else {
        return Err("scheme must be https".to_string());
    };

    let auth_end = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    if authority.is_empty() {
        return Err("empty host".to_string());
    }
    if authority.contains('@') {
        return Err("embedded userinfo disallowed".to_string());
    }
    if authority.contains('\\') {
        return Err("backslash in authority disallowed".to_string());
    }

    let (raw_host, explicit_port, is_bracketed_v6) = parse_authority(authority)?;
    let port = explicit_port.unwrap_or(if scheme == "https" { 443 } else { 80 });

    let parsed = Url::parse(raw).map_err(|_| "url parse failed".to_string())?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("embedded userinfo disallowed".to_string());
    }
    if parsed.fragment().is_some() {
        return Err("url fragment disallowed".to_string());
    }
    if parsed.scheme() != scheme {
        return Err("scheme mismatch".to_string());
    }

    let is_loopback = if is_bracketed_v6 {
        let v6: Ipv6Addr = raw_host
            .parse()
            .map_err(|_| "invalid ipv6 literal".to_string())?;
        if !allow_loopback || !v6.is_loopback() {
            return Err("raw ipv6 literal disallowed".to_string());
        }
        true
    } else if raw_host.parse::<Ipv4Addr>().is_ok() {
        if !allow_loopback || raw_host != "127.0.0.1" {
            return Err("raw ipv4 literal disallowed".to_string());
        }
        true
    } else {
        let lower = raw_host.to_ascii_lowercase();
        if allow_loopback && lower == "localhost" {
            true
        } else {
            if scheme != "https" {
                return Err("http only allowed for loopback".to_string());
            }
            validate_dns_hostname(&lower)?;
            false
        }
    };

    if port == 0 || (port != 443 && port < 1024 && !(allow_loopback && is_loopback)) {
        return Err("disallowed port".to_string());
    }

    if scheme == "http" && !is_loopback {
        return Err("http only allowed for loopback".to_string());
    }

    let normalized: String = parsed.into();
    if normalized.len() > MAX_WEBHOOK_URL_LEN {
        return Err("invalid url length".to_string());
    }

    Ok(ValidatedUrl {
        url: normalized,
        host: raw_host.to_ascii_lowercase(),
        port,
        is_loopback,
    })
}

fn parse_authority(authority: &str) -> Result<(&str, Option<u16>, bool), String> {
    if let Some(after_open) = authority.strip_prefix('[') {
        let close_idx = after_open
            .find(']')
            .ok_or_else(|| "unclosed ipv6 bracket".to_string())?;
        let host = &after_open[..close_idx];
        let tail = &after_open[close_idx + 1..];
        let port = parse_optional_port(tail)?;
        Ok((host, port, true))
    } else if let Some(colon_idx) = authority.find(':') {
        let host = &authority[..colon_idx];
        let tail = &authority[colon_idx..];
        if tail[1..].contains(':') {
            return Err("unexpected colon in authority".to_string());
        }
        let port = parse_optional_port(tail)?;
        if host.is_empty() {
            return Err("empty host".to_string());
        }
        Ok((host, port, false))
    } else {
        Ok((authority, None, false))
    }
}

fn parse_optional_port(tail: &str) -> Result<Option<u16>, String> {
    if tail.is_empty() {
        return Ok(None);
    }
    let port_str = tail
        .strip_prefix(':')
        .ok_or_else(|| "unexpected trailing authority chars".to_string())?;
    if port_str.is_empty() || port_str.len() > 5 || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid port".to_string());
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| "port out of range".to_string())?;
    Ok(Some(port))
}

fn validate_dns_hostname(lower: &str) -> Result<(), String> {
    if lower.is_empty() || lower.len() > 253 {
        return Err("invalid hostname length".to_string());
    }
    if lower.starts_with('.') || lower.ends_with('.') {
        return Err("leading or trailing dot disallowed".to_string());
    }

    if lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
        || lower.ends_with(".localdomain")
        || lower.ends_with(".arpa")
    {
        return Err("local or reserved hostname disallowed".to_string());
    }

    let labels: Vec<&str> = lower.split('.').collect();
    if labels.len() < 2 {
        return Err("single-label hostname disallowed".to_string());
    }

    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return Err("invalid label length".to_string());
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err("label cannot start or end with hyphen".to_string());
        }
        if label.starts_with("0x")
            || (label.len() > 1
                && label.starts_with('0')
                && label.bytes().all(|b| b.is_ascii_digit()))
        {
            return Err("numeric obfuscated label disallowed".to_string());
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err("invalid character in hostname label".to_string());
        }
    }

    let tld = labels.last().copied().unwrap_or("");
    let valid_tld = tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic());
    if !valid_tld {
        return Err("invalid tld".to_string());
    }

    Ok(())
}

/// Returns `true` if `ip` is NOT a globally routable unicast address (SSRF defense).
/// When `allow_loopback` is `true` (debug builds only), loopback addresses return `false`.
pub fn is_non_global_ip(ip: IpAddr, allow_loopback: bool) -> bool {
    let allow_loopback = effective_allow_loopback(allow_loopback);
    match ip {
        IpAddr::V4(v4) => is_non_global_ipv4(v4, allow_loopback),
        IpAddr::V6(v6) => is_non_global_ipv6(v6, allow_loopback),
    }
}

pub fn is_non_global_ipv4(v4: Ipv4Addr, allow_loopback: bool) -> bool {
    let allow_loopback = effective_allow_loopback(allow_loopback);
    if v4.is_loopback() {
        return !allow_loopback;
    }
    let [a, b, c, _d] = v4.octets();
    // 0.0.0.0/8 ("This network")
    if a == 0 {
        return true;
    }
    // 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
    if v4.is_private() {
        return true;
    }
    // 100.64.0.0/10 (CGNAT / Shared Address Space)
    if a == 100 && (64..=127).contains(&b) {
        return true;
    }
    // 169.254.0.0/16 (Link-local / cloud metadata)
    if v4.is_link_local() {
        return true;
    }
    // 192.0.0.0/24 (IETF Protocol Assignments)
    if a == 192 && b == 0 && c == 0 {
        return true;
    }
    // 192.0.2.0/24 (TEST-NET-1), 198.51.100.0/24 (TEST-NET-2), 203.0.113.0/24 (TEST-NET-3)
    if v4.is_documentation() {
        return true;
    }
    // 192.88.99.0/24 (Deprecated 6to4 relay anycast)
    if a == 192 && b == 88 && c == 99 {
        return true;
    }
    // 198.18.0.0/15 (Benchmarking)
    if a == 198 && (b == 18 || b == 19) {
        return true;
    }
    // 224.0.0.0/4 (Multicast)
    if v4.is_multicast() {
        return true;
    }
    // 240.0.0.0/4 (Reserved + 255.255.255.255 broadcast)
    if a >= 240 || v4.is_broadcast() {
        return true;
    }
    false
}

pub fn is_non_global_ipv6(v6: Ipv6Addr, allow_loopback: bool) -> bool {
    let allow_loopback = effective_allow_loopback(allow_loopback);
    if v6.is_loopback() {
        return !allow_loopback;
    }
    if v6.is_unspecified() || v6.is_multicast() {
        return true;
    }
    let segs = v6.segments();

    // ULA fc00::/7
    if (segs[0] & 0xfe00) == 0xfc00 {
        return true;
    }
    // Link-local fe80::/10 and deprecated site-local fec0::/10
    if (segs[0] & 0xffc0) == 0xfe80 || (segs[0] & 0xffc0) == 0xfec0 {
        return true;
    }
    // Discard-only 100::/64
    if segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 {
        return true;
    }
    // IPv4-mapped ::ffff:0:0/96
    if v6.to_ipv4_mapped().is_some() {
        return true;
    }
    // IPv4-compatible ::/96
    if segs[0] == 0 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 && segs[4] == 0 && segs[5] == 0
    {
        return true;
    }
    // NAT64 well-known 64:ff9b::/96 and local-use 64:ff9b:1::/48
    if segs[0] == 0x0064 && segs[1] == 0xff9b {
        return true;
    }

    // Reject everything outside Global Unicast 2000::/3
    if (segs[0] & 0xe000) != 0x2000 {
        return true;
    }

    // Inside 2000::/3, reject special-purpose allocations:
    // Teredo 2001::/32
    if segs[0] == 0x2001 && segs[1] == 0x0000 {
        return true;
    }
    // Benchmarking 2001:2::/48
    if segs[0] == 0x2001 && segs[1] == 0x0002 && segs[2] == 0x0000 {
        return true;
    }
    // ORCHID 2001:10::/28 and ORCHIDv2 2001:20::/28
    if segs[0] == 0x2001 && ((segs[1] & 0xfff0) == 0x0010 || (segs[1] & 0xfff0) == 0x0020) {
        return true;
    }
    // Documentation 2001:db8::/32
    if segs[0] == 0x2001 && segs[1] == 0x0db8 {
        return true;
    }
    // 6to4 2002::/16
    if segs[0] == 0x2002 {
        return true;
    }
    // Documentation 3fff::/20 (RFC 9637)
    if segs[0] == 0x3fff && (segs[1] & 0xf000) == 0x0000 {
        return true;
    }

    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn shared_webhook_url_vectors() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../vectors/webhook-urls.json");
        let raw_res = std::fs::read_to_string(&path);
        assert!(
            raw_res.is_ok(),
            "failed to read {}: {:?}",
            path.display(),
            raw_res.err()
        );
        let Ok(raw_json) = raw_res else {
            return;
        };
        let parsed_res: Result<serde_json::Value, _> = serde_json::from_str(&raw_json);
        assert!(parsed_res.is_ok(), "invalid json in {}", path.display());
        let Ok(parsed) = parsed_res else {
            return;
        };

        let accepts_opt = parsed.get("accept").and_then(|v| v.as_array());
        assert!(accepts_opt.is_some(), "missing accept array");
        let Some(accepts) = accepts_opt else {
            return;
        };
        assert!(!accepts.is_empty());
        for entry in accepts {
            let u_opt = entry.as_str();
            assert!(u_opt.is_some(), "non-string accept entry");
            let Some(u) = u_opt else {
                return;
            };
            let res = validate_webhook_url(u, false);
            assert!(res.is_ok(), "expected accept for {u}, got {res:?}");
        }

        let rejects_opt = parsed.get("reject").and_then(|v| v.as_array());
        assert!(rejects_opt.is_some(), "missing reject array");
        let Some(rejects) = rejects_opt else {
            return;
        };
        assert!(!rejects.is_empty());
        for entry in rejects {
            let u_opt = entry.get("url").and_then(|v| v.as_str());
            assert!(u_opt.is_some(), "reject entry missing url");
            let Some(u) = u_opt else {
                return;
            };
            let reason = entry
                .get("reason")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown");
            let res = validate_webhook_url(u, false);
            assert!(
                res.is_err(),
                "expected reject for {u} ({reason}), got {res:?}"
            );
        }
    }

    #[cfg(debug_assertions)]
    #[test]
    fn allow_loopback_only_permits_loopback_targets() {
        assert!(validate_webhook_url("http://127.0.0.1/cb", true).is_ok());
        assert!(validate_webhook_url("http://127.0.0.1:8080/cb", true).is_ok());
        assert!(validate_webhook_url("http://localhost:8080/cb", true).is_ok());
        assert!(validate_webhook_url("http://[::1]:8080/cb", true).is_ok());
        assert!(validate_webhook_url("http://127.0.0.1:0/cb", true).is_err());
        assert!(validate_webhook_url("http://127.0.0.1:8080/cb", false).is_err());
        assert!(validate_webhook_url("http://hooks.example.com/cb", true).is_err());
        assert!(validate_webhook_url("http://10.0.0.1:8080/cb", true).is_err());
        assert!(validate_webhook_url("http://169.254.169.254:8080/cb", true).is_err());
        let q_512 = format!(
            "https://hooks.example.com?{}",
            "a".repeat(512 - "https://hooks.example.com?".len())
        );
        assert!(validate_webhook_url(&q_512, false).is_err());
    }

    #[cfg(not(debug_assertions))]
    #[test]
    fn release_build_forces_allow_loopback_false() {
        assert!(!effective_allow_loopback(true));
        assert!(validate_webhook_url("http://127.0.0.1:8080/cb", true).is_err());
        assert!(validate_webhook_url("https://127.0.0.1/cb", true).is_err());
        if let Ok(ip) = "127.0.0.1".parse::<IpAddr>() {
            assert!(is_non_global_ip(ip, true));
        }
    }

    #[test]
    fn is_non_global_ip_ranges() {
        let non_global = [
            "0.0.0.0",
            "0.10.20.30",
            "127.0.0.1",
            "127.255.255.254",
            "10.0.0.1",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "100.127.255.254",
            "192.0.0.1",
            "192.0.2.1",
            "192.88.99.1",
            "198.18.0.1",
            "198.19.255.254",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "fe80::1",
            "fec0::1",
            "fc00::1",
            "fd12:3456::1",
            "ff02::1",
            "100::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:8.8.8.8",
            "::127.0.0.1",
            "64:ff9b::127.0.0.1",
            "64:ff9b:1::10.0.0.1",
            "2001:db8::1",
            "2001::1",
            "2001:2::1",
            "2001:10::1",
            "2001:20::1",
            "2002:7f00:1::",
            "3fff::1",
            "4000::1",
        ];
        for s in non_global {
            let parsed_ip = s.parse::<IpAddr>();
            assert!(parsed_ip.is_ok(), "bad ip literal {s}");
            if let Ok(ip) = parsed_ip {
                assert!(is_non_global_ip(ip, false), "expected non-global for {s}");
            }
        }

        let global = [
            "1.1.1.1",
            "8.8.8.8",
            "100.63.255.254",
            "100.128.0.1",
            "172.15.255.254",
            "172.32.0.1",
            "192.0.1.1",
            "198.20.0.1",
            "2001:4860:4860::8888",
            "2606:4700:4700::1111",
            "2a00:1450:4001:800::200e",
        ];
        for s in global {
            let parsed_ip = s.parse::<IpAddr>();
            assert!(parsed_ip.is_ok(), "bad ip literal {s}");
            if let Ok(ip) = parsed_ip {
                assert!(!is_non_global_ip(ip, false), "expected global for {s}");
            }
        }

        #[cfg(debug_assertions)]
        {
            if let Ok(ip) = "127.0.0.1".parse::<IpAddr>() {
                assert!(!is_non_global_ip(ip, true));
            }
            if let Ok(ip) = "::1".parse::<IpAddr>() {
                assert!(!is_non_global_ip(ip, true));
            }
            if let Ok(ip) = "169.254.169.254".parse::<IpAddr>() {
                assert!(is_non_global_ip(ip, true));
            }
        }
    }
}
