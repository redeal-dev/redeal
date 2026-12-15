//! HTTP routes: raw-body handlers, engine-canon parsing (spec 4.3/7).

use crate::ratelimit::ip_keys;
use crate::service::{now_s, ApiError, AppState, AuthKind, RateClass};
use axum::body::{Body, HttpBody};
use axum::extract::{ConnectInfo, FromRequestParts, Path, RawQuery, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::Router;
use engine::canon::{is_lower_hex_sha256, parse};
use engine::deal::State as DealState;
use engine::zeroize::Zeroizing;
use serde::Serialize;
use std::convert::Infallible;
use std::future::poll_fn;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

#[derive(Clone, Copy)]
pub struct ConnInfo(Option<SocketAddr>);

impl<S: Send + Sync> FromRequestParts<S> for ConnInfo {
    type Rejection = Infallible;
    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        Ok(ConnInfo(
            parts
                .extensions
                .get::<ConnectInfo<SocketAddr>>()
                .map(|c| c.0),
        ))
    }
}

#[derive(Serialize)]
struct ApiErrorBody {
    error: String,
    message: String,
}

fn dto_response<T: Serialize>(status: u16, dto: &T) -> Response {
    match serde_json::to_vec(dto) {
        Ok(b) => json_response(status, b),
        Err(_) => err_response(&ApiError::internal()),
    }
}

fn err_response(err: &ApiError) -> Response {
    let body = ApiErrorBody {
        error: err.code.to_string(),
        message: err.message.clone(),
    };
    let bytes = serde_json::to_vec(&body).unwrap_or_default();
    let status = StatusCode::from_u16(err.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut headers = HeaderMap::new();
    headers.insert(
        axum::http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    if let Some(ra) = err.retry_after {
        if let Ok(v) = HeaderValue::from_str(&ra.to_string()) {
            headers.insert(axum::http::header::RETRY_AFTER, v);
        }
    }
    (status, headers, bytes).into_response()
}

fn json_response(status: u16, bytes: Vec<u8>) -> Response {
    let status = StatusCode::from_u16(status).unwrap_or(StatusCode::OK);
    (
        status,
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        bytes,
    )
        .into_response()
}

fn rate_limited() -> Response {
    err_response(&ApiError::rate_limited(5))
}

pub fn client_ip(
    headers: &HeaderMap,
    conn: Option<SocketAddr>,
    dev_mode: bool,
) -> Result<IpAddr, ApiError> {
    if dev_mode {
        if let Some(c) = conn {
            if !c.ip().to_canonical().is_loopback() {
                return Err(ApiError::internal());
            }
        }
        let vals: Vec<&HeaderValue> = headers.get_all("x-real-ip").into_iter().collect();
        if vals.len() == 1 {
            if let Ok(s) = vals[0].to_str() {
                if let Ok(ip) = s.trim().parse::<IpAddr>() {
                    return Ok(ip);
                }
            }
        }
        return Ok(conn
            .map(|c| c.ip())
            .unwrap_or_else(|| IpAddr::from([127, 0, 0, 1])));
    }
    let remote = conn.ok_or_else(ApiError::internal)?;
    if !remote.ip().to_canonical().is_loopback() {
        return Err(ApiError::internal());
    }
    let vals: Vec<&HeaderValue> = headers.get_all("x-real-ip").into_iter().collect();
    if vals.len() != 1 {
        return Err(ApiError::internal());
    }
    let s = vals[0].to_str().map_err(|_| ApiError::internal())?;
    s.trim().parse::<IpAddr>().map_err(|_| ApiError::internal())
}

fn valid_content_type(headers: &HeaderMap) -> bool {
    let vals: Vec<&HeaderValue> = headers.get_all("content-type").into_iter().collect();
    if vals.len() != 1 {
        return false;
    }
    let Ok(ct) = vals[0].to_str() else {
        return false;
    };
    let mut parts = ct.split(';').map(|s| s.trim());
    if !parts
        .next()
        .map(|m| m.eq_ignore_ascii_case("application/json"))
        .unwrap_or(false)
    {
        return false;
    }
    let mut seen_charset = false;
    for p in parts {
        let Some((k, v)) = p.split_once('=') else {
            return false;
        };
        if seen_charset || !k.trim().eq_ignore_ascii_case("charset") {
            return false;
        }
        seen_charset = true;
        if !v.trim().trim_matches('"').eq_ignore_ascii_case("utf-8") {
            return false;
        }
    }
    true
}

async fn read_into(body: Body, max: usize, buf: &mut Vec<u8>) -> Result<(), ApiError> {
    if body.size_hint().lower() > max as u64 {
        return Err(ApiError::payload_too_large());
    }
    let mut body = body;
    let fut = async {
        loop {
            let Some(frame) = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await else {
                break;
            };
            let frame = frame.map_err(|_| ApiError::from_engine("INVALID_JSON"))?;
            let Ok(chunk) = frame.into_data() else {
                continue;
            };
            if buf.len().saturating_add(chunk.len()) > max {
                return Err(ApiError::payload_too_large());
            }
            buf.extend_from_slice(&chunk);
        }
        Ok(())
    };
    tokio::time::timeout(Duration::from_secs(10), fut)
        .await
        .map_err(|_| ApiError::from_engine("INVALID_JSON"))?
}

fn valid_deal_id(s: &str) -> bool {
    s.strip_prefix("d_")
        .map(is_lower_hex_sha256)
        .unwrap_or(false)
}

fn valid_token_shape(s: &str) -> bool {
    match s.strip_prefix("ct_").or_else(|| s.strip_prefix("it_")) {
        Some(r) => is_lower_hex_sha256(r),
        None => false,
    }
}

fn bearer_token(headers: &HeaderMap) -> Option<String> {
    let vals: Vec<&HeaderValue> = headers
        .get_all(axum::http::header::AUTHORIZATION)
        .into_iter()
        .collect();
    if vals.len() != 1 {
        return None;
    }
    let s = vals[0].to_str().ok()?;
    let mut parts = s.split(' ');
    let scheme = parts.next()?;
    let token = parts.next()?;
    if parts.next().is_some() || !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    if valid_token_shape(token) {
        Some(token.to_string())
    } else {
        None
    }
}

/// Syntax gate, then service preauth_auth (read-only penalty check ->
/// SQLite auth -> Table B) — all before any Content-Type/body handling (spec 4.3).
async fn pre_auth(
    state: &AppState,
    headers: &HeaderMap,
    conn: ConnInfo,
    deal_id: &str,
) -> Result<AuthKind, Response> {
    pre_auth_class(state, headers, conn, deal_id, RateClass::B).await
}

async fn pre_auth_class(
    state: &AppState,
    headers: &HeaderMap,
    conn: ConnInfo,
    deal_id: &str,
    class: RateClass,
) -> Result<AuthKind, Response> {
    let ip = client_ip(headers, conn.0, state.dev_mode).map_err(|e| err_response(&e))?;
    let client = ip_keys(ip);
    let token = if valid_deal_id(deal_id) {
        bearer_token(headers)
    } else {
        None
    };
    let Some(token) = token else {
        if !state.limiter.charge_c(now_s(), &client) {
            return Err(rate_limited());
        }
        return Err(err_response(&ApiError::unauthorized()));
    };
    state
        .preauth_auth_class(deal_id, &token, &client, class)
        .await
        .map_err(|e| err_response(&e))
}

macro_rules! client_or_return {
    ($state:expr, $headers:expr, $conn:expr) => {
        match client_ip_err($headers, $conn, $state.dev_mode) {
            Ok(c) => c,
            Err(r) => return r,
        }
    };
}

async fn create_deal(
    State(state): State<Arc<AppState>>,
    ConnInfo(conn): ConnInfo,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let client = client_or_return!(&state, &headers, conn);
    if !state.limiter.charge_a_phase1(now_s(), &client) {
        return rate_limited();
    }
    if !valid_content_type(&headers) {
        return err_response(&ApiError::unsupported_media_type());
    }
    let mut bytes: Vec<u8> = Vec::new();
    if let Err(e) = read_into(body, 65_536, &mut bytes).await {
        return err_response(&e);
    }
    let req = match parse(&bytes) {
        Ok(v) => v,
        Err(e) => return err_response(&ApiError::from(e)),
    };
    let n_parties = req
        .get("parties")
        .and_then(|v| v.as_array())
        .map(|a| a.len() as u64)
        .unwrap_or(0);
    if !state
        .limiter
        .charge_a_phase2(now_s(), &client, n_parties + (bytes.len() / 1024) as u64)
    {
        return rate_limited();
    }
    match state.create_deal(&req).await {
        Ok(out) => dto_response(201, &out),
        Err(e) => err_response(&e),
    }
}

fn parse_long_poll(raw: Option<&str>) -> Result<Option<(DealState, u64)>, ApiError> {
    let Some(qs) = raw.filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let mut after: Option<DealState> = None;
    let mut wait_s: Option<u64> = None;
    for pair in qs.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            return Err(ApiError::invalid_params());
        };
        match k {
            "after_state" if after.is_none() => {
                after = Some(DealState::parse(v).ok_or_else(ApiError::invalid_params)?);
            }
            "wait_s" if wait_s.is_none() => {
                let n: u64 = v.parse().map_err(|_| ApiError::invalid_params())?;
                if !(1..=25).contains(&n) {
                    return Err(ApiError::invalid_params());
                }
                wait_s = Some(n);
            }
            _ => return Err(ApiError::invalid_params()),
        }
    }
    match (after, wait_s) {
        (Some(s), Some(w)) => Ok(Some((s, w))),
        _ => Err(ApiError::invalid_params()),
    }
}

async fn get_deal(
    State(state): State<Arc<AppState>>,
    conn: ConnInfo,
    headers: HeaderMap,
    Path(deal_id): Path<String>,
    RawQuery(raw_q): RawQuery,
) -> Response {
    let auth = match pre_auth(&state, &headers, conn, &deal_id).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let lp = match parse_long_poll(raw_q.as_deref()) {
        Ok(v) => v,
        Err(e) => return err_response(&e),
    };
    let res = match lp {
        Some((after, wait_s)) => state.get_deal_wait(&deal_id, auth, after, wait_s).await,
        None => state.get_deal(&deal_id, auth).await,
    };
    match res {
        Ok(v) => json_response(200, v.to_jcs()),
        Err(e) => err_response(&e),
    }
}

async fn cancel_deal(
    State(state): State<Arc<AppState>>,
    conn: ConnInfo,
    headers: HeaderMap,
    Path(deal_id): Path<String>,
    body: Body,
) -> Response {
    let auth = match pre_auth(&state, &headers, conn, &deal_id).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    if auth != AuthKind::Creator {
        return err_response(&ApiError::forbidden());
    }
    let has_ct = headers.contains_key(axum::http::header::CONTENT_TYPE);
    if has_ct && !valid_content_type(&headers) {
        return err_response(&ApiError::unsupported_media_type());
    }
    let mut bytes: Vec<u8> = Vec::new();
    if let Err(e) = read_into(body, 4096, &mut bytes).await {
        return err_response(&e);
    }
    if !has_ct && !bytes.is_empty() {
        return err_response(&ApiError::unsupported_media_type());
    }
    match state.cancel(&deal_id, auth).await {
        Ok(ack) => dto_response(200, &ack),
        Err(e) => err_response(&e),
    }
}

fn client_ip_err(
    headers: &HeaderMap,
    conn: Option<SocketAddr>,
    dev_mode: bool,
) -> Result<(String, String), Response> {
    client_ip(headers, conn, dev_mode)
        .map(ip_keys)
        .map_err(|e| err_response(&e))
}

async fn party_post(
    state: Arc<AppState>,
    conn: ConnInfo,
    headers: HeaderMap,
    deal_id: String,
    body: Body,
    is_reveal: bool,
) -> Response {
    let auth = match pre_auth(&state, &headers, conn, &deal_id).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    if auth == AuthKind::Creator {
        return err_response(&ApiError::forbidden());
    }
    if !valid_content_type(&headers) {
        return err_response(&ApiError::unsupported_media_type());
    }
    let mut buf = Zeroizing::new(Vec::with_capacity(4096));
    if let Err(e) = read_into(body, 4096, &mut buf).await {
        return err_response(&e);
    }
    let req = match parse(&buf) {
        Ok(v) => v,
        Err(e) => return err_response(&ApiError::from(e)),
    };
    let res = if is_reveal {
        state.reveal(&deal_id, auth, &req).await
    } else {
        state.commit(&deal_id, auth, &req).await
    };
    match res {
        Ok(ack) => dto_response(200, &ack),
        Err(e) => err_response(&e),
    }
}

async fn commit_deal(
    State(s): State<Arc<AppState>>,
    c: ConnInfo,
    h: HeaderMap,
    Path(id): Path<String>,
    b: Body,
) -> Response {
    party_post(s, c, h, id, b, false).await
}

async fn reveal_deal(
    State(s): State<Arc<AppState>>,
    c: ConnInfo,
    h: HeaderMap,
    Path(id): Path<String>,
    b: Body,
) -> Response {
    party_post(s, c, h, id, b, true).await
}

async fn get_certificate(
    State(state): State<Arc<AppState>>,
    conn: ConnInfo,
    headers: HeaderMap,
    Path(cert_id): Path<String>,
) -> Response {
    let client = client_or_return!(&state, &headers, conn.0);
    if !state.limiter.charge_c(now_s(), &client) {
        return rate_limited();
    }
    match state.get_certificate(&cert_id).await {
        Ok(j) => json_response(200, j.into_bytes()),
        Err(e) => err_response(&e),
    }
}

async fn get_status(
    State(state): State<Arc<AppState>>,
    conn: ConnInfo,
    headers: HeaderMap,
) -> Response {
    let client = client_or_return!(&state, &headers, conn.0);
    if !state.limiter.charge_c(now_s(), &client) {
        return rate_limited();
    }
    json_response(200, state.status().to_jcs())
}

async fn put_webhook(
    State(state): State<Arc<AppState>>,
    conn: ConnInfo,
    headers: HeaderMap,
    Path(deal_id): Path<String>,
    body: Body,
) -> Response {
    let auth = match pre_auth_class(&state, &headers, conn, &deal_id, RateClass::Webhook).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    if !valid_content_type(&headers) {
        return err_response(&ApiError::unsupported_media_type());
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(4096));
    if let Err(e) = read_into(body, 4096, &mut bytes).await {
        return err_response(&e);
    }
    let req = match parse(&bytes) {
        Ok(v) => v,
        Err(e) => return err_response(&ApiError::from(e)),
    };
    match state.put_webhook(&deal_id, auth, &req).await {
        Ok(v) => json_response(200, v.to_jcs()),
        Err(e) => err_response(&e),
    }
}

async fn delete_webhook(
    State(state): State<Arc<AppState>>,
    conn: ConnInfo,
    headers: HeaderMap,
    Path(deal_id): Path<String>,
) -> Response {
    let auth = match pre_auth_class(&state, &headers, conn, &deal_id, RateClass::Webhook).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    match state.delete_webhook(&deal_id, auth).await {
        Ok(v) => json_response(200, v.to_jcs()),
        Err(e) => err_response(&e),
    }
}

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/v1/deals", post(create_deal))
        .route("/v1/deals/{id}", get(get_deal))
        .route("/v1/deals/{id}/cancel", post(cancel_deal))
        .route("/v1/deals/{id}/commit", post(commit_deal))
        .route("/v1/deals/{id}/reveal", post(reveal_deal))
        .route(
            "/v1/deals/{id}/webhook",
            put(put_webhook).delete(delete_webhook),
        )
        .route("/v1/certificates/{cert_id}", get(get_certificate))
        .route("/v1/status", get(get_status))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_type_rules() {
        let mut h = HeaderMap::new();
        h.insert("content-type", HeaderValue::from_static("application/json"));
        assert!(valid_content_type(&h));
        let mut h2 = HeaderMap::new();
        h2.insert(
            "content-type",
            HeaderValue::from_static("Application/JSON; charset=\"utf-8\""),
        );
        assert!(valid_content_type(&h2));
        let mut h3 = HeaderMap::new();
        h3.insert(
            "content-type",
            HeaderValue::from_static("application/json; charset=iso-8859-1"),
        );
        assert!(!valid_content_type(&h3));
        let mut h4 = HeaderMap::new();
        h4.insert("content-type", HeaderValue::from_static("text/plain"));
        assert!(!valid_content_type(&h4));
        let mut h5 = HeaderMap::new();
        h5.append("content-type", HeaderValue::from_static("application/json"));
        h5.append(
            "content-type",
            HeaderValue::from_bytes(b"\xff").expect("nonutf8"),
        );
        assert!(!valid_content_type(&h5));
        assert!(!valid_content_type(&HeaderMap::new()));
    }

    #[test]
    fn client_ip_prod_and_dev() {
        let mut h = HeaderMap::new();
        h.insert("x-real-ip", HeaderValue::from_static("198.51.100.4"));
        let lb4: SocketAddr = "127.0.0.1:1234".parse().expect("sa");
        let lb6_mapped: SocketAddr = "[::ffff:127.0.0.1]:1234".parse().expect("sa6");
        let remote: SocketAddr = "203.0.113.1:1234".parse().expect("remote");
        assert_eq!(
            client_ip(&h, Some(lb4), false).expect("prod"),
            "198.51.100.4".parse::<IpAddr>().expect("ip")
        );
        assert!(client_ip(&h, Some(lb6_mapped), false).is_ok());
        assert!(client_ip(&h, Some(remote), false).is_err());
        assert!(client_ip(&h, None, false).is_err());
        assert!(client_ip(&HeaderMap::new(), Some(lb4), false).is_err());
        let mut dup = HeaderMap::new();
        dup.append("x-real-ip", HeaderValue::from_static("1.1.1.1"));
        dup.append("x-real-ip", HeaderValue::from_static("2.2.2.2"));
        assert!(client_ip(&dup, Some(lb4), false).is_err());
        assert!(client_ip(&h, Some(lb4), true).is_ok());
        assert!(client_ip(&h, Some(remote), true).is_err());
    }
}
