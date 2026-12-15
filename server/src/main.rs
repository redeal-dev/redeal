#![forbid(unsafe_code)]

mod db;
mod longpoll;
mod outbox;
mod ratelimit;
mod routes;
mod service;
mod signer;
mod webhook;

use outbox::OutboxWriter;
use service::AppState;
use signer::CertSigner;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

fn exit1() -> ! {
    std::process::exit(1)
}

#[tokio::main]
async fn main() {
    let mut dev_mode = false;
    let mut db_path = "redeal.db".to_string();
    let mut outbox_db: Option<String> = None;
    let mut outbox_group_rw = false;
    let mut allow_loopback_webhooks = false;
    let mut bind = "127.0.0.1:8080".to_string();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--dev-insecure-signer" => dev_mode = true,
            "--db" => db_path = args.next().unwrap_or_else(|| exit1()),
            "--outbox-db" => outbox_db = Some(args.next().unwrap_or_else(|| exit1())),
            "--outbox-group-rw" => outbox_group_rw = true,
            #[cfg(debug_assertions)]
            "--allow-loopback-webhooks" => allow_loopback_webhooks = true,
            "--bind" => bind = args.next().unwrap_or_else(|| exit1()),
            _ => exit1(),
        }
    }
    #[cfg(not(debug_assertions))]
    let _ = &mut allow_loopback_webhooks;

    let env_kms = std::env::var("REDEAL_KMS_KEY_ID")
        .ok()
        .filter(|v| !v.trim().is_empty());
    if dev_mode && env_kms.is_some() {
        exit1();
    }
    let signer = if dev_mode {
        let seed = match std::env::var("REDEAL_DEV_SEED_HEX") {
            Ok(hex) => {
                let bytes =
                    engine::canon::decode_hex_lower_zeroizing(&hex).unwrap_or_else(|| exit1());
                <[u8; 32]>::try_from(bytes.as_slice()).unwrap_or_else(|_| exit1())
            }
            Err(_) => {
                let mut s = [0u8; 32];
                if getrandom::fill(&mut s).is_err() {
                    exit1()
                }
                s
            }
        };
        Arc::new(CertSigner::dev(seed))
    } else {
        let key_id = env_kms.unwrap_or_else(|| exit1());
        match CertSigner::build_prod(&key_id).await {
            Ok(s) => Arc::new(s),
            Err(_) => exit1(),
        }
    };

    let legacy_env = std::env::var("REDEAL_LEGACY_KEYS").ok();
    let legacy = signer::parse_legacy_keys(legacy_env.as_deref(), &signer.current_pubkey_str())
        .unwrap_or_else(|_| exit1());

    let database = db::Db::open(&db_path).unwrap_or_else(|_| exit1());
    let outbox = outbox_db
        .as_deref()
        .map(|p| OutboxWriter::open(p, outbox_group_rw).unwrap_or_else(|_| exit1()));
    let state = Arc::new(AppState::with_options(
        database,
        signer,
        legacy,
        dev_mode,
        outbox.clone(),
        allow_loopback_webhooks,
    ));

    let sweeper_state = state.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            sweeper_state.sweeper_once().await;
        }
    });

    let listener = tokio::net::TcpListener::bind(&bind)
        .await
        .unwrap_or_else(|_| exit1());
    if !listener
        .local_addr()
        .ok()
        .is_some_and(|a| a.ip().to_canonical().is_loopback())
    {
        exit1();
    }
    let lp_shutdown = state.longpoll.clone();
    let app = routes::router(state).into_make_service_with_connect_info::<SocketAddr>();
    let shutdown = async move {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            let mut term = signal(SignalKind::terminate()).unwrap_or_else(|_| exit1());
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
        lp_shutdown.trigger_shutdown();
    };
    let served = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown)
        .await
        .is_ok();
    if let Some(w) = &outbox {
        w.flush_shutdown(Duration::from_secs(2));
    }
    if !served {
        exit1();
    }
}
