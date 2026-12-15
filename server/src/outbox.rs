//! Non-blocking FIFO SQLite outbox writer (`webhook_outbox.db`).

use engine::zeroize::Zeroizing;
use rusqlite::config::DbConfig;
use rusqlite::limits::Limit;
use rusqlite::{params, Connection, OpenFlags};
use std::fmt;
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::Arc;
use std::time::Duration;

const OUTBOX_DDL: &str = "\
PRAGMA busy_timeout = 5000;\
PRAGMA journal_mode = WAL;\
PRAGMA synchronous = FULL;\
CREATE TABLE IF NOT EXISTS webhook_outbox (\
    id INTEGER PRIMARY KEY AUTOINCREMENT,\
    delivery_id TEXT NOT NULL UNIQUE,\
    deal_id TEXT NOT NULL,\
    target_url TEXT NOT NULL,\
    secret_hex TEXT NOT NULL,\
    event TEXT NOT NULL,\
    payload_json TEXT NOT NULL,\
    attempts INTEGER NOT NULL DEFAULT 0,\
    next_attempt_at INTEGER NOT NULL,\
    lease_until INTEGER NOT NULL DEFAULT 0,\
    status TEXT NOT NULL DEFAULT 'pending',\
    created_at INTEGER NOT NULL,\
    last_error TEXT\
);\
CREATE INDEX IF NOT EXISTS idx_webhook_outbox_due ON webhook_outbox(status, next_attempt_at, lease_until);";

const OUTBOX_QUEUE_CAP: usize = 4096;
const OUTBOX_SQLITE_MAX_LEN: i32 = 65_536;

#[derive(Clone)]
pub struct OutboxJob {
    pub delivery_id: String,
    pub deal_id: String,
    pub target_url: String,
    pub secret_hex: Zeroizing<String>,
    pub event: String,
    pub payload_json: String,
    pub created_at: i64,
}

impl fmt::Debug for OutboxJob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OutboxJob")
            .field("delivery_id", &self.delivery_id)
            .field("deal_id", &self.deal_id)
            .field("target_url", &"<redacted>")
            .field("secret_hex", &"<redacted>")
            .field("event", &self.event)
            .field("payload_json", &"<redacted>")
            .field("created_at", &self.created_at)
            .finish()
    }
}

enum OutboxCmd {
    Enqueue(OutboxJob),
    Flush(mpsc::SyncSender<()>),
}

#[derive(Clone)]
pub struct OutboxWriter {
    tx: Arc<SyncSender<OutboxCmd>>,
}

#[cfg(unix)]
fn set_mode(path: &str, mode: u32) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).map_err(|e| e.to_string())
}

#[cfg(not(unix))]
fn set_mode(_path: &str, _mode: u32) -> Result<(), String> {
    Ok(())
}

fn open_outbox_conn(path: &str, group_rw: bool) -> Result<Connection, String> {
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE;
    let conn = Connection::open_with_flags(path, flags).map_err(|e| e.to_string())?;
    let is_real_file = path != ":memory:" && !path.contains("mode=memory");
    let mode = if group_rw { 0o660 } else { 0o600 };
    if is_real_file {
        let _ = set_mode(path, mode);
    }
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)
        .map_err(|e| e.to_string())?;
    let _prev_limit = conn.set_limit(Limit::SQLITE_LIMIT_LENGTH, OUTBOX_SQLITE_MAX_LEN);
    conn.execute_batch(OUTBOX_DDL).map_err(|e| e.to_string())?;
    if is_real_file {
        for suffix in ["", "-wal", "-shm"] {
            let p = format!("{path}{suffix}");
            if std::path::Path::new(&p).exists() {
                let _ = set_mode(&p, mode);
            }
        }
    }
    Ok(conn)
}

impl OutboxWriter {
    /// Starts the dedicated outbox DB writer thread. Validates/initializes DB eagerly before returning.
    pub fn open(path: &str, group_rw: bool) -> Result<Self, String> {
        let conn = open_outbox_conn(path, group_rw)?;
        let is_real_file = path != ":memory:" && !path.contains("mode=memory");
        let mode = if group_rw { 0o660 } else { 0o600 };
        let wal_path = path.to_string();
        let (tx, rx) = mpsc::sync_channel::<OutboxCmd>(OUTBOX_QUEUE_CAP);
        std::thread::Builder::new()
            .name("outbox-writer".to_string())
            .spawn(move || {
                let mut wal_synced = !is_real_file;
                while let Ok(cmd) = rx.recv() {
                    match cmd {
                        OutboxCmd::Enqueue(job) => {
                            if insert_job(&conn, &job).is_ok() && !wal_synced {
                                let wal = format!("{wal_path}-wal");
                                let shm = format!("{wal_path}-shm");
                                let wal_ok = std::path::Path::new(&wal).exists();
                                let shm_ok = std::path::Path::new(&shm).exists();
                                if wal_ok {
                                    let _ = set_mode(&wal, mode);
                                }
                                if shm_ok {
                                    let _ = set_mode(&shm, mode);
                                }
                                wal_synced = wal_ok && shm_ok;
                            }
                        }
                        OutboxCmd::Flush(ack) => {
                            let _ = ack.send(());
                            break;
                        }
                    }
                }
            })
            .map_err(|e| e.to_string())?;
        Ok(Self { tx: Arc::new(tx) })
    }

    /// Enqueues a delivery job without blocking callers; returns false if the bounded FIFO is full.
    pub fn enqueue(&self, job: OutboxJob) -> bool {
        match self.tx.try_send(OutboxCmd::Enqueue(job)) {
            Ok(()) => true,
            Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => false,
        }
    }

    /// Flushes already-queued jobs up to `timeout` on server shutdown without blocking on a full queue.
    pub fn flush_shutdown(&self, timeout: Duration) {
        let deadline = std::time::Instant::now() + timeout;
        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        loop {
            match self.tx.try_send(OutboxCmd::Flush(ack_tx.clone())) {
                Ok(()) => break,
                Err(TrySendError::Disconnected(_)) => return,
                Err(TrySendError::Full(_)) => {
                    let rem = deadline.saturating_duration_since(std::time::Instant::now());
                    if rem.is_zero() {
                        return;
                    }
                    std::thread::sleep(rem.min(Duration::from_millis(10)));
                }
            }
        }
        let rem = deadline.saturating_duration_since(std::time::Instant::now());
        let _ = ack_rx.recv_timeout(rem);
    }
}

fn insert_job(conn: &Connection, job: &OutboxJob) -> Result<(), String> {
    conn.execute(
        "INSERT OR IGNORE INTO webhook_outbox \
         (delivery_id, deal_id, target_url, secret_hex, event, payload_json, next_attempt_at, created_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7)",
        params![
            job.delivery_id,
            job.deal_id,
            job.target_url,
            job.secret_hex.as_str(),
            job.event,
            job.payload_json,
            job.created_at
        ],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_job_and_enforces_limit() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("redeal-outbox-test-{}.db", std::process::id()));
        let path_s = path.to_string_lossy().to_string();
        let _ = std::fs::remove_file(&path);
        let w = OutboxWriter::open(&path_s, false).expect("open");
        let first = OutboxJob {
            delivery_id: "wh_test1".to_string(),
            deal_id: "d_abc".to_string(),
            target_url: "https://hooks.example.com/cb?tok=1".to_string(),
            secret_hex: Zeroizing::new("aa".repeat(32)),
            event: "REVEALING".to_string(),
            payload_json: r#"{"event":"deal.transition"}"#.to_string(),
            created_at: 1000,
        };
        let dbg = format!("{first:?}");
        assert!(!dbg.contains("hooks.example.com"));
        assert!(!dbg.contains(&"aa".repeat(32)));
        assert!(!dbg.contains("deal.transition"));
        assert!(w.enqueue(first));
        // Oversize payload (>65536 bytes) fails insert silently without panicking or breaking subsequent rows.
        assert!(w.enqueue(OutboxJob {
            delivery_id: "wh_big".to_string(),
            deal_id: "d_abc".to_string(),
            target_url: "https://hooks.example.com/cb".to_string(),
            secret_hex: Zeroizing::new("aa".repeat(32)),
            event: "REVEALING".to_string(),
            payload_json: "x".repeat(70_000),
            created_at: 1000,
        }));
        w.flush_shutdown(Duration::from_secs(2));
        let conn = Connection::open(&path).expect("reopen");
        let cnt: i64 = conn
            .query_row("SELECT COUNT(*) FROM webhook_outbox", [], |r| r.get(0))
            .expect("count");
        assert_eq!(cnt, 1);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{path_s}-wal"));
        let _ = std::fs::remove_file(format!("{path_s}-shm"));
    }
}
