use rusqlite::config::DbConfig;
use rusqlite::{params, Connection, OpenFlags};
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

pub const MAX_ATTEMPTS: i64 = 8;
pub const LEASE_SECS: i64 = 30;
pub const PRUNE_AGE_SECS: i64 = 86_400;
pub const BACKOFF_SCHEDULE_SECS: [i64; 7] = [1, 5, 15, 60, 300, 900, 3600];

const DDL: &str = "\
PRAGMA busy_timeout = 5000;\
PRAGMA journal_mode = WAL;\
PRAGMA synchronous = NORMAL;\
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
CREATE INDEX IF NOT EXISTS idx_webhook_outbox_due \
    ON webhook_outbox(status, next_attempt_at, lease_until);";

#[derive(Clone)]
pub struct OutboxRow {
    pub id: i64,
    pub delivery_id: String,
    pub deal_id: String,
    pub target_url: String,
    pub secret_hex: String,
    pub event: String,
    pub payload_json: String,
    pub attempts: i64,
}

impl fmt::Debug for OutboxRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OutboxRow")
            .field("id", &self.id)
            .field("delivery_id", &self.delivery_id)
            .field("deal_id", &self.deal_id)
            .field("target_url", &"<redacted>")
            .field("secret_hex", &"<redacted>")
            .field("event", &self.event)
            .field("payload_json", &"<redacted>")
            .field("attempts", &self.attempts)
            .finish()
    }
}

#[derive(Clone)]
pub struct OutboxDb {
    conn: Arc<Mutex<Connection>>,
    wal_fix: Arc<Mutex<Option<(String, u32)>>>,
}

#[cfg(unix)]
fn set_mode(path: &str, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    if std::path::Path::new(path).exists() {
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
    }
}

#[cfg(not(unix))]
fn set_mode(_path: &str, _mode: u32) {}

fn sync_wal_perms(wal_fix: &Mutex<Option<(String, u32)>>) {
    if let Ok(mut wf) = wal_fix.lock() {
        if let Some((base, mode)) = wf.as_ref() {
            let wal = format!("{base}-wal");
            let shm = format!("{base}-shm");
            set_mode(&wal, *mode);
            set_mode(&shm, *mode);
            if std::path::Path::new(&wal).exists() && std::path::Path::new(&shm).exists() {
                wf.take();
            }
        }
    }
}

impl OutboxDb {
    #[cfg(test)]
    pub fn open(path: &str) -> Result<Self, String> {
        Self::open_with_mode(path, false)
    }

    pub fn open_with_mode(path: &str, group_rw: bool) -> Result<Self, String> {
        let is_real_file = path != ":memory:" && !path.contains("mode=memory");
        let mode = if group_rw { 0o660 } else { 0o600 };
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE;
        let conn = Connection::open_with_flags(path, flags)
            .map_err(|e| format!("failed to open outbox db: {e}"))?;
        if is_real_file {
            set_mode(path, mode);
        }
        conn.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)
            .map_err(|e| format!("failed to set db config: {e}"))?;
        conn.execute_batch(DDL)
            .map_err(|e| format!("failed to initialize outbox schema: {e}"))?;
        if is_real_file {
            for suffix in ["", "-wal", "-shm"] {
                set_mode(&format!("{path}{suffix}"), mode);
            }
        }
        let wal_fix = is_real_file.then(|| (path.to_string(), mode));
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            wal_fix: Arc::new(Mutex::new(wal_fix)),
        })
    }

    pub async fn claim_due(&self, now: i64, limit: usize) -> Result<Vec<OutboxRow>, String> {
        let conn = Arc::clone(&self.conn);
        let wal_fix = Arc::clone(&self.wal_fix);
        let limit_i64 = i64::try_from(limit).unwrap_or(16).max(1);
        tokio::task::spawn_blocking(move || {
            let guard = conn.lock().map_err(|_| "db mutex poisoned".to_string())?;
            let lease_until = now.saturating_add(LEASE_SECS);
            let mut stmt = guard
                .prepare_cached(
                    "UPDATE webhook_outbox \
                     SET lease_until = ?2 \
                     WHERE id IN ( \
                         SELECT id FROM webhook_outbox \
                         WHERE status = 'pending' \
                           AND next_attempt_at <= ?1 \
                           AND lease_until <= ?1 \
                         ORDER BY next_attempt_at ASC, id ASC \
                         LIMIT ?3 \
                     ) \
                     RETURNING id, delivery_id, deal_id, target_url, secret_hex, event, payload_json, attempts",
                )
                .map_err(|e| format!("claim prepare failed: {e}"))?;

            let rows = stmt
                .query_map(params![now, lease_until, limit_i64], |row| {
                    Ok(OutboxRow {
                        id: row.get(0)?,
                        delivery_id: row.get(1)?,
                        deal_id: row.get(2)?,
                        target_url: row.get(3)?,
                        secret_hex: row.get(4)?,
                        event: row.get(5)?,
                        payload_json: row.get(6)?,
                        attempts: row.get(7)?,
                    })
                })
                .map_err(|e| format!("claim query failed: {e}"))?;

            let mut out = Vec::new();
            for item in rows {
                out.push(item.map_err(|e| format!("claim row decode failed: {e}"))?);
            }
            drop(stmt);
            drop(guard);
            sync_wal_perms(&wal_fix);
            Ok(out)
        })
        .await
        .map_err(|_| "claim task panicked".to_string())?
    }

    pub async fn mark_delivered(&self, id: i64, now: i64) -> Result<(), String> {
        let conn = Arc::clone(&self.conn);
        let wal_fix = Arc::clone(&self.wal_fix);
        tokio::task::spawn_blocking(move || {
            let guard = conn.lock().map_err(|_| "db mutex poisoned".to_string())?;
            let mut stmt = guard
                .prepare_cached(
                    "UPDATE webhook_outbox \
                     SET status = 'delivered', \
                         attempts = attempts + 1, \
                         next_attempt_at = ?2, \
                         lease_until = 0, \
                         last_error = NULL \
                     WHERE id = ?1",
                )
                .map_err(|e| format!("mark_delivered prepare failed: {e}"))?;
            stmt.execute(params![id, now])
                .map_err(|e| format!("mark_delivered execute failed: {e}"))?;
            drop(stmt);
            drop(guard);
            sync_wal_perms(&wal_fix);
            Ok(())
        })
        .await
        .map_err(|_| "mark_delivered task panicked".to_string())?
    }

    pub async fn mark_dead(&self, id: i64, now: i64, reason: String) -> Result<(), String> {
        let conn = Arc::clone(&self.conn);
        let wal_fix = Arc::clone(&self.wal_fix);
        let reason = sanitize_error(&reason);
        tokio::task::spawn_blocking(move || {
            let guard = conn.lock().map_err(|_| "db mutex poisoned".to_string())?;
            let mut stmt = guard
                .prepare_cached(
                    "UPDATE webhook_outbox \
                     SET status = 'dead', \
                         attempts = attempts + 1, \
                         next_attempt_at = ?2, \
                         lease_until = 0, \
                         last_error = ?3 \
                     WHERE id = ?1",
                )
                .map_err(|e| format!("mark_dead prepare failed: {e}"))?;
            stmt.execute(params![id, now, reason])
                .map_err(|e| format!("mark_dead execute failed: {e}"))?;
            drop(stmt);
            drop(guard);
            sync_wal_perms(&wal_fix);
            Ok(())
        })
        .await
        .map_err(|_| "mark_dead task panicked".to_string())?
    }

    pub async fn record_retry_or_dead(
        &self,
        id: i64,
        prior_attempts: i64,
        now: i64,
        retry_after_secs: Option<u64>,
        reason: String,
    ) -> Result<(), String> {
        let new_attempts = prior_attempts.saturating_add(1);
        if new_attempts >= MAX_ATTEMPTS {
            return self.mark_dead(id, now, reason).await;
        }
        let delay = compute_backoff_secs(new_attempts, retry_after_secs);
        let next_at = now.saturating_add(delay);
        let conn = Arc::clone(&self.conn);
        let wal_fix = Arc::clone(&self.wal_fix);
        let reason = sanitize_error(&reason);
        tokio::task::spawn_blocking(move || {
            let guard = conn.lock().map_err(|_| "db mutex poisoned".to_string())?;
            let mut stmt = guard
                .prepare_cached(
                    "UPDATE webhook_outbox \
                     SET attempts = ?2, \
                         next_attempt_at = ?3, \
                         lease_until = 0, \
                         last_error = ?4 \
                     WHERE id = ?1",
                )
                .map_err(|e| format!("record_retry prepare failed: {e}"))?;
            stmt.execute(params![id, new_attempts, next_at, reason])
                .map_err(|e| format!("record_retry execute failed: {e}"))?;
            drop(stmt);
            drop(guard);
            sync_wal_perms(&wal_fix);
            Ok(())
        })
        .await
        .map_err(|_| "record_retry task panicked".to_string())?
    }

    pub async fn prune_old(&self, now: i64) -> Result<usize, String> {
        let cutoff = now.saturating_sub(PRUNE_AGE_SECS);
        let conn = Arc::clone(&self.conn);
        let wal_fix = Arc::clone(&self.wal_fix);
        tokio::task::spawn_blocking(move || {
            let guard = conn.lock().map_err(|_| "db mutex poisoned".to_string())?;
            let mut stmt = guard
                .prepare_cached(
                    "DELETE FROM webhook_outbox \
                     WHERE status IN ('delivered', 'dead') \
                       AND created_at <= ?1 \
                       AND next_attempt_at <= ?1",
                )
                .map_err(|e| format!("prune prepare failed: {e}"))?;
            let deleted = stmt
                .execute(params![cutoff])
                .map_err(|e| format!("prune execute failed: {e}"))?;
            drop(stmt);
            drop(guard);
            sync_wal_perms(&wal_fix);
            Ok(deleted)
        })
        .await
        .map_err(|_| "prune task panicked".to_string())?
    }

    #[cfg(test)]
    pub fn with_conn_sync<F, T>(&self, f: F) -> Result<T, String>
    where
        F: FnOnce(&Connection) -> Result<T, String>,
    {
        let guard = self
            .conn
            .lock()
            .map_err(|_| "db mutex poisoned".to_string())?;
        f(&guard)
    }
}

pub fn compute_backoff_secs(new_attempts: i64, retry_after_secs: Option<u64>) -> i64 {
    let idx = usize::try_from(new_attempts.saturating_sub(1)).unwrap_or(0);
    let sched = BACKOFF_SCHEDULE_SECS.get(idx).copied().unwrap_or(3600);
    match retry_after_secs {
        Some(ra) => {
            let clamped = i64::try_from(ra.clamp(1, 3600)).unwrap_or(3600);
            clamped.max(sched)
        }
        None => sched,
    }
}

fn sanitize_error(reason: &str) -> String {
    reason
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | ':'))
        .take(64)
        .collect()
}

pub fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_db_path(label: &str) -> PathBuf {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "redeal_notifier_db_{label}_{}_{id}.db",
            std::process::id()
        ))
    }

    fn cleanup_db(path: &PathBuf) {
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_file(format!("{}-wal", path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", path.display()));
    }

    #[test]
    fn backoff_schedule_and_retry_after_cap() {
        assert_eq!(compute_backoff_secs(1, None), 1);
        assert_eq!(compute_backoff_secs(2, None), 5);
        assert_eq!(compute_backoff_secs(3, None), 15);
        assert_eq!(compute_backoff_secs(4, None), 60);
        assert_eq!(compute_backoff_secs(5, None), 300);
        assert_eq!(compute_backoff_secs(6, None), 900);
        assert_eq!(compute_backoff_secs(7, None), 3600);
        assert_eq!(compute_backoff_secs(1, Some(120)), 120);
        assert_eq!(compute_backoff_secs(1, Some(99_999)), 3600);
        assert_eq!(compute_backoff_secs(4, Some(5)), 60);
    }

    #[test]
    fn outbox_row_debug_redacts_secrets_and_urls() {
        let row = OutboxRow {
            id: 1,
            delivery_id: "del_1".to_string(),
            deal_id: "d_1".to_string(),
            target_url: "https://hooks.example.com/cb?token=topsecret_url_token".to_string(),
            secret_hex: "deadbeefcafebabe0011223344556677".to_string(),
            event: "deal.revealed".to_string(),
            payload_json: "{\"secret_body\":\"very_sensitive\"}".to_string(),
            attempts: 0,
        };
        let dbg_str = format!("{row:?}");
        assert!(!dbg_str.contains("topsecret_url_token"));
        assert!(!dbg_str.contains("deadbeefcafebabe"));
        assert!(!dbg_str.contains("very_sensitive"));
        assert!(dbg_str.contains("del_1"));
    }

    #[tokio::test]
    async fn claim_lease_retry_dead_and_prune() {
        let path = temp_db_path("lifecycle");
        cleanup_db(&path);
        let path_str = path.to_string_lossy().to_string();
        let db_res = OutboxDb::open(&path_str);
        assert!(db_res.is_ok(), "db open failed: {:?}", db_res.err());
        let Ok(db) = db_res else {
            return;
        };

        let now = 1_700_000_000i64;
        let seed = db.with_conn_sync(|conn| {
            conn.execute(
                "INSERT INTO webhook_outbox \
                 (delivery_id, deal_id, target_url, secret_hex, event, payload_json, attempts, next_attempt_at, lease_until, status, created_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, ?7, 0, 'pending', ?7)",
                params![
                    "del_retry",
                    "d_1",
                    "https://hooks.example.com/cb",
                    "00112233445566778899aabbccddeeff",
                    "deal.revealed",
                    "{\"ok\":true}",
                    now
                ],
            )
            .map_err(|e| e.to_string())?;
            conn.execute(
                "INSERT INTO webhook_outbox \
                 (delivery_id, deal_id, target_url, secret_hex, event, payload_json, attempts, next_attempt_at, lease_until, status, created_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1, ?7, 0, 'delivered', ?7)",
                params![
                    "del_old_done",
                    "d_2",
                    "https://hooks.example.com/cb",
                    "00112233445566778899aabbccddeeff",
                    "deal.revealed",
                    "{}",
                    now - 90_000
                ],
            )
            .map_err(|e| e.to_string())?;
            Ok(())
        });
        assert!(seed.is_ok());

        let claimed1 = db.claim_due(now, 10).await;
        assert!(claimed1.is_ok());
        if let Ok(rows) = claimed1 {
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].delivery_id, "del_retry");
        }

        // Leased row must not be claimed again immediately.
        let claimed2 = db.claim_due(now + 1, 10).await;
        assert_eq!(claimed2.map(|r| r.len()), Ok(0));

        // Simulate 7 transient failures then 8th failure -> dead.
        for attempt in 0..7 {
            let t = now + (attempt * 4000);
            let res = db
                .record_retry_or_dead(1, attempt, t, None, "http_500".to_string())
                .await;
            assert!(res.is_ok());
        }
        let res8 = db
            .record_retry_or_dead(1, 7, now + 30_000, None, "http_500".to_string())
            .await;
        assert!(res8.is_ok());

        let status = db.with_conn_sync(|conn| {
            conn.query_row(
                "SELECT status, attempts, last_error FROM webhook_outbox WHERE id = 1",
                [],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, Option<String>>(2)?,
                    ))
                },
            )
            .map_err(|e| e.to_string())
        });
        assert_eq!(
            status,
            Ok(("dead".to_string(), 8, Some("http_500".to_string())))
        );

        let pruned = db.prune_old(now).await;
        assert_eq!(pruned, Ok(1));

        let remaining = db.with_conn_sync(|conn| {
            conn.query_row("SELECT COUNT(*) FROM webhook_outbox", [], |r| {
                r.get::<_, i64>(0)
            })
            .map_err(|e| e.to_string())
        });
        assert_eq!(remaining, Ok(1));

        cleanup_db(&path);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn wal_shm_perms_applied_after_empty_polls_and_first_write() {
        use std::os::unix::fs::PermissionsExt;

        for (group_rw, expected_mode) in [(false, 0o600_u32), (true, 0o660_u32)] {
            let path = temp_db_path(if group_rw { "perms_660" } else { "perms_600" });
            cleanup_db(&path);
            let path_str = path.to_string_lossy().to_string();

            {
                let seed = Connection::open(&path_str);
                assert!(seed.is_ok(), "seed open: {seed:?}");
                if let Ok(seed) = seed {
                    assert_eq!(seed.execute_batch(DDL).map_err(|e| e.to_string()), Ok(()));
                    let inserted = seed.execute(
                        "INSERT INTO webhook_outbox \
                         (delivery_id, deal_id, target_url, secret_hex, event, payload_json, next_attempt_at, created_at) \
                         VALUES ('del_seed', 'deal_seed', 'https://example.com/hook', 'aa', 'CLOSED', '{}', 500, 100)",
                        [],
                    );
                    assert!(inserted.is_ok(), "seed insert: {inserted:?}");
                }
            }
            // Seed connection closed cleanly, so -wal/-shm are absent before reopen.
            let wal = format!("{path_str}-wal");
            let shm = format!("{path_str}-shm");
            let _ = std::fs::remove_file(&wal);
            let _ = std::fs::remove_file(&shm);

            let db_res = OutboxDb::open_with_mode(&path_str, group_rw);
            assert!(db_res.is_ok(), "open outbox: {:?}", db_res.err());
            if let Ok(db) = db_res {
                // Empty prune & empty claim before any write must not disarm wal_fix.
                assert_eq!(db.prune_old(100).await, Ok(0));
                assert_eq!(db.claim_due(100, 10).await.map(|r| r.len()), Ok(0));

                // First actual write materializes -wal and triggers sync_wal_perms.
                let claimed = db.claim_due(600, 10).await;
                assert_eq!(claimed.map(|r| r.len()), Ok(1));

                for sidecar in [&path_str, &wal, &shm] {
                    let meta = std::fs::metadata(sidecar);
                    assert!(meta.is_ok(), "sidecar metadata {sidecar}: {meta:?}");
                    if let Ok(meta) = meta {
                        let mode = meta.permissions().mode() & 0o777;
                        assert_eq!(mode, expected_mode, "wrong mode on {sidecar}");
                    }
                }
            }

            cleanup_db(&path);
        }
    }
}
