//! SQLite persistence: `deals` and `webhook_subs` tables (spec 2.2) via spawn_blocking.

use engine::canon::{hex_encode, parse, CanonField, CanonValue};
use engine::deal::{Deal, Party};
use engine::mechanism::Mechanism;
use engine::zeroize::Zeroizing;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use std::fmt;
use std::sync::{Arc, Mutex};
use tokio::sync::Semaphore;

const DDL: &str = "\
PRAGMA journal_mode = WAL;\
PRAGMA synchronous = FULL;\
PRAGMA busy_timeout = 5000;\
CREATE TABLE IF NOT EXISTS deals (\
    deal_id TEXT PRIMARY KEY,\
    mechanism TEXT NOT NULL,\
    params_json TEXT NOT NULL,\
    terms_hash TEXT,\
    external_ref TEXT,\
    state TEXT NOT NULL,\
    created_at INTEGER NOT NULL,\
    commit_deadline INTEGER NOT NULL,\
    reveal_deadline INTEGER NOT NULL,\
    commits_closed_at INTEGER,\
    reveals_closed_at INTEGER,\
    prunable_at INTEGER,\
    creator_token_hash TEXT NOT NULL,\
    parties_json TEXT NOT NULL,\
    cert_id TEXT,\
    cert_json TEXT\
);\
CREATE UNIQUE INDEX IF NOT EXISTS idx_deals_cert_id ON deals(cert_id) WHERE cert_id IS NOT NULL;\
CREATE INDEX IF NOT EXISTS idx_deals_commit_due ON deals(commit_deadline) WHERE state IN ('OPEN','COMMITTING');\
CREATE INDEX IF NOT EXISTS idx_deals_reveal_due ON deals(reveal_deadline) WHERE state = 'REVEALING';\
CREATE INDEX IF NOT EXISTS idx_deals_prunable ON deals(prunable_at) WHERE state IN ('CANCELLED','EXPIRED') AND prunable_at IS NOT NULL;\
CREATE TABLE IF NOT EXISTS webhook_subs (\
    deal_id TEXT NOT NULL,\
    subscriber_key TEXT NOT NULL,\
    target_url TEXT NOT NULL,\
    secret_hex TEXT NOT NULL,\
    events_json TEXT NOT NULL,\
    created_at INTEGER NOT NULL,\
    PRIMARY KEY (deal_id, subscriber_key)\
);\
CREATE INDEX IF NOT EXISTS idx_webhook_subs_deal ON webhook_subs(deal_id);";

#[derive(Clone)]
pub struct WebhookSub {
    pub target_url: String,
    pub secret_hex: Zeroizing<String>,
    pub events_json: String,
}

impl fmt::Debug for WebhookSub {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebhookSub")
            .field("target_url", &"<redacted>")
            .field("secret_hex", &"<redacted>")
            .field("events_json", &self.events_json)
            .finish()
    }
}

const SELECT_BY_ID: &str = "SELECT deal_id, mechanism, params_json, terms_hash, external_ref, \
    state, created_at, commit_deadline, reveal_deadline, commits_closed_at, reveals_closed_at, \
    prunable_at, creator_token_hash, parties_json, cert_id, cert_json \
    FROM deals WHERE deal_id = ?1";

/// Constant-time equality (XOR fold; length mismatch folds in too).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff: u8 = if a.len() == b.len() { 0 } else { 1 };
    let n = a.len().max(b.len());
    for i in 0..n {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        diff |= std::hint::black_box(x ^ y);
    }
    std::hint::black_box(diff) == 0
}

fn jcs_text(v: &CanonValue) -> Result<String, String> {
    String::from_utf8(v.to_jcs()).map_err(|e| e.to_string())
}

fn party_to_canon(p: &Party) -> CanonValue {
    let mut f: Vec<CanonField> = Vec::new();
    let mut push = |k: &str, v: CanonValue| f.push(CanonField::new(k, v));
    push("index", CanonValue::int(p.index as i128));
    push("label", CanonValue::string(p.label.clone()));
    if let Some(role) = &p.role {
        push("role", CanonValue::string(role.clone()));
    }
    push("committed", CanonValue::Bool(p.committed));
    if let Some(c) = &p.commitment {
        push("commitment", CanonValue::string(c.clone()));
    }
    push("did_not_bid", CanonValue::Bool(p.did_not_bid));
    push("ever_revealed", CanonValue::Bool(p.ever_revealed));
    push(
        "invite_token_hash",
        CanonValue::string(p.invite_token_hash.clone()),
    );
    CanonValue::object(f)
}

fn party_from_canon(el: &CanonValue) -> Option<Party> {
    let gs = |k: &str| el.get(k).and_then(|v| v.as_str()).map(str::to_string);
    let gb = |k: &str| el.get(k).and_then(|v| v.as_bool());
    let go = |k: &str| match el.get(k) {
        None => Some(None),
        Some(v) => Some(Some(v.as_str()?.to_string())),
    };
    Some(Party {
        index: usize::try_from(el.get("index")?.as_int()?).ok()?,
        label: gs("label")?,
        role: go("role")?,
        committed: gb("committed")?,
        commitment: go("commitment")?,
        did_not_bid: gb("did_not_bid")?,
        ever_revealed: gb("ever_revealed")?,
        invite_token_hash: gs("invite_token_hash")?,
    })
}

fn parties_from_canon(v: &CanonValue) -> Option<Vec<Party>> {
    v.as_array()?.iter().map(party_from_canon).collect()
}

type DealRow = (
    String,
    String,
    String,
    Option<String>,
    Option<String>,
    String,
    i64,
    i64,
    i64,
    Option<i64>,
    Option<i64>,
    Option<i64>,
    String,
    String,
    Option<String>,
    Option<String>,
);

/// Serialize a deal to row values (params/parties as JCS text).
fn deal_row(d: &Deal) -> Result<DealRow, String> {
    let parties = CanonValue::Array(d.parties.iter().map(party_to_canon).collect());
    Ok((
        d.deal_id.clone(),
        d.mechanism.as_str().to_string(),
        jcs_text(&d.params)?,
        d.terms_hash.clone(),
        d.external_ref.clone(),
        d.state.as_str().to_string(),
        d.created_at,
        d.commit_deadline,
        d.reveal_deadline,
        d.commits_closed_at,
        d.reveals_closed_at,
        d.prunable_at,
        d.creator_token_hash.clone(),
        jcs_text(&parties)?,
        d.cert_id.clone(),
        d.cert_json.clone(),
    ))
}

fn row_to_deal(row: DealRow) -> Result<Deal, String> {
    let params = parse(row.2.as_bytes()).map_err(|e| e.code().to_string())?;
    let parties_v = parse(row.13.as_bytes()).map_err(|e| e.code().to_string())?;
    Ok(Deal {
        deal_id: row.0,
        mechanism: Mechanism::parse(&row.1).map_err(|e| e.code().to_string())?,
        params,
        terms_hash: row.3,
        external_ref: row.4,
        state: engine::deal::State::parse(&row.5).ok_or_else(|| "bad state".to_string())?,
        created_at: row.6,
        commit_deadline: row.7,
        reveal_deadline: row.8,
        commits_closed_at: row.9,
        reveals_closed_at: row.10,
        prunable_at: row.11,
        creator_token_hash: row.12,
        parties: parties_from_canon(&parties_v).ok_or_else(|| "bad parties".to_string())?,
        cert_id: row.14,
        cert_json: row.15,
    })
}

#[derive(Clone)]
pub struct Db {
    inner: Arc<Mutex<Connection>>,
    read: Option<Arc<Mutex<Connection>>>,
    sem: Arc<Semaphore>,
    wal_fix: Arc<Mutex<Option<String>>>,
}

#[cfg(unix)]
fn sync_db_wal_perms(wal_fix: &Mutex<Option<String>>) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(mut wf) = wal_fix.lock() {
        if let Some(base) = wf.as_ref() {
            let wal = format!("{base}-wal");
            let shm = format!("{base}-shm");
            let wal_ok = std::path::Path::new(&wal).exists();
            let shm_ok = std::path::Path::new(&shm).exists();
            if wal_ok {
                let _ = std::fs::set_permissions(&wal, std::fs::Permissions::from_mode(0o600));
            }
            if shm_ok {
                let _ = std::fs::set_permissions(&shm, std::fs::Permissions::from_mode(0o600));
            }
            if wal_ok && shm_ok {
                wf.take();
            }
        }
    }
}

#[cfg(not(unix))]
fn sync_db_wal_perms(_wal_fix: &Mutex<Option<String>>) {}

impl Db {
    pub fn open(path: &str) -> Result<Db, String> {
        let conn = Connection::open(path).map_err(|e| e.to_string())?;
        let real_file = path != ":memory:" && !path.contains("mode=memory");
        #[cfg(unix)]
        if real_file {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        conn.execute_batch(DDL).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        if real_file {
            use std::os::unix::fs::PermissionsExt;
            for suffix in ["", "-wal", "-shm"] {
                let p = format!("{path}{suffix}");
                if std::path::Path::new(&p).exists() {
                    let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600));
                }
            }
        }
        let read = if real_file {
            let r = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
                .map_err(|e| e.to_string())?;
            r.execute_batch("PRAGMA busy_timeout = 5000;")
                .map_err(|e| e.to_string())?;
            Some(Arc::new(Mutex::new(r)))
        } else {
            None
        };
        Ok(Db {
            inner: Arc::new(Mutex::new(conn)),
            read,
            sem: Arc::new(Semaphore::new(32)),
            wal_fix: Arc::new(Mutex::new(real_file.then(|| path.to_string()))),
        })
    }

    fn lock_write(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn lock_read(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.read
            .as_ref()
            .unwrap_or(&self.inner)
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    fn load_sync(&self, deal_id: &str) -> Result<Option<Deal>, String> {
        let row: Option<DealRow> = {
            let conn = self.lock_read();
            let mut stmt = conn
                .prepare_cached(SELECT_BY_ID)
                .map_err(|e| e.to_string())?;
            stmt.query_row([deal_id], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                    r.get(8)?,
                    r.get(9)?,
                    r.get(10)?,
                    r.get(11)?,
                    r.get(12)?,
                    r.get(13)?,
                    r.get(14)?,
                    r.get(15)?,
                ))
            })
            .optional()
            .map_err(|e| e.to_string())?
        };
        sync_db_wal_perms(&self.wal_fix);
        row.map(row_to_deal).transpose()
    }

    async fn spawn_write<T, F>(&self, f: F) -> Result<T, String>
    where
        T: Send + 'static,
        F: FnOnce(&Connection) -> Result<T, String> + Send + 'static,
    {
        let _permit = self.sem.acquire().await.map_err(|e| e.to_string())?;
        let db = self.clone();
        tokio::task::spawn_blocking(move || {
            let res = f(&db.lock_write());
            sync_db_wal_perms(&db.wal_fix);
            res
        })
        .await
        .map_err(|e| e.to_string())?
    }

    pub async fn insert(&self, deal: &Deal) -> Result<(), String> {
        let row = deal_row(deal)?;
        self.spawn_write(move |conn| {
            conn.execute(
                "INSERT INTO deals (deal_id, mechanism, params_json, terms_hash, external_ref, \
                 state, created_at, commit_deadline, reveal_deadline, commits_closed_at, \
                 reveals_closed_at, prunable_at, creator_token_hash, parties_json, cert_id, cert_json) \
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16)",
                params![row.0, row.1, row.2, row.3, row.4, row.5, row.6, row.7, row.8, row.9, row.10, row.11, row.12, row.13, row.14, row.15],
            )
            .map_err(|e| e.to_string())?;
            Ok(())
        })
        .await
    }

    pub async fn load(&self, deal_id: &str) -> Result<Option<Deal>, String> {
        let _permit = self.sem.acquire().await.map_err(|e| e.to_string())?;
        let db = self.clone();
        let id = deal_id.to_string();
        tokio::task::spawn_blocking(move || db.load_sync(&id))
            .await
            .map_err(|e| e.to_string())?
    }

    pub async fn update(&self, deal: &Deal) -> Result<(), String> {
        let row = deal_row(deal)?;
        self.spawn_write(move |conn| {
            conn.execute(
                "UPDATE deals SET mechanism=?2, params_json=?3, terms_hash=?4, external_ref=?5, \
                 state=?6, created_at=?7, commit_deadline=?8, reveal_deadline=?9, \
                 commits_closed_at=?10, reveals_closed_at=?11, prunable_at=?12, \
                 creator_token_hash=?13, parties_json=?14, cert_id=?15, cert_json=?16 \
                 WHERE deal_id=?1",
                params![
                    row.0, row.1, row.2, row.3, row.4, row.5, row.6, row.7, row.8, row.9, row.10,
                    row.11, row.12, row.13, row.14, row.15
                ],
            )
            .map_err(|e| e.to_string())?;
            Ok(())
        })
        .await
    }

    pub async fn delete_prunable(&self, now: i64) -> Result<(), String> {
        self.spawn_write(move |conn| {
            conn.execute(
                "DELETE FROM webhook_subs WHERE deal_id IN \
                 (SELECT deal_id FROM deals WHERE state IN ('CANCELLED','EXPIRED') \
                  AND prunable_at IS NOT NULL AND prunable_at <= ?1)",
                [now],
            )
            .map_err(|e| e.to_string())?;
            conn.execute(
                "DELETE FROM deals WHERE state IN ('CANCELLED','EXPIRED') \
                 AND prunable_at IS NOT NULL AND prunable_at <= ?1",
                [now],
            )
            .map_err(|e| e.to_string())?;
            Ok(())
        })
        .await
    }

    pub async fn upsert_webhook_sub(
        &self,
        deal_id: &str,
        subscriber_key: &str,
        target_url: &str,
        secret_hex: &str,
        events_json: &str,
        created_at: i64,
    ) -> Result<(), String> {
        let did = deal_id.to_string();
        let skey = subscriber_key.to_string();
        let url = target_url.to_string();
        let sec = secret_hex.to_string();
        let ev = events_json.to_string();
        self.spawn_write(move |conn| {
            conn.execute(
                "INSERT INTO webhook_subs (deal_id, subscriber_key, target_url, secret_hex, events_json, created_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
                 ON CONFLICT(deal_id, subscriber_key) DO UPDATE SET \
                 target_url=excluded.target_url, secret_hex=excluded.secret_hex, \
                 events_json=excluded.events_json, created_at=excluded.created_at",
                params![did, skey, url, sec, ev, created_at],
            )
            .map_err(|e| e.to_string())?;
            Ok(())
        })
        .await
    }

    pub async fn delete_webhook_sub(
        &self,
        deal_id: &str,
        subscriber_key: &str,
    ) -> Result<bool, String> {
        let did = deal_id.to_string();
        let skey = subscriber_key.to_string();
        self.spawn_write(move |conn| {
            let n = conn
                .execute(
                    "DELETE FROM webhook_subs WHERE deal_id = ?1 AND subscriber_key = ?2",
                    params![did, skey],
                )
                .map_err(|e| e.to_string())?;
            Ok(n > 0)
        })
        .await
    }

    pub async fn delete_deal_webhook_subs(&self, deal_id: &str) -> Result<(), String> {
        let did = deal_id.to_string();
        self.spawn_write(move |conn| {
            conn.execute("DELETE FROM webhook_subs WHERE deal_id = ?1", [did])
                .map_err(|e| e.to_string())?;
            Ok(())
        })
        .await
    }

    pub async fn list_webhook_subs(&self, deal_id: &str) -> Result<Vec<WebhookSub>, String> {
        let _permit = self.sem.acquire().await.map_err(|e| e.to_string())?;
        let db = self.clone();
        let did = deal_id.to_string();
        tokio::task::spawn_blocking(move || {
            let res = {
                let conn = db.lock_read();
                let mut stmt = conn
                    .prepare_cached(
                        "SELECT target_url, secret_hex, events_json \
                         FROM webhook_subs WHERE deal_id = ?1",
                    )
                    .map_err(|e| e.to_string())?;
                let rows = stmt
                    .query_map([&did], |r| {
                        Ok(WebhookSub {
                            target_url: r.get(0)?,
                            secret_hex: Zeroizing::new(r.get(1)?),
                            events_json: r.get(2)?,
                        })
                    })
                    .map_err(|e| e.to_string())?;
                rows.collect::<Result<Vec<WebhookSub>, _>>()
                    .map_err(|e| e.to_string())
            };
            sync_db_wal_perms(&db.wal_fix);
            res
        })
        .await
        .map_err(|e| e.to_string())?
    }

    pub async fn list_due_ids(&self, now: i64) -> Result<Vec<String>, String> {
        let _permit = self.sem.acquire().await.map_err(|e| e.to_string())?;
        let db = self.clone();
        tokio::task::spawn_blocking(move || {
            let res = {
                let conn = db.lock_read();
                let mut stmt = conn
                    .prepare_cached(
                        "SELECT deal_id FROM deals WHERE state IN ('OPEN','COMMITTING') AND commit_deadline < ?1 \
                         UNION ALL \
                         SELECT deal_id FROM deals WHERE state = 'REVEALING' AND reveal_deadline < ?1 LIMIT 1000",
                    )
                    .map_err(|e| e.to_string())?;
                let rows = stmt.query_map([now], |r| r.get::<_, String>(0)).map_err(|e| e.to_string())?;
                rows.collect::<Result<Vec<String>, _>>().map_err(|e| e.to_string())
            };
            sync_db_wal_perms(&db.wal_fix);
            res
        })
        .await
        .map_err(|e| e.to_string())?
    }

    pub async fn cert_by_id(&self, cert_id: &str) -> Result<Option<String>, String> {
        let _permit = self.sem.acquire().await.map_err(|e| e.to_string())?;
        let db = self.clone();
        let id = cert_id.to_string();
        tokio::task::spawn_blocking(move || {
            let res = {
                let conn = db.lock_read();
                let mut stmt = conn
                    .prepare_cached("SELECT cert_json FROM deals WHERE cert_id = ?1")
                    .map_err(|e| e.to_string())?;
                let found = stmt
                    .query_row([&id], |r| r.get::<_, Option<String>>(0))
                    .optional()
                    .map_err(|e| e.to_string())?;
                Ok(found.flatten())
            };
            sync_db_wal_perms(&db.wal_fix);
            res
        })
        .await
        .map_err(|e| e.to_string())?
    }
}

/// hex(sha256(data)) helper for token hashing (used by service).
pub fn sha256_hex(data: &[u8]) -> String {
    use engine::sha2::{Digest, Sha256};
    hex_encode(&Sha256::digest(data))
}

#[cfg(test)]
mod tests {
    use super::*;

    proptest::proptest! {
        #[test]
        fn ct_eq_reflexive(s in ".{0,24}") {
            assert!(ct_eq(s.as_bytes(), s.as_bytes()));
        }
    }

    #[test]
    fn ct_eq_basic() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"abcd"));
        assert!(!ct_eq(b"", b"a"));
    }

    #[tokio::test]
    async fn db_roundtrip_due_and_prunable() {
        let db = Db::open(":memory:").expect("db");
        let deal = Deal {
            deal_id: format!("d_{}", "aa".repeat(32)),
            mechanism: Mechanism::AuctionV1,
            params: parse(br#"{"direction":"reverse","min_commits":2,"unit":"USD"}"#).expect("p"),
            terms_hash: None,
            external_ref: None,
            state: engine::deal::State::Open,
            created_at: 100,
            commit_deadline: 200,
            reveal_deadline: 300,
            commits_closed_at: None,
            reveals_closed_at: None,
            prunable_at: None,
            creator_token_hash: "11".repeat(32),
            parties: vec![Party {
                index: 0,
                label: "a".to_string(),
                invite_token_hash: "22".repeat(32),
                ..Default::default()
            }],
            cert_id: None,
            cert_json: None,
        };
        db.insert(&deal).await.expect("insert");
        let got = db.load(&deal.deal_id).await.expect("load").expect("row");
        assert_eq!(got.parties.len(), 1);
        assert!(db.list_due_ids(200).await.expect("due").is_empty());
        assert_eq!(
            db.list_due_ids(201).await.expect("due"),
            vec![deal.deal_id.clone()]
        );
        let mut rev = got;
        rev.state = engine::deal::State::Revealing;
        rev.cert_id = Some(format!("c_{}", "bb".repeat(32)));
        rev.cert_json = Some(r#"{"ok":true}"#.to_string());
        db.update(&rev).await.expect("update rev");
        assert!(db.list_due_ids(300).await.expect("due").is_empty());
        assert_eq!(
            db.list_due_ids(301).await.expect("due"),
            vec![deal.deal_id.clone()]
        );
        assert_eq!(
            db.cert_by_id(&format!("c_{}", "bb".repeat(32)))
                .await
                .expect("cert"),
            Some(r#"{"ok":true}"#.to_string())
        );
        let mut cancel = rev;
        cancel.state = engine::deal::State::Cancelled;
        cancel.prunable_at = Some(500);
        db.update(&cancel).await.expect("update cancel");
        db.delete_prunable(499).await.expect("prune");
        assert!(db.load(&deal.deal_id).await.expect("load").is_some());
        db.delete_prunable(500).await.expect("prune");
        assert!(db.load(&deal.deal_id).await.expect("load").is_none());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn read_query_tightens_shm_perms_on_reopened_db() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir();
        let path = dir.join(format!("redeal-main-shm-test-{}.db", std::process::id()));
        let path_s = path.to_string_lossy().to_string();
        let wal = format!("{path_s}-wal");
        let shm = format!("{path_s}-shm");
        for f in [&path_s, &wal, &shm] {
            let _ = std::fs::remove_file(f);
        }

        // Seed schema cleanly, then remove -wal/-shm before reopening.
        drop(Db::open(&path_s).expect("seed open"));
        let _ = std::fs::remove_file(&wal);
        let _ = std::fs::remove_file(&shm);

        let db = Db::open(&path_s).expect("reopen");
        assert!(db.list_due_ids(0).await.expect("read query").is_empty());

        for f in [&path_s, &wal, &shm] {
            if std::path::Path::new(f).exists() {
                let mode = std::fs::metadata(f).expect("meta").permissions().mode() & 0o777;
                assert_eq!(mode, 0o600, "wrong mode on {f}");
            }
        }

        let sub = WebhookSub {
            target_url: "https://hooks.example.com/secret?t=tok".to_string(),
            secret_hex: Zeroizing::new("secret_deadbeef".to_string()),
            events_json: "[\"CLOSED\"]".to_string(),
        };
        let dbg = format!("{sub:?}");
        assert!(!dbg.contains("hooks.example.com"));
        assert!(!dbg.contains("secret_deadbeef"));

        drop(db);
        for f in [&path_s, &wal, &shm] {
            let _ = std::fs::remove_file(f);
        }
    }
}
