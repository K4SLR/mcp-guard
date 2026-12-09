use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread::JoinHandle;
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, params};
use serde_json::Value;
use tokio::sync::mpsc::{Sender, channel, error::TrySendError};

use crate::policy::Secrets;

pub const CHANNEL_CAPACITY: usize = 4096;
/// Cap on every free-form string stored per event (payload summary, reason, tool, method).
const MAX_PAYLOAD_BYTES: usize = 1024;
const TRUNCATED: &str = "...[truncated]";

#[derive(Debug)]
pub struct AuditEvent {
    pub method: String,
    pub tool: Option<String>,
    pub decision: &'static str,
    pub rule: Option<String>,
    pub code: Option<i64>,
    pub reason: Option<String>,
    pub params: Option<Value>,
}

#[derive(Debug)]
struct Row {
    ts_ms: i64,
    session: Arc<str>,
    method: String,
    tool: Option<String>,
    decision: &'static str,
    rule: Option<String>,
    code: Option<i64>,
    reason: Option<String>,
    params: Option<String>,
}

/// Cloneable producer. Redacts secrets *before* they enter the channel.
#[derive(Debug, Clone)]
pub struct AuditSink {
    tx: Sender<Row>,
    secrets: Arc<Secrets>,
    session: Arc<str>,
    dropped: Arc<AtomicU64>,
}

/// Owns the writer thread. Drop every `AuditSink`, then `finish()` to flush.
#[derive(Debug)]
pub struct AuditLogger {
    join: JoinHandle<()>,
    dropped: Arc<AtomicU64>,
}

/// Cut to at most `MAX_PAYLOAD_BYTES` (marker included) on a char boundary.
fn clip(mut s: String) -> String {
    if s.len() > MAX_PAYLOAD_BYTES {
        let mut end = MAX_PAYLOAD_BYTES - TRUNCATED.len();
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
        s.push_str(TRUNCATED);
    }
    s
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

pub fn open(path: &Path, secrets: Arc<Secrets>) -> rusqlite::Result<(AuditLogger, AuditSink)> {
    open_with_capacity(path, secrets, CHANNEL_CAPACITY)
}

fn open_with_capacity(
    path: &Path,
    secrets: Arc<Secrets>,
    capacity: usize,
) -> rusqlite::Result<(AuditLogger, AuditSink)> {
    let conn = Connection::open(path)?;
    let mode: String = conn.query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))?;
    if !mode.eq_ignore_ascii_case("wal") {
        tracing::warn!(%mode, "SQLite did not enter WAL mode");
    }
    conn.execute_batch(
        "PRAGMA synchronous=NORMAL;
         CREATE TABLE IF NOT EXISTS events(
           id INTEGER PRIMARY KEY, ts_ms INTEGER NOT NULL, session TEXT NOT NULL,
           method TEXT NOT NULL, tool TEXT, decision TEXT NOT NULL,
           rule TEXT, code INTEGER, reason TEXT, params TEXT);",
    )?;

    // Bounded queue: a flood drops events (counted) instead of growing memory.
    let (tx, mut rx) = channel::<Row>(capacity);
    let join = std::thread::Builder::new()
        .name("audit-writer".into())
        .spawn(move || {
            while let Some(r) = rx.blocking_recv() {
                let res = conn.execute(
                    "INSERT INTO events(ts_ms,session,method,tool,decision,rule,code,reason,params)
                     VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                    params![
                        r.ts_ms, &*r.session, r.method, r.tool, r.decision, r.rule, r.code,
                        r.reason, r.params
                    ],
                );
                if let Err(err) = res {
                    tracing::error!(error = %err, "audit insert failed");
                }
            }
            // channel closed: everything queued has been written; fold the WAL in.
            let _ = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()));
        })
        .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;

    let dropped = Arc::new(AtomicU64::new(0));
    let session: Arc<str> = format!("{}-{}", now_ms(), std::process::id()).into();
    Ok((
        AuditLogger {
            join,
            dropped: Arc::clone(&dropped),
        },
        AuditSink {
            tx,
            secrets,
            session,
            dropped,
        },
    ))
}

impl AuditSink {
    pub fn record(&self, ev: AuditEvent) {
        let params = ev.params.map(|p| clip(self.secrets.redact_value(&p).to_string()));
        let row = Row {
            ts_ms: now_ms(),
            session: Arc::clone(&self.session),
            method: clip(ev.method),
            tool: ev.tool.map(clip),
            decision: ev.decision,
            rule: ev.rule,
            code: ev.code,
            reason: ev.reason.map(|r| clip(self.secrets.redact(&r))),
            params,
        };
        match self.tx.try_send(row) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => {
                if self.dropped.fetch_add(1, Ordering::Relaxed) == 0 {
                    tracing::error!("audit queue full; dropping events");
                }
            }
            Err(TrySendError::Closed(_)) => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
                tracing::error!("audit writer is gone; event lost");
            }
        }
    }

    /// Events lost to a full queue or a dead writer.
    pub fn dropped_events(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}
impl AuditLogger {
    pub fn finish(self) {
        if self.join.join().is_err() {
            tracing::error!("audit writer thread panicked");
        }
        let n = self.dropped.load(Ordering::Relaxed);
        if n > 0 {
            tracing::warn!(dropped = n, "audit events were dropped");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn tmp_db(tag: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("mcp-guard-{tag}-{}-{}.db", std::process::id(), now_ms()));
        let _ = std::fs::remove_file(&p);
        p
    }

    fn ev(params: Option<Value>) -> AuditEvent {
        AuditEvent {
            method: "tools/call".into(),
            tool: Some("t".into()),
            decision: "allow",
            rule: None,
            code: None,
            reason: None,
            params,
        }
    }

    #[test]
    fn full_queue_drops_and_counts() {
        let (tx, mut rx) = channel::<Row>(2);
        let sink = AuditSink {
            tx,
            secrets: Arc::new(Secrets::defaults()),
            session: "s".into(),
            dropped: Arc::new(AtomicU64::new(0)),
        };
        for _ in 0..5 {
            sink.record(ev(None));
        }
        assert_eq!(sink.dropped_events(), 3);
        assert!(rx.try_recv().is_ok() && rx.try_recv().is_ok() && rx.try_recv().is_err());
    }

    #[test]
    fn payload_is_clipped_to_1024_bytes() {
        let (tx, mut rx) = channel::<Row>(2);
        let sink = AuditSink {
            tx,
            secrets: Arc::new(Secrets::defaults()),
            session: "s".into(),
            dropped: Arc::new(AtomicU64::new(0)),
        };
        sink.record(ev(Some(json!({"a": "\u{e9}".repeat(5000)}))));
        let row = rx.try_recv().unwrap();
        let p = row.params.unwrap();
        assert!(p.len() <= 1024 && p.ends_with("...[truncated]"), "{}", p.len());
    }

    #[test]
    fn wal_redaction_and_flush_on_finish() {
        let db = tmp_db("audit");
        let (logger, sink) = open(&db, Arc::new(Secrets::defaults())).unwrap();
        for i in 0..50 {
            sink.record(AuditEvent {
                method: "tools/call".into(),
                tool: Some("t".into()),
                decision: if i == 0 { "block" } else { "allow" },
                rule: None,
                code: None,
                reason: Some("leak AKIAABCDEFGHIJKLMNOP".into()),
                params: Some(json!({"a": "AKIAABCDEFGHIJKLMNOP", "b": "AKIA%41BCDEFGHIJKLMNOP", "c": "fine"})),
            });
        }
        drop(sink);
        logger.finish();

        let conn = Connection::open(&db).unwrap();
        let mode: String = conn.query_row("PRAGMA journal_mode", [], |r| r.get(0)).unwrap();
        assert_eq!(mode, "wal");
        let n: i64 = conn.query_row("SELECT count(*) FROM events", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 50);
        let (reason, params): (String, String) = conn
            .query_row("SELECT reason, params FROM events LIMIT 1", [], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap();
        assert!(!reason.contains("AKIA") && !params.contains("AKIA"), "{reason} {params}");
        assert!(params.contains("fine") && params.contains("[REDACTED]"));
        drop(conn);
        for ext in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{ext}", db.display()));
        }
    }
}
