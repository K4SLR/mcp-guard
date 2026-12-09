use std::path::Path;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, params};
use serde_json::Value;
use tokio::sync::mpsc::{UnboundedSender, unbounded_channel};

use crate::policy::Secrets;

const MAX_PARAMS_BYTES: usize = 8 * 1024;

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
    tx: UnboundedSender<Row>,
    secrets: Arc<Secrets>,
    session: Arc<str>,
}

/// Owns the writer thread. Drop every `AuditSink`, then `finish()` to flush.
#[derive(Debug)]
pub struct AuditLogger {
    join: JoinHandle<()>,
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

pub fn open(path: &Path, secrets: Arc<Secrets>) -> rusqlite::Result<(AuditLogger, AuditSink)> {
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

    // shortcut: unbounded queue so the proxy never blocks or drops events; bound it if floods matter.
    let (tx, mut rx) = unbounded_channel::<Row>();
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

    let session: Arc<str> = format!("{}-{}", now_ms(), std::process::id()).into();
    Ok((
        AuditLogger { join },
        AuditSink {
            tx,
            secrets,
            session,
        },
    ))
}

impl AuditSink {
    pub fn record(&self, ev: AuditEvent) {
        let params = ev.params.map(|p| {
            let mut s = self.secrets.redact_value(&p).to_string();
            if s.len() > MAX_PARAMS_BYTES {
                let mut end = MAX_PARAMS_BYTES;
                while !s.is_char_boundary(end) {
                    end -= 1;
                }
                s.truncate(end);
                s.push_str("...[truncated]");
            }
            s
        });
        let row = Row {
            ts_ms: now_ms(),
            session: Arc::clone(&self.session),
            method: ev.method,
            tool: ev.tool,
            decision: ev.decision,
            rule: ev.rule,
            code: ev.code,
            reason: ev.reason.map(|r| self.secrets.redact(&r)),
            params,
        };
        if self.tx.send(row).is_err() {
            tracing::error!("audit writer is gone; event lost");
        }
    }
}
impl AuditLogger {
    pub fn finish(self) {
        if self.join.join().is_err() {
            tracing::error!("audit writer thread panicked");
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
