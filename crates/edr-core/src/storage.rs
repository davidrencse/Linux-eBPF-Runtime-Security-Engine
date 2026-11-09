//! Evidence store: SQLite (WAL) holding events, alerts, policy history and
//! an audit log of agent/operator actions, with time-based retention.
//! Alerts are optionally mirrored to `alerts.jsonl` for log shippers.

use anyhow::Context as _;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use serde::Serialize;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;

use crate::config::{StorageConfig, StoreMode};
use crate::detect::Alert;
use crate::enrich::EnrichedEvent;
use crate::event::{Event, EventData, EventKind, Verdict};
use crate::policy::Policy;
use crate::rules::Severity;
use crate::util::is_local_ip;

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS events (
    id       INTEGER PRIMARY KEY,
    ts_ms    INTEGER NOT NULL,
    kind     TEXT NOT NULL,
    tgid     INTEGER NOT NULL,
    ppid     INTEGER NOT NULL,
    uid      INTEGER NOT NULL,
    comm     TEXT NOT NULL,
    exe      TEXT NOT NULL,
    verdict  TEXT NOT NULL,
    summary  TEXT NOT NULL,
    json     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS events_ts   ON events(ts_ms);
CREATE INDEX IF NOT EXISTS events_tgid ON events(tgid);

CREATE TABLE IF NOT EXISTS alerts (
    id            TEXT PRIMARY KEY,
    ts_ms         INTEGER NOT NULL,
    rule_id       TEXT NOT NULL,
    rule_name     TEXT NOT NULL,
    severity      TEXT NOT NULL,
    severity_rank INTEGER NOT NULL,
    tgid          INTEGER NOT NULL,
    comm          TEXT NOT NULL,
    exe           TEXT NOT NULL,
    summary       TEXT NOT NULL,
    risk          REAL NOT NULL,
    json          TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS alerts_ts ON alerts(ts_ms);

CREATE TABLE IF NOT EXISTS policies (
    id          INTEGER PRIMARY KEY,
    kind        TEXT NOT NULL,
    target      TEXT NOT NULL,
    origin      TEXT NOT NULL,
    alert_id    TEXT,
    created_ms  INTEGER NOT NULL,
    expires_ms  INTEGER,
    removed_ms  INTEGER,
    removed_why TEXT,
    json        TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
    id     INTEGER PRIMARY KEY,
    ts_ms  INTEGER NOT NULL,
    kind   TEXT NOT NULL,
    detail TEXT NOT NULL
);
"#;

struct PendingEvent {
    ts_ms: i64,
    kind: &'static str,
    tgid: i64,
    ppid: i64,
    uid: i64,
    comm: String,
    exe: String,
    verdict: &'static str,
    summary: String,
    json: String,
}

pub struct Store {
    conn: Connection,
    pending: Vec<PendingEvent>,
    mode: StoreMode,
    jsonl: Option<File>,
}

#[derive(Debug, Default, Clone)]
pub struct AlertQuery {
    pub limit: usize,
    pub min_severity: Option<Severity>,
    pub rule: Option<String>,
    pub tgid: Option<u32>,
    pub since_ms: Option<u64>,
}

#[derive(Debug, Default, Clone)]
pub struct EventQuery {
    pub limit: usize,
    pub kind: Option<EventKind>,
    pub tgid: Option<u32>,
    pub since_ms: Option<u64>,
    pub blocked_only: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct StoredEvent {
    pub id: i64,
    pub exe: String,
    pub event: Event,
}

#[derive(Debug, Clone, Serialize)]
pub struct PolicyRow {
    pub policy: Policy,
    pub removed_ms: Option<u64>,
    pub removed_why: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Counts {
    pub events: u64,
    pub alerts: u64,
    pub policies_total: u64,
}

fn severity_rank(s: Severity) -> i64 {
    s as i64
}

impl Store {
    pub fn open(path: &Path, cfg: &StorageConfig) -> anyhow::Result<Self> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)
                .with_context(|| format!("creating {}", dir.display()))?;
        }
        let conn =
            Connection::open(path).with_context(|| format!("opening {}", path.display()))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        let jsonl = if cfg.alerts_jsonl {
            let p = path.with_file_name("alerts.jsonl");
            Some(
                OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&p)
                    .with_context(|| format!("opening {}", p.display()))?,
            )
        } else {
            None
        };
        Self::init(conn, cfg.store_events, jsonl)
    }

    pub fn open_in_memory(mode: StoreMode) -> anyhow::Result<Self> {
        Self::init(Connection::open_in_memory()?, mode, None)
    }

    /// For the CLI: query a database the daemon is writing to.
    pub fn open_readonly(path: &Path) -> anyhow::Result<Self> {
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .with_context(|| format!("opening {} (is the agent's data_dir right?)", path.display()))?;
        Ok(Self {
            conn,
            pending: Vec::new(),
            mode: StoreMode::AlertsOnly,
            jsonl: None,
        })
    }

    fn init(conn: Connection, mode: StoreMode, jsonl: Option<File>) -> anyhow::Result<Self> {
        conn.execute_batch(SCHEMA).context("creating schema")?;
        Ok(Self {
            conn,
            pending: Vec::new(),
            mode,
            jsonl,
        })
    }

    /// Does the storage policy keep this event on its own (outside alert evidence)?
    pub fn wants(&self, en: &EnrichedEvent) -> bool {
        let ev = &en.event;
        if ev.verdict != Verdict::Allowed {
            return true;
        }
        match self.mode {
            StoreMode::All => true,
            StoreMode::AlertsOnly => false,
            StoreMode::Security => match &ev.data {
                EventData::Fork { .. } | EventData::Exit { .. } => false,
                EventData::Connect { daddr, .. } => !is_local_ip(daddr),
                _ => true,
            },
        }
    }

    pub fn queue_event(&mut self, en: &EnrichedEvent) {
        let ev = &en.event;
        self.pending.push(PendingEvent {
            ts_ms: ev.ts_ms as i64,
            kind: ev.kind().as_str(),
            tgid: ev.tgid as i64,
            ppid: ev.ppid as i64,
            uid: ev.uid as i64,
            comm: ev.comm.clone(),
            exe: en.ctx.exe.clone(),
            verdict: ev.verdict.as_str(),
            summary: ev.summary(),
            json: serde_json::to_string(ev).unwrap_or_default(),
        });
    }

    pub fn pending(&self) -> usize {
        self.pending.len()
    }

    /// Write queued events in one transaction.
    pub fn flush(&mut self) -> anyhow::Result<usize> {
        if self.pending.is_empty() {
            return Ok(0);
        }
        let tx = self.conn.transaction()?;
        {
            let mut stmt = tx.prepare_cached(
                "INSERT INTO events (ts_ms, kind, tgid, ppid, uid, comm, exe, verdict, summary, json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            )?;
            for e in &self.pending {
                stmt.execute(params![
                    e.ts_ms, e.kind, e.tgid, e.ppid, e.uid, e.comm, e.exe, e.verdict, e.summary,
                    e.json
                ])?;
            }
        }
        tx.commit()?;
        // Keep the batch until commit succeeds so transient failures can retry.
        let written = self.pending.len();
        self.pending.clear();
        Ok(written)
    }

    pub fn insert_alert(&mut self, a: &Alert) -> anyhow::Result<()> {
        let json = serde_json::to_string(a)?;
        self.conn.execute(
            "INSERT OR REPLACE INTO alerts
             (id, ts_ms, rule_id, rule_name, severity, severity_rank, tgid, comm, exe, summary, risk, json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                a.id,
                a.ts_ms as i64,
                a.rule_id,
                a.rule_name,
                a.severity.as_str(),
                severity_rank(a.severity),
                a.tgid as i64,
                a.comm,
                a.exe,
                a.summary,
                a.risk_score,
                json
            ],
        )?;
        if let Some(f) = &mut self.jsonl {
            writeln!(f, "{json}")?;
        }
        Ok(())
    }

    pub fn policy_installed(&mut self, p: &Policy) -> anyhow::Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO policies
             (id, kind, target, origin, alert_id, created_ms, expires_ms, removed_ms, removed_why, json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, NULL, ?8)",
            params![
                p.id as i64,
                p.target.kind(),
                p.target.describe(),
                p.origin,
                p.alert_id,
                p.created_ms as i64,
                p.expires_ms.map(|t| t as i64),
                serde_json::to_string(p)?
            ],
        )?;
        Ok(())
    }

    pub fn policy_removed(&mut self, p: &Policy, why: &str, ts_ms: u64) -> anyhow::Result<()> {
        self.conn.execute(
            "UPDATE policies SET removed_ms = ?2, removed_why = ?3 WHERE id = ?1",
            params![p.id as i64, ts_ms as i64, why],
        )?;
        Ok(())
    }

    pub fn audit(&mut self, ts_ms: u64, kind: &str, detail: &str) -> anyhow::Result<()> {
        self.conn.execute(
            "INSERT INTO audit_log (ts_ms, kind, detail) VALUES (?1, ?2, ?3)",
            params![ts_ms as i64, kind, detail],
        )?;
        Ok(())
    }

    /// Delete events/alerts past retention. Returns (events, alerts) removed.
    pub fn retention(&mut self, now_ms: u64, cfg: &StorageConfig) -> anyhow::Result<(usize, usize)> {
        let day = 86_400_000u64;
        let ev_cut = now_ms.saturating_sub(cfg.events_retention_days as u64 * day) as i64;
        let al_cut = now_ms.saturating_sub(cfg.alerts_retention_days as u64 * day) as i64;
        let ev = self
            .conn
            .execute("DELETE FROM events WHERE ts_ms < ?1", params![ev_cut])?;
        let al = self
            .conn
            .execute("DELETE FROM alerts WHERE ts_ms < ?1", params![al_cut])?;
        self.conn.execute(
            "DELETE FROM policies WHERE removed_ms IS NOT NULL AND removed_ms < ?1",
            params![al_cut],
        )?;
        self.conn
            .execute("DELETE FROM audit_log WHERE ts_ms < ?1", params![al_cut])?;
        Ok((ev, al))
    }

    /// Policy ids are written into kernel maps; keep them unique across restarts.
    pub fn next_policy_id(&self) -> anyhow::Result<u32> {
        let max: Option<i64> = self
            .conn
            .query_row("SELECT MAX(id) FROM policies", [], |r| r.get(0))?;
        Ok(max.unwrap_or(0) as u32 + 1)
    }

    /// Policies the previous run left "active" are gone from the kernel
    /// (maps die with the agent); close them out.
    pub fn close_stale_policies(&mut self, ts_ms: u64) -> anyhow::Result<usize> {
        Ok(self.conn.execute(
            "UPDATE policies SET removed_ms = ?1, removed_why = 'agent restarted' WHERE removed_ms IS NULL",
            params![ts_ms as i64],
        )?)
    }

    pub fn query_alerts(&self, q: &AlertQuery) -> anyhow::Result<Vec<Alert>> {
        let mut stmt = self.conn.prepare(
            "SELECT json FROM alerts
             WHERE severity_rank >= ?1
               AND (?2 IS NULL OR rule_id = ?2)
               AND (?3 IS NULL OR tgid = ?3)
               AND ts_ms >= ?4
             ORDER BY ts_ms DESC LIMIT ?5",
        )?;
        let rows = stmt.query_map(
            params![
                q.min_severity.map(severity_rank).unwrap_or(0),
                q.rule,
                q.tgid.map(|t| t as i64),
                q.since_ms.unwrap_or(0) as i64,
                limit(q.limit)
            ],
            |r| r.get::<_, String>(0),
        )?;
        let mut out = Vec::new();
        for json in rows {
            out.push(serde_json::from_str(&json?)?);
        }
        Ok(out)
    }

    /// Look up an alert by id or unique id prefix.
    pub fn get_alert(&self, id: &str) -> anyhow::Result<Option<Alert>> {
        let json: Option<String> = self
            .conn
            .query_row(
                "SELECT json FROM alerts WHERE id LIKE ?1 || '%' ORDER BY ts_ms DESC LIMIT 1",
                params![id],
                |r| r.get(0),
            )
            .optional()?;
        json.map(|j| serde_json::from_str(&j).map_err(Into::into))
            .transpose()
    }

    pub fn query_events(&self, q: &EventQuery) -> anyhow::Result<Vec<StoredEvent>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, exe, json FROM events
             WHERE (?1 IS NULL OR kind = ?1)
               AND (?2 IS NULL OR tgid = ?2)
               AND ts_ms >= ?3
               AND (?4 = 0 OR verdict != 'allowed')
             ORDER BY ts_ms DESC, id DESC LIMIT ?5",
        )?;
        let rows = stmt.query_map(
            params![
                q.kind.map(|k| k.as_str()),
                q.tgid.map(|t| t as i64),
                q.since_ms.unwrap_or(0) as i64,
                q.blocked_only as i64,
                limit(q.limit)
            ],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?)),
        )?;
        let mut out = Vec::new();
        for row in rows {
            let (id, exe, json) = row?;
            out.push(StoredEvent {
                id,
                exe,
                event: serde_json::from_str(&json)?,
            });
        }
        Ok(out)
    }

    pub fn query_policies(&self, active_only: bool, max: usize) -> anyhow::Result<Vec<PolicyRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT json, removed_ms, removed_why FROM policies
             WHERE (?1 = 0 OR removed_ms IS NULL)
             ORDER BY id DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![active_only as i64, limit(max)], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Option<i64>>(1)?,
                r.get::<_, Option<String>>(2)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (json, removed_ms, removed_why) = row?;
            out.push(PolicyRow {
                policy: serde_json::from_str(&json)?,
                removed_ms: removed_ms.map(|t| t as u64),
                removed_why,
            });
        }
        Ok(out)
    }

    pub fn audit_log(&self, max: usize) -> anyhow::Result<Vec<(u64, String, String)>> {
        let mut stmt = self
            .conn
            .prepare("SELECT ts_ms, kind, detail FROM audit_log ORDER BY id DESC LIMIT ?1")?;
        let rows = stmt.query_map(params![limit(max)], |r| {
            Ok((r.get::<_, i64>(0)? as u64, r.get(1)?, r.get(2)?))
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn counts(&self) -> anyhow::Result<Counts> {
        let count = |table: &str| -> anyhow::Result<u64> {
            let n: i64 = self
                .conn
                .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))?;
            Ok(n as u64)
        };
        Ok(Counts {
            events: count("events")?,
            alerts: count("alerts")?,
            policies_total: count("policies")?,
        })
    }
}

fn limit(n: usize) -> i64 {
    if n == 0 {
        -1 // SQLite: no limit
    } else {
        n as i64
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enrich::ProcessTable;

    #[test]
    fn failed_flush_retains_evidence_for_retry() {
        let mut store = Store::open_in_memory(StoreMode::All).unwrap();
        let ev = serde_json::from_str(r#"{"ts_ms":1,"tgid":42,"kind":"exit","exit_code":0}"#).unwrap();
        store.queue_event(&ProcessTable::new().enrich(ev));
        store.conn.execute_batch("CREATE TRIGGER fail_insert BEFORE INSERT ON events BEGIN SELECT RAISE(ABORT, 'injected write failure'); END;").unwrap();
        assert!(store.flush().is_err());
        assert_eq!(store.pending(), 1, "a failed transaction must not discard evidence");
        store.conn.execute_batch("DROP TRIGGER fail_insert;").unwrap();
        assert_eq!(store.flush().unwrap(), 1);
        assert_eq!(store.counts().unwrap().events, 1);
    }
}
