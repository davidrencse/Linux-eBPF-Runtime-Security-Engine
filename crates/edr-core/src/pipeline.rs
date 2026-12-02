//! The engine: wires enrichment → detection → policy → storage, and serves
//! the control API. The agent feeds it kernel events; `edr replay` feeds it
//! recorded ones. Both go through exactly this code.

use serde::Serialize;
use serde_json::json;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::Path;

use crate::config::Config;
use crate::control::{Request, Response};
use crate::detect::{Alert, Detector};
use crate::enrich::ProcessTable;
use crate::event::{Event, EventData, Verdict};
use crate::policy::{Enforcer, PolicyEvent, PolicyManager};
use crate::rules::Rule;
use crate::storage::Store;
use crate::util::{basename, now_ms};

const MAINTENANCE_EVERY_MS: u64 = 1_000;
const RETENTION_EVERY_MS: u64 = 3_600_000;

#[derive(Debug, Default, Clone, Serialize)]
pub struct Stats {
    pub started_ms: u64,
    pub events: u64,
    pub by_kind: BTreeMap<String, u64>,
    pub alerts: u64,
    pub alerts_by_severity: BTreeMap<String, u64>,
    pub blocked: u64,
    pub audited: u64,
    pub kernel_dropped: u64,
}

pub struct Engine {
    cfg: Config,
    pub procs: ProcessTable,
    detector: Detector,
    policy: PolicyManager,
    store: Option<Store>,
    evidence: HashMap<u32, VecDeque<Event>>,
    stats: Stats,
    alert_seq: u64,
    last_maintenance_ms: u64,
    last_retention_ms: u64,
    sensor: String,
}

impl Engine {
    /// `sensor` describes how events are collected (shown in status).
    pub fn new(
        cfg: Config,
        rules: Vec<Rule>,
        enforcer: Box<dyn Enforcer>,
        mut store: Option<Store>,
        agent_tgid: u32,
        sensor: &str,
        now: u64,
    ) -> anyhow::Result<Self> {
        let first_id = match &mut store {
            Some(s) => {
                let stale = s.close_stale_policies(now)?;
                if stale > 0 {
                    log::info!("closed {stale} policies left active by a previous run");
                }
                s.audit(
                    now,
                    "agent_start",
                    &format!("mode={} sensor={sensor} rules={}", cfg.agent.mode.as_str(), rules.len()),
                )?;
                s.next_policy_id()?
            }
            None => 1,
        };
        let policy = PolicyManager::new(
            cfg.policy.clone(),
            cfg.agent.mode,
            enforcer,
            agent_tgid,
            first_id,
        )?;
        let mut engine = Self {
            cfg,
            procs: ProcessTable::new(),
            detector: Detector::new(rules),
            policy,
            store,
            evidence: HashMap::new(),
            stats: Stats {
                started_ms: now,
                ..Default::default()
            },
            alert_seq: 0,
            last_maintenance_ms: now,
            last_retention_ms: 0,
            sensor: sensor.to_string(),
        };
        engine.persist_policy_events(now);
        Ok(engine)
    }

    /// Seed the process table from /proc so pre-existing processes enrich.
    pub fn bootstrap(&mut self, proc_root: &Path, passwd: &Path) -> usize {
        self.procs.load_users(passwd);
        self.procs.scan_proc(proc_root, now_ms())
    }

    pub fn policy(&self) -> &PolicyManager {
        &self.policy
    }

    pub fn stats(&self) -> &Stats {
        &self.stats
    }

    pub fn set_kernel_dropped(&mut self, n: u64) {
        self.stats.kernel_dropped = n;
    }

    fn next_alert_id(&mut self, ts_ms: u64) -> String {
        self.alert_seq += 1;
        format!("{:x}{:04x}", ts_ms, self.alert_seq & 0xffff)
    }

    /// Run one event through the pipeline; returns the alerts it raised.
    pub fn handle(&mut self, ev: Event) -> Vec<Alert> {
        let now = ev.ts_ms;
        self.stats.events += 1;
        *self
            .stats
            .by_kind
            .entry(ev.kind().as_str().to_string())
            .or_default() += 1;
        match ev.verdict {
            Verdict::Denied => self.stats.blocked += 1,
            Verdict::Audit => self.stats.audited += 1,
            Verdict::Allowed => {}
        }

        let tgid = ev.tgid;
        let exited = matches!(ev.data, EventData::Exit { .. });
        let en = self.procs.enrich(ev);

        // Each event is logged for its process and for its parent, so the
        // parent's buffer is a short session log of everything it spawned.
        let cap = self.cfg.storage.evidence_per_process.max(1);
        let ppid = en.event.ppid;
        for owner in [Some(tgid), (ppid > 1 && ppid != tgid).then_some(ppid)].into_iter().flatten() {
            let buf = self.evidence.entry(owner).or_default();
            if buf.len() >= cap {
                buf.pop_front();
            }
            buf.push_back(en.event.clone());
        }

        let mut alerts = Vec::new();
        for det in self.detector.evaluate(&en) {
            let id = self.next_alert_id(now);
            let (actions, risk) = self.policy.respond(&det, &en, &self.procs, &id, now);
            let mut summary = en.event.summary();
            if det.count > 1 {
                summary = format!("{} events in window; last: {summary}", det.count);
            }
            let alert = Alert {
                id,
                ts_ms: now,
                rule_id: det.rule_id,
                rule_name: det.rule_name,
                description: det.description,
                severity: det.severity,
                mitre: det.mitre,
                tgid,
                comm: en.event.comm.clone(),
                exe: en.ctx.exe.clone(),
                user: en.ctx.user.clone(),
                summary,
                event: en.event.clone(),
                context: en.ctx.clone(),
                evidence: self.evidence_for(tgid, ppid),
                actions,
                risk_score: risk,
                posture: self.policy.posture(),
            };
            self.stats.alerts += 1;
            *self
                .stats
                .alerts_by_severity
                .entry(alert.severity.as_str().to_string())
                .or_default() += 1;
            if let Some(store) = &mut self.store {
                if let Err(e) = store.insert_alert(&alert) {
                    log::error!("storing alert {}: {e:#}", alert.id);
                }
            }
            alerts.push(alert);
        }

        if let Some(store) = &mut self.store {
            if store.wants(&en) {
                store.queue_event(&en);
            }
        }
        if exited {
            self.policy.on_exit(tgid);
        }
        self.persist_policy_events(now);
        alerts
    }

    /// The process's own recent events merged with its parent's session
    /// log (siblings, the fork that created it), oldest first.
    fn evidence_for(&self, tgid: u32, ppid: u32) -> Vec<Event> {
        let mut all: Vec<&Event> = Vec::new();
        for owner in [tgid, ppid] {
            if let Some(buf) = self.evidence.get(&owner) {
                for e in buf {
                    if !all.iter().any(|seen| *seen == e) {
                        all.push(e);
                    }
                }
            }
        }
        all.sort_by_key(|e| e.ts_ms);
        let cap = self.cfg.storage.evidence_per_process.max(1);
        let skip = all.len().saturating_sub(cap);
        all.into_iter().skip(skip).cloned().collect()
    }

    fn persist_policy_events(&mut self, now: u64) {
        let events = self.policy.take_events();
        let Some(store) = &mut self.store else {
            for e in events {
                if let PolicyEvent::Posture { from, to, why } = e {
                    log::info!("posture {} -> {}: {why}", from.as_str(), to.as_str());
                }
            }
            return;
        };
        for e in events {
            let res = match &e {
                PolicyEvent::Installed(p) => store.policy_installed(p),
                PolicyEvent::Removed { policy, why } => {
                    log::info!("policy {} removed ({why}): {}", policy.id, policy.target.describe());
                    store.policy_removed(policy, why, now)
                }
                PolicyEvent::Posture { from, to, why } => {
                    log::warn!("posture {} -> {}: {why}", from.as_str(), to.as_str());
                    store.audit(
                        now,
                        "posture",
                        &format!("{} -> {}: {why}", from.as_str(), to.as_str()),
                    )
                }
            };
            if let Err(err) = res {
                log::error!("persisting policy change: {err:#}");
            }
        }
    }

    /// Periodic work: policy TTLs, risk decay, posture cool-down, flushing
    /// buffered events and retention.
    pub fn tick(&mut self, now: u64) {
        self.policy.tick(now);
        self.persist_policy_events(now);

        if now.saturating_sub(self.last_maintenance_ms) >= MAINTENANCE_EVERY_MS {
            self.last_maintenance_ms = now;
            for tgid in self.procs.gc(now) {
                self.evidence.remove(&tgid);
            }
            self.detector.gc(now);
            if let Some(store) = &mut self.store {
                if let Err(e) = store.flush() {
                    log::error!("flushing events: {e:#}");
                }
            }
        }
        if now.saturating_sub(self.last_retention_ms) >= RETENTION_EVERY_MS {
            self.last_retention_ms = now;
            if let Some(store) = &mut self.store {
                match store.retention(now, &self.cfg.storage) {
                    Ok((0, 0)) => {}
                    Ok((e, a)) => log::info!("retention: removed {e} events, {a} alerts"),
                    Err(e) => log::error!("retention: {e:#}"),
                }
            }
        }
    }

    pub fn shutdown(&mut self, now: u64) {
        if let Some(store) = &mut self.store {
            let _ = store.flush();
            let _ = store.audit(now, "agent_stop", "clean shutdown");
        }
    }

    pub fn status(&self) -> serde_json::Value {
        let now = now_ms();
        let top: Vec<_> = self
            .policy
            .top_risks(5)
            .into_iter()
            .map(|(tgid, r)| {
                let p = self.procs.get(tgid);
                json!({
                    "tgid": tgid,
                    "comm": p.map(|p| p.comm.as_str()).unwrap_or("?"),
                    "exe": p.map(|p| p.exe.as_str()).unwrap_or(""),
                    "score": (r.score * 10.0).round() / 10.0,
                    "quarantined": r.quarantined,
                    "killed": r.killed,
                })
            })
            .collect();
        json!({
            "mode": self.policy.mode().as_str(),
            "sensor": self.sensor,
            "kernel_can_block": self.policy.can_block(),
            "posture": self.policy.posture().as_str(),
            "posture_manual": self.policy.posture_is_manual(),
            "uptime_secs": now.saturating_sub(self.stats.started_ms) / 1000,
            "rules": self.detector.rules().len(),
            "processes": self.procs.len(),
            "active_policies": self.policy.policies().count(),
            "alerts_suppressed": self.detector.suppressed,
            "stats": self.stats,
            "top_risk": top,
        })
    }

    pub fn control(&mut self, req: Request, now: u64) -> Response {
        let audit = |store: &mut Option<Store>, kind: &str, detail: String| {
            if let Some(s) = store {
                let _ = s.audit(now, kind, &detail);
            }
        };
        let resp = match req {
            Request::Status => Response::ok(self.status()),
            Request::Policies => {
                Response::ok(self.policy.policies().cloned().collect::<Vec<_>>())
            }
            Request::Risk { limit } => {
                let rows: Vec<_> = self
                    .policy
                    .top_risks(if limit == 0 { 20 } else { limit })
                    .into_iter()
                    .map(|(tgid, r)| {
                        let p = self.procs.get(tgid);
                        json!({
                            "tgid": tgid,
                            "comm": p.map(|p| p.comm.clone()).unwrap_or_default(),
                            "exe": p.map(|p| p.exe.clone()).unwrap_or_default(),
                            "score": r.score,
                            "quarantined": r.quarantined,
                            "killed": r.killed,
                        })
                    })
                    .collect();
                Response::ok(rows)
            }
            Request::Quarantine {
                tgid,
                restrict,
                ttl_secs,
            } => match self
                .policy
                .manual_quarantine(tgid, &restrict, ttl_secs, &self.procs, now)
            {
                Ok(p) => {
                    audit(&mut self.store, "operator", format!("quarantine {}", p.target.describe()));
                    Response::ok(p)
                }
                Err(e) => Response::err(format!("{e:#}")),
            },
            Request::BlockExec { path, ttl_secs } => {
                match self.policy.manual_block_exec(Path::new(&path), ttl_secs, now) {
                    Ok(p) => {
                        audit(&mut self.store, "operator", format!("block_exec {}", p.target.describe()));
                        Response::ok(p)
                    }
                    Err(e) => Response::err(format!("{e:#}")),
                }
            }
            Request::BlockDest {
                addr,
                port,
                ttl_secs,
            } => match self.policy.manual_block_dest(addr, port, ttl_secs, now) {
                Ok(p) => {
                    audit(&mut self.store, "operator", format!("block_dest {}", p.target.describe()));
                    Response::ok(p)
                }
                Err(e) => Response::err(format!("{e:#}")),
            },
            Request::Kill { tgid } => match self.policy.manual_kill(tgid, &self.procs) {
                Ok(()) => {
                    let comm = self.procs.get(tgid).map(|p| p.comm.clone()).unwrap_or_default();
                    audit(&mut self.store, "operator", format!("kill {comm}({tgid})"));
                    Response::ok(json!({ "killed": tgid }))
                }
                Err(e) => Response::err(format!("{e:#}")),
            },
            Request::Release { id } => match self.policy.release(id) {
                Ok(p) => {
                    audit(&mut self.store, "operator", format!("release policy {id}: {}", p.target.describe()));
                    Response::ok(p)
                }
                Err(e) => Response::err(format!("{e:#}")),
            },
            Request::SetPosture { posture, ttl_secs } => {
                match self.policy.set_manual_posture(posture, ttl_secs, now) {
                    Ok(()) => Response::ok(json!({
                        "posture": self.policy.posture().as_str(),
                        "manual": self.policy.posture_is_manual(),
                    })),
                    Err(e) => Response::err(format!("{e:#}")),
                }
            }
            Request::SetMode { mode } => match self.policy.set_mode(mode) {
                Ok(()) => {
                    audit(&mut self.store, "operator", format!("mode {}", mode.as_str()));
                    Response::ok(json!({ "mode": mode.as_str() }))
                }
                Err(e) => Response::err(format!("{e:#}")),
            },
            Request::Shutdown => Response::ok(json!({ "stopping": true })),
        };
        self.persist_policy_events(now);
        resp
    }
}

/// Pretty one-line alert for logs and the replay report.
pub fn format_alert(a: &Alert) -> String {
    let mut line = format!(
        "[{}] {} {} — {}({}) {}",
        a.severity.as_str().to_uppercase(),
        a.rule_id,
        a.rule_name,
        a.comm,
        a.tgid,
        a.summary
    );
    if !a.exe.is_empty() && basename(&a.exe) != a.comm {
        line.push_str(&format!(" [exe {}]", a.exe));
    }
    for act in &a.actions {
        line.push_str(&format!(
            "\n      ↳ {} {} → {:?}{}",
            act.action,
            act.target,
            act.outcome,
            if act.detail.is_empty() {
                String::new()
            } else {
                format!(" ({})", act.detail)
            }
        ));
    }
    line
}
