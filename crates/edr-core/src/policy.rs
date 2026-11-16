//! Dynamic policy manager — the adaptive part of the engine.
//!
//! Three feedback loops turn observations into kernel restrictions:
//!
//! 1. **Rule responses.** A rule can ask for `kill`, `quarantine`,
//!    `block_exec`, `block_dest` (and parent variants). Each becomes a
//!    [`Policy`] with a TTL, pushed into BPF maps through the [`Enforcer`].
//! 2. **Per-process risk.** Every alert adds severity points to the process
//!    (and half to its parent). Scores decay with a half-life; crossing
//!    `quarantine_score` or `kill_score` escalates even when no single rule
//!    asked for it.
//! 3. **System posture.** Alert pressure across the whole host raises the
//!    posture Normal → Elevated → Lockdown, which flips kernel-wide controls
//!    (no exec from /tmp, no ptrace, no module or foreign BPF loads). After a
//!    quiet cool-down it steps back down one level at a time.

use anyhow::{bail, Context as _};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};

use crate::config::{Mode, PolicyConfig};
use crate::detect::Detection;
use crate::enrich::{EnrichedEvent, ProcessTable};
use crate::event::EventData;
use crate::rules::ActionKind;
use crate::util::{inode_of, is_local_ip, normalize_ip};

// Bit values mirror RESTRICT_* / POSTURE_* in src/bpf/edr.h.
pub const RESTRICT_EXEC: u32 = 1 << 0;
pub const RESTRICT_NET: u32 = 1 << 1;
pub const RESTRICT_WRITE: u32 = 1 << 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Restrict {
    Exec,
    Net,
    Write,
}

impl Restrict {
    pub fn bit(&self) -> u32 {
        match self {
            Self::Exec => RESTRICT_EXEC,
            Self::Net => RESTRICT_NET,
            Self::Write => RESTRICT_WRITE,
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "exec" => Some(Self::Exec),
            "net" => Some(Self::Net),
            "write" => Some(Self::Write),
            _ => None,
        }
    }
}

pub fn restrict_bits(r: &[Restrict]) -> u32 {
    r.iter().fold(0, |acc, x| acc | x.bit())
}

pub fn restrict_from_bits(bits: u32) -> Vec<Restrict> {
    [Restrict::Exec, Restrict::Net, Restrict::Write]
        .into_iter()
        .filter(|r| bits & r.bit() != 0)
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PostureControl {
    /// Deny exec of anything under `untrusted_exec_dirs`.
    UntrustedExec,
    /// Deny kernel module loading.
    Modules,
    /// Deny ptrace attach.
    Ptrace,
    /// Deny bpf(BPF_PROG_LOAD) by anyone but the agent.
    Bpf,
}

impl PostureControl {
    pub fn bit(&self) -> u32 {
        match self {
            Self::UntrustedExec => 1 << 0,
            Self::Modules => 1 << 1,
            Self::Ptrace => 1 << 2,
            Self::Bpf => 1 << 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Posture {
    #[default]
    Normal,
    Elevated,
    Lockdown,
}

impl Posture {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Elevated => "elevated",
            Self::Lockdown => "lockdown",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "normal" => Some(Self::Normal),
            "elevated" => Some(Self::Elevated),
            "lockdown" => Some(Self::Lockdown),
            _ => None,
        }
    }

    fn lower(&self) -> Self {
        match self {
            Self::Lockdown => Self::Elevated,
            _ => Self::Normal,
        }
    }
}

/// Where policies land. The agent implements this over BPF maps.
pub trait Enforcer: Send {
    fn restrict_process(&mut self, tgid: u32, flags: u32, policy_id: u32) -> anyhow::Result<()>;
    fn release_process(&mut self, tgid: u32) -> anyhow::Result<()>;
    fn release_process_policy(&mut self, tgid: u32, _id: u32, parent_exited: bool) -> anyhow::Result<()> {
        if parent_exited { Ok(()) } else { self.release_process(tgid) }
    }
    fn block_exec(&mut self, dev: u32, ino: u64, policy_id: u32) -> anyhow::Result<()>;
    fn unblock_exec(&mut self, dev: u32, ino: u64) -> anyhow::Result<()>;
    fn block_dest(&mut self, addr: IpAddr, port: u16, policy_id: u32) -> anyhow::Result<()>;
    fn unblock_dest(&mut self, addr: IpAddr, port: u16) -> anyhow::Result<()>;
    fn set_posture(&mut self, controls: u32) -> anyhow::Result<()>;
    fn set_enforce(&mut self, enforce: bool) -> anyhow::Result<()>;
    fn kill(&mut self, tgid: u32) -> anyhow::Result<()>;
    /// False when BPF LSM is unavailable and the kernel can only observe.
    fn can_block(&self) -> bool {
        true
    }
}

#[derive(Debug, Default, Clone)]
pub struct RecordedState {
    pub log: Vec<String>,
    pub restricted: HashMap<u32, u32>,
    pub blocked_exes: HashSet<(u32, u64)>,
    pub blocked_dests: HashSet<(IpAddr, u16)>,
    pub posture: u32,
    pub enforce: bool,
    pub killed: Vec<u32>,
}

/// In-memory enforcer for replay and tests. Clones share state.
#[derive(Clone, Default)]
pub struct RecordingEnforcer {
    pub state: Arc<Mutex<RecordedState>>,
}

impl RecordingEnforcer {
    pub fn snapshot(&self) -> RecordedState {
        self.state.lock().unwrap().clone()
    }

    fn with<R>(&self, f: impl FnOnce(&mut RecordedState) -> R) -> R {
        f(&mut self.state.lock().unwrap())
    }
}

impl Enforcer for RecordingEnforcer {
    fn restrict_process(&mut self, tgid: u32, flags: u32, id: u32) -> anyhow::Result<()> {
        self.with(|s| {
            s.restricted.insert(tgid, flags);
            s.log.push(format!("restrict pid={tgid} flags={flags:#x} policy={id}"));
        });
        Ok(())
    }
    fn release_process(&mut self, tgid: u32) -> anyhow::Result<()> {
        self.with(|s| {
            s.restricted.remove(&tgid);
            s.log.push(format!("release pid={tgid}"));
        });
        Ok(())
    }
    fn block_exec(&mut self, dev: u32, ino: u64, id: u32) -> anyhow::Result<()> {
        self.with(|s| {
            s.blocked_exes.insert((dev, ino));
            s.log.push(format!("block_exec dev={dev} ino={ino} policy={id}"));
        });
        Ok(())
    }
    fn unblock_exec(&mut self, dev: u32, ino: u64) -> anyhow::Result<()> {
        self.with(|s| {
            s.blocked_exes.remove(&(dev, ino));
            s.log.push(format!("unblock_exec dev={dev} ino={ino}"));
        });
        Ok(())
    }
    fn block_dest(&mut self, addr: IpAddr, port: u16, id: u32) -> anyhow::Result<()> {
        self.with(|s| {
            s.blocked_dests.insert((addr, port));
            s.log.push(format!("block_dest {addr} port={port} policy={id}"));
        });
        Ok(())
    }
    fn unblock_dest(&mut self, addr: IpAddr, port: u16) -> anyhow::Result<()> {
        self.with(|s| {
            s.blocked_dests.remove(&(addr, port));
            s.log.push(format!("unblock_dest {addr} port={port}"));
        });
        Ok(())
    }
    fn set_posture(&mut self, controls: u32) -> anyhow::Result<()> {
        self.with(|s| {
            s.posture = controls;
            s.log.push(format!("posture controls={controls:#x}"));
        });
        Ok(())
    }
    fn set_enforce(&mut self, enforce: bool) -> anyhow::Result<()> {
        self.with(|s| {
            s.enforce = enforce;
            s.log.push(format!("enforce={enforce}"));
        });
        Ok(())
    }
    fn kill(&mut self, tgid: u32) -> anyhow::Result<()> {
        self.with(|s| {
            s.killed.push(tgid);
            s.log.push(format!("kill pid={tgid}"));
        });
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PolicyTarget {
    Process {
        tgid: u32,
        comm: String,
        restrict: Vec<Restrict>,
    },
    Executable {
        dev: u32,
        ino: u64,
        path: String,
    },
    Destination {
        addr: IpAddr,
        /// 0 = every port.
        port: u16,
    },
}

impl PolicyTarget {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Process { .. } => "quarantine",
            Self::Executable { .. } => "block_exec",
            Self::Destination { .. } => "block_dest",
        }
    }

    pub fn describe(&self) -> String {
        match self {
            Self::Process {
                tgid,
                comm,
                restrict,
            } => {
                let r: Vec<&str> = restrict
                    .iter()
                    .map(|r| match r {
                        Restrict::Exec => "exec",
                        Restrict::Net => "net",
                        Restrict::Write => "write",
                    })
                    .collect();
                format!("{comm}({tgid}) deny [{}]", r.join(","))
            }
            Self::Executable { path, ino, .. } => format!("{path} (inode {ino})"),
            Self::Destination { addr, port: 0 } => format!("{addr} (all ports)"),
            Self::Destination { addr, port } => format!("{addr}:{port}"),
        }
    }

    fn same_key(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Process { tgid: a, .. }, Self::Process { tgid: b, .. }) => a == b,
            (
                Self::Executable { dev: d1, ino: i1, .. },
                Self::Executable { dev: d2, ino: i2, .. },
            ) => d1 == d2 && i1 == i2,
            (
                Self::Destination { addr: a1, port: p1 },
                Self::Destination { addr: a2, port: p2 },
            ) => a1 == a2 && p1 == p2,
            _ => false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Policy {
    pub id: u32,
    pub target: PolicyTarget,
    pub created_ms: u64,
    pub expires_ms: Option<u64>,
    /// Why it exists: a rule, an escalation, or an operator.
    pub origin: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Done, and the kernel enforces it.
    Applied,
    /// Recorded/installed but only audited (monitor mode or no BPF LSM).
    Monitor,
    /// Deliberately not done (guard rail); see detail.
    Skipped,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ActionRecord {
    pub action: String,
    pub target: String,
    pub outcome: Outcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_id: Option<u32>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
}

impl ActionRecord {
    fn new(action: &str, target: String, outcome: Outcome, detail: impl Into<String>) -> Self {
        Self {
            action: action.to_string(),
            target,
            outcome,
            policy_id: None,
            detail: detail.into(),
        }
    }
}

/// Changes that happen outside an alert, for the evidence store.
#[derive(Debug, Clone)]
pub enum PolicyEvent {
    Installed(Policy),
    Removed { policy: Policy, why: String },
    Posture { from: Posture, to: Posture, why: String },
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct RiskEntry {
    pub score: f64,
    #[serde(skip)]
    updated_ms: u64,
    pub quarantined: bool,
    pub killed: bool,
}

pub struct PolicyManager {
    cfg: PolicyConfig,
    mode: Mode,
    enforcer: Box<dyn Enforcer>,
    policies: BTreeMap<u32, Policy>,
    exited_policy_parents: HashSet<u32>,
    next_id: u32,
    risk: HashMap<u32, RiskEntry>,
    auto_posture: Posture,
    manual_posture: Option<(Posture, Option<u64>)>,
    applied_posture: Option<Posture>,
    last_pressure_ms: u64,
    pressure: VecDeque<(u64, f64)>,
    agent_tgid: u32,
    protected_exes: HashSet<(u32, u64)>,
    events: Vec<PolicyEvent>,
}

impl PolicyManager {
    pub fn new(
        cfg: PolicyConfig,
        mode: Mode,
        mut enforcer: Box<dyn Enforcer>,
        agent_tgid: u32,
        first_policy_id: u32,
    ) -> anyhow::Result<Self> {
        enforcer.set_enforce(mode == Mode::Enforce)?;
        // Names and argv are attacker-controlled. Resolve guard identities only
        // from administrator-owned system locations, never from an event path.
        let protected_exes = cfg.protected_comms.iter().flat_map(|name| {
            ["/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/lib/systemd", "/lib/systemd"]
                .into_iter().filter_map(move |dir| {
                    if name.contains('/') { return None; }
                    inode_of(&Path::new(dir).join(name)).ok()
                })
        }).collect();
        let mut pm = Self {
            cfg,
            mode,
            enforcer,
            policies: BTreeMap::new(),
            exited_policy_parents: HashSet::new(),
            next_id: first_policy_id.max(1),
            risk: HashMap::new(),
            auto_posture: Posture::Normal,
            manual_posture: None,
            applied_posture: None,
            last_pressure_ms: 0,
            pressure: VecDeque::new(),
            agent_tgid,
            protected_exes,
            events: Vec::new(),
        };
        pm.apply_posture("startup")?;
        Ok(pm)
    }

    pub fn mode(&self) -> Mode {
        self.mode
    }

    pub fn can_block(&self) -> bool {
        self.enforcer.can_block()
    }

    pub fn posture(&self) -> Posture {
        self.manual_posture
            .map(|(p, _)| p)
            .unwrap_or(self.auto_posture)
    }

    pub fn posture_is_manual(&self) -> bool {
        self.manual_posture.is_some()
    }

    pub fn policies(&self) -> impl Iterator<Item = &Policy> {
        self.policies.values()
    }

    pub fn risk_of(&self, tgid: u32) -> f64 {
        self.risk.get(&tgid).map(|r| r.score).unwrap_or(0.0)
    }

    pub fn top_risks(&self, n: usize) -> Vec<(u32, RiskEntry)> {
        let mut v: Vec<_> = self
            .risk
            .iter()
            .filter(|(_, r)| r.score >= 1.0)
            .map(|(k, r)| (*k, r.clone()))
            .collect();
        v.sort_by(|a, b| b.1.score.total_cmp(&a.1.score));
        v.truncate(n);
        v
    }

    pub fn take_events(&mut self) -> Vec<PolicyEvent> {
        std::mem::take(&mut self.events)
    }

    /// React to a detection: rule-requested actions, then risk escalation,
    /// then posture. Returns what was done and the process's new risk score.
    pub fn respond(
        &mut self,
        det: &Detection,
        en: &EnrichedEvent,
        procs: &ProcessTable,
        alert_id: &str,
        now_ms: u64,
    ) -> (Vec<ActionRecord>, f64) {
        let ev = &en.event;
        let ttl = det.response.ttl_secs.unwrap_or(self.cfg.default_ttl_secs);
        let restrict = if det.response.restrict.is_empty() {
            self.cfg.default_restrict.clone()
        } else {
            det.response.restrict.clone()
        };
        let origin = format!("rule {}", det.rule_id);
        let mut recs = Vec::new();

        for action in &det.response.actions {
            let rec = match action {
                ActionKind::Kill => self.kill(ev.tgid, procs, "kill"),
                ActionKind::KillParent => self.kill(ev.ppid, procs, "kill_parent"),
                ActionKind::Quarantine => self.quarantine(
                    ev.tgid, &restrict, ttl, &origin, Some(alert_id), procs, now_ms, "quarantine",
                ),
                ActionKind::QuarantineParent => self.quarantine(
                    ev.ppid,
                    &restrict,
                    ttl,
                    &origin,
                    Some(alert_id),
                    procs,
                    now_ms,
                    "quarantine_parent",
                ),
                ActionKind::BlockExec => self.block_exec_for(
                    ev.tgid,
                    Some(&ev.data),
                    procs,
                    ttl,
                    &origin,
                    alert_id,
                    now_ms,
                    "block_exec",
                ),
                ActionKind::BlockDest => {
                    self.block_dest_for(en, procs, ttl, &origin, alert_id, now_ms)
                }
            };
            recs.push(rec);
        }

        let points = det.severity.points();
        let score = self.add_risk(ev.tgid, points, now_ms);
        if ev.ppid > 1 {
            self.add_risk(ev.ppid, points / 2.0, now_ms);
        }
        recs.extend(self.escalate(ev.tgid, Some(&ev.data), procs, alert_id, now_ms));
        if ev.ppid > 1 {
            // A parent whose children keep misbehaving gets contained too.
            recs.extend(self.escalate(ev.ppid, None, procs, alert_id, now_ms));
        }
        recs.extend(self.add_pressure(points, now_ms));
        (recs, score)
    }

    fn guard(&self, tgid: u32, procs: &ProcessTable) -> Option<&'static str> {
        if tgid <= 1 {
            return Some("pid 1 / kernel is never touched");
        }
        if tgid == self.agent_tgid {
            return Some("the agent itself");
        }
        if let Some(p) = procs.get(tgid) {
            if tgid == 2 || p.ppid == 2 {
                return Some("kernel thread");
            }
            if self.protected_exes.contains(&(p.exe_dev, p.exe_ino)) {
                return Some("protected process (policy.protected_comms)");
            }
        }
        None
    }

    fn proc_label(procs: &ProcessTable, tgid: u32) -> String {
        match procs.get(tgid) {
            Some(p) => format!("{}({tgid})", p.comm),
            None => format!("pid {tgid}"),
        }
    }

    fn kill(&mut self, tgid: u32, procs: &ProcessTable, action: &str) -> ActionRecord {
        let target = Self::proc_label(procs, tgid);
        if let Some(why) = self.guard(tgid, procs) {
            return ActionRecord::new(action, target, Outcome::Skipped, why);
        }
        if procs.get(tgid).is_some_and(|p| p.exited_ms.is_some()) {
            return ActionRecord::new(action, target, Outcome::Skipped, "already exited");
        }
        if self.risk.get(&tgid).is_some_and(|r| r.killed) {
            return ActionRecord::new(action, target, Outcome::Skipped, "already killed");
        }
        if self.mode == Mode::Monitor {
            return ActionRecord::new(action, target, Outcome::Monitor, "monitor mode: would SIGKILL");
        }
        match self.enforcer.kill(tgid) {
            Ok(()) => {
                // A dry run or failed syscall must not suppress a future retry.
                self.risk.entry(tgid).or_default().killed = true;
                ActionRecord::new(action, target, Outcome::Applied, "SIGKILL")
            }
            Err(e) => ActionRecord::new(action, target, Outcome::Failed, e.to_string()),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn quarantine(
        &mut self,
        tgid: u32,
        restrict: &[Restrict],
        ttl_secs: u64,
        origin: &str,
        alert_id: Option<&str>,
        procs: &ProcessTable,
        now_ms: u64,
        action: &str,
    ) -> ActionRecord {
        let label = Self::proc_label(procs, tgid);
        if let Some(why) = self.guard(tgid, procs) {
            return ActionRecord::new(action, label, Outcome::Skipped, why);
        }
        let comm = procs.get(tgid).map(|p| p.comm.clone()).unwrap_or_default();
        let target = PolicyTarget::Process {
            tgid,
            comm,
            restrict: restrict.to_vec(),
        };
        let record = self.install_record(action, target, ttl_secs, origin, alert_id, now_ms);
        if matches!(record.outcome, Outcome::Applied | Outcome::Monitor) {
            self.risk.entry(tgid).or_default().quarantined = true;
        }
        record
    }

    #[allow(clippy::too_many_arguments)]
    fn block_exec_for(
        &mut self,
        tgid: u32,
        data: Option<&EventData>,
        procs: &ProcessTable,
        ttl_secs: u64,
        origin: &str,
        alert_id: &str,
        now_ms: u64,
        action: &str,
    ) -> ActionRecord {
        let proc_exe = procs.get(tgid).map(|p| p.exe.clone()).unwrap_or_default();
        let (dev, ino, path) = match data {
            Some(EventData::Exec {
                dev, ino, filename, ..
            }) => (*dev, *ino, filename.clone()),
            _ => match procs.get(tgid) {
                Some(p) => (p.exe_dev, p.exe_ino, p.exe.clone()),
                None => (0, 0, String::new()),
            },
        };
        if ino == 0 {
            return ActionRecord::new(action, path, Outcome::Skipped, "executable inode unknown");
        }
        // Use the resolved exe for the prefix check; exec filenames can be relative.
        let resolved = if proc_exe.starts_with('/') { &proc_exe } else { &path };
        if self
            .cfg
            .system_exe_prefixes
            .iter()
            .any(|p| resolved.starts_with(p.as_str()))
        {
            return ActionRecord::new(
                action,
                resolved.clone(),
                Outcome::Skipped,
                "system binary: contained the process instead of blocking the file",
            );
        }
        let target = PolicyTarget::Executable {
            dev,
            ino,
            path: resolved.clone(),
        };
        self.install_record(action, target, ttl_secs, origin, Some(alert_id), now_ms)
    }

    fn block_dest_for(
        &mut self,
        en: &EnrichedEvent,
        procs: &ProcessTable,
        ttl_secs: u64,
        origin: &str,
        alert_id: &str,
        now_ms: u64,
    ) -> ActionRecord {
        let ev = &en.event;
        let dest = match &ev.data {
            EventData::Connect { daddr, .. } => Some(*daddr),
            _ => procs
                .get(ev.tgid)
                .and_then(|p| p.last_dest)
                .or_else(|| procs.get(ev.ppid).and_then(|p| p.last_dest))
                .map(|(a, _)| a),
        };
        let Some(addr) = dest.map(normalize_ip) else {
            return ActionRecord::new(
                "block_dest",
                String::from("-"),
                Outcome::Skipped,
                "no remote address known for this process",
            );
        };
        if is_local_ip(&addr) {
            return ActionRecord::new(
                "block_dest",
                addr.to_string(),
                Outcome::Skipped,
                "loopback/unspecified addresses are never blocked",
            );
        }
        // Block the host on every port: the C2 is the threat, not the port.
        let target = PolicyTarget::Destination { addr, port: 0 };
        self.install_record("block_dest", target, ttl_secs, origin, Some(alert_id), now_ms)
    }

    fn install_record(
        &mut self,
        action: &str,
        target: PolicyTarget,
        ttl_secs: u64,
        origin: &str,
        alert_id: Option<&str>,
        now_ms: u64,
    ) -> ActionRecord {
        let desc = target.describe();
        match self.install(target, Some(ttl_secs), origin, alert_id, now_ms) {
            Ok((id, merged)) => {
                let (outcome, mut detail) = if self.mode == Mode::Monitor {
                    (Outcome::Monitor, "monitor mode: kernel audits only".to_string())
                } else if !self.enforcer.can_block() {
                    (Outcome::Monitor, "no BPF LSM: kernel audits only".to_string())
                } else {
                    (Outcome::Applied, String::new())
                };
                if merged {
                    detail = if detail.is_empty() {
                        "merged into existing policy".into()
                    } else {
                        format!("{detail}; merged into existing policy")
                    };
                }
                let mut rec = ActionRecord::new(action, desc, outcome, detail);
                rec.policy_id = Some(id);
                rec
            }
            Err(e) => ActionRecord::new(action, desc, Outcome::Failed, format!("{e:#}")),
        }
    }

    /// Install (or merge into) a policy and push it to the enforcer.
    pub fn install(
        &mut self,
        target: PolicyTarget,
        ttl_secs: Option<u64>,
        origin: &str,
        alert_id: Option<&str>,
        now_ms: u64,
    ) -> anyhow::Result<(u32, bool)> {
        let expires_ms = ttl_secs.filter(|t| *t > 0).map(|t| now_ms + t * 1000);

        if let Some(mut existing) = self
            .policies
            .values()
            .find(|p| !self.exited_policy_parents.contains(&p.id) && p.target.same_key(&target))
            .cloned()
        {
            if let (
                PolicyTarget::Process { restrict: have, .. },
                PolicyTarget::Process { restrict: want, .. },
            ) = (&mut existing.target, &target)
            {
                for r in want {
                    if !have.contains(r) {
                        have.push(*r);
                    }
                }
            }
            existing.expires_ms = match (existing.expires_ms, expires_ms) {
                (None, _) | (_, None) => None,
                (Some(a), Some(b)) => Some(a.max(b)),
            };
            let (id, target) = (existing.id, existing.target.clone());
            Self::push(&mut *self.enforcer, &target, id)?;
            // The evidence database must reflect merged restrictions and TTLs.
            self.events.push(PolicyEvent::Installed(existing.clone()));
            self.policies.insert(id, existing);
            return Ok((id, true));
        }

        let id = self.next_id;
        Self::push(&mut *self.enforcer, &target, id)?;
        self.next_id += 1;
        let policy = Policy {
            id,
            target,
            created_ms: now_ms,
            expires_ms,
            origin: origin.to_string(),
            alert_id: alert_id.map(str::to_string),
        };
        self.policies.insert(id, policy.clone());
        self.events.push(PolicyEvent::Installed(policy));
        Ok((id, false))
    }

    fn push(enf: &mut dyn Enforcer, target: &PolicyTarget, id: u32) -> anyhow::Result<()> {
        match target {
            PolicyTarget::Process { tgid, restrict, .. } => {
                enf.restrict_process(*tgid, restrict_bits(restrict), id)
            }
            PolicyTarget::Executable { dev, ino, .. } => enf.block_exec(*dev, *ino, id),
            PolicyTarget::Destination { addr, port } => enf.block_dest(*addr, *port, id),
        }
    }

    fn remove(&mut self, id: u32, why: &str) -> anyhow::Result<Policy> {
        let policy = self
            .policies
            .get(&id)
            .cloned()
            .with_context(|| format!("no active policy {id}"))?;
        let res = match &policy.target {
            PolicyTarget::Process { tgid, .. } => self.enforcer.release_process_policy(*tgid, id, self.exited_policy_parents.contains(&id)),
            PolicyTarget::Executable { dev, ino, .. } => self.enforcer.unblock_exec(*dev, *ino),
            PolicyTarget::Destination { addr, port } => self.enforcer.unblock_dest(*addr, *port),
        };
        // Keep failed removals visible and retryable; never claim a revoke
        // succeeded while the kernel may still enforce it.
        res?;
        self.policies.remove(&id);
        let parent_exited = self.exited_policy_parents.remove(&id);
        if let PolicyTarget::Process { tgid, .. } = &policy.target {
            if !parent_exited {
            if let Some(r) = self.risk.get_mut(tgid) {
                r.quarantined = false;
            }
            }
        }
        self.events.push(PolicyEvent::Removed {
            policy: policy.clone(),
            why: why.to_string(),
        });
        Ok(policy)
    }

    fn add_risk(&mut self, tgid: u32, points: f64, now_ms: u64) -> f64 {
        let half_life = self.cfg.score_half_life_secs.max(1) as f64 * 1000.0;
        let e = self.risk.entry(tgid).or_default();
        if e.updated_ms != 0 {
            let dt = now_ms.saturating_sub(e.updated_ms) as f64;
            e.score *= 0.5f64.powf(dt / half_life);
        }
        e.score += points;
        e.updated_ms = now_ms;
        e.score
    }

    fn escalate(
        &mut self,
        tgid: u32,
        data: Option<&EventData>,
        procs: &ProcessTable,
        alert_id: &str,
        now_ms: u64,
    ) -> Vec<ActionRecord> {
        let Some(entry) = self.risk.get(&tgid).cloned() else {
            return vec![];
        };
        let mut recs = Vec::new();
        let origin = format!("escalation: risk {:.0}", entry.score);
        if entry.score >= self.cfg.kill_score && !entry.killed {
            let mut rec = self.kill(tgid, procs, "escalate:kill");
            rec.detail = format!("risk {:.0} >= kill_score {:.0}; {}", entry.score, self.cfg.kill_score, rec.detail);
            recs.push(rec);
            let ttl = self.cfg.default_ttl_secs;
            recs.push(self.block_exec_for(
                tgid,
                data,
                procs,
                ttl,
                &origin,
                alert_id,
                now_ms,
                "escalate:block_exec",
            ));
        } else if entry.score >= self.cfg.quarantine_score && !entry.quarantined && !entry.killed {
            let restrict = self.cfg.default_restrict.clone();
            let ttl = self.cfg.default_ttl_secs;
            let mut rec = self.quarantine(
                tgid, &restrict, ttl, &origin, Some(alert_id), procs, now_ms, "escalate:quarantine",
            );
            rec.detail = format!(
                "risk {:.0} >= quarantine_score {:.0}{}{}",
                entry.score,
                self.cfg.quarantine_score,
                if rec.detail.is_empty() { "" } else { "; " },
                rec.detail
            );
            recs.push(rec);
        }
        recs
    }

    fn pressure_sum(&mut self, now_ms: u64) -> f64 {
        let horizon = now_ms.saturating_sub(self.cfg.posture_window_secs * 1000);
        while self.pressure.front().is_some_and(|(t, _)| *t < horizon) {
            self.pressure.pop_front();
        }
        self.pressure.iter().map(|(_, p)| p).sum()
    }

    fn add_pressure(&mut self, points: f64, now_ms: u64) -> Vec<ActionRecord> {
        if points <= 0.0 {
            return vec![];
        }
        self.pressure.push_back((now_ms, points));
        let sum = self.pressure_sum(now_ms);
        let target = if sum >= self.cfg.lockdown_score {
            Posture::Lockdown
        } else if sum >= self.cfg.elevated_score {
            Posture::Elevated
        } else {
            Posture::Normal
        };
        if target >= Posture::Elevated {
            self.last_pressure_ms = now_ms;
        }
        if target <= self.auto_posture {
            return vec![];
        }
        self.auto_posture = target;
        let why = format!(
            "alert pressure {sum:.0} in the last {}s",
            self.cfg.posture_window_secs
        );
        if self.manual_posture.is_some() {
            return vec![ActionRecord::new(
                "posture",
                target.as_str().into(),
                Outcome::Skipped,
                format!("{why}; manual posture override in effect"),
            )];
        }
        let outcome = match self.apply_posture(&why) {
            Ok(()) if self.mode == Mode::Enforce && self.enforcer.can_block() => Outcome::Applied,
            Ok(()) => Outcome::Monitor,
            Err(_) => Outcome::Failed,
        };
        vec![ActionRecord::new("posture", target.as_str().into(), outcome, why)]
    }

    fn controls_for(&self, p: Posture) -> u32 {
        let list = match p {
            Posture::Normal => return 0,
            Posture::Elevated => &self.cfg.elevated_controls,
            Posture::Lockdown => &self.cfg.lockdown_controls,
        };
        list.iter().fold(0, |acc, c| acc | c.bit())
    }

    fn apply_posture(&mut self, why: &str) -> anyhow::Result<()> {
        let p = self.posture();
        if self.applied_posture == Some(p) {
            return Ok(());
        }
        self.enforcer.set_posture(self.controls_for(p))?;
        let from = self.applied_posture.unwrap_or(Posture::Normal);
        self.applied_posture = Some(p);
        if from != p {
            self.events.push(PolicyEvent::Posture {
                from,
                to: p,
                why: why.to_string(),
            });
        }
        Ok(())
    }

    /// Periodic housekeeping: expire policies, decay risk, relax posture.
    pub fn tick(&mut self, now_ms: u64) {
        let expired: Vec<u32> = self
            .policies
            .values()
            .filter(|p| p.expires_ms.is_some_and(|t| t <= now_ms))
            .map(|p| p.id)
            .collect();
        for id in expired {
            if let Err(e) = self.remove(id, "expired") {
                log::warn!("removing expired policy {id}: {e:#}");
            }
        }

        let half_life = self.cfg.score_half_life_secs.max(1) as f64 * 1000.0;
        self.risk.retain(|_, e| {
            let dt = now_ms.saturating_sub(e.updated_ms) as f64;
            e.score *= 0.5f64.powf(dt / half_life);
            e.updated_ms = now_ms;
            e.score >= 1.0 || e.quarantined
        });

        if let Some((_, Some(until))) = self.manual_posture {
            if until <= now_ms {
                self.manual_posture = None;
                let _ = self.apply_posture("manual posture expired");
            }
        }
        let cooldown = self.cfg.posture_cooldown_secs * 1000;
        if self.auto_posture > Posture::Normal
            && now_ms.saturating_sub(self.last_pressure_ms) >= cooldown
        {
            self.auto_posture = self.auto_posture.lower();
            self.last_pressure_ms = now_ms; // the next step down needs another quiet period
            let why = format!("no alert pressure for {}s", self.cfg.posture_cooldown_secs);
            if let Err(e) = self.apply_posture(&why) {
                log::warn!("relaxing posture: {e:#}");
            }
        }
    }

    /// A process exited: its quarantine is moot (the kernel already dropped
    /// the map entry) and its risk no longer matters.
    pub fn on_exit(&mut self, tgid: u32) {
        let ids: Vec<u32> = self
            .policies
            .values()
            .filter(|p| matches!(p.target, PolicyTarget::Process { tgid: t, .. } if t == tgid))
            .map(|p| p.id)
            .collect();
        // Descendants still inherit this policy. Keep it until TTL/release,
        // and prevent a reused parent PID from merging into the old family.
        self.exited_policy_parents.extend(ids);
        self.risk.remove(&tgid);
    }

    // ---- operator API (control socket) ----

    pub fn manual_quarantine(
        &mut self,
        tgid: u32,
        restrict: &[Restrict],
        ttl_secs: Option<u64>,
        procs: &ProcessTable,
        now_ms: u64,
    ) -> anyhow::Result<Policy> {
        if let Some(why) = self.guard(tgid, procs) {
            bail!("refusing to quarantine pid {tgid}: {why}");
        }
        let restrict = if restrict.is_empty() {
            self.cfg.default_restrict.clone()
        } else {
            restrict.to_vec()
        };
        let comm = procs.get(tgid).map(|p| p.comm.clone()).unwrap_or_default();
        let (id, _) = self.install(
            PolicyTarget::Process {
                tgid,
                comm,
                restrict,
            },
            ttl_secs,
            "manual",
            None,
            now_ms,
        )?;
        self.risk.entry(tgid).or_default().quarantined = true;
        Ok(self.policies[&id].clone())
    }

    pub fn manual_block_exec(
        &mut self,
        path: &Path,
        ttl_secs: Option<u64>,
        now_ms: u64,
    ) -> anyhow::Result<Policy> {
        let (dev, ino) =
            inode_of(path).with_context(|| format!("cannot stat {}", path.display()))?;
        let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let (id, _) = self.install(
            PolicyTarget::Executable {
                dev,
                ino,
                path: canonical.to_string_lossy().into_owned(),
            },
            ttl_secs,
            "manual",
            None,
            now_ms,
        )?;
        Ok(self.policies[&id].clone())
    }

    pub fn manual_block_dest(
        &mut self,
        addr: IpAddr,
        port: u16,
        ttl_secs: Option<u64>,
        now_ms: u64,
    ) -> anyhow::Result<Policy> {
        let addr = normalize_ip(addr);
        if is_local_ip(&addr) {
            bail!("refusing to block loopback/unspecified address {addr}");
        }
        let (id, _) = self.install(
            PolicyTarget::Destination { addr, port },
            ttl_secs,
            "manual",
            None,
            now_ms,
        )?;
        Ok(self.policies[&id].clone())
    }

    pub fn manual_kill(&mut self, tgid: u32, procs: &ProcessTable) -> anyhow::Result<()> {
        if let Some(why) = self.guard(tgid, procs) {
            bail!("refusing to kill pid {tgid}: {why}");
        }
        self.enforcer.kill(tgid)
    }

    pub fn release(&mut self, id: u32) -> anyhow::Result<Policy> {
        self.remove(id, "released by operator")
    }

    pub fn set_manual_posture(
        &mut self,
        posture: Option<Posture>,
        ttl_secs: Option<u64>,
        now_ms: u64,
    ) -> anyhow::Result<()> {
        self.manual_posture = posture.map(|p| (p, ttl_secs.map(|t| now_ms + t * 1000)));
        let why = match posture {
            Some(p) => format!("operator set posture {}", p.as_str()),
            None => "operator returned posture to automatic".to_string(),
        };
        self.apply_posture(&why)
    }

    pub fn set_mode(&mut self, mode: Mode) -> anyhow::Result<()> {
        self.enforcer.set_enforce(mode == Mode::Enforce)?;
        self.mode = mode;
        Ok(())
    }
}
