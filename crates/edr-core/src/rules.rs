//! Declarative detection rules (TOML).
//!
//! ```toml
//! [[rule]]
//! id = "EDR-1001"
//! name = "Reverse shell"
//! severity = "critical"
//! events = ["exec"]
//! [rule.match]
//! exe = ["*/bash", "*/sh"]
//! exec_flags = ["stdin_socket", "stdout_socket"]
//! [rule.response]
//! actions = ["kill", "block_dest"]
//! ```
//!
//! Every condition that is present must hold; list-valued conditions match
//! if *any* entry matches. Globs use `*` and `?`.

use anyhow::{bail, Context as _};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::Path;

use crate::enrich::EnrichedEvent;
use crate::event::{DenyReason, EventData, EventKind, Verdict, O_APPEND, O_CREAT, O_TRUNC};
use crate::policy::Restrict;
use crate::util::{any_glob, Cidr};

pub const BUILTIN_RULES: &str = include_str!("../../../rules/default.toml");

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    /// Risk points this severity contributes to a process and to the
    /// system-wide posture pressure.
    pub fn points(&self) -> f64 {
        match self {
            Self::Info => 0.0,
            Self::Low => 10.0,
            Self::Medium => 25.0,
            Self::High => 50.0,
            Self::Critical => 100.0,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        [
            Self::Info,
            Self::Low,
            Self::Medium,
            Self::High,
            Self::Critical,
        ]
        .into_iter()
        .find(|v| v.as_str() == s)
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionKind {
    /// SIGKILL the offending process.
    Kill,
    /// SIGKILL its parent (e.g. the interpreter that spawned a reverse shell).
    KillParent,
    /// Restrict the process (and, in-kernel, its future children).
    Quarantine,
    QuarantineParent,
    /// Put the executable's inode on the kernel exec deny-list.
    BlockExec,
    /// Put the remote address on the kernel connect deny-list.
    BlockDest,
}

impl ActionKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Kill => "kill",
            Self::KillParent => "kill_parent",
            Self::Quarantine => "quarantine",
            Self::QuarantineParent => "quarantine_parent",
            Self::BlockExec => "block_exec",
            Self::BlockDest => "block_dest",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecFlag {
    StdinSocket,
    StdoutSocket,
    AnonExe,
    Setuid,
    UntrustedDir,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpenFlag {
    Trunc,
    Creat,
    Append,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Conditions {
    pub comm: Vec<String>,
    pub not_comm: Vec<String>,
    /// Process executable (for exec events: the new image).
    pub exe: Vec<String>,
    pub not_exe: Vec<String>,
    pub parent_comm: Vec<String>,
    pub not_parent_comm: Vec<String>,
    pub parent_exe: Vec<String>,
    pub not_parent_exe: Vec<String>,
    /// Any ancestor (parent, grandparent, ...) has one of these comms.
    pub ancestor_comm: Vec<String>,
    /// File path(s) the event touches.
    pub path: Vec<String>,
    pub not_path: Vec<String>,
    pub path_regex: Option<String>,
    /// Rename destination only.
    pub new_path_regex: Option<String>,
    /// Space-joined argv of the process.
    pub cmdline_regex: Option<String>,
    pub uid: Vec<u32>,
    pub not_uid: Vec<u32>,
    /// File events: true = modifying (write-open, unlink, rename).
    pub write: Option<bool>,
    pub open_flags: Vec<OpenFlag>,
    pub dport: Vec<u16>,
    pub daddr: Vec<String>,
    pub not_daddr: Vec<String>,
    pub exec_flags: Vec<ExecFlag>,
    /// Exec of a binary modified within this many seconds (dropper).
    pub exe_modified_within_secs: Option<u64>,
    pub process_has_network: Option<bool>,
    pub parent_has_network: Option<bool>,
    pub verdict: Vec<Verdict>,
    pub reason: Vec<DenyReason>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupBy {
    #[default]
    Process,
    Exe,
    User,
    Global,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Threshold {
    pub count: u32,
    pub window_secs: u64,
    #[serde(default)]
    pub group_by: GroupBy,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Response {
    pub actions: Vec<ActionKind>,
    /// Restrictions for quarantine actions (default from config).
    pub restrict: Vec<Restrict>,
    pub ttl_secs: Option<u64>,
}

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleSpec {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub severity: Severity,
    #[serde(default)]
    pub mitre: Option<String>,
    #[serde(default = "yes")]
    pub enabled: bool,
    pub events: Vec<EventKind>,
    #[serde(default, rename = "match")]
    pub conditions: Conditions,
    #[serde(default)]
    pub threshold: Option<Threshold>,
    #[serde(default)]
    pub response: Response,
}

#[derive(Debug, Deserialize)]
struct RuleFile {
    #[serde(default, rename = "rule")]
    rules: Vec<RuleSpec>,
}

/// A rule with its regexes and CIDRs compiled.
#[derive(Debug, Clone)]
pub struct Rule {
    pub spec: RuleSpec,
    path_re: Option<Regex>,
    new_path_re: Option<Regex>,
    cmdline_re: Option<Regex>,
    daddr: Vec<Cidr>,
    not_daddr: Vec<Cidr>,
}

impl Rule {
    pub fn compile(spec: RuleSpec) -> anyhow::Result<Self> {
        let re = |r: &Option<String>| -> anyhow::Result<Option<Regex>> {
            r.as_deref()
                .map(Regex::new)
                .transpose()
                .with_context(|| format!("rule {}: bad regex", spec.id))
        };
        let cidrs = |v: &[String]| -> anyhow::Result<Vec<Cidr>> {
            v.iter()
                .map(|s| Cidr::parse(s).with_context(|| format!("rule {}: bad CIDR {s:?}", spec.id)))
                .collect()
        };
        if spec.events.is_empty() {
            bail!("rule {}: `events` must not be empty", spec.id);
        }
        if let Some(t) = &spec.threshold {
            if t.count == 0 || t.window_secs == 0 {
                bail!("rule {}: threshold count and window must be > 0", spec.id);
            }
        }
        Ok(Self {
            path_re: re(&spec.conditions.path_regex)?,
            new_path_re: re(&spec.conditions.new_path_regex)?,
            cmdline_re: re(&spec.conditions.cmdline_regex)?,
            daddr: cidrs(&spec.conditions.daddr)?,
            not_daddr: cidrs(&spec.conditions.not_daddr)?,
            spec,
        })
    }

    pub fn id(&self) -> &str {
        &self.spec.id
    }

    /// Stateless match of a single event. Thresholds are applied by the detector.
    pub fn matches(&self, en: &EnrichedEvent) -> bool {
        let ev = &en.event;
        let ctx = &en.ctx;
        let c = &self.spec.conditions;

        if !self.spec.events.contains(&ev.kind()) {
            return false;
        }

        // Lists: empty = no constraint.
        let any = |pats: &[String], v: &str| pats.is_empty() || any_glob(pats, v);
        let none = |pats: &[String], v: &str| pats.is_empty() || !any_glob(pats, v);

        if !any(&c.comm, &ev.comm) || !none(&c.not_comm, &ev.comm) {
            return false;
        }
        if !any(&c.exe, &ctx.exe) || !none(&c.not_exe, &ctx.exe) {
            return false;
        }
        if !any(&c.parent_comm, &ctx.parent_comm) || !none(&c.not_parent_comm, &ctx.parent_comm) {
            return false;
        }
        if !any(&c.parent_exe, &ctx.parent_exe) || !none(&c.not_parent_exe, &ctx.parent_exe) {
            return false;
        }
        if !c.ancestor_comm.is_empty()
            && !ctx.ancestor_comms.iter().any(|a| any_glob(&c.ancestor_comm, a))
        {
            return false;
        }

        let paths = ev.paths();
        if !c.path.is_empty() && !paths.iter().any(|p| any_glob(&c.path, p)) {
            return false;
        }
        if !c.not_path.is_empty() && paths.iter().any(|p| any_glob(&c.not_path, p)) {
            return false;
        }
        if let Some(re) = &self.path_re {
            if !paths.iter().any(|p| re.is_match(p)) {
                return false;
            }
        }
        if let Some(re) = &self.new_path_re {
            match &ev.data {
                EventData::Rename { new_path, .. } if re.is_match(new_path) => {}
                _ => return false,
            }
        }
        if let Some(re) = &self.cmdline_re {
            if !re.is_match(&ctx.cmdline) {
                return false;
            }
        }

        if !c.uid.is_empty() && !c.uid.contains(&ev.uid) {
            return false;
        }
        if c.not_uid.contains(&ev.uid) {
            return false;
        }
        if let Some(w) = c.write {
            if ev.is_write() != w {
                return false;
            }
        }
        if !c.open_flags.is_empty() {
            let EventData::FileOpen { flags, .. } = &ev.data else {
                return false;
            };
            let hit = c.open_flags.iter().any(|f| match f {
                OpenFlag::Trunc => flags & O_TRUNC != 0,
                OpenFlag::Creat => flags & O_CREAT != 0,
                OpenFlag::Append => flags & O_APPEND != 0,
            });
            if !hit {
                return false;
            }
        }

        if !c.dport.is_empty() || !self.daddr.is_empty() || !self.not_daddr.is_empty() {
            let EventData::Connect { daddr, dport, .. } = &ev.data else {
                return false;
            };
            if !c.dport.is_empty() && !c.dport.contains(dport) {
                return false;
            }
            if !self.daddr.is_empty() && !self.daddr.iter().any(|n| n.contains(daddr)) {
                return false;
            }
            if self.not_daddr.iter().any(|n| n.contains(daddr)) {
                return false;
            }
        }

        if !c.exec_flags.is_empty() || c.exe_modified_within_secs.is_some() {
            let EventData::Exec { flags, mtime, .. } = &ev.data else {
                return false;
            };
            if !c.exec_flags.is_empty() {
                let hit = c.exec_flags.iter().any(|f| match f {
                    ExecFlag::StdinSocket => flags.stdin_socket,
                    ExecFlag::StdoutSocket => flags.stdout_socket,
                    ExecFlag::AnonExe => flags.anon_exe,
                    ExecFlag::Setuid => flags.setuid,
                    ExecFlag::UntrustedDir => flags.untrusted_dir,
                });
                if !hit {
                    return false;
                }
            }
            if let Some(within) = c.exe_modified_within_secs {
                let now_s = (ev.ts_ms / 1000) as i64;
                if *mtime <= 0 || now_s - *mtime > within as i64 {
                    return false;
                }
            }
        }

        if let Some(v) = c.process_has_network {
            if ctx.process_has_network != v {
                return false;
            }
        }
        if let Some(v) = c.parent_has_network {
            if ctx.parent_has_network != v {
                return false;
            }
        }
        if !c.verdict.is_empty() && !c.verdict.contains(&ev.verdict) {
            return false;
        }
        if !c.reason.is_empty() && !ev.reason.is_some_and(|r| c.reason.contains(&r)) {
            return false;
        }
        true
    }
}

pub fn parse_rules(text: &str) -> anyhow::Result<Vec<Rule>> {
    let file: RuleFile = toml::from_str(text)?;
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for spec in file.rules {
        if !seen.insert(spec.id.clone()) {
            bail!("duplicate rule id {}", spec.id);
        }
        if spec.enabled {
            out.push(Rule::compile(spec)?);
        }
    }
    Ok(out)
}

pub fn load_rules(path: Option<&Path>) -> anyhow::Result<Vec<Rule>> {
    match path {
        Some(p) => {
            let text = std::fs::read_to_string(p)
                .with_context(|| format!("reading rules {}", p.display()))?;
            parse_rules(&text).with_context(|| format!("parsing rules {}", p.display()))
        }
        None => parse_rules(BUILTIN_RULES).context("parsing built-in rules"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_rules_compile() {
        let rules = parse_rules(BUILTIN_RULES).unwrap();
        assert!(rules.len() >= 20, "expected the full default rule set");
    }

    #[test]
    fn rejects_unknown_condition() {
        let bad = r#"
[[rule]]
id = "X"
name = "x"
severity = "low"
events = ["exec"]
[rule.match]
exee = ["*/sh"]
"#;
        assert!(parse_rules(bad).is_err());
    }
}
