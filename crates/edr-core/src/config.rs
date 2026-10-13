//! Agent configuration (`/etc/edr/edr.toml`). Every field has a default, so
//! an empty file — or no file — is a valid configuration.

use anyhow::Context;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

use crate::policy::{PostureControl, Restrict};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub agent: AgentConfig,
    pub storage: StorageConfig,
    pub sensors: SensorConfig,
    pub policy: PolicyConfig,
}

impl Config {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading config {}", path.display()))?;
        Self::parse(&text).with_context(|| format!("parsing config {}", path.display()))
    }

    pub fn parse(text: &str) -> anyhow::Result<Self> {
        Ok(toml::from_str(text)?)
    }

    pub fn db_path(&self) -> PathBuf {
        self.agent.data_dir.join("edr.db")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// Policies are installed but the kernel only audits; no kills.
    Monitor,
    /// Policies block in the kernel and responses (kill) are carried out.
    #[default]
    Enforce,
}

impl Mode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Monitor => "monitor",
            Self::Enforce => "enforce",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AgentConfig {
    pub mode: Mode,
    pub data_dir: PathBuf,
    pub socket: PathBuf,
    /// Rule file; the built-in rule set is used when unset.
    pub rules: Option<PathBuf>,
    pub ringbuf_mb: u32,
    /// Block signals, ptrace and writes aimed at the agent and its files.
    pub self_protect: bool,
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            mode: Mode::Enforce,
            data_dir: PathBuf::from("/var/lib/edr"),
            socket: PathBuf::from("/run/edr.sock"),
            rules: None,
            ringbuf_mb: 16,
            self_protect: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StoreMode {
    /// Every event, including fork/exit.
    All,
    /// Security-relevant events (no fork/exit, no loopback connects).
    #[default]
    Security,
    /// Only alerts and the evidence attached to them.
    AlertsOnly,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StorageConfig {
    pub store_events: StoreMode,
    pub events_retention_days: u32,
    pub alerts_retention_days: u32,
    /// Also append alerts to `<data_dir>/alerts.jsonl` for log shippers.
    pub alerts_jsonl: bool,
    /// Events kept per process as evidence for alerts.
    pub evidence_per_process: usize,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            store_events: StoreMode::Security,
            events_retention_days: 7,
            alerts_retention_days: 90,
            alerts_jsonl: true,
            evidence_per_process: 32,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SensorConfig {
    /// Report every open of these files (credential stores).
    pub watch_read: Vec<String>,
    /// Report write-opens of these files.
    pub watch_write: Vec<String>,
    /// Report writes, creates and deletes of anything directly inside these.
    pub watch_dirs: Vec<String>,
    /// World-writable locations: exec from here is flagged, and blocked
    /// outright when the posture includes `untrusted_exec`.
    pub untrusted_exec_dirs: Vec<String>,
}

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

impl Default for SensorConfig {
    fn default() -> Self {
        Self {
            watch_read: strings(&["/etc/shadow", "/etc/gshadow", "/etc/shadow-", "/etc/gshadow-"]),
            watch_write: strings(&[
                "/etc/passwd",
                "/etc/shadow",
                "/etc/sudoers",
                "/etc/ld.so.preload",
                "/etc/rc.local",
                "/root/.bashrc",
                "/root/.profile",
                "/root/.ssh/authorized_keys",
                "/home/*/.bashrc",
                "/home/*/.profile",
                "/home/*/.zshrc",
                "/home/*/.ssh/authorized_keys",
            ]),
            watch_dirs: strings(&[
                "/etc",
                "/etc/cron.d",
                "/etc/cron.daily",
                "/etc/cron.hourly",
                "/etc/sudoers.d",
                "/etc/profile.d",
                "/etc/systemd/system",
                "/etc/systemd/system/multi-user.target.wants",
                "/var/spool/cron",
                "/var/log",
                "/root/.ssh",
                "/home/*/.ssh",
                "/home/*/.config/autostart",
                "/home/*/.config/systemd/user",
            ]),
            untrusted_exec_dirs: strings(&["/tmp", "/dev/shm", "/var/tmp", "/run/user"]),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PolicyConfig {
    /// TTL for automatically created policies without their own `ttl_secs`.
    pub default_ttl_secs: u64,
    /// Restrictions applied by `quarantine` when a rule doesn't specify any.
    pub default_restrict: Vec<Restrict>,

    /// Risk points per severity are accumulated per process and decay with
    /// this half-life.
    pub score_half_life_secs: u64,
    /// Risk score at which a process is quarantined even if no single rule asked for it.
    pub quarantine_score: f64,
    /// Risk score at which a process is killed and its binary blocked.
    pub kill_score: f64,

    /// System-wide alert pressure (sum of severity points in the window)
    /// that raises the posture.
    pub posture_window_secs: u64,
    pub elevated_score: f64,
    pub lockdown_score: f64,
    /// Quiet time before the posture steps back down one level.
    pub posture_cooldown_secs: u64,
    pub elevated_controls: Vec<PostureControl>,
    pub lockdown_controls: Vec<PostureControl>,

    /// Never killed or quarantined, whatever the rules say.
    pub protected_comms: Vec<String>,
    /// Executables under these prefixes are never put on the exec deny-list
    /// (blocking /usr/bin/bash would brick the box); the process is
    /// contained instead.
    pub system_exe_prefixes: Vec<String>,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            default_ttl_secs: 3600,
            default_restrict: vec![Restrict::Exec, Restrict::Net],
            score_half_life_secs: 600,
            quarantine_score: 60.0,
            kill_score: 150.0,
            posture_window_secs: 600,
            elevated_score: 100.0,
            lockdown_score: 250.0,
            posture_cooldown_secs: 900,
            elevated_controls: vec![PostureControl::UntrustedExec, PostureControl::Ptrace],
            lockdown_controls: vec![
                PostureControl::UntrustedExec,
                PostureControl::Ptrace,
                PostureControl::Modules,
                PostureControl::Bpf,
            ],
            protected_comms: strings(&[
                "systemd",
                "init",
                "sshd",
                "systemd-journal",
                "systemd-logind",
                "dbus-daemon",
                "dbus-broker",
            ]),
            system_exe_prefixes: strings(&[
                "/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/opt/", "/etc/", "/nix/",
            ]),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_config_is_valid() {
        let c = Config::parse("").unwrap();
        assert_eq!(c.agent.mode, Mode::Enforce);
        assert!(c.policy.kill_score > c.policy.quarantine_score);
    }

    #[test]
    fn shipped_config_parses() {
        let text = include_str!("../../../config/edr.toml");
        let c = Config::parse(text).unwrap();
        assert_eq!(c.agent.socket, PathBuf::from("/run/edr.sock"));
    }

    #[test]
    fn unknown_keys_are_rejected() {
        assert!(Config::parse("[agent]\nmodee = \"monitor\"").is_err());
    }
}
