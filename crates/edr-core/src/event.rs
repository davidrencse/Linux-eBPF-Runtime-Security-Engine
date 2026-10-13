//! Normalized security events.
//!
//! The agent decodes raw ring-buffer records into [`Event`]; replay files are
//! JSON lines of the same type, so a recorded incident can be fed back
//! through the exact same pipeline.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    Exec,
    Fork,
    Exit,
    FileOpen,
    Unlink,
    Rename,
    Connect,
    ModuleLoad,
    Ptrace,
    PrivChange,
    BpfLoad,
    Signal,
}

impl EventKind {
    pub const ALL: [EventKind; 12] = [
        Self::Exec,
        Self::Fork,
        Self::Exit,
        Self::FileOpen,
        Self::Unlink,
        Self::Rename,
        Self::Connect,
        Self::ModuleLoad,
        Self::Ptrace,
        Self::PrivChange,
        Self::BpfLoad,
        Self::Signal,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Exec => "exec",
            Self::Fork => "fork",
            Self::Exit => "exit",
            Self::FileOpen => "file_open",
            Self::Unlink => "unlink",
            Self::Rename => "rename",
            Self::Connect => "connect",
            Self::ModuleLoad => "module_load",
            Self::Ptrace => "ptrace",
            Self::PrivChange => "priv_change",
            Self::BpfLoad => "bpf_load",
            Self::Signal => "signal",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.as_str() == s)
    }
}

impl fmt::Display for EventKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What the kernel did with the operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    #[default]
    Allowed,
    /// Blocked with -EPERM by a BPF LSM program.
    Denied,
    /// Matched a policy but was allowed (monitor mode or no BPF LSM).
    Audit,
}

impl Verdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::Denied => "denied",
            Self::Audit => "audit",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DenyReason {
    Restricted,
    BlockedExe,
    BlockedDest,
    UntrustedExec,
    ModuleLock,
    PtraceLock,
    SelfProtect,
    BpfLock,
}

impl DenyReason {
    pub fn from_raw(r: u8) -> Option<Self> {
        Some(match r {
            1 => Self::Restricted,
            2 => Self::BlockedExe,
            3 => Self::BlockedDest,
            4 => Self::UntrustedExec,
            5 => Self::ModuleLock,
            6 => Self::PtraceLock,
            7 => Self::SelfProtect,
            8 => Self::BpfLock,
            _ => return None,
        })
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Restricted => "restricted",
            Self::BlockedExe => "blocked_exe",
            Self::BlockedDest => "blocked_dest",
            Self::UntrustedExec => "untrusted_exec",
            Self::ModuleLock => "module_lock",
            Self::PtraceLock => "ptrace_lock",
            Self::SelfProtect => "self_protect",
            Self::BpfLock => "bpf_lock",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ExecFlags {
    pub stdin_socket: bool,
    pub stdout_socket: bool,
    /// Executable has no links: memfd_create / O_TMPFILE / fexecve of a deleted file.
    pub anon_exe: bool,
    pub setuid: bool,
    /// Executable lives under one of the configured untrusted directories.
    pub untrusted_dir: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Proto {
    #[default]
    Tcp,
    Udp,
    Other,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Event {
    /// Wall-clock time, milliseconds since the Unix epoch.
    pub ts_ms: u64,
    #[serde(default)]
    pub pid: u32,
    pub tgid: u32,
    #[serde(default)]
    pub ppid: u32,
    #[serde(default)]
    pub uid: u32,
    #[serde(default)]
    pub gid: u32,
    #[serde(default)]
    pub euid: u32,
    #[serde(default)]
    pub comm: String,
    #[serde(default)]
    pub cgroup_id: u64,
    #[serde(default)]
    pub verdict: Verdict,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<DenyReason>,
    #[serde(flatten)]
    pub data: EventData,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EventData {
    Exec {
        filename: String,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default)]
        dev: u32,
        #[serde(default)]
        ino: u64,
        /// Executable mtime, seconds since the epoch (0 = unknown).
        #[serde(default)]
        mtime: i64,
        #[serde(default)]
        flags: ExecFlags,
    },
    Fork {
        child_tgid: u32,
    },
    Exit {
        #[serde(default)]
        exit_code: i32,
    },
    FileOpen {
        path: String,
        #[serde(default)]
        flags: u32,
        #[serde(default)]
        write: bool,
        #[serde(default)]
        dev: u32,
        #[serde(default)]
        ino: u64,
    },
    Unlink {
        path: String,
        #[serde(default)]
        dev: u32,
        #[serde(default)]
        ino: u64,
    },
    Rename {
        path: String,
        new_path: String,
        #[serde(default)]
        dev: u32,
        #[serde(default)]
        ino: u64,
    },
    Connect {
        daddr: IpAddr,
        dport: u16,
        #[serde(default)]
        proto: Proto,
    },
    ModuleLoad {
        #[serde(default)]
        name: String,
    },
    Ptrace {
        target_tgid: u32,
        #[serde(default)]
        target_comm: String,
        #[serde(default)]
        mode: u32,
    },
    PrivChange {
        old_uid: u32,
        old_euid: u32,
        new_uid: u32,
        new_euid: u32,
    },
    BpfLoad {
        #[serde(default)]
        cmd: u32,
    },
    Signal {
        target_tgid: u32,
        sig: i32,
    },
}

/// open(2) flag bits used by rules.
pub const O_ACCMODE: u32 = 0o3;
pub const O_CREAT: u32 = 0o100;
pub const O_TRUNC: u32 = 0o1000;
pub const O_APPEND: u32 = 0o2000;

impl Event {
    pub fn kind(&self) -> EventKind {
        match &self.data {
            EventData::Exec { .. } => EventKind::Exec,
            EventData::Fork { .. } => EventKind::Fork,
            EventData::Exit { .. } => EventKind::Exit,
            EventData::FileOpen { .. } => EventKind::FileOpen,
            EventData::Unlink { .. } => EventKind::Unlink,
            EventData::Rename { .. } => EventKind::Rename,
            EventData::Connect { .. } => EventKind::Connect,
            EventData::ModuleLoad { .. } => EventKind::ModuleLoad,
            EventData::Ptrace { .. } => EventKind::Ptrace,
            EventData::PrivChange { .. } => EventKind::PrivChange,
            EventData::BpfLoad { .. } => EventKind::BpfLoad,
            EventData::Signal { .. } => EventKind::Signal,
        }
    }

    /// Paths this event touches (exec target, opened/unlinked file, both
    /// sides of a rename, module name).
    pub fn paths(&self) -> Vec<&str> {
        match &self.data {
            EventData::Exec { filename, .. } => vec![filename],
            EventData::FileOpen { path, .. } | EventData::Unlink { path, .. } => vec![path],
            EventData::Rename { path, new_path, .. } => vec![path, new_path],
            EventData::ModuleLoad { name } => vec![name],
            _ => vec![],
        }
    }

    /// Does this event modify a file? Unlink and rename always do.
    pub fn is_write(&self) -> bool {
        match &self.data {
            EventData::FileOpen { write, .. } => *write,
            EventData::Unlink { .. } | EventData::Rename { .. } => true,
            _ => false,
        }
    }

    pub fn is_blocked(&self) -> bool {
        self.verdict == Verdict::Denied
    }

    /// One-line human description, e.g. `connect 10.0.2.2:4444/tcp`.
    pub fn summary(&self) -> String {
        let mut s = match &self.data {
            EventData::Exec {
                filename, args, ..
            } => {
                let shown: Vec<&str> = args.iter().skip(1).map(String::as_str).collect();
                if shown.is_empty() {
                    format!("exec {filename}")
                } else {
                    format!("exec {filename} {}", shown.join(" "))
                }
            }
            EventData::Fork { child_tgid } => format!("fork -> {child_tgid}"),
            EventData::Exit { exit_code } => format!("exit status={exit_code:#x}"),
            EventData::FileOpen {
                path, write, flags, ..
            } => {
                let mut mode = String::from(if *write { "w" } else { "r" });
                if flags & O_TRUNC != 0 {
                    mode.push_str(",trunc");
                }
                if flags & O_CREAT != 0 {
                    mode.push_str(",creat");
                }
                format!("open({mode}) {path}")
            }
            EventData::Unlink { path, .. } => format!("unlink {path}"),
            EventData::Rename { path, new_path, .. } => format!("rename {path} -> {new_path}"),
            EventData::Connect {
                daddr,
                dport,
                proto,
            } => {
                let proto = match proto {
                    Proto::Tcp => "tcp",
                    Proto::Udp => "udp",
                    Proto::Other => "other",
                };
                match daddr {
                    IpAddr::V6(_) => format!("connect [{daddr}]:{dport}/{proto}"),
                    IpAddr::V4(_) => format!("connect {daddr}:{dport}/{proto}"),
                }
            }
            EventData::ModuleLoad { name } => {
                if name.is_empty() {
                    "module load (init_module blob)".into()
                } else {
                    format!("module load {name}")
                }
            }
            EventData::Ptrace {
                target_tgid,
                target_comm,
                ..
            } => format!("ptrace attach -> {target_comm}({target_tgid})"),
            EventData::PrivChange {
                old_uid,
                new_uid,
                new_euid,
                ..
            } => format!("setuid uid {old_uid} -> uid {new_uid}/euid {new_euid}"),
            EventData::BpfLoad { .. } => "bpf(BPF_PROG_LOAD)".into(),
            EventData::Signal { target_tgid, sig } => format!("signal {sig} -> {target_tgid}"),
        };
        if self.verdict != Verdict::Allowed {
            let reason = self.reason.map(|r| r.as_str()).unwrap_or("policy");
            s.push_str(&format!(" [{} by {}]", self.verdict.as_str(), reason));
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_round_trip_is_flat() {
        let line = r#"{"ts_ms":1,"tgid":42,"comm":"nc","kind":"connect","daddr":"10.0.2.2","dport":4444}"#;
        let ev: Event = serde_json::from_str(line).unwrap();
        assert_eq!(ev.kind(), EventKind::Connect);
        assert_eq!(ev.summary(), "connect 10.0.2.2:4444/tcp");
        let back = serde_json::to_string(&ev).unwrap();
        let again: Event = serde_json::from_str(&back).unwrap();
        assert_eq!(ev, again);
    }

    #[test]
    fn denied_summary_mentions_reason() {
        let ev = Event {
            ts_ms: 0,
            pid: 1,
            tgid: 1,
            ppid: 0,
            uid: 0,
            gid: 0,
            euid: 0,
            comm: "x".into(),
            cgroup_id: 0,
            verdict: Verdict::Denied,
            reason: Some(DenyReason::BlockedExe),
            data: EventData::Exec {
                filename: "/tmp/x".into(),
                args: vec![],
                dev: 0,
                ino: 0,
                mtime: 0,
                flags: ExecFlags::default(),
            },
        };
        assert_eq!(ev.summary(), "exec /tmp/x [denied by blocked_exe]");
    }
}
