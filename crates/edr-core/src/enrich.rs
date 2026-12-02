//! Context enrichment: a live process table built from a /proc snapshot and
//! kept current from fork/exec/exit events, so each event can be judged
//! with its executable, command line, user and ancestry attached.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;

use crate::event::{Event, EventData, Verdict};
use crate::util::{basename, is_local_ip};

/// Keep exited processes around this long so late events still enrich.
const EXIT_GRACE_MS: u64 = 30_000;
const MAX_ANCESTRY: usize = 8;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ProcessInfo {
    pub tgid: u32,
    pub ppid: u32,
    pub comm: String,
    pub exe: String,
    pub cmdline: Vec<String>,
    pub uid: u32,
    pub start_ms: u64,
    pub exe_dev: u32,
    pub exe_ino: u64,
    /// Made at least one non-loopback outbound connection.
    pub has_network: bool,
    pub last_dest: Option<(IpAddr, u16)>,
    #[serde(skip)]
    pub exited_ms: Option<u64>,
}

/// The context attached to every event before detection.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Context {
    pub exe: String,
    pub cmdline: String,
    pub user: String,
    pub parent_tgid: u32,
    pub parent_comm: String,
    pub parent_exe: String,
    /// Ancestors from the parent upwards, as `comm(tgid)`.
    pub ancestors: Vec<String>,
    #[serde(skip)]
    pub ancestor_comms: Vec<String>,
    #[serde(skip)]
    pub ancestor_exes: Vec<String>,
    pub process_has_network: bool,
    pub parent_has_network: bool,
}

#[derive(Debug, Clone)]
pub struct EnrichedEvent {
    pub event: Event,
    pub ctx: Context,
}

#[derive(Default)]
pub struct ProcessTable {
    procs: HashMap<u32, ProcessInfo>,
    users: HashMap<u32, String>,
}

impl ProcessTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.procs.values().filter(|p| p.exited_ms.is_none()).count()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn get(&self, tgid: u32) -> Option<&ProcessInfo> {
        self.procs.get(&tgid)
    }

    pub fn insert(&mut self, info: ProcessInfo) {
        self.procs.insert(info.tgid, info);
    }

    /// Load user names from an /etc/passwd-format file.
    pub fn load_users(&mut self, passwd: &Path) {
        if let Ok(text) = std::fs::read_to_string(passwd) {
            for line in text.lines() {
                let mut f = line.split(':');
                if let (Some(name), _, Some(uid)) = (f.next(), f.next(), f.next()) {
                    if let Ok(uid) = uid.parse() {
                        self.users.insert(uid, name.to_string());
                    }
                }
            }
        }
    }

    pub fn user_name(&self, uid: u32) -> String {
        self.users
            .get(&uid)
            .cloned()
            .unwrap_or_else(|| uid.to_string())
    }

    /// Snapshot every process under `proc_root` (normally `/proc`).
    pub fn scan_proc(&mut self, proc_root: &Path, now_ms: u64) -> usize {
        let Ok(rd) = std::fs::read_dir(proc_root) else {
            return 0;
        };
        let mut n = 0;
        for entry in rd.flatten() {
            let Some(tgid) = entry.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else {
                continue;
            };
            if let Some(info) = read_proc_entry(&entry.path(), tgid, now_ms) {
                self.procs.insert(tgid, info);
                n += 1;
            }
        }
        n
    }

    /// Apply an event's effect on process state. Call before [`Self::context`].
    pub fn observe(&mut self, ev: &Event) {
        // Processes we have never seen (started before the snapshot or
        // events lost to ring-buffer overflow) are created from the header.
        let entry = self.procs.entry(ev.tgid).or_insert_with(|| ProcessInfo {
            tgid: ev.tgid,
            ppid: ev.ppid,
            comm: ev.comm.clone(),
            uid: ev.uid,
            start_ms: ev.ts_ms,
            ..Default::default()
        });
        if ev.ppid != 0 {
            entry.ppid = ev.ppid;
        }

        match &ev.data {
            EventData::Exec {
                filename,
                args,
                dev,
                ino,
                ..
            } if ev.verdict != Verdict::Denied => {
                entry.exe = filename.clone();
                entry.cmdline = args.clone();
                entry.comm = ev.comm.clone();
                entry.uid = ev.uid;
                entry.exe_dev = *dev;
                entry.exe_ino = *ino;
            }
            EventData::Connect { daddr, dport, .. } if !is_local_ip(daddr) => {
                entry.has_network = true;
                entry.last_dest = Some((*daddr, *dport));
            }
            EventData::Fork { child_tgid } => {
                let mut child = entry.clone();
                child.tgid = *child_tgid;
                child.ppid = ev.tgid;
                child.start_ms = ev.ts_ms;
                child.exited_ms = None;
                self.procs.insert(*child_tgid, child);
            }
            EventData::Exit { .. } => {
                entry.exited_ms = Some(ev.ts_ms);
            }
            _ => {}
        }
    }

    pub fn ancestry(&self, tgid: u32) -> Vec<&ProcessInfo> {
        let mut out = Vec::new();
        let mut cur = self.procs.get(&tgid).map(|p| p.ppid);
        while let Some(ppid) = cur {
            if ppid == 0 || out.len() >= MAX_ANCESTRY {
                break;
            }
            match self.procs.get(&ppid) {
                Some(p) => {
                    out.push(p);
                    cur = (p.ppid != p.tgid).then_some(p.ppid);
                }
                None => break,
            }
        }
        out
    }

    pub fn context(&self, ev: &Event) -> Context {
        let proc = self.procs.get(&ev.tgid);
        let ancestry = self.ancestry(ev.tgid);
        let parent = ancestry.first().copied();
        Context {
            exe: proc.map(|p| p.exe.clone()).unwrap_or_default(),
            cmdline: proc.map(|p| p.cmdline.join(" ")).unwrap_or_default(),
            user: self.user_name(ev.uid),
            parent_tgid: ev.ppid,
            parent_comm: parent.map(|p| p.comm.clone()).unwrap_or_default(),
            parent_exe: parent.map(|p| p.exe.clone()).unwrap_or_default(),
            ancestors: ancestry
                .iter()
                .map(|p| format!("{}({})", p.comm, p.tgid))
                .collect(),
            ancestor_comms: ancestry.iter().map(|p| p.comm.clone()).collect(),
            ancestor_exes: ancestry.iter().map(|p| p.exe.clone()).collect(),
            process_has_network: proc.is_some_and(|p| p.has_network),
            parent_has_network: parent.is_some_and(|p| p.has_network),
        }
    }

    pub fn enrich(&mut self, ev: Event) -> EnrichedEvent {
        self.observe(&ev);
        let ctx = self.context(&ev);
        EnrichedEvent { event: ev, ctx }
    }

    /// Drop processes that exited more than the grace period ago.
    pub fn gc(&mut self, now_ms: u64) -> Vec<u32> {
        let dead: Vec<u32> = self
            .procs
            .iter()
            .filter(|(_, p)| p.exited_ms.is_some_and(|t| now_ms.saturating_sub(t) > EXIT_GRACE_MS))
            .map(|(k, _)| *k)
            .collect();
        for k in &dead {
            self.procs.remove(k);
        }
        dead
    }

    pub fn live(&self) -> impl Iterator<Item = &ProcessInfo> {
        self.procs.values().filter(|p| p.exited_ms.is_none())
    }
}

fn read_proc_entry(dir: &Path, tgid: u32, now_ms: u64) -> Option<ProcessInfo> {
    let status = std::fs::read_to_string(dir.join("status")).ok()?;
    let mut info = ProcessInfo {
        tgid,
        start_ms: now_ms,
        ..Default::default()
    };
    for line in status.lines() {
        if let Some(v) = line.strip_prefix("Name:") {
            info.comm = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("PPid:") {
            info.ppid = v.trim().parse().unwrap_or(0);
        } else if let Some(v) = line.strip_prefix("Uid:") {
            info.uid = v.split_whitespace().next()?.parse().unwrap_or(0);
        }
    }
    info.exe = std::fs::read_link(dir.join("exe"))
        .map(|p| p.to_string_lossy().trim_end_matches(" (deleted)").to_string())
        .unwrap_or_default();
    info.cmdline = std::fs::read(dir.join("cmdline"))
        .map(|b| split_nul(&b))
        .unwrap_or_default();
    if info.exe.is_empty() {
        // Kernel threads have no exe; keep the comm so rules can see them.
        info.exe = format!("[{}]", info.comm);
    }
    if let Ok((dev, ino)) = crate::util::inode_of(Path::new(&info.exe)) {
        info.exe_dev = dev;
        info.exe_ino = ino;
    }
    Some(info)
}

/// Split a NUL-separated argv buffer.
pub fn split_nul(buf: &[u8]) -> Vec<String> {
    buf.split(|b| *b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect()
}

/// Is `comm` (or the basename of `exe`) in `names`? Used by policy guards.
pub fn name_in(names: &[String], comm: &str, exe: &str) -> bool {
    names.iter().any(|n| n == comm || n == basename(exe))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{ExecFlags, Verdict};

    fn ev(tgid: u32, ppid: u32, comm: &str, data: EventData) -> Event {
        Event {
            ts_ms: 1000,
            pid: tgid,
            tgid,
            ppid,
            uid: 1000,
            gid: 1000,
            euid: 1000,
            comm: comm.into(),
            cgroup_id: 0,
            verdict: Verdict::Allowed,
            reason: None,
            data,
        }
    }

    #[test]
    fn fork_exec_builds_lineage() {
        let mut t = ProcessTable::new();
        t.observe(&ev(
            100,
            1,
            "python3",
            EventData::Connect {
                daddr: "10.0.2.2".parse().unwrap(),
                dport: 4444,
                proto: Default::default(),
            },
        ));
        t.observe(&ev(100, 1, "python3", EventData::Fork { child_tgid: 101 }));
        let exec = ev(
            101,
            100,
            "sh",
            EventData::Exec {
                filename: "/bin/sh".into(),
                args: vec!["sh".into(), "-i".into()],
                dev: 1,
                ino: 2,
                mtime: 0,
                flags: ExecFlags::default(),
            },
        );
        let en = t.enrich(exec);
        assert_eq!(en.ctx.exe, "/bin/sh");
        assert_eq!(en.ctx.parent_comm, "python3");
        assert!(en.ctx.parent_has_network);
        // The forked child inherited has_network, which is correct: it
        // shares the parent's sockets until exec.
        assert!(en.ctx.process_has_network);
        assert_eq!(en.ctx.cmdline, "sh -i");
    }

    #[test]
    fn exit_is_collected_after_grace() {
        let mut t = ProcessTable::new();
        t.observe(&ev(7, 1, "x", EventData::Exit { exit_code: 0 }));
        assert!(t.get(7).is_some());
        assert!(t.gc(1000 + EXIT_GRACE_MS / 2).is_empty());
        assert_eq!(t.gc(1000 + EXIT_GRACE_MS + 1), vec![7]);
    }

    #[test]
    fn nul_split() {
        assert_eq!(split_nul(b"ls\0-la\0/tmp\0"), vec!["ls", "-la", "/tmp"]);
    }
}
