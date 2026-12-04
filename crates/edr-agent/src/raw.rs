//! `#[repr(C)]` mirrors of `src/bpf/edr.h` and decoding of ring-buffer
//! records into [`edr_core::Event`]s. Sizes are asserted here and with
//! `_Static_assert` in the header, so the two sides cannot drift silently.

use std::collections::HashMap;
use std::mem::size_of;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

use edr_core::enrich::split_nul;
use edr_core::event::{DenyReason, Event, EventData, ExecFlags, Proto, Verdict};
use edr_core::util::kernel_dev;

pub const EV_EXEC: u32 = 1;
pub const EV_FORK: u32 = 2;
pub const EV_EXIT: u32 = 3;
pub const EV_FILE_OPEN: u32 = 4;
pub const EV_UNLINK: u32 = 5;
pub const EV_RENAME: u32 = 6;
pub const EV_CONNECT: u32 = 7;
pub const EV_MODULE: u32 = 8;
pub const EV_PTRACE: u32 = 9;
pub const EV_PRIV: u32 = 10;
pub const EV_BPF: u32 = 11;
pub const EV_SIGNAL: u32 = 12;

pub const EXEC_F_STDIN_SOCK: u32 = 1 << 0;
pub const EXEC_F_STDOUT_SOCK: u32 = 1 << 1;
pub const EXEC_F_ANON_EXE: u32 = 1 << 2;
pub const EXEC_F_SETUID: u32 = 1 << 3;
pub const EXEC_F_UNTRUSTED: u32 = 1 << 4;

pub const WATCH_READ: u32 = 1 << 0;
pub const WATCH_WRITE: u32 = 1 << 1;

pub const PROTECT_WRITE: u32 = 1 << 0;
pub const PROTECT_DELETE: u32 = 1 << 1;

const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;
const FMODE_WRITE: u32 = 0x2;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct RawHeader {
    pub ts_ns: u64,
    pub type_: u32,
    pub pid: u32,
    pub tgid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub gid: u32,
    pub euid: u32,
    pub verdict: u8,
    pub reason: u8,
    pub _pad0: u16,
    pub cgroup_id: u64,
    pub comm: [u8; 16],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RawExec {
    ino: u64,
    mtime: i64,
    dev: u32,
    flags: u32,
    args_len: u32,
    _pad: u32,
    filename: [u8; 256],
    args: [u8; 256],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RawPair {
    a: u32,
    b: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RawFile {
    ino: u64,
    dir_ino: u64,
    new_dir_ino: u64,
    dev: u32,
    flags: u32,
    fmode: u32,
    watch: u32,
    path: [u8; 256],
    aux: [u8; 256],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RawConnect {
    family: u16,
    dport: u16,
    sock_type: u16,
    _pad: u16,
    daddr: [u8; 16],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RawModule {
    source: u32,
    _pad: u32,
    name: [u8; 256],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RawPtrace {
    target_tgid: u32,
    mode: u32,
    target_comm: [u8; 16],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RawPriv {
    old_uid: u32,
    old_euid: u32,
    new_uid: u32,
    new_euid: u32,
}

// ---- map keys / values ----

#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct RawConfig {
    pub agent_tgid: u32,
    pub enforce: u32,
    pub posture: u32,
    pub self_protect: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Restriction {
    pub flags: u32,
    pub policy_id: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct InodeKey {
    pub ino: u64,
    pub dev: u32,
    pub _pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NetKey {
    pub addr: [u8; 16],
    pub port: u16,
    pub family: u16,
    pub _pad: u32,
}

pub const HEADER_SIZE: usize = 64;
pub const EVENT_SIZE: usize = 616;

const _: () = {
    assert!(size_of::<RawHeader>() == HEADER_SIZE);
    assert!(size_of::<RawExec>() == 544);
    assert!(size_of::<RawFile>() == 552);
    assert!(HEADER_SIZE + size_of::<RawFile>() == EVENT_SIZE);
    assert!(size_of::<InodeKey>() == 16);
    assert!(size_of::<NetKey>() == 24);
    assert!(size_of::<RawConfig>() == 16);
    assert!(size_of::<Restriction>() == 8);
};

/// View a padding-free `#[repr(C)]` value as bytes for BPF map calls.
pub fn as_bytes<T: Copy>(v: &T) -> &[u8] {
    // SAFETY: only used with the plain-old-data types above, which have
    // explicit padding fields and no invalid bit patterns.
    unsafe { std::slice::from_raw_parts((v as *const T).cast::<u8>(), size_of::<T>()) }
}

fn read<T: Copy>(buf: &[u8], off: usize) -> Option<T> {
    if buf.len() < off + size_of::<T>() {
        return None;
    }
    // SAFETY: bounds checked above; read_unaligned copes with any alignment.
    Some(unsafe { std::ptr::read_unaligned(buf.as_ptr().add(off).cast::<T>()) })
}

fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}

impl InodeKey {
    pub fn new(dev: u32, ino: u64) -> Self {
        Self { ino, dev, _pad: 0 }
    }

    pub fn for_path(path: &Path) -> std::io::Result<Self> {
        use std::os::unix::fs::MetadataExt;
        let md = std::fs::metadata(path)?;
        Ok(Self::new(kernel_dev(md.dev()), md.ino()))
    }
}

impl NetKey {
    /// Keys for an address; IPv4 also gets its v4-mapped IPv6 form so that
    /// dual-stack sockets cannot sidestep a block.
    pub fn for_addr(addr: IpAddr, port: u16) -> Vec<Self> {
        let mut keys = Vec::new();
        match addr {
            IpAddr::V4(v4) => {
                let mut a = [0u8; 16];
                a[..4].copy_from_slice(&v4.octets());
                keys.push(Self { addr: a, port, family: AF_INET, _pad: 0 });
                keys.push(Self {
                    addr: v4.to_ipv6_mapped().octets(),
                    port,
                    family: AF_INET6,
                    _pad: 0,
                });
            }
            IpAddr::V6(v6) => {
                keys.push(Self { addr: v6.octets(), port, family: AF_INET6, _pad: 0 })
            }
        }
        keys
    }
}

/// Turns raw records into events: kernel boot-time stamps become wall-clock
/// time, relative exec paths are resolved, and directory inodes reported by
/// unlink/rename are mapped back to the watched directory paths.
pub struct Decoder {
    boot_to_wall_ms: i64,
    dirs: HashMap<(u32, u64), String>,
    untrusted: Vec<String>,
    proc_root: PathBuf,
    pub unknown: u64,
}

impl Decoder {
    pub fn new(dirs: HashMap<(u32, u64), String>, untrusted: Vec<String>) -> Self {
        Self {
            boot_to_wall_ms: boot_to_wall_offset_ms(),
            dirs,
            untrusted,
            proc_root: PathBuf::from("/proc"),
            unknown: 0,
        }
    }

    pub fn decode(&mut self, buf: &[u8]) -> Option<Event> {
        let h: RawHeader = read(buf, 0)?;
        let p = HEADER_SIZE;
        let ts_ms = (h.ts_ns / 1_000_000) as i64 + self.boot_to_wall_ms;

        let data = match h.type_ {
            EV_EXEC => self.exec(&h, read(buf, p)?),
            EV_FORK => EventData::Fork { child_tgid: read::<RawPair>(buf, p)?.a },
            EV_EXIT => EventData::Exit { exit_code: read::<RawPair>(buf, p)?.a as i32 },
            EV_FILE_OPEN => {
                let f: RawFile = read(buf, p)?;
                EventData::FileOpen {
                    path: cstr(&f.path),
                    flags: f.flags,
                    write: f.fmode & FMODE_WRITE != 0,
                    dev: f.dev,
                    ino: f.ino,
                }
            }
            EV_UNLINK => {
                let f: RawFile = read(buf, p)?;
                EventData::Unlink {
                    path: self.dir_path(f.dev, f.dir_ino, &cstr(&f.path), Some(&cstr(&f.aux))),
                    dev: f.dev,
                    ino: f.ino,
                }
            }
            EV_RENAME => {
                let f: RawFile = read(buf, p)?;
                EventData::Rename {
                    path: self.dir_path(f.dev, f.dir_ino, &cstr(&f.path), None),
                    new_path: self.dir_path(f.dev, f.new_dir_ino, &cstr(&f.aux), None),
                    dev: f.dev,
                    ino: f.ino,
                }
            }
            EV_CONNECT => {
                let c: RawConnect = read(buf, p)?;
                let daddr = match c.family {
                    AF_INET => IpAddr::V4(Ipv4Addr::new(c.daddr[0], c.daddr[1], c.daddr[2], c.daddr[3])),
                    AF_INET6 => IpAddr::V6(Ipv6Addr::from(c.daddr)),
                    _ => return None,
                };
                EventData::Connect {
                    daddr,
                    dport: c.dport,
                    proto: match c.sock_type {
                        1 => Proto::Tcp,
                        2 => Proto::Udp,
                        _ => Proto::Other,
                    },
                }
            }
            EV_MODULE => EventData::ModuleLoad { name: cstr(&read::<RawModule>(buf, p)?.name) },
            EV_PTRACE => {
                let t: RawPtrace = read(buf, p)?;
                EventData::Ptrace {
                    target_tgid: t.target_tgid,
                    target_comm: cstr(&t.target_comm),
                    mode: t.mode,
                }
            }
            EV_PRIV => {
                let r: RawPriv = read(buf, p)?;
                EventData::PrivChange {
                    old_uid: r.old_uid,
                    old_euid: r.old_euid,
                    new_uid: r.new_uid,
                    new_euid: r.new_euid,
                }
            }
            EV_BPF => EventData::BpfLoad { cmd: read::<RawPair>(buf, p)?.a },
            EV_SIGNAL => {
                let s: RawPair = read(buf, p)?;
                EventData::Signal { target_tgid: s.a, sig: s.b as i32 }
            }
            _ => {
                self.unknown += 1;
                return None;
            }
        };

        Some(Event {
            ts_ms: ts_ms.max(0) as u64,
            pid: h.pid,
            tgid: h.tgid,
            ppid: h.ppid,
            uid: h.uid,
            gid: h.gid,
            euid: h.euid,
            comm: cstr(&h.comm),
            cgroup_id: h.cgroup_id,
            verdict: match h.verdict {
                1 => Verdict::Denied,
                2 => Verdict::Audit,
                _ => Verdict::Allowed,
            },
            reason: DenyReason::from_raw(h.reason),
            data,
        })
    }

    fn exec(&self, h: &RawHeader, x: RawExec) -> EventData {
        let raw_name = cstr(&x.filename);
        let args_len = (x.args_len as usize).min(x.args.len());
        let args = split_nul(&x.args[..args_len]);

        let filename = self.resolve_exec_path(h.tgid, &raw_name);
        let mut flags = ExecFlags {
            stdin_socket: x.flags & EXEC_F_STDIN_SOCK != 0,
            stdout_socket: x.flags & EXEC_F_STDOUT_SOCK != 0,
            anon_exe: x.flags & EXEC_F_ANON_EXE != 0,
            setuid: x.flags & EXEC_F_SETUID != 0,
            untrusted_dir: x.flags & EXEC_F_UNTRUSTED != 0,
        };
        if self
            .untrusted
            .iter()
            .any(|d| filename.starts_with(&format!("{}/", d.trim_end_matches('/'))))
        {
            flags.untrusted_dir = true;
        }

        // The event's inode identifies the executed image. Restatting a name
        // later can observe a replacement or a different mount namespace and
        // must never grant protection or redirect a block to an unrelated file.
        EventData::Exec {
            filename,
            args,
            dev: x.dev,
            ino: x.ino,
            mtime: x.mtime,
            flags,
        }
    }

    /// execve() paths may be relative (`./payload`). Resolve against the
    /// process's cwd while it is still alive.
    fn resolve_exec_path(&self, tgid: u32, raw: &str) -> String {
        if raw.starts_with('/') || raw.is_empty() {
            return raw.to_string();
        }
        let proc_dir = self.proc_root.join(tgid.to_string());
        if let Ok(cwd) = std::fs::read_link(proc_dir.join("cwd")) {
            let joined = cwd.join(raw);
            return normalize(&joined);
        }
        if let Ok(exe) = std::fs::read_link(proc_dir.join("exe")) {
            return exe.to_string_lossy().into_owned();
        }
        raw.to_string()
    }

    fn dir_path(&self, dev: u32, dir_ino: u64, name: &str, parent: Option<&str>) -> String {
        if let Some(dir) = self.dirs.get(&(dev, dir_ino)) {
            return if dir == "/" { format!("/{name}") } else { format!("{dir}/{name}") };
        }
        match parent {
            Some("/") => format!("/{name}"),
            Some(p) if !p.is_empty() => format!(".../{p}/{name}"),
            _ => format!(".../{name}"),
        }
    }
}

/// Collapse `.` and `..` without touching the filesystem.
fn normalize(p: &Path) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for comp in p.to_str().unwrap_or_default().split('/') {
        match comp {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            c => parts.push(c),
        }
    }
    format!("/{}", parts.join("/"))
}

/// CLOCK_REALTIME - CLOCK_BOOTTIME in milliseconds.
fn boot_to_wall_offset_ms() -> i64 {
    fn now(clock: libc::clockid_t) -> i64 {
        let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        // SAFETY: valid pointer to a timespec.
        unsafe { libc::clock_gettime(clock, &mut ts) };
        ts.tv_sec * 1000 + ts.tv_nsec / 1_000_000
    }
    now(libc::CLOCK_REALTIME) - now(libc::CLOCK_BOOTTIME)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(type_: u32) -> RawHeader {
        let mut comm = [0u8; 16];
        comm[..2].copy_from_slice(b"nc");
        RawHeader {
            ts_ns: 5_000_000_000,
            type_,
            pid: 77,
            tgid: 77,
            ppid: 1,
            uid: 1000,
            gid: 1000,
            euid: 1000,
            verdict: 1,
            reason: 3,
            _pad0: 0,
            cgroup_id: 9,
            comm,
        }
    }

    fn record<T: Copy>(h: RawHeader, payload: T) -> Vec<u8> {
        let mut buf = vec![0u8; EVENT_SIZE];
        buf[..HEADER_SIZE].copy_from_slice(as_bytes(&h));
        let p = as_bytes(&payload);
        buf[HEADER_SIZE..HEADER_SIZE + p.len()].copy_from_slice(p);
        buf
    }

    #[test]
    fn decodes_denied_connect() {
        let mut d = Decoder::new(HashMap::new(), vec![]);
        let c = RawConnect { family: AF_INET, dport: 4444, sock_type: 1, _pad: 0, daddr: [10, 0, 2, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0] };
        let ev = d.decode(&record(header(EV_CONNECT), c)).unwrap();
        assert_eq!(ev.comm, "nc");
        assert_eq!(ev.verdict, Verdict::Denied);
        assert_eq!(ev.reason, Some(DenyReason::BlockedDest));
        assert_eq!(ev.summary(), "connect 10.0.2.2:4444/tcp [denied by blocked_dest]");
    }

    #[test]
    fn resolves_watched_dir_for_rename() {
        let mut dirs = HashMap::new();
        dirs.insert((5, 100), "/tmp".to_string());
        dirs.insert((5, 200), "/etc/cron.d".to_string());
        let mut d = Decoder::new(dirs, vec![]);
        let mut path = [0u8; 256];
        path[..4].copy_from_slice(b"evil");
        let mut aux = [0u8; 256];
        aux[..6].copy_from_slice(b"backup");
        let f = RawFile { ino: 1, dir_ino: 100, new_dir_ino: 200, dev: 5, flags: 0, fmode: 0, watch: 0, path, aux };
        let mut h = header(EV_RENAME);
        h.verdict = 0;
        h.reason = 0;
        match d.decode(&record(h, f)).unwrap().data {
            EventData::Rename { path, new_path, .. } => {
                assert_eq!(path, "/tmp/evil");
                assert_eq!(new_path, "/etc/cron.d/backup");
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn short_buffers_are_rejected() {
        let mut d = Decoder::new(HashMap::new(), vec![]);
        assert!(d.decode(&[0u8; 10]).is_none());
    }

    #[test]
    fn exec_identity_is_not_replaced_by_a_later_path_lookup() {
        let d = Decoder::new(HashMap::new(), vec![]);
        let mut h = header(EV_EXEC);
        h.verdict = 0;
        let mut filename = [0u8; 256];
        filename[..13].copy_from_slice(b"/usr/bin/true");
        let x = RawExec { ino: 123, mtime: 456, dev: 789, flags: 0,
            args_len: 0, _pad: 0, filename, args: [0; 256] };
        match d.exec(&h, x) {
            EventData::Exec { ino, dev, mtime, .. } => assert_eq!((dev, ino, mtime), (789, 123, 456)),
            _ => panic!("expected exec"),
        }
    }

    #[test]
    fn path_normalization() {
        assert_eq!(normalize(Path::new("/tmp/a/../b/./c")), "/tmp/b/c");
    }
}
