//! Loading, attaching and talking to the kernel programs.

use anyhow::{bail, Context as _};
use libbpf_rs::skel::{OpenSkel, Skel, SkelBuilder};
use libbpf_rs::{Link, MapCore, MapFlags, MapHandle, OpenObject, RingBufferBuilder};
use std::collections::HashMap;
use std::mem::MaybeUninit;
use std::net::IpAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::Arc;
use std::time::Duration;

use edr_core::policy::Enforcer;
use edr_core::util::expand_path_glob;
use edr_core::Event;

use crate::raw::{
    as_bytes, Decoder, InodeKey, NetKey, RawConfig, Restriction, PROTECT_DELETE, PROTECT_WRITE,
    WATCH_READ, WATCH_WRITE,
};

mod skel {
    #![allow(clippy::all, non_camel_case_types, non_snake_case, dead_code, unused_imports)]
    include!(concat!(env!("OUT_DIR"), "/edr.skel.rs"));
}
use skel::{EdrSkel, EdrSkelBuilder};

/// Which flavour of security-hook programs got loaded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookMode {
    /// BPF LSM: observe and block.
    Lsm,
    /// fentry on security_*(): observe only.
    Fentry,
    /// Only the exec/fork/exit tracepoints.
    TracepointsOnly,
}

impl HookMode {
    pub fn describe(&self) -> &'static str {
        match self {
            Self::Lsm => "bpf-lsm (observe + enforce)",
            Self::Fentry => "fentry (observe only: BPF LSM not active)",
            Self::TracepointsOnly => "tracepoints only (process events)",
        }
    }
}

pub fn bpf_lsm_active() -> bool {
    std::fs::read_to_string("/sys/kernel/security/lsm")
        .map(|s| s.trim().split(',').any(|m| m == "bpf"))
        .unwrap_or(false)
}

pub struct Kernel {
    skel: EdrSkel<'static>,
    links: Vec<Link>,
    pub mode: HookMode,
    pub attach_failures: Vec<(String, String)>,
}

pub struct Handles {
    pub events: MapHandle,
    pub config: MapHandle,
    pub restricted: MapHandle,
    pub restriction_policies: MapHandle,
    pub blocked_exes: MapHandle,
    pub blocked_dests: MapHandle,
    pub watched_inodes: MapHandle,
    pub watched_dirs: MapHandle,
    pub untrusted_dirs: MapHandle,
    pub protected_inodes: MapHandle,
    pub dropped: MapHandle,
}

fn bump_memlock_rlimit() {
    // Kernels before 5.11 charge BPF maps against RLIMIT_MEMLOCK.
    let rl = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    // SAFETY: valid rlimit struct.
    unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &rl) };
}

fn open_and_load(ringbuf_bytes: u32, mode: HookMode) -> anyhow::Result<EdrSkel<'static>> {
    // The skeleton borrows its backing storage; leaking it gives a 'static
    // skeleton that lives for the whole agent run (a few bytes per attempt).
    let storage: &'static mut MaybeUninit<OpenObject> = Box::leak(Box::new(MaybeUninit::uninit()));
    let mut open = EdrSkelBuilder::default()
        .open(storage)
        .context("opening BPF object")?;
    open.maps
        .events
        .set_max_entries(ringbuf_bytes)
        .context("sizing ring buffer")?;
    for mut prog in open.open_object_mut().progs_mut() {
        let name = prog.name().to_string_lossy().into_owned();
        if name.starts_with("lsm_") {
            prog.set_autoload(mode == HookMode::Lsm);
        } else if name.starts_with("fentry_") {
            prog.set_autoload(mode == HookMode::Fentry);
        }
    }
    open.load().context("loading BPF programs (verifier)")
}

impl Kernel {
    /// Load the best set of programs this kernel supports, falling back
    /// LSM → fentry → tracepoints only.
    pub fn load(ringbuf_mb: u32, allow_lsm: bool) -> anyhow::Result<Self> {
        bump_memlock_rlimit();
        let bytes = ringbuf_mb.clamp(1, 1024).next_power_of_two() * 1024 * 1024;

        let mut order = Vec::new();
        if allow_lsm && bpf_lsm_active() {
            order.push(HookMode::Lsm);
        }
        order.extend([HookMode::Fentry, HookMode::TracepointsOnly]);

        let mut last_err = None;
        for mode in order {
            match open_and_load(bytes, mode) {
                Ok(skel) => {
                    return Ok(Self {
                        skel,
                        links: Vec::new(),
                        mode,
                        attach_failures: Vec::new(),
                    })
                }
                Err(e) => {
                    log::warn!("{} programs failed to load: {e:#}", mode.describe());
                    last_err = Some(e);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("no program set could be loaded")))
    }

    pub fn handles(&self) -> anyhow::Result<Handles> {
        let m = &self.skel.maps;
        let h = |map: &libbpf_rs::MapMut<'_>| -> anyhow::Result<MapHandle> {
            MapHandle::try_from(map).context("duplicating map handle")
        };
        Ok(Handles {
            events: h(&m.events)?,
            config: h(&m.config)?,
            restricted: h(&m.restricted)?,
            restriction_policies: h(&m.restriction_policies)?,
            blocked_exes: h(&m.blocked_exes)?,
            blocked_dests: h(&m.blocked_dests)?,
            watched_inodes: h(&m.watched_inodes)?,
            watched_dirs: h(&m.watched_dirs)?,
            untrusted_dirs: h(&m.untrusted_dirs)?,
            protected_inodes: h(&m.protected_inodes)?,
            dropped: h(&m.dropped)?,
        })
    }

    /// Attach every loaded program. Tracepoints are mandatory; a security
    /// hook that fails to attach is reported and skipped.
    pub fn attach(&mut self) -> anyhow::Result<()> {
        for prog in self.skel.object().progs_mut() {
            if !prog.autoload() {
                continue;
            }
            let name = prog.name().to_string_lossy().into_owned();
            match prog.attach() {
                Ok(link) => self.links.push(link),
                Err(e) if name.starts_with("edr_") => {
                    bail!("attaching core tracepoint {name}: {e:#}");
                }
                Err(e) => {
                    log::warn!("could not attach {name}: {e:#}");
                    self.attach_failures.push((name, format!("{e:#}")));
                }
            }
        }
        Ok(())
    }

    pub fn attached(&self) -> usize {
        self.links.len()
    }

    /// Can the loaded programs block operations?
    pub fn can_block(&self) -> bool {
        self.mode == HookMode::Lsm
    }
}

fn put<K: Copy, V: Copy>(map: &MapHandle, k: &K, v: &V) -> anyhow::Result<()> {
    map.update(as_bytes(k), as_bytes(v), MapFlags::ANY)
        .with_context(|| format!("updating BPF map {}", map.name().to_string_lossy()))
}

/// Write the sensor configuration (watched files, untrusted dirs, protected
/// agent files) into the kernel. Returns the dir-inode → path table the
/// decoder needs to print full paths for unlink/rename.
pub fn populate_sensors(
    h: &Handles,
    cfg: &edr_core::Config,
    protect: &[(String, u32)],
) -> anyhow::Result<HashMap<(u32, u64), String>> {
    let mut watch: HashMap<(u32, u64), (u32, String)> = HashMap::new();
    for (list, bit) in [(&cfg.sensors.watch_read, WATCH_READ), (&cfg.sensors.watch_write, WATCH_WRITE)] {
        for pattern in list {
            for path in expand_path_glob(pattern) {
                if let Ok(k) = InodeKey::for_path(Path::new(&path)) {
                    watch.entry((k.dev, k.ino)).or_insert((0, path)).0 |= bit;
                }
            }
        }
    }
    for ((dev, ino), (bits, path)) in &watch {
        put(&h.watched_inodes, &InodeKey::new(*dev, *ino), bits)?;
        log::debug!("watching {path} ({bits:#x})");
    }

    let mut dirs = HashMap::new();
    for pattern in &cfg.sensors.watch_dirs {
        for path in expand_path_glob(pattern) {
            if let Ok(k) = InodeKey::for_path(Path::new(&path)) {
                put(&h.watched_dirs, &k, &1u32)?;
                dirs.insert((k.dev, k.ino), path);
            }
        }
    }
    let mut untrusted = 0;
    for pattern in &cfg.sensors.untrusted_exec_dirs {
        for path in expand_path_glob(pattern) {
            if let Ok(k) = InodeKey::for_path(Path::new(&path)) {
                put(&h.untrusted_dirs, &k, &1u32)?;
                dirs.insert((k.dev, k.ino), path);
                untrusted += 1;
            }
        }
    }
    for (path, flags) in protect {
        if let Ok(k) = InodeKey::for_path(Path::new(path)) {
            put(&h.protected_inodes, &k, flags)?;
        }
    }
    log::info!(
        "sensors: {} watched files, {} watched dirs, {untrusted} untrusted exec dirs, {} protected files",
        watch.len(),
        cfg.sensors.watch_dirs.len(),
        protect.len()
    );
    Ok(dirs)
}

/// Files the agent protects from tampering when `self_protect` is on.
pub fn protected_files(cfg: &edr_core::Config, config_path: &Path) -> Vec<(String, u32)> {
    let rw = PROTECT_WRITE | PROTECT_DELETE;
    let mut out = Vec::new();
    if let Ok(exe) = std::fs::read_link("/proc/self/exe") {
        out.push((exe.to_string_lossy().into_owned(), rw));
    }
    out.push((config_path.to_string_lossy().into_owned(), rw));
    if let Some(r) = &cfg.agent.rules {
        out.push((r.to_string_lossy().into_owned(), rw));
    }
    // The database is written through the agent itself (exempt), and the
    // CLI must still open it, so only deletion/replacement is denied.
    out.push((cfg.db_path().to_string_lossy().into_owned(), PROTECT_DELETE));
    out.push((
        cfg.agent.data_dir.join("alerts.jsonl").to_string_lossy().into_owned(),
        PROTECT_DELETE,
    ));
    out
}

/// Sum of the per-CPU "ring buffer full" counters.
pub fn dropped_events(h: &Handles) -> u64 {
    h.dropped
        .lookup_percpu(as_bytes(&0u32), MapFlags::ANY)
        .ok()
        .flatten()
        .map(|cpus| {
            cpus.iter()
                .filter_map(|v| v.get(..8).map(|b| u64::from_ne_bytes(b.try_into().unwrap())))
                .sum()
        })
        .unwrap_or(0)
}

/// Enforcement through BPF maps; kills via kill(2).
pub struct BpfEnforcer {
    config_map: MapHandle,
    restricted: MapHandle,
    restriction_policies: MapHandle,
    process_policies: HashMap<u32, u32>,
    blocked_exes: MapHandle,
    blocked_dests: MapHandle,
    cfg: RawConfig,
    can_block: bool,
}

impl BpfEnforcer {
    pub fn new(h: &Handles, cfg: RawConfig, can_block: bool) -> anyhow::Result<Self> {
        let e = Self {
            config_map: MapHandle::try_from(&h.config).context("cloning map handle")?,
            restricted: MapHandle::try_from(&h.restricted)?,
            restriction_policies: MapHandle::try_from(&h.restriction_policies)?,
            process_policies: HashMap::new(),
            blocked_exes: MapHandle::try_from(&h.blocked_exes)?,
            blocked_dests: MapHandle::try_from(&h.blocked_dests)?,
            cfg,
            can_block,
        };
        e.write_config()?;
        Ok(e)
    }

    fn write_config(&self) -> anyhow::Result<()> {
        put(&self.config_map, &0u32, &self.cfg)
    }
}

fn delete<K: Copy>(map: &MapHandle, k: &K) {
    // Missing keys are fine: the kernel drops a process's entry on exit.
    if let Err(e) = map.delete(as_bytes(k)) {
        log::debug!("delete from {}: {e}", map.name().to_string_lossy());
    }
}

impl Enforcer for BpfEnforcer {
    fn restrict_process(&mut self, tgid: u32, flags: u32, policy_id: u32) -> anyhow::Result<()> {
        put(&self.restriction_policies, &policy_id, &flags)?;
        if let Err(err) = put(&self.restricted, &tgid, &Restriction { flags, policy_id }) {
            if !self.process_policies.values().any(|id| *id == policy_id) {
                delete(&self.restriction_policies, &policy_id);
            }
            return Err(err);
        }
        self.process_policies.insert(tgid, policy_id);
        Ok(())
    }

    fn release_process(&mut self, tgid: u32) -> anyhow::Result<()> {
        let Some(&id) = self.process_policies.get(&tgid) else { return Ok(()); };
        self.release_process_policy(tgid, id, false)
    }

    fn release_process_policy(&mut self, tgid: u32, id: u32, _: bool) -> anyhow::Result<()> {
        // Revoke before scanning: forks racing the scan inherit an inactive ID.
        // Keep the ID locally until deletion succeeds, even if the parent exited.
        self.restriction_policies.delete(as_bytes(&id))?;
        if self.process_policies.get(&tgid) == Some(&id) {
            self.process_policies.remove(&tgid);
        }
        let keys: Vec<_> = self.restricted.keys().take(8192).collect();
        for key in keys {
            if let Some(value) = self.restricted.lookup(&key, MapFlags::ANY)? {
                if value.get(4..8) == Some(as_bytes(&id)) {
                    self.restricted.delete(&key).ok();
                }
            }
        }
        Ok(())
    }

    fn block_exec(&mut self, dev: u32, ino: u64, policy_id: u32) -> anyhow::Result<()> {
        put(&self.blocked_exes, &InodeKey::new(dev, ino), &policy_id)
    }

    fn unblock_exec(&mut self, dev: u32, ino: u64) -> anyhow::Result<()> {
        delete(&self.blocked_exes, &InodeKey::new(dev, ino));
        Ok(())
    }

    fn block_dest(&mut self, addr: IpAddr, port: u16, policy_id: u32) -> anyhow::Result<()> {
        for k in NetKey::for_addr(addr, port) {
            put(&self.blocked_dests, &k, &policy_id)?;
        }
        Ok(())
    }

    fn unblock_dest(&mut self, addr: IpAddr, port: u16) -> anyhow::Result<()> {
        for k in NetKey::for_addr(addr, port) {
            delete(&self.blocked_dests, &k);
        }
        Ok(())
    }

    fn set_posture(&mut self, controls: u32) -> anyhow::Result<()> {
        self.cfg.posture = controls;
        self.write_config()
    }

    fn set_enforce(&mut self, enforce: bool) -> anyhow::Result<()> {
        self.cfg.enforce = enforce as u32;
        self.write_config()
    }

    fn kill(&mut self, tgid: u32) -> anyhow::Result<()> {
        // SAFETY: plain syscall.
        if unsafe { libc::kill(tgid as libc::pid_t, libc::SIGKILL) } != 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ESRCH) {
                bail!("process already exited");
            }
            return Err(err).context("kill(SIGKILL)");
        }
        Ok(())
    }

    fn can_block(&self) -> bool {
        self.can_block
    }
}

pub enum Collected {
    Event(Event),
    Died(String),
}

/// Poll the ring buffer on its own thread and forward decoded events.
pub fn spawn_collector(
    events: MapHandle,
    mut decoder: Decoder,
    tx: Sender<Collected>,
    stop: Arc<AtomicBool>,
) -> std::thread::JoinHandle<()> {
    std::thread::Builder::new()
        .name("edr-ringbuf".into())
        .spawn(move || {
            let cb_tx = tx.clone();
            let mut builder = RingBufferBuilder::new();
            let added = builder.add(&events, move |data: &[u8]| {
                if let Some(ev) = decoder.decode(data) {
                    if cb_tx.send(Collected::Event(ev)).is_err() {
                        return -1; // engine is gone; stop polling
                    }
                }
                0
            });
            let built = match added {
                Ok(_) => builder.build(),
                Err(e) => Err(e),
            };
            let rb = match built {
                Ok(rb) => rb,
                Err(e) => {
                    let _ = tx.send(Collected::Died(format!("ring buffer setup: {e:#}")));
                    return;
                }
            };
            while !stop.load(Ordering::Relaxed) {
                if let Err(e) = rb.poll(Duration::from_millis(200)) {
                    if e.kind() == libbpf_rs::ErrorKind::Interrupted {
                        continue;
                    }
                    if !stop.load(Ordering::Relaxed) {
                        let _ = tx.send(Collected::Died(format!("ring buffer poll: {e:#}")));
                    }
                    return;
                }
            }
        })
        .expect("spawning ring buffer thread")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires root and kernel BPF support; loads programs without attaching them"]
    fn releasing_quarantine_releases_inherited_children() {
        let kernel = Kernel::load(1, false).unwrap();
        let handles = kernel.handles().unwrap();
        let mut enforcer = BpfEnforcer::new(&handles, RawConfig::default(), false).unwrap();
        enforcer.restrict_process(100, 3, 7).unwrap();
        // sched_process_fork copies this exact map value into the child.
        put(&handles.restricted, &101u32, &Restriction { flags: 3, policy_id: 7 }).unwrap();
        enforcer.restrict_process(102, 1, 8).unwrap();
        // The exit hook can remove the parent's entry before user space reacts.
        handles.restricted.delete(as_bytes(&100u32)).unwrap();
        enforcer.release_process(100).unwrap();
        assert!(handles.restricted.lookup(as_bytes(&101u32), MapFlags::ANY).unwrap().is_none(),
            "an inherited child must not remain quarantined after release");
        assert!(handles.restriction_policies.lookup(as_bytes(&7u32), MapFlags::ANY).unwrap().is_none());
        assert!(handles.restricted.lookup(as_bytes(&102u32), MapFlags::ANY).unwrap().is_some(),
            "a separately quarantined descendant keeps its own policy");
    }
}
