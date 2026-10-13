//! `edr run`: the agent daemon.
//!
//! Threads: ring-buffer collector → engine (this thread) ← control socket.
//! The engine thread owns all state, so nothing needs locking.

use anyhow::{bail, Context as _};
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::Arc;
use std::time::Duration;

use edr_core::config::Mode;
use edr_core::control::Request;
use edr_core::pipeline::format_alert;
use edr_core::rules::load_rules;
use edr_core::storage::Store;
use edr_core::util::now_ms;
use edr_core::{Config, Engine};

use crate::bpf::{self, BpfEnforcer, Collected, Kernel};
use crate::control;
use crate::raw::{Decoder, RawConfig};

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
}

pub struct RunOptions {
    pub config_path: PathBuf,
    pub monitor: bool,
    pub no_lsm: bool,
    pub record: Option<PathBuf>,
}

enum Msg {
    Kernel(Collected),
    Control(control::ControlMsg),
}

pub fn run(mut cfg: Config, opts: RunOptions) -> anyhow::Result<()> {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        bail!("the agent needs root (CAP_BPF + CAP_SYS_ADMIN) — try: sudo edr run");
    }
    if opts.monitor {
        cfg.agent.mode = Mode::Monitor;
    }
    std::fs::create_dir_all(&cfg.agent.data_dir)
        .with_context(|| format!("creating {}", cfg.agent.data_dir.display()))?;

    let rules = load_rules(cfg.agent.rules.as_deref())?;
    let store = Store::open(&cfg.db_path(), &cfg.storage)?;

    // ---- kernel side ----
    let mut kernel = Kernel::load(cfg.agent.ringbuf_mb, !opts.no_lsm)?;
    let handles = kernel.handles()?;
    // SAFETY: getpid has no preconditions.
    let agent_tgid = unsafe { libc::getpid() } as u32;
    let raw_cfg = RawConfig {
        agent_tgid,
        enforce: (cfg.agent.mode == Mode::Enforce) as u32,
        posture: 0,
        self_protect: cfg.agent.self_protect as u32,
    };
    // The config map must name the agent before anything attaches, or the
    // agent would trace (and potentially police) itself.
    let enforcer = BpfEnforcer::new(&handles, raw_cfg, kernel.can_block())?;
    let protect = if cfg.agent.self_protect {
        bpf::protected_files(&cfg, &opts.config_path)
    } else {
        Vec::new()
    };
    let dirs = bpf::populate_sensors(&handles, &cfg, &protect)?;
    kernel.attach()?;

    let sensor = kernel.mode.describe();
    let mut engine = Engine::new(
        cfg.clone(),
        rules,
        Box::new(enforcer),
        Some(store),
        agent_tgid,
        sensor,
        now_ms(),
    )?;
    let seeded = engine.bootstrap("/proc".as_ref(), "/etc/passwd".as_ref());

    log::info!(
        "edr agent pid {agent_tgid}: {} programs attached, sensor {sensor}, mode {}, {} rules, {seeded} processes seeded",
        kernel.attached(),
        cfg.agent.mode.as_str(),
        engine.status()["rules"],
    );
    if !kernel.can_block() {
        log::warn!(
            "BPF LSM is not active: the kernel can observe but not block. Kill responses still work. \
             Boot with lsm=...,bpf to enable blocking (see `edr check`)."
        );
    }
    for (name, err) in &kernel.attach_failures {
        log::warn!("sensor {name} unavailable: {err}");
    }

    // ---- threads ----
    let (tx, rx) = mpsc::channel::<Msg>();
    let stop = Arc::new(AtomicBool::new(false));

    let (ktx, krx) = mpsc::channel::<Collected>();
    let decoder = Decoder::new(dirs, cfg.sensors.untrusted_exec_dirs.clone());
    let collector = bpf::spawn_collector(
        libbpf_rs::MapHandle::try_from(&handles.events)?,
        decoder,
        ktx,
        stop.clone(),
    );
    {
        let tx = tx.clone();
        std::thread::spawn(move || {
            for c in krx {
                if tx.send(Msg::Kernel(c)).is_err() {
                    break;
                }
            }
        });
    }
    let (ctx, crx) = mpsc::channel::<control::ControlMsg>();
    control::serve(&cfg.agent.socket, ctx)?;
    {
        let tx = tx.clone();
        std::thread::spawn(move || {
            for c in crx {
                if tx.send(Msg::Control(c)).is_err() {
                    break;
                }
            }
        });
    }

    // SAFETY: installing a handler that only touches an atomic.
    unsafe {
        libc::signal(libc::SIGINT, on_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGTERM, on_signal as *const () as libc::sighandler_t);
    }

    let mut recorder = match &opts.record {
        Some(p) => Some(BufWriter::new(
            File::create(p).with_context(|| format!("creating {}", p.display()))?,
        )),
        None => None,
    };

    log::info!("control socket {} — try `sudo edr status`", cfg.agent.socket.display());
    let mut last_tick = 0u64;
    let result = loop {
        if STOP.load(Ordering::SeqCst) {
            log::info!("signal received, shutting down");
            break Ok(());
        }
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(Msg::Kernel(Collected::Event(ev))) => {
                if let Some(w) = &mut recorder {
                    serde_json::to_writer(&mut *w, &ev)?;
                    w.write_all(b"\n")?;
                }
                for alert in engine.handle(ev) {
                    log::warn!("{}", format_alert(&alert));
                }
            }
            Ok(Msg::Kernel(Collected::Died(e))) => break Err(anyhow::anyhow!(e)),
            Ok(Msg::Control((req, reply))) => {
                let shutdown = matches!(req, Request::Shutdown);
                if let Request::SetMode { mode } = &req {
                    log::warn!("operator switched mode to {}", mode.as_str());
                }
                let _ = reply.send(engine.control(req, now_ms()));
                if shutdown {
                    log::info!("shutdown requested over the control socket");
                    break Ok(());
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break Err(anyhow::anyhow!("event channel closed")),
        }
        let now = now_ms();
        if now.saturating_sub(last_tick) >= 250 {
            last_tick = now;
            engine.set_kernel_dropped(bpf::dropped_events(&handles));
            engine.tick(now);
        }
    };

    stop.store(true, Ordering::SeqCst);
    if let Some(mut w) = recorder {
        w.flush().ok();
    }
    engine.shutdown(now_ms());
    std::fs::remove_file(&cfg.agent.socket).ok();
    let _ = collector.join();
    drop(kernel); // detaches every program; all policies vanish with the maps
    result
}
