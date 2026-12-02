//! `edr` — Linux eBPF runtime security engine: agent daemon and management CLI.

use anyhow::{bail, Context as _};
use clap::{Parser, Subcommand};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use edr_core::config::Mode;
use edr_core::control::{Request, Response};
use edr_core::event::EventKind;
use edr_core::pipeline::format_alert;
use edr_core::policy::{Policy, Posture, Restrict};
use edr_core::rules::{load_rules, Severity};
use edr_core::scenario::{self, Scenario};
use edr_core::storage::{AlertQuery, EventQuery, Store};
use edr_core::util::format_ts;
use edr_core::Config;

#[cfg(feature = "bpf")]
mod bpf;
mod check;
// The server half of `control` and the raw decoder are only used by the daemon.
#[cfg_attr(not(feature = "bpf"), allow(dead_code))]
mod control;
#[cfg(feature = "bpf")]
mod daemon;
#[cfg_attr(not(feature = "bpf"), allow(dead_code))]
mod raw;
mod show;

const DEFAULT_CONFIG: &str = "/etc/edr/edr.toml";

#[derive(Parser)]
#[command(name = "edr", version, about = "Linux eBPF runtime security engine (EDR)")]
struct Cli {
    /// Agent configuration file (defaults are used if it does not exist).
    #[arg(short, long, global = true, default_value = DEFAULT_CONFIG)]
    config: PathBuf,
    /// Control socket (overrides the config).
    #[arg(long, global = true)]
    socket: Option<PathBuf>,
    /// Evidence database (overrides the config).
    #[arg(long, global = true)]
    db: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the agent: load eBPF sensors, detect, respond, record (root).
    Run {
        /// Install policies but only audit in the kernel; never kill.
        #[arg(long)]
        monitor: bool,
        /// Use observe-only fentry hooks even if BPF LSM is available.
        #[arg(long)]
        no_lsm: bool,
        /// Also write every event to this JSONL file (replayable).
        #[arg(long)]
        record: Option<PathBuf>,
    },
    /// Check whether this kernel can run the agent.
    Check,
    /// Live agent status: mode, posture, counters, riskiest processes.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// List recent alerts from the evidence store.
    Alerts {
        #[arg(short = 'n', long, default_value_t = 25)]
        limit: usize,
        /// Minimum severity: info, low, medium, high, critical.
        #[arg(short, long)]
        severity: Option<String>,
        #[arg(long)]
        rule: Option<String>,
        #[arg(long)]
        pid: Option<u32>,
        #[arg(long)]
        json: bool,
    },
    /// Show one alert with its response, context and evidence trail.
    Alert {
        id: String,
        #[arg(long)]
        json: bool,
    },
    /// List stored events.
    Events {
        #[arg(short = 'n', long, default_value_t = 50)]
        limit: usize,
        /// exec, connect, file_open, unlink, rename, ptrace, module_load, ...
        #[arg(short, long)]
        kind: Option<String>,
        #[arg(long)]
        pid: Option<u32>,
        /// Only events the kernel blocked or audited.
        #[arg(long)]
        blocked: bool,
        #[arg(long)]
        json: bool,
    },
    /// Inspect and change dynamic policies.
    Policy {
        #[command(subcommand)]
        cmd: PolicyCmd,
    },
    /// SIGKILL a process through the agent.
    Kill { pid: u32 },
    /// Show or set the system posture (normal, elevated, lockdown, auto).
    Posture {
        level: Option<String>,
        /// Revert to automatic after this many seconds.
        #[arg(long)]
        ttl: Option<u64>,
    },
    /// Switch between enforce and monitor mode at runtime.
    Mode { mode: String },
    /// Processes ranked by accumulated risk score.
    Risk {
        #[arg(short = 'n', long, default_value_t = 20)]
        limit: usize,
    },
    /// Agent/operator audit log (starts, posture changes, manual actions).
    Audit {
        #[arg(short = 'n', long, default_value_t = 30)]
        limit: usize,
    },
    /// List (and validate) detection rules.
    Rules {
        /// Rule file to validate instead of the configured one.
        #[arg(long)]
        file: Option<PathBuf>,
    },
    /// Run a recorded JSONL event stream through the engine (no root needed).
    Replay {
        file: PathBuf,
        /// Rule file (default: configured/built-in rules).
        #[arg(long)]
        rules: Option<PathBuf>,
        /// Print alerts as JSON lines.
        #[arg(long)]
        json: bool,
        /// Fail if the file's `# expect:` directives are not met.
        #[arg(long)]
        check: bool,
        /// Simulate monitor mode.
        #[arg(long)]
        monitor: bool,
    },
    /// Stop the agent (the only way when self-protection blocks signals).
    Shutdown,
}

#[derive(Subcommand)]
enum PolicyCmd {
    /// Active policies (or the full history with --all).
    List {
        #[arg(long)]
        all: bool,
        #[arg(long)]
        json: bool,
    },
    /// Restrict a running process (and its future children).
    Quarantine {
        pid: u32,
        /// Comma-separated: exec,net,write (default from config).
        #[arg(long, value_delimiter = ',')]
        restrict: Vec<String>,
        #[arg(long)]
        ttl: Option<u64>,
    },
    /// Deny execution of a file (by inode — renames/copies of the path don't help).
    BlockExec {
        path: PathBuf,
        #[arg(long)]
        ttl: Option<u64>,
    },
    /// Deny outbound connections to an address.
    BlockIp {
        addr: IpAddr,
        /// Only this port (default: all ports).
        #[arg(long, default_value_t = 0)]
        port: u16,
        #[arg(long)]
        ttl: Option<u64>,
    },
    /// Remove a policy by id.
    Release { id: u32 },
}

fn load_config(path: &Path) -> anyhow::Result<Config> {
    if path.exists() {
        Config::load(path)
    } else {
        if path != Path::new(DEFAULT_CONFIG) {
            bail!("config file {} not found", path.display());
        }
        Ok(Config::default())
    }
}

fn main() {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info"))
        .format_target(false)
        .init();
    if let Err(e) = real_main() {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

fn real_main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let mut cfg = load_config(&cli.config)?;
    if let Some(s) = &cli.socket {
        cfg.agent.socket = s.clone();
    }
    let db = cli.db.clone().unwrap_or_else(|| cfg.db_path());
    if let Some(d) = &cli.db {
        if let Some(dir) = d.parent() {
            cfg.agent.data_dir = dir.to_path_buf();
        }
    }
    let socket = cfg.agent.socket.clone();

    match cli.cmd {
        Cmd::Run {
            monitor,
            no_lsm,
            record,
        } => run_agent(cfg, cli.config, monitor, no_lsm, record),
        Cmd::Check => {
            if !check::run() {
                std::process::exit(2);
            }
            Ok(())
        }
        Cmd::Status { json } => {
            let r = request(&socket, Request::Status)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&r.data)?);
            } else {
                show::status(&r.data);
            }
            Ok(())
        }
        Cmd::Alerts {
            limit,
            severity,
            rule,
            pid,
            json,
        } => {
            let min_severity = match severity {
                Some(s) => Some(Severity::parse(&s).with_context(|| format!("unknown severity {s:?}"))?),
                None => None,
            };
            let store = Store::open_readonly(&db)?;
            let alerts = store.query_alerts(&AlertQuery {
                limit,
                min_severity,
                rule,
                tgid: pid,
                since_ms: None,
            })?;
            if json {
                for a in &alerts {
                    println!("{}", serde_json::to_string(a)?);
                }
            } else {
                show::alerts_table(&alerts);
            }
            Ok(())
        }
        Cmd::Alert { id, json } => {
            let store = Store::open_readonly(&db)?;
            let a = store.get_alert(&id)?.with_context(|| format!("no alert {id}"))?;
            if json {
                println!("{}", serde_json::to_string_pretty(&a)?);
            } else {
                show::alert_detail(&a);
            }
            Ok(())
        }
        Cmd::Events {
            limit,
            kind,
            pid,
            blocked,
            json,
        } => {
            let kind = match kind {
                Some(k) => Some(EventKind::parse(&k).with_context(|| format!("unknown event kind {k:?}"))?),
                None => None,
            };
            let store = Store::open_readonly(&db)?;
            let events = store.query_events(&EventQuery {
                limit,
                kind,
                tgid: pid,
                since_ms: None,
                blocked_only: blocked,
            })?;
            if json {
                for e in &events {
                    println!("{}", serde_json::to_string(&e.event)?);
                }
            } else {
                show::events_table(&events);
            }
            Ok(())
        }
        Cmd::Policy { cmd } => policy_cmd(&socket, &db, cmd),
        Cmd::Kill { pid } => {
            request(&socket, Request::Kill { tgid: pid })?;
            println!("killed {pid}");
            Ok(())
        }
        Cmd::Posture { level, ttl } => {
            let req = match level.as_deref() {
                None => {
                    let r = request(&socket, Request::Status)?;
                    println!(
                        "{}{}",
                        r.data["posture"].as_str().unwrap_or("?"),
                        if r.data["posture_manual"].as_bool() == Some(true) { " (manual)" } else { " (automatic)" }
                    );
                    return Ok(());
                }
                Some("auto") => Request::SetPosture { posture: None, ttl_secs: None },
                Some(l) => Request::SetPosture {
                    posture: Some(Posture::parse(l).with_context(|| format!("unknown posture {l:?}"))?),
                    ttl_secs: ttl,
                },
            };
            let r = request(&socket, req)?;
            println!("posture is now {}", r.data["posture"].as_str().unwrap_or("?"));
            Ok(())
        }
        Cmd::Mode { mode } => {
            let mode = match mode.as_str() {
                "monitor" => Mode::Monitor,
                "enforce" => Mode::Enforce,
                other => bail!("unknown mode {other:?} (monitor | enforce)"),
            };
            request(&socket, Request::SetMode { mode })?;
            println!("mode is now {}", mode.as_str());
            Ok(())
        }
        Cmd::Risk { limit } => {
            let r = request(&socket, Request::Risk { limit })?;
            let rows = r.data.as_array().cloned().unwrap_or_default();
            if rows.is_empty() {
                println!("No process currently carries risk.");
            }
            for t in rows {
                println!(
                    "{:>7.1}  {}({})  {}{}{}",
                    t["score"].as_f64().unwrap_or(0.0),
                    t["comm"].as_str().unwrap_or("?"),
                    t["tgid"],
                    t["exe"].as_str().unwrap_or(""),
                    if t["quarantined"].as_bool() == Some(true) { "  [quarantined]" } else { "" },
                    if t["killed"].as_bool() == Some(true) { "  [killed]" } else { "" },
                );
            }
            Ok(())
        }
        Cmd::Audit { limit } => {
            let store = Store::open_readonly(&db)?;
            for (ts, kind, detail) in store.audit_log(limit)?.into_iter().rev() {
                println!("{}  {:<12}  {detail}", format_ts(ts), kind);
            }
            Ok(())
        }
        Cmd::Rules { file } => {
            let path = file.or(cfg.agent.rules.clone());
            let rules = load_rules(path.as_deref())?;
            show::rules_table(&rules);
            println!(
                "\n{} rules OK ({})",
                rules.len(),
                path.map(|p| p.display().to_string()).unwrap_or_else(|| "built-in".into())
            );
            Ok(())
        }
        Cmd::Replay {
            file,
            rules,
            json,
            check,
            monitor,
        } => replay(cfg, file, rules, cli.db, json, check, monitor),
        Cmd::Shutdown => {
            request(&socket, Request::Shutdown)?;
            println!("agent is shutting down");
            Ok(())
        }
    }
}

#[cfg(feature = "bpf")]
fn run_agent(
    cfg: Config,
    config_path: PathBuf,
    monitor: bool,
    no_lsm: bool,
    record: Option<PathBuf>,
) -> anyhow::Result<()> {
    daemon::run(
        cfg,
        daemon::RunOptions {
            config_path,
            monitor,
            no_lsm,
            record,
        },
    )
}

#[cfg(not(feature = "bpf"))]
fn run_agent(_: Config, _: PathBuf, _: bool, _: bool, _: Option<PathBuf>) -> anyhow::Result<()> {
    bail!("this build has no kernel support; rebuild with the default `bpf` feature")
}

fn request(socket: &Path, req: Request) -> anyhow::Result<Response> {
    let r = control::call(socket, &req)?;
    if !r.ok {
        bail!("{}", r.error.unwrap_or_else(|| "request failed".into()));
    }
    Ok(r)
}

fn policy_cmd(socket: &Path, db: &Path, cmd: PolicyCmd) -> anyhow::Result<()> {
    let print_one = |r: Response| -> anyhow::Result<()> {
        let p: Policy = serde_json::from_value(r.data)?;
        println!(
            "policy {}: {} {}{}",
            p.id,
            p.target.kind(),
            p.target.describe(),
            p.expires_ms.map(|t| format!(" (until {})", format_ts(t))).unwrap_or_default()
        );
        Ok(())
    };
    match cmd {
        PolicyCmd::List { all, json } => {
            if all {
                let store = Store::open_readonly(db)?;
                let rows = store.query_policies(false, 200)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&rows)?);
                } else {
                    show::policies_history(&rows);
                }
            } else {
                let r = request(socket, Request::Policies)?;
                let list: Vec<Policy> = serde_json::from_value(r.data)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&list)?);
                } else {
                    show::policies_live(&list);
                }
            }
            Ok(())
        }
        PolicyCmd::Quarantine { pid, restrict, ttl } => {
            let restrict = restrict
                .iter()
                .map(|r| Restrict::parse(r).with_context(|| format!("unknown restriction {r:?} (exec, net, write)")))
                .collect::<anyhow::Result<Vec<_>>>()?;
            print_one(request(socket, Request::Quarantine { tgid: pid, restrict, ttl_secs: ttl })?)
        }
        PolicyCmd::BlockExec { path, ttl } => {
            let path = std::fs::canonicalize(&path).with_context(|| format!("{}", path.display()))?;
            print_one(request(
                socket,
                Request::BlockExec { path: path.to_string_lossy().into_owned(), ttl_secs: ttl },
            )?)
        }
        PolicyCmd::BlockIp { addr, port, ttl } => {
            print_one(request(socket, Request::BlockDest { addr, port, ttl_secs: ttl })?)
        }
        PolicyCmd::Release { id } => {
            let r = request(socket, Request::Release { id })?;
            let p: Policy = serde_json::from_value(r.data)?;
            println!("released policy {}: {}", p.id, p.target.describe());
            Ok(())
        }
    }
}

fn replay(
    mut cfg: Config,
    file: PathBuf,
    rules_path: Option<PathBuf>,
    db: Option<PathBuf>,
    json: bool,
    check: bool,
    monitor: bool,
) -> anyhow::Result<()> {
    if monitor {
        cfg.agent.mode = Mode::Monitor;
    }
    let text = std::fs::read_to_string(&file).with_context(|| format!("reading {}", file.display()))?;
    let scenario = Scenario::parse(&text)?;
    let rules = load_rules(rules_path.as_deref().or(cfg.agent.rules.as_deref()))?;
    let store = match &db {
        Some(p) => Some(Store::open(p, &cfg.storage)?),
        None => None,
    };
    if !json {
        println!(
            "{} {} ({} events, {} rules, mode {})\n",
            show::bold("Replaying"),
            file.display(),
            scenario.events.len(),
            rules.len(),
            cfg.agent.mode.as_str()
        );
    }
    let result = scenario::run(&cfg, rules, &scenario, store, |a| {
        if json {
            println!("{}", serde_json::to_string(a).unwrap_or_default());
        } else {
            println!("{}", format_alert(a));
        }
    })?;
    if !json {
        let mut by_sev: Vec<(Severity, usize)> = Vec::new();
        for a in &result.alerts {
            match by_sev.iter_mut().find(|(s, _)| *s == a.severity) {
                Some((_, n)) => *n += 1,
                None => by_sev.push((a.severity, 1)),
            }
        }
        by_sev.sort_by_key(|(s, _)| std::cmp::Reverse(*s));
        let sev: Vec<String> = by_sev.iter().map(|(s, n)| format!("{n} {}", s.as_str())).collect();
        println!(
            "\n{} events · {} alerts{} · {} active policies · posture {}",
            result.events,
            result.alerts.len(),
            if sev.is_empty() { String::new() } else { format!(" ({})", sev.join(", ")) },
            result.active_policies,
            result.posture.as_str()
        );
        if !result.kernel.log.is_empty() {
            println!("\n{}", show::bold("Kernel/enforcer actions"));
            for l in &result.kernel.log {
                println!("  {l}");
            }
        }
        if let Some(p) = &db {
            println!("\nEvidence written to {} — try: edr --db {} alerts", p.display(), p.display());
        }
    }
    if check {
        let problems = result.verify(&scenario);
        if problems.is_empty() {
            if !json {
                println!("\n{} all expectations met", show::bold("✓"));
            }
        } else {
            for p in &problems {
                eprintln!("✗ {p}");
            }
            bail!("{} expectation(s) failed", problems.len());
        }
    }
    Ok(())
}
