//! `edr check`: can this kernel run the agent, and with what capabilities?

use std::io::Read;
use std::path::Path;

struct Check {
    ok: bool,
    name: &'static str,
    detail: String,
    hint: Option<String>,
}

fn kernel_config() -> Option<String> {
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").ok()?;
    let boot = format!("/boot/config-{}", release.trim());
    if let Ok(s) = std::fs::read_to_string(&boot) {
        return Some(s);
    }
    // /proc/config.gz needs gzip; shell out rather than pull in a crate.
    let out = std::process::Command::new("zcat")
        .arg("/proc/config.gz")
        .output()
        .ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

fn config_value(cfg: &Option<String>, key: &str) -> Option<String> {
    cfg.as_ref()?.lines().find_map(|l| {
        l.strip_prefix(key)
            .and_then(|r| r.strip_prefix('='))
            .map(str::to_string)
    })
}

fn kernel_version() -> (u32, u32, String) {
    let rel = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    let rel = rel.trim().to_string();
    let mut parts = rel.split(['.', '-']);
    let major = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    let minor = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    (major, minor, rel)
}

pub fn run() -> bool {
    let mut checks = Vec::new();
    let (maj, min, rel) = kernel_version();
    checks.push(Check {
        ok: (maj, min) >= (5, 10),
        name: "kernel >= 5.10",
        detail: rel,
        hint: Some("ring buffer, BPF LSM and bpf_d_path need 5.10+".into()),
    });

    let btf = Path::new("/sys/kernel/btf/vmlinux").exists();
    checks.push(Check {
        ok: btf,
        name: "kernel BTF",
        detail: if btf { "/sys/kernel/btf/vmlinux".into() } else { "missing".into() },
        hint: Some("needs CONFIG_DEBUG_INFO_BTF=y (CO-RE relocations)".into()),
    });

    // SAFETY: geteuid has no preconditions.
    let root = unsafe { libc::geteuid() } == 0;
    checks.push(Check {
        ok: root,
        name: "running as root",
        detail: if root { "yes".into() } else { "no".into() },
        hint: Some("run with sudo: loading BPF needs CAP_BPF + CAP_SYS_ADMIN".into()),
    });

    let cfg = kernel_config();
    let bpf_lsm_cfg = config_value(&cfg, "CONFIG_BPF_LSM");
    checks.push(Check {
        ok: bpf_lsm_cfg.as_deref() == Some("y"),
        name: "CONFIG_BPF_LSM",
        detail: bpf_lsm_cfg.unwrap_or_else(|| "unknown (no /boot/config-* or /proc/config.gz)".into()),
        hint: Some("kernel must be built with BPF LSM support to enforce".into()),
    });

    let lsm = std::fs::read_to_string("/sys/kernel/security/lsm").unwrap_or_default();
    let lsm = lsm.trim().to_string();
    let active = lsm.split(',').any(|m| m == "bpf");
    let mut suggested: Vec<&str> = lsm.split(',').filter(|m| !m.is_empty()).collect();
    if !active {
        suggested.push("bpf");
    }
    checks.push(Check {
        ok: active,
        name: "BPF LSM active (enforcement)",
        detail: if lsm.is_empty() { "cannot read /sys/kernel/security/lsm".into() } else { lsm.clone() },
        hint: Some(format!(
            "add `lsm={}` to the kernel command line (virtme-ng: --append \"lsm={}\"). Without it the agent observes but cannot block.",
            suggested.join(","),
            suggested.join(",")
        )),
    });

    let mut buf = String::new();
    let unpriv = std::fs::File::open("/proc/sys/kernel/unprivileged_bpf_disabled")
        .and_then(|mut f| f.read_to_string(&mut buf))
        .map(|_| buf.trim().to_string())
        .unwrap_or_default();
    checks.push(Check {
        ok: unpriv != "0",
        name: "unprivileged BPF disabled",
        detail: if unpriv.is_empty() { "unknown".into() } else { unpriv },
        hint: Some("sysctl kernel.unprivileged_bpf_disabled=1 (hardening, not required)".into()),
    });

    let mut all_required = true;
    println!();
    for (i, c) in checks.iter().enumerate() {
        let required = i < 3;
        let mark = if c.ok {
            "\x1b[32m✓\x1b[0m"
        } else if required {
            "\x1b[31m✗\x1b[0m"
        } else {
            "\x1b[33m!\x1b[0m"
        };
        println!("  {mark} {:<30} {}", c.name, c.detail);
        if !c.ok {
            if let Some(h) = &c.hint {
                println!("      {h}");
            }
            if required {
                all_required = false;
            }
        }
    }
    println!();
    let lsm_ok = checks[4].ok;
    match (all_required, lsm_ok) {
        (true, true) => println!("  Ready: full observe + enforce mode."),
        (true, false) => println!("  Ready in observe mode: events, alerts and kill responses work; kernel blocking needs BPF LSM."),
        (false, _) => println!("  Not ready: fix the ✗ items above."),
    }
    println!();
    all_required
}
