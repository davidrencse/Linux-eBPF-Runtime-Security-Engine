//! Terminal rendering for the CLI.

use std::io::IsTerminal;

use edr_core::detect::Alert;
use edr_core::policy::{Outcome, Policy};
use edr_core::rules::{Rule, Severity};
use edr_core::storage::{PolicyRow, StoredEvent};
use edr_core::util::format_ts;

fn color() -> bool {
    std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none()
}

fn paint(code: &str, s: &str) -> String {
    if color() {
        format!("\x1b[{code}m{s}\x1b[0m")
    } else {
        s.to_string()
    }
}

pub fn dim(s: &str) -> String {
    paint("2", s)
}

pub fn bold(s: &str) -> String {
    paint("1", s)
}

pub fn severity(s: Severity) -> String {
    let label = format!("{:<8}", s.as_str().to_uppercase());
    match s {
        Severity::Critical => paint("1;31", &label),
        Severity::High => paint("31", &label),
        Severity::Medium => paint("33", &label),
        Severity::Low => paint("36", &label),
        Severity::Info => paint("2", &label),
    }
}

fn outcome(o: Outcome) -> String {
    match o {
        Outcome::Applied => paint("32", "applied"),
        Outcome::Monitor => paint("33", "audit-only"),
        Outcome::Skipped => paint("2", "skipped"),
        Outcome::Failed => paint("31", "FAILED"),
    }
}

fn trunc(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(n.saturating_sub(1)).collect();
        t.push('…');
        t
    }
}

pub fn alerts_table(alerts: &[Alert]) {
    if alerts.is_empty() {
        println!("No alerts recorded yet.");
        return;
    }
    println!(
        "{}",
        bold(&format!(
            "{:<19}  {:<15}  {:<8}  {:<9}  {:<22}  {}",
            "TIME", "ID", "SEVERITY", "RULE", "PROCESS", "WHAT"
        ))
    );
    for a in alerts {
        let actions: Vec<String> = a
            .actions
            .iter()
            .filter(|x| x.outcome != Outcome::Skipped)
            .map(|x| x.action.clone())
            .collect();
        let proc_ = format!("{}({})", a.comm, a.tgid);
        let mut what = trunc(&a.summary, 70);
        if !actions.is_empty() {
            what.push_str(&dim(&format!("  → {}", actions.join(", "))));
        }
        println!(
            "{:<19}  {:<15}  {}  {:<9}  {:<22}  {}",
            format_ts(a.ts_ms),
            a.id,
            severity(a.severity),
            a.rule_id,
            trunc(&proc_, 22),
            what
        );
    }
}

pub fn alert_detail(a: &Alert) {
    println!("{} {}  {}", severity(a.severity), bold(&a.rule_name), dim(&a.id));
    println!("  rule      {}{}", a.rule_id, a.mitre.as_ref().map(|m| format!("  (MITRE ATT&CK {m})")).unwrap_or_default());
    if !a.description.is_empty() {
        println!("  why       {}", a.description);
    }
    println!("  when      {}", format_ts(a.ts_ms));
    println!("  process   {}({})  user {}  exe {}", a.comm, a.tgid, a.user, a.exe);
    if !a.context.cmdline.is_empty() {
        println!("  cmdline   {}", a.context.cmdline);
    }
    if !a.context.ancestors.is_empty() {
        println!("  lineage   {}", a.context.ancestors.join(" ← "));
    }
    println!("  trigger   {}", a.summary);
    println!("  risk      {:.0}   posture {}", a.risk_score, a.posture.as_str());
    if !a.actions.is_empty() {
        println!("\n  {}", bold("Response"));
        for x in &a.actions {
            println!(
                "    {:<22} {:<10} {}{}{}",
                x.action,
                outcome(x.outcome),
                x.target,
                x.policy_id.map(|p| format!("  [policy {p}]")).unwrap_or_default(),
                if x.detail.is_empty() { String::new() } else { dim(&format!("  — {}", x.detail)) }
            );
        }
    }
    if !a.evidence.is_empty() {
        println!("\n  {} (last {} events of this process)", bold("Evidence"), a.evidence.len());
        for e in &a.evidence {
            println!("    {}  {}", dim(&format_ts(e.ts_ms)), e.summary());
        }
    }
}

pub fn events_table(events: &[StoredEvent]) {
    if events.is_empty() {
        println!("No events stored for that query.");
        return;
    }
    println!(
        "{}",
        bold(&format!("{:<19}  {:<11}  {:<22}  {}", "TIME", "KIND", "PROCESS", "EVENT"))
    );
    for s in events.iter().rev() {
        let e = &s.event;
        println!(
            "{:<19}  {:<11}  {:<22}  {}",
            format_ts(e.ts_ms),
            e.kind().as_str(),
            trunc(&format!("{}({})", e.comm, e.tgid), 22),
            trunc(&e.summary(), 100)
        );
    }
}

fn expiry(p: &Policy) -> String {
    match p.expires_ms {
        Some(t) => format_ts(t),
        None => "never".into(),
    }
}

pub fn policies_live(policies: &[Policy]) {
    if policies.is_empty() {
        println!("No active policies.");
        return;
    }
    println!(
        "{}",
        bold(&format!("{:<5}  {:<11}  {:<40}  {:<19}  {}", "ID", "TYPE", "TARGET", "EXPIRES", "ORIGIN"))
    );
    for p in policies {
        println!(
            "{:<5}  {:<11}  {:<40}  {:<19}  {}",
            p.id,
            p.target.kind(),
            trunc(&p.target.describe(), 40),
            expiry(p),
            p.origin
        );
    }
}

pub fn policies_history(rows: &[PolicyRow]) {
    if rows.is_empty() {
        println!("No policies recorded.");
        return;
    }
    println!(
        "{}",
        bold(&format!("{:<5}  {:<11}  {:<40}  {:<19}  {}", "ID", "TYPE", "TARGET", "CREATED", "STATE"))
    );
    for r in rows {
        let state = match (&r.removed_ms, &r.removed_why) {
            (Some(t), Some(w)) => dim(&format!("removed {} ({w})", format_ts(*t))),
            _ => paint("32", "active"),
        };
        println!(
            "{:<5}  {:<11}  {:<40}  {:<19}  {}",
            r.policy.id,
            r.policy.target.kind(),
            trunc(&r.policy.target.describe(), 40),
            format_ts(r.policy.created_ms),
            state
        );
    }
}

pub fn rules_table(rules: &[Rule]) {
    println!(
        "{}",
        bold(&format!("{:<9}  {:<8}  {:<11}  {:<52}  {}", "ID", "SEVERITY", "MITRE", "NAME", "RESPONSE"))
    );
    for r in rules {
        let s = &r.spec;
        let actions: Vec<&str> = s.response.actions.iter().map(|a| a.as_str()).collect();
        println!(
            "{:<9}  {}  {:<11}  {:<52}  {}",
            s.id,
            severity(s.severity),
            s.mitre.clone().unwrap_or_default(),
            trunc(&s.name, 52),
            if actions.is_empty() { dim("alert") } else { actions.join(", ") }
        );
    }
}

pub fn status(v: &serde_json::Value) {
    let s = |k: &str| v[k].as_str().unwrap_or("?").to_string();
    let posture = s("posture");
    let posture_c = match posture.as_str() {
        "lockdown" => paint("1;31", &posture),
        "elevated" => paint("33", &posture),
        _ => paint("32", &posture),
    };
    let mode = s("mode");
    println!("{}", bold("EDR agent"));
    println!("  mode       {}{}", if mode == "enforce" { paint("32", &mode) } else { paint("33", &mode) },
        if v["kernel_can_block"].as_bool() == Some(false) { dim("  (kernel cannot block: BPF LSM inactive)") } else { String::new() });
    println!("  sensor     {}", s("sensor"));
    println!("  posture    {}{}", posture_c, if v["posture_manual"].as_bool() == Some(true) { dim("  (manual)") } else { String::new() });
    println!("  uptime     {}s", v["uptime_secs"]);
    println!("  rules      {}", v["rules"]);
    println!("  processes  {}", v["processes"]);
    let st = &v["stats"];
    println!(
        "  events     {}  (blocked {}, audited {}, dropped in kernel {})",
        st["events"], st["blocked"], st["audited"], st["kernel_dropped"]
    );
    println!("  alerts     {}  (+{} suppressed duplicates)", st["alerts"], v["alerts_suppressed"]);
    if let Some(m) = st["alerts_by_severity"].as_object() {
        if !m.is_empty() {
            let parts: Vec<String> = m.iter().map(|(k, n)| format!("{k} {n}")).collect();
            println!("             {}", dim(&parts.join(" · ")));
        }
    }
    println!("  policies   {} active", v["active_policies"]);
    if let Some(top) = v["top_risk"].as_array() {
        if !top.is_empty() {
            println!("\n  {}", bold("Highest-risk processes"));
            for t in top {
                let mut flags = Vec::new();
                if t["quarantined"].as_bool() == Some(true) {
                    flags.push("quarantined");
                }
                if t["killed"].as_bool() == Some(true) {
                    flags.push("killed");
                }
                println!(
                    "    {:>6.1}  {}({})  {}  {}",
                    t["score"].as_f64().unwrap_or(0.0),
                    t["comm"].as_str().unwrap_or("?"),
                    t["tgid"],
                    dim(t["exe"].as_str().unwrap_or("")),
                    flags.join(",")
                );
            }
        }
    }
}
