//! Every file in /scenarios is replayed through the full engine with the
//! default config and built-in rules; its `# expect*` directives must hold.

use std::path::PathBuf;

use edr_core::config::{Config, Mode};
use edr_core::policy::{Outcome, Posture};
use edr_core::rules::load_rules;
use edr_core::scenario::{self, Scenario};
use edr_core::storage::{AlertQuery, Store};

fn scenario_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../scenarios")
}

fn load(name: &str) -> Scenario {
    let text = std::fs::read_to_string(scenario_dir().join(name)).unwrap();
    Scenario::parse(&text).unwrap()
}

#[test]
fn all_scenarios_meet_expectations() {
    let mut files: Vec<_> = std::fs::read_dir(scenario_dir())
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "jsonl"))
        .collect();
    files.sort();
    assert!(files.len() >= 7, "scenario files missing");

    let mut failures = Vec::new();
    for path in files {
        let s = Scenario::parse(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let r = scenario::run(&Config::default(), load_rules(None).unwrap(), &s, None, |_| {}).unwrap();
        for p in r.verify(&s) {
            failures.push(format!("{}: {p}", path.file_name().unwrap().to_string_lossy()));
        }
    }
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}

#[test]
fn reverse_shell_is_killed_and_c2_blocked() {
    let s = load("reverse-shell-nc.jsonl");
    let r = scenario::run(&Config::default(), load_rules(None).unwrap(), &s, None, |_| {}).unwrap();
    assert!(r.kernel.killed.contains(&2001));
    assert!(r
        .kernel
        .blocked_dests
        .contains(&("10.0.2.2".parse().unwrap(), 0)));
    assert_eq!(r.posture, Posture::Elevated);
}

#[test]
fn credential_theft_escalates_to_lockdown() {
    let s = load("credential-theft-persistence.jsonl");
    let r = scenario::run(&Config::default(), load_rules(None).unwrap(), &s, None, |_| {}).unwrap();
    assert_eq!(r.posture, Posture::Lockdown);
    // The parent shell was contained by accumulated risk, not by a rule.
    let escalation = r
        .alerts
        .iter()
        .flat_map(|a| &a.actions)
        .find(|x| x.action == "escalate:quarantine" && x.target.contains("5000"))
        .expect("parent shell should be escalated");
    assert_eq!(escalation.outcome, Outcome::Applied);
    // /usr/bin/tee is a system binary: never put on the exec deny-list.
    assert!(r.kernel.blocked_exes.is_empty());
}

#[test]
fn monitor_mode_installs_policies_but_never_kills() {
    let mut cfg = Config::default();
    cfg.agent.mode = Mode::Monitor;
    let s = load("reverse-shell-nc.jsonl");
    let r = scenario::run(&cfg, load_rules(None).unwrap(), &s, None, |_| {}).unwrap();
    assert!(r.kernel.killed.is_empty());
    assert!(!r.kernel.enforce);
    assert!(!r.kernel.blocked_dests.is_empty(), "policies still go to the kernel for auditing");
    let kill = r
        .alerts
        .iter()
        .flat_map(|a| &a.actions)
        .find(|x| x.action == "kill")
        .unwrap();
    assert_eq!(kill.outcome, Outcome::Monitor);
}

#[test]
fn policies_expire_and_posture_relaxes() {
    let mut s = load("reverse-shell-nc.jsonl");
    let last = s.events.last().unwrap().clone();
    // Two hours of silence: an exit event far in the future drives the clock.
    let mut later = last.clone();
    later.ts_ms += 2 * 3600 * 1000;
    later.tgid = 99_999;
    later.pid = 99_999;
    later.data = edr_core::EventData::Exit { exit_code: 0 };
    s.events.push(later);
    let r = scenario::run(&Config::default(), load_rules(None).unwrap(), &s, None, |_| {}).unwrap();
    assert_eq!(r.active_policies, 0, "TTL'd policies are removed");
    assert!(r.kernel.blocked_dests.is_empty());
    assert!(r.kernel.log.iter().any(|l| l.starts_with("unblock_dest 10.0.2.2")));
    assert_eq!(r.posture, Posture::Normal);
}

#[test]
fn evidence_is_persisted() {
    let s = load("dropper-miner.jsonl");
    let dir = std::env::temp_dir().join(format!("edr-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("edr.db");
    let _ = std::fs::remove_file(&db);
    let cfg = Config::default();
    let store = Store::open(&db, &cfg.storage).unwrap();
    let r = scenario::run(&cfg, load_rules(None).unwrap(), &s, Some(store), |_| {}).unwrap();

    let ro = Store::open_readonly(&db).unwrap();
    let alerts = ro.query_alerts(&AlertQuery { limit: 0, ..Default::default() }).unwrap();
    assert_eq!(alerts.len(), r.alerts.len());
    let dropper = alerts.iter().find(|a| a.rule_id == "EDR-1005").unwrap();
    // The miner's evidence includes the sibling curl that downloaded it.
    assert!(dropper.evidence.iter().any(|e| e.comm == "curl"), "session evidence attached");
    let policies = ro.query_policies(false, 0).unwrap();
    assert!(policies.iter().any(|p| p.policy.target.kind() == "block_exec"));
    assert!(ro.counts().unwrap().events > 0);
    std::fs::remove_dir_all(&dir).ok();
}
