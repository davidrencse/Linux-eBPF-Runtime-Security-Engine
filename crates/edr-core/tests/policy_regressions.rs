use edr_core::config::{Mode, PolicyConfig};
use edr_core::detect::Detection;
use edr_core::enrich::{ProcessInfo, ProcessTable};
use edr_core::policy::{Outcome, PolicyManager, RecordingEnforcer};
use edr_core::rules::{ActionKind, Response, Severity};

#[test]
fn untrusted_executable_cannot_claim_a_protected_name() {
    let kernel = RecordingEnforcer::default();
    let mut policy = PolicyManager::new(PolicyConfig::default(), Mode::Enforce,
        Box::new(kernel.clone()), 999, 1).unwrap();
    let mut procs = ProcessTable::new();
    procs.insert(ProcessInfo { tgid: 100, comm: "sshd".into(),
        exe: "/home/attacker/sshd".into(), exe_dev: 42, exe_ino: 123,
        ..Default::default() });
    policy.manual_quarantine(100, &[], None, &procs, 1000).unwrap();
    assert!(kernel.snapshot().restricted.contains_key(&100));
}

#[test]
fn monitor_kill_does_not_suppress_later_enforcement() {
    let kernel = RecordingEnforcer::default();
    let mut policy = PolicyManager::new(PolicyConfig::default(), Mode::Monitor,
        Box::new(kernel.clone()), 999, 1).unwrap();
    let mut procs = ProcessTable::new();
    let event = serde_json::from_str(r#"{"ts_ms":1000,"tgid":100,"ppid":1,"comm":"payload","kind":"exec","filename":"/home/user/payload"}"#).unwrap();
    let enriched = procs.enrich(event);
    let detection = Detection { rule_id: "TEST".into(), rule_name: "test".into(),
        description: String::new(), severity: Severity::Low, mitre: None,
        response: Response { actions: vec![ActionKind::Kill], ..Default::default() }, count: 1 };
    policy.respond(&detection, &enriched, &procs, "a", 1000);
    assert!(kernel.snapshot().killed.is_empty());
    policy.set_mode(Mode::Enforce).unwrap();
    let (actions, _) = policy.respond(&detection, &enriched, &procs, "b", 2000);
    assert_eq!(actions[0].outcome, Outcome::Applied);
    assert_eq!(kernel.snapshot().killed, vec![100]);
}

#[test]
fn protected_system_executable_remains_protected() {
    let mut cfg = PolicyConfig::default();
    cfg.protected_comms = vec!["true".into()];
    let (dev, ino) = edr_core::util::inode_of(std::path::Path::new("/usr/bin/true")).unwrap();
    let mut policy = PolicyManager::new(cfg, Mode::Enforce,
        Box::new(RecordingEnforcer::default()), 999, 1).unwrap();
    let mut procs = ProcessTable::new();
    procs.insert(ProcessInfo { tgid: 100, comm: "renamed".into(),
        exe: "/usr/bin/true".into(), exe_dev: dev, exe_ino: ino, ..Default::default() });
    assert!(policy.manual_quarantine(100, &[], None, &procs, 1000).is_err());
}

#[test]
fn policy_merge_emits_updated_persistence_record() {
    use edr_core::policy::{PolicyEvent, Restrict};
    let mut policy = PolicyManager::new(PolicyConfig::default(), Mode::Enforce,
        Box::new(RecordingEnforcer::default()), 999, 1).unwrap();
    let procs = ProcessTable::new();
    let first = policy.manual_quarantine(100, &[Restrict::Exec], Some(1), &procs, 1000).unwrap();
    policy.take_events();
    policy.manual_quarantine(100, &[Restrict::Net], Some(10), &procs, 2000).unwrap();
    let events = policy.take_events();
    assert!(events.iter().any(|event| matches!(event, PolicyEvent::Installed(p)
        if p.id == first.id && p.expires_ms == Some(12_000))));
}
