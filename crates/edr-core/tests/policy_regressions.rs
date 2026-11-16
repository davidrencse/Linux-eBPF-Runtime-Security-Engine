use edr_core::config::{Mode, PolicyConfig};
use edr_core::detect::Detection;
use edr_core::enrich::{ProcessInfo, ProcessTable};
use edr_core::policy::{Outcome, PolicyManager, RecordingEnforcer};
use edr_core::rules::{ActionKind, Response, Severity};

struct FailingEnforcer {
    inner: RecordingEnforcer,
    fail_restrict: bool,
    fail_release: bool,
}

impl edr_core::policy::Enforcer for FailingEnforcer {
    fn restrict_process(&mut self, pid: u32, flags: u32, id: u32) -> anyhow::Result<()> {
        if self.fail_restrict { anyhow::bail!("map full"); }
        self.inner.restrict_process(pid, flags, id)
    }
    fn release_process(&mut self, pid: u32) -> anyhow::Result<()> {
        if self.fail_release { anyhow::bail!("delete failed"); }
        self.inner.release_process(pid)
    }
    fn block_exec(&mut self, dev: u32, ino: u64, id: u32) -> anyhow::Result<()> { self.inner.block_exec(dev, ino, id) }
    fn unblock_exec(&mut self, dev: u32, ino: u64) -> anyhow::Result<()> { self.inner.unblock_exec(dev, ino) }
    fn block_dest(&mut self, addr: std::net::IpAddr, port: u16, id: u32) -> anyhow::Result<()> { self.inner.block_dest(addr, port, id) }
    fn unblock_dest(&mut self, addr: std::net::IpAddr, port: u16) -> anyhow::Result<()> { self.inner.unblock_dest(addr, port) }
    fn set_posture(&mut self, flags: u32) -> anyhow::Result<()> { self.inner.set_posture(flags) }
    fn set_enforce(&mut self, enforce: bool) -> anyhow::Result<()> { self.inner.set_enforce(enforce) }
    fn kill(&mut self, pid: u32) -> anyhow::Result<()> { self.inner.kill(pid) }
}

#[test]
fn failed_release_keeps_policy_available_for_retry() {
    let kernel = RecordingEnforcer::default();
    let mut policy = PolicyManager::new(PolicyConfig::default(), Mode::Enforce,
        Box::new(FailingEnforcer { inner: kernel, fail_restrict: false, fail_release: true }), 999, 1).unwrap();
    let p = policy.manual_quarantine(100, &[], None, &ProcessTable::new(), 1000).unwrap();
    policy.take_events();
    assert!(policy.release(p.id).is_err());
    assert_eq!(policy.policies().count(), 1);
    assert!(policy.take_events().is_empty());
}

#[test]
fn failed_quarantine_does_not_claim_containment() {
    let kernel = RecordingEnforcer::default();
    let mut policy = PolicyManager::new(PolicyConfig::default(), Mode::Enforce,
        Box::new(FailingEnforcer { inner: kernel, fail_restrict: true, fail_release: false }), 999, 1).unwrap();
    let mut procs = ProcessTable::new();
    let event = serde_json::from_str(r#"{"ts_ms":1000,"tgid":100,"ppid":1,"comm":"payload","kind":"exec","filename":"/home/user/payload"}"#).unwrap();
    let enriched = procs.enrich(event);
    let detection = Detection { rule_id: "TEST".into(), rule_name: "test".into(),
        description: String::new(), severity: Severity::High, mitre: None,
        response: Response { actions: vec![ActionKind::Quarantine], ..Default::default() }, count: 1 };
    let (actions, _) = policy.respond(&detection, &enriched, &procs, "a", 1000);
    assert_eq!(actions[0].outcome, Outcome::Failed);
    assert!(!policy.top_risks(1)[0].1.quarantined);
}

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
    let cfg = PolicyConfig { protected_comms: vec!["true".into()], ..Default::default() };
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

#[test]
fn parent_exit_does_not_revoke_family_or_merge_a_reused_pid() {
    let kernel = RecordingEnforcer::default();
    let mut policy = PolicyManager::new(PolicyConfig::default(), Mode::Enforce,
        Box::new(kernel.clone()), 999, 1).unwrap();
    let procs = ProcessTable::new();
    let first = policy.manual_quarantine(100, &[], Some(10), &procs, 1000).unwrap();
    policy.on_exit(100);
    assert_eq!(policy.policies().count(), 1, "descendants keep the policy until expiry/release");
    let second = policy.manual_quarantine(100, &[], Some(20), &procs, 2000).unwrap();
    assert_ne!(first.id, second.id, "PID reuse starts a separate policy");
    policy.tick(12_000);
    assert!(kernel.snapshot().restricted.contains_key(&100), "expiry of the old family must not release the reused PID");
}
