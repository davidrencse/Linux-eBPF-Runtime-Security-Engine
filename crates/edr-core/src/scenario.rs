//! Replaying recorded or hand-written event streams through the full engine
//! with an in-memory enforcer. Powers `edr replay` and the scenario tests.
//!
//! File format: one JSON [`Event`] per line. Blank lines and `#` comments
//! are ignored, except these directives:
//!
//! ```text
//! # expect: EDR-1001 EDR-1701      rules that must fire
//! # expect-not: EDR-1004           rules that must stay quiet (`*` = no alerts at all)
//! # expect-kernel: block_dest      substrings that must appear in the enforcer log
//! ```

use anyhow::Context as _;

use crate::config::Config;
use crate::detect::Alert;
use crate::event::Event;
use crate::pipeline::Engine;
use crate::policy::{Posture, RecordedState, RecordingEnforcer};
use crate::rules::Rule;
use crate::storage::Store;

#[derive(Debug, Default, Clone)]
pub struct Scenario {
    pub events: Vec<Event>,
    pub expect: Vec<String>,
    pub expect_not: Vec<String>,
    pub expect_kernel: Vec<String>,
}

impl Scenario {
    pub fn parse(text: &str) -> anyhow::Result<Self> {
        let mut s = Scenario::default();
        for (n, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            if let Some(c) = line.strip_prefix('#') {
                let c = c.trim();
                let words = |rest: &str| rest.split([' ', ',']).filter(|w| !w.is_empty()).map(String::from).collect::<Vec<_>>();
                if let Some(rest) = c.strip_prefix("expect-not:") {
                    s.expect_not.extend(words(rest));
                } else if let Some(rest) = c.strip_prefix("expect-kernel:") {
                    s.expect_kernel.extend(words(rest));
                } else if let Some(rest) = c.strip_prefix("expect:") {
                    s.expect.extend(words(rest));
                }
                continue;
            }
            let ev: Event = serde_json::from_str(line)
                .with_context(|| format!("line {}: not a valid event", n + 1))?;
            s.events.push(ev);
        }
        Ok(s)
    }
}

pub struct ScenarioResult {
    pub alerts: Vec<Alert>,
    pub kernel: RecordedState,
    pub posture: Posture,
    pub active_policies: usize,
    pub events: usize,
}

impl ScenarioResult {
    /// Check the scenario's `expect*` directives; returns failures.
    pub fn verify(&self, s: &Scenario) -> Vec<String> {
        let fired: Vec<&str> = self.alerts.iter().map(|a| a.rule_id.as_str()).collect();
        let mut problems = Vec::new();
        for r in &s.expect {
            if !fired.contains(&r.as_str()) {
                problems.push(format!("expected {r} to fire"));
            }
        }
        for r in &s.expect_not {
            if r == "*" {
                if !fired.is_empty() {
                    problems.push(format!("expected no alerts, got {}", fired.join(", ")));
                }
            } else if fired.contains(&r.as_str()) {
                problems.push(format!("expected {r} NOT to fire"));
            }
        }
        for k in &s.expect_kernel {
            if !self.kernel.log.iter().any(|l| l.contains(k.as_str())) {
                problems.push(format!("expected kernel action containing {k:?}"));
            }
        }
        problems
    }
}

/// Run a scenario. Pass a `Store` to keep the evidence (e.g. `--db`).
pub fn run(
    cfg: &Config,
    rules: Vec<Rule>,
    scenario: &Scenario,
    store: Option<Store>,
    mut on_alert: impl FnMut(&Alert),
) -> anyhow::Result<ScenarioResult> {
    let enforcer = RecordingEnforcer::default();
    let start = scenario.events.first().map(|e| e.ts_ms).unwrap_or(0);
    let mut engine = Engine::new(
        cfg.clone(),
        rules,
        Box::new(enforcer.clone()),
        store,
        u32::MAX, // no agent process in a replay
        "replay",
        start,
    )?;
    let mut alerts = Vec::new();
    for ev in scenario.events.iter().cloned() {
        let ts = ev.ts_ms;
        for a in engine.handle(ev) {
            on_alert(&a);
            alerts.push(a);
        }
        engine.tick(ts);
    }
    let end = scenario.events.last().map(|e| e.ts_ms).unwrap_or(start);
    engine.shutdown(end);
    Ok(ScenarioResult {
        alerts,
        kernel: enforcer.snapshot(),
        posture: engine.policy().posture(),
        active_policies: engine.policy().policies().count(),
        events: scenario.events.len(),
    })
}
