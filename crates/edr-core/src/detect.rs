use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};

use crate::enrich::{Context, EnrichedEvent};
use crate::event::Event;
use crate::policy::{ActionRecord, Posture};
use crate::rules::{GroupBy, Response, Rule, Severity};

const DEDUP_WINDOW_MS: u64 = 60_000;

#[derive(Debug, Clone)]
pub struct Detection {
    pub rule_id: String,
    pub rule_name: String,
    pub description: String,
    pub severity: Severity,
    pub mitre: Option<String>,
    pub response: Response,

    pub count: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Alert {
    pub id: String,
    pub ts_ms: u64,
    pub rule_id: String,
    pub rule_name: String,
    pub description: String,
    pub severity: Severity,
    pub mitre: Option<String>,
    pub tgid: u32,
    pub comm: String,
    pub exe: String,
    pub user: String,
    pub summary: String,
    pub event: Event,
    pub context: Context,

    pub evidence: Vec<Event>,
    pub actions: Vec<ActionRecord>,
    pub risk_score: f64,
    pub posture: Posture,
}

#[derive(Default)]
pub struct Detector {
    rules: Vec<Rule>,

    windows: HashMap<(usize, String), VecDeque<u64>>,

    last_fired: HashMap<(usize, u32), u64>,
    pub suppressed: u64,
}

impl Detector {
    pub fn new(rules: Vec<Rule>) -> Self {
        Self {
            rules,
            ..Default::default()
        }
    }

    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    pub fn evaluate(&mut self, en: &EnrichedEvent) -> Vec<Detection> {
        let now = en.event.ts_ms;
        let mut out = Vec::new();
        for (idx, rule) in self.rules.iter().enumerate() {
            if !rule.matches(en) {
                continue;
            }
            let mut count = 1;
            if let Some(t) = &rule.spec.threshold {
                let key = match t.group_by {
                    GroupBy::Process => en.event.tgid.to_string(),
                    GroupBy::Exe => en.ctx.exe.clone(),
                    GroupBy::User => en.event.uid.to_string(),
                    GroupBy::Global => String::new(),
                };
                let window = self.windows.entry((idx, key)).or_default();
                window.push_back(now);
                let horizon = now.saturating_sub(t.window_secs * 1000);
                while window.front().is_some_and(|&ts| ts < horizon) {
                    window.pop_front();
                }
                if (window.len() as u32) < t.count {
                    continue;
                }
                count = window.len() as u32;

                window.clear();
            }

            let dedup_key = (idx, en.event.tgid);
            if let Some(&last) = self.last_fired.get(&dedup_key) {
                if now.saturating_sub(last) < DEDUP_WINDOW_MS {
                    self.suppressed += 1;
                    continue;
                }
            }
            self.last_fired.insert(dedup_key, now);

            out.push(Detection {
                rule_id: rule.spec.id.clone(),
                rule_name: rule.spec.name.clone(),
                description: rule.spec.description.clone(),
                severity: rule.spec.severity,
                mitre: rule.spec.mitre.clone(),
                response: rule.spec.response.clone(),
                count,
            });
        }
        out
    }

    pub fn gc(&mut self, now_ms: u64) {
        self.last_fired
            .retain(|_, &mut t| now_ms.saturating_sub(t) < DEDUP_WINDOW_MS);
        let max_window = self
            .rules
            .iter()
            .filter_map(|r| r.spec.threshold.as_ref().map(|t| t.window_secs * 1000))
            .max()
            .unwrap_or(0);
        self.windows.retain(|_, w| {
            w.back()
                .is_some_and(|&t| now_ms.saturating_sub(t) <= max_window)
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enrich::ProcessTable;
    use crate::event::{EventData, Verdict};
    use crate::rules::parse_rules;

    fn rename(ts: u64, tgid: u32, n: u32) -> Event {
        Event {
            ts_ms: ts,
            pid: tgid,
            tgid,
            ppid: 1,
            uid: 1000,
            gid: 1000,
            euid: 1000,
            comm: "crypt".into(),
            cgroup_id: 0,
            verdict: Verdict::Allowed,
            reason: None,
            data: EventData::Rename {
                path: format!("/home/u/doc{n}.txt"),
                new_path: format!("/home/u/doc{n}.txt.locked"),
                dev: 0,
                ino: n as u64,
            },
        }
    }

    const RULES: &str = r#"
[[rule]]
id = "T-1"
name = "burst"
severity = "high"
events = ["rename"]
[rule.threshold]
count = 5
window_secs = 10
"#;

    #[test]
    fn threshold_fires_once_per_burst() {
        let mut d = Detector::new(parse_rules(RULES).unwrap());
        let mut t = ProcessTable::new();
        let mut fired = 0;
        for i in 0..12 {
            let en = t.enrich(rename(1_000 + i as u64 * 100, 50, i));
            fired += d.evaluate(&en).len();
        }

        assert_eq!(fired, 1);
        assert_eq!(d.suppressed, 1);
    }

    #[test]
    fn threshold_window_expires() {
        let mut d = Detector::new(parse_rules(RULES).unwrap());
        let mut t = ProcessTable::new();
        let mut fired = 0;

        for i in 0..10 {
            let en = t.enrich(rename(i as u64 * 3_000, 50, i));
            fired += d.evaluate(&en).len();
        }
        assert_eq!(fired, 0);
    }
}
