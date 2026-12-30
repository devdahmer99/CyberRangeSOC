//! Motor de deteccao em streaming.
//!
//! Regras em YAML, inspiradas no Sigma:
//!
//! ```yaml
//! id: CSIEM-NET-001
//! name: Varredura de portas
//! severity: 8
//! mitre: [T1046]
//! match:
//!   source: pfirewall
//!   action: drop
//!   dst_port: [22, 3389]          # lista = qualquer um (OR)
//!   message|contains: [-enc, iex]  # modificadores: contains, startswith, endswith, gte, lte
//! threshold:                      # opcional; sem threshold = alerta a cada evento
//!   group_by: src_ip
//!   distinct: dst_port            # opcional; conta valores distintos em vez de eventos
//!   count: 10
//!   window_secs: 60
//! ```

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::Path;

use anyhow::{Context, Result};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::event::Event;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Threshold {
    pub group_by: String,
    #[serde(default)]
    pub distinct: Option<String>,
    pub count: usize,
    pub window_secs: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rule {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub severity: u64,
    #[serde(default)]
    pub mitre: Vec<String>,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(rename = "match")]
    pub matcher: BTreeMap<String, serde_yaml::Value>,
    #[serde(default)]
    pub threshold: Option<Threshold>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response: Option<String>,
}

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Op {
    Eq,
    Contains,
    StartsWith,
    EndsWith,
    Gte,
    Lte,
}

#[derive(Debug, Clone)]
struct Condition {
    field: String,
    op: Op,
    values: Vec<String>,
}

impl Condition {
    fn matches(&self, e: &Event) -> bool {
        let Some(actual) = e.field(&self.field) else { return false };
        let actual_l = actual.to_ascii_lowercase();
        // campos multi-valor (mitre) sao comparados item a item
        let items: Vec<&str> = if self.field == "mitre" { actual_l.split(',').collect() } else { vec![actual_l.as_str()] };
        self.values.iter().any(|v| {
            items.iter().any(|a| match self.op {
                Op::Eq => *a == v,
                Op::Contains => a.contains(v.as_str()),
                Op::StartsWith => a.starts_with(v.as_str()),
                Op::EndsWith => a.ends_with(v.as_str()),
                Op::Gte => num(a).zip(num(v)).is_some_and(|(x, y)| x >= y),
                Op::Lte => num(a).zip(num(v)).is_some_and(|(x, y)| x <= y),
            })
        })
    }
}

fn num(s: &str) -> Option<f64> {
    s.parse().ok()
}

fn yaml_to_strings(v: &serde_yaml::Value) -> Vec<String> {
    use serde_yaml::Value as Y;
    match v {
        Y::Sequence(seq) => seq.iter().flat_map(yaml_to_strings).collect(),
        Y::String(s) => vec![s.to_ascii_lowercase()],
        Y::Number(n) => vec![n.to_string()],
        Y::Bool(b) => vec![b.to_string()],
        _ => vec![],
    }
}

#[derive(Debug, Clone)]
struct CompiledRule {
    rule: Rule,
    conditions: Vec<Condition>,
}

impl CompiledRule {
    fn compile(rule: Rule) -> Result<Self> {
        let mut conditions = Vec::new();
        for (key, val) in &rule.matcher {
            let (field, op) = match key.split_once('|') {
                None => (key.as_str(), Op::Eq),
                Some((f, "contains")) => (f, Op::Contains),
                Some((f, "startswith")) => (f, Op::StartsWith),
                Some((f, "endswith")) => (f, Op::EndsWith),
                Some((f, "gte")) => (f, Op::Gte),
                Some((f, "lte")) => (f, Op::Lte),
                Some((_, m)) => anyhow::bail!("regra {}: modificador desconhecido '{m}'", rule.id),
            };
            let values = yaml_to_strings(val);
            anyhow::ensure!(!values.is_empty(), "regra {}: campo '{key}' sem valores", rule.id);
            conditions.push(Condition { field: field.to_string(), op, values });
        }
        anyhow::ensure!(!conditions.is_empty(), "regra {}: bloco 'match' vazio", rule.id);
        if let Some(t) = &rule.threshold {
            anyhow::ensure!(t.count >= 1 && t.window_secs >= 1, "regra {}: threshold invalido", rule.id);
        }
        Ok(Self { rule, conditions })
    }

    fn matches(&self, e: &Event) -> bool {
        self.rule.enabled && self.conditions.iter().all(|c| c.matches(e))
    }
}

#[derive(Default)]
struct WindowState {
    hits: VecDeque<(DateTime<Utc>, Option<String>)>,
    last_alert: Option<DateTime<Utc>>,
}

pub struct Detector {
    rules: Vec<CompiledRule>,
    by_source: HashMap<String, Vec<usize>>,
    by_source_code: HashMap<(String, String), Vec<usize>>,
    wildcard_rules: Vec<usize>,
    state: HashMap<(String, String), WindowState>,
}

impl Detector {
    pub fn new(rules: Vec<Rule>) -> Result<Self> {
        let mut ids = HashSet::new();
        let mut compiled = Vec::new();
        let mut by_source: HashMap<String, Vec<usize>> = HashMap::new();
        let mut by_source_code: HashMap<(String, String), Vec<usize>> = HashMap::new();
        let mut wildcard_rules = Vec::new();
        for r in rules {
            anyhow::ensure!(ids.insert(r.id.clone()), "id de regra duplicado: {}", r.id);
            let cr = CompiledRule::compile(r)?;
            let idx = compiled.len();
            if let Some(src_cond) = cr.conditions.iter().find(|c| c.field == "source" && matches!(c.op, Op::Eq)) {
                let code_cond = cr.conditions.iter().find(|c| c.field == "event_code" && matches!(c.op, Op::Eq));
                for v in &src_cond.values {
                    let src_l = v.to_ascii_lowercase();
                    if let Some(cc) = code_cond {
                        for code in &cc.values {
                            by_source_code
                                .entry((src_l.clone(), code.to_ascii_lowercase()))
                                .or_default()
                                .push(idx);
                        }
                    } else {
                        by_source.entry(src_l).or_default().push(idx);
                    }
                }
            } else {
                wildcard_rules.push(idx);
            }
            compiled.push(cr);
        }
        Ok(Self { rules: compiled, by_source, by_source_code, wildcard_rules, state: HashMap::new() })
    }

    pub fn load_dir(dir: &Path) -> Result<Vec<Rule>> {
        let mut rules = Vec::new();
        if !dir.exists() {
            return Ok(rules);
        }
        let mut paths: Vec<_> = std::fs::read_dir(dir)?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| {
                let is_yaml = matches!(p.extension().and_then(|x| x.to_str()), Some("yml" | "yaml"));
                let fname = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
                let is_catalog = fname.starts_with("cve-") || fname.starts_with("iocs") || fname.starts_with("playbooks");
                is_yaml && !is_catalog
            })
            .collect();
        paths.sort();
        for p in paths {
            let text = std::fs::read_to_string(&p)?;
            // um arquivo pode ter varias regras separadas por '---'
            for doc in serde_yaml::Deserializer::from_str(&text) {
                let r = Rule::deserialize(doc).with_context(|| format!("regra invalida em {}", p.display()))?;
                rules.push(r);
            }
        }
        Ok(rules)
    }

    pub fn rules(&self) -> Vec<Rule> {
        self.rules.iter().map(|c| c.rule.clone()).collect()
    }

    /// Avalia um evento apenas contra as regras compativeis com sua `source` (+ `event_code` e globais).
    pub fn evaluate(&mut self, e: &Event) -> Vec<Event> {
        if e.kind == "alert" {
            return Vec::new(); // nao realimenta alertas
        }
        let mut alerts = Vec::new();
        let src_key = e.source.to_ascii_lowercase();
        let src_indices = self.by_source.get(&src_key).map(Vec::as_slice).unwrap_or(&[]);
        let code_indices = e
            .event_code
            .as_deref()
            .and_then(|c| self.by_source_code.get(&(src_key, c.to_ascii_lowercase())))
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        for &idx in src_indices
            .iter()
            .chain(code_indices.iter())
            .chain(self.wildcard_rules.iter())
        {
            let cr = &self.rules[idx];
            if !cr.matches(e) {
                continue;
            }
            let Some(t) = &cr.rule.threshold else {
                alerts.push(build_alert(&cr.rule, e, 1, &[], None));
                continue;
            };

            let group = e.field(&t.group_by).unwrap_or_else(|| "-".into());
            let st = self.state.entry((cr.rule.id.clone(), group.clone())).or_default();
            let window = Duration::seconds(t.window_secs);
            let distinct_val = t.distinct.as_ref().and_then(|f| e.field(f));

            st.hits.push_back((e.timestamp, distinct_val));
            while st.hits.front().is_some_and(|(ts, _)| *ts < e.timestamp - window) {
                st.hits.pop_front();
            }
            // limite de memoria por chave
            while st.hits.len() > t.count.saturating_mul(4).max(1000) {
                st.hits.pop_front();
            }

            let (value, sample): (usize, Vec<String>) = match &t.distinct {
                Some(_) => {
                    let set: HashSet<&String> = st.hits.iter().filter_map(|(_, v)| v.as_ref()).collect();
                    let mut sample: Vec<String> = set.iter().map(|s| (*s).clone()).collect();
                    sample.sort();
                    sample.truncate(20);
                    (set.len(), sample)
                }
                None => (st.hits.len(), Vec::new()),
            };

            let cooling = st.last_alert.is_some_and(|last| e.timestamp - last < window);
            if value >= t.count && !cooling {
                st.last_alert = Some(e.timestamp);
                alerts.push(build_alert(&cr.rule, e, value, &sample, Some((t, &group))));
            }
        }

        if self.state.len() > 100_000 {
            let now = Utc::now();
            self.state.retain(|_, s| s.hits.back().is_some_and(|(ts, _)| now - *ts < Duration::hours(1)));
        }
        alerts
    }
}

fn build_alert(rule: &Rule, trigger: &Event, value: usize, sample: &[String], th: Option<(&Threshold, &str)>) -> Event {
    let mut a = Event::new("corpsiem", trigger.timestamp);
    a.kind = "alert".into();
    a.category = Some("alert".into());
    a.severity = rule.severity.min(15);
    a.rule_id = Some(rule.id.clone());
    a.rule_name = Some(rule.name.clone());
    a.mitre = rule.mitre.clone();
    a.host = trigger.host.clone();
    a.src_ip = trigger.src_ip.clone();
    a.dst_ip = trigger.dst_ip.clone();
    a.dst_port = trigger.dst_port;
    a.user = trigger.user.clone();
    a.event_code = trigger.event_code.clone();
    a.action = Some("detected".into());
    a.outcome = Some("open".into());
    a.message = match th {
        Some((t, group)) => format!(
            "{}: {}={} atingiu {} {} em {}s",
            rule.name,
            t.group_by,
            group,
            value,
            t.distinct.as_deref().map(|d| format!("valores distintos de {d}")).unwrap_or("eventos".into()),
            t.window_secs
        ),
        None => format!("{}: {}", rule.name, trigger.message.chars().take(500).collect::<String>()),
    };
    a.raw = Some(json!({
        "trigger_event_id": trigger.id,
        "trigger_source": trigger.source,
        "count": value,
        "distinct_sample": sample,
        "description": rule.description,
        "response": rule.response,
    }));
    a.finalize()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::minutes_ago;

    fn rules(yaml: &str) -> Vec<Rule> {
        serde_yaml::Deserializer::from_str(yaml).map(|d| Rule::deserialize(d).unwrap()).collect()
    }

    fn fw(src: &str, port: u64, secs: i64) -> Event {
        let mut e = Event::new("pfirewall", minutes_ago(10) + Duration::seconds(secs));
        e.action = Some("drop".into());
        e.src_ip = Some(src.into());
        e.dst_port = Some(port);
        e.finalize()
    }

    const SCAN: &str = r#"
id: T-SCAN
name: Port scan
severity: 8
mitre: [T1046]
match: { source: pfirewall, action: DROP }
threshold: { group_by: src_ip, distinct: dst_port, count: 5, window_secs: 60 }
"#;

    #[test]
    fn distinct_threshold_fires_once_per_window() {
        let mut d = Detector::new(rules(SCAN)).unwrap();
        let mut alerts = vec![];
        for (i, p) in [21, 22, 23, 80, 443, 445, 3389].iter().enumerate() {
            alerts.extend(d.evaluate(&fw("192.168.10.1", *p, i as i64)));
        }
        assert_eq!(alerts.len(), 1, "cooldown deve impedir alertas repetidos");
        let a = &alerts[0];
        assert_eq!(a.kind, "alert");
        assert_eq!(a.mitre, vec!["T1046"]);
        assert_eq!(a.src_ip.as_deref(), Some("192.168.10.1"));
        // outro IP nao acumula com o primeiro
        assert!(d.evaluate(&fw("192.168.10.99", 22, 10)).is_empty());
    }

    #[test]
    fn same_port_repeated_does_not_count_as_distinct() {
        let mut d = Detector::new(rules(SCAN)).unwrap();
        let total: usize = (0..20).map(|i| d.evaluate(&fw("192.168.10.1", 80, i)).len()).sum();
        assert_eq!(total, 0);
    }

    #[test]
    fn window_expires_old_hits() {
        let mut d = Detector::new(rules(SCAN)).unwrap();
        for (i, p) in [21, 22, 23, 80].iter().enumerate() {
            assert!(d.evaluate(&fw("10.0.0.1", *p, i as i64 * 120)).is_empty());
        }
    }

    #[test]
    fn modifiers_and_lists() {
        let yaml = r#"
id: T-PS
name: Suspicious PowerShell
severity: 9
match:
  source: winevent
  event_code: [4104, 4688]
  message|contains: ["-enc", "downloadstring"]
"#;
        let mut d = Detector::new(rules(yaml)).unwrap();
        let mut e = Event::new("winevent", Utc::now());
        e.event_code = Some("4688".into());
        e.message = "powershell.exe -NoP -Enc SQBFAFgA".into();
        assert_eq!(d.evaluate(&e).len(), 1);
        e.message = "notepad.exe".into();
        assert!(d.evaluate(&e).is_empty());
        e.message = "powershell -enc x".into();
        e.event_code = Some("4624".into());
        assert!(d.evaluate(&e).is_empty());
    }

    #[test]
    fn numeric_gte() {
        let yaml = "id: T-W\nname: High wazuh\nseverity: 10\nmatch: { source: wazuh, severity|gte: 10 }\n";
        let mut d = Detector::new(rules(yaml)).unwrap();
        let mut e = Event::new("wazuh", Utc::now());
        e.severity = 12;
        assert_eq!(d.evaluate(&e).len(), 1);
        e.severity = 5;
        assert!(d.evaluate(&e).is_empty());
    }

    #[test]
    fn invalid_rules_are_rejected() {
        assert!(Detector::new(rules("id: X\nname: x\nseverity: 1\nmatch: { a|bogus: 1 }\n")).is_err());
        let dup = format!("{SCAN}\n---\n{SCAN}");
        assert!(Detector::new(rules(&dup)).is_err());
    }

    #[test]
    fn shipped_rules_compile() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("rules");
        let rules = Detector::load_dir(&dir).unwrap();
        assert!(rules.len() >= 8, "esperava as regras padrao em engine/rules");
        Detector::new(rules).unwrap();
    }
}
