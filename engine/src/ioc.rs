//! Motor offline de Threat Intelligence (IOCs: IPs, dominios e hashes SHA-256).
//! Carrega `rules/iocs.yml` e cruza em streaming cada evento e hash FIM.

use std::collections::HashMap;
use std::path::Path;

use anyhow::{Context, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::event::Event;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IocEntry {
    /// ip | domain | sha256
    pub indicator_type: String,
    pub value: String,
    #[serde(default)]
    pub threat: String,
    #[serde(default = "default_sev")]
    pub severity: u64,
    #[serde(default)]
    pub mitre: Vec<String>,
}

fn default_sev() -> u64 {
    10
}

#[derive(Debug, Default)]
pub struct IocMatcher {
    ips: HashMap<String, IocEntry>,
    domains: HashMap<String, IocEntry>,
    hashes: HashMap<String, IocEntry>,
    all: Vec<IocEntry>,
}

impl IocMatcher {
    pub fn load_dir(rules_dir: &Path) -> Result<Self> {
        let path = rules_dir.join("iocs.yml");
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = std::fs::read_to_string(&path)
            .with_context(|| format!("lendo {}", path.display()))?;
        let entries: Vec<IocEntry> = serde_yaml::from_str(&raw)
            .with_context(|| format!("parseando {}", path.display()))?;
        Ok(Self::from_entries(entries))
    }

    pub fn from_entries(entries: Vec<IocEntry>) -> Self {
        let mut m = Self::default();
        for e in entries {
            let val = e.value.trim().to_ascii_lowercase();
            if val.is_empty() {
                continue;
            }
            match e.indicator_type.trim().to_ascii_lowercase().as_str() {
                "ip" => {
                    m.ips.insert(val, e.clone());
                }
                "domain" => {
                    m.domains.insert(val, e.clone());
                }
                "sha256" | "hash" => {
                    m.hashes.insert(val, e.clone());
                }
                _ => continue,
            }
            m.all.push(e);
        }
        m
    }

    pub fn len(&self) -> usize {
        self.all.len()
    }

    pub fn entries(&self) -> &[IocEntry] {
        &self.all
    }

    pub fn evaluate(&self, ev: &Event) -> Vec<Event> {
        if ev.kind == "alert" || self.all.is_empty() {
            return Vec::new();
        }
        let mut alerts = Vec::new();

        // 1. IPs
        for candidate in [ev.src_ip.as_deref(), ev.dst_ip.as_deref()].into_iter().flatten() {
            let key = candidate.trim().to_ascii_lowercase();
            if let Some(ioc) = self.ips.get(&key) {
                alerts.push(build_ioc_alert(ev, ioc, candidate));
            }
        }

        // 2. Dominios e hashes presentes na mensagem ou raw JSON
        let msg_l = ev.message.to_ascii_lowercase();
        for (dom, ioc) in &self.domains {
            if msg_l.contains(dom) {
                alerts.push(build_ioc_alert(ev, ioc, dom));
            }
        }

        let raw_l = ev
            .raw
            .as_ref()
            .map(|v| v.to_string().to_ascii_lowercase())
            .unwrap_or_default();
        for (hash, ioc) in &self.hashes {
            if msg_l.contains(hash) || (!raw_l.is_empty() && raw_l.contains(hash)) {
                alerts.push(build_ioc_alert(ev, ioc, hash));
            }
        }

        alerts
    }
}

fn build_ioc_alert(trigger: &Event, ioc: &IocEntry, matched: &str) -> Event {
    let mut a = Event::new("corpsiem-ioc", Utc::now());
    a.kind = "alert".into();
    a.category = Some("threat_intel".into());
    a.action = Some("ioc_match".into());
    a.outcome = Some("open".into());
    a.severity = ioc.severity.clamp(1, 15);
    a.rule_id = Some(format!("CSIEM-IOC-{}", ioc.indicator_type.to_ascii_uppercase()));
    a.rule_name = Some(format!("IOC Match ({}): {}", ioc.indicator_type, matched));
    a.mitre = if ioc.mitre.is_empty() {
        vec!["T1071".into()]
    } else {
        ioc.mitre.clone()
    };
    a.host = trigger.host.clone();
    a.src_ip = trigger.src_ip.clone();
    a.dst_ip = trigger.dst_ip.clone();
    a.user = trigger.user.clone();
    a.message = format!(
        "Indicador de comprometimento detectado ({}): '{}' — {}",
        ioc.indicator_type, matched, ioc.threat
    );
    a.raw = Some(json!({
        "ioc": ioc,
        "matched": matched,
        "trigger_event_id": trigger.id,
        "trigger_source": trigger.source,
        "response": "Isole o host/IP envolvido, bloqueie o indicador no firewall e investigue conexões e processos relacionados."
    }));
    a.finalize()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ioc_matcher_detects_ip_domain_and_sha256() {
        let matcher = IocMatcher::from_entries(vec![
            IocEntry {
                indicator_type: "ip".into(),
                value: "198.51.100.42".into(),
                threat: "C2 Lab Test".into(),
                severity: 12,
                mitre: vec!["T1071.001".into()],
            },
            IocEntry {
                indicator_type: "domain".into(),
                value: "malware-test.corp.invalid".into(),
                threat: "DNS Sinkhole Test".into(),
                severity: 10,
                mitre: vec!["T1071.004".into()],
            },
            IocEntry {
                indicator_type: "sha256".into(),
                value: "deadbeefcafebabe0011223344556677".into(),
                threat: "Webshell Demo Hash".into(),
                severity: 13,
                mitre: vec!["T1505.003".into()],
            },
        ]);

        let mut e1 = Event::new("pfirewall", Utc::now());
        e1.dst_ip = Some("198.51.100.42".into());
        assert_eq!(matcher.evaluate(&e1).len(), 1);

        let mut e2 = Event::new("winevent", Utc::now());
        e2.message = "DNS query malware-test.corp.invalid".into();
        assert_eq!(matcher.evaluate(&e2).len(), 1);

        let mut e3 = Event::new("fim", Utc::now());
        e3.raw = Some(json!({ "new_sha256": "deadbeefcafebabe0011223344556677" }));
        assert_eq!(matcher.evaluate(&e3).len(), 1);
    }
}
