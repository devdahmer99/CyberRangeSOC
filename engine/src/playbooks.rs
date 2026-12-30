//! Motor leve de Playbooks automaticos (SOAR) para o CorpSIEM.
//! Executa acoes defensivas seguras (ex.: enfileirar Active Response com guardrail,
//! registrar historico de execucao e disparar webhook) quando alertas criticos acontecem.

use std::path::Path;
use std::sync::Mutex;

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::event::Event;
use crate::xdr::{ActiveResponseRequest, XdrManager};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Playbook {
    pub id: String,
    pub name: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default)]
    pub min_severity: u64,
    #[serde(default)]
    pub mitre_any: Vec<String>,
    /// queue_block_ip | log_only
    pub action: String,
    #[serde(default = "default_auto_approve")]
    pub auto_approve: bool,
    #[serde(default = "default_ttl")]
    pub ttl_minutes: u32,
}

fn yes() -> bool {
    true
}
fn default_auto_approve() -> bool {
    false
}
fn default_ttl() -> u32 {
    15
}

#[derive(Debug, Clone, Serialize)]
pub struct PlaybookRun {
    pub timestamp: DateTime<Utc>,
    pub playbook_id: String,
    pub playbook_name: String,
    pub alert_rule: String,
    pub host: Option<String>,
    pub target_ip: Option<String>,
    pub action_taken: String,
    pub status: String, // executed | pending_approval | skipped_guardrail | logged
}

pub struct PlaybookEngine {
    playbooks: Mutex<Vec<Playbook>>,
    history: Mutex<Vec<PlaybookRun>>,
}

impl PlaybookEngine {
    pub fn load_dir(rules_dir: &Path) -> Result<Self> {
        let path = rules_dir.join("playbooks.yml");
        let list = if path.exists() {
            let raw = std::fs::read_to_string(&path)
                .with_context(|| format!("lendo {}", path.display()))?;
            serde_yaml::from_str::<Vec<Playbook>>(&raw)
                .with_context(|| format!("parseando {}", path.display()))?
        } else {
            Vec::new()
        };
        Ok(Self {
            playbooks: Mutex::new(list),
            history: Mutex::new(Vec::new()),
        })
    }

    pub fn reload(&self, rules_dir: &Path) -> Result<usize> {
        let path = rules_dir.join("playbooks.yml");
        let list = if path.exists() {
            let raw = std::fs::read_to_string(&path)?;
            serde_yaml::from_str::<Vec<Playbook>>(&raw)?
        } else {
            Vec::new()
        };
        let n = list.len();
        *self.playbooks.lock().expect("pb lock") = list;
        Ok(n)
    }

    pub fn list(&self) -> Vec<Playbook> {
        self.playbooks.lock().expect("pb lock").clone()
    }

    pub fn history(&self) -> Vec<PlaybookRun> {
        self.history.lock().expect("pb hist").iter().rev().take(100).cloned().collect()
    }

    pub fn evaluate_alert(&self, alert: &Event, xdr: &XdrManager) {
        if alert.kind != "alert" {
            return;
        }
        let pbs = self.playbooks.lock().expect("pb lock").clone();
        for pb in pbs {
            if !pb.enabled || alert.severity < pb.min_severity {
                continue;
            }
            if !pb.mitre_any.is_empty() {
                let matched = alert
                    .mitre
                    .iter()
                    .any(|m| pb.mitre_any.iter().any(|want| m.eq_ignore_ascii_case(want) || m.starts_with(want)));
                if !matched {
                    continue;
                }
            }

            let run = match pb.action.as_str() {
                "queue_block_ip" => {
                    if let (Some(ip), Some(host)) = (alert.src_ip.as_deref(), alert.host.as_deref()) {
                        match xdr.queue_active_response(ActiveResponseRequest {
                            host: host.to_string(),
                            command: "block_ip".into(),
                            target_ip: ip.to_string(),
                            ttl_minutes: pb.ttl_minutes,
                            reason: format!("[Playbook {}] {}", pb.id, alert.rule_name.clone().unwrap_or_default()),
                            approved: pb.auto_approve,
                        }) {
                            Ok(act) => PlaybookRun {
                                timestamp: Utc::now(),
                                playbook_id: pb.id.clone(),
                                playbook_name: pb.name.clone(),
                                alert_rule: alert.rule_name.clone().unwrap_or_default(),
                                host: alert.host.clone(),
                                target_ip: Some(ip.to_string()),
                                action_taken: format!("Active Response {} ({})", act.command, act.status),
                                status: if pb.auto_approve { "executed".into() } else { "pending_approval".into() },
                            },
                            Err(err) => PlaybookRun {
                                timestamp: Utc::now(),
                                playbook_id: pb.id.clone(),
                                playbook_name: pb.name.clone(),
                                alert_rule: alert.rule_name.clone().unwrap_or_default(),
                                host: alert.host.clone(),
                                target_ip: Some(ip.to_string()),
                                action_taken: format!("Guardrail impediu acao: {err}"),
                                status: "skipped_guardrail".into(),
                            },
                        }
                    } else {
                        continue;
                    }
                }
                _ => PlaybookRun {
                    timestamp: Utc::now(),
                    playbook_id: pb.id.clone(),
                    playbook_name: pb.name.clone(),
                    alert_rule: alert.rule_name.clone().unwrap_or_default(),
                    host: alert.host.clone(),
                    target_ip: alert.src_ip.clone(),
                    action_taken: "Registrado para triagem do SOC".into(),
                    status: "logged".into(),
                },
            };

            let mut hist = self.history.lock().expect("pb hist");
            hist.push(run);
            if hist.len() > 500 {
                let drain = hist.len() - 500;
                hist.drain(0..drain);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn playbook_queues_pending_approval_and_respects_guardrail() {
        let dir = tempfile::tempdir().unwrap();
        let xdr = XdrManager::open(dir.path(), dir.path()).unwrap();
        let engine = PlaybookEngine {
            playbooks: Mutex::new(vec![Playbook {
                id: "PB-1".into(),
                name: "Auto block spray".into(),
                enabled: true,
                min_severity: 9,
                mitre_any: vec!["T1110".into()],
                action: "queue_block_ip".into(),
                auto_approve: false,
                ttl_minutes: 15,
            }]),
            history: Mutex::new(Vec::new()),
        };

        let mut alert = Event::new("corpsiem", Utc::now());
        alert.kind = "alert".into();
        alert.severity = 10;
        alert.host = Some("APP01".into());
        alert.src_ip = Some("192.168.10.99".into());
        alert.mitre = vec!["T1110.003".into()];
        alert.rule_name = Some("Password spraying".into());

        engine.evaluate_alert(&alert, &xdr);
        let hist = engine.history();
        assert_eq!(hist.len(), 1);
        assert_eq!(hist[0].status, "pending_approval");
        assert_eq!(xdr.list_active_responses().len(), 1);
    }
}
