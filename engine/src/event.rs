use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Evento normalizado do CorpSIEM (inspirado no ECS, mas enxuto).
/// Todo dado que entra (pfirewall, Windows Events, Wazuh, auditoria dos apps) vira um `Event`.
/// Alertas gerados pelo motor de deteccao tambem sao `Event` com `kind = "alert"`.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct Event {
    #[serde(default)]
    pub id: String,
    pub timestamp: DateTime<Utc>,
    #[serde(default)]
    pub ingested_at: DateTime<Utc>,
    /// "event" ou "alert"
    #[serde(default = "default_kind")]
    pub kind: String,
    /// pfirewall | winevent | wazuh | app_audit | json | raw | corpsiem
    #[serde(default)]
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// network | authentication | process | iam | web | alert | other
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    /// success | failure | blocked | denied | unknown
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
    /// 0..15 (mesma escala do Wazuh)
    #[serde(default)]
    pub severity: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_port: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_port: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// Ex.: Event ID do Windows (4625), id da regra Wazuh etc.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mitre: Vec<String>,
    #[serde(default)]
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw: Option<serde_json::Value>,
}

fn default_kind() -> String {
    "event".to_string()
}

impl Event {
    pub fn new(source: &str, timestamp: DateTime<Utc>) -> Self {
        Self {
            timestamp,
            kind: default_kind(),
            source: source.to_string(),
            ..Default::default()
        }
    }

    /// Completa campos de controle (id, ingested_at, kind).
    pub fn finalize(mut self) -> Self {
        if self.id.is_empty() {
            self.id = uuid::Uuid::new_v4().to_string();
        }
        self.ingested_at = Utc::now();
        if self.kind.is_empty() {
            self.kind = default_kind();
        }
        self
    }

    /// Acesso generico a campos por nome (usado pelo motor de regras).
    pub fn field(&self, name: &str) -> Option<String> {
        match name {
            "id" => Some(self.id.clone()),
            "kind" => Some(self.kind.clone()),
            "source" => Some(self.source.clone()),
            "host" => self.host.clone(),
            "category" => self.category.clone(),
            "action" => self.action.clone(),
            "outcome" => self.outcome.clone(),
            "severity" => Some(self.severity.to_string()),
            "src_ip" => self.src_ip.clone(),
            "dst_ip" => self.dst_ip.clone(),
            "src_port" => self.src_port.map(|p| p.to_string()),
            "dst_port" => self.dst_port.map(|p| p.to_string()),
            "protocol" => self.protocol.clone(),
            "user" => self.user.clone(),
            "event_code" => self.event_code.clone(),
            "rule_id" => self.rule_id.clone(),
            "rule_name" => self.rule_name.clone(),
            "mitre" => (!self.mitre.is_empty()).then(|| self.mitre.join(",")),
            "message" => Some(self.message.clone()),
            _ => None,
        }
    }
}
