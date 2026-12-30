//! Configuracao do CorpSIEM Engine (arquivo TOML + variaveis de ambiente).

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TailSource {
    /// Caminho do arquivo monitorado (ex.: /var/ossec/logs/alerts/alerts.json ou C:\Windows\System32\LogFiles\Firewall\pfirewall.log)
    pub path: PathBuf,
    /// auto | pfirewall | winevent | wazuh | app_audit | json
    #[serde(default = "default_auto")]
    pub source: String,
    #[serde(default)]
    pub host: Option<String>,
    /// Offset de fuso horario em minutos (ex.: -180 para America/Sao_Paulo)
    #[serde(default = "default_tz")]
    pub tz_offset_minutes: i32,
    /// Se true, comeca do inicio do arquivo quando nao houver checkpoint salvo
    #[serde(default)]
    pub read_from_beginning: bool,
}

fn default_auto() -> String {
    "auto".to_string()
}

fn default_tz() -> i32 {
    -180
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineConfig {
    #[serde(default = "default_bind")]
    pub bind: String,
    #[serde(default = "default_data_dir")]
    pub data_dir: PathBuf,
    #[serde(default = "default_rules_dir")]
    pub rules_dir: PathBuf,
    #[serde(default = "default_commit_ms")]
    pub commit_interval_ms: u64,
    #[serde(default = "default_retention_days")]
    pub retention_days: i64,
    /// Chave opcional exigida no header X-Api-Key para POST /api/v1/ingest e reload
    #[serde(default)]
    pub api_key: Option<String>,
    /// Endereco opcional para listener Syslog UDP/TCP (ex.: "0.0.0.0:5514" ou "0.0.0.0:514")
    #[serde(default)]
    pub syslog_bind: Option<String>,
    /// Webhook opcional para disparo automatico de alertas (Discord/Teams/Slack/generico)
    #[serde(default)]
    pub webhook_url: Option<String>,
    #[serde(default = "default_webhook_sev")]
    pub webhook_min_severity: u64,
    /// Caminhos opcionais para certificado/chave PEM para ativar HTTPS/TLS nativo (rustls)
    #[serde(default)]
    pub tls_cert_path: Option<PathBuf>,
    #[serde(default)]
    pub tls_key_path: Option<PathBuf>,
    #[serde(default)]
    pub tail: Vec<TailSource>,
}

fn default_webhook_sev() -> u64 {
    9
}

fn default_bind() -> String {
    "127.0.0.1:9201".to_string()
}
fn default_data_dir() -> PathBuf {
    PathBuf::from("./data")
}
fn default_rules_dir() -> PathBuf {
    PathBuf::from("./rules")
}
fn default_commit_ms() -> u64 {
    1000
}
fn default_retention_days() -> i64 {
    30
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            bind: default_bind(),
            data_dir: default_data_dir(),
            rules_dir: default_rules_dir(),
            commit_interval_ms: default_commit_ms(),
            retention_days: default_retention_days(),
            api_key: None,
            syslog_bind: None,
            webhook_url: None,
            webhook_min_severity: default_webhook_sev(),
            tls_cert_path: None,
            tls_key_path: None,
            tail: Vec::new(),
        }
    }
}

impl EngineConfig {
    pub fn load(path: Option<&Path>) -> Result<Self> {
        let mut cfg = match path {
            Some(p) if p.exists() => {
                let raw = std::fs::read_to_string(p)
                    .with_context(|| format!("lendo config {}", p.display()))?;
                toml::from_str(&raw)
                    .with_context(|| format!("parseando config {}", p.display()))?
            }
            _ => Self::default(),
        };

        if let Ok(v) = std::env::var("CORPSIEM_BIND") {
            if !v.trim().is_empty() {
                cfg.bind = v;
            }
        }
        if let Ok(v) = std::env::var("CORPSIEM_DATA_DIR") {
            if !v.trim().is_empty() {
                cfg.data_dir = PathBuf::from(v);
            }
        }
        if let Ok(v) = std::env::var("CORPSIEM_RULES_DIR") {
            if !v.trim().is_empty() {
                cfg.rules_dir = PathBuf::from(v);
            }
        }
        if let Ok(v) = std::env::var("CORPSIEM_API_KEY") {
            if !v.trim().is_empty() {
                cfg.api_key = Some(v);
            }
        }
        if let Ok(v) = std::env::var("CORPSIEM_SYSLOG_BIND") {
            if !v.trim().is_empty() {
                cfg.syslog_bind = Some(v);
            }
        }
        if let Ok(v) = std::env::var("CORPSIEM_WEBHOOK_URL") {
            if !v.trim().is_empty() {
                cfg.webhook_url = Some(v);
            }
        }
        if let Ok(v) = std::env::var("CORPSIEM_TLS_CERT") {
            if !v.trim().is_empty() {
                cfg.tls_cert_path = Some(PathBuf::from(v));
            }
        }
        if let Ok(v) = std::env::var("CORPSIEM_TLS_KEY") {
            if !v.trim().is_empty() {
                cfg.tls_key_path = Some(PathBuf::from(v));
            }
        }
        Ok(cfg)
    }
}
