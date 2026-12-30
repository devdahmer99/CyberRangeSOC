//! Subsistema XDR do CorpSIEM Engine (paridade e evolucao sobre o Wazuh):
//! 1. Registro de Agentes & Heartbeat (telemetria de host + status online/stale/offline)
//! 2. FIM (File & Registry Integrity Monitoring) com baseline SHA-256 persistente e diff automatico
//! 3. SCA (Security Configuration Assessment / CIS Hardening Score por host)
//! 4. Syscollector + Motor Offline de Vulnerabilidades (comparacao de versao semver contra catalogo CVE)
//! 5. Correlacao Multi-Estagio (Kill-Chain Incidents agrupando taticas MITRE ATT&CK)
//! 6. Active Response Controlado (com whitelist de infraestrutura e aprovacao do operador)

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use anyhow::{Context, Result};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::event::Event;

// ============================================================================
// 1. AGENTES & HEARTBEAT
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentHeartbeat {
    pub host: String,
    #[serde(default)]
    pub ip: Option<String>,
    #[serde(default)]
    pub os: Option<String>,
    #[serde(default)]
    pub os_version: Option<String>,
    #[serde(default)]
    pub domain: Option<String>,
    /// Ex.: DomainController | AppServer | Workstation | LinuxHost
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub agent_version: Option<String>,
    #[serde(default)]
    pub cpu_percent: Option<f32>,
    #[serde(default)]
    pub ram_total_mb: Option<u64>,
    #[serde(default)]
    pub ram_used_mb: Option<u64>,
    #[serde(default)]
    pub disk_free_gb: Option<f32>,
    #[serde(default)]
    pub active_response_enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentRecord {
    pub host: String,
    pub ip: Option<String>,
    pub os: Option<String>,
    pub os_version: Option<String>,
    pub domain: Option<String>,
    pub role: Option<String>,
    pub agent_version: Option<String>,
    pub cpu_percent: Option<f32>,
    pub ram_total_mb: Option<u64>,
    pub ram_used_mb: Option<u64>,
    pub disk_free_gb: Option<f32>,
    pub active_response_enabled: bool,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub sca_score: Option<u8>,
    #[serde(default)]
    pub vuln_count: usize,
    #[serde(default)]
    pub fim_tracked: usize,
    #[serde(default)]
    pub isolated: bool,
    #[serde(default)]
    pub isolation_since: Option<DateTime<Utc>>,
    #[serde(default)]
    pub isolation_reason: Option<String>,
    #[serde(default)]
    pub isolation_by: Option<String>,
}

// ============================================================================
// 2. FIM — FILE & REGISTRY INTEGRITY MONITORING
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FimItem {
    pub path: String,
    /// file | registry
    #[serde(default = "default_file_kind")]
    pub item_type: String,
    pub sha256: String,
    #[serde(default)]
    pub size: Option<u64>,
    #[serde(default)]
    pub modified_at: Option<String>,
}

fn default_file_kind() -> String {
    "file".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FimSnapshotRequest {
    pub host: String,
    /// Se true, itens ausentes em relacao ao ultimo snapshot completo da mesma raiz sao marcados como deleted
    #[serde(default = "default_true")]
    pub full_snapshot: bool,
    pub items: Vec<FimItem>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FimChangeRecord {
    pub id: String,
    pub timestamp: DateTime<Utc>,
    pub host: String,
    pub path: String,
    pub item_type: String,
    /// added | modified | deleted
    pub change: String,
    pub old_sha256: Option<String>,
    pub new_sha256: Option<String>,
    pub size: Option<u64>,
    pub severity: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FimReportResponse {
    pub baseline_initialized: bool,
    pub tracked_items: usize,
    pub added: usize,
    pub modified: usize,
    pub deleted: usize,
    pub generated_alerts: usize,
}

// ============================================================================
// 3. SCA — SECURITY CONFIGURATION ASSESSMENT (CIS / HARDENING)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScaCheckResult {
    pub id: String,
    pub title: String,
    pub category: String,
    pub passed: bool,
    #[serde(default)]
    pub severity: Option<String>, // low | medium | high | critical
    #[serde(default)]
    pub current_value: Option<String>,
    #[serde(default)]
    pub expected_value: Option<String>,
    #[serde(default)]
    pub remediation: Option<String>,
    #[serde(default)]
    pub mitre: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScaSubmission {
    pub host: String,
    #[serde(default = "default_policy_name")]
    pub policy: String,
    pub checks: Vec<ScaCheckResult>,
}

fn default_policy_name() -> String {
    "CorpSec Windows Hardening Baseline v1".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScaHostReport {
    pub host: String,
    pub policy: String,
    pub evaluated_at: DateTime<Utc>,
    pub total_checks: usize,
    pub passed_checks: usize,
    pub failed_checks: usize,
    pub score_percent: u8,
    pub checks: Vec<ScaCheckResult>,
}

// ============================================================================
// 4. SYSCOLLECTOR & OFFLINE CVE VULNERABILITY MATCHING
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SoftwarePackage {
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub vendor: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListeningService {
    pub port: u16,
    pub protocol: String,
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub process: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostInventorySubmission {
    pub host: String,
    #[serde(default)]
    pub os: Option<String>,
    #[serde(default)]
    pub os_build: Option<String>,
    #[serde(default)]
    pub hotfixes: Vec<String>,
    #[serde(default)]
    pub packages: Vec<SoftwarePackage>,
    #[serde(default)]
    pub listening_ports: Vec<ListeningService>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CveRule {
    pub cve: String,
    pub product_contains: String,
    /// Versao corrigida minima (versoes estritamente menores sao vulneraveis)
    pub fixed_version: String,
    /// Se informado, so afeta pacotes da mesma familia/major prefix (ex.: "8.0" ou "2.")
    #[serde(default)]
    pub branch_prefix: Option<String>,
    pub cvss: f32,
    pub severity: String, // CRITICAL | HIGH | MEDIUM | LOW
    #[serde(default)]
    pub kev: bool,
    pub description: String,
    pub remediation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VulnerabilityFinding {
    pub host: String,
    pub cve: String,
    pub package_name: String,
    pub installed_version: String,
    pub fixed_version: String,
    pub cvss: f32,
    pub severity: String,
    pub kev: bool,
    pub description: String,
    pub remediation: String,
    pub detected_at: DateTime<Utc>,
}

// ============================================================================
// 5. CORRELACAO MULTI-ESTAGIO (KILL-CHAIN INCIDENTS)
// ============================================================================

#[derive(Debug, Clone, Serialize)]
pub struct CorrelatedIncident {
    pub id: String,
    pub title: String,
    pub severity: u64,
    pub risk_score: u64,
    pub primary_actor: String,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub alert_count: usize,
    pub tactics: Vec<String>,
    pub mitre_techniques: Vec<String>,
    pub affected_hosts: Vec<String>,
    pub affected_users: Vec<String>,
    pub rules_triggered: Vec<String>,
    pub summary: String,
    pub recommended_actions: Vec<String>,
}

// ============================================================================
// 6. ACTIVE RESPONSE CONTROLADO
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveResponseRequest {
    pub host: String,
    /// block_ip | unblock_ip
    pub command: String,
    pub target_ip: String,
    #[serde(default = "default_ttl")]
    pub ttl_minutes: u32,
    #[serde(default)]
    pub reason: String,
    /// Se true, ja entra como "queued" (aprovado pelo operador na UI); se false, "pending_approval"
    #[serde(default)]
    pub approved: bool,
}

fn default_ttl() -> u32 {
    15
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveResponseAction {
    pub id: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub host: String,
    pub command: String,
    pub target_ip: String,
    pub ttl_minutes: u32,
    pub reason: String,
    /// pending_approval | queued | delivered | executed | failed | canceled
    pub status: String,
    #[serde(default)]
    pub agent_output: Option<String>,
    #[serde(default)]
    pub signature: Option<String>,
}

// ============================================================================
// PERSISTENCIA E MOTOR XDR
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertSuppression {
    pub id: String,
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub rule_id: Option<String>,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub src_ip: Option<String>,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostIsolationRequest {
    pub host: String,
    pub isolate: bool,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub requested_by: Option<String>,
    /// Obrigatorio true para Domain Controllers (ex.: DC01)
    #[serde(default)]
    pub confirm_critical_host: bool,
    /// IP do servidor SIEM que deve permanecer liberado na quarentena
    #[serde(default)]
    pub allow_siem_ip: Option<String>,
    /// Dead-man switch opcional: 0 = manual ate liberar, >0 = auto-libera se perder contato por X min
    #[serde(default)]
    pub ttl_minutes: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForensicsTaskRequest {
    pub host: String,
    /// collect_processes | collect_connections | collect_persistence | hash_file | quarantine_file | kill_process
    pub action: String,
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub requested_by: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForensicsTask {
    pub id: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub host: String,
    pub action: String,
    #[serde(default)]
    pub target: Option<String>,
    pub reason: String,
    pub requested_by: String,
    /// queued | delivered | completed | failed
    pub status: String,
    #[serde(default)]
    pub result: Option<serde_json::Value>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub signature: Option<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct PersistedXdrState {
    agents: BTreeMap<String, AgentRecord>,
    /// host -> (path -> FimItem)
    fim_baselines: HashMap<String, HashMap<String, FimItem>>,
    fim_changes: Vec<FimChangeRecord>,
    sca_reports: BTreeMap<String, ScaHostReport>,
    inventories: BTreeMap<String, HostInventorySubmission>,
    vulnerabilities: Vec<VulnerabilityFinding>,
    active_responses: Vec<ActiveResponseAction>,
    #[serde(default)]
    suppressions: Vec<AlertSuppression>,
    #[serde(default)]
    forensics_tasks: Vec<ForensicsTask>,
}

/// Assinatura HMAC-SHA256 (RFC 2104) usando `sha2` ja presente no projeto.
pub fn hmac_sha256_hex(secret: &str, message: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut key = [0u8; 64];
    let raw = secret.as_bytes();
    if raw.len() > 64 {
        let h = Sha256::digest(raw);
        key[..32].copy_from_slice(&h);
    } else {
        key[..raw.len()].copy_from_slice(raw);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= key[i];
        opad[i] ^= key[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message.as_bytes());
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    hex::encode(outer.finalize())
}

pub struct XdrManager {
    state_file: PathBuf,
    cve_catalog: Mutex<Vec<CveRule>>,
    protected_ips: BTreeSet<String>,
    command_secret: Option<String>,
    state: Mutex<PersistedXdrState>,
}

impl XdrManager {
    pub fn open(data_dir: &Path, rules_dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(data_dir)?;
        let state_file = data_dir.join("xdr-state.json");
        let state: PersistedXdrState = std::fs::read_to_string(&state_file)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();

        let cve_catalog = Self::load_cve_catalog(rules_dir)?;
        let command_secret = std::env::var("CORPSIEM_COMMAND_SECRET")
            .ok()
            .filter(|s| !s.trim().is_empty());

        // IPs criticos do lab que NUNCA podem ser bloqueados via Active Response
        let protected_ips = ["127.0.0.1", "::1", "0.0.0.0", "192.168.10.10", "192.168.10.20"]
            .into_iter()
            .map(String::from)
            .collect();

        Ok(Self {
            state_file,
            cve_catalog: Mutex::new(cve_catalog),
            protected_ips,
            command_secret,
            state: Mutex::new(state),
        })
    }

    fn sign_cmd(&self, payload: &str) -> Option<String> {
        self.command_secret.as_deref().map(|s| hmac_sha256_hex(s, payload))
    }

    pub fn load_cve_catalog(rules_dir: &Path) -> Result<Vec<CveRule>> {
        if !rules_dir.exists() {
            return Ok(Vec::new());
        }
        let mut paths: Vec<PathBuf> = std::fs::read_dir(rules_dir)?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| {
                let is_yaml = matches!(p.extension().and_then(|x| x.to_str()), Some("yml" | "yaml"));
                let fname = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
                is_yaml && fname.starts_with("cve-")
            })
            .collect();
        paths.sort();

        let mut seen = BTreeSet::new();
        let mut all = Vec::new();
        for path in paths {
            let raw = std::fs::read_to_string(&path)
                .with_context(|| format!("lendo {}", path.display()))?;
            let rules: Vec<CveRule> = serde_yaml::from_str(&raw)
                .with_context(|| format!("parseando {}", path.display()))?;
            for r in rules {
                if seen.insert(r.cve.clone()) {
                    all.push(r);
                }
            }
        }
        Ok(all)
    }

    pub fn cve_count(&self) -> usize {
        self.cve_catalog.lock().expect("cve lock").len()
    }

    pub fn reload_cves(&self, rules_dir: &Path) -> Result<usize> {
        let cves = Self::load_cve_catalog(rules_dir)?;
        let n = cves.len();
        *self.cve_catalog.lock().expect("cve lock") = cves;
        Ok(n)
    }

    fn persist(state_file: &Path, st: &PersistedXdrState) {
        if let Ok(raw) = serde_json::to_string_pretty(st) {
            let _ = std::fs::write(state_file, raw);
        }
    }

    // ---------------- Agentes ----------------

    pub fn record_heartbeat(&self, hb: AgentHeartbeat) -> AgentRecord {
        let now = Utc::now();
        let mut st = self.state.lock().expect("xdr lock");
        let host_key = hb.host.to_ascii_uppercase();
        let sca_score = st.sca_reports.get(&host_key).map(|r| r.score_percent);
        let vuln_count = st.vulnerabilities.iter().filter(|v| v.host.eq_ignore_ascii_case(&host_key)).count();
        let fim_tracked = st.fim_baselines.get(&host_key).map(|m| m.len()).unwrap_or(0);

        let entry = st.agents.entry(host_key.clone()).or_insert_with(|| AgentRecord {
            host: host_key.clone(),
            ip: None,
            os: None,
            os_version: None,
            domain: None,
            role: None,
            agent_version: None,
            cpu_percent: None,
            ram_total_mb: None,
            ram_used_mb: None,
            disk_free_gb: None,
            active_response_enabled: false,
            first_seen: now,
            last_seen: now,
            status: "online".into(),
            sca_score: None,
            vuln_count: 0,
            fim_tracked: 0,
            isolated: false,
            isolation_since: None,
            isolation_reason: None,
            isolation_by: None,
        });

        if hb.ip.is_some() { entry.ip = hb.ip; }
        if hb.os.is_some() { entry.os = hb.os; }
        if hb.os_version.is_some() { entry.os_version = hb.os_version; }
        if hb.domain.is_some() { entry.domain = hb.domain; }
        if hb.role.is_some() { entry.role = hb.role; }
        if hb.agent_version.is_some() { entry.agent_version = hb.agent_version; }
        if hb.cpu_percent.is_some() { entry.cpu_percent = hb.cpu_percent; }
        if hb.ram_total_mb.is_some() { entry.ram_total_mb = hb.ram_total_mb; }
        if hb.ram_used_mb.is_some() { entry.ram_used_mb = hb.ram_used_mb; }
        if hb.disk_free_gb.is_some() { entry.disk_free_gb = hb.disk_free_gb; }
        entry.active_response_enabled = hb.active_response_enabled;
        entry.last_seen = now;
        entry.status = "online".into();
        entry.sca_score = sca_score;
        entry.vuln_count = vuln_count;
        entry.fim_tracked = fim_tracked;

        let out = entry.clone();
        Self::persist(&self.state_file, &st);
        out
    }

    pub fn list_agents(&self) -> Vec<AgentRecord> {
        let now = Utc::now();
        let st = self.state.lock().expect("xdr lock");
        st.agents
            .values()
            .map(|a| {
                let mut copy = a.clone();
                let age = (now - a.last_seen).num_seconds();
                copy.status = if age <= 45 {
                    "online".into()
                } else if age <= 300 {
                    "stale".into()
                } else {
                    "offline".into()
                };
                copy.sca_score = st.sca_reports.get(&a.host).map(|r| r.score_percent);
                copy.vuln_count = st.vulnerabilities.iter().filter(|v| v.host == a.host).count();
                copy.fim_tracked = st.fim_baselines.get(&a.host).map(|m| m.len()).unwrap_or(0);
                copy
            })
            .collect()
    }

    // ---------------- FIM ----------------

    /// Processa um snapshot FIM. Na primeira execucao do host cria a baseline sem gerar tempestade de alertas.
    /// Nas execucoes seguintes retorna (resumo, eventos normalizados para indexacao/deteccao).
    pub fn process_fim(&self, req: FimSnapshotRequest) -> (FimReportResponse, Vec<Event>) {
        let now = Utc::now();
        let host = req.host.to_ascii_uppercase();
        let mut st = self.state.lock().expect("xdr lock");

        if !st.fim_baselines.contains_key(&host) {
            let mut base = HashMap::new();
            for item in req.items {
                base.insert(item.path.clone(), item);
            }
            let tracked = base.len();
            st.fim_baselines.insert(host, base);
            Self::persist(&self.state_file, &st);
            return (
                FimReportResponse {
                    baseline_initialized: true,
                    tracked_items: tracked,
                    added: 0,
                    modified: 0,
                    deleted: 0,
                    generated_alerts: 0,
                },
                Vec::new(),
            );
        }

        let mut added = 0usize;
        let mut modified = 0usize;
        let mut deleted = 0usize;
        let mut events = Vec::new();
        let mut new_changes = Vec::new();

        {
            let baseline = st.fim_baselines.get_mut(&host).expect("baseline exists");
            let mut seen_paths = BTreeSet::new();

            for item in req.items {
                seen_paths.insert(item.path.clone());
                match baseline.get(&item.path) {
                    None => {
                        added += 1;
                        let sev = fim_severity(&item.path, &item.item_type, "added");
                        let rec = FimChangeRecord {
                            id: uuid::Uuid::new_v4().to_string(),
                            timestamp: now,
                            host: host.clone(),
                            path: item.path.clone(),
                            item_type: item.item_type.clone(),
                            change: "added".into(),
                            old_sha256: None,
                            new_sha256: Some(item.sha256.clone()),
                            size: item.size,
                            severity: sev,
                        };
                        events.push(fim_to_event(&rec));
                        new_changes.push(rec);
                        baseline.insert(item.path.clone(), item);
                    }
                    Some(prev) if prev.sha256 != item.sha256 => {
                        modified += 1;
                        let sev = fim_severity(&item.path, &item.item_type, "modified");
                        let rec = FimChangeRecord {
                            id: uuid::Uuid::new_v4().to_string(),
                            timestamp: now,
                            host: host.clone(),
                            path: item.path.clone(),
                            item_type: item.item_type.clone(),
                            change: "modified".into(),
                            old_sha256: Some(prev.sha256.clone()),
                            new_sha256: Some(item.sha256.clone()),
                            size: item.size,
                            severity: sev,
                        };
                        events.push(fim_to_event(&rec));
                        new_changes.push(rec);
                        baseline.insert(item.path.clone(), item);
                    }
                    Some(_) => {}
                }
            }

            if req.full_snapshot {
                let removed_keys: Vec<String> = baseline
                    .keys()
                    .filter(|k| !seen_paths.contains(*k))
                    .cloned()
                    .collect();
                for k in removed_keys {
                    if let Some(prev) = baseline.remove(&k) {
                        deleted += 1;
                        let sev = fim_severity(&prev.path, &prev.item_type, "deleted");
                        let rec = FimChangeRecord {
                            id: uuid::Uuid::new_v4().to_string(),
                            timestamp: now,
                            host: host.clone(),
                            path: prev.path,
                            item_type: prev.item_type,
                            change: "deleted".into(),
                            old_sha256: Some(prev.sha256),
                            new_sha256: None,
                            size: prev.size,
                            severity: sev,
                        };
                        events.push(fim_to_event(&rec));
                        new_changes.push(rec);
                    }
                }
            }
        }

        let tracked = st.fim_baselines.get(&host).map(|b| b.len()).unwrap_or(0);
        st.fim_changes.extend(new_changes);
        if st.fim_changes.len() > 2000 {
            let drain = st.fim_changes.len() - 2000;
            st.fim_changes.drain(0..drain);
        }
        Self::persist(&self.state_file, &st);

        (
            FimReportResponse {
                baseline_initialized: false,
                tracked_items: tracked,
                added,
                modified,
                deleted,
                generated_alerts: 0,
            },
            events,
        )
    }

    pub fn list_fim_changes(&self, host: Option<&str>, limit: usize) -> Vec<FimChangeRecord> {
        let st = self.state.lock().expect("xdr lock");
        st.fim_changes
            .iter()
            .rev()
            .filter(|c| host.map(|h| c.host.eq_ignore_ascii_case(h)).unwrap_or(true))
            .take(limit.clamp(1, 500))
            .cloned()
            .collect()
    }

    // ---------------- SCA ----------------

    pub fn submit_sca(&self, sub: ScaSubmission) -> (ScaHostReport, Vec<Event>) {
        let host = sub.host.to_ascii_uppercase();
        let total = sub.checks.len();
        let passed = sub.checks.iter().filter(|c| c.passed).count();
        let failed = total.saturating_sub(passed);
        let score = if total > 0 {
            ((passed as f64 * 100.0) / total as f64).round() as u8
        } else {
            100
        };

        let report = ScaHostReport {
            host: host.clone(),
            policy: sub.policy,
            evaluated_at: Utc::now(),
            total_checks: total,
            passed_checks: passed,
            failed_checks: failed,
            score_percent: score,
            checks: sub.checks,
        };

        let mut events = Vec::new();
        for chk in report.checks.iter().filter(|c| !c.passed) {
            let sev_num = match chk.severity.as_deref().map(|s| s.to_ascii_lowercase()).as_deref() {
                Some("critical") => 9,
                Some("high") => 7,
                Some("medium") => 5,
                _ => 3,
            };
            let mut ev = Event::new("sca", report.evaluated_at);
            ev.host = Some(host.clone());
            ev.category = Some("compliance".into());
            ev.action = Some("check_failed".into());
            ev.outcome = Some("failure".into());
            ev.event_code = Some(chk.id.clone());
            ev.severity = sev_num;
            if let Some(m) = &chk.mitre {
                ev.mitre = vec![m.clone()];
            }
            ev.message = format!(
                "[SCA FAIL] {} ({}) — atual='{}', esperado='{}'",
                chk.title,
                chk.id,
                chk.current_value.as_deref().unwrap_or("-"),
                chk.expected_value.as_deref().unwrap_or("-")
            );
            ev.raw = Some(serde_json::to_value(chk).unwrap_or(json!({})));
            events.push(ev);
        }

        let mut st = self.state.lock().expect("xdr lock");
        st.sca_reports.insert(host, report.clone());
        Self::persist(&self.state_file, &st);
        (report, events)
    }

    pub fn list_sca(&self) -> Vec<ScaHostReport> {
        let st = self.state.lock().expect("xdr lock");
        st.sca_reports.values().cloned().collect()
    }

    // ---------------- Syscollector & CVE Scanner ----------------

    pub fn submit_inventory(&self, mut inv: HostInventorySubmission) -> Vec<VulnerabilityFinding> {
        let host = inv.host.to_ascii_uppercase();
        inv.host = host.clone();
        let now = Utc::now();

        let catalog = self.cve_catalog.lock().expect("cve lock").clone();
        let mut findings = Vec::new();

        for pkg in &inv.packages {
            let pkg_l = pkg.name.to_ascii_lowercase();
            for rule in &catalog {
                if !pkg_l.contains(&rule.product_contains.to_ascii_lowercase()) {
                    continue;
                }
                if let Some(prefix) = &rule.branch_prefix {
                    if !pkg.version.trim().starts_with(prefix) {
                        continue;
                    }
                }
                if is_version_less(&pkg.version, &rule.fixed_version) {
                    findings.push(VulnerabilityFinding {
                        host: host.clone(),
                        cve: rule.cve.clone(),
                        package_name: pkg.name.clone(),
                        installed_version: pkg.version.clone(),
                        fixed_version: rule.fixed_version.clone(),
                        cvss: rule.cvss,
                        severity: rule.severity.clone(),
                        kev: rule.kev,
                        description: rule.description.clone(),
                        remediation: rule.remediation.clone(),
                        detected_at: now,
                    });
                }
            }
        }

        let mut st = self.state.lock().expect("xdr lock");
        st.inventories.insert(host.clone(), inv);
        st.vulnerabilities.retain(|v| v.host != host);
        st.vulnerabilities.extend(findings.clone());
        Self::persist(&self.state_file, &st);
        findings
    }

    pub fn list_vulnerabilities(&self, host: Option<&str>) -> Vec<VulnerabilityFinding> {
        let st = self.state.lock().expect("xdr lock");
        let mut list: Vec<VulnerabilityFinding> = st
            .vulnerabilities
            .iter()
            .filter(|v| host.map(|h| v.host.eq_ignore_ascii_case(h)).unwrap_or(true))
            .cloned()
            .collect();
        list.sort_by(|a, b| b.cvss.partial_cmp(&a.cvss).unwrap_or(std::cmp::Ordering::Equal));
        list
    }

    pub fn list_inventories(&self) -> Vec<HostInventorySubmission> {
        let st = self.state.lock().expect("xdr lock");
        st.inventories.values().cloned().collect()
    }

    // ---------------- Active Response ----------------

    pub fn queue_active_response(&self, req: ActiveResponseRequest) -> Result<ActiveResponseAction> {
        let ip = req.target_ip.trim().to_string();
        anyhow::ensure!(!ip.is_empty(), "target_ip obrigatorio");
        anyhow::ensure!(
            ip.parse::<std::net::IpAddr>().is_ok(),
            "target_ip invalido: '{ip}'"
        );
        if self.protected_ips.contains(&ip) {
            anyhow::bail!(
                "Operacao bloqueada por guardrail: '{ip}' faz parte da infraestrutura protegida (DC01/APP01/loopback)"
            );
        }
        anyhow::ensure!(
            matches!(req.command.as_str(), "block_ip" | "unblock_ip"),
            "Comando invalido '{}' (use block_ip ou unblock_ip)",
            req.command
        );

        let now = Utc::now();
        let id = uuid::Uuid::new_v4().to_string();
        let host_up = req.host.to_ascii_uppercase();
        let sig = self.sign_cmd(&format!("{id}|{host_up}|{}|{ip}", req.command));
        let action = ActiveResponseAction {
            id,
            created_at: now,
            updated_at: now,
            host: host_up,
            command: req.command,
            target_ip: ip,
            ttl_minutes: req.ttl_minutes.clamp(1, 1440),
            reason: if req.reason.is_empty() {
                "Acionado via console CorpSIEM".into()
            } else {
                req.reason
            },
            status: if req.approved {
                "queued".into()
            } else {
                "pending_approval".into()
            },
            agent_output: None,
            signature: sig,
        };

        let mut st = self.state.lock().expect("xdr lock");
        st.active_responses.push(action.clone());
        Self::persist(&self.state_file, &st);
        Ok(action)
    }

    pub fn approve_or_cancel_ar(&self, id: &str, approve: bool) -> Result<ActiveResponseAction> {
        let mut st = self.state.lock().expect("xdr lock");
        let item = st
            .active_responses
            .iter_mut()
            .find(|a| a.id == id)
            .context("Acao de Active Response nao encontrada")?;
        item.status = if approve { "queued".into() } else { "canceled".into() };
        item.updated_at = Utc::now();
        let out = item.clone();
        Self::persist(&self.state_file, &st);
        Ok(out)
    }

    /// Endpoint consultado pelo agente do host para buscar acoes aprovadas ("queued").
    pub fn poll_queued_ar_for_host(&self, host: &str) -> Vec<ActiveResponseAction> {
        let mut st = self.state.lock().expect("xdr lock");
        let mut out = Vec::new();
        for item in st.active_responses.iter_mut() {
            if item.host.eq_ignore_ascii_case(host) && item.status == "queued" {
                item.status = "delivered".into();
                item.updated_at = Utc::now();
                out.push(item.clone());
            }
        }
        if !out.is_empty() {
            Self::persist(&self.state_file, &st);
        }
        out
    }

    pub fn complete_ar(&self, id: &str, success: bool, output: Option<String>) -> Result<ActiveResponseAction> {
        let mut st = self.state.lock().expect("xdr lock");
        let (host_key, cmd, reason, out) = {
            let item = st
                .active_responses
                .iter_mut()
                .find(|a| a.id == id)
                .context("Acao de Active Response nao encontrada")?;
            item.status = if success { "executed".into() } else { "failed".into() };
            item.agent_output = output;
            item.updated_at = Utc::now();
            (item.host.clone(), item.command.clone(), item.reason.clone(), item.clone())
        };

        if success && (cmd == "isolate_host" || cmd == "unisolate_host") {
            let now = Utc::now();
            if let Some(agent) = st.agents.get_mut(&host_key) {
                if cmd == "isolate_host" {
                    agent.isolated = true;
                    agent.isolation_since = Some(now);
                    agent.isolation_reason = Some(reason);
                } else {
                    agent.isolated = false;
                    agent.isolation_since = None;
                    agent.isolation_reason = None;
                    agent.isolation_by = None;
                }
            }
        }

        Self::persist(&self.state_file, &st);
        Ok(out)
    }

    // ---------------- Host Isolation (Network Containment) ----------------

    pub fn queue_host_isolation(&self, req: HostIsolationRequest) -> Result<ActiveResponseAction> {
        let host_key = req.host.trim().to_ascii_uppercase();
        anyhow::ensure!(!host_key.is_empty(), "host obrigatorio");

        let mut st = self.state.lock().expect("xdr lock");
        let is_dc = host_key.contains("DC01")
            || st
                .agents
                .get(&host_key)
                .and_then(|a| a.role.as_deref())
                .is_some_and(|r| r.eq_ignore_ascii_case("DomainController"));

        if req.isolate && is_dc && !req.confirm_critical_host {
            anyhow::bail!(
                "Guardrail critico: '{host_key}' parece ser Domain Controller. Reenvie com confirm_critical_host=true para isolar."
            );
        }

        let cmd = if req.isolate { "isolate_host" } else { "unisolate_host" };
        let allow_ip = req
            .allow_siem_ip
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "127.0.0.1".into());
        let reason = if req.reason.trim().is_empty() {
            if req.isolate {
                "Quarentena acionada via CorpSIEM (apenas canal do agente liberado)".into()
            } else {
                "Isolamento removido via CorpSIEM".into()
            }
        } else {
            req.reason.trim().to_string()
        };

        let now = Utc::now();
        let id = uuid::Uuid::new_v4().to_string();
        let sig = self
            .command_secret
            .as_deref()
            .map(|s| hmac_sha256_hex(s, &format!("{id}|{host_key}|{cmd}|{allow_ip}")));
        let action = ActiveResponseAction {
            id,
            created_at: now,
            updated_at: now,
            host: host_key.clone(),
            command: cmd.into(),
            target_ip: allow_ip,
            ttl_minutes: req.ttl_minutes.min(1440), // 0 = manual ate liberacao; >0 = dead-man switch
            reason: reason.clone(),
            status: "queued".into(),
            agent_output: None,
            signature: sig,
        };

        if let Some(agent) = st.agents.get_mut(&host_key) {
            if req.isolate {
                agent.isolation_by = req.requested_by;
                agent.isolation_reason = Some(reason);
            }
        }

        st.active_responses.push(action.clone());
        Self::persist(&self.state_file, &st);
        Ok(action)
    }

    // ---------------- Live Forensics (Allowlist) ----------------

    pub fn queue_forensics_task(&self, req: ForensicsTaskRequest) -> Result<ForensicsTask> {
        let host_key = req.host.trim().to_ascii_uppercase();
        anyhow::ensure!(!host_key.is_empty(), "host obrigatorio");

        let allowed = [
            "collect_processes",
            "collect_connections",
            "collect_persistence",
            "hash_file",
            "quarantine_file",
            "kill_process",
        ];
        anyhow::ensure!(
            allowed.contains(&req.action.as_str()),
            "Acao forense invalida '{}' (permitidas: {})",
            req.action,
            allowed.join(", ")
        );

        if matches!(req.action.as_str(), "hash_file" | "quarantine_file") {
            let t = req.target.as_deref().unwrap_or("").trim();
            anyhow::ensure!(!t.is_empty(), "target (caminho do arquivo) obrigatorio para {}", req.action);
        }
        if req.action == "kill_process" {
            let t = req.target.as_deref().unwrap_or("").trim();
            let pid: u32 = t.parse().context("target deve ser um PID numerico valido para kill_process")?;
            anyhow::ensure!(pid > 1, "Guardrail: nao e permitido finalizar PID <= 1");
        }

        let now = Utc::now();
        let id = format!("FOR-{}", &uuid::Uuid::new_v4().to_string()[..8].to_ascii_uppercase());
        let target_norm = req.target.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        let sig = self.sign_cmd(&format!(
            "{id}|{host_key}|{}|{}",
            req.action,
            target_norm.as_deref().unwrap_or("")
        ));
        let task = ForensicsTask {
            id,
            created_at: now,
            updated_at: now,
            host: host_key,
            action: req.action,
            target: target_norm,
            reason: if req.reason.trim().is_empty() {
                "Coleta forense sob demanda via CorpSIEM".into()
            } else {
                req.reason.trim().to_string()
            },
            requested_by: req.requested_by.unwrap_or_else(|| "operador".into()),
            status: "queued".into(),
            result: None,
            error: None,
            signature: sig,
        };

        let mut st = self.state.lock().expect("xdr lock");
        st.forensics_tasks.push(task.clone());
        Self::persist(&self.state_file, &st);
        Ok(task)
    }

    pub fn poll_forensics_for_host(&self, host: &str) -> Vec<ForensicsTask> {
        let mut st = self.state.lock().expect("xdr lock");
        let mut out = Vec::new();
        for t in st.forensics_tasks.iter_mut() {
            if t.host.eq_ignore_ascii_case(host) && t.status == "queued" {
                t.status = "delivered".into();
                t.updated_at = Utc::now();
                out.push(t.clone());
            }
        }
        if !out.is_empty() {
            Self::persist(&self.state_file, &st);
        }
        out
    }

    pub fn complete_forensics_task(
        &self,
        id: &str,
        success: bool,
        result: Option<serde_json::Value>,
        error: Option<String>,
    ) -> Result<ForensicsTask> {
        let mut st = self.state.lock().expect("xdr lock");
        let task = st
            .forensics_tasks
            .iter_mut()
            .find(|t| t.id == id)
            .context("Tarefa forense nao encontrada")?;
        task.status = if success { "completed".into() } else { "failed".into() };
        task.result = result;
        task.error = error;
        task.updated_at = Utc::now();
        let out = task.clone();
        Self::persist(&self.state_file, &st);
        Ok(out)
    }

    pub fn list_forensics_tasks(&self, host: Option<&str>) -> Vec<ForensicsTask> {
        let st = self.state.lock().expect("xdr lock");
        st.forensics_tasks
            .iter()
            .rev()
            .filter(|t| match host {
                Some(h) if !h.trim().is_empty() => t.host.eq_ignore_ascii_case(h),
                _ => true,
            })
            .take(100)
            .cloned()
            .collect()
    }

    pub fn list_active_responses(&self) -> Vec<ActiveResponseAction> {
        let st = self.state.lock().expect("xdr lock");
        st.active_responses.iter().rev().take(200).cloned().collect()
    }

    /// Verifica bloqueios `block_ip` cujo TTL expirou e enfileira automaticamente `unblock_ip`.
    pub fn expire_active_responses(&self) -> usize {
        let now = Utc::now();
        let mut st = self.state.lock().expect("xdr lock");
        let mut expired: Vec<(String, String, String)> = Vec::new();
        for item in &st.active_responses {
            if item.command == "block_ip"
                && item.status == "executed"
                && (now - item.updated_at).num_minutes() >= item.ttl_minutes as i64
            {
                let already_unblocked = st.active_responses.iter().any(|other| {
                    other.command == "unblock_ip"
                        && other.host == item.host
                        && other.target_ip == item.target_ip
                        && other.created_at >= item.updated_at
                });
                if !already_unblocked {
                    expired.push((item.id.clone(), item.host.clone(), item.target_ip.clone()));
                }
            }
        }
        let count = expired.len();
        for (orig_id, host, ip) in expired {
            st.active_responses.push(ActiveResponseAction {
                id: uuid::Uuid::new_v4().to_string(),
                created_at: now,
                updated_at: now,
                host,
                command: "unblock_ip".into(),
                target_ip: ip,
                ttl_minutes: 0,
                reason: format!("TTL expirado automaticamente para {orig_id}"),
                status: "queued".into(),
                agent_output: None,
                signature: None,
            });
        }
        if count > 0 {
            Self::persist(&self.state_file, &st);
        }
        count
    }

    // ---------------- Supressoes / Excecoes de Alertas ----------------

    pub fn add_suppression(
        &self,
        rule_id: Option<String>,
        host: Option<String>,
        src_ip: Option<String>,
        user: Option<String>,
        reason: String,
        ttl_hours: Option<i64>,
    ) -> Result<AlertSuppression> {
        let has_criteria = rule_id.as_deref().is_some_and(|s| !s.trim().is_empty())
            || host.as_deref().is_some_and(|s| !s.trim().is_empty())
            || src_ip.as_deref().is_some_and(|s| !s.trim().is_empty())
            || user.as_deref().is_some_and(|s| !s.trim().is_empty());
        anyhow::ensure!(has_criteria, "Informe ao menos um criterio (rule_id, host, src_ip ou user)");

        let now = Utc::now();
        let sup = AlertSuppression {
            id: format!("SUP-{}", &uuid::Uuid::new_v4().to_string()[..8].to_ascii_uppercase()),
            created_at: now,
            rule_id: rule_id.filter(|s| !s.trim().is_empty()),
            host: host.filter(|s| !s.trim().is_empty()),
            src_ip: src_ip.filter(|s| !s.trim().is_empty()),
            user: user.filter(|s| !s.trim().is_empty()),
            reason: if reason.trim().is_empty() { "Falso positivo / Excecao do lab".into() } else { reason },
            expires_at: ttl_hours.filter(|h| *h > 0).map(|h| now + Duration::hours(h)),
        };

        let mut st = self.state.lock().expect("xdr lock");
        st.suppressions.push(sup.clone());
        Self::persist(&self.state_file, &st);
        Ok(sup)
    }

    pub fn list_suppressions(&self) -> Vec<AlertSuppression> {
        let st = self.state.lock().expect("xdr lock");
        st.suppressions.iter().rev().cloned().collect()
    }

    pub fn remove_suppression(&self, id: &str) -> bool {
        let mut st = self.state.lock().expect("xdr lock");
        let before = st.suppressions.len();
        st.suppressions.retain(|s| s.id != id);
        let removed = st.suppressions.len() < before;
        if removed {
            Self::persist(&self.state_file, &st);
        }
        removed
    }

    pub fn is_alert_suppressed(&self, alert: &Event) -> bool {
        let now = Utc::now();
        let st = self.state.lock().expect("xdr lock");
        st.suppressions.iter().any(|s| {
            if let Some(exp) = s.expires_at {
                if exp < now {
                    return false;
                }
            }
            let eq = |want: &Option<String>, actual: &Option<String>| match want.as_deref() {
                None => true,
                Some(w) => actual.as_deref().is_some_and(|a| a.eq_ignore_ascii_case(w)),
            };
            eq(&s.rule_id, &alert.rule_id)
                && eq(&s.host, &alert.host)
                && eq(&s.src_ip, &alert.src_ip)
                && eq(&s.user, &alert.user)
        })
    }
}

// ============================================================================
// CORRELACAO DE KILL-CHAIN (SUPERIOR AO WAZUH PADRAO)
// ============================================================================

pub fn correlate_incidents(alerts: &[Event]) -> Vec<CorrelatedIncident> {
    #[derive(Default)]
    struct Group {
        first: Option<DateTime<Utc>>,
        last: Option<DateTime<Utc>>,
        max_sev: u64,
        count: usize,
        tactics: BTreeSet<String>,
        mitre: BTreeSet<String>,
        hosts: BTreeSet<String>,
        users: BTreeSet<String>,
        rules: BTreeSet<String>,
    }

    let mut by_actor: HashMap<String, Group> = HashMap::new();

    for a in alerts {
        // Agrupa primeiro por IP atacante externo/interno; se nao houver src_ip (ex.: FIM/LSASS local), agrupa por host
        let actor = a
            .src_ip
            .clone()
            .or_else(|| a.host.as_ref().map(|h| format!("host:{h}")))
            .unwrap_or_else(|| "desconhecido".into());

        let g = by_actor.entry(actor).or_default();
        g.count += 1;
        g.max_sev = g.max_sev.max(a.severity);
        g.first = Some(g.first.map_or(a.timestamp, |f| f.min(a.timestamp)));
        g.last = Some(g.last.map_or(a.timestamp, |l| l.max(a.timestamp)));

        if let Some(h) = &a.host {
            g.hosts.insert(h.clone());
        }
        if let Some(u) = &a.user {
            g.users.insert(u.clone());
        }
        if let Some(r) = &a.rule_name {
            g.rules.insert(r.clone());
        }
        for m in &a.mitre {
            g.tactics.insert(mitre_to_tactic(m).to_string());
            g.mitre.insert(m.clone());
        }
    }

    let mut incidents = Vec::new();
    for (actor, g) in by_actor {
        // Gera incidente correlacionado quando ha multiplas regras/taticas OU alerta critico (>= 10)
        if g.rules.len() < 2 && g.max_sev < 10 {
            continue;
        }
        let multi_stage = g.tactics.len() >= 2;
        let sev = if g.tactics.len() >= 3 || g.max_sev >= 12 {
            14
        } else if multi_stage {
            g.max_sev.max(11)
        } else {
            g.max_sev
        };

        let risk = (sev * 5 + (g.tactics.len() as u64 * 12) + (g.hosts.len() as u64 * 8) + (g.rules.len() as u64 * 4)).min(100);
        let tactics_vec: Vec<String> = g.tactics.into_iter().collect();
        let hosts_vec: Vec<String> = g.hosts.into_iter().collect();
        let users_vec: Vec<String> = g.users.into_iter().collect();
        let rules_vec: Vec<String> = g.rules.into_iter().collect();
        let mitre_vec: Vec<String> = g.mitre.into_iter().collect();

        let title = if multi_stage {
            format!(
                "Kill-Chain Multi-Estágio detectada ({} táticas MITRE) — origem {}",
                tactics_vec.len(),
                actor
            )
        } else {
            format!("Incidente Crítico em {} ({})", actor, rules_vec.first().cloned().unwrap_or_default())
        };

        let summary = format!(
            "{} alertas correlacionados envolvendo {} host(s) [{}] nas fases: {}.",
            g.count,
            hosts_vec.len(),
            hosts_vec.join(", "),
            if tactics_vec.is_empty() { "Detecção Direta".into() } else { tactics_vec.join(" → ") }
        );

        let mut recs = Vec::new();
        if !actor.starts_with("host:") {
            recs.push(format!("Avaliar bloqueio temporário de '{actor}' via Active Response nos hosts afetados."));
        }
        if !users_vec.is_empty() {
            recs.push(format!("Auditar sessões ativas e possíveis resets de senha das contas: {}.", users_vec.join(", ")));
        }
        recs.push("Inspecionar eventos brutos de Sysmon/PowerShell/FIM na janela do incidente.".into());

        incidents.push(CorrelatedIncident {
            id: format!("INC-{}", actor.replace(['.', ':'], "-")),
            title,
            severity: sev,
            risk_score: risk,
            primary_actor: actor,
            first_seen: g.first.unwrap_or_else(Utc::now),
            last_seen: g.last.unwrap_or_else(Utc::now) + Duration::seconds(0),
            alert_count: g.count,
            tactics: tactics_vec,
            mitre_techniques: mitre_vec,
            affected_hosts: hosts_vec,
            affected_users: users_vec,
            rules_triggered: rules_vec,
            summary,
            recommended_actions: recs,
        });
    }

    incidents.sort_by(|a, b| b.risk_score.cmp(&a.risk_score).then_with(|| b.last_seen.cmp(&a.last_seen)));
    incidents
}

fn mitre_to_tactic(tech: &str) -> &'static str {
    let base = tech.split('.').next().unwrap_or(tech);
    match base {
        "T1046" | "T1018" | "T1087" | "T1082" => "Discovery / Recon",
        "T1190" | "T1133" => "Initial Access",
        "T1110" | "T1558" | "T1003" => "Credential Access",
        "T1059" => "Execution",
        "T1505" | "T1547" | "T1136" | "T1098" | "T1053" => "Persistence",
        "T1021" => "Lateral Movement",
        "T1565" | "T1562" => "Defense Evasion / Impact",
        _ => "Security Alert",
    }
}

fn fim_severity(path: &str, item_type: &str, change: &str) -> u64 {
    let p = path.to_ascii_lowercase();
    if item_type == "registry" && (p.contains("\\run") || p.contains("services")) {
        return 10;
    }
    if p.contains("wwwroot") && (p.ends_with(".aspx") || p.ends_with(".ashx") || p.ends_with(".ps1") || p.ends_with(".dll") || p.ends_with("web.config")) {
        return 12;
    }
    if p.ends_with("\\drivers\\etc\\hosts") {
        return 9;
    }
    if change == "deleted" { 6 } else { 5 }
}

fn fim_to_event(rec: &FimChangeRecord) -> Event {
    let mut e = Event::new("fim", rec.timestamp);
    e.host = Some(rec.host.clone());
    e.category = Some("fim".into());
    e.action = Some(rec.change.clone());
    e.outcome = Some("changed".into());
    e.severity = rec.severity;
    e.event_code = Some(rec.item_type.clone());
    e.message = format!(
        "[FIM {}] ({}) {} | old={} new={}",
        rec.change.to_ascii_uppercase(),
        rec.item_type,
        rec.path,
        rec.old_sha256.as_deref().map(|h| &h[..h.len().min(12)]).unwrap_or("-"),
        rec.new_sha256.as_deref().map(|h| &h[..h.len().min(12)]).unwrap_or("-")
    );
    e.raw = Some(serde_json::to_value(rec).unwrap_or(json!({})));
    e
}

/// Compara duas strings de versao (ex.: "10.0.2" < "10.0.5" ou "8.0.10" < "8.0.14").
pub fn is_version_less(installed: &str, fixed: &str) -> bool {
    let parse_parts = |s: &str| -> Vec<u64> {
        s.split(|c: char| !c.is_ascii_digit())
            .filter(|t| !t.is_empty())
            .filter_map(|t| t.parse::<u64>().ok())
            .collect()
    };
    let a = parse_parts(installed);
    let b = parse_parts(fixed);
    if a.is_empty() || b.is_empty() {
        return false;
    }
    let max_len = a.len().max(b.len());
    for i in 0..max_len {
        let av = *a.get(i).unwrap_or(&0);
        let bv = *b.get(i).unwrap_or(&0);
        if av < bv {
            return true;
        }
        if av > bv {
            return false;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fim_initializes_baseline_then_detects_webshell_and_modification() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = XdrManager::open(dir.path(), dir.path()).unwrap();

        let (r1, ev1) = mgr.process_fim(FimSnapshotRequest {
            host: "APP01".into(),
            full_snapshot: true,
            items: vec![FimItem {
                path: "C:\\inetpub\\wwwroot\\index.html".into(),
                item_type: "file".into(),
                sha256: "aaaa111122223333".into(),
                size: Some(120),
                modified_at: None,
            }],
        });
        assert!(r1.baseline_initialized);
        assert!(ev1.is_empty());

        let (r2, ev2) = mgr.process_fim(FimSnapshotRequest {
            host: "APP01".into(),
            full_snapshot: true,
            items: vec![
                FimItem {
                    path: "C:\\inetpub\\wwwroot\\index.html".into(),
                    item_type: "file".into(),
                    sha256: "bbbb999988887777".into(), // modificado
                    size: Some(140),
                    modified_at: None,
                },
                FimItem {
                    path: "C:\\inetpub\\wwwroot\\cmd.aspx".into(), // webshell adicionado
                    item_type: "file".into(),
                    sha256: "deadbeef12345678".into(),
                    size: Some(500),
                    modified_at: None,
                },
            ],
        });
        assert!(!r2.baseline_initialized);
        assert_eq!(r2.added, 1);
        assert_eq!(r2.modified, 1);
        assert_eq!(ev2.len(), 2);
        assert!(ev2.iter().any(|e| e.severity >= 12 && e.message.contains("cmd.aspx")));
    }

    #[test]
    fn sca_computes_compliance_score_and_emits_failed_events() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = XdrManager::open(dir.path(), dir.path()).unwrap();
        let (rep, evs) = mgr.submit_sca(ScaSubmission {
            host: "DC01".into(),
            policy: "CIS Windows Server".into(),
            checks: vec![
                ScaCheckResult {
                    id: "CIS-1".into(), title: "SMBv1 Disabled".into(), category: "SMB".into(),
                    passed: true, severity: Some("high".into()), current_value: Some("False".into()),
                    expected_value: Some("False".into()), remediation: None, mitre: None,
                },
                ScaCheckResult {
                    id: "CIS-2".into(), title: "SMB Signing Required".into(), category: "SMB".into(),
                    passed: false, severity: Some("high".into()), current_value: Some("False".into()),
                    expected_value: Some("True".into()), remediation: Some("Set-SmbServerConfiguration -RequireSecuritySignature $true".into()),
                    mitre: Some("T1557".into()),
                },
            ],
        });
        assert_eq!(rep.score_percent, 50);
        assert_eq!(evs.len(), 1);
    }

    #[test]
    fn version_matcher_and_active_response_guardrail() {
        assert!(is_version_less("8.0.10", "8.0.14"));
        assert!(!is_version_less("8.0.14", "8.0.14"));
        assert!(!is_version_less("10.0.1", "8.0.14"));

        let dir = tempfile::tempdir().unwrap();
        let mgr = XdrManager::open(dir.path(), dir.path()).unwrap();

        // Nao deve permitir bloquear o DC01 (192.168.10.10)
        let blocked = mgr.queue_active_response(ActiveResponseRequest {
            host: "APP01".into(),
            command: "block_ip".into(),
            target_ip: "192.168.10.10".into(),
            ttl_minutes: 15,
            reason: "teste".into(),
            approved: true,
        });
        assert!(blocked.is_err());

        // Deve permitir enfileirar bloqueio de IP atacante
        let ok = mgr.queue_active_response(ActiveResponseRequest {
            host: "APP01".into(),
            command: "block_ip".into(),
            target_ip: "192.168.10.99".into(),
            ttl_minutes: 15,
            reason: "Port scan".into(),
            approved: true,
        }).unwrap();
        assert_eq!(ok.status, "queued");
        let polled = mgr.poll_queued_ar_for_host("APP01");
        assert_eq!(polled.len(), 1);
    }

    #[test]
    fn kill_chain_correlator_groups_multi_stage_tactics() {
        let mut a1 = Event::new("corpsiem", Utc::now());
        a1.kind = "alert".into();
        a1.src_ip = Some("192.168.10.1".into());
        a1.host = Some("APP01".into());
        a1.rule_name = Some("Scan".into());
        a1.mitre = vec!["T1046".into()];
        a1.severity = 8;

        let mut a2 = Event::new("corpsiem", Utc::now());
        a2.kind = "alert".into();
        a2.src_ip = Some("192.168.10.1".into());
        a2.host = Some("DC01".into());
        a2.user = Some("CORP\\ana.souza".into());
        a2.rule_name = Some("Spray".into());
        a2.mitre = vec!["T1110.003".into()];
        a2.severity = 10;

        let incs = correlate_incidents(&[a1, a2]);
        assert_eq!(incs.len(), 1);
        assert_eq!(incs[0].tactics.len(), 2);
        assert_eq!(incs[0].affected_hosts.len(), 2);
    }

    #[test]
    fn host_isolation_enforces_dc01_guardrail_and_updates_agent_state() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = XdrManager::open(dir.path(), dir.path()).unwrap();

        mgr.record_heartbeat(AgentHeartbeat {
            host: "DC01".into(),
            ip: Some("192.168.10.10".into()),
            os: Some("windows".into()),
            os_version: None,
            domain: Some("corp.local".into()),
            role: Some("DomainController".into()),
            agent_version: None,
            cpu_percent: None,
            ram_total_mb: None,
            ram_used_mb: None,
            disk_free_gb: None,
            active_response_enabled: true,
        });

        // Guardrail: DC01 sem confirm_critical_host deve falhar
        let denied = mgr.queue_host_isolation(HostIsolationRequest {
            host: "DC01".into(),
            isolate: true,
            reason: "teste".into(),
            requested_by: Some("admin".into()),
            confirm_critical_host: false,
            allow_siem_ip: Some("192.168.10.1".into()),
            ttl_minutes: 0,
        });
        assert!(denied.is_err());

        // APP01 isola sem exigir confirmacao dupla
        mgr.record_heartbeat(AgentHeartbeat {
            host: "APP01".into(),
            ip: Some("192.168.10.20".into()),
            os: Some("windows".into()),
            os_version: None,
            domain: Some("corp.local".into()),
            role: Some("AppServer".into()),
            agent_version: None,
            cpu_percent: None,
            ram_total_mb: None,
            ram_used_mb: None,
            disk_free_gb: None,
            active_response_enabled: true,
        });

        let iso = mgr
            .queue_host_isolation(HostIsolationRequest {
                host: "APP01".into(),
                isolate: true,
                reason: "Webshell detectada".into(),
                requested_by: Some("analista".into()),
                confirm_critical_host: false,
                allow_siem_ip: Some("192.168.10.1".into()),
                ttl_minutes: 0,
            })
            .unwrap();
        assert_eq!(iso.command, "isolate_host");

        let polled = mgr.poll_queued_ar_for_host("APP01");
        assert_eq!(polled.len(), 1);
        mgr.complete_ar(&iso.id, true, Some("quarantine applied".into())).unwrap();
        assert!(mgr.list_agents().iter().find(|a| a.host == "APP01").unwrap().isolated);

        let uniso = mgr
            .queue_host_isolation(HostIsolationRequest {
                host: "APP01".into(),
                isolate: false,
                reason: "Contido".into(),
                requested_by: Some("admin".into()),
                confirm_critical_host: false,
                allow_siem_ip: Some("192.168.10.1".into()),
                ttl_minutes: 0,
            })
            .unwrap();
        mgr.complete_ar(&uniso.id, true, Some("released".into())).unwrap();
        assert!(!mgr.list_agents().iter().find(|a| a.host == "APP01").unwrap().isolated);
    }

    #[test]
    fn forensics_task_allowlist_and_lifecycle() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = XdrManager::open(dir.path(), dir.path()).unwrap();

        // Comando fora da allowlist deve ser rejeitado
        let bad = mgr.queue_forensics_task(ForensicsTaskRequest {
            host: "APP01".into(),
            action: "run_shell".into(),
            target: Some("whoami".into()),
            reason: "nope".into(),
            requested_by: None,
        });
        assert!(bad.is_err());

        // Guardrail PID <= 1
        let bad_pid = mgr.queue_forensics_task(ForensicsTaskRequest {
            host: "APP01".into(),
            action: "kill_process".into(),
            target: Some("1".into()),
            reason: "nope".into(),
            requested_by: None,
        });
        assert!(bad_pid.is_err());

        let t = mgr
            .queue_forensics_task(ForensicsTaskRequest {
                host: "APP01".into(),
                action: "collect_processes".into(),
                target: None,
                reason: "Investigacao".into(),
                requested_by: Some("admin".into()),
            })
            .unwrap();
        assert_eq!(t.status, "queued");
        let delivered = mgr.poll_forensics_for_host("APP01");
        assert_eq!(delivered.len(), 1);
        assert_eq!(delivered[0].status, "delivered");

        mgr.complete_forensics_task(&t.id, true, Some(json!({ "processes": [] })), None)
            .unwrap();
        let list = mgr.list_forensics_tasks(Some("APP01"));
        assert_eq!(list[0].status, "completed");
    }
}
