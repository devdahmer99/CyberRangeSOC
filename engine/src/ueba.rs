//! UEBA v2 — Deteccao Comportamental Persistente em Rust (zero JVM / ML externo).
//! Monitora o baseline de hosts, IPs e horarios habituais conhecidos por usuario
//! em eventos de autenticacao bem-sucedida (persistido em `ueba-baselines.json`), alertando:
//!   - UEBA-NEW-HOST       (T1078): usuario autentica em host inedito apos baseline
//!   - UEBA-SENSITIVE-HOST (T1078): primeiro acesso a host critico (ex.: DC01/KDC/CA)
//!   - UEBA-NEW-IP         (T1078): usuario autentica de IP inedito apos baseline
//!   - UEBA-UNUSUAL-HOUR   (T1078): autenticacao fora da janela horaria habitual (>= 3 logins)

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Mutex;

use chrono::{Timelike, Utc};
use serde::{Deserialize, Serialize};

use crate::event::Event;

#[derive(Debug, Default, Serialize, Deserialize, Clone)]
struct UserBaseline {
    known_hosts: HashSet<String>,
    known_ips: HashSet<String>,
    #[serde(default)]
    known_hours: HashSet<u32>,
    auth_count: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct UebaSummary {
    pub tracked_users: usize,
    pub total_auth_observed: u64,
    pub anomalies_total: u64,
    pub users: Vec<UebaUserProfile>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UebaUserProfile {
    pub user: String,
    pub auth_count: u64,
    pub known_hosts: Vec<String>,
    pub known_ips: Vec<String>,
    pub known_hours: Vec<u32>,
}

#[derive(Debug, Default)]
struct UebaState {
    baselines: HashMap<String, UserBaseline>,
    anomalies_total: u64,
}

pub struct UebaEngine {
    state: Mutex<UebaState>,
    state_file: Option<PathBuf>,
}

fn is_sensitive_host(host: &str) -> bool {
    let h = host.to_ascii_uppercase();
    h.contains("DC0") || h.contains("DC1") || h.contains("KDC") || h.contains("ADFS") || h.contains("PKI")
}

fn is_hour_unusual(known_hours: &HashSet<u32>, hour: u32) -> bool {
    if known_hours.is_empty() {
        return false;
    }
    known_hours.iter().all(|&kh| {
        let diff = hour.abs_diff(kh);
        let circular_diff = diff.min(24 - diff);
        circular_diff > 2
    })
}

impl UebaEngine {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(UebaState::default()),
            state_file: None,
        }
    }

    pub fn with_persistence(path: PathBuf) -> Self {
        let baselines: HashMap<String, UserBaseline> = std::fs::read_to_string(&path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        Self {
            state: Mutex::new(UebaState {
                baselines,
                anomalies_total: 0,
            }),
            state_file: Some(path),
        }
    }

    fn persist_locked(&self, map: &HashMap<String, UserBaseline>) {
        if let Some(ref path) = self.state_file {
            if let Ok(json) = serde_json::to_string(map) {
                let _ = std::fs::write(path, json);
            }
        }
    }

    /// Avalia um evento de autenticacao bem-sucedida e retorna alertas comportamentais (se houver).
    pub fn evaluate(&self, e: &Event) -> Vec<Event> {
        if e.kind == "alert" {
            return Vec::new();
        }
        let is_auth_ok = e.category.as_deref() == Some("authentication")
            && e.outcome.as_deref() == Some("success");
        if !is_auth_ok {
            return Vec::new();
        }
        let Some(raw_user) = e.user.as_deref() else {
            return Vec::new();
        };
        let user = raw_user.trim().to_ascii_lowercase();
        if user.is_empty() || user == "-" || user == "system" || user.ends_with('$') {
            return Vec::new();
        }

        let mut st = self.state.lock().expect("ueba lock");
        let b = st.baselines.entry(user.clone()).or_default();
        let prev_count = b.auth_count;
        let had_baseline = prev_count >= 1;
        b.auth_count += 1;

        let mut alerts = Vec::new();
        let hour = e.timestamp.hour();
        if prev_count >= 3 && is_hour_unusual(&b.known_hours, hour) {
            alerts.push(Self::make_alert(
                "UEBA-UNUSUAL-HOUR",
                "UEBA: Autenticação em horário incomum",
                format!(
                    "Usuário '{user}' autenticou às {hour:02}:00 UTC, fora do padrão habitual (baseline: {prev_count} login(s))."
                ),
                6,
                e,
            ));
        }
        b.known_hours.insert(hour);

        if let Some(host) = e.host.as_deref().filter(|h| !h.trim().is_empty()) {
            let h = host.to_ascii_uppercase();
            if b.known_hosts.insert(h.clone()) && had_baseline {
                if is_sensitive_host(&h) {
                    alerts.push(Self::make_alert(
                        "UEBA-SENSITIVE-HOST",
                        "UEBA: Primeiro acesso a host crítico",
                        format!(
                            "Usuário '{user}' autenticou pela primeira vez no host crítico '{h}' (baseline: {prev_count} login(s))."
                        ),
                        9,
                        e,
                    ));
                } else {
                    alerts.push(Self::make_alert(
                        "UEBA-NEW-HOST",
                        "UEBA: Login em host inédito para o usuário",
                        format!(
                            "Usuário '{user}' autenticou com sucesso em host inédito '{h}' (baseline: {prev_count} login(s) anteriores)."
                        ),
                        8,
                        e,
                    ));
                }
            }
        }
        if let Some(ip) = e.src_ip.as_deref().filter(|i| !i.trim().is_empty()) {
            let ip_s = ip.to_string();
            if b.known_ips.insert(ip_s.clone()) && had_baseline {
                alerts.push(Self::make_alert(
                    "UEBA-NEW-IP",
                    "UEBA: Login de IP inédito para o usuário",
                    format!(
                        "Usuário '{user}' autenticou com sucesso a partir de IP inédito '{ip_s}' (baseline: {prev_count} login(s) anteriores)."
                    ),
                    7,
                    e,
                ));
            }
        }

        if !alerts.is_empty() {
            st.anomalies_total += alerts.len() as u64;
        }
        self.persist_locked(&st.baselines);
        alerts
    }

    pub fn summary(&self) -> UebaSummary {
        let st = self.state.lock().expect("ueba lock");
        let mut total_auth = 0u64;
        let mut users = Vec::new();
        for (u, b) in st.baselines.iter() {
            total_auth += b.auth_count;
            let mut hosts: Vec<String> = b.known_hosts.iter().cloned().collect();
            hosts.sort();
            let mut ips: Vec<String> = b.known_ips.iter().cloned().collect();
            ips.sort();
            let mut hours: Vec<u32> = b.known_hours.iter().cloned().collect();
            hours.sort();
            users.push(UebaUserProfile {
                user: u.clone(),
                auth_count: b.auth_count,
                known_hosts: hosts,
                known_ips: ips,
                known_hours: hours,
            });
        }
        users.sort_by(|a, b| b.auth_count.cmp(&a.auth_count));
        UebaSummary {
            tracked_users: users.len(),
            total_auth_observed: total_auth,
            anomalies_total: st.anomalies_total,
            users: users.into_iter().take(100).collect(),
        }
    }

    fn make_alert(id: &str, name: &str, msg: String, severity: u64, src: &Event) -> Event {
        let mut a = Event::new("ueba", Utc::now());
        a.kind = "alert".into();
        a.rule_id = Some(id.into());
        a.rule_name = Some(name.into());
        a.severity = severity;
        a.mitre = vec!["T1078".into()];
        a.host = src.host.clone();
        a.user = src.user.clone();
        a.src_ip = src.src_ip.clone();
        a.category = Some("ueba".into());
        a.message = msg;
        a
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn auth_ok_at(user: &str, host: &str, ip: &str, hour: u32) -> Event {
        let ts = Utc.with_ymd_and_hms(2026, 12, 30, hour, 0, 0).unwrap();
        let mut e = Event::new("winevent", ts);
        e.category = Some("authentication".into());
        e.outcome = Some("success".into());
        e.user = Some(user.into());
        e.host = Some(host.into());
        e.src_ip = Some(ip.into());
        e
    }

    #[test]
    fn ueba_learns_baseline_then_alerts_on_new_host_and_new_ip() {
        let ueba = UebaEngine::new();
        assert!(ueba.evaluate(&auth_ok_at("ana.souza", "CORP1", "192.168.10.50", 12)).is_empty());
        assert!(ueba.evaluate(&auth_ok_at("ana.souza", "CORP1", "192.168.10.50", 13)).is_empty());
        let alerts = ueba.evaluate(&auth_ok_at("ana.souza", "DC01", "10.99.99.1", 13));
        assert_eq!(alerts.len(), 2);
        assert!(alerts.iter().any(|a| a.rule_id.as_deref() == Some("UEBA-SENSITIVE-HOST")));
        assert!(alerts.iter().any(|a| a.rule_id.as_deref() == Some("UEBA-NEW-IP")));
        assert_eq!(ueba.summary().tracked_users, 1);
        assert_eq!(ueba.summary().anomalies_total, 2);
    }

    #[test]
    fn ueba_detects_unusual_hour_after_baseline() {
        let ueba = UebaEngine::new();
        for h in [12, 13, 14] {
            assert!(ueba.evaluate(&auth_ok_at("carlos", "APP01", "10.0.0.10", h)).is_empty());
        }
        let alerts = ueba.evaluate(&auth_ok_at("carlos", "APP01", "10.0.0.10", 3));
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].rule_id.as_deref(), Some("UEBA-UNUSUAL-HOUR"));
    }

    #[test]
    fn ueba_persists_baselines_across_restart() {
        let path = std::env::temp_dir().join(format!("corpsiem-ueba-{}.json", uuid::Uuid::new_v4()));
        {
            let ueba = UebaEngine::with_persistence(path.clone());
            assert!(ueba.evaluate(&auth_ok_at("maria", "CORP1", "10.0.0.5", 10)).is_empty());
        }
        {
            let ueba = UebaEngine::with_persistence(path.clone());
            let alerts = ueba.evaluate(&auth_ok_at("maria", "APP02", "10.0.0.5", 10));
            assert_eq!(alerts.len(), 1);
            assert_eq!(alerts[0].rule_id.as_deref(), Some("UEBA-NEW-HOST"));
        }
        let _ = std::fs::remove_file(path);
    }
}
