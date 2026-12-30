//! UEBA Lite — Deteccao Comportamental Leve em Rust (zero JVM / ML externo).
//! Monitora o baseline de hosts e IPs de origem conhecidos por usuario em eventos
//! de autenticacao bem-sucedida, alertando quando surge:
//!   - UEBA-NEW-HOST (T1078): usuario autentica em host inedito apos baseline
//!   - UEBA-NEW-IP   (T1078): usuario autentica de IP inedito apos baseline

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

use chrono::Utc;
use serde::Serialize;

use crate::event::Event;

#[derive(Debug, Default)]
struct UserBaseline {
    known_hosts: HashSet<String>,
    known_ips: HashSet<String>,
    auth_count: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct UebaSummary {
    pub tracked_users: usize,
    pub total_auth_observed: u64,
    pub users: Vec<UebaUserProfile>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UebaUserProfile {
    pub user: String,
    pub auth_count: u64,
    pub known_hosts: Vec<String>,
    pub known_ips: Vec<String>,
}

pub struct UebaEngine {
    baselines: Mutex<HashMap<String, UserBaseline>>,
}

impl UebaEngine {
    pub fn new() -> Self {
        Self {
            baselines: Mutex::new(HashMap::new()),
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

        let mut map = self.baselines.lock().expect("ueba lock");
        let b = map.entry(user.clone()).or_default();
        let had_baseline = b.auth_count >= 1;
        b.auth_count += 1;

        let mut alerts = Vec::new();
        if let Some(host) = e.host.as_deref().filter(|h| !h.trim().is_empty()) {
            let h = host.to_ascii_uppercase();
            if b.known_hosts.insert(h.clone()) && had_baseline {
                alerts.push(Self::make_alert(
                    "UEBA-NEW-HOST",
                    "UEBA: Login em host inédito para o usuário",
                    format!("Usuário '{user}' autenticou com sucesso em host inédito '{h}' (baseline: {} login(s) anteriores).", b.auth_count - 1),
                    8,
                    e,
                ));
            }
        }
        if let Some(ip) = e.src_ip.as_deref().filter(|i| !i.trim().is_empty()) {
            let ip_s = ip.to_string();
            if b.known_ips.insert(ip_s.clone()) && had_baseline {
                alerts.push(Self::make_alert(
                    "UEBA-NEW-IP",
                    "UEBA: Login de IP inédito para o usuário",
                    format!("Usuário '{user}' autenticou com sucesso a partir de IP inédito '{ip_s}' (baseline: {} login(s) anteriores).", b.auth_count - 1),
                    7,
                    e,
                ));
            }
        }
        alerts
    }

    pub fn summary(&self) -> UebaSummary {
        let map = self.baselines.lock().expect("ueba lock");
        let mut total_auth = 0u64;
        let mut users = Vec::new();
        for (u, b) in map.iter() {
            total_auth += b.auth_count;
            let mut hosts: Vec<String> = b.known_hosts.iter().cloned().collect();
            hosts.sort();
            let mut ips: Vec<String> = b.known_ips.iter().cloned().collect();
            ips.sort();
            users.push(UebaUserProfile {
                user: u.clone(),
                auth_count: b.auth_count,
                known_hosts: hosts,
                known_ips: ips,
            });
        }
        users.sort_by(|a, b| b.auth_count.cmp(&a.auth_count));
        UebaSummary {
            tracked_users: users.len(),
            total_auth_observed: total_auth,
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

    fn auth_ok(user: &str, host: &str, ip: &str) -> Event {
        let mut e = Event::new("winevent", Utc::now());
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
        // Primeiro login cria o baseline (zero alertas)
        assert!(ueba.evaluate(&auth_ok("ana.souza", "CORP1", "192.168.10.50")).is_empty());
        // Mesmo host e IP continua silencioso
        assert!(ueba.evaluate(&auth_ok("ana.souza", "CORP1", "192.168.10.50")).is_empty());
        // Novo host + novo IP gera 2 alertas comportamentais
        let alerts = ueba.evaluate(&auth_ok("ana.souza", "DC01", "10.99.99.1"));
        assert_eq!(alerts.len(), 2);
        assert!(alerts.iter().any(|a| a.rule_id.as_deref() == Some("UEBA-NEW-HOST")));
        assert!(alerts.iter().any(|a| a.rule_id.as_deref() == Some("UEBA-NEW-IP")));
        assert_eq!(ueba.summary().tracked_users, 1);
    }
}
