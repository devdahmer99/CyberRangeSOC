//! Pipeline central: Normalizacao -> Motor de Deteccao + IOC Threat Intel -> Indexacao Tantivy
//! + Broadcast SSE em tempo real + Webhook + Subsistema XDR + API Keys sincronizadas.

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use anyhow::Result;
use chrono::{DateTime, Duration, Utc};
use serde::Serialize;
use sha2::{Digest, Sha256};
use tokio::sync::broadcast;

use crate::detection::{Detector, Rule};
use crate::event::Event;
use crate::index::{SearchParams, Store};
use crate::ioc::{IocEntry, IocMatcher};
use crate::parsers::{parse_line, IngestContext, SourceKind};
use crate::playbooks::PlaybookEngine;
use crate::xdr::{
    correlate_incidents, CorrelatedIncident, FimReportResponse, FimSnapshotRequest,
    HostInventorySubmission, ScaHostReport, ScaSubmission, VulnerabilityFinding, XdrManager,
};

#[derive(Debug, Default, Serialize, Clone)]
pub struct IngestReport {
    pub accepted_events: usize,
    pub generated_alerts: usize,
    pub skipped_lines: usize,
}

#[derive(Debug, Serialize)]
pub struct EngineHealth {
    pub status: &'static str,
    pub version: &'static str,
    pub tls_enabled: bool,
    pub started_at: DateTime<Utc>,
    pub uptime_secs: i64,
    pub indexed_docs: u64,
    pub ingested_events_total: u64,
    pub generated_alerts_total: u64,
    pub skipped_lines_total: u64,
    pub active_rules: usize,
    pub active_iocs: usize,
    pub active_playbooks: usize,
    pub registered_agents: usize,
    pub online_agents: usize,
    pub open_vulnerabilities: usize,
    pub synced_api_keys: usize,
}

pub struct Pipeline {
    pub store: Store,
    pub xdr: XdrManager,
    pub playbooks: PlaybookEngine,
    pub ueba: crate::ueba::UebaEngine,
    detector: Mutex<Detector>,
    ioc: Mutex<IocMatcher>,
    rules_dir: PathBuf,
    api_keys_file: PathBuf,
    synced_key_hashes: Mutex<HashSet<String>>,
    started_at: DateTime<Utc>,
    ingested_total: AtomicU64,
    alerts_total: AtomicU64,
    skipped_total: AtomicU64,
    pub api_key: Option<String>,
    pub alert_tx: broadcast::Sender<Event>,
    webhook_url: Option<String>,
    webhook_min_severity: u64,
    tls_enabled: bool,
}

impl Pipeline {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        store: Store,
        xdr: XdrManager,
        playbooks: PlaybookEngine,
        detector: Detector,
        ioc: IocMatcher,
        rules_dir: PathBuf,
        data_dir: PathBuf,
        api_key: Option<String>,
        webhook_url: Option<String>,
        webhook_min_severity: u64,
        tls_enabled: bool,
    ) -> Self {
        let api_keys_file = data_dir.join("api-keys.json");
        let saved_hashes: HashSet<String> = std::fs::read_to_string(&api_keys_file)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();

        let (alert_tx, _) = broadcast::channel(512);

        Self {
            store,
            xdr,
            playbooks,
            ueba: crate::ueba::UebaEngine::with_persistence(data_dir.join("ueba-baselines.json")),
            detector: Mutex::new(detector),
            ioc: Mutex::new(ioc),
            rules_dir,
            api_keys_file,
            synced_key_hashes: Mutex::new(saved_hashes),
            started_at: Utc::now(),
            ingested_total: AtomicU64::new(0),
            alerts_total: AtomicU64::new(0),
            skipped_total: AtomicU64::new(0),
            api_key,
            alert_tx,
            webhook_url,
            webhook_min_severity,
            tls_enabled,
        }
    }

    pub fn requires_api_key(&self) -> bool {
        self.api_key.is_some()
    }

    pub fn validate_api_key(&self, candidate: Option<&str>) -> bool {
        // Se nao ha chave mestra configurada nem chaves sincronizadas, permite modo aberto de lab
        let synced = self.synced_key_hashes.lock().expect("keys lock");
        if self.api_key.is_none() && synced.is_empty() {
            return true;
        }
        let Some(provided) = candidate.filter(|s| !s.is_empty()) else {
            return false;
        };
        if self.api_key.as_deref() == Some(provided) {
            return true;
        }
        let hash = hex::encode(Sha256::digest(provided.as_bytes()));
        synced.contains(&hash)
    }

    pub fn sync_api_key_hashes(&self, hashes: Vec<String>) -> usize {
        let set: HashSet<String> = hashes
            .into_iter()
            .map(|h| h.trim().to_ascii_lowercase())
            .filter(|h| !h.is_empty())
            .collect();
        let count = set.len();
        if let Ok(json) = serde_json::to_string_pretty(&set) {
            let _ = std::fs::write(&self.api_keys_file, json);
        }
        *self.synced_key_hashes.lock().expect("keys lock") = set;
        count
    }

    pub fn ingest_payload(
        &self,
        body: &str,
        kind: SourceKind,
        ctx: &IngestContext,
    ) -> Result<IngestReport> {
        let trimmed = body.trim();
        if trimmed.is_empty() {
            return Ok(IngestReport::default());
        }

        if trimmed.starts_with('[') {
            if let Ok(arr) = serde_json::from_str::<Vec<serde_json::Value>>(trimmed) {
                let mut report = IngestReport::default();
                for item in arr {
                    let line = item.to_string();
                    self.process_single_line(&line, kind, ctx, &mut report)?;
                }
                return Ok(report);
            }
        }

        let mut report = IngestReport::default();
        for line in body.lines() {
            self.process_single_line(line, kind, ctx, &mut report)?;
        }
        Ok(report)
    }

    fn process_single_line(
        &self,
        line: &str,
        kind: SourceKind,
        ctx: &IngestContext,
        report: &mut IngestReport,
    ) -> Result<()> {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            return Ok(());
        }
        match parse_line(t, kind, ctx) {
            Some(ev) => {
                let alerts = self.ingest_event(ev)?;
                report.accepted_events += 1;
                report.generated_alerts += alerts;
            }
            None => {
                report.skipped_lines += 1;
                self.skipped_total.fetch_add(1, Ordering::Relaxed);
            }
        }
        Ok(())
    }

    pub fn ingest_event(&self, event: Event) -> Result<usize> {
        let ev = event.finalize();
        self.store.add(&ev)?;
        self.ingested_total.fetch_add(1, Ordering::Relaxed);

        let mut alerts = {
            let mut det = self.detector.lock().expect("detector lock");
            det.evaluate(&ev)
        };

        let ioc_alerts = {
            let matcher = self.ioc.lock().expect("ioc lock");
            matcher.evaluate(&ev)
        };
        alerts.extend(ioc_alerts);

        alerts.extend(self.ueba.evaluate(&ev));

        let alerts: Vec<Event> = alerts
            .into_iter()
            .filter(|a| !self.xdr.is_alert_suppressed(a))
            .collect();

        let count = alerts.len();
        for alert in alerts {
            self.store.add(&alert)?;
            self.playbooks.evaluate_alert(&alert, &self.xdr);
            let _ = self.alert_tx.send(alert.clone());
            if let Some(url) = &self.webhook_url {
                if alert.severity >= self.webhook_min_severity {
                    spawn_webhook(url.clone(), alert);
                }
            }
        }
        if count > 0 {
            self.alerts_total.fetch_add(count as u64, Ordering::Relaxed);
        }
        Ok(count)
    }

    /// Testa uma regra YAML arbitraria contra uma linha de log de exemplo sem altera o estado ativo.
    pub fn test_rule_yaml(
        &self,
        rule_yaml: &str,
        sample_line: &str,
        source: Option<&str>,
    ) -> Result<(bool, Vec<Event>, Option<Event>)> {
        let mut rules = Vec::new();
        for doc in serde_yaml::Deserializer::from_str(rule_yaml) {
            let r: Rule = serde::Deserialize::deserialize(doc)?;
            rules.push(r);
        }
        let mut det = Detector::new(rules)?;
        let ctx = IngestContext {
            host: Some("TEST-HOST".into()),
            tz_offset_minutes: -180,
        };
        let parsed = parse_line(sample_line, SourceKind::parse(source), &ctx);
        let Some(ev) = parsed else {
            return Ok((false, Vec::new(), None));
        };
        let ev = ev.finalize();
        let alerts = det.evaluate(&ev);
        let matched = !alerts.is_empty();
        Ok((matched, alerts, Some(ev)))
    }

    pub fn ingest_fim(&self, req: FimSnapshotRequest) -> Result<FimReportResponse> {
        let (mut rep, events) = self.xdr.process_fim(req);
        let mut total_alerts = 0usize;
        for ev in events {
            total_alerts += self.ingest_event(ev)?;
        }
        rep.generated_alerts = total_alerts;
        Ok(rep)
    }

    pub fn ingest_sca(&self, sub: ScaSubmission) -> Result<ScaHostReport> {
        let (report, events) = self.xdr.submit_sca(sub);
        for ev in events {
            let _ = self.ingest_event(ev)?;
        }
        Ok(report)
    }

    pub fn ingest_inventory(&self, inv: HostInventorySubmission) -> Result<Vec<VulnerabilityFinding>> {
        let findings = self.xdr.submit_inventory(inv);
        for v in &findings {
            let mut ev = Event::new("vuln", v.detected_at);
            ev.host = Some(v.host.clone());
            ev.category = Some("vulnerability".into());
            ev.action = Some("cve_detected".into());
            ev.outcome = Some("vulnerable".into());
            ev.event_code = Some(v.cve.clone());
            ev.severity = if v.kev || v.cvss >= 9.0 {
                10
            } else if v.cvss >= 7.0 {
                7
            } else {
                4
            };
            ev.message = format!(
                "[{}] {} {} (instalado {} < corrigido {}) — CVSS {}{}",
                v.cve,
                v.severity,
                v.package_name,
                v.installed_version,
                v.fixed_version,
                v.cvss,
                if v.kev { " [CISA KEV]" } else { "" }
            );
            ev.raw = Some(serde_json::to_value(v).unwrap_or_default());
            let _ = self.ingest_event(ev)?;
        }
        Ok(findings)
    }

    pub fn incidents(&self, window_minutes: i64) -> Result<Vec<CorrelatedIncident>> {
        let to = Utc::now();
        let from = to - Duration::minutes(window_minutes.clamp(5, 60 * 24 * 30));
        let res = self.store.search(&SearchParams {
            kind: Some("alert".into()),
            from: Some(from),
            to: Some(to),
            limit: 1000,
            ..Default::default()
        })?;
        Ok(correlate_incidents(&res.events))
    }

    pub fn rules(&self) -> Vec<Rule> {
        self.detector.lock().expect("detector lock").rules()
    }

    pub fn iocs(&self) -> Vec<IocEntry> {
        self.ioc.lock().expect("ioc lock").entries().to_vec()
    }

    pub fn reload_rules(&self) -> Result<(usize, usize)> {
        let loaded = Detector::load_dir(&self.rules_dir)?;
        let rule_count = loaded.len();
        let new_det = Detector::new(loaded)?;
        *self.detector.lock().expect("detector lock") = new_det;

        let _ = self.xdr.reload_cves(&self.rules_dir)?;
        let _ = self.playbooks.reload(&self.rules_dir)?;
        let new_ioc = IocMatcher::load_dir(&self.rules_dir)?;
        let ioc_count = new_ioc.len();
        *self.ioc.lock().expect("ioc lock") = new_ioc;

        Ok((rule_count, ioc_count))
    }

    pub fn health(&self) -> EngineHealth {
        let rules_len = self.detector.lock().expect("detector lock").rules().len();
        let ioc_len = self.ioc.lock().expect("ioc lock").len();
        let pb_len = self.playbooks.list().len();
        let key_len = self.synced_key_hashes.lock().expect("keys lock").len();
        let agents = self.xdr.list_agents();
        let online = agents.iter().filter(|a| a.status == "online").count();
        let vulns = self.xdr.list_vulnerabilities(None).len();
        EngineHealth {
            status: "ok",
            version: env!("CARGO_PKG_VERSION"),
            tls_enabled: self.tls_enabled,
            started_at: self.started_at,
            uptime_secs: (Utc::now() - self.started_at).num_seconds(),
            indexed_docs: self.store.doc_count(),
            ingested_events_total: self.ingested_total.load(Ordering::Relaxed),
            generated_alerts_total: self.alerts_total.load(Ordering::Relaxed),
            skipped_lines_total: self.skipped_total.load(Ordering::Relaxed),
            active_rules: rules_len,
            active_iocs: ioc_len,
            active_playbooks: pb_len,
            registered_agents: agents.len(),
            online_agents: online,
            open_vulnerabilities: vulns,
            synced_api_keys: key_len,
        }
    }
}

/// Envio assincrono minimalista de Webhook HTTP POST (zero dependencia TLS/OpenSSL para webhooks internos).
fn spawn_webhook(url: String, alert: Event) {
    tokio::spawn(async move {
        let Some(rest) = url.strip_prefix("http://") else {
            tracing::warn!(url = %url, "Webhook suporta apenas http:// nesta build leve sem OpenSSL");
            return;
        };
        let (host_port, path) = match rest.split_once('/') {
            Some((hp, p)) => (hp, format!("/{p}")),
            None => (rest, "/".to_string()),
        };
        let addr = if host_port.contains(':') {
            host_port.to_string()
        } else {
            format!("{host_port}:80")
        };
        let body = serde_json::json!({
            "source": "CorpSIEM",
            "severity": alert.severity,
            "rule_id": alert.rule_id,
            "rule_name": alert.rule_name,
            "host": alert.host,
            "src_ip": alert.src_ip,
            "mitre": alert.mitre,
            "message": alert.message,
            "timestamp": alert.timestamp,
        })
        .to_string();

        if let Ok(mut stream) = tokio::net::TcpStream::connect(&addr).await {
            use tokio::io::AsyncWriteExt;
            let req = format!(
                "POST {path} HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(req.as_bytes()).await;
        }
    });
}
