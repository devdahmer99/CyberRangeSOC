//! Pipeline central: Normalizacao -> Motor de Deteccao -> Indexacao Tantivy + Subsistema XDR.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use anyhow::Result;
use chrono::{DateTime, Duration, Utc};
use serde::Serialize;

use crate::detection::{Detector, Rule};
use crate::event::Event;
use crate::index::{SearchParams, Store};
use crate::parsers::{parse_line, IngestContext, SourceKind};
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
    pub started_at: DateTime<Utc>,
    pub uptime_secs: i64,
    pub indexed_docs: u64,
    pub ingested_events_total: u64,
    pub generated_alerts_total: u64,
    pub skipped_lines_total: u64,
    pub active_rules: usize,
    pub registered_agents: usize,
    pub online_agents: usize,
    pub open_vulnerabilities: usize,
}

pub struct Pipeline {
    pub store: Store,
    pub xdr: XdrManager,
    detector: Mutex<Detector>,
    rules_dir: PathBuf,
    started_at: DateTime<Utc>,
    ingested_total: AtomicU64,
    alerts_total: AtomicU64,
    skipped_total: AtomicU64,
    pub api_key: Option<String>,
}

impl Pipeline {
    pub fn new(
        store: Store,
        xdr: XdrManager,
        detector: Detector,
        rules_dir: PathBuf,
        api_key: Option<String>,
    ) -> Self {
        Self {
            store,
            xdr,
            detector: Mutex::new(detector),
            rules_dir,
            started_at: Utc::now(),
            ingested_total: AtomicU64::new(0),
            alerts_total: AtomicU64::new(0),
            skipped_total: AtomicU64::new(0),
            api_key,
        }
    }

    /// Ingere um payload bruto (NDJSON, array JSON ou linhas de texto como pfirewall.log).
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

    /// Indexa um evento ja normalizado, avalia regras de deteccao e indexa eventuais alertas.
    pub fn ingest_event(&self, event: Event) -> Result<usize> {
        let ev = event.finalize();
        self.store.add(&ev)?;
        self.ingested_total.fetch_add(1, Ordering::Relaxed);

        let alerts = {
            let mut det = self.detector.lock().expect("detector lock");
            det.evaluate(&ev)
        };

        let count = alerts.len();
        for alert in &alerts {
            self.store.add(alert)?;
        }
        if count > 0 {
            self.alerts_total.fetch_add(count as u64, Ordering::Relaxed);
        }
        Ok(count)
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

    pub fn reload_rules(&self) -> Result<usize> {
        let loaded = Detector::load_dir(&self.rules_dir)?;
        let count = loaded.len();
        let new_det = Detector::new(loaded)?;
        *self.detector.lock().expect("detector lock") = new_det;
        let _ = self.xdr.reload_cves(&self.rules_dir)?;
        Ok(count)
    }

    pub fn health(&self) -> EngineHealth {
        let rules_len = self.detector.lock().expect("detector lock").rules().len();
        let agents = self.xdr.list_agents();
        let online = agents.iter().filter(|a| a.status == "online").count();
        let vulns = self.xdr.list_vulnerabilities(None).len();
        EngineHealth {
            status: "ok",
            version: env!("CARGO_PKG_VERSION"),
            started_at: self.started_at,
            uptime_secs: (Utc::now() - self.started_at).num_seconds(),
            indexed_docs: self.store.doc_count(),
            ingested_events_total: self.ingested_total.load(Ordering::Relaxed),
            generated_alerts_total: self.alerts_total.load(Ordering::Relaxed),
            skipped_lines_total: self.skipped_total.load(Ordering::Relaxed),
            active_rules: rules_len,
            registered_agents: agents.len(),
            online_agents: online,
            open_vulnerabilities: vulns,
        }
    }
}
