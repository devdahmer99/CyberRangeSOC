//! Pipeline central: Normalizacao -> Motor de Deteccao -> Indexacao Tantivy.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use anyhow::Result;
use chrono::{DateTime, Utc};
use serde::Serialize;

use crate::detection::{Detector, Rule};
use crate::event::Event;
use crate::index::Store;
use crate::parsers::{parse_line, IngestContext, SourceKind};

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
}

pub struct Pipeline {
    pub store: Store,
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
        detector: Detector,
        rules_dir: PathBuf,
        api_key: Option<String>,
    ) -> Self {
        Self {
            store,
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

        // Suporta array JSON: [{...}, {...}]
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

    pub fn rules(&self) -> Vec<Rule> {
        self.detector.lock().expect("detector lock").rules()
    }

    pub fn reload_rules(&self) -> Result<usize> {
        let loaded = Detector::load_dir(&self.rules_dir)?;
        let count = loaded.len();
        let new_det = Detector::new(loaded)?;
        *self.detector.lock().expect("detector lock") = new_det;
        Ok(count)
    }

    pub fn health(&self) -> EngineHealth {
        let rules_len = self.detector.lock().expect("detector lock").rules().len();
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
        }
    }
}
