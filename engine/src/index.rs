//! Armazenamento e busca baseados em Tantivy (o "Lucene do Rust").
//! Substitui o Wazuh Indexer (OpenSearch/JVM) com uma fracao da memoria.

use std::ops::Bound;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use anyhow::{Context, Result};
use chrono::{DateTime, Duration, Utc};
use serde::Serialize;
use serde_json::{json, Value as Json};
use tantivy::aggregation::agg_req::Aggregations;
use tantivy::aggregation::agg_result::AggregationResults;
use tantivy::aggregation::{AggregationCollector, AggregationLimits};
use tantivy::collector::{Count, TopDocs};
use tantivy::query::{AllQuery, BooleanQuery, Occur, Query, QueryParser, RangeQuery, TermQuery};
use tantivy::schema::{
    DateOptions, DateTimePrecision, Field, IndexRecordOption, Schema, Value, FAST, INDEXED, STORED, STRING, TEXT,
};
use tantivy::{doc, DateTime as TDateTime, Index, IndexReader, IndexWriter, Order, ReloadPolicy, TantivyDocument, Term};

use crate::event::Event;

#[derive(Clone, Copy)]
struct Fields {
    id: Field,
    timestamp: Field,
    kind: Field,
    source: Field,
    host: Field,
    category: Field,
    action: Field,
    outcome: Field,
    severity: Field,
    src_ip: Field,
    dst_ip: Field,
    src_port: Field,
    dst_port: Field,
    protocol: Field,
    user: Field,
    event_code: Field,
    rule_id: Field,
    rule_name: Field,
    mitre: Field,
    message: Field,
    doc: Field,
}

pub struct Store {
    index: Index,
    reader: IndexReader,
    writer: Mutex<IndexWriter>,
    f: Fields,
    dirty: AtomicBool,
}

#[derive(Debug, Clone, Default)]
pub struct SearchParams {
    pub q: Option<String>,
    pub from: Option<DateTime<Utc>>,
    pub to: Option<DateTime<Utc>>,
    pub kind: Option<String>,
    pub source: Option<String>,
    pub host: Option<String>,
    pub min_severity: Option<u64>,
    pub limit: usize,
}

#[derive(Debug, Serialize)]
pub struct SearchResult {
    pub total: usize,
    pub took_ms: u128,
    pub events: Vec<Event>,
}

#[derive(Debug, Serialize, Clone)]
pub struct Bucket {
    pub key: String,
    pub count: u64,
}

#[derive(Debug, Serialize, Clone)]
pub struct TimeBucket {
    pub ts: String,
    pub events: u64,
    pub alerts: u64,
}

#[derive(Debug, Serialize)]
pub struct Stats {
    pub from: DateTime<Utc>,
    pub to: DateTime<Utc>,
    pub took_ms: u128,
    pub total_events: usize,
    pub total_alerts: usize,
    pub by_source: Vec<Bucket>,
    pub by_category: Vec<Bucket>,
    pub by_host: Vec<Bucket>,
    pub by_outcome: Vec<Bucket>,
    pub top_src_ip: Vec<Bucket>,
    pub top_dst_port: Vec<Bucket>,
    pub top_users: Vec<Bucket>,
    pub alerts_by_rule: Vec<Bucket>,
    pub alerts_by_severity: Vec<Bucket>,
    pub alerts_by_mitre: Vec<Bucket>,
    pub alerts_by_host: Vec<Bucket>,
    pub timeline: Vec<TimeBucket>,
    pub interval: String,
}

impl Store {
    pub fn open(dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(dir).with_context(|| format!("criando {}", dir.display()))?;

        let mut sb = Schema::builder();
        let kw = STRING | FAST;
        let date_opts = DateOptions::from(INDEXED)
            .set_stored()
            .set_fast()
            .set_precision(DateTimePrecision::Milliseconds);
        let f = Fields {
            id: sb.add_text_field("id", STRING | STORED),
            timestamp: sb.add_date_field("timestamp", date_opts),
            kind: sb.add_text_field("kind", kw.clone()),
            source: sb.add_text_field("source", kw.clone()),
            host: sb.add_text_field("host", kw.clone()),
            category: sb.add_text_field("category", kw.clone()),
            action: sb.add_text_field("action", kw.clone()),
            outcome: sb.add_text_field("outcome", kw.clone()),
            severity: sb.add_u64_field("severity", INDEXED | FAST),
            src_ip: sb.add_text_field("src_ip", kw.clone()),
            dst_ip: sb.add_text_field("dst_ip", kw.clone()),
            src_port: sb.add_u64_field("src_port", INDEXED | FAST),
            dst_port: sb.add_u64_field("dst_port", INDEXED | FAST),
            protocol: sb.add_text_field("protocol", kw.clone()),
            user: sb.add_text_field("user", kw.clone()),
            event_code: sb.add_text_field("event_code", kw.clone()),
            rule_id: sb.add_text_field("rule_id", kw.clone()),
            rule_name: sb.add_text_field("rule_name", kw.clone()),
            mitre: sb.add_text_field("mitre", kw),
            message: sb.add_text_field("message", TEXT),
            doc: sb.add_text_field("doc", STORED),
        };
        let schema = sb.build();

        let mmap = tantivy::directory::MmapDirectory::open(dir)?;
        let index = Index::open_or_create(mmap, schema)?;
        let writer = index.writer(64 * 1024 * 1024)?;
        let reader = index.reader_builder().reload_policy(ReloadPolicy::Manual).try_into()?;

        Ok(Self { index, reader, writer: Mutex::new(writer), f, dirty: AtomicBool::new(false) })
    }

    fn tdate(dt: DateTime<Utc>) -> TDateTime {
        TDateTime::from_timestamp_millis(dt.timestamp_millis())
    }

    pub fn add(&self, e: &Event) -> Result<()> {
        let f = self.f;
        let mut d = doc!(
            f.id => e.id.clone(),
            f.timestamp => Self::tdate(e.timestamp),
            f.kind => e.kind.clone(),
            f.source => e.source.clone(),
            f.severity => e.severity,
            f.message => e.message.clone(),
            f.doc => serde_json::to_string(e)?,
        );
        let opt = |d: &mut TantivyDocument, field: Field, v: &Option<String>| {
            if let Some(v) = v.as_deref().filter(|x| !x.is_empty()) {
                d.add_text(field, v);
            }
        };
        opt(&mut d, f.host, &e.host);
        opt(&mut d, f.category, &e.category);
        opt(&mut d, f.action, &e.action);
        opt(&mut d, f.outcome, &e.outcome);
        opt(&mut d, f.src_ip, &e.src_ip);
        opt(&mut d, f.dst_ip, &e.dst_ip);
        opt(&mut d, f.protocol, &e.protocol);
        opt(&mut d, f.user, &e.user);
        opt(&mut d, f.event_code, &e.event_code);
        opt(&mut d, f.rule_id, &e.rule_id);
        opt(&mut d, f.rule_name, &e.rule_name);
        if let Some(p) = e.src_port {
            d.add_u64(f.src_port, p);
        }
        if let Some(p) = e.dst_port {
            d.add_u64(f.dst_port, p);
        }
        for m in &e.mitre {
            d.add_text(f.mitre, m);
        }

        self.writer.lock().expect("writer lock").add_document(d)?;
        self.dirty.store(true, Ordering::Release);
        Ok(())
    }

    /// Commit em lote (chamado periodicamente). Retorna true se houve commit.
    pub fn commit_if_dirty(&self) -> Result<bool> {
        if !self.dirty.swap(false, Ordering::AcqRel) {
            return Ok(false);
        }
        self.writer.lock().expect("writer lock").commit()?;
        self.reader.reload()?;
        Ok(true)
    }

    /// Remove documentos mais antigos que `days`.
    pub fn apply_retention(&self, days: i64) -> Result<()> {
        let cutoff = Utc::now() - Duration::days(days);
        let q = RangeQuery::new_date_bounds("timestamp".to_string(), Bound::Unbounded, Bound::Excluded(Self::tdate(cutoff)));
        let mut w = self.writer.lock().expect("writer lock");
        w.delete_query(Box::new(q))?;
        w.commit()?;
        drop(w);
        self.reader.reload()?;
        Ok(())
    }

    pub fn doc_count(&self) -> u64 {
        self.reader.searcher().num_docs()
    }

    fn term(&self, field: Field, v: &str) -> Box<dyn Query> {
        Box::new(TermQuery::new(Term::from_field_text(field, v), IndexRecordOption::Basic))
    }

    fn build_query(&self, p: &SearchParams) -> Result<Box<dyn Query>> {
        let mut clauses: Vec<(Occur, Box<dyn Query>)> = Vec::new();

        if let Some(q) = p.q.as_deref().map(str::trim).filter(|q| !q.is_empty() && *q != "*") {
            let f = self.f;
            let mut qp = QueryParser::for_index(
                &self.index,
                vec![f.message, f.host, f.user, f.src_ip, f.dst_ip, f.rule_name, f.event_code, f.action],
            );
            qp.set_conjunction_by_default();
            let (parsed, _errors) = qp.parse_query_lenient(q);
            clauses.push((Occur::Must, parsed));
        }

        if p.from.is_some() || p.to.is_some() {
            let lo = p.from.map(|d| Bound::Included(Self::tdate(d))).unwrap_or(Bound::Unbounded);
            let hi = p.to.map(|d| Bound::Included(Self::tdate(d))).unwrap_or(Bound::Unbounded);
            clauses.push((Occur::Must, Box::new(RangeQuery::new_date_bounds("timestamp".to_string(), lo, hi))));
        }
        if let Some(k) = p.kind.as_deref().filter(|x| !x.is_empty()) {
            clauses.push((Occur::Must, self.term(self.f.kind, k)));
        }
        if let Some(s) = p.source.as_deref().filter(|x| !x.is_empty()) {
            clauses.push((Occur::Must, self.term(self.f.source, s)));
        }
        if let Some(h) = p.host.as_deref().filter(|x| !x.is_empty()) {
            clauses.push((Occur::Must, self.term(self.f.host, h)));
        }
        if let Some(min) = p.min_severity.filter(|m| *m > 0) {
            clauses.push((
                Occur::Must,
                Box::new(RangeQuery::new_u64_bounds("severity".to_string(), Bound::Included(min), Bound::Unbounded)),
            ));
        }

        Ok(if clauses.is_empty() { Box::new(AllQuery) } else { Box::new(BooleanQuery::new(clauses)) })
    }

    pub fn search(&self, p: &SearchParams) -> Result<SearchResult> {
        let started = std::time::Instant::now();
        let searcher = self.reader.searcher();
        let query = self.build_query(p)?;
        let limit = p.limit.clamp(1, 1000);

        let collector = (Count, TopDocs::with_limit(limit).order_by_fast_field::<TDateTime>("timestamp", Order::Desc));
        let (total, top) = searcher.search(&query, &collector)?;

        let mut events = Vec::with_capacity(top.len());
        for (_ts, addr) in top {
            let d: TantivyDocument = searcher.doc(addr)?;
            if let Some(raw) = d.get_first(self.f.doc).and_then(|v| v.as_str()) {
                if let Ok(e) = serde_json::from_str::<Event>(raw) {
                    events.push(e);
                }
            }
        }
        Ok(SearchResult { total, took_ms: started.elapsed().as_millis(), events })
    }

    fn aggregate(&self, query: &dyn Query, req: Json) -> Result<Json> {
        let aggs: Aggregations = serde_json::from_value(req)?;
        let collector = AggregationCollector::from_aggs(aggs, AggregationLimits::default());
        let res: AggregationResults = self.reader.searcher().search(query, &collector)?;
        Ok(serde_json::to_value(res)?)
    }

    pub fn stats(&self, from: DateTime<Utc>, to: DateTime<Utc>) -> Result<Stats> {
        let started = std::time::Instant::now();
        let span = to - from;
        let interval = if span <= Duration::hours(2) {
            "1m"
        } else if span <= Duration::hours(12) {
            "5m"
        } else if span <= Duration::days(2) {
            "30m"
        } else if span <= Duration::days(14) {
            "3h"
        } else {
            "1d"
        };

        let base = SearchParams { from: Some(from), to: Some(to), ..Default::default() };
        let events_q = self.build_query(&SearchParams { kind: Some("event".into()), ..base.clone() })?;
        let alerts_q = self.build_query(&SearchParams { kind: Some("alert".into()), ..base.clone() })?;

        let searcher = self.reader.searcher();
        let total_events = searcher.search(&events_q, &Count)?;
        let total_alerts = searcher.search(&alerts_q, &Count)?;

        let terms = |field: &str, size: u32| json!({ "terms": { "field": field, "size": size } });
        let hist = json!({ "date_histogram": { "field": "timestamp", "fixed_interval": interval } });

        let ev = self.aggregate(
            &*events_q,
            json!({
                "by_source": terms("source", 10),
                "by_category": terms("category", 10),
                "by_host": terms("host", 10),
                "by_outcome": terms("outcome", 10),
                "top_src_ip": terms("src_ip", 10),
                "top_dst_port": terms("dst_port", 10),
                "top_users": terms("user", 10),
                "timeline": hist.clone(),
            }),
        )?;
        let al = self.aggregate(
            &*alerts_q,
            json!({
                "by_rule": terms("rule_name", 10),
                "by_severity": terms("severity", 16),
                "by_mitre": terms("mitre", 15),
                "by_host": terms("host", 10),
                "timeline": hist,
            }),
        )?;

        Ok(Stats {
            from,
            to,
            took_ms: started.elapsed().as_millis(),
            total_events,
            total_alerts,
            by_source: buckets(&ev, "by_source"),
            by_category: buckets(&ev, "by_category"),
            by_host: buckets(&ev, "by_host"),
            by_outcome: buckets(&ev, "by_outcome"),
            top_src_ip: buckets(&ev, "top_src_ip"),
            top_dst_port: buckets(&ev, "top_dst_port"),
            top_users: buckets(&ev, "top_users"),
            alerts_by_rule: buckets(&al, "by_rule"),
            alerts_by_severity: buckets(&al, "by_severity"),
            alerts_by_mitre: buckets(&al, "by_mitre"),
            alerts_by_host: buckets(&al, "by_host"),
            timeline: merge_timeline(&ev, &al),
            interval: interval.to_string(),
        })
    }
}

fn key_to_string(k: &Json) -> String {
    match k {
        Json::String(s) => s.clone(),
        Json::Number(n) => n.as_f64().map(|f| if f.fract() == 0.0 { format!("{}", f as i64) } else { n.to_string() }).unwrap_or_default(),
        other => other.to_string(),
    }
}

fn buckets(res: &Json, name: &str) -> Vec<Bucket> {
    res.get(name)
        .and_then(|a| a.get("buckets"))
        .and_then(|b| b.as_array())
        .map(|arr| {
            arr.iter()
                .map(|b| Bucket {
                    key: b.get("key").map(key_to_string).unwrap_or_default(),
                    count: b.get("doc_count").and_then(|c| c.as_u64()).unwrap_or(0),
                })
                .collect()
        })
        .unwrap_or_default()
}

fn hist_map(res: &Json) -> std::collections::BTreeMap<i64, u64> {
    let mut m = std::collections::BTreeMap::new();
    if let Some(arr) = res.get("timeline").and_then(|t| t.get("buckets")).and_then(|b| b.as_array()) {
        for b in arr {
            let key = b.get("key").and_then(|k| k.as_f64()).unwrap_or(0.0) as i64;
            let count = b.get("doc_count").and_then(|c| c.as_u64()).unwrap_or(0);
            m.insert(key, count);
        }
    }
    m
}

fn merge_timeline(ev: &Json, al: &Json) -> Vec<TimeBucket> {
    let e = hist_map(ev);
    let a = hist_map(al);
    let mut keys: Vec<i64> = e.keys().chain(a.keys()).copied().collect();
    keys.sort_unstable();
    keys.dedup();
    keys.into_iter()
        .map(|k| TimeBucket {
            ts: DateTime::<Utc>::from_timestamp_millis(k).map(|d| d.to_rfc3339()).unwrap_or_default(),
            events: *e.get(&k).unwrap_or(&0),
            alerts: *a.get(&k).unwrap_or(&0),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::minutes_ago;

    fn ev(source: &str, kind: &str, minutes: i64, src: &str, port: u64) -> Event {
        let mut e = Event::new(source, minutes_ago(minutes));
        e.kind = kind.into();
        e.host = Some("APP01".into());
        e.src_ip = Some(src.into());
        e.dst_port = Some(port);
        e.category = Some("network".into());
        e.message = format!("firewall drop to port {port}");
        if kind == "alert" {
            e.rule_name = Some("Port scan".into());
            e.mitre = vec!["T1046".into()];
            e.severity = 8;
        }
        e.finalize()
    }

    #[test]
    fn index_search_and_aggregate() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        for p in [22, 80, 443, 3389, 445] {
            store.add(&ev("pfirewall", "event", 5, "192.168.10.1", p)).unwrap();
        }
        store.add(&ev("pfirewall", "event", 5, "192.168.10.100", 80)).unwrap();
        store.add(&ev("corpsiem", "alert", 4, "192.168.10.1", 0)).unwrap();
        assert!(store.commit_if_dirty().unwrap());
        assert!(!store.commit_if_dirty().unwrap());
        assert_eq!(store.doc_count(), 7);

        // busca full-text + filtro
        let r = store.search(&SearchParams { q: Some("3389".into()), limit: 10, ..Default::default() }).unwrap();
        assert_eq!(r.total, 1);
        let r = store.search(&SearchParams { q: Some("src_ip:192.168.10.1".into()), kind: Some("event".into()), limit: 50, ..Default::default() }).unwrap();
        assert_eq!(r.total, 5);
        let r = store.search(&SearchParams { min_severity: Some(8), limit: 10, ..Default::default() }).unwrap();
        assert_eq!(r.total, 1);
        assert_eq!(r.events[0].kind, "alert");

        // agregacoes
        let s = store.stats(minutes_ago(60), Utc::now()).unwrap();
        assert_eq!(s.total_events, 6);
        assert_eq!(s.total_alerts, 1);
        assert_eq!(s.top_src_ip[0].key, "192.168.10.1");
        assert_eq!(s.top_src_ip[0].count, 5);
        assert_eq!(s.alerts_by_mitre[0].key, "T1046");
        assert!(!s.timeline.is_empty());
        assert!(s.top_dst_port.iter().any(|b| b.key == "80" && b.count == 2));
    }

    #[test]
    fn retention_removes_old_docs() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        store.add(&ev("pfirewall", "event", 60 * 24 * 30, "10.0.0.1", 1)).unwrap();
        store.add(&ev("pfirewall", "event", 1, "10.0.0.2", 2)).unwrap();
        store.commit_if_dirty().unwrap();
        store.apply_retention(14).unwrap();
        assert_eq!(store.doc_count(), 1);
    }
}
