//! API HTTP REST + SSE (Axum) do CorpSIEM Engine (SIEM + XDR + Threat Intel).

use std::convert::Infallible;
use std::sync::Arc;

use axum::extract::{DefaultBodyLimit, Path as AxumPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::response::IntoResponse;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use chrono::{DateTime, Duration, Utc};
use serde::Deserialize;
use serde_json::json;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::StreamExt;
use tower_http::cors::CorsLayer;

use crate::index::SearchParams;
use crate::parsers::{IngestContext, SourceKind};
use crate::pipeline::Pipeline;
use crate::xdr::{
    ActiveResponseRequest, AgentHeartbeat, FimSnapshotRequest, ForensicsTaskRequest,
    HostInventorySubmission, HostIsolationRequest, ScaSubmission,
};

pub fn router(pipeline: Arc<Pipeline>) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/api/v1/health", get(health))
        .route("/metrics", get(prometheus_metrics))
        .route("/api/v1/ingest", post(ingest))
        .route("/api/v1/search", get(search))
        .route("/api/v1/alerts", get(alerts))
        .route("/api/v1/stream", get(stream_alerts))
        .route("/api/v1/stats", get(stats))
        .route("/api/v1/rules", get(list_rules))
        .route("/api/v1/rules/reload", post(reload_rules))
        .route("/api/v1/cves/reload", post(reload_cves))
        .route("/api/v1/ueba/baselines", get(ueba_baselines))
        .route("/api/v1/diagnostics", get(engine_diagnostics))
        .route("/api/v1/rules/test", post(test_rule))
        .route("/api/v1/rules/import-sigma", post(import_sigma))
        .route("/api/v1/mitre-matrix", get(mitre_matrix))
        .route("/api/v1/playbooks", get(list_playbooks))
        .route("/api/v1/iocs", get(list_iocs))
        .route("/api/v1/internal/api-keys", post(sync_api_keys))
        // ---------------- Endpoints XDR ----------------
        .route("/api/v1/agents", get(list_agents))
        .route("/api/v1/agents/heartbeat", post(agent_heartbeat))
        .route("/api/v1/agents/enroll", post(agent_enroll))
        .route("/api/v1/agents/update-manifest", get(agent_update_manifest))
        .route("/api/v1/fim", get(list_fim).post(submit_fim))
        .route("/api/v1/sca", get(list_sca).post(submit_sca))
        .route("/api/v1/inventory", get(list_inventory).post(submit_inventory))
        .route("/api/v1/vulnerabilities", get(list_vulnerabilities))
        .route("/api/v1/incidents", get(list_incidents))
        .route("/api/v1/active-response", get(list_ar).post(create_ar))
        .route("/api/v1/active-response/{id}/decision", post(decide_ar))
        .route("/api/v1/active-response/poll/{host}", get(poll_ar))
        .route("/api/v1/active-response/{id}/complete", post(complete_ar))
        // ---------------- Isolation & Live Forensics ----------------
        .route("/api/v1/isolation", post(request_isolation))
        .route("/api/v1/forensics", get(list_forensics).post(create_forensics))
        .route("/api/v1/forensics/poll/{host}", get(poll_forensics))
        .route("/api/v1/forensics/{id}/complete", post(complete_forensics))
        // ---------------- Cloud / SaaS & Cold Archive ----------------
        .route("/api/v1/cloud/ingest", post(cloud_ingest))
        .route("/api/v1/archive/export", post(archive_export))
        .route("/api/v1/suppressions", get(list_suppressions).post(create_suppression))
        .route("/api/v1/suppressions/{id}", delete(delete_suppression))
        .layer(DefaultBodyLimit::max(16 * 1024 * 1024))
        .layer(CorsLayer::permissive())
        .with_state(pipeline)
}

fn check_api_key(
    pipe: &Pipeline,
    headers: &HeaderMap,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    let provided = headers.get("x-api-key").and_then(|v| v.to_str().ok());
    if pipe.validate_api_key(provided) {
        Ok(())
    } else {
        Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "X-Api-Key ausente, revogada ou invalida" })),
        ))
    }
}

fn internal_err(err: anyhow::Error) -> (StatusCode, Json<serde_json::Value>) {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({ "error": err.to_string() })),
    )
}

fn bad_req(err: anyhow::Error) -> (StatusCode, Json<serde_json::Value>) {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({ "error": err.to_string() })),
    )
}

async fn health(State(pipe): State<Arc<Pipeline>>) -> impl IntoResponse {
    Json(pipe.health())
}

async fn stream_alerts(
    State(pipe): State<Arc<Pipeline>>,
) -> Sse<impl tokio_stream::Stream<Item = Result<SseEvent, Infallible>>> {
    let rx = pipe.alert_tx.subscribe();
    let stream = BroadcastStream::new(rx).filter_map(|res| match res {
        Ok(alert) => {
            let data = serde_json::to_string(&alert).unwrap_or_else(|_| "{}".into());
            Some(Ok(SseEvent::default().event("alert").data(data)))
        }
        Err(_) => None,
    });
    Sse::new(stream).keep_alive(KeepAlive::default())
}

#[derive(Debug, Deserialize, Default)]
struct IngestQuery {
    source: Option<String>,
    host: Option<String>,
    tz: Option<i32>,
    commit: Option<bool>,
}

async fn ingest(
    State(pipe): State<Arc<Pipeline>>,
    headers: HeaderMap,
    Query(q): Query<IngestQuery>,
    body: String,
) -> Result<impl IntoResponse, (StatusCode, Json<serde_json::Value>)> {
    check_api_key(&pipe, &headers)?;

    let host = q.host.or_else(|| {
        headers
            .get("x-corpsiem-host")
            .and_then(|v| v.to_str().ok())
            .map(String::from)
    });
    let tz = q.tz.unwrap_or(-180);
    let kind = SourceKind::parse(q.source.as_deref());
    let ctx = IngestContext {
        host,
        tz_offset_minutes: tz,
    };

    let report = pipe.ingest_payload(&body, kind, &ctx).map_err(internal_err)?;
    if q.commit.unwrap_or(false) {
        pipe.store.commit_if_dirty().map_err(internal_err)?;
    }
    Ok(Json(report))
}

#[derive(Debug, Deserialize, Default)]
struct SearchQuery {
    q: Option<String>,
    kind: Option<String>,
    source: Option<String>,
    host: Option<String>,
    min_severity: Option<u64>,
    from: Option<String>,
    to: Option<String>,
    window_minutes: Option<i64>,
    limit: Option<usize>,
}

fn parse_dt(s: Option<&str>) -> Option<DateTime<Utc>> {
    s.and_then(|raw| DateTime::parse_from_rfc3339(raw).ok())
        .map(|dt| dt.with_timezone(&Utc))
}

fn resolve_window(
    from: Option<&str>,
    to: Option<&str>,
    window_minutes: Option<i64>,
) -> (Option<DateTime<Utc>>, Option<DateTime<Utc>>) {
    let to_dt = parse_dt(to);
    let from_dt = parse_dt(from).or_else(|| {
        window_minutes
            .filter(|m| *m > 0)
            .map(|m| to_dt.unwrap_or_else(Utc::now) - Duration::minutes(m))
    });
    (from_dt, to_dt)
}

async fn search(
    State(pipe): State<Arc<Pipeline>>,
    headers: HeaderMap,
    Query(q): Query<SearchQuery>,
) -> Result<impl IntoResponse, (StatusCode, Json<serde_json::Value>)> {
    check_api_key(&pipe, &headers)?;
    let (from, to) = resolve_window(q.from.as_deref(), q.to.as_deref(), q.window_minutes);
    let params = SearchParams {
        q: q.q,
        from,
        to,
        kind: q.kind,
        source: q.source,
        host: q.host,
        min_severity: q.min_severity,
        limit: q.limit.unwrap_or(200),
    };
    let res = pipe.store.search(&params).map_err(internal_err)?;
    Ok(Json(res))
}

async fn alerts(
    State(pipe): State<Arc<Pipeline>>,
    headers: HeaderMap,
    Query(q): Query<SearchQuery>,
) -> Result<impl IntoResponse, (StatusCode, Json<serde_json::Value>)> {
    check_api_key(&pipe, &headers)?;
    let (from, to) = resolve_window(q.from.as_deref(), q.to.as_deref(), q.window_minutes);
    let params = SearchParams {
        q: q.q,
        from,
        to,
        kind: Some("alert".into()),
        source: q.source,
        host: q.host,
        min_severity: q.min_severity,
        limit: q.limit.unwrap_or(200),
    };
    let res = pipe.store.search(&params).map_err(internal_err)?;
    Ok(Json(res))
}

#[derive(Debug, Deserialize, Default)]
struct StatsQuery {
    from: Option<String>,
    to: Option<String>,
    window_minutes: Option<i64>,
}

async fn stats(
    State(pipe): State<Arc<Pipeline>>,
    headers: HeaderMap,
    Query(q): Query<StatsQuery>,
) -> Result<impl IntoResponse, (StatusCode, Json<serde_json::Value>)> {
    check_api_key(&pipe, &headers)?;
    let to = parse_dt(q.to.as_deref()).unwrap_or_else(Utc::now);
    let from = parse_dt(q.from.as_deref())
        .unwrap_or_else(|| to - Duration::minutes(q.window_minutes.unwrap_or(1440).max(1)));
    let res = pipe.store.stats(from, to).map_err(internal_err)?;
    Ok(Json(res))
}

async fn list_rules(State(pipe): State<Arc<Pipeline>>) -> impl IntoResponse {
    let rules = pipe.rules();
    Json(json!({ "total": rules.len(), "rules": rules }))
}

async fn list_iocs(State(pipe): State<Arc<Pipeline>>) -> impl IntoResponse {
    let iocs = pipe.iocs();
    Json(json!({ "total": iocs.len(), "iocs": iocs }))
}

async fn reload_rules(
    State(pipe): State<Arc<Pipeline>>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, (StatusCode, Json<serde_json::Value>)> {
    check_api_key(&pipe, &headers)?;
    let (rule_count, ioc_count) = pipe.reload_rules().map_err(internal_err)?;
    Ok(Json(json!({ "reloaded": true, "active_rules": rule_count, "active_iocs": ioc_count })))
}

async fn reload_cves(
    State(pipe): State<Arc<Pipeline>>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, (StatusCode, Json<serde_json::Value>)> {
    check_api_key(&pipe, &headers)?;
    let rules_dir = std::path::PathBuf::from(
        std::env::var("CORPSIEM_RULES_DIR").unwrap_or_else(|_| "./rules".into()),
    );
    let count = pipe.xdr.reload_cves(&rules_dir).map_err(internal_err)?;
    Ok(Json(json!({ "reloaded": true, "cve_catalog_total": count })))
}

async fn ueba_baselines(
    State(pipe): State<Arc<Pipeline>>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, (StatusCode, Json<serde_json::Value>)> {
    check_api_key(&pipe, &headers)?;
    Ok(Json(pipe.ueba.summary()))
}

async fn engine_diagnostics(
    State(pipe): State<Arc<Pipeline>>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, (StatusCode, Json<serde_json::Value>)> {
    check_api_key(&pipe, &headers)?;
    let agents = pipe.xdr.list_agents();
    let isolated = agents.iter().filter(|a| a.isolated).map(|a| a.host.clone()).collect::<Vec<_>>();
    Ok(Json(json!({
        "health": pipe.health(),
        "cve_catalog_total": pipe.xdr.cve_count(),
        "ueba": pipe.ueba.summary(),
        "isolated_hosts": isolated,
        "suppressions_count": pipe.xdr.list_suppressions().len(),
        "forensics_tasks_count": pipe.xdr.list_forensics_tasks(None).len()
    })))
}

#[derive(Debug, Deserialize)]
struct TestRuleBody {
    rule_yaml: String,
    sample_line: String,
    #[serde(default)]
    source: Option<String>,
}

async fn test_rule(
    State(pipe): State<Arc<Pipeline>>,
    Json(body): Json<TestRuleBody>,
) -> Result<impl IntoResponse, (StatusCode, Json<serde_json::Value>)> {
    let (matched, alerts, parsed_event) = pipe
        .test_rule_yaml(&body.rule_yaml, &body.sample_line, body.source.as_deref())
        .map_err(bad_req)?;
    Ok(Json(json!({
        "matched": matched,
        "alerts": alerts,
        "parsed_event": parsed_event
    })))
}

#[derive(Debug, Deserialize)]
struct ImportSigmaBody {
    sigma_yaml: String,
}

async fn import_sigma(
    Json(body): Json<ImportSigmaBody>,
) -> Result<impl IntoResponse, (StatusCode, Json<serde_json::Value>)> {
    let rule = crate::sigma::convert_sigma_to_rule(&body.sigma_yaml).map_err(bad_req)?;
    let yaml = serde_yaml::to_string(&rule).map_err(|e| bad_req(anyhow::anyhow!(e)))?;
    Ok(Json(json!({ "rule": rule, "corpsiem_yaml": yaml })))
}

async fn list_playbooks(State(pipe): State<Arc<Pipeline>>) -> impl IntoResponse {
    let playbooks = pipe.playbooks.list();
    let history = pipe.playbooks.history();
    Json(json!({
        "total": playbooks.len(),
        "playbooks": playbooks,
        "history": history
    }))
}

async fn mitre_matrix(State(pipe): State<Arc<Pipeline>>) -> Result<impl IntoResponse, (StatusCode, Json<serde_json::Value>)> {
    let rules = pipe.rules();
    let to = Utc::now();
    let from = to - Duration::days(7);
    let stats = pipe.store.stats(from, to).map_err(internal_err)?;

    let mut alert_counts: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
    for b in &stats.alerts_by_mitre {
        alert_counts.insert(b.key.to_ascii_uppercase(), b.count);
    }

    let mut tech_map: std::collections::BTreeMap<String, (usize, u64, Vec<String>)> = std::collections::BTreeMap::new();
    for r in &rules {
        for m in &r.mitre {
            let key = m.to_ascii_uppercase();
            let entry = tech_map.entry(key.clone()).or_insert((0, 0, Vec::new()));
            entry.0 += 1;
            entry.1 = *alert_counts.get(&key).unwrap_or(&0);
            entry.2.push(r.id.clone());
        }
    }

    let items: Vec<serde_json::Value> = tech_map
        .into_iter()
        .map(|(technique, (rule_count, alerts, rule_ids))| {
            json!({
                "technique": technique,
                "rule_count": rule_count,
                "alert_count_7d": alerts,
                "rule_ids": rule_ids
            })
        })
        .collect();

    Ok(Json(json!({
        "covered_techniques": items.len(),
        "techniques": items
    })))
}

#[derive(Debug, Deserialize)]
struct SyncKeysBody {
    hashes: Vec<String>,
}

async fn sync_api_keys(
    State(pipe): State<Arc<Pipeline>>,
    headers: HeaderMap,
    Json(body): Json<SyncKeysBody>,
) -> Result<impl IntoResponse, (StatusCode, Json<serde_json::Value>)> {
    // Sincronizacao permitida pela chave mestra ou quando nao ha chave mestra definida
    if pipe.requires_api_key() {
        let provided = headers.get("x-api-key").and_then(|v| v.to_str().ok());
        if pipe.api_key.as_deref() != provided {
            return Err((
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "Chave mestra invalida para sincronizacao" })),
            ));
        }
    }
    let count = pipe.sync_api_key_hashes(body.hashes);
    Ok(Json(json!({ "synced": true, "active_keys": count })))
}

// ---------------- Handlers XDR ----------------

async fn list_agents(State(pipe): State<Arc<Pipeline>>) -> impl IntoResponse {
    let agents = pipe.xdr.list_agents();
    Json(json!({ "total": agents.len(), "agents": agents }))
}

async fn agent_heartbeat(
    State(pipe): State<Arc<Pipeline>>,
    headers: HeaderMap,
    Json(hb): Json<AgentHeartbeat>,
) -> Result<impl IntoResponse, (StatusCode, Json<serde_json::Value>)> {
    check_api_key(&pipe, &headers)?;
    let rec = pipe.xdr.record_heartbeat(hb);
    Ok(Json(rec))
}

#[derive(Debug, Deserialize, Default)]
struct HostFilterQuery {
    host: Option<String>,
    limit: Option<usize>,
    commit: Option<bool>,
    window_minutes: Option<i64>,
}

async fn list_fim(
    State(pipe): State<Arc<Pipeline>>,
    Query(q): Query<HostFilterQuery>,
) -> impl IntoResponse {
    let changes = pipe.xdr.list_fim_changes(q.host.as_deref(), q.limit.unwrap_or(200));
    Json(json!({ "total": changes.len(), "changes": changes }))
}

async fn submit_fim(
    State(pipe): State<Arc<Pipeline>>,
    headers: HeaderMap,
    Query(q): Query<HostFilterQuery>,
    Json(req): Json<FimSnapshotRequest>,
) -> Result<impl IntoResponse, (StatusCode, Json<serde_json::Value>)> {
    check_api_key(&pipe, &headers)?;
    let rep = pipe.ingest_fim(req).map_err(internal_err)?;
    if q.commit.unwrap_or(false) {
        pipe.store.commit_if_dirty().map_err(internal_err)?;
    }
    Ok(Json(rep))
}

async fn list_sca(State(pipe): State<Arc<Pipeline>>) -> impl IntoResponse {
    let reports = pipe.xdr.list_sca();
    Json(json!({ "total": reports.len(), "reports": reports }))
}

async fn submit_sca(
    State(pipe): State<Arc<Pipeline>>,
    headers: HeaderMap,
    Query(q): Query<HostFilterQuery>,
    Json(sub): Json<ScaSubmission>,
) -> Result<impl IntoResponse, (StatusCode, Json<serde_json::Value>)> {
    check_api_key(&pipe, &headers)?;
    let rep = pipe.ingest_sca(sub).map_err(internal_err)?;
    if q.commit.unwrap_or(false) {
        pipe.store.commit_if_dirty().map_err(internal_err)?;
    }
    Ok(Json(rep))
}

async fn list_inventory(State(pipe): State<Arc<Pipeline>>) -> impl IntoResponse {
    let inv = pipe.xdr.list_inventories();
    Json(json!({ "total": inv.len(), "inventories": inv }))
}

async fn submit_inventory(
    State(pipe): State<Arc<Pipeline>>,
    headers: HeaderMap,
    Query(q): Query<HostFilterQuery>,
    Json(inv): Json<HostInventorySubmission>,
) -> Result<impl IntoResponse, (StatusCode, Json<serde_json::Value>)> {
    check_api_key(&pipe, &headers)?;
    let vulns = pipe.ingest_inventory(inv).map_err(internal_err)?;
    if q.commit.unwrap_or(false) {
        pipe.store.commit_if_dirty().map_err(internal_err)?;
    }
    Ok(Json(json!({ "vulnerabilities_found": vulns.len(), "vulnerabilities": vulns })))
}

async fn list_vulnerabilities(
    State(pipe): State<Arc<Pipeline>>,
    Query(q): Query<HostFilterQuery>,
) -> impl IntoResponse {
    let vulns = pipe.xdr.list_vulnerabilities(q.host.as_deref());
    Json(json!({ "total": vulns.len(), "vulnerabilities": vulns }))
}

async fn list_incidents(
    State(pipe): State<Arc<Pipeline>>,
    Query(q): Query<HostFilterQuery>,
) -> Result<impl IntoResponse, (StatusCode, Json<serde_json::Value>)> {
    let incs = pipe.incidents(q.window_minutes.unwrap_or(1440)).map_err(internal_err)?;
    Ok(Json(json!({ "total": incs.len(), "incidents": incs })))
}

async fn list_ar(State(pipe): State<Arc<Pipeline>>) -> impl IntoResponse {
    let items = pipe.xdr.list_active_responses();
    Json(json!({ "total": items.len(), "actions": items }))
}

async fn create_ar(
    State(pipe): State<Arc<Pipeline>>,
    headers: HeaderMap,
    Json(req): Json<ActiveResponseRequest>,
) -> Result<impl IntoResponse, (StatusCode, Json<serde_json::Value>)> {
    check_api_key(&pipe, &headers)?;
    let act = pipe.xdr.queue_active_response(req).map_err(bad_req)?;
    Ok(Json(act))
}

#[derive(Debug, Deserialize)]
struct ArDecisionBody {
    approve: bool,
}

async fn decide_ar(
    State(pipe): State<Arc<Pipeline>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<ArDecisionBody>,
) -> Result<impl IntoResponse, (StatusCode, Json<serde_json::Value>)> {
    check_api_key(&pipe, &headers)?;
    let act = pipe.xdr.approve_or_cancel_ar(&id, body.approve).map_err(bad_req)?;
    Ok(Json(act))
}

async fn poll_ar(
    State(pipe): State<Arc<Pipeline>>,
    headers: HeaderMap,
    AxumPath(host): AxumPath<String>,
) -> Result<impl IntoResponse, (StatusCode, Json<serde_json::Value>)> {
    check_api_key(&pipe, &headers)?;
    let items = pipe.xdr.poll_queued_ar_for_host(&host);
    Ok(Json(json!({ "actions": items })))
}

#[derive(Debug, Deserialize)]
struct ArCompleteBody {
    success: bool,
    #[serde(default)]
    output: Option<String>,
}

async fn complete_ar(
    State(pipe): State<Arc<Pipeline>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<ArCompleteBody>,
) -> Result<impl IntoResponse, (StatusCode, Json<serde_json::Value>)> {
    check_api_key(&pipe, &headers)?;
    let act = pipe.xdr.complete_ar(&id, body.success, body.output).map_err(bad_req)?;
    Ok(Json(act))
}

#[derive(Debug, Deserialize)]
struct CreateSuppressionBody {
    #[serde(default)]
    rule_id: Option<String>,
    #[serde(default)]
    host: Option<String>,
    #[serde(default)]
    src_ip: Option<String>,
    #[serde(default)]
    user: Option<String>,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    ttl_hours: Option<i64>,
}

async fn list_suppressions(
    State(pipe): State<Arc<Pipeline>>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, (StatusCode, Json<serde_json::Value>)> {
    check_api_key(&pipe, &headers)?;
    let items = pipe.xdr.list_suppressions();
    Ok(Json(json!({ "total": items.len(), "suppressions": items })))
}

async fn create_suppression(
    State(pipe): State<Arc<Pipeline>>,
    headers: HeaderMap,
    Json(body): Json<CreateSuppressionBody>,
) -> Result<impl IntoResponse, (StatusCode, Json<serde_json::Value>)> {
    check_api_key(&pipe, &headers)?;
    let sup = pipe
        .xdr
        .add_suppression(body.rule_id, body.host, body.src_ip, body.user, body.reason, body.ttl_hours)
        .map_err(bad_req)?;
    Ok(Json(sup))
}

async fn delete_suppression(
    State(pipe): State<Arc<Pipeline>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Result<impl IntoResponse, (StatusCode, Json<serde_json::Value>)> {
    check_api_key(&pipe, &headers)?;
    let removed = pipe.xdr.remove_suppression(&id);
    if removed {
        Ok(Json(json!({ "deleted": true, "id": id })))
    } else {
        Err((StatusCode::NOT_FOUND, Json(json!({ "error": "Supressao nao encontrada" }))))
    }
}

async fn request_isolation(
    State(pipe): State<Arc<Pipeline>>,
    headers: HeaderMap,
    Json(req): Json<HostIsolationRequest>,
) -> Result<impl IntoResponse, (StatusCode, Json<serde_json::Value>)> {
    check_api_key(&pipe, &headers)?;
    let act = pipe.xdr.queue_host_isolation(req).map_err(bad_req)?;
    Ok(Json(act))
}

async fn list_forensics(
    State(pipe): State<Arc<Pipeline>>,
    headers: HeaderMap,
    Query(q): Query<HostFilterQuery>,
) -> Result<impl IntoResponse, (StatusCode, Json<serde_json::Value>)> {
    check_api_key(&pipe, &headers)?;
    let tasks = pipe.xdr.list_forensics_tasks(q.host.as_deref());
    Ok(Json(json!({ "total": tasks.len(), "tasks": tasks })))
}

async fn create_forensics(
    State(pipe): State<Arc<Pipeline>>,
    headers: HeaderMap,
    Json(req): Json<ForensicsTaskRequest>,
) -> Result<impl IntoResponse, (StatusCode, Json<serde_json::Value>)> {
    check_api_key(&pipe, &headers)?;
    let task = pipe.xdr.queue_forensics_task(req).map_err(bad_req)?;
    Ok(Json(task))
}

async fn poll_forensics(
    State(pipe): State<Arc<Pipeline>>,
    headers: HeaderMap,
    AxumPath(host): AxumPath<String>,
) -> Result<impl IntoResponse, (StatusCode, Json<serde_json::Value>)> {
    check_api_key(&pipe, &headers)?;
    let tasks = pipe.xdr.poll_forensics_for_host(&host);
    Ok(Json(json!({ "tasks": tasks })))
}

#[derive(Debug, Deserialize)]
struct ForensicsCompleteBody {
    success: bool,
    #[serde(default)]
    result: Option<serde_json::Value>,
    #[serde(default)]
    error: Option<String>,
}

async fn complete_forensics(
    State(pipe): State<Arc<Pipeline>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<ForensicsCompleteBody>,
) -> Result<impl IntoResponse, (StatusCode, Json<serde_json::Value>)> {
    check_api_key(&pipe, &headers)?;
    let task = pipe
        .xdr
        .complete_forensics_task(&id, body.success, body.result, body.error)
        .map_err(bad_req)?;
    Ok(Json(task))
}

#[derive(Debug, Deserialize, Default)]
struct CloudIngestQuery {
    provider: Option<String>, // entra | m365 | cloudtrail
    commit: Option<bool>,
}

async fn cloud_ingest(
    State(pipe): State<Arc<Pipeline>>,
    headers: HeaderMap,
    Query(q): Query<CloudIngestQuery>,
    Json(payload): Json<serde_json::Value>,
) -> Result<impl IntoResponse, (StatusCode, Json<serde_json::Value>)> {
    check_api_key(&pipe, &headers)?;
    let provider = q.provider.unwrap_or_else(|| "cloudtrail".into()).to_ascii_lowercase();
    let now = Utc::now();
    let mut events = Vec::new();

    if provider == "cloudtrail" {
        let recs = payload
            .get("Records")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_else(|| vec![payload.clone()]);
        for r in recs {
            let mut ev = crate::event::Event::new("cloudtrail", now);
            ev.host = Some(
                r.get("awsRegion")
                    .and_then(|v| v.as_str())
                    .map(|reg| format!("AWS-{reg}"))
                    .unwrap_or_else(|| "AWS-CLOUD".into()),
            );
            ev.category = Some("cloud".into());
            ev.action = r.get("eventName").and_then(|v| v.as_str()).map(String::from);
            ev.src_ip = r.get("sourceIPAddress").and_then(|v| v.as_str()).map(String::from);
            ev.user = r
                .pointer("/userIdentity/userName")
                .or_else(|| r.pointer("/userIdentity/arn"))
                .and_then(|v| v.as_str())
                .map(String::from);
            let err_code = r.get("errorCode").and_then(|v| v.as_str());
            ev.outcome = Some(if err_code.is_some() { "failure".into() } else { "success".into() });
            ev.severity = if err_code.is_some() { 7 } else { 3 };
            ev.event_code = ev.action.clone();
            ev.message = format!(
                "[CloudTrail] {} on {} by {} from {}{}",
                ev.action.as_deref().unwrap_or("event"),
                r.get("eventSource").and_then(|v| v.as_str()).unwrap_or("aws"),
                ev.user.as_deref().unwrap_or("unknown"),
                ev.src_ip.as_deref().unwrap_or("-"),
                err_code.map(|e| format!(" error={e}")).unwrap_or_default()
            );
            ev.raw = Some(r);
            events.push(ev);
        }
    } else if provider == "workspace" {
        // Google Workspace Admin / Login Audit JSON
        let recs = if let Some(arr) = payload.as_array() {
            arr.clone()
        } else if let Some(arr) = payload.get("items").and_then(|v| v.as_array()) {
            arr.clone()
        } else {
            vec![payload]
        };
        for r in recs {
            let mut ev = crate::event::Event::new("google_workspace", now);
            ev.host = Some("GOOGLE-WORKSPACE".into());
            ev.category = Some("cloud".into());
            ev.user = r.pointer("/actor/email").and_then(|v| v.as_str()).map(String::from);
            ev.src_ip = r.get("ipAddress").and_then(|v| v.as_str()).map(String::from);
            ev.action = r.pointer("/events/0/name").and_then(|v| v.as_str()).map(String::from);
            ev.outcome = Some("info".into());
            ev.severity = 4;
            ev.message = format!(
                "[GoogleWorkspace] {} by {} from {}",
                ev.action.as_deref().unwrap_or("audit"),
                ev.user.as_deref().unwrap_or("-"),
                ev.src_ip.as_deref().unwrap_or("-")
            );
            ev.raw = Some(r);
            events.push(ev);
        }
    } else {
        // Microsoft Entra ID / M365 sign-in logs
        let recs = if let Some(arr) = payload.as_array() {
            arr.clone()
        } else if let Some(arr) = payload.get("value").and_then(|v| v.as_array()) {
            arr.clone()
        } else {
            vec![payload]
        };
        for r in recs {
            let mut ev = crate::event::Event::new("entra_id", now);
            ev.host = Some("MICROSOFT-ENTRA".into());
            ev.category = Some("authentication".into());
            ev.user = r
                .get("userPrincipalName")
                .or_else(|| r.get("userDisplayName"))
                .and_then(|v| v.as_str())
                .map(String::from);
            ev.src_ip = r.get("ipAddress").and_then(|v| v.as_str()).map(String::from);
            let err_code = r.pointer("/status/errorCode").and_then(|v| v.as_i64()).unwrap_or(0);
            ev.action = Some("sign_in".into());
            ev.outcome = Some(if err_code == 0 { "success".into() } else { "failure".into() });
            ev.severity = if err_code == 0 { 3 } else { 6 };
            ev.event_code = Some(err_code.to_string());
            ev.message = format!(
                "[EntraID] Sign-in {} for {} app={} from {} errorCode={}",
                ev.outcome.as_deref().unwrap_or("-"),
                ev.user.as_deref().unwrap_or("-"),
                r.get("appDisplayName").and_then(|v| v.as_str()).unwrap_or("-"),
                ev.src_ip.as_deref().unwrap_or("-"),
                err_code
            );
            ev.raw = Some(r);
            events.push(ev);
        }
    }

    let ingested = events.len();
    let mut alerts_triggered = 0usize;
    for ev in events {
        alerts_triggered += pipe.ingest_event(ev).map_err(internal_err)?;
    }
    if q.commit.unwrap_or(false) {
        pipe.store.commit_if_dirty().map_err(internal_err)?;
    }

    Ok(Json(json!({
        "provider": provider,
        "ingested": ingested,
        "alerts_triggered": alerts_triggered
    })))
}

async fn prometheus_metrics(State(pipe): State<Arc<Pipeline>>) -> impl IntoResponse {
    let h = pipe.health();
    let agents = pipe.xdr.list_agents();
    let online = agents.iter().filter(|a| a.status == "online").count();
    let isolated = agents.iter().filter(|a| a.isolated).count();
    let ar_total = pipe.xdr.list_active_responses().len();
    let for_total = pipe.xdr.list_forensics_tasks(None).len();
    let sup_total = pipe.xdr.list_suppressions().len();
    let cve_total = pipe.xdr.cve_count();

    let body = format!(
        "# HELP corpsiem_up CorpSIEM Engine health status (1=up)\n\
         # TYPE corpsiem_up gauge\n\
         corpsiem_up 1\n\
         # HELP corpsiem_uptime_seconds Tempo de execucao do motor Rust\n\
         # TYPE corpsiem_uptime_seconds gauge\n\
         corpsiem_uptime_seconds {}\n\
         # HELP corpsiem_events_ingested_total Total acumulado de eventos ingeridos\n\
         # TYPE corpsiem_events_ingested_total counter\n\
         corpsiem_events_ingested_total {}\n\
         # HELP corpsiem_alerts_generated_total Total acumulado de alertas gerados\n\
         # TYPE corpsiem_alerts_generated_total counter\n\
         corpsiem_alerts_generated_total {}\n\
         # HELP corpsiem_indexed_docs Total de documentos no indice Tantivy\n\
         # TYPE corpsiem_indexed_docs gauge\n\
         corpsiem_indexed_docs {}\n\
         # HELP corpsiem_skipped_lines_total Total de linhas ignoradas\n\
         # TYPE corpsiem_skipped_lines_total counter\n\
         corpsiem_skipped_lines_total {}\n\
         # HELP corpsiem_active_rules Total de regras de deteccao ativas\n\
         # TYPE corpsiem_active_rules gauge\n\
         corpsiem_active_rules {}\n\
         # HELP corpsiem_active_iocs Total de IOCs de Threat Intel ativos\n\
         # TYPE corpsiem_active_iocs gauge\n\
         corpsiem_active_iocs {}\n\
         # HELP corpsiem_cve_catalog_total Total de CVEs no catalogo offline (CISA KEV + curado)\n\
         # TYPE corpsiem_cve_catalog_total gauge\n\
         corpsiem_cve_catalog_total {}\n\
         # HELP corpsiem_agents_total Total de agentes registrados\n\
         # TYPE corpsiem_agents_total gauge\n\
         corpsiem_agents_total {}\n\
         # HELP corpsiem_agents_online Agentes online\n\
         # TYPE corpsiem_agents_online gauge\n\
         corpsiem_agents_online {}\n\
         # HELP corpsiem_agents_isolated Agentes em quarentena (Host Isolation)\n\
         # TYPE corpsiem_agents_isolated gauge\n\
         corpsiem_agents_isolated {}\n\
         # HELP corpsiem_active_responses_total Total de acoes Active Response registradas\n\
         # TYPE corpsiem_active_responses_total gauge\n\
         corpsiem_active_responses_total {}\n\
         # HELP corpsiem_forensics_tasks_total Total de tarefas forenses registradas\n\
         # TYPE corpsiem_forensics_tasks_total gauge\n\
         corpsiem_forensics_tasks_total {}\n\
         # HELP corpsiem_suppressions_total Total de supressoes ativas\n\
         # TYPE corpsiem_suppressions_total gauge\n\
         corpsiem_suppressions_total {}\n",
        h.uptime_secs,
        h.ingested_events_total,
        h.generated_alerts_total,
        h.indexed_docs,
        h.skipped_lines_total,
        h.active_rules,
        h.active_iocs,
        cve_total,
        agents.len(),
        online,
        isolated,
        ar_total,
        for_total,
        sup_total
    );

    (
        StatusCode::OK,
        [("content-type", "text/plain; version=0.0.4; charset=utf-8")],
        body,
    )
}

#[derive(Debug, Deserialize)]
struct EnrollRequest {
    host: String,
    #[serde(default)]
    enrollment_token: Option<String>,
    #[serde(default)]
    os: Option<String>,
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    tenant_id: Option<String>,
}

async fn agent_enroll(
    State(pipe): State<Arc<Pipeline>>,
    Json(req): Json<EnrollRequest>,
) -> Result<impl IntoResponse, (StatusCode, Json<serde_json::Value>)> {
    if let Ok(expected) = std::env::var("CORPSIEM_ENROLL_TOKEN") {
        if !expected.trim().is_empty() && req.enrollment_token.as_deref() != Some(expected.trim()) {
            return Err((
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "enrollment_token invalido" })),
            ));
        }
    }
    let host_up = req.host.trim().to_ascii_uppercase();
    let rec = pipe.xdr.record_heartbeat(AgentHeartbeat {
        host: host_up.clone(),
        ip: None,
        os: req.os,
        os_version: None,
        domain: None,
        role: req.role.or_else(|| Some("Endpoint".into())),
        agent_version: Some("enrolled".into()),
        cpu_percent: None,
        ram_total_mb: None,
        ram_used_mb: None,
        disk_free_gb: None,
        active_response_enabled: false,
    });
    let hmac_required = std::env::var("CORPSIEM_COMMAND_SECRET")
        .ok()
        .is_some_and(|s| !s.trim().is_empty());
    Ok(Json(json!({
        "enrolled": true,
        "host": rec.host,
        "tenant_id": req.tenant_id.unwrap_or_else(|| "default".into()),
        "hmac_signing_required": hmac_required,
        "mtls_recommended": true,
        "poll_secs": 5
    })))
}

#[derive(Debug, Deserialize, Default)]
struct UpdateManifestQuery {
    host: Option<String>,
}

async fn agent_update_manifest(Query(q): Query<UpdateManifestQuery>) -> impl IntoResponse {
    use sha2::{Digest, Sha256};
    let host = q.host.unwrap_or_else(|| "DEFAULT".into()).to_ascii_uppercase();
    let target_ver = std::env::var("CORPSIEM_AGENT_LATEST_VERSION")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "0.4.0-native-rust".into());
    let canary_pct: u32 = std::env::var("CORPSIEM_CANARY_PERCENT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(25)
        .min(100);
    let digest = Sha256::digest(host.as_bytes());
    let bucket = (digest[0] as u32) % 100;
    let eligible = bucket < canary_pct;
    let stage = if canary_pct <= 5 {
        "canary-5%"
    } else if canary_pct <= 25 {
        "canary-25%"
    } else {
        "general-availability"
    };
    Json(json!({
        "host": host,
        "latest_version": target_ver,
        "canary_percent": canary_pct,
        "host_bucket": bucket,
        "eligible_for_update": eligible,
        "rollout_stage": stage,
        "signature_alg": "SHA256-RSA/HMAC"
    }))
}

#[derive(Debug, Deserialize, Default)]
struct ArchiveExportQuery {
    window_minutes: Option<i64>,
    limit: Option<usize>,
}

async fn archive_export(
    State(pipe): State<Arc<Pipeline>>,
    headers: HeaderMap,
    Query(q): Query<ArchiveExportQuery>,
) -> Result<impl IntoResponse, (StatusCode, Json<serde_json::Value>)> {
    use sha2::{Digest, Sha256};
    check_api_key(&pipe, &headers)?;
    let window = q.window_minutes.unwrap_or(1440);
    let limit = q.limit.unwrap_or(5000).clamp(1, 50_000);
    let now = Utc::now();
    let params = SearchParams {
        from: Some(now - Duration::minutes(window)),
        to: Some(now),
        limit,
        ..Default::default()
    };
    let res = pipe.store.search(&params).map_err(internal_err)?;
    let dir = std::path::PathBuf::from(std::env::var("CORPSIEM_DATA_DIR").unwrap_or_else(|_| "./data".into()))
        .join("cold-archive");
    std::fs::create_dir_all(&dir).map_err(|e| internal_err(e.into()))?;
    let file_name = format!("corpsiem-cold-{}.ndjson", now.format("%Y%m%d-%H%M%S"));
    let full_path = dir.join(&file_name);

    let mut content = String::new();
    for ev in &res.events {
        if let Ok(line) = serde_json::to_string(ev) {
            content.push_str(&line);
            content.push('\n');
        }
    }
    let sha256 = hex::encode(Sha256::digest(content.as_bytes()));
    std::fs::write(&full_path, content.as_bytes()).map_err(|e| internal_err(e.into()))?;

    Ok(Json(json!({
        "archived": true,
        "file": file_name,
        "path": full_path.to_string_lossy(),
        "events_exported": res.events.len(),
        "size_bytes": content.len(),
        "sha256": sha256,
        "tier": "cold-ndjson-s3-ready"
    })))
}
