//! API HTTP REST (Axum) do CorpSIEM Engine.
//!
//! Endpoints:
//! - GET  /health
//! - POST /api/v1/ingest?source=auto&host=APP01&tz=-180
//! - GET  /api/v1/search?q=...&kind=event|alert&source=...&host=...&min_severity=...&from=...&to=...&limit=200
//! - GET  /api/v1/alerts?q=...&host=...&min_severity=...&window_minutes=...&limit=200
//! - GET  /api/v1/stats?window_minutes=60  (ou from/to ISO-8601)
//! - GET  /api/v1/rules
//! - POST /api/v1/rules/reload

use std::sync::Arc;

use axum::extract::{DefaultBodyLimit, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, Duration, Utc};
use serde::Deserialize;
use serde_json::json;
use tower_http::cors::CorsLayer;

use crate::index::SearchParams;
use crate::parsers::{IngestContext, SourceKind};
use crate::pipeline::Pipeline;

pub fn router(pipeline: Arc<Pipeline>) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/api/v1/health", get(health))
        .route("/api/v1/ingest", post(ingest))
        .route("/api/v1/search", get(search))
        .route("/api/v1/alerts", get(alerts))
        .route("/api/v1/stats", get(stats))
        .route("/api/v1/rules", get(list_rules))
        .route("/api/v1/rules/reload", post(reload_rules))
        .layer(DefaultBodyLimit::max(16 * 1024 * 1024)) // 16 MB por lote
        .layer(CorsLayer::permissive())
        .with_state(pipeline)
}

fn check_api_key(pipe: &Pipeline, headers: &HeaderMap) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    let Some(expected) = pipe.api_key.as_deref() else {
        return Ok(());
    };
    let provided = headers.get("x-api-key").and_then(|v| v.to_str().ok());
    if provided == Some(expected) {
        Ok(())
    } else {
        Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "X-Api-Key ausente ou invalida" })),
        ))
    }
}

fn internal_err(err: anyhow::Error) -> (StatusCode, Json<serde_json::Value>) {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({ "error": err.to_string() })),
    )
}

async fn health(State(pipe): State<Arc<Pipeline>>) -> impl IntoResponse {
    Json(pipe.health())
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
    Query(q): Query<SearchQuery>,
) -> Result<impl IntoResponse, (StatusCode, Json<serde_json::Value>)> {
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
    Query(q): Query<SearchQuery>,
) -> Result<impl IntoResponse, (StatusCode, Json<serde_json::Value>)> {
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
    Query(q): Query<StatsQuery>,
) -> Result<impl IntoResponse, (StatusCode, Json<serde_json::Value>)> {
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

async fn reload_rules(
    State(pipe): State<Arc<Pipeline>>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, (StatusCode, Json<serde_json::Value>)> {
    check_api_key(&pipe, &headers)?;
    let count = pipe.reload_rules().map_err(internal_err)?;
    Ok(Json(json!({ "reloaded": true, "active_rules": count })))
}
