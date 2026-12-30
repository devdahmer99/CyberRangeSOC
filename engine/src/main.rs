//! CorpSIEM Engine — motor SIEM & XDR em Rust (Tantivy + Axum + Sigma YAML + IOC + Syslog + SSE + FIM/SCA/CVE/Kill-Chain).

mod api;
mod config;
mod detection;
mod event;
mod index;
mod ioc;
mod parsers;
mod pipeline;
mod syslog;
mod tailer;
mod xdr;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use tracing::{error, info};

use crate::config::EngineConfig;
use crate::detection::Detector;
use crate::index::Store;
use crate::ioc::IocMatcher;
use crate::pipeline::Pipeline;
use crate::xdr::XdrManager;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "corpsiem_engine=info,tower_http=warn".into()),
        )
        .init();

    let cfg_path = std::env::args()
        .skip_while(|a| a != "--config" && a != "-c")
        .nth(1)
        .map(PathBuf::from)
        .or_else(|| {
            let p = PathBuf::from("corpsiem.toml");
            p.exists().then_some(p)
        });

    let cfg = EngineConfig::load(cfg_path.as_deref())?;
    let index_dir = cfg.data_dir.join("index");
    let store = Store::open(&index_dir)?;
    let xdr = XdrManager::open(&cfg.data_dir, &cfg.rules_dir)?;

    let rules = Detector::load_dir(&cfg.rules_dir)?;
    let rule_count = rules.len();
    let detector = Detector::new(rules)?;

    let ioc_matcher = IocMatcher::load_dir(&cfg.rules_dir)?;
    let ioc_count = ioc_matcher.len();

    let pipeline = Arc::new(Pipeline::new(
        store,
        xdr,
        detector,
        ioc_matcher,
        cfg.rules_dir.clone(),
        cfg.data_dir.clone(),
        cfg.api_key.clone(),
        cfg.webhook_url.clone(),
        cfg.webhook_min_severity,
    ));

    {
        let pipe = Arc::clone(&pipeline);
        let interval = Duration::from_millis(cfg.commit_interval_ms.max(200));
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(interval).await;
                if let Err(err) = pipe.store.commit_if_dirty() {
                    error!(error = %err, "Falha no commit periodico do Tantivy");
                }
            }
        });
    }

    if cfg.retention_days > 0 {
        let pipe = Arc::clone(&pipeline);
        let days = cfg.retention_days;
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(6 * 3600)).await;
                if let Err(err) = pipe.store.apply_retention(days) {
                    error!(error = %err, "Falha ao aplicar retencao");
                }
            }
        });
    }

    tailer::spawn_tailers(Arc::clone(&pipeline), cfg.data_dir.clone(), cfg.tail.clone());

    if let Some(syslog_addr) = cfg.syslog_bind.clone() {
        syslog::spawn_syslog_listeners(Arc::clone(&pipeline), syslog_addr);
    }

    info!(
        bind = %cfg.bind,
        data_dir = %cfg.data_dir.display(),
        rules_dir = %cfg.rules_dir.display(),
        rules = rule_count,
        iocs = ioc_count,
        syslog = ?cfg.syslog_bind,
        webhook = cfg.webhook_url.is_some(),
        "CorpSIEM XDR Engine online"
    );

    let app = api::router(Arc::clone(&pipeline));
    let listener = tokio::net::TcpListener::bind(&cfg.bind).await?;
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal(Arc::clone(&pipeline)))
        .await?;

    Ok(())
}

async fn shutdown_signal(pipeline: Arc<Pipeline>) {
    let _ = tokio::signal::ctrl_c().await;
    info!("Encerrando CorpSIEM Engine, gravando indice pendente...");
    let _ = pipeline.store.commit_if_dirty();
}
