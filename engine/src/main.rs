//! CorpSIEM Engine — motor SIEM & XDR em Rust
//! (Tantivy + Axum/Rustls HTTPS + Sigma Importer + IOC + Syslog + SSE + SOAR Playbooks + FIM/SCA/CVE/Kill-Chain).

mod api;
mod cold_storage;
mod config;
mod detection;
mod event;
mod index;
mod ioc;
mod nats_worker;
mod parsers;
mod pipeline;
mod playbooks;
mod sigma;
mod syslog;
mod tailer;
mod ueba;
mod xdr;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use axum_server::tls_rustls::RustlsConfig;
use tracing::{error, info};

use crate::config::EngineConfig;
use crate::detection::Detector;
use crate::index::Store;
use crate::ioc::IocMatcher;
use crate::pipeline::Pipeline;
use crate::playbooks::PlaybookEngine;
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
    let playbooks = PlaybookEngine::load_dir(&cfg.rules_dir)?;
    let pb_count = playbooks.list().len();

    let rules = Detector::load_dir(&cfg.rules_dir)?;
    let rule_count = rules.len();
    let detector = Detector::new(rules)?;

    let ioc_matcher = IocMatcher::load_dir(&cfg.rules_dir)?;
    let ioc_count = ioc_matcher.len();

    let tls_enabled = cfg.tls_cert_path.is_some() && cfg.tls_key_path.is_some();

    let pipeline = Arc::new(Pipeline::new(
        store,
        xdr,
        playbooks,
        detector,
        ioc_matcher,
        cfg.rules_dir.clone(),
        cfg.data_dir.clone(),
        cfg.api_key.clone(),
        cfg.webhook_url.clone(),
        cfg.webhook_min_severity,
        tls_enabled,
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

    // Worker de TTL automatico para desbloqueio de IP no Active Response
    {
        let pipe = Arc::clone(&pipeline);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(30)).await;
                let n = pipe.xdr.expire_active_responses();
                if n > 0 {
                    info!(unblocked = n, "TTL de Active Response expirado; unblock_ip enfileirado");
                }
            }
        });
    }

    tailer::spawn_tailers(Arc::clone(&pipeline), cfg.data_dir.clone(), cfg.tail.clone());
    nats_worker::spawn_nats_worker(Arc::clone(&pipeline));
    cold_storage::spawn_cold_archive_worker(Arc::clone(&pipeline), cfg.data_dir.clone());

    if let Some(syslog_addr) = cfg.syslog_bind.clone() {
        syslog::spawn_syslog_listeners(Arc::clone(&pipeline), syslog_addr);
    }

    info!(
        bind = %cfg.bind,
        tls = tls_enabled,
        rules = rule_count,
        iocs = ioc_count,
        playbooks = pb_count,
        syslog = ?cfg.syslog_bind,
        "CorpSIEM XDR Engine online"
    );

    let app = api::router(Arc::clone(&pipeline));
    if let (Some(cert), Some(key)) = (cfg.tls_cert_path, cfg.tls_key_path) {
        let addr: SocketAddr = cfg.bind.parse().context("Endereco bind invalido")?;
        let tls_cfg = RustlsConfig::from_pem_file(&cert, &key)
            .await
            .with_context(|| format!("Carregando certificado TLS {} / {}", cert.display(), key.display()))?;
        info!(cert = %cert.display(), "HTTPS/TLS nativo (rustls) ativado");
        axum_server::bind_rustls(addr, tls_cfg)
            .serve(app.into_make_service())
            .await?;
    } else {
        let listener = tokio::net::TcpListener::bind(&cfg.bind).await?;
        axum::serve(listener, app)
            .with_graceful_shutdown(shutdown_signal(Arc::clone(&pipeline)))
            .await?;
    }

    Ok(())
}

async fn shutdown_signal(pipeline: Arc<Pipeline>) {
    let _ = tokio::signal::ctrl_c().await;
    info!("Encerrando CorpSIEM Engine, gravando indice pendente...");
    let _ = pipeline.store.commit_if_dirty();
}
