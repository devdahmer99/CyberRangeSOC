//! CorpSIEM Engine — motor leve de ingestao, deteccao e indexacao em Rust (Tantivy + Axum).

mod api;
mod config;
mod detection;
mod event;
mod index;
mod parsers;
mod pipeline;
mod tailer;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use tracing::{error, info};

use crate::config::EngineConfig;
use crate::detection::Detector;
use crate::index::Store;
use crate::pipeline::Pipeline;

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

    let rules = Detector::load_dir(&cfg.rules_dir)?;
    let rule_count = rules.len();
    let detector = Detector::new(rules)?;

    let pipeline = Arc::new(Pipeline::new(
        store,
        detector,
        cfg.rules_dir.clone(),
        cfg.api_key.clone(),
    ));

    // Loop de commit em lote (evita flush por evento e mantem busca quase em tempo real)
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

    // Loop de retencao (roda a cada 6 horas)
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

    // Tailers de arquivos locais configurados
    tailer::spawn_tailers(Arc::clone(&pipeline), cfg.data_dir.clone(), cfg.tail.clone());

    info!(
        bind = %cfg.bind,
        data_dir = %cfg.data_dir.display(),
        rules_dir = %cfg.rules_dir.display(),
        rules = rule_count,
        "CorpSIEM Engine online"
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
