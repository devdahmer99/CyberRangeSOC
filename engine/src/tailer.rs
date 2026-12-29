//! File tailer com checkpoint persistente para ler logs locais (alerts.json, pfirewall.log, JSONL).

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use crate::config::TailSource;
use crate::parsers::{IngestContext, SourceKind};
use crate::pipeline::Pipeline;

#[derive(Debug, Default, Serialize, Deserialize)]
struct Checkpoints {
    offsets: HashMap<String, u64>,
}

impl Checkpoints {
    fn load(path: &Path) -> Self {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    fn save(&self, path: &Path) {
        if let Ok(json) = serde_json::to_string_pretty(self) {
            let _ = std::fs::write(path, json);
        }
    }
}

pub fn spawn_tailers(pipeline: Arc<Pipeline>, data_dir: PathBuf, sources: Vec<TailSource>) {
    if sources.is_empty() {
        return;
    }
    let cp_path = data_dir.join("tail-checkpoints.json");
    let checkpoints = Arc::new(Mutex::new(Checkpoints::load(&cp_path)));

    for src in sources {
        let pipe = Arc::clone(&pipeline);
        let cps = Arc::clone(&checkpoints);
        let cp_file = cp_path.clone();
        tokio::spawn(async move {
            tail_loop(pipe, src, cps, cp_file).await;
        });
    }
}

async fn tail_loop(
    pipeline: Arc<Pipeline>,
    src: TailSource,
    checkpoints: Arc<Mutex<Checkpoints>>,
    cp_file: PathBuf,
) {
    let key = src.path.to_string_lossy().to_string();
    let kind = SourceKind::parse(Some(&src.source));
    let ctx = IngestContext {
        host: src.host.clone(),
        tz_offset_minutes: src.tz_offset_minutes,
    };

    info!(path = %key, source = %src.source, "Iniciando tailer de arquivo");

    loop {
        if let Ok(meta) = std::fs::metadata(&src.path) {
            let file_len = meta.len();
            let mut offset = {
                let mut guard = checkpoints.lock().expect("cp lock");
                match guard.offsets.get(&key).copied() {
                    Some(saved) if saved <= file_len => saved,
                    Some(_) => 0, // arquivo rotacionado/truncado
                    None => {
                        let start = if src.read_from_beginning { 0 } else { file_len };
                        guard.offsets.insert(key.clone(), start);
                        guard.save(&cp_file);
                        start
                    }
                }
            };

            if offset < file_len {
                if let Ok(file) = std::fs::File::open(&src.path) {
                    let mut reader = BufReader::new(file);
                    if reader.seek(SeekFrom::Start(offset)).is_ok() {
                        let mut line = String::new();
                        let mut batch = String::new();
                        let mut count = 0usize;
                        while let Ok(bytes) = reader.read_line(&mut line) {
                            if bytes == 0 {
                                break;
                            }
                            // So avanca o offset em linhas completas terminadas com \n
                            if !line.ends_with('\n') {
                                break;
                            }
                            offset += bytes as u64;
                            batch.push_str(&line);
                            line.clear();
                            count += 1;
                            if count >= 500 {
                                break;
                            }
                        }
                        if !batch.is_empty() {
                            if let Err(err) = pipeline.ingest_payload(&batch, kind, &ctx) {
                                warn!(path = %key, error = %err, "Erro ao ingerir lote do tailer");
                            } else {
                                let mut guard = checkpoints.lock().expect("cp lock");
                                guard.offsets.insert(key.clone(), offset);
                                guard.save(&cp_file);
                            }
                        }
                    }
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(1000)).await;
    }
}
