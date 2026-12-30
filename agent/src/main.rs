//! CorpSIEM Native Agent (Rust)
//! - Binario unico estatico e ultraleve (Linux e Windows)
//! - Heartbeat com telemetria de host
//! - Coleta incremental de arquivos de log com checkpoint em disco
//! - Monitoramento de Integridade de Arquivos (FIM SHA-256)
//! - Fila local resiliente em disco (spool/retry) quando o servidor SIEM esta indisponivel

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Result;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::{info, warn};

const AGENT_VERSION: &str = "0.1.0-native-rust";

#[derive(Debug, Clone)]
struct AgentConfig {
    engine_url: String,
    api_key: Option<String>,
    host: String,
    state_dir: PathBuf,
    watch_logs: Vec<(PathBuf, String)>, // (path, source)
    fim_dirs: Vec<PathBuf>,
    poll_secs: u64,
    once: bool,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Checkpoints {
    offsets: HashMap<String, u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SpoolEntry {
    path_and_query: String,
    content_type: String,
    body: String,
}

#[derive(Debug, Serialize)]
struct FimItem {
    path: String,
    item_type: String,
    sha256: String,
    size: u64,
}

impl AgentConfig {
    fn from_args() -> Self {
        let args: Vec<String> = std::env::args().collect();
        let get_arg = |flag: &str| -> Option<String> {
            args.iter()
                .position(|a| a == flag)
                .and_then(|i| args.get(i + 1).cloned())
        };

        let engine_url = get_arg("--engine")
            .or_else(|| std::env::var("CORPSIEM_ENGINE_URL").ok())
            .unwrap_or_else(|| "http://127.0.0.1:9201".into());
        let api_key = get_arg("--api-key").or_else(|| std::env::var("CORPSIEM_API_KEY").ok());
        let host = get_arg("--host").unwrap_or_else(detect_hostname);
        let state_dir = get_arg("--state-dir")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("./corpsiem-agent-state"));
        let poll_secs = get_arg("--poll")
            .and_then(|v| v.parse().ok())
            .unwrap_or(5);
        let once = args.iter().any(|a| a == "--once");

        let mut watch_logs = Vec::new();
        for i in 0..args.len() {
            if args[i] == "--log" {
                if let Some(spec) = args.get(i + 1) {
                    if let Some((path, src)) = spec.rsplit_once(':') {
                        watch_logs.push((PathBuf::from(path), src.to_string()));
                    } else {
                        watch_logs.push((PathBuf::from(spec), "auto".to_string()));
                    }
                }
            }
        }

        let mut fim_dirs = Vec::new();
        for i in 0..args.len() {
            if args[i] == "--fim-dir" {
                if let Some(d) = args.get(i + 1) {
                    fim_dirs.push(PathBuf::from(d));
                }
            }
        }

        Self {
            engine_url,
            api_key,
            host,
            state_dir,
            watch_logs,
            fim_dirs,
            poll_secs,
            once,
        }
    }
}

fn detect_hostname() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .ok()
        .or_else(|| std::fs::read_to_string("/etc/hostname").ok().map(|s| s.trim().to_string()))
        .unwrap_or_else(|| "UNKNOWN-HOST".into())
}

fn parse_http_url(url: &str) -> Option<(String, String)> {
    let rest = url.strip_prefix("http://")?;
    let (host_port, prefix) = match rest.split_once('/') {
        Some((hp, p)) => (hp.to_string(), format!("/{}", p.trim_end_matches('/'))),
        None => (rest.trim_end_matches('/').to_string(), String::new()),
    };
    let addr = if host_port.contains(':') {
        host_port
    } else {
        format!("{host_port}:80")
    };
    Some((addr, prefix))
}

async fn http_post(
    engine_url: &str,
    path_and_query: &str,
    content_type: &str,
    body: &str,
    api_key: Option<&str>,
    host_header: &str,
) -> Result<()> {
    let (addr, prefix) = parse_http_url(engine_url)
        .ok_or_else(|| anyhow::anyhow!("URL invalida (use http://host:porta): {engine_url}"))?;
    let mut stream = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(&addr)).await??;
    let key_line = match api_key {
        Some(k) if !k.is_empty() => format!("X-Api-Key: {k}\r\n"),
        _ => String::new(),
    };
    let req = format!(
        "POST {prefix}{path_and_query} HTTP/1.1\r\nHost: {addr}\r\nX-CorpSIEM-Host: {host_header}\r\n{key_line}Content-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).await?;
    let mut resp = [0u8; 256];
    let n = stream.read(&mut resp).await?;
    let first_line = String::from_utf8_lossy(&resp[..n]);
    let status = first_line
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    anyhow::ensure!(status.is_ok(), "HTTP {status}");
    Ok(())
}

trait HttpOk {
    fn is_ok(self) -> bool;
}
impl HttpOk for u16 {
    fn is_ok(self) -> bool {
        (200..300).contains(&self)
    }
}

fn spool_path(state_dir: &Path) -> PathBuf {
    state_dir.join("spool.jsonl")
}

fn enqueue_spool(state_dir: &Path, entry: &SpoolEntry) -> Result<()> {
    std::fs::create_dir_all(state_dir)?;
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(spool_path(state_dir))?;
    writeln!(file, "{}", serde_json::to_string(entry)?)?;
    Ok(())
}

fn load_spool(state_dir: &Path) -> Vec<SpoolEntry> {
    let p = spool_path(state_dir);
    let Ok(text) = std::fs::read_to_string(p) else {
        return Vec::new();
    };
    text.lines()
        .filter_map(|l| serde_json::from_str::<SpoolEntry>(l).ok())
        .collect()
}

fn save_spool(state_dir: &Path, entries: &[SpoolEntry]) {
    let p = spool_path(state_dir);
    if entries.is_empty() {
        let _ = std::fs::remove_file(p);
        return;
    }
    if let Ok(mut f) = std::fs::File::create(p) {
        for e in entries {
            if let Ok(line) = serde_json::to_string(e) {
                let _ = writeln!(f, "{line}");
            }
        }
    }
}

async fn send_or_spool(cfg: &AgentConfig, entry: SpoolEntry) {
    if let Err(err) = http_post(
        &cfg.engine_url,
        &entry.path_and_query,
        &entry.content_type,
        &entry.body,
        cfg.api_key.as_deref(),
        &cfg.host,
    )
    .await
    {
        warn!(error = %err, "Engine indisponivel; enfileirando lote no spool local");
        let _ = enqueue_spool(&cfg.state_dir, &entry);
    }
}

async fn flush_spool(cfg: &AgentConfig) {
    let pending = load_spool(&cfg.state_dir);
    if pending.is_empty() {
        return;
    }
    let mut remaining = Vec::new();
    let mut sent = 0usize;
    for (idx, item) in pending.iter().enumerate() {
        if http_post(
            &cfg.engine_url,
            &item.path_and_query,
            &item.content_type,
            &item.body,
            cfg.api_key.as_deref(),
            &cfg.host,
        )
        .await
        .is_ok()
        {
            sent += 1;
        } else {
            remaining.extend(pending[idx..].iter().cloned());
            break;
        }
    }
    if sent > 0 {
        info!(sent, remaining = remaining.len(), "Lotes reenviados do spool offline");
    }
    save_spool(&cfg.state_dir, &remaining);
}

fn sha256_file(path: &Path) -> Option<(String, u64)> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > 25 * 1024 * 1024 {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    let hash = hex::encode(Sha256::digest(&bytes));
    Some((hash, meta.len()))
}

fn collect_fim_items(dirs: &[PathBuf]) -> Vec<FimItem> {
    let mut items = Vec::new();
    let mut stack = dirs.to_vec();

    #[cfg(unix)]
    let hosts_file = PathBuf::from("/etc/hosts");
    #[cfg(windows)]
    let hosts_file = PathBuf::from(r"C:\Windows\System32\drivers\etc\hosts");
    if let Some((hash, size)) = sha256_file(&hosts_file) {
        items.push(FimItem {
            path: hosts_file.to_string_lossy().to_string(),
            item_type: "file".into(),
            sha256: hash,
            size,
        });
    }

    while let Some(dir) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            if items.len() >= 500 {
                return items;
            }
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
            } else if let Some((hash, size)) = sha256_file(&p) {
                items.push(FimItem {
                    path: p.to_string_lossy().to_string(),
                    item_type: "file".into(),
                    sha256: hash,
                    size,
                });
            }
        }
    }
    items
}

fn read_new_lines(path: &Path, cps: &mut Checkpoints) -> Option<String> {
    let key = path.to_string_lossy().to_string();
    let meta = std::fs::metadata(path).ok()?;
    let file_len = meta.len();
    let mut offset = cps.offsets.get(&key).copied().unwrap_or(0);
    if offset > file_len {
        offset = 0; // rotacionado
    }
    if offset >= file_len {
        return None;
    }
    let file = std::fs::File::open(path).ok()?;
    let mut reader = BufReader::new(file);
    reader.seek(SeekFrom::Start(offset)).ok()?;
    let mut buf = String::new();
    let mut line = String::new();
    let mut count = 0usize;
    while count < 250 {
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(n) => {
                if !line.ends_with('\n') {
                    break;
                }
                offset += n as u64;
                buf.push_str(&line);
                line.clear();
                count += 1;
            }
            Err(_) => break,
        }
    }
    cps.offsets.insert(key, offset);
    (!buf.is_empty()).then_some(buf)
}

fn collect_listening_ports() -> Vec<serde_json::Value> {
    let mut ports = Vec::new();
    #[cfg(unix)]
    {
        if let Ok(content) = std::fs::read_to_string("/proc/net/tcp") {
            let mut seen = std::collections::BTreeSet::new();
            for line in content.lines().skip(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 4 && cols[3] == "0A" {
                    if let Some((_, port_hex)) = cols[1].split_once(':') {
                        if let Ok(port) = u16::from_str_radix(port_hex, 16) {
                            if seen.insert(port) {
                                ports.push(serde_json::json!({
                                    "port": port,
                                    "protocol": "TCP",
                                    "address": "0.0.0.0",
                                    "process": "linux-proc"
                                }));
                            }
                        }
                    }
                }
            }
        }
    }
    ports
}

fn collect_sca_checks() -> Vec<serde_json::Value> {
    let mut checks = Vec::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata("/etc/passwd") {
            let mode = meta.permissions().mode() & 0o777;
            checks.push(serde_json::json!({
                "id": "LNX-PERM-01",
                "title": "Permissões seguras em /etc/passwd (<= 0644)",
                "category": "File Permissions",
                "passed": (mode & 0o002) == 0 && (mode & 0o020) == 0,
                "severity": "high",
                "current_value": format!("{mode:o}"),
                "expected_value": "644",
                "remediation": "chmod 644 /etc/passwd"
            }));
        }
        if let Ok(sshd) = std::fs::read_to_string("/etc/ssh/sshd_config") {
            let root_disabled = sshd.lines().any(|l| {
                let t = l.trim().to_ascii_lowercase();
                t.starts_with("permitrootlogin") && (t.contains("no") || t.contains("prohibit-password"))
            });
            checks.push(serde_json::json!({
                "id": "LNX-SSH-01",
                "title": "SSH PermitRootLogin restrito (no / prohibit-password)",
                "category": "SSH",
                "passed": root_disabled,
                "severity": "high",
                "current_value": if root_disabled { "Restrito" } else { "Default/Permitido" },
                "expected_value": "no ou prohibit-password",
                "remediation": "Definir PermitRootLogin no em /etc/ssh/sshd_config"
            }));
        }
    }
    checks
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "corpsiem_agent=info".into()),
        )
        .init();

    let cfg = AgentConfig::from_args();
    std::fs::create_dir_all(&cfg.state_dir)?;
    let cp_file = cfg.state_dir.join("checkpoints.json");
    let mut cps: Checkpoints = std::fs::read_to_string(&cp_file)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();

    info!(
        host = %cfg.host,
        engine = %cfg.engine_url,
        version = AGENT_VERSION,
        "CorpSIEM Native Agent (Rust) iniciado"
    );

    let mut cycle: u64 = 0;
    loop {
        flush_spool(&cfg).await;

        let hb = serde_json::json!({
            "host": cfg.host,
            "os": std::env::consts::OS,
            "role": "NativeAgent",
            "agent_version": AGENT_VERSION,
            "active_response_enabled": false
        });
        send_or_spool(
            &cfg,
            SpoolEntry {
                path_and_query: "/api/v1/agents/heartbeat".into(),
                content_type: "application/json".into(),
                body: hb.to_string(),
            },
        )
        .await;

        for (path, source) in &cfg.watch_logs {
            if let Some(chunk) = read_new_lines(path, &mut cps) {
                send_or_spool(
                    &cfg,
                    SpoolEntry {
                        path_and_query: format!("/api/v1/ingest?source={source}&host={}", cfg.host),
                        content_type: "text/plain".into(),
                        body: chunk,
                    },
                )
                .await;
            }
        }

        if cycle % 10 == 0 && !cfg.fim_dirs.is_empty() {
            let items = collect_fim_items(&cfg.fim_dirs);
            let body = serde_json::json!({
                "host": cfg.host,
                "full_snapshot": true,
                "items": items
            })
            .to_string();
            send_or_spool(
                &cfg,
                SpoolEntry {
                    path_and_query: "/api/v1/fim".into(),
                    content_type: "application/json".into(),
                    body,
                },
            )
            .await;
        }

        if cycle % 60 == 0 {
            let checks = collect_sca_checks();
            if !checks.is_empty() {
                let body = serde_json::json!({
                    "host": cfg.host,
                    "policy": "CorpSec Linux Hardening Baseline v1",
                    "checks": checks
                })
                .to_string();
                send_or_spool(
                    &cfg,
                    SpoolEntry {
                        path_and_query: "/api/v1/sca".into(),
                        content_type: "application/json".into(),
                        body,
                    },
                )
                .await;
            }
        }

        if cycle % 120 == 0 {
            let ports = collect_listening_ports();
            let body = serde_json::json!({
                "host": cfg.host,
                "os": std::env::consts::OS,
                "hotfixes": [],
                "packages": [],
                "listening_ports": ports
            })
            .to_string();
            send_or_spool(
                &cfg,
                SpoolEntry {
                    path_and_query: "/api/v1/inventory".into(),
                    content_type: "application/json".into(),
                    body,
                },
            )
            .await;
        }

        if let Ok(json) = serde_json::to_string_pretty(&cps) {
            let _ = std::fs::write(&cp_file, json);
        }

        if cfg.once {
            break;
        }
        cycle += 1;
        tokio::time::sleep(Duration::from_secs(cfg.poll_secs.max(1))).await;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spool_persists_and_clears_offline_batches() {
        let dir = tempfile::tempdir().unwrap();
        let entry = SpoolEntry {
            path_and_query: "/api/v1/ingest?source=pfirewall".into(),
            content_type: "text/plain".into(),
            body: "sample line\n".into(),
        };
        enqueue_spool(dir.path(), &entry).unwrap();
        enqueue_spool(dir.path(), &entry).unwrap();
        let loaded = load_spool(dir.path());
        assert_eq!(loaded.len(), 2);
        save_spool(dir.path(), &[]);
        assert!(load_spool(dir.path()).is_empty());
    }

    #[test]
    fn fim_hashing_and_checkpointed_tailer_work() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("test.log");
        std::fs::write(&f, "line1\nline2\n").unwrap();

        let (h1, sz) = sha256_file(&f).unwrap();
        assert_eq!(h1.len(), 64);
        assert_eq!(sz, 12);

        let mut cps = Checkpoints::default();
        assert_eq!(read_new_lines(&f, &mut cps).as_deref(), Some("line1\nline2\n"));
        assert!(read_new_lines(&f, &mut cps).is_none());

        let mut file = std::fs::OpenOptions::new().append(true).open(&f).unwrap();
        writeln!(file, "line3").unwrap();
        assert_eq!(read_new_lines(&f, &mut cps).as_deref(), Some("line3\n"));
    }
}
