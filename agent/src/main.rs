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

const AGENT_VERSION: &str = "0.4.0-native-rust";

#[derive(Debug, Default, Serialize, Deserialize)]
struct AgentFileConfig {
    #[serde(default)]
    engine_url: Option<String>,
    #[serde(default)]
    api_key: Option<String>,
    #[serde(default)]
    command_secret: Option<String>,
    #[serde(default)]
    host: Option<String>,
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    state_dir: Option<String>,
    #[serde(default)]
    poll_secs: Option<u64>,
    #[serde(default)]
    enable_response: Option<bool>,
    #[serde(default)]
    dry_run: Option<bool>,
    /// Formato: "/caminho/do/log:source" ou objeto { path, source }
    #[serde(default)]
    watch_logs: Vec<String>,
    #[serde(default)]
    fim_dirs: Vec<String>,
}

fn default_config_path() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        return PathBuf::from(r"C:\ProgramData\CorpSIEM\Agent\config.json");
    }
    #[cfg(not(target_os = "windows"))]
    {
        let etc_path = PathBuf::from("/etc/corpsiem-agent/config.json");
        if etc_path.exists() {
            return etc_path;
        }
        if let Ok(home) = std::env::var("HOME") {
            let user_cfg = PathBuf::from(home).join(".config/corpsiem-agent/config.json");
            if user_cfg.exists() {
                return user_cfg;
            }
        }
        etc_path
    }
}

fn parse_log_spec(spec: &str) -> (PathBuf, String) {
    // Trata caminhos Windows como C:\logs\app.log:iis sem quebrar no ':' do drive
    if let Some((path, src)) = spec.rsplit_once(':') {
        if path.len() > 2 && !src.contains('\\') && !src.contains('/') {
            return (PathBuf::from(path), src.to_string());
        }
    }
    (PathBuf::from(spec), "auto".to_string())
}

#[derive(Debug, Clone)]
struct AgentConfig {
    engine_url: String,
    api_key: Option<String>,
    command_secret: Option<String>,
    host: String,
    role: String,
    state_dir: PathBuf,
    watch_logs: Vec<(PathBuf, String)>, // (path, source)
    fim_dirs: Vec<PathBuf>,
    poll_secs: u64,
    once: bool,
    enable_response: bool,
    dry_run: bool,
    test_connection: bool,
    config_path: PathBuf,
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

        let config_path = get_arg("--config")
            .or_else(|| std::env::var("CORPSIEM_CONFIG").ok())
            .map(PathBuf::from)
            .unwrap_or_else(default_config_path);

        let file_cfg: AgentFileConfig = std::fs::read_to_string(&config_path)
            .ok()
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default();

        let engine_url = get_arg("--engine")
            .or_else(|| std::env::var("CORPSIEM_ENGINE_URL").ok())
            .or(file_cfg.engine_url)
            .unwrap_or_else(|| "http://127.0.0.1:9201".into());
        let api_key = get_arg("--api-key")
            .or_else(|| std::env::var("CORPSIEM_API_KEY").ok())
            .or(file_cfg.api_key)
            .filter(|k| !k.trim().is_empty());
        let command_secret = get_arg("--command-secret")
            .or_else(|| std::env::var("CORPSIEM_COMMAND_SECRET").ok())
            .or(file_cfg.command_secret)
            .filter(|s| !s.trim().is_empty());
        let host = get_arg("--host")
            .or(file_cfg.host)
            .filter(|h| !h.trim().is_empty())
            .unwrap_or_else(detect_hostname);
        let role = get_arg("--role")
            .or(file_cfg.role)
            .filter(|r| !r.trim().is_empty())
            .unwrap_or_else(|| "Endpoint".into());
        let state_dir = get_arg("--state-dir")
            .or(file_cfg.state_dir)
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                #[cfg(target_os = "windows")]
                {
                    PathBuf::from(r"C:\ProgramData\CorpSIEM\Agent\state")
                }
                #[cfg(not(target_os = "windows"))]
                {
                    PathBuf::from("./corpsiem-agent-state")
                }
            });
        let poll_secs = get_arg("--poll")
            .and_then(|v| v.parse().ok())
            .or(file_cfg.poll_secs)
            .unwrap_or(5);
        let once = args.iter().any(|a| a == "--once");
        let test_connection = args.iter().any(|a| a == "--test-connection");
        let dry_run = args.iter().any(|a| a == "--dry-run") || file_cfg.dry_run.unwrap_or(false);
        let enable_response = dry_run
            || args.iter().any(|a| a == "--enable-response")
            || file_cfg.enable_response.unwrap_or(false);

        let mut watch_logs: Vec<(PathBuf, String)> = file_cfg
            .watch_logs
            .iter()
            .filter(|s| !s.trim().is_empty())
            .map(|s| parse_log_spec(s))
            .collect();
        for i in 0..args.len() {
            if args[i] == "--log" {
                if let Some(spec) = args.get(i + 1) {
                    watch_logs.push(parse_log_spec(spec));
                }
            }
        }

        let mut fim_dirs: Vec<PathBuf> = file_cfg
            .fim_dirs
            .iter()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .collect();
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
            command_secret,
            host,
            role,
            state_dir,
            watch_logs,
            fim_dirs,
            poll_secs,
            once,
            enable_response,
            dry_run,
            test_connection,
            config_path,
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

async fn http_get(
    engine_url: &str,
    path_and_query: &str,
    api_key: Option<&str>,
    host_header: &str,
) -> Result<String> {
    let (addr, prefix) = parse_http_url(engine_url)
        .ok_or_else(|| anyhow::anyhow!("URL invalida: {engine_url}"))?;
    let mut stream = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(&addr)).await??;
    let key_line = match api_key {
        Some(k) if !k.is_empty() => format!("X-Api-Key: {k}\r\n"),
        _ => String::new(),
    };
    let req = format!(
        "GET {prefix}{path_and_query} HTTP/1.1\r\nHost: {addr}\r\nX-CorpSIEM-Host: {host_header}\r\n{key_line}Connection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await?;
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await?;
    let raw = String::from_utf8_lossy(&buf);
    let (headers, body) = raw
        .split_once("\r\n\r\n")
        .ok_or_else(|| anyhow::anyhow!("Resposta HTTP invalida"))?;
    let status = headers
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    anyhow::ensure!(status.is_ok(), "HTTP {status}");
    Ok(body.to_string())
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

// ============================================================================
// HOST ISOLATION (NETWORK CONTAINMENT) + LIVE FORENSICS (ALLOWLIST)
// ============================================================================

#[derive(Debug, Serialize, Deserialize)]
struct IsolationState {
    isolated: bool,
    allow_siem_ip: String,
    allow_siem_port: u16,
    dry_run: bool,
    #[serde(default)]
    deadman_ttl_secs: u64,
    #[serde(default)]
    last_contact_epoch: u64,
}

fn now_epoch_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn touch_isolation_contact(state_dir: &Path) {
    let p = isolation_state_path(state_dir);
    let Ok(raw) = std::fs::read_to_string(&p) else { return };
    let Ok(mut st) = serde_json::from_str::<IsolationState>(&raw) else { return };
    if st.isolated && st.deadman_ttl_secs > 0 {
        st.last_contact_epoch = now_epoch_secs();
        if let Ok(json) = serde_json::to_string_pretty(&st) {
            let _ = std::fs::write(&p, json);
        }
    }
}

fn check_deadman_switch(state_dir: &Path, dry_run: bool) -> bool {
    let p = isolation_state_path(state_dir);
    let Ok(raw) = std::fs::read_to_string(&p) else { return false };
    let Ok(st) = serde_json::from_str::<IsolationState>(&raw) else { return false };
    if st.isolated && st.deadman_ttl_secs > 0 && st.last_contact_epoch > 0 {
        let elapsed = now_epoch_secs().saturating_sub(st.last_contact_epoch);
        if elapsed >= st.deadman_ttl_secs {
            warn!(elapsed, ttl = st.deadman_ttl_secs, "Dead-man switch disparado: sem contato com SIEM, liberando host automaticamente");
            let _ = remove_host_isolation(state_dir, dry_run || st.dry_run);
            return true;
        }
    }
    false
}

fn engine_ip_and_port(engine_url: &str, override_ip: Option<&str>) -> (String, u16) {
    let parsed = parse_http_url(engine_url).map(|(hp, _)| hp).unwrap_or_else(|| "127.0.0.1:9201".into());
    let (h, p) = match parsed.rsplit_once(':') {
        Some((host, port)) => (host.to_string(), port.parse::<u16>().unwrap_or(9201)),
        None => (parsed, 9201),
    };
    let ip = override_ip
        .filter(|s| !s.trim().is_empty())
        .map(String::from)
        .unwrap_or(h);
    (ip, p)
}

fn isolation_state_path(state_dir: &Path) -> PathBuf {
    state_dir.join("isolation-state.json")
}

fn apply_host_isolation(state_dir: &Path, siem_ip: &str, siem_port: u16, ttl_minutes: u32, dry_run: bool) -> (bool, String) {
    let _ = std::fs::create_dir_all(state_dir);
    let state = IsolationState {
        isolated: true,
        allow_siem_ip: siem_ip.to_string(),
        allow_siem_port: siem_port,
        dry_run,
        deadman_ttl_secs: (ttl_minutes as u64) * 60,
        last_contact_epoch: now_epoch_secs(),
    };
    if let Ok(json) = serde_json::to_string_pretty(&state) {
        let _ = std::fs::write(isolation_state_path(state_dir), json);
    }

    if dry_run {
        return (
            true,
            format!("[DRY-RUN] Quarentena aplicada: todo trafego bloqueado exceto loopback e {siem_ip}:{siem_port} (deadman={ttl_minutes}m)"),
        );
    }

    #[cfg(target_os = "linux")]
    {
        let cmds = [
            "iptables -N CORPSIEM_ISOLATE 2>/dev/null || iptables -F CORPSIEM_ISOLATE".to_string(),
            "iptables -A CORPSIEM_ISOLATE -o lo -j ACCEPT".to_string(),
            "iptables -A CORPSIEM_ISOLATE -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT".to_string(),
            format!("iptables -A CORPSIEM_ISOLATE -d {siem_ip} -p tcp --dport {siem_port} -j ACCEPT"),
            "iptables -A CORPSIEM_ISOLATE -j DROP".to_string(),
            "iptables -C OUTPUT -j CORPSIEM_ISOLATE 2>/dev/null || iptables -I OUTPUT 1 -j CORPSIEM_ISOLATE".to_string(),
            "iptables -C INPUT -i lo -j ACCEPT 2>/dev/null || iptables -I INPUT 1 -i lo -j ACCEPT".to_string(),
            "iptables -C INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || iptables -I INPUT 2 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT".to_string(),
            format!("iptables -C INPUT -s {siem_ip} -j ACCEPT 2>/dev/null || iptables -I INPUT 3 -s {siem_ip} -j ACCEPT"),
        ];
        for c in &cmds {
            let st = std::process::Command::new("sh").arg("-c").arg(c).status();
            if !st.map(|s| s.success()).unwrap_or(false) {
                return (false, format!("Falha ao executar regra iptables: {c}"));
            }
        }
        return (
            true,
            format!("Quarentena Linux (iptables CORPSIEM_ISOLATE) aplicada. Liberado: loopback + {siem_ip}:{siem_port}"),
        );
    }

    #[cfg(target_os = "windows")]
    {
        let cmds = [
            "netsh advfirewall firewall delete rule name=\"CorpSIEM-Quarantine-AllowSIEM\"".to_string(),
            format!("netsh advfirewall firewall add rule name=\"CorpSIEM-Quarantine-AllowSIEM\" dir=out action=allow remoteip={siem_ip} remoteport={siem_port} protocol=TCP"),
            format!("netsh advfirewall firewall add rule name=\"CorpSIEM-Quarantine-AllowSIEM-In\" dir=in action=allow remoteip={siem_ip} protocol=TCP"),
            "netsh advfirewall set allprofiles firewallpolicy blockinbound,blockoutbound".to_string(),
        ];
        for c in &cmds {
            let _ = std::process::Command::new("cmd").args(["/C", c]).status();
        }
        return (
            true,
            format!("Quarentena Windows aplicada (CorpSIEM-Quarantine-*). Liberado: {siem_ip}:{siem_port}"),
        );
    }

    #[allow(unreachable_code)]
    (false, "Plataforma nao suportada para isolamento".into())
}

fn remove_host_isolation(state_dir: &Path, dry_run: bool) -> (bool, String) {
    let _ = std::fs::remove_file(isolation_state_path(state_dir));
    if dry_run {
        return (true, "[DRY-RUN] Quarentena removida: trafego normal restaurado.".into());
    }

    #[cfg(target_os = "linux")]
    {
        let script = "iptables -D OUTPUT -j CORPSIEM_ISOLATE 2>/dev/null; iptables -F CORPSIEM_ISOLATE 2>/dev/null; iptables -X CORPSIEM_ISOLATE 2>/dev/null; true";
        let _ = std::process::Command::new("sh").arg("-c").arg(script).status();
        return (true, "Quarentena Linux removida (cadeia CORPSIEM_ISOLATE limpa).".into());
    }

    #[cfg(target_os = "windows")]
    {
        let cmds = [
            "netsh advfirewall firewall delete rule name=\"CorpSIEM-Quarantine-AllowSIEM\"",
            "netsh advfirewall firewall delete rule name=\"CorpSIEM-Quarantine-AllowSIEM-In\"",
            "netsh advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound",
        ];
        for c in &cmds {
            let _ = std::process::Command::new("cmd").args(["/C", c]).status();
        }
        return (true, "Quarentena Windows removida e politica padrao restaurada.".into());
    }

    #[allow(unreachable_code)]
    (false, "Plataforma nao suportada".into())
}

fn collect_processes() -> serde_json::Value {
    #[allow(unused_mut)]
    let mut procs: Vec<serde_json::Value> = Vec::new();
    #[cfg(target_os = "linux")]
    {
        if let Ok(entries) = std::fs::read_dir("/proc") {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                let Ok(pid) = name.parse::<u32>() else { continue };
                let pdir = entry.path();
                let comm = std::fs::read_to_string(pdir.join("comm"))
                    .unwrap_or_default()
                    .trim()
                    .to_string();
                let cmdline = std::fs::read(pdir.join("cmdline"))
                    .map(|b| String::from_utf8_lossy(&b).replace('\0', " ").trim().to_string())
                    .unwrap_or_default();
                let exe = std::fs::read_link(pdir.join("exe"))
                    .ok()
                    .map(|p| p.to_string_lossy().to_string())
                    .unwrap_or_default();
                let ppid = std::fs::read_to_string(pdir.join("stat"))
                    .ok()
                    .and_then(|s| s.split(')').nth(1).and_then(|r| r.split_whitespace().nth(1)).and_then(|v| v.parse::<u32>().ok()))
                    .unwrap_or(0);
                procs.push(serde_json::json!({
                    "pid": pid,
                    "ppid": ppid,
                    "name": comm,
                    "exe": exe,
                    "cmdline": cmdline,
                }));
                if procs.len() >= 250 {
                    break;
                }
            }
        }
    }
    #[cfg(target_os = "windows")]
    {
        if let Ok(out) = std::process::Command::new("tasklist").args(["/FO", "CSV", "/NH"]).output() {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines().take(250) {
                let cols: Vec<&str> = line.split("\",\"").collect();
                if cols.len() >= 2 {
                    let name = cols[0].trim_matches('"');
                    let pid = cols[1].trim_matches('"').parse::<u32>().unwrap_or(0);
                    procs.push(serde_json::json!({ "pid": pid, "ppid": 0, "name": name, "exe": "", "cmdline": "" }));
                }
            }
        }
    }
    serde_json::json!({ "count": procs.len(), "processes": procs })
}

fn collect_connections() -> serde_json::Value {
    let ports = collect_listening_ports();
    let mut established: Vec<serde_json::Value> = Vec::new();
    #[cfg(target_os = "linux")]
    {
        if let Ok(content) = std::fs::read_to_string("/proc/net/tcp") {
            for line in content.lines().skip(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() < 4 || cols[3] != "01" {
                    continue;
                }
                established.push(serde_json::json!({
                    "local": cols[1],
                    "remote": cols[2],
                    "state": "ESTABLISHED"
                }));
                if established.len() >= 200 {
                    break;
                }
            }
        }
    }
    serde_json::json!({ "listening": ports, "established": established })
}

fn collect_persistence() -> serde_json::Value {
    #[allow(unused_mut)]
    let mut items: Vec<serde_json::Value> = Vec::new();
    #[cfg(target_os = "linux")]
    {
        for dir in ["/etc/cron.d", "/etc/systemd/system"] {
            if let Ok(entries) = std::fs::read_dir(dir) {
                for e in entries.flatten().take(40) {
                    items.push(serde_json::json!({
                        "type": if dir.contains("cron") { "cron" } else { "systemd" },
                        "path": e.path().to_string_lossy().to_string()
                    }));
                }
            }
        }
        if let Ok(passwd) = std::fs::read_to_string("/etc/passwd") {
            for line in passwd.lines() {
                let c: Vec<&str> = line.split(':').collect();
                if c.len() >= 7 {
                    let uid = c[2].parse::<u32>().unwrap_or(99999);
                    if uid == 0 || (uid >= 1000 && uid < 65000) {
                        items.push(serde_json::json!({
                            "type": "local_user",
                            "path": format!("{} (uid={}, shell={})", c[0], uid, c[6])
                        }));
                    }
                }
            }
        }
    }
    #[cfg(target_os = "windows")]
    {
        if let Ok(out) = std::process::Command::new("reg")
            .args(["query", "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"])
            .output()
        {
            for line in String::from_utf8_lossy(&out.stdout).lines().take(50) {
                if !line.trim().is_empty() {
                    items.push(serde_json::json!({ "type": "registry_run", "path": line.trim() }));
                }
            }
        }
    }
    serde_json::json!({ "count": items.len(), "items": items })
}

fn hash_file_info(path_str: &str) -> (bool, Option<serde_json::Value>, Option<String>) {
    let p = Path::new(path_str);
    match sha256_file(p) {
        Some((hash, size)) => (
            true,
            Some(serde_json::json!({ "path": path_str, "sha256": hash, "size": size })),
            None,
        ),
        None => (false, None, Some(format!("Erro ao ler arquivo ou calcular hash: '{path_str}'"))),
    }
}

fn kill_process_by_pid(pid_str: &str, dry_run: bool) -> (bool, Option<serde_json::Value>, Option<String>) {
    let Ok(pid) = pid_str.trim().parse::<u32>() else {
        return (false, None, Some(format!("PID invalido: {pid_str}")));
    };
    if pid <= 1 || pid == std::process::id() {
        return (false, None, Some("Guardrail: proibido finalizar PID <= 1 ou o proprio agente.".into()));
    }
    if dry_run {
        return (
            true,
            Some(serde_json::json!({ "pid": pid, "killed": true, "dry_run": true })),
            None,
        );
    }
    #[cfg(unix)]
    let res = std::process::Command::new("kill").args(["-9", &pid.to_string()]).status();
    #[cfg(target_os = "windows")]
    let res = std::process::Command::new("taskkill").args(["/PID", &pid.to_string(), "/F"]).status();
    match res {
        Ok(s) if s.success() => (true, Some(serde_json::json!({ "pid": pid, "killed": true })), None),
        Ok(s) => (false, None, Some(format!("Falha ao matar PID {pid}: exit={s}"))),
        Err(e) => (false, None, Some(format!("Erro ao matar PID {pid}: {e}"))),
    }
}

fn hmac_sha256_hex(secret: &str, message: &str) -> String {
    let mut key = [0u8; 64];
    let raw = secret.as_bytes();
    if raw.len() > 64 {
        let h = Sha256::digest(raw);
        key[..32].copy_from_slice(&h);
    } else {
        key[..raw.len()].copy_from_slice(raw);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= key[i];
        opad[i] ^= key[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message.as_bytes());
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    hex::encode(outer.finalize())
}

fn verify_cmd_sig(secret: Option<&str>, payload: &str, provided: Option<&str>) -> bool {
    match secret {
        None => true,
        Some(s) if s.trim().is_empty() => true,
        Some(s) => {
            let expected = hmac_sha256_hex(s, payload);
            provided.is_some_and(|p| p.eq_ignore_ascii_case(&expected))
        }
    }
}

fn quarantine_file(path_str: &str, state_dir: &Path, dry_run: bool) -> (bool, Option<serde_json::Value>, Option<String>) {
    let src = Path::new(path_str);
    let Some((hash, size)) = sha256_file(src) else {
        return (false, None, Some(format!("Arquivo nao encontrado ou ilegivel: '{path_str}'")));
    };
    let vault = state_dir.join("quarantine");
    let dest = vault.join(format!("{hash}.quar"));
    if dry_run {
        return (
            true,
            Some(serde_json::json!({
                "original_path": path_str,
                "quarantine_path": dest.to_string_lossy(),
                "sha256": hash,
                "size": size,
                "dry_run": true
            })),
            None,
        );
    }
    if let Err(e) = std::fs::create_dir_all(&vault) {
        return (false, None, Some(format!("Falha ao criar cofre de quarentena: {e}")));
    }
    if let Err(e) = std::fs::copy(src, &dest) {
        return (false, None, Some(format!("Falha ao copiar arquivo para quarentena: {e}")));
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o000));
    }
    let _ = std::fs::remove_file(src);
    (
        true,
        Some(serde_json::json!({
            "original_path": path_str,
            "quarantine_path": dest.to_string_lossy(),
            "sha256": hash,
            "size": size,
            "quarantined": true
        })),
        None,
    )
}

fn collect_software_packages() -> Vec<serde_json::Value> {
    let mut pkgs = Vec::new();
    #[cfg(target_os = "linux")]
    {
        if let Ok(out) = std::process::Command::new("dpkg-query")
            .args(["-W", "-f=${Package}\t${Version}\n"])
            .output()
        {
            for line in String::from_utf8_lossy(&out.stdout).lines().take(250) {
                if let Some((name, ver)) = line.split_once('\t') {
                    pkgs.push(serde_json::json!({
                        "name": name.trim(),
                        "version": ver.trim()
                    }));
                }
            }
        }
    }
    #[cfg(target_os = "windows")]
    {
        let ps = "Get-ItemProperty HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\* | Where-Object {$_.DisplayName} | Select-Object -First 200 DisplayName,DisplayVersion | ConvertTo-Json -Compress";
        if let Ok(out) = std::process::Command::new("powershell")
            .args(["-NoProfile", "-Command", ps])
            .output()
        {
            if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&out.stdout) {
                if let Some(arr) = val.as_array() {
                    for item in arr {
                        let name = item.get("DisplayName").and_then(|v| v.as_str()).unwrap_or("");
                        let ver = item.get("DisplayVersion").and_then(|v| v.as_str()).unwrap_or("");
                        if !name.is_empty() && !ver.is_empty() {
                            pkgs.push(serde_json::json!({ "name": name, "version": ver }));
                        }
                    }
                }
            }
        }
    }
    pkgs
}

fn build_wevtutil_args(channel: &str, last_record_id: u64) -> Vec<String> {
    let mut args = vec!["qe".to_string(), channel.to_string(), "/c:50".to_string()];
    if last_record_id > 0 {
        args.push(format!("/q:*[System[(EventRecordID > {last_record_id})]]"));
    } else {
        args.push("/rd:true".to_string());
    }
    args.push("/f:xml".to_string());
    args
}

fn parse_max_event_record_id(xml_text: &str) -> Option<u64> {
    let mut max_id: Option<u64> = None;
    let marker = "<EventRecordID>";
    let mut rest = xml_text;
    while let Some(pos) = rest.find(marker) {
        let after = &rest[pos + marker.len()..];
        if let Some(end) = after.find("</EventRecordID>") {
            if let Ok(id) = after[..end].trim().parse::<u64>() {
                max_id = Some(max_id.map_or(id, |m| m.max(id)));
            }
            rest = &after[end..];
        } else {
            break;
        }
    }
    max_id
}

#[cfg(target_os = "windows")]
fn collect_windows_events_chunk(channel: &str, last_record_id: u64) -> Option<(String, u64)> {
    let args = build_wevtutil_args(channel, last_record_id);
    let out = std::process::Command::new("wevtutil")
        .args(&args)
        .output()
        .ok()?;
    if !out.status.success() || out.stdout.is_empty() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    if text.trim().is_empty() {
        return None;
    }
    let max_id = parse_max_event_record_id(&text).unwrap_or(last_record_id);
    Some((text, max_id))
}

#[cfg(not(target_os = "windows"))]
#[allow(dead_code)]
fn collect_windows_events_chunk(_channel: &str, _last_record_id: u64) -> Option<(String, u64)> {
    None
}

async fn poll_and_execute_responses(cfg: &AgentConfig) {
    if !cfg.enable_response {
        return;
    }

    // 1. Poll de Active Response (isolate_host / unisolate_host)
    match http_get(
        &cfg.engine_url,
        &format!("/api/v1/active-response/poll/{}", cfg.host),
        cfg.api_key.as_deref(),
        &cfg.host,
    )
    .await
    {
        Ok(body) => {
            touch_isolation_contact(&cfg.state_dir);
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&body) {
                if let Some(actions) = val.get("actions").and_then(|v| v.as_array()) {
                    for act in actions {
                        let id = act.get("id").and_then(|v| v.as_str()).unwrap_or("");
                        let cmd = act.get("command").and_then(|v| v.as_str()).unwrap_or("");
                        let target_ip = act.get("target_ip").and_then(|v| v.as_str());
                        let ttl_min = act.get("ttl_minutes").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
                        let sig = act.get("signature").and_then(|v| v.as_str());
                        if id.is_empty() {
                            continue;
                        }
                        let payload = format!("{}|{}|{cmd}|{}", id, cfg.host.to_ascii_uppercase(), target_ip.unwrap_or(""));
                        if !verify_cmd_sig(cfg.command_secret.as_deref(), &payload, sig) {
                            warn!(host = %cfg.host, id = %id, cmd = %cmd, "Assinatura HMAC invalida — comando rejeitado");
                            let complete_body = serde_json::json!({ "success": false, "output": "Rejeitado: assinatura HMAC invalida ou ausente" }).to_string();
                            let _ = http_post(&cfg.engine_url, &format!("/api/v1/active-response/{id}/complete"), "application/json", &complete_body, cfg.api_key.as_deref(), &cfg.host).await;
                            continue;
                        }
                        let (ok, output) = match cmd {
                            "isolate_host" => {
                                let (ip, port) = engine_ip_and_port(&cfg.engine_url, target_ip);
                                info!(host = %cfg.host, siem = %format!("{ip}:{port}"), ttl_min, dry_run = cfg.dry_run, "Executando isolate_host");
                                apply_host_isolation(&cfg.state_dir, &ip, port, ttl_min, cfg.dry_run)
                            }
                            "unisolate_host" => {
                                info!(host = %cfg.host, dry_run = cfg.dry_run, "Executando unisolate_host");
                                remove_host_isolation(&cfg.state_dir, cfg.dry_run)
                            }
                            _ => (false, format!("Comando nao suportado pelo agente nativo: {cmd}")),
                        };
                        let complete_body = serde_json::json!({ "success": ok, "output": output }).to_string();
                        let _ = http_post(
                            &cfg.engine_url,
                            &format!("/api/v1/active-response/{id}/complete"),
                            "application/json",
                            &complete_body,
                            cfg.api_key.as_deref(),
                            &cfg.host,
                        )
                        .await;
                    }
                }
            }
        }
        Err(_) => {
            check_deadman_switch(&cfg.state_dir, cfg.dry_run);
        }
    }

    // 2. Poll de Forensics Tasks (allowlist)
    if let Ok(body) = http_get(
        &cfg.engine_url,
        &format!("/api/v1/forensics/poll/{}", cfg.host),
        cfg.api_key.as_deref(),
        &cfg.host,
    )
    .await
    {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&body) {
            if let Some(tasks) = val.get("tasks").and_then(|v| v.as_array()) {
                for task in tasks {
                    let id = task.get("id").and_then(|v| v.as_str()).unwrap_or("");
                    let action = task.get("action").and_then(|v| v.as_str()).unwrap_or("");
                    let target = task.get("target").and_then(|v| v.as_str()).unwrap_or("");
                    let sig = task.get("signature").and_then(|v| v.as_str());
                    if id.is_empty() {
                        continue;
                    }
                    let payload = format!("{}|{}|{action}|{target}", id, cfg.host.to_ascii_uppercase());
                    if !verify_cmd_sig(cfg.command_secret.as_deref(), &payload, sig) {
                        warn!(host = %cfg.host, task_id = %id, action = %action, "Assinatura HMAC invalida — tarefa forense rejeitada");
                        let complete_body = serde_json::json!({ "success": false, "error": "Rejeitada: assinatura HMAC invalida ou ausente" }).to_string();
                        let _ = http_post(&cfg.engine_url, &format!("/api/v1/forensics/{id}/complete"), "application/json", &complete_body, cfg.api_key.as_deref(), &cfg.host).await;
                        continue;
                    }
                    info!(host = %cfg.host, task_id = %id, action = %action, "Executando tarefa forense");
                    let (ok, result, error) = match action {
                        "collect_processes" => (true, Some(collect_processes()), None),
                        "collect_connections" => (true, Some(collect_connections()), None),
                        "collect_persistence" => (true, Some(collect_persistence()), None),
                        "hash_file" => hash_file_info(target),
                        "quarantine_file" => quarantine_file(target, &cfg.state_dir, cfg.dry_run),
                        "kill_process" => kill_process_by_pid(target, cfg.dry_run),
                        _ => (false, None, Some(format!("Acao forense nao suportada: {action}"))),
                    };
                    let complete_body = serde_json::json!({
                        "success": ok,
                        "result": result,
                        "error": error
                    })
                    .to_string();
                    let _ = http_post(
                        &cfg.engine_url,
                        &format!("/api/v1/forensics/{id}/complete"),
                        "application/json",
                        &complete_body,
                        cfg.api_key.as_deref(),
                        &cfg.host,
                    )
                    .await;
                }
            }
        }
    }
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

    if cfg.test_connection {
        let health = http_get(&cfg.engine_url, "/health", None, &cfg.host).await;
        if let Err(e) = health {
            eprintln!("FAIL health: {e}");
            std::process::exit(1);
        }
        let hb = serde_json::json!({
            "host": cfg.host,
            "os": std::env::consts::OS,
            "role": cfg.role,
            "agent_version": AGENT_VERSION,
            "active_response_enabled": cfg.enable_response
        })
        .to_string();
        match http_post(
            &cfg.engine_url,
            "/api/v1/agents/heartbeat",
            "application/json",
            &hb,
            cfg.api_key.as_deref(),
            &cfg.host,
        )
        .await
        {
            Ok(()) => {
                println!("OK: conectado a {} como {} ({})", cfg.engine_url, cfg.host, cfg.role);
                return Ok(());
            }
            Err(e) => {
                eprintln!("FAIL auth/heartbeat: {e}");
                std::process::exit(1);
            }
        }
    }

    std::fs::create_dir_all(&cfg.state_dir)?;
    let cp_file = cfg.state_dir.join("checkpoints.json");
    let mut cps: Checkpoints = std::fs::read_to_string(&cp_file)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();

    info!(
        host = %cfg.host,
        role = %cfg.role,
        engine = %cfg.engine_url,
        config = %cfg.config_path.display(),
        version = AGENT_VERSION,
        enable_response = cfg.enable_response,
        dry_run = cfg.dry_run,
        "CorpSIEM Native Agent (Rust) iniciado"
    );

    let mut cycle: u64 = 0;
    loop {
        flush_spool(&cfg).await;

        let hb = serde_json::json!({
            "host": cfg.host,
            "os": std::env::consts::OS,
            "role": cfg.role,
            "agent_version": AGENT_VERSION,
            "active_response_enabled": cfg.enable_response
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

        poll_and_execute_responses(&cfg).await;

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

        if cycle % 12 == 0 {
            #[cfg(target_os = "windows")]
            for (ch, src) in [
                ("Security", "winevent"),
                ("System", "winevent"),
                ("Application", "winevent"),
                ("Microsoft-Windows-Sysmon/Operational", "sysmon"),
                ("Microsoft-Windows-PowerShell/Operational", "powershell"),
            ] {
                let cp_key = format!("winevt::{ch}");
                let last_id = *cps.offsets.get(&cp_key).unwrap_or(&0);
                if let Some((ev_chunk, new_max)) = collect_windows_events_chunk(ch, last_id) {
                    cps.offsets.insert(cp_key, new_max);
                    send_or_spool(
                        &cfg,
                        SpoolEntry {
                            path_and_query: format!("/api/v1/ingest?source={src}&host={}", cfg.host),
                            content_type: "text/plain".into(),
                            body: ev_chunk,
                        },
                    )
                    .await;
                }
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
            let packages = collect_software_packages();
            let body = serde_json::json!({
                "host": cfg.host,
                "os": std::env::consts::OS,
                "hotfixes": [],
                "packages": packages,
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

    #[test]
    fn isolation_dry_run_persists_and_clears_state() {
        let dir = tempfile::tempdir().unwrap();
        let (ok, msg) = apply_host_isolation(dir.path(), "192.168.10.1", 9201, 10, true);
        assert!(ok);
        assert!(msg.contains("DRY-RUN"));
        assert!(isolation_state_path(dir.path()).exists());
        assert!(!check_deadman_switch(dir.path(), true));

        // Simula perda de contato vencendo o TTL do dead-man switch
        let p = isolation_state_path(dir.path());
        let mut st: IsolationState = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
        st.last_contact_epoch = 1;
        std::fs::write(&p, serde_json::to_string(&st).unwrap()).unwrap();
        assert!(check_deadman_switch(dir.path(), true));
        assert!(!p.exists());
    }

    #[test]
    fn kill_process_guardrail_and_process_collection_work() {
        let (ok_init, _, err_init) = kill_process_by_pid("1", true);
        assert!(!ok_init);
        assert!(err_init.is_some());

        let (ok_self, _, _) = kill_process_by_pid(&std::process::id().to_string(), true);
        assert!(!ok_self);

        let (ok_dry, res_dry, _) = kill_process_by_pid("99999", true);
        assert!(ok_dry);
        assert_eq!(res_dry.unwrap()["dry_run"], true);

        let procs = collect_processes();
        assert!(procs["count"].as_u64().unwrap_or(0) > 0);
    }

    #[test]
    fn config_file_and_log_spec_parsing_work() {
        let (win_p, win_s) = parse_log_spec(r"C:\inetpub\logs\u_ex.log:iis");
        assert_eq!(win_p, PathBuf::from(r"C:\inetpub\logs\u_ex.log"));
        assert_eq!(win_s, "iis");

        let (lnx_p, lnx_s) = parse_log_spec("/var/log/auth.log:syslog");
        assert_eq!(lnx_p, PathBuf::from("/var/log/auth.log"));
        assert_eq!(lnx_s, "syslog");

        let raw = r#"{
            "engine_url": "http://10.0.0.50:9201",
            "api_key": "ck_corp_123",
            "host": "SRV-PROD-01",
            "role": "WebServer",
            "poll_secs": 10,
            "enable_response": true,
            "dry_run": false,
            "watch_logs": ["/var/log/nginx/access.log:nginx"],
            "fim_dirs": ["/etc/nginx"]
        }"#;
        let cfg: AgentFileConfig = serde_json::from_str(raw).unwrap();
        assert_eq!(cfg.engine_url.as_deref(), Some("http://10.0.0.50:9201"));
        assert_eq!(cfg.role.as_deref(), Some("WebServer"));
        assert_eq!(cfg.enable_response, Some(true));
        assert_eq!(cfg.watch_logs.len(), 1);
    }

    #[test]
    fn hmac_and_quarantine_file_work() {
        let sig = hmac_sha256_hex("super-secret", "ID-1|APP01|isolate_host|127.0.0.1");
        assert!(verify_cmd_sig(Some("super-secret"), "ID-1|APP01|isolate_host|127.0.0.1", Some(&sig)));
        assert!(!verify_cmd_sig(Some("super-secret"), "ID-1|APP01|isolate_host|127.0.0.1", Some("deadbeef")));
        assert!(!verify_cmd_sig(Some("super-secret"), "ID-1|APP01|isolate_host|127.0.0.1", None));
        assert!(verify_cmd_sig(None, "anything", None));

        let dir = tempfile::tempdir().unwrap();
        let bad = dir.path().join("suspicious.sh");
        std::fs::write(&bad, "echo malware").unwrap();

        let (ok_dry, res_dry, _) = quarantine_file(&bad.to_string_lossy(), dir.path(), true);
        assert!(ok_dry);
        assert_eq!(res_dry.unwrap()["dry_run"], true);
        assert!(bad.exists());

        let (ok_real, res_real, _) = quarantine_file(&bad.to_string_lossy(), dir.path(), false);
        assert!(ok_real);
        assert!(!bad.exists());
        let qpath = res_real.unwrap()["quarantine_path"].as_str().unwrap().to_string();
        assert!(Path::new(&qpath).exists());
    }

    #[test]
    fn windows_event_record_id_checkpoint_and_xpath_work() {
        let initial = build_wevtutil_args("Security", 0);
        assert!(initial.contains(&"/rd:true".to_string()));
        assert!(initial.contains(&"/f:xml".to_string()));

        let inc = build_wevtutil_args("Microsoft-Windows-Sysmon/Operational", 420);
        assert!(inc.iter().any(|a| a.contains("EventRecordID > 420")));

        let sample_xml = "<Event><System><EventRecordID>421</EventRecordID></System></Event><Event><System><EventRecordID>435</EventRecordID></System></Event>";
        assert_eq!(parse_max_event_record_id(sample_xml), Some(435));
        assert_eq!(parse_max_event_record_id("<Event></Event>"), None);
    }
}
