//! Worker NATS leve (protocolo oficial NATS text/wire sobre Tokio TCP, zero crates extras).
//! Ativado automaticamente quando `CORPSIEM_NATS_URL` estiver definido (ex.: nats://nats:4222).
//! Consome eventos publicados em `CORPSIEM_NATS_SUBJECT` (padrao: `corpsiem.ingest.>`)
//! e encaminha diretamente para o pipeline de indexacao/deteccao Rust.

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tracing::{info, warn};

use crate::parsers::{IngestContext, SourceKind};
use crate::pipeline::Pipeline;

/// Extrai (subject, byte_len) de uma linha `MSG <subject> <sid> [reply-to] <#bytes>`.
pub fn parse_nats_msg_header(line: &str) -> Option<(String, usize)> {
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.first() != Some(&"MSG") || parts.len() < 4 {
        return None;
    }
    let subject = parts[1].to_string();
    let len = parts.last()?.parse::<usize>().ok()?;
    Some((subject, len))
}

fn nats_addr(url: &str) -> String {
    let stripped = url
        .strip_prefix("nats://")
        .or_else(|| url.strip_prefix("tls://"))
        .unwrap_or(url);
    if stripped.contains(':') {
        stripped.to_string()
    } else {
        format!("{stripped}:4222")
    }
}

pub fn spawn_nats_worker(pipeline: Arc<Pipeline>) {
    let Ok(url) = std::env::var("CORPSIEM_NATS_URL") else {
        return;
    };
    if url.trim().is_empty() {
        return;
    }
    let subject = std::env::var("CORPSIEM_NATS_SUBJECT")
        .unwrap_or_else(|_| "corpsiem.ingest.>".into());
    let addr = nats_addr(&url);

    tokio::spawn(async move {
        loop {
            info!(nats = %addr, subject = %subject, "Conectando worker NATS...");
            match TcpStream::connect(&addr).await {
                Ok(stream) => {
                    if let Err(err) = run_session(stream, &subject, &pipeline).await {
                        warn!(error = %err, "Sessao NATS encerrada; reconectando em 5s...");
                    }
                }
                Err(err) => {
                    warn!(error = %err, nats = %addr, "NATS indisponivel; tentando novamente em 5s...");
                }
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    });
}

async fn run_session(stream: TcpStream, subject: &str, pipeline: &Arc<Pipeline>) -> anyhow::Result<()> {
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);

    // Envia handshake CONNECT e SUB
    let connect = "CONNECT {\"verbose\":false,\"pedantic\":false,\"lang\":\"rust\",\"name\":\"corpsiem-engine\"}\r\n";
    write_half.write_all(connect.as_bytes()).await?;
    write_half
        .write_all(format!("SUB {subject} corpsiem_workers 1\r\n").as_bytes())
        .await?;
    write_half.flush().await?;
    info!(subject = %subject, "Worker NATS inscrito e pronto para ingestao");

    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            anyhow::bail!("conexao fechada pelo servidor NATS");
        }
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
        if trimmed == "PING" {
            write_half.write_all(b"PONG\r\n").await?;
            write_half.flush().await?;
            continue;
        }
        if let Some((msg_subject, byte_len)) = parse_nats_msg_header(trimmed) {
            let mut payload = vec![0u8; byte_len + 2]; // + \r\n
            reader.read_exact(&mut payload).await?;
            payload.truncate(byte_len);
            let text = String::from_utf8_lossy(&payload);

            // Subject esperado: corpsiem.ingest.<source> (ex.: corpsiem.ingest.syslog)
            let src_hint = msg_subject.rsplit('.').next();
            let kind = SourceKind::parse(src_hint);
            let ctx = IngestContext {
                host: None,
                tz_offset_minutes: -180,
            };
            if let Err(err) = pipeline.ingest_payload(&text, kind, &ctx) {
                warn!(error = %err, subject = %msg_subject, "Erro ao processar mensagem NATS");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nats_msg_headers_with_and_without_reply() {
        assert_eq!(
            parse_nats_msg_header("MSG corpsiem.ingest.syslog 1 128"),
            Some(("corpsiem.ingest.syslog".into(), 128))
        );
        assert_eq!(
            parse_nats_msg_header("MSG corpsiem.ingest.winevent 1 _INBOX.abc 2048"),
            Some(("corpsiem.ingest.winevent".into(), 2048))
        );
        assert!(parse_nats_msg_header("PING").is_none());
        assert!(parse_nats_msg_header("+OK").is_none());
    }
}
