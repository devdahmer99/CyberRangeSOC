//! Listener Syslog (UDP e TCP) para receber logs de firewalls (pfSense/OPNsense), switches e hosts Linux.

use std::sync::Arc;

use chrono::Utc;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::{TcpListener, UdpSocket};
use tracing::{info, warn};

use crate::event::Event;
use crate::pipeline::Pipeline;

/// Faz parse simplificado de mensagens Syslog RFC 3164 / RFC 5424.
pub fn parse_syslog_line(raw: &str, peer_ip: Option<&str>) -> Option<Event> {
    let line = raw.trim();
    if line.is_empty() {
        return None;
    }

    let (severity, body) = if let Some(rest) = line.strip_prefix('<') {
        if let Some((pri_str, after)) = rest.split_once('>') {
            let pri = pri_str.parse::<u64>().unwrap_or(13);
            let syslog_sev = pri % 8; // 0=emerg .. 7=debug
            let mapped = match syslog_sev {
                0..=1 => 11,
                2 => 9,
                3 => 7,
                4 => 4,
                _ => 1,
            };
            (mapped, after.trim())
        } else {
            (2, line)
        }
    } else {
        (2, line)
    };

    // Extrai hostname aproximado (primeiro token apos timestamp/versao quando possivel)
    let mut host = peer_ip.map(String::from);
    let parts: Vec<&str> = body.split_whitespace().collect();
    if parts.len() >= 5 && parts[0].len() == 3 && parts[2].contains(':') {
        // RFC 3164: "Dec 29 14:22:01 fw01 filterlog: ..."
        host = Some(parts[3].to_string());
    } else if parts.len() >= 4 && parts[0] == "1" {
        // RFC 5424: "1 2026-12-29T14:22:01Z fw01 app - - - msg"
        host = Some(parts[2].to_string());
    }

    let mut ev = Event::new("syslog", Utc::now());
    ev.host = host;
    ev.category = Some("network".into());
    ev.action = Some("syslog".into());
    ev.outcome = Some("success".into());
    ev.severity = severity;
    ev.src_ip = peer_ip.map(String::from);
    ev.message = body.chars().take(4000).collect();
    Some(ev)
}

pub fn spawn_syslog_listeners(pipeline: Arc<Pipeline>, bind_addr: String) {
    let udp_addr = bind_addr.clone();
    let pipe_udp = Arc::clone(&pipeline);
    tokio::spawn(async move {
        match UdpSocket::bind(&udp_addr).await {
            Ok(sock) => {
                info!(bind = %udp_addr, "Listener Syslog UDP online");
                let mut buf = vec![0u8; 8192];
                loop {
                    match sock.recv_from(&mut buf).await {
                        Ok((n, peer)) => {
                            let text = String::from_utf8_lossy(&buf[..n]);
                            let ip = peer.ip().to_string();
                            for line in text.lines() {
                                if let Some(ev) = parse_syslog_line(line, Some(&ip)) {
                                    let _ = pipe_udp.ingest_event(ev);
                                }
                            }
                        }
                        Err(err) => warn!(error = %err, "Erro recebendo datagrama Syslog UDP"),
                    }
                }
            }
            Err(err) => warn!(bind = %udp_addr, error = %err, "Syslog UDP nao iniciado (porta em uso ou sem permissao)"),
        }
    });

    let tcp_addr = bind_addr;
    let pipe_tcp = pipeline;
    tokio::spawn(async move {
        match TcpListener::bind(&tcp_addr).await {
            Ok(listener) => {
                info!(bind = %tcp_addr, "Listener Syslog TCP online");
                loop {
                    if let Ok((stream, peer)) = listener.accept().await {
                        let p = Arc::clone(&pipe_tcp);
                        let ip = peer.ip().to_string();
                        tokio::spawn(async move {
                            let mut lines = BufReader::new(stream).lines();
                            while let Ok(Some(line)) = lines.next_line().await {
                                if let Some(ev) = parse_syslog_line(&line, Some(&ip)) {
                                    let _ = p.ingest_event(ev);
                                }
                            }
                        });
                    }
                }
            }
            Err(err) => warn!(bind = %tcp_addr, error = %err, "Syslog TCP nao iniciado"),
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rfc3164_and_rfc5424() {
        let e1 = parse_syslog_line("<134>Dec 29 14:22:01 fw01 kernel: drop packet", Some("192.168.10.1")).unwrap();
        assert_eq!(e1.source, "syslog");
        assert_eq!(e1.host.as_deref(), Some("fw01"));

        let e2 = parse_syslog_line("<11>1 2026-12-29T14:22:01Z linux01 sshd 123 - - Failed password", Some("192.168.10.55")).unwrap();
        assert_eq!(e2.host.as_deref(), Some("linux01"));
        assert!(e2.severity >= 7);
    }
}
