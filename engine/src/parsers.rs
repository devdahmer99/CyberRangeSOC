//! Parsers que convertem cada fonte de log em `Event` normalizado.

#[cfg(test)]
use chrono::Duration;
use chrono::{DateTime, FixedOffset, NaiveDateTime, TimeZone, Utc};
use serde_json::Value;

use crate::event::Event;

/// Fontes aceitas no endpoint de ingestao.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceKind {
    Auto,
    PFirewall,
    Iis,
    Nginx,
    WinEvent,
    Wazuh,
    AppAudit,
    Json,
}

impl SourceKind {
    pub fn parse(s: Option<&str>) -> Self {
        match s.map(|v| v.trim().to_ascii_lowercase()).as_deref() {
            Some("pfirewall") | Some("firewall") => Self::PFirewall,
            Some("iis") | Some("w3c") | Some("web") => Self::Iis,
            Some("nginx") | Some("apache") | Some("access") => Self::Nginx,
            Some("winevent") | Some("windows") => Self::WinEvent,
            Some("wazuh") => Self::Wazuh,
            Some("app_audit") | Some("audit") => Self::AppAudit,
            Some("json") => Self::Json,
            _ => Self::Auto,
        }
    }
}

/// Contexto de ingestao (vem de query string/headers do shipper).
#[derive(Debug, Clone, Default)]
pub struct IngestContext {
    pub host: Option<String>,
    /// Offset do fuso do host de origem em minutos (ex.: -180 para Brasilia).
    /// Necessario para o pfirewall.log, que grava horario local sem fuso.
    pub tz_offset_minutes: i32,
}

/// Converte uma linha em evento, de acordo com a fonte declarada (ou detectada).
pub fn parse_line(line: &str, kind: SourceKind, ctx: &IngestContext) -> Option<Event> {
    let line = line.trim_start_matches('\u{feff}').trim();
    if line.is_empty() {
        return None;
    }

    match kind {
        SourceKind::PFirewall => parse_pfirewall(line, ctx),
        SourceKind::Iis => parse_iis_w3c(line, ctx),
        SourceKind::Nginx => parse_nginx_combined(line, ctx),
        SourceKind::WinEvent => json(line).and_then(|v| parse_winevent(&v, ctx)),
        SourceKind::Wazuh => json(line).and_then(|v| parse_wazuh(&v)),
        SourceKind::AppAudit => json(line).and_then(|v| parse_app_audit(&v, ctx)),
        SourceKind::Json => json(line).map(|v| parse_generic_json(&v, ctx)),
        SourceKind::Auto => {
            if line.starts_with('{') {
                let v = json(line)?;
                Some(detect_json(&v, ctx))
            } else if line.starts_with('#') {
                None
            } else {
                parse_pfirewall(line, ctx)
                    .or_else(|| parse_iis_w3c(line, ctx))
                    .or_else(|| parse_nginx_combined(line, ctx))
                    .or_else(|| Some(raw_event(line, ctx)))
            }
        }
    }
}

fn json(line: &str) -> Option<Value> {
    serde_json::from_str(line).ok()
}

fn detect_json(v: &Value, ctx: &IngestContext) -> Event {
    if v.get("rule").is_some() && v.get("agent").is_some() {
        if let Some(e) = parse_wazuh(v) {
            return e;
        }
    }
    if v.get("channel").is_some() && v.get("event_id").is_some() {
        if let Some(e) = parse_winevent(v, ctx) {
            return e;
        }
    }
    if v.get("app").is_some() && v.get("action").is_some() && v.get("outcome").is_some() {
        if let Some(e) = parse_app_audit(v, ctx) {
            return e;
        }
    }
    parse_generic_json(v, ctx)
}

fn raw_event(line: &str, ctx: &IngestContext) -> Event {
    let mut e = Event::new("raw", Utc::now());
    e.host = ctx.host.clone();
    e.category = Some("other".into());
    e.message = line.chars().take(4000).collect();
    e
}

// ------------------------------------------------------------------ helpers

fn s(v: &Value, path: &[&str]) -> Option<String> {
    let mut cur = v;
    for p in path {
        cur = cur.get(*p)?;
    }
    match cur {
        Value::String(x) if !x.is_empty() && x != "-" => Some(x.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn u(v: &Value, path: &[&str]) -> Option<u64> {
    s(v, path).and_then(|x| x.parse().ok())
}

fn parse_ts(raw: Option<String>) -> DateTime<Utc> {
    let Some(raw) = raw else { return Utc::now() };
    if let Ok(dt) = DateTime::parse_from_rfc3339(&raw) {
        return dt.with_timezone(&Utc);
    }
    // Formato do Wazuh: 2026-12-29T13:00:00.123-0300
    if let Ok(dt) = DateTime::parse_from_str(&raw, "%Y-%m-%dT%H:%M:%S%.f%z") {
        return dt.with_timezone(&Utc);
    }
    if let Ok(n) = NaiveDateTime::parse_from_str(&raw, "%Y-%m-%dT%H:%M:%S%.f") {
        return Utc.from_utc_datetime(&n);
    }
    Utc::now()
}

fn clean_ip(ip: Option<String>) -> Option<String> {
    ip.filter(|x| !matches!(x.as_str(), "-" | "" | "::1" | "127.0.0.1" | "0.0.0.0"))
        .map(|x| x.trim_start_matches("::ffff:").to_string())
}

// ------------------------------------------------------------------ pfirewall.log

/// Formato W3C do Windows Defender Firewall:
/// date time action protocol src-ip dst-ip src-port dst-port size tcpflags tcpsyn tcpack tcpwin icmptype icmpcode info path
pub fn parse_pfirewall(line: &str, ctx: &IngestContext) -> Option<Event> {
    let p: Vec<&str> = line.split_whitespace().collect();
    if p.len() < 8 {
        return None;
    }
    let naive = NaiveDateTime::parse_from_str(&format!("{} {}", p[0], p[1]), "%Y-%m-%d %H:%M:%S").ok()?;
    let offset = FixedOffset::east_opt(ctx.tz_offset_minutes * 60).unwrap_or(FixedOffset::east_opt(0)?);
    let ts = offset.from_local_datetime(&naive).single()?.with_timezone(&Utc);

    let get = |i: usize| p.get(i).copied().filter(|x| *x != "-");
    let action = p[2].to_ascii_uppercase();
    let path = get(16).map(|x| x.to_ascii_uppercase());
    let blocked = action == "DROP";

    let mut e = Event::new("pfirewall", ts);
    e.host = ctx.host.clone();
    e.category = Some("network".into());
    e.action = Some(action.to_ascii_lowercase());
    e.outcome = Some(if blocked { "blocked" } else { "success" }.into());
    e.severity = match (blocked, path.as_deref()) {
        (true, Some("RECEIVE")) => 3,
        (true, _) => 2,
        _ => 0,
    };
    e.protocol = Some(p[3].to_ascii_uppercase());
    e.src_ip = get(4).map(String::from);
    e.dst_ip = get(5).map(String::from);
    e.src_port = get(6).and_then(|x| x.parse().ok());
    e.dst_port = get(7).and_then(|x| x.parse().ok());
    e.message = format!(
        "Firewall {} {} {}:{} -> {}:{} ({})",
        action,
        p[3],
        p[4],
        p[6],
        p[5],
        p[7],
        path.as_deref().unwrap_or("-")
    );
    e.raw = Some(Value::String(line.to_string()));
    Some(e)
}

// ------------------------------------------------------------------ IIS W3C Extended Log

/// Formato padrao IIS W3C:
/// date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken
pub fn parse_iis_w3c(line: &str, ctx: &IngestContext) -> Option<Event> {
    let p: Vec<&str> = line.split_whitespace().collect();
    if p.len() < 12 {
        return None;
    }
    let method = p[3].to_ascii_uppercase();
    if !matches!(method.as_str(), "GET" | "POST" | "PUT" | "DELETE" | "PATCH" | "HEAD" | "OPTIONS") {
        return None;
    }
    let naive = NaiveDateTime::parse_from_str(&format!("{} {}", p[0], p[1]), "%Y-%m-%d %H:%M:%S").ok()?;
    let ts = Utc.from_utc_datetime(&naive);

    let s_ip = p[2];
    let uri_stem = p[4];
    let uri_query = p[5];
    let s_port = p[6].parse::<u64>().ok();
    let user = (p[7] != "-").then(|| p[7].to_string());
    let c_ip = (p[8] != "-").then(|| p[8].to_string());
    let user_agent = p.get(9).copied().unwrap_or("-");
    let status = p.get(11).and_then(|s| s.parse::<u16>().ok()).unwrap_or(0);

    let mut e = Event::new("iis", ts);
    e.host = ctx.host.clone();
    e.category = Some("web".into());
    e.action = Some(method.to_ascii_lowercase());
    e.outcome = Some(if status >= 400 { "failure" } else { "success" }.into());
    e.severity = match status {
        401 | 403 => 4,
        500..=599 => 5,
        _ => 1,
    };
    e.src_ip = c_ip;
    e.dst_ip = (s_ip != "-").then(|| s_ip.to_string());
    e.dst_port = s_port;
    e.user = user;
    e.event_code = (status > 0).then(|| status.to_string());
    e.protocol = Some("HTTP".into());
    let full_uri = if uri_query != "-" { format!("{uri_stem}?{uri_query}") } else { uri_stem.to_string() };
    e.message = format!("{method} {full_uri} status={status} ua={user_agent}");
    e.raw = Some(Value::String(line.to_string()));
    Some(e)
}

// ------------------------------------------------------------------ Nginx / Apache Combined Log

/// Formato Combined padrao:
/// 192.168.10.99 - - [30/Dec/2026:02:10:00 +0000] "GET /login HTTP/1.1" 401 512 "-" "sqlmap/1.8"
pub fn parse_nginx_combined(line: &str, ctx: &IngestContext) -> Option<Event> {
    let (ip_part, after_bracket_open) = line.split_once(" [")?;
    let src_ip = ip_part.split_whitespace().next()?;
    let (ts_raw, after_bracket_close) = after_bracket_open.split_once("] \"")?;
    let (req_line, rest) = after_bracket_close.split_once("\" ")?;

    let mut req_parts = req_line.split_whitespace();
    let method = req_parts.next()?.to_ascii_uppercase();
    let uri = req_parts.next().unwrap_or("/");
    if !matches!(method.as_str(), "GET" | "POST" | "PUT" | "DELETE" | "PATCH" | "HEAD" | "OPTIONS") {
        return None;
    }

    let mut rest_parts = rest.split_whitespace();
    let status = rest_parts.next().and_then(|s| s.parse::<u16>().ok()).unwrap_or(0);
    let ts = DateTime::parse_from_str(ts_raw, "%d/%b/%Y:%H:%M:%S %z")
        .map(|d| d.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now());

    // Extrai User-Agent (ultimo campo entre aspas)
    let user_agent = line
        .rsplit_once(" \"")
        .map(|(_, ua)| ua.trim_end_matches('"'))
        .unwrap_or("-");

    let mut e = Event::new("nginx", ts);
    e.host = ctx.host.clone();
    e.category = Some("web".into());
    e.action = Some(method.to_ascii_lowercase());
    e.outcome = Some(if status >= 400 { "failure" } else { "success" }.into());
    e.severity = match status {
        401 | 403 => 4,
        500..=599 => 5,
        _ => 1,
    };
    e.src_ip = Some(src_ip.to_string());
    e.event_code = (status > 0).then(|| status.to_string());
    e.protocol = Some("HTTP".into());
    e.message = format!("{method} {uri} status={status} ua={user_agent}");
    e.raw = Some(Value::String(line.to_string()));
    Some(e)
}

// ------------------------------------------------------------------ Windows Event (via shipper)

/// JSON enviado pelo shipper PowerShell:
/// {"host","channel","provider","event_id","record_id","time_created","level","message","data":{...}}
pub fn parse_winevent(v: &Value, ctx: &IngestContext) -> Option<Event> {
    let event_id = u(v, &["event_id"])?;
    let channel = s(v, &["channel"]).unwrap_or_default();
    let d = |k: &str| s(v, &["data", k]);

    let mut e = Event::new("winevent", parse_ts(s(v, &["time_created"])));
    e.host = s(v, &["host"]).or_else(|| ctx.host.clone());
    e.event_code = Some(event_id.to_string());
    e.message = s(v, &["message"]).unwrap_or_default().chars().take(4000).collect();

    let target_user = || match (d("TargetDomainName"), d("TargetUserName")) {
        (Some(dom), Some(user)) if dom != "-" => Some(format!("{dom}\\{user}")),
        (_, user) => user,
    };

    let is_sysmon = channel.contains("Sysmon");
    match (is_sysmon, event_id) {
        (false, 4624) => {
            e.category = Some("authentication".into());
            e.action = Some("logon".into());
            e.outcome = Some("success".into());
            e.user = target_user();
            e.src_ip = clean_ip(d("IpAddress"));
            e.severity = 1;
            e.message = format!("Logon bem-sucedido de {} (tipo {}) a partir de {}", e.user.clone().unwrap_or_default(), d("LogonType").unwrap_or_default(), e.src_ip.clone().unwrap_or("-".into()));
        }
        (false, 4625) => {
            e.category = Some("authentication".into());
            e.action = Some("logon".into());
            e.outcome = Some("failure".into());
            e.user = target_user();
            e.src_ip = clean_ip(d("IpAddress"));
            e.severity = 5;
            e.message = format!("Falha de logon para {} a partir de {} (status {})", e.user.clone().unwrap_or_default(), e.src_ip.clone().unwrap_or("-".into()), d("SubStatus").or(d("Status")).unwrap_or_default());
        }
        (false, 4740) => {
            e.category = Some("authentication".into());
            e.action = Some("account_lockout".into());
            e.outcome = Some("failure".into());
            e.user = d("TargetUserName");
            e.severity = 8;
            e.message = format!("Conta bloqueada: {}", e.user.clone().unwrap_or_default());
        }
        (false, 4768) | (false, 4769) => {
            e.category = Some("authentication".into());
            e.action = Some(if event_id == 4768 { "kerberos_tgt" } else { "kerberos_service_ticket" }.into());
            e.outcome = Some(if d("Status").as_deref().unwrap_or("0x0") == "0x0" { "success" } else { "failure" }.into());
            e.user = d("TargetUserName");
            e.src_ip = clean_ip(d("IpAddress"));
            e.severity = 1;
            if let Some(enc) = d("TicketEncryptionType") {
                // 0x17 = RC4: sinal classico de Kerberoasting quando pedido para contas de servico
                if event_id == 4769 && enc == "0x17" {
                    e.severity = 6;
                }
                e.message = format!("{} | servico={} | cifra={}", e.message, d("ServiceName").unwrap_or_default(), enc);
            }
        }
        (false, 4688) => {
            e.category = Some("process".into());
            e.action = Some("process_create".into());
            e.outcome = Some("success".into());
            e.user = d("SubjectUserName");
            e.severity = 1;
            e.message = format!("{} {}", d("NewProcessName").unwrap_or_default(), d("CommandLine").unwrap_or_default()).trim().to_string();
        }
        (false, 4720) => {
            e.category = Some("iam".into());
            e.action = Some("user_created".into());
            e.outcome = Some("success".into());
            e.user = d("SubjectUserName");
            e.severity = 6;
            e.message = format!("Usuario criado: {} por {}", d("TargetUserName").unwrap_or_default(), d("SubjectUserName").unwrap_or_default());
        }
        (false, 4728) | (false, 4732) | (false, 4756) => {
            e.category = Some("iam".into());
            e.action = Some("group_member_added".into());
            e.outcome = Some("success".into());
            e.user = d("SubjectUserName");
            e.severity = 6;
            e.message = format!("Membro {} adicionado ao grupo {} por {}", d("MemberName").unwrap_or_default(), d("TargetUserName").unwrap_or_default(), d("SubjectUserName").unwrap_or_default());
        }
        (false, 5136) | (false, 5137) => {
            e.category = Some("iam".into());
            e.action = Some("directory_object_changed".into());
            e.outcome = Some("success".into());
            e.user = d("SubjectUserName");
            e.severity = 4;
        }
        (false, 4104) => {
            e.category = Some("process".into());
            e.action = Some("powershell_scriptblock".into());
            e.outcome = Some("success".into());
            e.severity = 2;
            if let Some(sb) = d("ScriptBlockText") {
                e.message = sb.chars().take(4000).collect();
            }
        }
        (false, 5152) | (false, 5157) => {
            e.category = Some("network".into());
            e.action = Some("packet_drop".into());
            e.outcome = Some("blocked".into());
            e.src_ip = clean_ip(d("SourceAddress"));
            e.dst_ip = clean_ip(d("DestAddress"));
            e.src_port = d("SourcePort").and_then(|x| x.parse().ok());
            e.dst_port = d("DestPort").and_then(|x| x.parse().ok());
            e.severity = 2;
        }
        (true, 1) => {
            e.category = Some("process".into());
            e.action = Some("process_create".into());
            e.outcome = Some("success".into());
            e.user = d("User");
            e.severity = 1;
            e.message = format!("{} | pai: {}", d("CommandLine").or(d("Image")).unwrap_or_default(), d("ParentImage").unwrap_or_default());
        }
        (true, 3) => {
            e.category = Some("network".into());
            e.action = Some("network_connection".into());
            e.outcome = Some("success".into());
            e.user = d("User");
            e.src_ip = d("SourceIp");
            e.dst_ip = d("DestinationIp");
            e.src_port = d("SourcePort").and_then(|x| x.parse().ok());
            e.dst_port = d("DestinationPort").and_then(|x| x.parse().ok());
            e.protocol = d("Protocol").map(|x| x.to_ascii_uppercase());
            e.severity = 1;
            e.message = format!("{} -> {}:{}", d("Image").unwrap_or_default(), e.dst_ip.clone().unwrap_or_default(), e.dst_port.unwrap_or_default());
        }
        (true, 10) => {
            e.category = Some("process".into());
            e.action = Some("process_access".into());
            e.outcome = Some("success".into());
            e.severity = if d("TargetImage").unwrap_or_default().to_ascii_lowercase().ends_with("lsass.exe") { 8 } else { 2 };
            e.message = format!("{} acessou {} (GrantedAccess {})", d("SourceImage").unwrap_or_default(), d("TargetImage").unwrap_or_default(), d("GrantedAccess").unwrap_or_default());
        }
        (true, 22) => {
            e.category = Some("network".into());
            e.action = Some("dns_query".into());
            e.outcome = Some("success".into());
            e.severity = 0;
            e.message = format!("{} consultou {}", d("Image").unwrap_or_default(), d("QueryName").unwrap_or_default());
        }
        _ => {
            e.category = Some("other".into());
            e.severity = 1;
        }
    }

    e.raw = Some(v.clone());
    Some(e)
}

// ------------------------------------------------------------------ Wazuh alerts.json

pub fn parse_wazuh(v: &Value) -> Option<Event> {
    let rule = v.get("rule")?;
    let mut e = Event::new("wazuh", parse_ts(s(v, &["timestamp"])));
    e.host = s(v, &["agent", "name"]);
    e.severity = u(rule, &["level"]).unwrap_or(0).min(15);
    e.event_code = s(rule, &["id"]);
    e.category = rule
        .get("groups")
        .and_then(|g| g.as_array())
        .and_then(|g| g.first())
        .and_then(|g| g.as_str())
        .map(String::from);
    e.mitre = rule
        .get("mitre")
        .and_then(|m| m.get("id"))
        .and_then(|ids| ids.as_array())
        .map(|ids| ids.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default();
    e.src_ip = s(v, &["data", "srcip"]);
    e.dst_ip = s(v, &["data", "dstip"]);
    e.src_port = u(v, &["data", "srcport"]);
    e.dst_port = u(v, &["data", "dstport"]);
    e.user = s(v, &["data", "dstuser"]).or_else(|| s(v, &["data", "srcuser"]));
    e.message = s(rule, &["description"]).unwrap_or_default();
    if let Some(full) = s(v, &["full_log"]) {
        e.message = format!("{} | {}", e.message, full.chars().take(3000).collect::<String>());
    }
    e.raw = Some(v.clone());
    Some(e)
}

// ------------------------------------------------------------------ Auditoria dos apps .NET (CorpSec.Shared.AuditEvent)

pub fn parse_app_audit(v: &Value, ctx: &IngestContext) -> Option<Event> {
    let app = s(v, &["app"])?;
    let action = s(v, &["action"])?;
    let outcome = s(v, &["outcome"]).unwrap_or_else(|| "unknown".into());

    let mut e = Event::new("app_audit", parse_ts(s(v, &["timestamp"])));
    e.host = ctx.host.clone();
    e.category = Some(if action.starts_with("auth") { "authentication" } else { "web" }.into());
    e.action = Some(action.clone());
    e.outcome = Some(outcome.clone());
    e.user = s(v, &["user"]);
    e.src_ip = s(v, &["sourceIp"]);
    e.rule_id = s(v, &["scenarioId"]);
    e.severity = match outcome.as_str() {
        "denied" => 4,
        "failure" => 3,
        _ => 1,
    };
    e.message = format!(
        "[{app}/{}] {action} {outcome} recurso={} id={}",
        s(v, &["variant"]).unwrap_or_default(),
        s(v, &["resource"]).unwrap_or_default(),
        s(v, &["resourceId"]).unwrap_or_default()
    );
    e.raw = Some(v.clone());
    Some(e)
}

// ------------------------------------------------------------------ JSON generico

pub fn parse_generic_json(v: &Value, ctx: &IngestContext) -> Event {
    // Se o JSON ja estiver no formato do CorpSIEM, aproveita
    if let Ok(mut e) = serde_json::from_value::<Event>(v.clone()) {
        if e.source.is_empty() {
            e.source = "json".into();
        }
        if e.host.is_none() {
            e.host = ctx.host.clone();
        }
        return e;
    }
    let mut e = Event::new("json", parse_ts(s(v, &["timestamp"]).or_else(|| s(v, &["@timestamp"]))));
    e.host = s(v, &["host"]).or_else(|| ctx.host.clone());
    e.category = Some("other".into());
    e.message = s(v, &["message"]).unwrap_or_else(|| v.to_string().chars().take(4000).collect());
    e.raw = Some(v.clone());
    e
}

/// Utilitario para testes/simulacoes.
#[cfg(test)]
pub fn minutes_ago(m: i64) -> DateTime<Utc> {
    Utc::now() - Duration::minutes(m)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn ctx() -> IngestContext {
        IngestContext { host: Some("APP01".into()), tz_offset_minutes: -180 }
    }

    #[test]
    fn pfirewall_line_is_normalized_with_timezone() {
        let line = "2026-12-29 14:22:10 DROP TCP 192.168.10.1 192.168.10.20 51234 3389 52 S 1 0 64240 - - - RECEIVE";
        let e = parse_line(line, SourceKind::Auto, &ctx()).unwrap();
        assert_eq!(e.source, "pfirewall");
        assert_eq!(e.action.as_deref(), Some("drop"));
        assert_eq!(e.outcome.as_deref(), Some("blocked"));
        assert_eq!(e.dst_port, Some(3389));
        assert_eq!(e.host.as_deref(), Some("APP01"));
        // 14:22 em UTC-3 == 17:22 UTC
        assert_eq!(e.timestamp.to_rfc3339(), "2026-12-29T17:22:10+00:00");
    }

    #[test]
    fn pfirewall_header_and_garbage_are_ignored() {
        assert!(parse_line("#Version: 1.5", SourceKind::Auto, &ctx()).is_none());
        assert!(parse_pfirewall("lixo qualquer", &ctx()).is_none());
    }

    #[test]
    fn winevent_4625_maps_to_failed_authentication() {
        let v = json!({
            "host": "DC01", "channel": "Security", "event_id": 4625, "time_created": "2026-12-29T17:00:00Z",
            "message": "An account failed to log on.",
            "data": { "TargetUserName": "ana.souza", "TargetDomainName": "CORP", "IpAddress": "192.168.10.1", "SubStatus": "0xc000006a" }
        });
        let e = parse_line(&v.to_string(), SourceKind::Auto, &ctx()).unwrap();
        assert_eq!(e.source, "winevent");
        assert_eq!(e.category.as_deref(), Some("authentication"));
        assert_eq!(e.outcome.as_deref(), Some("failure"));
        assert_eq!(e.user.as_deref(), Some("CORP\\ana.souza"));
        assert_eq!(e.src_ip.as_deref(), Some("192.168.10.1"));
        assert_eq!(e.host.as_deref(), Some("DC01"));
    }

    #[test]
    fn sysmon_lsass_access_is_high_severity() {
        let v = json!({
            "host": "CORP1", "channel": "Microsoft-Windows-Sysmon/Operational", "event_id": 10, "time_created": "2026-12-29T17:00:00Z",
            "data": { "SourceImage": "C:\\temp\\x.exe", "TargetImage": "C:\\Windows\\System32\\lsass.exe", "GrantedAccess": "0x1010" }
        });
        let e = parse_line(&v.to_string(), SourceKind::WinEvent, &ctx()).unwrap();
        assert_eq!(e.action.as_deref(), Some("process_access"));
        assert!(e.severity >= 8);
    }

    #[test]
    fn wazuh_alert_is_parsed() {
        let v = json!({
            "timestamp": "2026-12-29T13:00:00.123-0300",
            "rule": { "level": 10, "id": "60122", "description": "Multiple Windows logon failures", "groups": ["authentication_failures"], "mitre": { "id": ["T1110"] } },
            "agent": { "name": "DC01" },
            "data": { "srcip": "192.168.10.1" }
        });
        let e = parse_line(&v.to_string(), SourceKind::Auto, &ctx()).unwrap();
        assert_eq!(e.source, "wazuh");
        assert_eq!(e.severity, 10);
        assert_eq!(e.mitre, vec!["T1110".to_string()]);
        assert_eq!(e.timestamp.to_rfc3339(), "2026-12-29T16:00:00.123+00:00");
    }

    #[test]
    fn dotnet_app_audit_is_parsed() {
        let v = json!({ "timestamp": "2026-12-29T17:00:00Z", "app": "CorpERP", "variant": "Training", "action": "authz.denied", "outcome": "denied", "user": "CORP\\ana.souza", "sourceIp": "192.168.10.1", "resource": "invoice", "resourceId": "42" });
        let e = parse_line(&v.to_string(), SourceKind::Auto, &ctx()).unwrap();
        assert_eq!(e.source, "app_audit");
        assert_eq!(e.outcome.as_deref(), Some("denied"));
        assert_eq!(e.src_ip.as_deref(), Some("192.168.10.1"));
    }
}
