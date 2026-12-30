//! Conversor de regras comunitarias **Sigma YAML** para o formato nativo YAML do CorpSIEM.

use std::collections::BTreeMap;

use anyhow::{Context, Result};
use serde_yaml::Value as Y;

use crate::detection::Rule;

/// Converte uma regra Sigma padrao em `Rule` do CorpSIEM.
/// Suporta `title`, `id`, `description`, `level`, `tags` (ex.: `attack.t1059.001`),
/// `logsource` e `detection.selection` (incluindo modificadores `|contains`, `|startswith`, `|endswith`).
pub fn convert_sigma_to_rule(sigma_yaml: &str) -> Result<Rule> {
    let doc: Y = serde_yaml::from_str(sigma_yaml).context("YAML Sigma invalido")?;

    let title = doc
        .get("title")
        .and_then(Y::as_str)
        .unwrap_or("Sigma Imported Rule")
        .to_string();

    let id = doc
        .get("id")
        .and_then(Y::as_str)
        .map(|s| format!("SIGMA-{}", s.chars().take(8).collect::<String>().to_ascii_uppercase()))
        .unwrap_or_else(|| format!("SIGMA-{}", uuid::Uuid::new_v4().to_string()[..8].to_ascii_uppercase()));

    let description = doc
        .get("description")
        .and_then(Y::as_str)
        .unwrap_or("Importado de regra comunitaria Sigma.")
        .to_string();

    let severity = match doc.get("level").and_then(Y::as_str).map(|s| s.to_ascii_lowercase()).as_deref() {
        Some("critical") => 13,
        Some("high") => 10,
        Some("medium") => 7,
        Some("low") => 4,
        _ => 6,
    };

    let mitre: Vec<String> = doc
        .get("tags")
        .and_then(Y::as_sequence)
        .map(|seq| {
            seq.iter()
                .filter_map(Y::as_str)
                .filter_map(|t| {
                    let tl = t.to_ascii_lowercase();
                    tl.strip_prefix("attack.")
                        .filter(|code| code.starts_with('t') && code.chars().nth(1).is_some_and(|c| c.is_ascii_digit()))
                        .map(|code| code.to_ascii_uppercase())
                })
                .collect()
        })
        .unwrap_or_default();

    let mut matcher: BTreeMap<String, Y> = BTreeMap::new();

    // Mapeia logsource -> source do CorpSIEM
    if let Some(ls) = doc.get("logsource") {
        let product = ls.get("product").and_then(Y::as_str).unwrap_or("").to_ascii_lowercase();
        let service = ls.get("service").and_then(Y::as_str).unwrap_or("").to_ascii_lowercase();
        let category = ls.get("category").and_then(Y::as_str).unwrap_or("").to_ascii_lowercase();

        if service == "iis" || category == "webserver" {
            matcher.insert("source".into(), Y::String("iis".into()));
        } else if service == "firewall" || product == "firewall" {
            matcher.insert("source".into(), Y::String("pfirewall".into()));
        } else if product == "windows" || service == "security" || service == "powershell" || service == "sysmon" {
            matcher.insert("source".into(), Y::String("winevent".into()));
        } else if product == "linux" {
            matcher.insert("source".into(), Y::String("syslog".into()));
        }
    }

    // Mapeia campos de detection.selection
    if let Some(det) = doc.get("detection").and_then(Y::as_mapping) {
        if let Some(sel) = det.get(Y::String("selection".into())).and_then(Y::as_mapping) {
            for (k, v) in sel {
                let Some(key_str) = k.as_str() else { continue };
                let (raw_field, modifier) = match key_str.split_once('|') {
                    Some((f, m)) => {
                        let m_norm = m.split('|').next().unwrap_or(m).to_ascii_lowercase();
                        let mapped_mod = match m_norm.as_str() {
                            "contains" => Some("contains"),
                            "startswith" => Some("startswith"),
                            "endswith" => Some("endswith"),
                            _ => Some("contains"),
                        };
                        (f, mapped_mod)
                    }
                    None => (key_str, None),
                };

                let mapped_field = map_sigma_field(raw_field);
                let out_key = match modifier {
                    Some(m) => format!("{mapped_field}|{m}"),
                    None => mapped_field.to_string(),
                };
                matcher.insert(out_key, v.clone());
            }
        }
    }

    anyhow::ensure!(
        !matcher.is_empty(),
        "Regra Sigma nao contem 'logsource' ou 'detection.selection' mapeavel."
    );

    Ok(Rule {
        id,
        name: title,
        description,
        severity,
        mitre,
        enabled: true,
        matcher,
        threshold: None,
        response: Some("Investigue o evento correlacionado com base na regra Sigma importada.".into()),
    })
}

fn map_sigma_field(field: &str) -> &'static str {
    match field.to_ascii_lowercase().as_str() {
        "eventid" | "event_id" => "event_code",
        "sourceip" | "src_ip" | "c-ip" => "src_ip",
        "destinationip" | "dst_ip" | "s-ip" => "dst_ip",
        "destinationport" | "dst_port" | "s-port" => "dst_port",
        "sourceport" | "src_port" => "src_port",
        "user" | "targetusername" | "subjectusername" => "user",
        "computer" | "hostname" | "host" => "host",
        "commandline" | "scriptblocktext" | "image" | "parentimage" | "cs-uri-query" | "cs-uri-stem" | "cs(user-agent)" => "message",
        _ => "message",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_sigma_windows_rule() {
        let sigma = r#"
title: Suspicious Certutil Download
id: 12345678-abcd-efgh
description: Detects certutil downloading files
level: high
tags:
  - attack.execution
  - attack.t1105
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4688
    CommandLine|contains:
      - urlcache
      - -split
  condition: selection
"#;
        let r = convert_sigma_to_rule(sigma).unwrap();
        assert_eq!(r.id, "SIGMA-12345678");
        assert_eq!(r.severity, 10);
        assert_eq!(r.mitre, vec!["T1105"]);
        assert!(r.matcher.contains_key("source"));
        assert!(r.matcher.contains_key("event_code"));
        assert!(r.matcher.contains_key("message|contains"));
    }
}
