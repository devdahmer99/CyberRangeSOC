//! Armazenamento frio (Cold Storage) com upload automatico S3/MinIO via AWS SigV4 puro em Rust.
//! Configuravel via variaveis de ambiente:
//!   CORPSIEM_S3_ENDPOINT   (ex.: http://minio:9000 ou https://s3.sa-east-1.amazonaws.com)
//!   CORPSIEM_S3_BUCKET     (ex.: corpsiem-cold)
//!   CORPSIEM_S3_REGION     (padrao: us-east-1)
//!   CORPSIEM_S3_ACCESS_KEY
//!   CORPSIEM_S3_SECRET_KEY
//!   CORPSIEM_ARCHIVE_INTERVAL_SECS (padrao: 3600; 0 desabilita worker periodico)

use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::{info, warn};

use crate::index::SearchParams;
use crate::pipeline::Pipeline;
use crate::xdr::hmac_sha256_hex;

fn hmac_bytes(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(msg);
    let ih = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(ih);
    outer.finalize().into()
}

/// Gera o header `Authorization` AWS SigV4 para um `PUT` S3/MinIO path-style.
pub fn build_sigv4_authorization(
    access_key: &str,
    secret_key: &str,
    region: &str,
    host: &str,
    canonical_uri: &str,
    payload_sha256: &str,
    amz_date: &str, // YYYYMMDDTHHMMSSZ
) -> String {
    let date_stamp = &amz_date[..8];
    let canonical_headers = format!(
        "host:{host}\nx-amz-content-sha256:{payload_sha256}\nx-amz-date:{amz_date}\n"
    );
    let signed_headers = "host;x-amz-content-sha256;x-amz-date";
    let canonical_req = format!(
        "PUT\n{canonical_uri}\n\n{canonical_headers}\n{signed_headers}\n{payload_sha256}"
    );
    let req_hash = hex::encode(Sha256::digest(canonical_req.as_bytes()));
    let scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{req_hash}");

    let k_date = hmac_bytes(format!("AWS4{secret_key}").as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_bytes(&k_date, region.as_bytes());
    let k_service = hmac_bytes(&k_region, b"s3");
    let k_signing = hmac_bytes(&k_service, b"aws4_request");
    let signature = hex::encode(hmac_bytes(&k_signing, string_to_sign.as_bytes()));

    format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"
    )
}

async fn upload_s3_http(
    endpoint: &str,
    bucket: &str,
    object_key: &str,
    region: &str,
    access_key: &str,
    secret_key: &str,
    body: &[u8],
) -> anyhow::Result<u16> {
    let rest = endpoint
        .strip_prefix("http://")
        .ok_or_else(|| anyhow::anyhow!("Use endpoint HTTP (ou proxy TLS local) para upload direto: {endpoint}"))?;
    let host = rest.trim_end_matches('/').to_string();
    let addr = if host.contains(':') {
        host.clone()
    } else {
        format!("{host}:80")
    };

    let amz_date = Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
    let payload_sha256 = hex::encode(Sha256::digest(body));
    let canonical_uri = format!("/{bucket}/{object_key}");
    let auth = build_sigv4_authorization(
        access_key,
        secret_key,
        region,
        &host,
        &canonical_uri,
        &payload_sha256,
        &amz_date,
    );

    let mut stream = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(&addr)).await??;
    let header = format!(
        "PUT {canonical_uri} HTTP/1.1\r\n\
         Host: {host}\r\n\
         Content-Type: application/x-ndjson\r\n\
         Content-Length: {}\r\n\
         x-amz-content-sha256: {payload_sha256}\r\n\
         x-amz-date: {amz_date}\r\n\
         Authorization: {auth}\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await?;

    let mut resp = [0u8; 256];
    let n = stream.read(&mut resp).await?;
    let first_line = String::from_utf8_lossy(&resp[..n]);
    let status = first_line
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    Ok(status)
}

pub fn spawn_cold_archive_worker(pipeline: Arc<Pipeline>, data_dir: std::path::PathBuf) {
    let interval_secs: u64 = std::env::var("CORPSIEM_ARCHIVE_INTERVAL_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if interval_secs == 0 {
        return;
    }

    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs.max(30)));
        loop {
            ticker.tick().await;
            let now: DateTime<Utc> = Utc::now();
            let params = SearchParams {
                from: Some(now - chrono::Duration::seconds(interval_secs as i64)),
                to: Some(now),
                limit: 10_000,
                ..Default::default()
            };
            let Ok(res) = pipeline.store.search(&params) else { continue };
            if res.events.is_empty() {
                continue;
            }
            let dir = data_dir.join("cold-archive");
            let _ = std::fs::create_dir_all(&dir);
            let file_name = format!("corpsiem-cold-{}.ndjson", now.format("%Y%m%d-%H%M%S"));
            let mut content = String::new();
            for ev in &res.events {
                if let Ok(line) = serde_json::to_string(ev) {
                    content.push_str(&line);
                    content.push('\n');
                }
            }
            let _ = std::fs::write(dir.join(&file_name), content.as_bytes());
            let _ = hmac_sha256_hex("manifest", &content); // checksum helper reused

            if let (Ok(ep), Ok(bucket), Ok(ak), Ok(sk)) = (
                std::env::var("CORPSIEM_S3_ENDPOINT"),
                std::env::var("CORPSIEM_S3_BUCKET"),
                std::env::var("CORPSIEM_S3_ACCESS_KEY"),
                std::env::var("CORPSIEM_S3_SECRET_KEY"),
            ) {
                let region = std::env::var("CORPSIEM_S3_REGION").unwrap_or_else(|_| "us-east-1".into());
                match upload_s3_http(&ep, &bucket, &file_name, &region, &ak, &sk, content.as_bytes()).await {
                    Ok(code) if (200..300).contains(&code) => {
                        info!(file = %file_name, bucket = %bucket, events = res.events.len(), "Cold archive enviado para S3/MinIO");
                    }
                    Ok(code) => warn!(code, file = %file_name, "S3/MinIO retornou status inesperado no upload"),
                    Err(err) => warn!(error = %err, "Falha ao enviar cold archive para S3/MinIO"),
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sigv4_authorization_header_is_deterministic_and_well_formed() {
        let auth = build_sigv4_authorization(
            "minioadmin",
            "minioadmin",
            "us-east-1",
            "127.0.0.1:9000",
            "/corpsiem-cold/test.ndjson",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "20261230T040000Z",
        );
        assert!(auth.starts_with("AWS4-HMAC-SHA256 Credential=minioadmin/20261230/us-east-1/s3/aws4_request"));
        assert!(auth.contains("SignedHeaders=host;x-amz-content-sha256;x-amz-date"));
        assert!(auth.contains("Signature="));
        assert_eq!(auth.split("Signature=").nth(1).unwrap().len(), 64);
    }
}
