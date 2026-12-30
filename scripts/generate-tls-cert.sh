#!/usr/bin/env bash
# Gera CA local + certificado TLS para o CorpSIEM Engine (sem depender de internet).
set -euo pipefail

OUT_DIR="${1:-$(cd "$(dirname "$0")/.." && pwd)/engine/tls}"
HOST_CN="${2:-192.168.10.1}"

mkdir -p "$OUT_DIR"

if [[ -f "$OUT_DIR/server.crt" && -f "$OUT_DIR/server.key" ]]; then
  echo "[INFO] Certificados ja existem em $OUT_DIR (remova-os para regerar)."
  exit 0
fi

cat > "$OUT_DIR/openssl.cnf" <<EOF
[req]
distinguished_name = req_distinguished_name
x509_extensions = v3_req
prompt = no

[req_distinguished_name]
CN = ${HOST_CN}
O = CorpSec Cyber Range
OU = CorpSIEM

[v3_req]
subjectAltName = @alt_names
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth

[alt_names]
DNS.1 = localhost
DNS.2 = corpsiem.corp.local
IP.1 = 127.0.0.1
IP.2 = ${HOST_CN}
EOF

openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
  -keyout "$OUT_DIR/server.key" \
  -out "$OUT_DIR/server.crt" \
  -config "$OUT_DIR/openssl.cnf" >/dev/null 2>&1

chmod 600 "$OUT_DIR/server.key"
rm -f "$OUT_DIR/openssl.cnf"

echo "[OK] Certificado TLS gerado:"
echo "  Cert: $OUT_DIR/server.crt"
echo "  Key : $OUT_DIR/server.key"
echo "  SANs: localhost, corpsiem.corp.local, 127.0.0.1, ${HOST_CN}"
