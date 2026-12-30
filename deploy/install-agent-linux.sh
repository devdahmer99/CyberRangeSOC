#!/usr/bin/env bash
set -euo pipefail

# Instala o CorpSIEM Agent como serviço systemd no Linux.
# Uso: sudo ./install-agent-linux.sh <URL_SIEM> <API_KEY> [ROLE]
if [[ $EUID -ne 0 ]]; then
  echo "Execute como root (sudo)." >&2
  exit 1
fi

ENGINE_URL="${1:-}"
API_KEY="${2:-}"
ROLE="${3:-LinuxServer}"

if [[ -z "$ENGINE_URL" || -z "$API_KEY" ]]; then
  echo "Uso: sudo $0 http://IP_DO_SIEM:9201 SUA_API_KEY [ROLE]" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
BIN_SRC="$ROOT_DIR/agent/target/release/corpsiem-agent"
if [[ ! -f "$BIN_SRC" ]]; then
  echo "Binário não encontrado em $BIN_SRC. Compile com: cargo build --release --manifest-path agent/Cargo.toml" >&2
  exit 1
fi

install -m 0755 "$BIN_SRC" /usr/local/bin/corpsiem-agent
install -d -m 0700 /etc/corpsiem-agent
install -d -m 0700 /var/lib/corpsiem-agent

cat > /etc/corpsiem-agent/config.json <<EOF
{
  "engine_url": "$ENGINE_URL",
  "api_key": "$API_KEY",
  "host": "$(hostname | tr '[:lower:]' '[:upper:]')",
  "role": "$ROLE",
  "state_dir": "/var/lib/corpsiem-agent",
  "poll_secs": 5,
  "enable_response": false,
  "dry_run": false,
  "watch_logs": ["/var/log/auth.log:syslog"],
  "fim_dirs": ["/etc/ssh"]
}
EOF
chmod 600 /etc/corpsiem-agent/config.json

cat > /etc/systemd/system/corpsiem-agent.service <<EOF
[Unit]
Description=CorpSIEM Native XDR Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/corpsiem-agent --config /etc/corpsiem-agent/config.json
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now corpsiem-agent.service
echo "CorpSIEM Agent instalado e iniciado. Status:"
systemctl status corpsiem-agent.service --no-pager -n 5
