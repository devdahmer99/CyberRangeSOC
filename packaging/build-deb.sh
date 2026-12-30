#!/usr/bin/env bash
set -euo pipefail

# Constrói o pacote Debian/Ubuntu/Kali (.deb) do CorpSIEM Agent + Configurador Desktop.
VERSION="${1:-0.3.0}"
ARCH="${2:-amd64}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
BIN_SRC="$ROOT_DIR/agent/target/release/corpsiem-agent"
GUI_SRC="$ROOT_DIR/tools/agent-configurator/corpsiem_agent_gui.py"
OUT_DIR="$ROOT_DIR/dist"
PKG_NAME="corpsiem-agent_${VERSION}_${ARCH}"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

if [[ ! -f "$BIN_SRC" ]]; then
  echo "Compilando corpsiem-agent em release..."
  cargo build --release --manifest-path "$ROOT_DIR/agent/Cargo.toml"
fi

# Estrutura do pacote
chmod 0755 "$STAGE"
install -d "$STAGE/DEBIAN"
install -d "$STAGE/usr/local/bin"
install -d "$STAGE/usr/local/share/corpsiem-agent"
install -d "$STAGE/usr/share/applications"
install -d "$STAGE/etc/corpsiem-agent"
install -d "$STAGE/var/lib/corpsiem-agent"
install -d "$STAGE/lib/systemd/system"

install -m 0755 "$BIN_SRC" "$STAGE/usr/local/bin/corpsiem-agent"
install -m 0755 "$GUI_SRC" "$STAGE/usr/local/share/corpsiem-agent/corpsiem_agent_gui.py"

cat > "$STAGE/usr/local/bin/corpsiem-agent-configurator" <<'EOF'
#!/usr/bin/env bash
exec python3 /usr/local/share/corpsiem-agent/corpsiem_agent_gui.py "$@"
EOF
chmod 0755 "$STAGE/usr/local/bin/corpsiem-agent-configurator"

cat > "$STAGE/usr/share/applications/corpsiem-agent-configurator.desktop" <<'EOF'
[Desktop Entry]
Name=CorpSIEM Agent Configurator
Comment=Configurar servidor CorpSIEM, API Key e Quarentena Remota
Exec=/usr/local/bin/corpsiem-agent-configurator
Icon=security-high
Terminal=false
Type=Application
Categories=System;Security;Settings;
EOF

cat > "$STAGE/etc/corpsiem-agent/config.json" <<'EOF'
{
  "engine_url": "http://127.0.0.1:9201",
  "api_key": "",
  "host": "",
  "role": "LinuxServer",
  "state_dir": "/var/lib/corpsiem-agent",
  "poll_secs": 5,
  "enable_response": false,
  "dry_run": false,
  "watch_logs": [
    "/var/log/auth.log:syslog"
  ],
  "fim_dirs": [
    "/etc/ssh"
  ]
}
EOF
chmod 0600 "$STAGE/etc/corpsiem-agent/config.json"

cat > "$STAGE/lib/systemd/system/corpsiem-agent.service" <<'EOF'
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

cat > "$STAGE/DEBIAN/control" <<EOF
Package: corpsiem-agent
Version: ${VERSION}
Section: admin
Priority: optional
Architecture: ${ARCH}
Maintainer: CorpSIEM Team <soc@corp.local>
Depends: python3, python3-tk
Description: CorpSIEM Native XDR Agent (Rust) + Configurador Desktop
 Agente ultraleve em Rust para telemetria de seguranca, FIM SHA-256,
 SCA, quarentena remota (Host Isolation) e analise forense ao vivo.
 Inclui aplicativo desktop corpsiem-agent-configurator.
EOF

cat > "$STAGE/DEBIAN/conffiles" <<'EOF'
/etc/corpsiem-agent/config.json
EOF

cat > "$STAGE/DEBIAN/postinst" <<'EOF'
#!/usr/bin/env bash
set -e
chmod 0700 /etc/corpsiem-agent /var/lib/corpsiem-agent || true
chmod 0600 /etc/corpsiem-agent/config.json || true
if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
  systemctl daemon-reload || true
  systemctl enable corpsiem-agent.service >/dev/null 2>&1 || true
fi
echo ""
echo "CorpSIEM Agent instalado!"
echo "Configure o IP e a API Key com: sudo corpsiem-agent-configurator"
echo "Depois inicie o servico: sudo systemctl restart corpsiem-agent"
echo ""
EOF
chmod 0755 "$STAGE/DEBIAN/postinst"

cat > "$STAGE/DEBIAN/prerm" <<'EOF'
#!/usr/bin/env bash
set -e
if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
  systemctl stop corpsiem-agent.service >/dev/null 2>&1 || true
  systemctl disable corpsiem-agent.service >/dev/null 2>&1 || true
fi
EOF
chmod 0755 "$STAGE/DEBIAN/prerm"

mkdir -p "$OUT_DIR"
dpkg-deb --build --root-owner-group "$STAGE" "$OUT_DIR/${PKG_NAME}.deb"
echo "Pacote gerado: $OUT_DIR/${PKG_NAME}.deb"
