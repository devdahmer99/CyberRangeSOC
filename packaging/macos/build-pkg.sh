#!/usr/bin/env bash
set -euo pipefail

# Empacotador macOS (.pkg) para CorpSIEM Agent (executar em macOS com pkgbuild).
VERSION="${1:-0.4.0}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

mkdir -p "$STAGE/usr/local/bin" "$STAGE/Library/Application Support/CorpSIEM" "$STAGE/Library/LaunchDaemons"
cp "$ROOT_DIR/agent/target/release/corpsiem-agent" "$STAGE/usr/local/bin/corpsiem-agent"
cp "$ROOT_DIR/tools/agent-configurator/corpsiem_agent_gui.py" "$STAGE/Library/Application Support/CorpSIEM/corpsiem_agent_gui.py"
cp "$ROOT_DIR/deploy/agent.config.example.json" "$STAGE/Library/Application Support/CorpSIEM/config.json"

cat > "$STAGE/Library/LaunchDaemons/com.corpsiem.agent.plist" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.corpsiem.agent</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/local/bin/corpsiem-agent</string>
    <string>--config</string>
    <string>/Library/Application Support/CorpSIEM/config.json</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
</dict>
</plist>
EOF

mkdir -p "$ROOT_DIR/dist"
pkgbuild --root "$STAGE" \
  --identifier com.corpsiem.agent \
  --version "$VERSION" \
  --install-location / \
  "$ROOT_DIR/dist/CorpSIEM-Agent-${VERSION}.pkg"
echo "Pacote macOS gerado em $ROOT_DIR/dist/CorpSIEM-Agent-${VERSION}.pkg"
