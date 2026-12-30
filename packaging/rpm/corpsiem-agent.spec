Name:           corpsiem-agent
Version:        0.4.0
Release:        1%{?dist}
Summary:        CorpSIEM Native XDR Agent (Rust) + Configurador Desktop

License:        MIT
URL:            https://github.com/devdahmer99/CyberRangeSOC
Requires:       python3, python3-tkinter

%description
Agente ultraleve em Rust para telemetria de seguranca, FIM SHA-256,
SCA, inventario CVE automatico, quarentena remota (Host Isolation)
com dead-man switch e analise forense ao vivo.

%install
rm -rf %{buildroot}
install -d %{buildroot}/usr/local/bin
install -d %{buildroot}/usr/local/share/corpsiem-agent
install -d %{buildroot}/etc/corpsiem-agent
install -d %{buildroot}/var/lib/corpsiem-agent
install -d %{buildroot}/usr/lib/systemd/system

install -m 0755 %{_sourcedir}/corpsiem-agent %{buildroot}/usr/local/bin/corpsiem-agent
install -m 0755 %{_sourcedir}/corpsiem_agent_gui.py %{buildroot}/usr/local/share/corpsiem-agent/corpsiem_agent_gui.py
install -m 0600 %{_sourcedir}/agent.config.example.json %{buildroot}/etc/corpsiem-agent/config.json

cat > %{buildroot}/usr/local/bin/corpsiem-agent-configurator <<'EOF'
#!/usr/bin/env bash
exec python3 /usr/local/share/corpsiem-agent/corpsiem_agent_gui.py "$@"
EOF
chmod 0755 %{buildroot}/usr/local/bin/corpsiem-agent-configurator

cat > %{buildroot}/usr/lib/systemd/system/corpsiem-agent.service <<'EOF'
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

%files
/usr/local/bin/corpsiem-agent
/usr/local/bin/corpsiem-agent-configurator
/usr/local/share/corpsiem-agent/corpsiem_agent_gui.py
%config(noreplace) %attr(0600, root, root) /etc/corpsiem-agent/config.json
/usr/lib/systemd/system/corpsiem-agent.service
%dir %attr(0700, root, root) /var/lib/corpsiem-agent

%post
systemctl daemon-reload >/dev/null 2>&1 || true
systemctl enable corpsiem-agent.service >/dev/null 2>&1 || true

%preun
if [ $1 -eq 0 ]; then
  systemctl stop corpsiem-agent.service >/dev/null 2>&1 || true
  systemctl disable corpsiem-agent.service >/dev/null 2>&1 || true
fi
