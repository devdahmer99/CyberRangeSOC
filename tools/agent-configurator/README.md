# CorpSIEM Agent Configurator (Windows & Linux)

Aplicativo desktop multiplataforma para configurar o **CorpSIEM Agent** em ambientes corporativos (IP/URL do servidor, API Key, papel do host, quarentena remota, logs monitorados e FIM SHA-256).

## Executar no Linux
```bash
python3 tools/agent-configurator/corpsiem_agent_gui.py
```

## Executar no Windows
```powershell
python tools\agent-configurator\corpsiem_agent_gui.py
```

## Empacotar como executável único (sem exigir Python nas estações)
```bash
pip install pyinstaller
pyinstaller --onefile --windowed --name CorpSIEM-Agent-Configurator tools/agent-configurator/corpsiem_agent_gui.py
```
- **Windows:** gera `dist\CorpSIEM-Agent-Configurator.exe`
- **Linux:** gera `dist/CorpSIEM-Agent-Configurator`

## Caminhos padrão do `config.json`
- **Windows:** `C:\ProgramData\CorpSIEM\Agent\config.json` (ACL restrita a `SYSTEM` e `Administrators`)
- **Linux (root / systemd):** `/etc/corpsiem-agent/config.json` (`chmod 600`)
- **Linux (usuário comum):** `~/.config/corpsiem-agent/config.json` (`chmod 600`)

## Testar conexão via CLI
```bash
corpsiem-agent --config /etc/corpsiem-agent/config.json --test-connection
```
