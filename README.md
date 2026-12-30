# CorpSIEM v4.3 Enterprise & CorpSec Cyber Range

SIEM / XDR moderno em **Rust (Tantivy + Axum/Rustls) + .NET 10 (ASP.NET Core)** projetado para **superar a pegada pesada de soluções JVM (Wazuh/OpenSearch)** mantendo resposta a incidentes, forense remota, **UEBA v2 persistente**, compliance e escala corporativa.

## Números reais (benchmark medido)
| Métrica | Resultado |
| :--- | :--- |
| **Regras de detecção ativas** | **3.084** (`0` duplicadas — Sigma HQ + Wazuh v4.9.0 + packs nativos) |
| **Catálogo CVE offline** | **1.889+** (CISA KEV + FIRST EPSS + enriquecimento NVD 2.0 / OSV.dev) |
| **Throughput (20.000 eventos)** | **75.236 EPS** em **0,27 s** (`source+event_code` O(1)) |
| **Latência por lote (500 linhas)** | `p50 = 9,1 ms` \| `p95 = 123,0 ms` |
| **Memória RSS do motor** | **62 MB** (após 20.000 eventos indexados + 3.084 regras) |
| **Testes automatizados** | `engine`: **30/30** \| `agent`: **7/7** \| `.NET 10`: **23/23** |

## Principais capacidades
- **Motor Rust ultraleve (`engine/`)**: indexação full-text Tantivy (`< 1 ms`), SSE tempo real, **UEBA v2 persistente** (`ueba-baselines.json`, `UEBA-NEW-HOST` / `UEBA-SENSITIVE-HOST` / `UEBA-NEW-IP` / `UEBA-UNUSUAL-HOUR`, MITRE `T1078`), **CVE hot-reload** (`/api/v1/cves/reload`), **snapshot `/api/v1/diagnostics`**, Syslog UDP/TCP, **worker NATS**, **Cold Storage S3/MinIO (AWS SigV4 puro)**, **Prometheus `/metrics`**, **TLS/rustls**, **IOCs + STIX/TAXII 2.1**, correlação Kill-Chain (Risk Score 0–100) e playbooks SOAR YAML.
- **Host Isolation & Live Forensics (`agent/` + `CorpSOC.Web`)**: quarentena de host (`iptables`/`netsh`) com **guardrail `DC01`** e **dead-man switch ativo**, coleta allowlistada (`collect_processes`, `collect_connections`, `collect_persistence`, `hash_file`, cofre `quarantine_file`, `kill_process`), vínculo **1 clique → Case**, assinatura **HMAC-SHA256**, **Enrollment Token**, **Canary Rollout (`5% → 25% → 100%`)**, coleta nativa Windows com **checkpoint `EventRecordID` XPath** e inventário automático de pacotes para CVE offline.
- **Console Web Corporativo (`src/CorpSOC.Web/`)**: interface modernizada em **todas as telas** (Login split showcase, Dashboard XDR + **aba UEBA**, **modal de Diagnóstico**, **Hot-Reload e filtro de CVEs**, barras de CPU/RAM nos Agentes, filtro instantâneo nas 3.084 regras, Cases com timeline vertical e SLA, Relatórios com medidor visual de **Compliance** para `LGPD` / `ISO 27001` / `PCI-DSS 4.0` / `NIST CSF` / `HIPAA` / `GDPR` + CSV, Auditoria SHA-256, Configurações com botões **Copiar**, Usuários com avatares/MFA e Perfil), **SQLite** ou **PostgreSQL 16** (`TenantId`), **LDAP/LDAPS real**, **OIDC SSO**, **SAML 2.0 SP**, **TOTP MFA**, **PagerDuty / Slack / Teams / Jira-GLPI**, polling contínuo Cloud e sincronização automática de regras Wazuh.
- **Enriquecimento CVE em lote**:
  ```bash
  python3 scripts/sync-nvd-kev.py --limit 2000 --with-epss --out-yaml engine/rules/cve-kev-live.yml
  python3 scripts/sync-nvd-kev.py --skip-kev --with-nvd --nvd-keyword openssl --with-osv --out-yaml engine/rules/cve-osv-live.yml
  ```
- **App Desktop Configurator & Instaladores**: [corpsiem_agent_gui.py](tools/agent-configurator/corpsiem_agent_gui.py) (Windows & Linux), **`.deb`**, **`.rpm` spec**, **`.pkg` macOS (CI)** e **`.msi` WiX v4** com suporte a `.pfx`, **Azure Key Vault / Cloud HSM** e `-SelfSignedLab`.

## Subida rápida (1 comando)
```bash
dotnet run --project src/CorpSOC.Web
```
## Stack Enterprise (Docker Compose)
```bash
docker compose -f deploy/docker-compose.enterprise.yml up -d --build
```
Inclui `postgres:16-alpine`, `corpsiem-engine`, `corpsiem-web`, `prometheus`, `nats` (JetStream) e `minio` (S3 cold storage).

## Documentação
- **[Site Completo de Documentação (offline-ready / GitHub Pages)](docs-site/index.html)**
- [Comparativo CorpSIEM vs Wazuh vs Elastic vs Sentinel](docs/comparison.md)
- [Guia Enterprise (LDAP, Cloud, Dead-Man Switch, mTLS)](docs/enterprise-v2.md)
- [Plano Fase 1 — Host Isolation & Live Forensics](docs/phase1-isolation-forensics-plan.md)
- [Empacotamento `.deb` / `.msi` / `.rpm` / `.pkg`](packaging/README.md)
- [SBOM (`docs/sbom.json`, 298 componentes)](docs/sbom.json)

> **Uso educacional/defensivo:** aplicações *Training* do Cyber Range permanecem isoladas na rede host-only (`vboxnet0`), preservando `DC01`, GPOs e compartilhamentos existentes.
