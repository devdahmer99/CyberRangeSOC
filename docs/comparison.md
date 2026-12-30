# Comparativo — CorpSIEM v0.7 vs Wazuh vs Elastic Security vs Microsoft Sentinel

| Recurso | CorpSIEM v0.7 (Rust + .NET 10) | Wazuh | Elastic Security | Microsoft Sentinel |
| :--- | :--- | :--- | :--- | :--- |
| **Consumo de RAM (Indexer)** | **~16–30 MB (Tantivy Rust)** | 2.5–4 GB (OpenSearch JVM) | 4–16+ GB (Elasticsearch JVM) | SaaS (Nuvem) |
| **Binário Motor / Agente** | **~9.2 MB / ~1.5 MB** | Centenas de MB | GBs | SaaS |
| **Subida em 1 comando** | **Sim (`dotnet run` sobe Rust junto)** | Múltiplos serviços/VMs | Stack ELK separada | SaaS |
| **TLS/HTTPS Nativo** | **Sim (`rustls` sem OpenSSL)** | Sim | Sim | Sim |
| **Busca Full-Text + Facets** | **Tantivy Lucene `< 1 ms` + autocomplete + Quick-Hunt** | OpenSearch | Elasticsearch (KQL) | KQL (Log Analytics) |
| **Tempo Real no Dashboard** | **SSE (`/api/v1/stream`)** | Polling | Polling / Stream | Polling |
| **Regras de Detecção** | **25 YAML estilo Sigma + Importador Sigma + Rule Tester ao vivo** | 3.000+ XML proprietário | 1.000+ Toml/KQL | Analytics Rules KQL |
| **Threat Intel (IOCs)** | **Offline (`iocs.yml`: IP, domínio, SHA-256)** | CDB Lists | Threat Intel Module | Threat Intelligence |
| **Parsers Nativos** | `pfirewall`, Windows Event/Sysmon/PS, **IIS W3C**, **Nginx/Apache**, **Syslog UDP/TCP**, Wazuh, `.NET audit` | Muitos | Muitos (Integrations) | Muitos (Connectors) |
| **Correlação Kill-Chain** | **Nativa (Risk Score 0–100 + táticas MITRE)** | Limitada | Engine externo/ML | Fusion |
| **Heatmap MITRE ATT&CK** | **Nativo (`covered`/`warm`/`hot`)** | Dashboard plugin | Nativo | Nativo |
| **FIM (SHA-256)** | **Sim (arquivos + registro Windows)** | Sim | Elastic Defend | via Defender |
| **SCA (Hardening CIS)** | **Sim (Windows 10 checks + Linux SSH/perms)** | Sim (amplo) | Via Elastic | via Defender |
| **Scanner CVE Offline** | **Sim (SemVer + feed CISA KEV offline)** | Sim (NVD/OSV) | Parcial | via Defender |
| **Active Response & SOAR** | **Playbooks YAML + guardrail DC01/APP01** | Active Response | Actions / Webhook | Logic Apps |
| **Case Management & SLA** | **Embutido (SQLite, notas, timeline, SLA)** | Plugin externo / TheHive | Embutido | Embutido (Incidents) |
| **Auth / RBAC / MFA / Audit** | **Cookie + PBKDF2 + 5 roles + Lockout + TOTP RFC 6238** | OpenSearch Security | Elastic Security | Entra ID |
| **Empacotamento** | **Docker Compose + `systemd` + Backup `.tar.gz`** | Sim | Sim | SaaS |

## O que ainda separa o CorpSIEM de soluções Enterprise em larga escala
1. **Bind LDAP/Kerberos real contra o AD** (hoje a tela *Configurações* salva domínio e grupos, mas a autenticação valida no SQLite local).
2. **Leitura nativa de Windows Event Log (`EvtSubscribe`) dentro do binário Rust `corpsiem-agent.exe`** (hoje no Windows essa coleta é feita pelo script `Start-CorpSiemShipper.ps1`).
3. **Volume de regras & base CVE histórica** (temos importador Sigma e exportador CISA KEV, mas não trazemos 3.000+ regras nem base MSRC completa embutida).
4. **Clustering / Alta Disponibilidade multi-nó** e **conectores Cloud/SaaS** (AWS CloudTrail, Entra ID, Microsoft 365).
