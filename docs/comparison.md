# Comparativo — CorpSIEM v1.2 vs Wazuh vs Elastic Security vs Microsoft Sentinel

| Recurso | CorpSIEM v1.2 (Rust + .NET 10) | Wazuh | Elastic Security | Microsoft Sentinel |
| :--- | :--- | :--- | :--- | :--- |
| **Consumo de RAM (Indexer)** | **~16–30 MB (Tantivy Rust)** | 2.5–4 GB (OpenSearch JVM) | 4–16+ GB (Elasticsearch JVM) | SaaS (Nuvem) |
| **Binário Motor / Agente** | **~9.2 MB / ~1.7 MB** | Centenas de MB | GBs | SaaS |
| **Subida em 1 comando** | **Sim (`dotnet run` sobe Rust + sync de regras)** | Múltiplos serviços/VMs | Stack ELK separada | SaaS |
| **Host Isolation (Quarentena)** | **Nativa (`iptables`/`netsh`) + guardrail `DC01` + TTL dead-man** | Não nativa (script manual) | Elastic Defend | Defender Isolate Device |
| **Live Forensics Remota** | **Allowlist (processos, conexões, persistência, hash, cofre quarentena, `kill_process`) + vínculo em 1 clique ao Case** | Não nativa | Live Query | Live Response |
| **Comandos Assinados (HMAC-SHA256)** | **Sim (`CORPSIEM_COMMAND_SECRET` Engine ↔ Agent)** | Chave compartilhada legada | TLS/mTLS | Cloud IAM |
| **Instalador & Config Desktop** | **`.deb` (Linux) + `.msi` WiX v4 Authenticode (Windows) + App Desktop GUI** | MSI/DEB sem GUI de config | Fleet / CLI | Cloud |
| **TLS/HTTPS Nativo** | **Sim (`rustls` sem OpenSSL)** | Sim | Sim | Sim |
| **Busca Full-Text + Facets** | **Tantivy Lucene `< 1 ms` + autocomplete + Quick-Hunt** | OpenSearch | Elasticsearch (KQL) | KQL (Log Analytics) |
| **Tempo Real no Dashboard** | **SSE (`/api/v1/stream`)** | Polling | Polling / Stream | Polling |
| **Regras de Detecção** | **56 ativas (YAML Sigma + Importador Sigma + Sync automático Wazuh XML com loading visual)** | 3.000+ XML proprietário | 1.000+ Toml/KQL | Analytics Rules KQL |
| **Threat Intel (IOCs)** | **Offline (`iocs.yml`: IP, domínio, SHA-256)** | CDB Lists | Threat Intel Module | Threat Intelligence |
| **Correlação Kill-Chain** | **Nativa (Risk Score 0–100 + táticas MITRE)** | Limitada | Engine externo/ML | Fusion |
| **FIM (SHA-256)** | **Sim (arquivos + registro Windows)** | Sim | Elastic Defend | via Defender |
| **SCA (Hardening CIS)** | **Sim (Windows + Linux)** | Sim (amplo) | Via Elastic | via Defender |
| **Scanner CVE Offline** | **Sim (inventário automático `dpkg`/Registry + SemVer + CISA KEV)** | Sim (NVD/OSV) | Parcial | via Defender |
| **Active Response & SOAR** | **Playbooks YAML + TTL automático + Supressões** | Active Response | Actions / Webhook | Logic Apps |
| **Case Management & SLA** | **Embutido (SQLite, timeline, notas, SLA, evidência forense)** | Plugin externo / TheHive | Embutido | Embutido (Incidents) |
| **Auth / RBAC / MFA / Audit** | **Cookie + PBKDF2 + 5 roles + Lockout + TOTP RFC 6238** | OpenSearch Security | Elastic Security | Entra ID |

## Próximos passos para escala Enterprise (v2.0)
1. **Bind LDAP/Kerberos real contra o AD** (hoje a tela *Configurações* salva domínio e grupos, mas a autenticação valida no SQLite local).
2. **Coleta nativa de Windows Event Log (`EvtSubscribe`) dentro do `corpsiem-agent.exe`** (substituindo o shipper PowerShell).
3. **mTLS por endpoint** (certificado único por agente + rotação automática).
4. **Clustering multi-nó do Tantivy**, retenção quente/fria automática e conectores Cloud/SaaS (Entra ID, M365, AWS CloudTrail).
