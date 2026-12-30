# Comparativo — CorpSIEM v4.3 vs Wazuh vs Elastic Security vs Microsoft Sentinel

| Recurso | CorpSIEM v4.3 (Rust + .NET 10) | Wazuh | Elastic Security | Microsoft Sentinel |
| :--- | :--- | :--- | :--- | :--- |
| **Consumo de RAM (Indexer/Motor)** | **~16–62 MB RSS (com 3.084 regras + 1.889+ CVEs + 20k eventos)** | 2.5–4 GB+ (OpenSearch JVM) | 4–16+ GB (Elasticsearch JVM) | SaaS (Nuvem) |
| **Throughput Real (Benchmark)** | **75.236 EPS** (`p50 = 9,1 ms` / lote 500, `source+event_code` O(1)) | Mais latência / GC pauses | Cluster pesado | SaaS |
| **Regras de Detecção Ativas** | **3.084 regras** (2.468 Sigma HQ + 577 Wazuh v4.9.0 + 39 nativas, 0 duplicadas) | 3.000+ XML proprietário | 1.000+ TOML/KQL | Analytics Rules KQL |
| **UEBA v2 (Comportamental)** | **Nativo em Rust + persistência em disco (`NEW-HOST` / `SENSITIVE-HOST` / `NEW-IP` / `UNUSUAL-HOUR`)** | Não nativo | Pago / ML JVM | UEBA nativo |
| **Subida / DX** | **1 comando** (`dotnet run` ou Compose Enterprise) | Múltiplos daemons/VMs | Stack ELK separada | SaaS |
| **Host Isolation (Quarentena)** | **Nativa (`iptables`/`netsh`) + guardrail `DC01` + dead-man switch ativo** | Não nativa (script manual) | Elastic Defend | Defender Isolate Device |
| **Live Forensics Remota** | **Allowlist + cofre `quarantine_file` + `kill_process` + 1 clique → Case** | Não nativa | Live Query | Live Response |
| **Segurança de Comandos** | **HMAC-SHA256** + Enrollment Token + Canary Rollout (`5% → 25% → 100%`) | Chave legada agentd | TLS/mTLS | Cloud IAM |
| **Fila & Storage Frio (HA)** | **Worker NATS** + **S3/MinIO (AWS SigV4)** + **PostgreSQL 16** + `TenantId` | OpenSearch cluster | Elasticsearch ILM | Log Analytics |
| **Instalador & Config Desktop** | **`.deb`**, **`.rpm`**, **`.pkg` macOS (CI)**, **`.msi` WiX v4 (PFX / Azure Key Vault HSM)** + **App Desktop GUI** | Sem GUI de config | Fleet / CLI | Cloud |
| **Identidade / SSO** | **LDAP/LDAPS real** + **OIDC** + **SAML 2.0 SP** + **TOTP MFA** + 5 roles RBAC | OpenSearch Security | Elastic Security | Entra ID |
| **Case Management + SLA** | **Embutido** (SQLite/PostgreSQL, timeline, notas, evidência forense, CSV) | Plugin externo / TheHive | Embutido | Embutido (Incidents) |
| **Auditoria & Compliance** | **Hash-Chain SHA-256** + **LGPD / ISO 27001 / PCI-DSS 4.0 / NIST / HIPAA / GDPR** ao vivo + CSV + **SBOM** | Dashboards PCI/HIPAA/GDPR | Módulos pagos | Workbooks |
| **Observabilidade & Alertas** | **Prometheus `/metrics`** + `/api/v1/diagnostics` + **SSE** + Slack/Teams/PagerDuty/Jira-GLPI | Interno / plugins | Stack Monitoring | Azure Monitor |
| **Threat Intel & Cloud** | IOCs offline + **STIX/TAXII 2.1** + **AWS CloudTrail / Entra ID / Google Workspace** (push + polling) | CDB lists + módulos cloud | Integrations | Connectors |
| **Scanner CVE Offline** | **1.889+ CVEs** (CISA KEV + EPSS + NVD 2.0 + OSV.dev) + **hot-reload `cves/reload`** + inventário `dpkg`/Registry | NVD/OSV histórico embutido | Parcial | via Defender |
| **Site de Documentação** | **Completo, interativo e offline-ready (`docs-site/index.html`)** | Site externo | Site externo | Microsoft Learn |
