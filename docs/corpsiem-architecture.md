# CorpSIEM v0.2 — Plataforma SIEM & XDR Híbrida (Rust Tantivy + .NET 10)

## Matriz de Paridade e Evolução vs. Wazuh

| Capacidade | Wazuh Tradicional | CorpSIEM v0.2 (Rust + .NET 10) | Status |
| :--- | :--- | :--- | :---: |
| **Motor de Indexação e Busca** | OpenSearch (Java/JVM, ~2.5 a 4 GB RAM) | **Tantivy em Rust (`mmap`)** (~16–30 MB RAM, `< 1 ms` de busca) | **Superior** |
| **Regras de Detecção de Logs** | XML proprietário (`frequency` limitada) | **YAML estilo Sigma em streaming** + janelas deslizantes + `distinct` | **Superior** |
| **Correlação Multi-Estágio (Kill-Chain)** | Alertas isolados (exige SIEM externo) | **Correlacionador nativo de Kill-Chain** agrupando táticas MITRE ATT&CK por ator/host com score de risco `0–100` | **Superior** |
| **Gestão de Agentes & Heartbeat** | `wazuh-agent` + Manager TCP 1514 | `/api/v1/agents` (CPU, RAM, Disco, SO, Papel no AD, status online/stale/offline) | **Implementado** |
| **FIM — Integridade de Arquivos & Registro** | `syscheck` | `/api/v1/fim` (baseline SHA-256 persistente + diff `added`/`modified`/`deleted` em `wwwroot`, `hosts` e `Run`/`RunOnce`) | **Implementado** |
| **SCA — Hardening / CIS Benchmark** | `sca` | `/api/v1/sca` (10 controles CIS Windows Server/AD somente leitura + Compliance Score `0–100%` + comando de remediação) | **Implementado** |
| **Inventário & Detecção de CVEs** | `syscollector` + Vulnerability Detector | `/api/v1/inventory` & `/api/v1/vulnerabilities` (comparador semver em Rust contra `engine/rules/cve-catalog.yml` 100% offline, com CVSS e flag CISA KEV) | **Implementado** |
| **Active Response** | `active-response` | `/api/v1/active-response` com **guardrail de infraestrutura** (impede auto-bloqueio de `DC01`/`APP01`/loopback) e aprovação explícita do operador | **Implementado** |

---

## Endpoints REST do Motor Rust (`engine/src/api.rs`)

- **Core SIEM:**
  - `GET /health` — Saúde, contadores, agentes online e vulnerabilidades abertas
  - `POST /api/v1/ingest` — Ingestão multi-formato (`pfirewall`, `winevent`, `app_audit`, `wazuh`, `json`)
  - `GET /api/v1/search` — Busca full-text Lucene/Tantivy + filtros
  - `GET /api/v1/alerts` — Fila de alertas gerados pelas 18 regras YAML
  - `GET /api/v1/stats` — 9 agregações simultâneas + histograma temporal
  - `GET /api/v1/rules` & `POST /api/v1/rules/reload` — Catálogo e hot-reload de regras YAML + catálogo CVE
- **XDR:**
  - `GET /api/v1/agents` & `POST /api/v1/agents/heartbeat`
  - `GET /api/v1/fim` & `POST /api/v1/fim`
  - `GET /api/v1/sca` & `POST /api/v1/sca`
  - `GET /api/v1/inventory` & `POST /api/v1/inventory` & `GET /api/v1/vulnerabilities`
  - `GET /api/v1/incidents` — Incidentes correlacionados em múltiplas táticas MITRE ATT&CK
  - `GET /api/v1/active-response`, `POST /api/v1/active-response`, `POST /api/v1/active-response/{id}/decision`, `GET /api/v1/active-response/poll/{host}`, `POST /api/v1/active-response/{id}/complete`

---

## Como Executar o Agente XDR nas VMs Windows (`DC01`, `APP01`, `CORP1`)

```powershell
# Coleta completa (Heartbeat + Logs + FIM SHA-256 + 10 controles CIS SCA + Inventario CVE):
powershell -ExecutionPolicy Bypass -File .\scripts\Start-CorpSiemShipper.ps1 -EngineUrl "http://192.168.10.1:9201"

# Opcional: habilitar execucao de bloqueios de IP aprovados no console Active Response:
powershell -ExecutionPolicy Bypass -File .\scripts\Start-CorpSiemShipper.ps1 -EngineUrl "http://192.168.10.1:9201" -EnableActiveResponse
```
