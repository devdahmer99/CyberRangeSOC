# CorpSIEM — Arquitetura Híbrida (Rust Tantivy Engine + .NET 10 Console)

## Motivação

O **Wazuh Indexer** tradicional utiliza **OpenSearch (JVM)**, que consome tipicamente **2 a 4 GB de RAM** apenas para subir vazio — inviável ou pesado em laboratórios locais com múltiplas VMs Windows Server.

O **CorpSIEM** resolve isso dividindo responsabilidades:
1. **`corpsiem-engine` (`engine/`, Rust):** motor nativo ultraleve (`tokio` + `axum` + `tantivy`) responsável por **ingestão em alta velocidade, normalização ECS-lite, motor de detecção em streaming (regras YAML estilo Sigma com janelas deslizantes) e indexação invertida/colunar em disco via `mmap`**. Consome dezenas de MB de RAM em vez de gigabytes.
2. **`CorpSOC.Web` (`src/CorpSOC.Web/`, ASP.NET Core 10):** console web interativo 100% offline (sem CDNs), BFF tipado (`SiemEngineClient`) e integração nativa com as demais aplicações `.NET` do Cyber Range via `HttpSiemAuditSink` / `CompositeAuditSink`.
3. **`Start-CorpSiemShipper.ps1` (`scripts/`, PowerShell 5.1 nativo):** coletor leve com checkpoints para os hosts Windows (`DC01`, `APP01`, `CORP1`), sem exigir instalação de agentes pesados.

```mermaid
flowchart LR
    subgraph win["Hosts Windows (DC01 / APP01 / CORP1)"]
        ev["Security / Sysmon / PowerShell Logs"]
        fw["pfirewall.log"]
        apps["Apps .NET 10 (CorpERP, CorpRH...)"]
        ship["Start-CorpSiemShipper.ps1"]
        ev --> ship
        fw --> ship
        apps -->|"HttpSiemAuditSink ou JSONL"| ship
    end

    subgraph siem["CorpSIEM (Host Linux / Kali ou APP01)"]
        rust["corpsiem-engine (Rust: Axum + Tantivy + Sigma YAML) :9201"]
        dotnet["CorpSOC.Web (.NET 10 Console) :5080"]
        wazuh["wazuh-manager opcional (/var/ossec/logs/alerts/alerts.json)"]
        wazuh -.->|"Tailer com checkpoint"| rust
        dotnet <-->|"REST JSON"| rust
    end

    ship -->|"POST /api/v1/ingest"| rust
```

---

## Fontes Suportadas Nativamente (`engine/src/parsers.rs`)

| Fonte (`source`) | Formato | Exemplos de Eventos Normalizados |
| :--- | :--- | :--- |
| `pfirewall` | W3C (`pfirewall.log`) | `ALLOW` / `DROP`, protocolo, IPs, portas, flags TCP e fuso ajustado |
| `winevent` | NDJSON do Shipper | Security (`4624`, `4625`, `4688`, `4720`, `4728/4732/4756`, `4740`, `4768`, `4769` c/ cifra RC4 `0x17`, `5136`, `5152`), PowerShell (`4104`), Sysmon (`1`, `3`, `10` LSASS, `22` DNS) |
| `app_audit` | `CorpSec.Shared.AuditEvent` | Logins, falhas de autenticação, negações RBAC/IDOR (`authz.denied`), alterações críticas |
| `wazuh` | `alerts.json` | Compatibilidade direta caso você rode apenas o `wazuh-manager` (C/C++) sem o OpenSearch |
| `json` / `auto` | Autodetecção | Detecta automaticamente qualquer formato acima |

---

## Motor de Regras YAML (`engine/rules/*.yml`)

As regras são avaliadas **em streaming no momento da ingestão**, antes mesmo do flush em disco, gerando documentos `kind: "alert"` indexados no próprio Tantivy:

- `engine/rules/network.yml`:
  - `CSIEM-NET-001` — Varredura de portas (`T1046`, portas distintas por `src_ip` em 60s)
  - `CSIEM-NET-002` — Tentativas bloqueadas em serviços administrativos (`T1021`: RDP, SMB, WinRM, SQL, SSH)
  - `CSIEM-NET-003` — Varredura horizontal de hosts (`T1018`)
- `engine/rules/identity.yml`:
  - `CSIEM-AUTH-001` — Força bruta em conta (`T1110.001`)
  - `CSIEM-AUTH-002` — Password Spraying (`T1110.003`, múltiplos usuários distintos por `src_ip`)
  - `CSIEM-AUTH-003` — Bloqueio de conta no AD (`4740`, `T1110`)
  - `CSIEM-AUTH-004` — Possível Kerberoasting RC4 (`4769` com `0x17`, `T1558.003`)
  - `CSIEM-IAM-001` — Alteração em grupos de segurança (`4728/4732/4756`, `T1098`)
  - `CSIEM-IAM-002` — Criação de conta de usuário (`4720`, `T1136.002`)
- `engine/rules/endpoint-web.yml`:
  - `CSIEM-EXEC-001` — PowerShell ofuscado / download cradle (`4104/4688/Sysmon 1`, `T1059.001`)
  - `CSIEM-EXEC-002` — Acesso ao `lsass.exe` (`Sysmon 10`, `T1003.001`)
  - `CSIEM-WEB-001` — Rajada de `authz.denied` em aplicações `.NET` (IDOR/enumeração, `T1190`)
  - `CSIEM-WEB-002` — Força bruta de login em aplicação web (`T1110`)
  - `CSIEM-WAZUH-001` — Promoção automática de alertas Wazuh nível ≥ 10

Para recarregar regras sem reiniciar o motor:
```bash
curl -X POST http://127.0.0.1:9201/api/v1/rules/reload
```

---

## Como Executar

### 1. Subir o Motor Rust (`corpsiem-engine`)
Pode rodar direto no seu **Kali/Linux físico** escutando em `192.168.10.1:9201` (economizando 100% da RAM das VMs!):
```bash
cd engine
CORPSIEM_BIND="0.0.0.0:9201" cargo run --release
```

### 2. Subir o Console Web `.NET 10` (`CorpSOC.Web`)
```bash
CorpSOC__Engine__BaseUrl="http://127.0.0.1:9201" \
  dotnet run --project src/CorpSOC.Web -c Release --urls "http://127.0.0.1:5080"
```
Abra `http://127.0.0.1:5080` no navegador.

### 3. Apontar os Hosts Windows (`DC01`, `APP01`, `CORP1`) para o Motor
Em cada VM Windows (PowerShell como Administrador):
```powershell
# Execucao continua na sessao:
powershell -ExecutionPolicy Bypass -File .\scripts\Start-CorpSiemShipper.ps1 -EngineUrl "http://192.168.10.1:9201"

# Ou instalar como Scheduled Task rodando como SYSTEM no boot:
powershell -ExecutionPolicy Bypass -File .\scripts\Start-CorpSiemShipper.ps1 -EngineUrl "http://192.168.10.1:9201" -InstallScheduledTask
```
