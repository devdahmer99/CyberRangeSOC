# CorpSec Cyber Range & CorpSIEM

Laboratório corporativo **isolado e offline** para treinar Red Team, Blue Team, Pentest, SOC e Detection Engineering sobre um Active Directory Windows **já existente**, acompanhado do **CorpSIEM** — um SIEM híbrido ultraleve com motor de indexação/detecção em **Rust (`Tantivy` + `Axum`)** e console web em **ASP.NET Core 10**.

> ⚠️ **Somente para treinamento.** As variantes *Training* das aplicações contêm vulnerabilidades intencionais. Rode-as apenas na rede host-only do laboratório (`vboxnet0`), nunca com adaptador NAT/Bridge e nunca expostas à internet. Todos os dados são fictícios.

---

## Destaques Implementados

- **CorpSIEM Engine (`engine/`, Rust):** substitui o pesado OpenSearch/JVM (~2–4 GB de RAM) por um binário nativo em Rust usando **Tantivy** (`mmap`), consumindo apenas dezenas de MB de RAM com busca full-text em milissegundos, agregações temporais e **14 regras YAML estilo Sigma** avaliadas em streaming (mapeadas ao **MITRE ATT&CK**).
- **CorpSOC Console (`src/CorpSOC.Web/`, .NET 10):** interface web escura 100% offline com busca Lucene/Tantivy, fila de alertas com resposta recomendada, ranking MITRE ATT&CK, catálogo de regras YAML, inspetor de eventos JSON e modo de leitura local direta do `pfirewall.log`.
- **Shipper Windows (`scripts/Start-CorpSiemShipper.ps1`):** agente leve em PowerShell 5.1 nativo com checkpoints para enviar `Security`, `PowerShell/Operational`, `Sysmon/Operational`, `pfirewall.log` e trilhas JSONL das aplicações `.NET` a partir do `DC01`, `APP01` e `CORP1`.
- **Automação de Infra & Hardening (`scripts/`):**
  - `Diagnose-CorpSecCyberRange.ps1` — inventário somente leitura (Fase 0).
  - `Prepare-APP01.ps1` — preparação e ingresso seguro do `APP01` no domínio.
  - `Set-CorpSecFirewall.ps1` — hardening realista do Windows Defender Firewall no `APP01` com backup, logging (`pfirewall.log` + evento `5152`) e rollback.

---

## Quickstart — Rodando o CorpSIEM no seu Linux (`operations`)

Como o seu host Linux já está na rede `vboxnet0` (`192.168.10.1`), você pode rodar o SIEM **direto no host** sem gastar memória de mais uma VM:

```bash
# Terminal 1 — Motor Rust (Tantivy Indexer + Streaming Detections na porta 9201)
cd engine
CORPSIEM_BIND="0.0.0.0:9201" cargo run --release

# Terminal 2 — Console Web .NET 10 (porta 5080)
CorpSOC__Engine__BaseUrl="http://127.0.0.1:9201" \
  dotnet run --project src/CorpSOC.Web -c Release --urls "http://127.0.0.1:5080"
```

Abra **`http://127.0.0.1:5080`** no navegador:
- Clique em **`+ Injetar Demo`** no topo caso queira validar imediatamente buscas Tantivy e alertas multi-estágio (`[SIMULADO]`), **ou**
- Rode o shipper nas VMs Windows (`DC01`, `APP01`, `CORP1`) para receber telemetria real:
  ```powershell
  powershell -ExecutionPolicy Bypass -File .\scripts\Start-CorpSiemShipper.ps1 -EngineUrl "http://192.168.10.1:9201"
  ```

Mais detalhes técnicos em [docs/corpsiem-architecture.md](docs/corpsiem-architecture.md) e [docs/architecture.md](docs/architecture.md).

---

## Build e Testes Automatizados

```bash
# Testes .NET 10 (Core, Firewall Parser, SIEM HTTP Sink & Client)
dotnet test CorpSec.slnx -c Release

# Testes Rust (Parsers, Tantivy Store, Aggregations, Retention & Sigma YAML Detector)
cd engine && cargo test --release
```
