# CorpSec Cyber Range

Laboratório corporativo **isolado e offline** para treinar Red Team, Blue Team, Pentest, SOC e Detection Engineering sobre um Active Directory Windows **já existente**.

> ⚠️ **Somente para treinamento.** As variantes *Training* das aplicações contêm vulnerabilidades intencionais. Rode-as apenas na rede host-only do laboratório, nunca com adaptador NAT/Bridge e nunca expostas à internet. Todos os dados são fictícios.

## Status por fase

| Fase | Status | Entregáveis |
|---|---|---|
| 0 — Diagnóstico | 🟡 Script pronto; **aguardando execução no DC01/CORP1** | `scripts/Diagnose-CorpSecCyberRange.ps1`, `docs/initial-inventory.md`, `docs/current-state.md`, `docs/change-impact.md` |
| 1 — Arquitetura | 🟡 Proposta; **aguardando decisão de hospedagem** | `docs/architecture.md` |
| 2 — Preparação | 🟢 Solução .NET 10 criada e compilando; núcleo compartilhado testado | `CorpSec.slnx`, `src/`, `tests/` |
| 3 — Aplicações | ⏳ | CorpERP, CorpRH, CorpCRM, CorpHelpdesk |
| 4 — Deploy | ⏸️ Bloqueado (host não aprovado) | — |
| 5 — Integração AD | ⏸️ Bloqueado (inventário de grupos + matriz de acesso) | — |
| 6 — SOC | ⏳ | CorpSOC, Wazuh |
| 7 — Cenários | ⏳ | `scenarios/`, `detections/` |
| 8 — Testes | 🟡 Testes unitários do núcleo | — |
| 9 — Documentação final | ⏳ | — |

## Arquitetura (proposta)

DC01 (existente) mantém apenas identidade/DNS/arquivos. Um novo **APP01** (membro do domínio) hospeda IIS + SQL Express + apps; um **SOC01** Linux opcional roda Wazuh. Detalhes e alternativas em [docs/architecture.md](docs/architecture.md).

## Pré-requisitos

- Host com VirtualBox e rede host-only (`vboxnet0`) com o **DHCP do VirtualBox desabilitado**.
- DC01 e estação de domínio funcionando.
- Para build: .NET SDK 10.
- Para o deploy (offline, via ISO): Hosting Bundle ASP.NET Core 10, SQL Server Express, Sysmon, agente Wazuh.

## Primeiro passo (operador)

```powershell
# No DC01 e depois na estação, PowerShell como Administrador:
powershell -ExecutionPolicy Bypass -File .\scripts\Diagnose-CorpSecCyberRange.ps1
```

Devolva a pasta/zip gerado em `C:\CorpSec\diag\`. Não contém senhas, hashes nem tokens.

## Build e testes

```bash
dotnet build CorpSec.slnx -c Release
dotnet test  CorpSec.slnx -c Release
```

## Segurança do próprio projeto

- Variante *Training* é **desligada por padrão** e, mesmo ligada, recusa (403) requisições de fora de `192.168.10.0/24`/loopback (`CorpSec.Shared.Training`).
- Cada app grava auditoria estruturada JSONL para o SOC (`CorpSec.Shared.Auditing`).
- Nenhuma credencial é versionada; contas de serviço serão gMSAs sem privilégio de domínio.

## Limitações atuais

- Nenhum dado do ambiente real foi verificado ainda (ver inventário).
- O script de diagnóstico passou na análise sintática em PowerShell 7, mas **não pôde ser executado** neste ambiente de build (Linux, sem acesso às VMs).
