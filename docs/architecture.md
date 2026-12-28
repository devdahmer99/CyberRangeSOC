# Arquitetura — CorpSec Cyber Range

> **Status:** 📝 *Proposta (FASE 1). Aguardando decisão de hospedagem e resultado do diagnóstico.*

## Princípios

1. **DC01 continua sendo só infraestrutura de identidade** (AD DS, DNS, DHCP, arquivos). Nenhuma aplicação vulnerável roda nele.
2. **Isolamento por rede:** tudo fica em `vboxnet0` (host-only). APP01 **nunca** recebe adaptador NAT/Bridge enquanto houver apps vulneráveis publicados.
3. **Duas variantes de cada app:** `Secure` (padrão, corrigida) e `Training` (vulnerabilidades didáticas habilitadas por flag de build + config, com banner permanente). Assim se compara comportamento e detecção.
4. **Menor privilégio:** cada App Pool roda com uma gMSA dedicada; o SQL concede apenas `db_datareader`/`db_datawriter` no banco do próprio app.
5. **Telemetria real:** o CorpSOC lê dados reais (Wazuh API / Event Logs / logs do IIS). Dados de demonstração recebem o rótulo `SIMULADO`.

## Topologia proposta (Opção 1 — recomendada)

```mermaid
flowchart TB
    subgraph net["vboxnet0 - 192.168.10.0/24 - host-only, sem internet"]
        dc["DC01 (existente) - 192.168.10.10 - AD DS, DNS, DHCP, SMB"]
        ws["CORP1 (existente) - DHCP - estação de usuário"]
        app["APP01 (novo) - 192.168.10.20 - IIS + SQL Express - CorpERP, CorpRH, CorpCRM, CorpHelpdesk, CorpSOC"]
        soc["SOC01 (novo, opcional) - 192.168.10.30 - Wazuh manager/indexer/dashboard"]
        kali["Kali (existente?) - 192.168.10.50 - Red Team"]
    end
    ws -->|"Kerberos / LDAP / SMB"| dc
    app -->|"LDAP / Kerberos (gMSA)"| dc
    dc -.->|"agente Wazuh"| soc
    ws -.->|"agente Wazuh"| soc
    app -.->|"agente Wazuh"| soc
    app -->|"Wazuh API (somente leitura)"| soc
    kali -->|"exercícios em escopo"| app
    kali -->|"exercícios em escopo"| dc
```

### Requisitos estimados

| VM | vCPU | RAM | Disco | Observação |
|---|---|---|---|---|
| APP01 — Windows Server 2022 Eval (GUI ou Core) | 2 | 4 GB (6 GB recomendado) | 60 GB | Membro do domínio |
| SOC01 — Ubuntu Server 22.04/24.04 + Wazuh all-in-one | 2–4 | 8 GB (mín. 4 GB) | 50 GB | Opcional; sem ela o CorpSOC lê Event Logs via WinRM/WEF |

> Total adicional ≈ 12–14 GB de RAM no host. Se o host não comportar, ver opções 2 e 3.

## Opções de hospedagem

| Opção | Descrição | Prós | Contras |
|---|---|---|---|
| **1. APP01 dedicado** *(recomendado)* | Nova VM membro do domínio hospeda IIS + SQL + todos os apps | Isola risco do DC; realista (tier de aplicação separado); permite cenários de movimento lateral app → domínio | +4–6 GB de RAM |
| 2. Apps **seguros** no DC01 | Só variantes `Secure` no DC01, `Training` desabilitadas | Sem VM nova | IIS/SQL em DC é má prática; sem cenários web vulneráveis |
| 3. Build e teste fora do lab | Apps rodam em Docker/Kestrel em outra máquina; deploy posterior | Desenvolvimento rápido | Sem integração AD real até o deploy |

## Componentes

| Componente | Tecnologia | Existente/Novo |
|---|---|---|
| Identidade | AD DS `corp.local` (a confirmar) | Existente |
| DNS | AD-integrated DNS no DC01 | Existente (+ registros novos com aprovação) |
| Apps | ASP.NET Core 10 Razor Pages + EF Core 10 + SQL Server Express | Novo |
| Autenticação | Windows Authentication (Negotiate/Kerberos) no IIS; JWT apenas na API do CorpCRM | Novo |
| Autorização | Policies por papel, papéis mapeados de grupos AD novos `APP-*` que aninham grupos departamentais existentes | Novo (com aprovação) |
| Telemetria | Security log, Sysmon, PowerShell/Operational, logs W3C do IIS, logs de auditoria dos apps (JSON) | Parcialmente existente |
| SIEM | Wazuh 4.x | Novo (opcional) |

## Estrutura do repositório

```
CorpSecCyberRange/
├── README.md
├── docs/                       # documentação (ver README)
├── scripts/                    # Diagnose / Deploy / Validate / Backup / Rollback
├── src/
│   ├── CorpSec.Shared/         # auditoria, modo Training, RBAC, UI comum
│   ├── CorpERP.Web/
│   ├── CorpRH.Web/
│   ├── CorpCRM.Web/
│   ├── CorpHelpdesk.Web/
│   └── CorpSOC.Web/
├── tests/
│   └── CorpSec.Tests/
├── detections/                 # regras Wazuh / Sigma
└── scenarios/                  # cenários Red/Blue com escopo, evidências e rollback
```
