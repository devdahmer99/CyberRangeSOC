# Análise de Impacto de Mudanças

Cada mudança proposta é classificada antes da execução. **Nada com aprovação "Necessária" é executado sem confirmação explícita do operador.**

| ID | Mudança | Host | Afeta existente? | Risco | Reversível | Aprovação | Status |
|---|---|---|---|---|---|---|---|
| CHG-000 | Executar diagnóstico somente leitura | DC01, CORP1 | Não (só grava em `C:\CorpSec\diag`) | Nenhum | Sim (apagar pasta) | Não necessária | ⏳ aguardando operador |
| CHG-001 | Criar VM **APP01** (Windows Server, membro do domínio) para IIS + SQL Express | Hypervisor | Adiciona 1 objeto computador no AD (container padrão `Computers`) | Baixo | Sim (remover do domínio + apagar objeto) | **Aprovada pelo operador em 2026-12-28** | 🟡 VM em criação — `scripts/Prepare-APP01.ps1` |
| CHG-002 | Criar VM **SOC01** (Linux) para Wazuh | Hypervisor | Não | Baixo (consumo de RAM do host) | Sim | **Necessária** (infraestrutura) | ⏳ |
| CHG-003 | Criar **nova OU** `CorpSecLab` para contas de serviço e APP01 | DC01 / AD | Não altera OUs existentes | Baixo | Sim | **Necessária** (AD) | ⏳ |
| CHG-004 | Criar **gMSAs** por aplicação (ex.: `gmsa-corperp$`) — sem privilégios de domínio | DC01 / AD | Requer KDS Root Key (uma vez por floresta) | Baixo | Parcial (a KDS key não é removida) | **Necessária** (AD) | ⏳ |
| CHG-005 | Criar **novos grupos** de papéis de aplicação (ex.: `APP-CorpERP-Financeiro`) aninhando os grupos departamentais existentes | DC01 / AD | Não altera grupos existentes | Baixo | Sim | **Necessária** (AD + validação da matriz) | ⏳ |
| CHG-006 | Criar registros DNS `erp`, `rh`, `crm`, `helpdesk`, `soc` → IP do APP01 | DC01 / DNS | Só adiciona; verificação prévia de conflito | Baixo | Sim | **Necessária** (DNS) | ⏳ |
| CHG-007 | Criar **nova GPO** `CorpSec-Telemetry` (auditoria avançada, PowerShell logging, cmdline em 4688) vinculada **somente** à OU do lab / estação | DC01 / GPO | Pode sobrepor configurações de auditoria existentes nos hosts vinculados | Médio | Sim (desvincular) | **Necessária** (GPO) | ⏳ |
| CHG-008 | Instalar **Sysmon** (config. SwiftOnSecurity / sysmon-modular) | DC01, CORP1, APP01 | Adiciona driver e serviço | Baixo–Médio | Sim (`sysmon -u`) | **Necessária** | ⏳ |
| CHG-009 | Instalar **agente Wazuh** | DC01, CORP1, APP01 | Adiciona serviço | Baixo | Sim | **Necessária** | ⏳ |
| CHG-010 | Instalar IIS + Hosting Bundle .NET 10 + SQL Express | APP01 (nunca no DC01) | Não | Baixo | Sim | Implícita em CHG-001 | ⏳ |
| CHG-011 | Publicar versões **vulneráveis** dos apps (porta/hostname separados, banner "TRAINING – VULNERABLE") | APP01 | Não | Médio (por design) — só em host-only | Sim | **Necessária** | ⏳ |

## Mudanças explicitamente fora de escopo

- Alterar IP, hostname, DNS, gateway do DC01.
- Editar/remover GPOs, usuários, grupos, OUs ou ACLs de compartilhamentos existentes.
- Desabilitar Defender, firewall ou auditoria em qualquer host.
- Adicionar adaptador NAT/Bridge ao APP01 enquanto apps vulneráveis estiverem publicados.
