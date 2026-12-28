# Inventário Inicial — CorpSec Cyber Range

> **Status:** 🟡 *Parcial — aguardando execução do diagnóstico no DC01 e na estação.*
>
> Esta página separa o que foi **verificado por diagnóstico** do que foi apenas **relatado pelo operador** ou observado em capturas de tela. Nenhum item marcado como "relatado" deve ser usado como premissa de implementação até ser confirmado.

## Como preencher

1. Copie `scripts/Diagnose-CorpSecCyberRange.ps1` para o DC01 (ISO ou pasta compartilhada do VirtualBox).
2. Execute em um PowerShell **como Administrador**:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\Diagnose-CorpSecCyberRange.ps1
   ```
3. Repita na estação de domínio (ela coleta um subconjunto: SO, rede, serviços, firewall, Defender, auditoria).
4. Devolva o `SUMMARY.md` e os `.json` (ou o `.zip`) gerados em `C:\CorpSec\diag\`.

O script é **somente leitura**: as únicas gravações são os próprios arquivos de relatório. Ele não coleta senhas, hashes, tokens nem o atributo `description` dos usuários.

## Hosts

| Host | Papel | SO | IP | Fonte | Verificado |
|---|---|---|---|---|---|
| DC01 | AD DS, DNS, DHCP, File Server | Windows Server 2022 Datacenter Evaluation (com GUI) | 192.168.10.10/24 | Relatado / histórico desta conversa | ❌ |
| CORP1 | Estação de domínio | Windows 10/11 x64 (ícone do VirtualBox) | DHCP (faixa .100–.200) | Relatado | ❌ |
| Kali | Estação Red Team | Kali Linux | — | Mencionado pelo operador | ❌ |
| Hypervisor | Oracle VirtualBox no host Linux | — | `vboxnet0` (host-only) | Captura de tela | ✅ (tela) |

## Domínio

| Item | Valor relatado | Verificado |
|---|---|---|
| DNS root | `corp.local` | ❌ |
| NetBIOS | `CORP` | ❌ |
| Nível funcional | — | ❌ |
| Política de senha | — | ❌ |

## Compartilhamentos (relatados)

`Comercial`, `Diretoria`, `Financeiro`, `Público`, `rh`, `ti`, `NETLOGON`, `SYSVOL`.

> ⚠️ A grafia relatada (`Público`, `rh`, `ti`) difere da usada no script de provisionamento anterior (`Publico`, `RH`, `TI`). Caminhos físicos, nomes exatos e ACLs serão confirmados pelo diagnóstico — ver [existing-shares.md](existing-shares.md) depois da coleta.

## Seções a preencher com o diagnóstico

| Seção | Arquivo JSON | Status |
|---|---|---|
| Sistema / hardware | `system.json` | ⏳ |
| Rede | `network.json`, `listening_ports.json` | ⏳ |
| Funções Windows | `windows_features.json` | ⏳ |
| Serviços-chave (AD, DNS, IIS, SQL, Sysmon, Wazuh, Defender) | `key_services.json` | ⏳ |
| Domínio / floresta | `ad_domain.json` | ⏳ |
| OUs | `ad_ous.json` | ⏳ |
| Usuários (sem dados sensíveis) | `ad_users.json` | ⏳ |
| Grupos e membros privilegiados | `ad_groups.json`, `ad_privileged_members.json` | ⏳ |
| Computadores | `ad_computers.json` | ⏳ |
| GPOs e vínculos | `gpos.json` | ⏳ |
| DNS / DHCP | `dns_zones.json`, `dns_records_primary.json`, `dhcp.json` | ⏳ |
| SMB + ACLs | `smb_shares.json`, `smb_server_config.json` | ⏳ |
| Firewall | `firewall.json` | ⏳ |
| IIS / SQL / .NET | `iis.json`, `sql_server.json`, `dotnet_runtimes.json` | ⏳ |
| Defender / auditoria / PowerShell logging | `defender.json`, `audit_policy.json`, `powershell_logging.json` | ⏳ |
| Logs de eventos | `event_logs.json` | ⏳ |
| Conectividade / DNS interno | `connectivity.json` | ⏳ |
