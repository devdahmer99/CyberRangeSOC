# Estado Atual — CorpSec Cyber Range

> **Status:** 🟡 *Baseado em informações relatadas; será revisado após o diagnóstico.*

## Topologia observada

```mermaid
flowchart LR
    host["Host Linux (VirtualBox)"]
    subgraph vboxnet0["vboxnet0 - host-only (sem internet)"]
        dc["DC01 - AD DS / DNS / DHCP / SMB"]
        ws["CORP1 - estação de domínio"]
    end
    host --- vboxnet0
```

## O que já funciona (relatado pelo operador)

- CORP1 obteve IP do DHCP do DC01, resolveu o domínio e ingressou nele.
- Usuários, grupos, GPOs e compartilhamentos departamentais existem no DC01.

## Observações relevantes para o projeto

| # | Observação | Impacto |
|---|---|---|
| 1 | As duas VMs usam **host-only (`vboxnet0`)**, sem NAT. | Isolamento da internet ✅. O **host físico** alcança as VMs — qualquer app vulnerável fica acessível a partir do host, o que é aceitável para o lab, mas precisa estar documentado. |
| 2 | O DHCP interno do VirtualBox em `vboxnet0` entrava em conflito com o DHCP do DC01 (IP `192.168.56.x`). | Confirmar se foi desabilitado; senão novas VMs (APP01, SOC01, Kali) podem pegar IP errado. |
| 3 | Só existem **DC01 + CORP1**. | Pela regra do projeto, **não** se instalam aplicações vulneráveis no DC. É necessária uma decisão de hospedagem (ver [architecture.md](architecture.md)). |
| 4 | Sem internet nas VMs. | Instaladores (Hosting Bundle .NET, SQL Express, Sysmon, agente Wazuh) precisam ser levados via ISO. Os apps são publicados como *self-contained* para reduzir dependências. |
| 5 | O ambiente foi criado por um script de provisionamento anterior que já aplicou duas GPOs (`GPO_Seguranca_Estacoes`, `GPO_Restricoes_Usuarios`) e a política de senha padrão. | Essas GPOs são **existentes** e não serão modificadas. |

## Ainda não verificado

Tudo o que está em [initial-inventory.md](initial-inventory.md) com ❌.
