# Plano — Fase 1: Host Isolation (Network Containment) & Live Forensics

**Versão alvo:** CorpSIEM v1.0  
**Objetivo:** permitir que o operador (ou playbook crítico) **isole imediatamente um host comprometido**, mantendo **exclusivamente o canal `Agente ↔ CorpSIEM` ativo**, e realize **análise forense e contenção remota** dentro do `CorpSOC.Web`, com trilha de auditoria completa e proteções anti-brick.

---

## 1. Arquitetura

```text
Analista (CorpSOC.Web)
   │  (Cookie Auth + RBAC Admin/AnalystL2 + AuditTrail)
   ▼
.NET 10 API (/api/siem/isolation/*, /api/siem/forensics/*)
   │  (X-Api-Key)
   ▼
Rust Engine (engine/src/xdr.rs + api.rs)
   │  - Estado de quarentena por host (AgentRecord.isolated, isolation_since, isolation_reason)
   │  - Fila de tarefas forenses (ForensicsTask) com status queued -> delivered -> completed/failed
   │  - Resultados forenses persistidos em xdr-state.json (processos, conexões, persistência, hashes)
   │  - Guardrail: hosts DomainController (DC01) exigem confirmação dupla (confirm_critical_host = true)
   ▼
CorpSIEM Native Agent (agent/src/main.rs)
   │  Poll periódico (mesmo isolado, o IP/porta do SIEM está liberado na regra de firewall)
   ├─ isolate_host   → Aplica firewall de quarentena (Linux: iptables/nftables; Windows: netsh advfirewall)
   │                   liberando apenas loopback + IP/porta do CorpSIEM (grava estado local para rollback).
   ├─ unisolate_host → Remove somente as regras CorpSIEM-Quarantine e restaura o tráfego normal.
   ├─ collect_processes   → Lista processos ativos (PID, PPID, nome, cmdline, usuário, exe).
   ├─ collect_connections → Lista sockets de rede ativos (TCP/UDP, remoto, estado, inode/PID).
   ├─ collect_persistence → Coleta cron/systemd/rc/usuários (Linux) ou Run/Tasks/Services (Windows).
   ├─ hash_file           → Calcula SHA-256 + metadados de um arquivo suspeito (sem shell livre).
   └─ kill_process        → Finaliza PID suspeito (bloqueando PIDs críticos <= 1 / próprio agente).
```

## 2. Garantias de Segurança (Anti-Brick)

1. **Canal SIEM sempre liberado:** antes de aplicar qualquer bloqueio, a regra permite saída/entrada para `siem_ip:siem_port` e `127.0.0.1`/`lo`.
2. **Regras isoladas por nome/cadeia:**
   - Linux: cadeia dedicada `CORPSIEM_ISOLATE` (criada/limpa sem tocar nas regras existentes do usuário).
   - Windows: regras prefixadas `CorpSIEM-Quarantine-*` (`netsh advfirewall firewall`).
3. **Backup de estado local:** o agente grava `isolation-state.json` no `--state-dir` antes de isolar, permitindo recuperação após reboot ou desisolamento limpo.
4. **Guardrail para Domain Controller (`DC01`):** o motor Rust recusa isolar hosts com `role == "DomainController"` ou nome contendo `DC01` sem `confirm_critical_host: true`.
5. **Allowlist estrita de forense:** não há shell arbitrário; cada ação é um comando tipado e validado (`collect_processes`, `collect_connections`, `collect_persistence`, `hash_file`, `kill_process`).
6. **Auditoria completa:** cada isolamento, desisolamento, coleta forense e `kill_process` é registrado no `AuditTrailService` do `CorpSOC.Web` (usuário, role, host, ação, resultado).
7. **Modo `--dry-run` opcional no agente:** permite testar todo o fluxo de isolamento/reversão em laboratório ou CI sem alterar regras reais de firewall do kernel.

## 3. Entregas por Camada

| Camada | Arquivos | Descrição |
| :--- | :--- | :--- |
| **Rust Engine** | `engine/src/xdr.rs`, `engine/src/api.rs` | Campos `isolated*` em `AgentRecord`; `isolate_host`/`unisolate_host` com guardrail; `ForensicsTask` + endpoints REST protegidos por `X-Api-Key`. |
| **Native Agent** | `agent/src/main.rs` | `http_get` para polling de ações/tarefas; executor de quarentena Linux/Windows com `--dry-run`; coletores forenses nativos (processos, conexões, persistência, SHA-256, `kill_process`). |
| **Web / SOC** | `SiemEngineClient.cs`, `Program.cs`, `Index.cshtml`, `soc.js`, `soc.css` | Endpoints BFF com RBAC (`Admin`/`AnalystL2`) e `AuditTrail`; badge `ISOLADO` em Agentes; modal/drawer **Contenção & Forense Remota** com botões Isolar/Liberar, coleta em 1 clique e visualização de resultados. |
| **Testes** | `engine` (`cargo test`), `agent` (`cargo test`), `CorpSec.Tests` (`dotnet test`), smoke test E2E | Valida guardrail `DC01`, ciclo completo isolate → poll → complete → unisolate, ciclo forense e UI/endpoints. |

## 4. Critérios de Conclusão

- [ ] `cargo test --release` em `engine/` e `agent/` passando.
- [ ] `dotnet build -c Release` e `dotnet test -c Release --no-build` passando.
- [ ] Smoke test E2E: agente em `--dry-run` registra heartbeat → recebe `isolate_host` → host aparece como `ISOLADO` → executa `collect_processes` e `collect_connections` → retorna resultados ao motor → recebe `unisolate_host` → volta ao estado normal.
- [ ] Guardrail `DC01` validado (bloqueia sem confirmação dupla).
- [ ] Commit e push em `origin main`.
