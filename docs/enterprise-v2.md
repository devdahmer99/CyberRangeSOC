# CorpSIEM v2.0 — Guia Enterprise (LDAP/AD, Cloud, Dead-Man Switch & mTLS)

## 1. Autenticação Real via Active Directory (LDAP / LDAPS)
Configure em `appsettings.json` ou via variáveis de ambiente (`Ldap__*`):

```json
{
  "Ldap": {
    "Enabled": true,
    "Server": "dc01.corp.local",
    "Port": 636,
    "UseSsl": true,
    "Domain": "corp.local",
    "BaseDn": "DC=corp,DC=local",
    "AdminGroup": "CN=SOC-Admins",
    "AnalystL2Group": "CN=SOC-L2",
    "AnalystL1Group": "CN=SOC-L1",
    "AuditorGroup": "CN=SOC-Audit",
    "AllowInvalidCert": false
  }
}
```
- Contas de domínio são auto-provisionadas no SQLite com `IsDomainAccount = true` e `PasswordHash = "LDAP_MANAGED"` (nenhuma senha do AD é armazenada no banco local).
- A conta local *break-glass* (`admin`) continua funcionando caso o AD esteja indisponível.

## 2. Conectores Cloud / SaaS (`POST /api/v1/cloud/ingest`)
Requer header `X-Api-Key`.

**AWS CloudTrail:**
```bash
curl -X POST "http://SIEM:9201/api/v1/cloud/ingest?provider=cloudtrail&commit=true" \
  -H "X-Api-Key: SUA_CHAVE" -H "Content-Type: application/json" \
  -d '{"Records":[{"eventName":"ConsoleLogin","eventSource":"signin.amazonaws.com","sourceIPAddress":"1.2.3.4","awsRegion":"sa-east-1","errorCode":"AccessDenied","userIdentity":{"userName":"dev"}}]}'
```

**Microsoft Entra ID / M365 Sign-Ins:**
```bash
curl -X POST "http://SIEM:9201/api/v1/cloud/ingest?provider=entra&commit=true" \
  -H "X-Api-Key: SUA_CHAVE" -H "Content-Type: application/json" \
  -d '{"value":[{"userPrincipalName":"ana@empresa.com","ipAddress":"1.2.3.4","appDisplayName":"Microsoft 365","status":{"errorCode":50126}}]}'
```

## 3. Dead-Man Switch no Agente (`isolation-state.json`)
Quando `isolate_host` é enviado com `ttl_minutes > 0`, o `corpsiem-agent` grava `deadman_ttl_secs` e atualiza `last_contact_epoch` a cada poll bem-sucedido. Se o agente perder contato com o SIEM por tempo >= TTL, ele executa `remove_host_isolation()` automaticamente (evitando perda permanente de acesso a servidores remotos).

## 4. Segurança de Canal (mTLS + HMAC-SHA256)
- Ative `CORPSIEM_COMMAND_SECRET` (Engine + Agentes) para assinatura HMAC-SHA256 de todos os comandos de quarentena e forense.
- Para **mTLS por endpoint** em produção, termine TLS com certificado cliente obrigatório em um reverse-proxy (`nginx`/`caddy`) na frente da porta `9201`.
