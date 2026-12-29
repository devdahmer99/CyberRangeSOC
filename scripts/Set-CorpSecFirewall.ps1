#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    CorpSec Cyber Range - Firewall do Windows (Defender Firewall) para o APP01.

.DESCRIPTION
    Modelo "empresa real": a superficie exposta e so a das aplicacoes web.
    Todo o resto (RDP, WinRM, SMB, SQL) e restrito a hosts administrativos.
    O Windows Firewall NAO e desabilitado em nenhum momento.

    Modo Apply   : faz backup da politica atual, cria regras do grupo "CorpSec-FW",
                   define entrada padrao = Block e liga log de pacotes bloqueados/permitidos.
    Modo Status  : somente leitura.
    Modo Rollback: restaura o backup (e remove o grupo CorpSec-FW).

    Seguranca contra lockout: as regras Allow sao criadas ANTES de mudar a entrada padrao
    para Block. Se algo der errado, o console do VirtualBox continua funcionando
    e o Rollback restaura o estado anterior.

    Use -WhatIf para ver o plano sem aplicar.

.EXAMPLE
    .\Set-CorpSecFirewall.ps1 -Mode Status
    .\Set-CorpSecFirewall.ps1 -Mode Apply -WhatIf
    .\Set-CorpSecFirewall.ps1 -Mode Apply
    .\Set-CorpSecFirewall.ps1 -Mode Rollback
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [ValidateSet("Apply", "Status", "Rollback")]
    [string]$Mode = "Status",

    # Portas das aplicacoes web publicadas no IIS (superficie intencionalmente exposta)
    [int[]]$WebPorts = @(80, 443),

    # Rede do laboratorio (de onde as aplicacoes podem ser acessadas)
    [string]$LabNetwork = "192.168.10.0/24",

    # Hosts administrativos: unicos autorizados a RDP/WinRM/SMB/SQL (DC01 e CORP1; ajuste conforme o inventario)
    [string[]]$AdminHosts = @("192.168.10.10"),

    [string]$BackupDir = "C:\CorpSec\firewall-backup",
    [string]$LogDir    = "C:\CorpSec\logs"
)

$ErrorActionPreference = "Stop"
$Group = "CorpSec-FW"
New-Item -Path $LogDir, $BackupDir -ItemType Directory -Force | Out-Null
$logFile = Join-Path $LogDir ("firewall-{0:yyyyMMdd-HHmmss}.log" -f (Get-Date))

function Write-Log([string]$msg, [string]$level = "INFO") {
    $line = "{0} [{1}] {2}" -f (Get-Date -Format "s"), $level, $msg
    Add-Content -Path $logFile -Value $line
    $color = @{ INFO = "Gray"; OK = "Green"; WARN = "Yellow"; ERR = "Red"; PLAN = "Cyan" }[$level]
    Write-Host $line -ForegroundColor $color
}

$cs = Get-CimInstance Win32_ComputerSystem
if ($cs.DomainRole -ge 4) {
    Write-Log "Este host e um Domain Controller. Este script e so para o APP01. Alteracoes de firewall no DC01 exigem aprovacao separada." "ERR"
    exit 1
}

# ---------------------------------------------------------------- Status
if ($Mode -eq "Status") {
    Write-Log "Perfis:" "INFO"
    Get-NetFirewallProfile | Format-Table Name, Enabled, DefaultInboundAction, DefaultOutboundAction, LogBlocked, LogAllowed -AutoSize | Out-String | Write-Host
    Write-Log "Regras do grupo ${Group}:" "INFO"
    Get-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue |
        Select-Object DisplayName, Enabled, Direction, Action | Format-Table -AutoSize | Out-String | Write-Host
    Write-Log "Portas em escuta (TCP):" "INFO"
    Get-NetTCPConnection -State Listen | Sort-Object LocalPort -Unique |
        ForEach-Object { "{0,6}  {1}" -f $_.LocalPort, (Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName } | Write-Host
    exit 0
}

# ---------------------------------------------------------------- Rollback
if ($Mode -eq "Rollback") {
    $latest = Get-ChildItem $BackupDir -Filter "policy-*.wfw" -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if (-not $latest) { Write-Log "Nenhum backup em $BackupDir." "ERR"; exit 1 }
    if ($PSCmdlet.ShouldProcess($latest.FullName, "Restaurar politica de firewall")) {
        netsh advfirewall import $latest.FullName | Out-Null
        Write-Log "Politica restaurada de $($latest.Name)." "OK"
    }
    Get-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
    exit 0
}

# ---------------------------------------------------------------- Apply
# Regras: Nome, Protocolo, Porta, Origem
$rules = @(
    @{ Name = "Web apps (HTTP/HTTPS) - rede do lab"; Proto = "TCP"; Ports = $WebPorts; From = @($LabNetwork) },
    @{ Name = "ICMP echo - rede do lab";             Proto = "ICMPv4"; Ports = $null;  From = @($LabNetwork) },
    @{ Name = "RDP - somente admin";                 Proto = "TCP"; Ports = @(3389);   From = $AdminHosts },
    @{ Name = "WinRM - somente admin";               Proto = "TCP"; Ports = @(5985, 5986); From = $AdminHosts },
    @{ Name = "SMB - somente admin";                 Proto = "TCP"; Ports = @(445);    From = $AdminHosts },
    @{ Name = "SQL Server - somente admin";          Proto = "TCP"; Ports = @(1433);   From = $AdminHosts }
)

Write-Log "PLANO DE MUDANCAS (APP01):" "PLAN"
Write-Log "  0. Backup da politica atual em $BackupDir" "PLAN"
foreach ($r in $rules) {
    $p = if ($r.Ports) { "$($r.Proto)/$($r.Ports -join ',')" } else { $r.Proto }
    Write-Log "  + Allow  $($r.Name): $p  <-  $($r.From -join ', ')" "PLAN"
}
Write-Log "  + Entrada padrao = Block nos perfis Domain/Private/Public (saida continua Allow)" "PLAN"
Write-Log "  + Log de pacotes bloqueados e permitidos: %SystemRoot%\System32\LogFiles\Firewall\pfirewall.log (16 MB)" "PLAN"
Write-Log "  Firewall continua HABILITADO. Nada e desabilitado." "PLAN"

if ($WhatIfPreference) { exit 0 }

# 0. Backup
$backup = Join-Path $BackupDir ("policy-{0:yyyyMMdd-HHmmss}.wfw" -f (Get-Date))
netsh advfirewall export $backup | Out-Null
Write-Log "Backup salvo: $backup" "OK"

# 1. Regras Allow primeiro (evita lockout)
Get-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
foreach ($r in $rules) {
    $params = @{
        DisplayName   = "CorpSec: $($r.Name)"
        Group         = $Group
        Direction     = "Inbound"
        Action        = "Allow"
        Profile       = "Any"
        RemoteAddress = $r.From
        Protocol      = $r.Proto
    }
    if ($r.Ports) { $params.LocalPort = $r.Ports }
    if ($r.Proto -eq "ICMPv4") { $params.IcmpType = 8 }
    New-NetFirewallRule @params | Out-Null
    Write-Log "Regra criada: $($r.Name)" "OK"
}

# 2. Entrada padrao Block + log
Set-NetFirewallProfile -Profile Domain, Private, Public -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Allow `
    -LogAllowed True -LogBlocked True -LogMaxSizeKilobytes 16384 `
    -LogFileName "%SystemRoot%\System32\LogFiles\Firewall\pfirewall.log"
Write-Log "Entrada padrao = Block; logging habilitado." "OK"

# 3. Auditoria de filtragem (gera eventos 5152/5156 no Security log)
auditpol /set /subcategory:"Filtering Platform Packet Drop" /failure:enable | Out-Null
Write-Log "Auditoria 'Filtering Platform Packet Drop' habilitada (evento 5152)." "OK"

Write-Log "Concluido. Teste a partir do Kali (apos colocar na vboxnet0):  nmap -Pn -p- 192.168.10.20" "OK"
Write-Log "Para desfazer:  .\Set-CorpSecFirewall.ps1 -Mode Rollback" "INFO"
