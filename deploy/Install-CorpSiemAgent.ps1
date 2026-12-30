#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Instala o CorpSIEM Agent no Windows com config persistente em C:\ProgramData\CorpSIEM\Agent\config.json.
.EXAMPLE
    .\Install-CorpSiemAgent.ps1 -EngineUrl "http://10.0.0.10:9201" -ApiKey "ck_xxx" -Role "WebServer"
#>
param(
    [Parameter(Mandatory = $true)][string]$EngineUrl,
    [Parameter(Mandatory = $true)][string]$ApiKey,
    [string]$Role = "Endpoint",
    [switch]$EnableResponse,
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"
$InstallDir = "C:\Program Files\CorpSIEM\Agent"
$DataDir    = "C:\ProgramData\CorpSIEM\Agent"
$StateDir   = "$DataDir\state"
$ConfigPath = "$DataDir\config.json"

New-Item -ItemType Directory -Path $InstallDir, $DataDir, $StateDir -Force | Out-Null

$Root = Split-Path -Parent $PSScriptRoot
$BinSrc = Join-Path $Root "agent\target\release\corpsiem-agent.exe"
if (-not (Test-Path $BinSrc)) {
    throw "Binario nao encontrado em $BinSrc. Compile com: cargo build --release --manifest-path agent\Cargo.toml"
}
Copy-Item -Path $BinSrc -Destination (Join-Path $InstallDir "corpsiem-agent.exe") -Force

$GuiSrc = Join-Path $Root "tools\agent-configurator\corpsiem_agent_gui.py"
if (Test-Path $GuiSrc) {
    Copy-Item -Path $GuiSrc -Destination (Join-Path $InstallDir "corpsiem_agent_gui.py") -Force
}

$cfg = [ordered]@{
    engine_url      = $EngineUrl.TrimEnd("/")
    api_key         = $ApiKey
    host            = $env:COMPUTERNAME.ToUpper()
    role            = $Role
    state_dir       = $StateDir
    poll_secs       = 5
    enable_response = [bool]$EnableResponse
    dry_run         = [bool]$DryRun
    watch_logs      = @()
    fim_dirs        = @()
}
$cfg | ConvertTo-Json -Depth 4 | Set-Content -Path $ConfigPath -Encoding UTF8

# Restringe leitura do config.json (protege API Key) apenas a Administradores e SYSTEM
icacls $ConfigPath /inheritance:r /grant:r "SYSTEM:(F)" "Administrators:(F)" | Out-Null

$Action  = New-ScheduledTaskAction -Execute "$InstallDir\corpsiem-agent.exe" -Argument "--config `"$ConfigPath`""
$Trigger = New-ScheduledTaskTrigger -AtStartup
$Princ   = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
Register-ScheduledTask -TaskName "CorpSIEM-Agent" -Action $Action -Trigger $Trigger -Principal $Princ -Force | Out-Null
Start-ScheduledTask -TaskName "CorpSIEM-Agent"

Write-Host "CorpSIEM Agent instalado! Config: $ConfigPath | Tarefa: CorpSIEM-Agent" -ForegroundColor Green
