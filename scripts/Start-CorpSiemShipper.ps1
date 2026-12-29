#Requires -Version 5.1
<#
.SYNOPSIS
    CorpSIEM Agentless/Light Shipper para Windows (DC01, APP01, CORP1).

.DESCRIPTION
    Envia telemetria em tempo quase real para o CorpSIEM Engine (Rust) via HTTP:
      1. Windows Event Logs (Security, PowerShell/Operational, Sysmon/Operational) com checkpoint por RecordId
      2. Windows Defender Firewall (pfirewall.log) com checkpoint por offset de bytes
      3. Logs JSONL de auditoria das aplicacoes .NET (C:\CorpSec\logs\*-audit-*.jsonl)

    Nao requer agentes pesados nem dependencias externas (usa PowerShell 5.1 nativo).
    Nao coleta hashes nem senhas; envia apenas eventos de auditoria do sistema.

.PARAMETER EngineUrl
    URL base do CorpSIEM Engine (ex.: http://192.168.10.20:9201 ou http://192.168.10.1:9201).

.PARAMETER PollSeconds
    Intervalo entre ciclos de coleta no modo continuo (padrao: 3s).

.PARAMETER Once
    Executa apenas um ciclo de coleta e encerra (util para validacao).

.PARAMETER InstallScheduledTask
    Registra uma tarefa agendada "CorpSIEM-Shipper" rodando como SYSTEM na inicializacao.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$EngineUrl     = "http://192.168.10.20:9201",
    [string]$ApiKey        = "",
    [int]   $PollSeconds   = 3,
    [int]   $MaxBatchEvents = 250,
    [string]$FirewallLog   = "$env:SystemRoot\System32\LogFiles\Firewall\pfirewall.log",
    [string]$AppAuditDir   = "C:\CorpSec\logs",
    [string]$StateDir      = "C:\CorpSec\shipper-state",
    [switch]$Once,
    [switch]$InstallScheduledTask
)

$ErrorActionPreference = "Continue"
$HostName = $env:COMPUTERNAME
$TzMinutes = [int][TimeZoneInfo]::Local.GetUtcOffset((Get-Date)).TotalMinutes
New-Item -Path $StateDir -ItemType Directory -Force | Out-Null
$StateFile = Join-Path $StateDir "checkpoints.json"

if ($InstallScheduledTask) {
    $scriptPath = $PSCommandPath
    $argStr = "-NoProfile -ExecutionPolicy Bypass -File `"$scriptPath`" -EngineUrl `"$EngineUrl`" -PollSeconds $PollSeconds"
    if ($ApiKey) { $argStr += " -ApiKey `"$ApiKey`"" }
    if ($PSCmdlet.ShouldProcess("CorpSIEM-Shipper", "Registrar Scheduled Task como SYSTEM")) {
        $action    = New-ScheduledTaskAction -Execute "powershell.exe" -Argument $argStr
        $trigger   = New-ScheduledTaskTrigger -AtStartup
        $principal = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\SYSTEM" -LogonType ServiceAccount -RunLevel Highest
        $settings  = New-ScheduledTaskSettingsSet -RestartCount 5 -RestartInterval (New-TimeSpan -Minutes 1) -AllowStartIfOnBatteries
        Register-ScheduledTask -TaskName "CorpSIEM-Shipper" -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
        Start-ScheduledTask -TaskName "CorpSIEM-Shipper"
        Write-Host "[OK] Tarefa agendada 'CorpSIEM-Shipper' instalada e iniciada." -ForegroundColor Green
    }
    exit 0
}

function Load-State {
    if (Test-Path $StateFile) {
        try {
            $raw = Get-Content -Path $StateFile -Raw -Encoding UTF8 | ConvertFrom-Json
            $ht = @{ files = @{}; channels = @{} }
            if ($raw.files)    { $raw.files.PSObject.Properties    | ForEach-Object { $ht.files[$_.Name]    = [int64]$_.Value } }
            if ($raw.channels) { $raw.channels.PSObject.Properties | ForEach-Object { $ht.channels[$_.Name] = [int64]$_.Value } }
            return $ht
        } catch {}
    }
    return @{ files = @{}; channels = @{} }
}

function Save-State($state) {
    ($state | ConvertTo-Json -Depth 4) | Set-Content -Path $StateFile -Encoding UTF8
}

function Send-Batch([string]$source, [string]$payload) {
    if ([string]::IsNullOrWhiteSpace($payload)) { return $true }
    $uri = "{0}/api/v1/ingest?source={1}&host={2}&tz={3}" -f $EngineUrl.TrimEnd('/'), $source, [uri]::EscapeDataString($HostName), $TzMinutes
    $headers = @{ "X-CorpSIEM-Host" = $HostName }
    if ($ApiKey) { $headers["X-Api-Key"] = $ApiKey }
    try {
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($payload)
        Invoke-RestMethod -Uri $uri -Method Post -Headers $headers -Body $bytes -ContentType "text/plain; charset=utf-8" -TimeoutSec 10 | Out-Null
        return $true
    } catch {
        Write-Warning "Falha ao enviar lote ($source) para ${uri}: $($_.Exception.Message)"
        return $false
    }
}

function Ship-TextFile([string]$path, [string]$source, $state, [bool]$startAtEndOnFirstRun) {
    if (-not (Test-Path $path)) { return }
    try {
        $fs = New-Object System.IO.FileStream($path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, ([System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete))
        try {
            $len = $fs.Length
            if (-not $state.files.ContainsKey($path)) {
                $state.files[$path] = if ($startAtEndOnFirstRun) { $len } else { [int64]0 }
            }
            $offset = [int64]$state.files[$path]
            if ($offset -gt $len) { $offset = 0 } # arquivo rotacionado
            if ($offset -ge $len) { return }

            [void]$fs.Seek($offset, [System.IO.SeekOrigin]::Begin)
            $reader = New-Object System.IO.StreamReader($fs, [System.Text.Encoding]::UTF8, $true)
            $sb = New-Object System.Text.StringBuilder
            $count = 0
            $newOffset = $offset

            while (-not $reader.EndOfStream -and $count -lt $MaxBatchEvents) {
                $line = $reader.ReadLine()
                if ($null -eq $line) { break }
                [void]$sb.AppendLine($line)
                $count++
            }
            $newOffset = $fs.Position
            if ($sb.Length -gt 0) {
                if (Send-Batch -source $source -payload $sb.ToString()) {
                    $state.files[$path] = $newOffset
                }
            }
        } finally {
            $fs.Dispose()
        }
    } catch {
        Write-Warning "Erro lendo ${path}: $($_.Exception.Message)"
    }
}

function Ship-WinEvents([string]$channel, [int[]]$eventIds, $state) {
    $logInfo = Get-WinEvent -ListLog $channel -ErrorAction SilentlyContinue
    if (-not $logInfo -or -not $logInfo.IsEnabled) { return }

    # Na primeira execucao, pega apenas os ultimos 50 eventos para nao despejar meses de historico
    if (-not $state.channels.ContainsKey($channel)) {
        $latest = Get-WinEvent -LogName $channel -MaxEvents 1 -ErrorAction SilentlyContinue
        $state.channels[$channel] = if ($latest) { [Math]::Max(0, [int64]$latest.RecordId - 50) } else { [int64]0 }
    }

    $lastId = [int64]$state.channels[$channel]
    $idFilter = if ($eventIds -and $eventIds.Count -gt 0) {
        " and (" + (($eventIds | ForEach-Object { "EventID=$_" }) -join " or ") + ")"
    } else { "" }
    $xpath = "*[System[(EventRecordID > $lastId)$idFilter]]"

    $events = @(Get-WinEvent -LogName $channel -FilterXPath $xpath -MaxEvents $MaxBatchEvents -Oldest -ErrorAction SilentlyContinue)
    if ($events.Count -eq 0) { return }

    $sb = New-Object System.Text.StringBuilder
    $maxRecord = $lastId

    foreach ($ev in $events) {
        $dataMap = @{}
        try {
            [xml]$xml = $ev.ToXml()
            foreach ($d in $xml.Event.EventData.Data) {
                if ($d.Name) { $dataMap[$d.Name] = [string]$d.'#text' }
            }
        } catch {}

        $obj = [ordered]@{
            host         = $HostName
            channel      = $channel
            provider     = $ev.ProviderName
            event_id     = $ev.Id
            record_id    = $ev.RecordId
            time_created = $ev.TimeCreated.ToUniversalTime().ToString("o")
            level        = $ev.LevelDisplayName
            message      = if ($ev.Message) { ($ev.Message -replace "\r?\n", " ").Trim() } else { "" }
            data         = $dataMap
        }
        [void]$sb.AppendLine(($obj | ConvertTo-Json -Compress -Depth 4))
        if ($ev.RecordId -gt $maxRecord) { $maxRecord = [int64]$ev.RecordId }
    }

    if (Send-Batch -source "winevent" -payload $sb.ToString()) {
        $state.channels[$channel] = $maxRecord
    }
}

$securityIds = @(4624, 4625, 4688, 4720, 4728, 4732, 4740, 4756, 4768, 4769, 5136, 5137, 5140, 5145, 5152, 5157)
$psIds       = @(4104)
$sysmonIds   = @(1, 3, 10, 11, 13, 22)

$state = Load-State
Write-Host "CorpSIEM Shipper iniciado em $HostName -> $EngineUrl (TZ ${TzMinutes}m)" -ForegroundColor Cyan

do {
    Ship-TextFile -path $FirewallLog -source "pfirewall" -state $state -startAtEndOnFirstRun $false
    Ship-WinEvents -channel "Security" -eventIds $securityIds -state $state
    Ship-WinEvents -channel "Microsoft-Windows-PowerShell/Operational" -eventIds $psIds -state $state
    Ship-WinEvents -channel "Microsoft-Windows-Sysmon/Operational" -eventIds $sysmonIds -state $state

    if (Test-Path $AppAuditDir) {
        Get-ChildItem -Path $AppAuditDir -Filter "*-audit-*.jsonl" -File -ErrorAction SilentlyContinue | ForEach-Object {
            Ship-TextFile -path $_.FullName -source "app_audit" -state $state -startAtEndOnFirstRun $false
        }
    }

    Save-State $state
    if (-not $Once) { Start-Sleep -Seconds $PollSeconds }
} while (-not $Once)
