#Requires -Version 5.1
<#
.SYNOPSIS
    CorpSIEM XDR Agent para Windows (DC01, APP01, CORP1) — Paridade funcional com Wazuh Agent.

.DESCRIPTION
    Agente XDR leve em PowerShell 5.1 nativo (zero binarios externos) que envia ao CorpSIEM Engine (Rust):
      1. Heartbeat & Telemetria de Host (CPU, RAM, Disco, SO, Papel no Dominio)
      2. Logs em tempo real (Security, PowerShell/Operational, Sysmon/Operational, pfirewall.log, JSONL .NET)
      3. FIM (File & Registry Integrity Monitoring) com SHA-256 em wwwroot, hosts e chaves Run/RunOnce
      4. SCA (Security Configuration Assessment) com 10 controles CIS / Hardening Windows
      5. Syscollector (Pacotes instalados, Hotfixes e Portas em escuta para deteccao offline de CVEs)
      6. Active Response opcional (-EnableActiveResponse) para bloqueio temporario de IP via Windows Firewall

.PARAMETER EngineUrl
    URL base do CorpSIEM Engine (ex.: http://192.168.10.1:9201).

.PARAMETER EnableActiveResponse
    Quando informado, autoriza o agente a executar bloqueios de IP aprovados pelo operador no console SOC.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]  $EngineUrl            = "http://192.168.10.1:9201",
    [string]  $ApiKey               = "",
    [int]     $PollSeconds          = 3,
    [int]     $MaxBatchEvents       = 250,
    [string]  $FirewallLog          = "$env:SystemRoot\System32\LogFiles\Firewall\pfirewall.log",
    [string]  $AppAuditDir          = "C:\CorpSec\logs",
    [string[]] $FimDirectories      = @("C:\inetpub\wwwroot"),
    [string]  $StateDir             = "C:\CorpSec\shipper-state",
    [switch]  $EnableActiveResponse,
    [switch]  $Once,
    [switch]  $InstallScheduledTask
)

$ErrorActionPreference = "Continue"
$AgentVersion = "0.2.0-xdr"
$HostName  = $env:COMPUTERNAME
$TzMinutes = [int][TimeZoneInfo]::Local.GetUtcOffset((Get-Date)).TotalMinutes
New-Item -Path $StateDir -ItemType Directory -Force | Out-Null
$StateFile = Join-Path $StateDir "checkpoints.json"

if ($InstallScheduledTask) {
    $scriptPath = $PSCommandPath
    $argStr = "-NoProfile -ExecutionPolicy Bypass -File `"$scriptPath`" -EngineUrl `"$EngineUrl`" -PollSeconds $PollSeconds"
    if ($ApiKey)               { $argStr += " -ApiKey `"$ApiKey`"" }
    if ($EnableActiveResponse) { $argStr += " -EnableActiveResponse" }
    if ($PSCmdlet.ShouldProcess("CorpSIEM-Shipper", "Registrar Scheduled Task XDR como SYSTEM")) {
        $action    = New-ScheduledTaskAction -Execute "powershell.exe" -Argument $argStr
        $trigger   = New-ScheduledTaskTrigger -AtStartup
        $principal = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\SYSTEM" -LogonType ServiceAccount -RunLevel Highest
        $settings  = New-ScheduledTaskSettingsSet -RestartCount 5 -RestartInterval (New-TimeSpan -Minutes 1) -AllowStartIfOnBatteries
        Register-ScheduledTask -TaskName "CorpSIEM-Shipper" -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
        Start-ScheduledTask -TaskName "CorpSIEM-Shipper"
        Write-Host "[OK] Agente XDR 'CorpSIEM-Shipper' instalado e iniciado como SYSTEM." -ForegroundColor Green
    }
    exit 0
}

function Get-Headers {
    $h = @{ "X-CorpSIEM-Host" = $HostName }
    if ($ApiKey) { $h["X-Api-Key"] = $ApiKey }
    return $h
}

function Invoke-EngineJson([string]$method, [string]$path, $bodyObj = $null) {
    $uri = "{0}{1}" -f $EngineUrl.TrimEnd('/'), $path
    $params = @{
        Uri         = $uri
        Method      = $method
        Headers     = (Get-Headers)
        TimeoutSec  = 12
    }
    if ($null -ne $bodyObj) {
        $json = $bodyObj | ConvertTo-Json -Depth 6 -Compress
        $params.Body        = [System.Text.Encoding]::UTF8.GetBytes($json)
        $params.ContentType = "application/json; charset=utf-8"
    }
    return Invoke-RestMethod @params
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
    try {
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($payload)
        Invoke-RestMethod -Uri $uri -Method Post -Headers (Get-Headers) -Body $bytes -ContentType "text/plain; charset=utf-8" -TimeoutSec 10 | Out-Null
        return $true
    } catch {
        Write-Warning "Falha enviando lote ($source): $($_.Exception.Message)"
        return $false
    }
}

# ============================================================================
# 1. HEARTBEAT & METRICAS DO HOST
# ============================================================================
function Send-Heartbeat {
    try {
        $cs  = Get-CimInstance Win32_ComputerSystem
        $os  = Get-CimInstance Win32_OperatingSystem
        $cpu = (Get-CimInstance Win32_Processor | Measure-Object -Property LoadPercentage -Average).Average
        $dsk = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='C:'" -ErrorAction SilentlyContinue
        $ip  = (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
                Where-Object { $_.IPAddress -notlike "127.*" -and $_.IPAddress -notlike "169.254.*" } |
                Select-Object -First 1).IPAddress

        $role = switch ($cs.DomainRole) {
            { $_ -ge 4 } { "DomainController"; break }
            { $_ -ge 2 } { "AppServer"; break }
            default      { "Workstation" }
        }
        $totalMb = [uint64][math]::Round($cs.TotalPhysicalMemory / 1MB)
        $freeMb  = [uint64][math]::Round(($os.FreePhysicalMemory * 1KB) / 1MB)

        $hb = [ordered]@{
            host                    = $HostName
            ip                      = $ip
            os                      = $os.Caption
            os_version              = "$($os.Version) (build $($os.BuildNumber))"
            domain                  = $cs.Domain
            role                    = $role
            agent_version           = $AgentVersion
            cpu_percent             = [math]::Round([double]$cpu, 1)
            ram_total_mb            = $totalMb
            ram_used_mb             = [math]::Max([int64]0, [int64]$totalMb - [int64]$freeMb)
            disk_free_gb            = if ($dsk) { [math]::Round($dsk.FreeSpace / 1GB, 1) } else { 0 }
            active_response_enabled = [bool]$EnableActiveResponse
        }
        Invoke-EngineJson -method "Post" -path "/api/v1/agents/heartbeat" -bodyObj $hb | Out-Null
    } catch {
        Write-Warning "Falha no heartbeat: $($_.Exception.Message)"
    }
}

# ============================================================================
# 2. LOGS INCREMENTAIS (FIREWALL + WINDOWS EVENTS + APP AUDIT)
# ============================================================================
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
            if ($offset -gt $len) { $offset = 0 }
            if ($offset -ge $len) { return }

            [void]$fs.Seek($offset, [System.IO.SeekOrigin]::Begin)
            $reader = New-Object System.IO.StreamReader($fs, [System.Text.Encoding]::UTF8, $true)
            $sb = New-Object System.Text.StringBuilder
            $count = 0
            while (-not $reader.EndOfStream -and $count -lt $MaxBatchEvents) {
                $line = $reader.ReadLine()
                if ($null -eq $line) { break }
                [void]$sb.AppendLine($line)
                $count++
            }
            $newOffset = $fs.Position
            if ($sb.Length -gt 0 -and (Send-Batch -source $source -payload $sb.ToString())) {
                $state.files[$path] = $newOffset
            }
        } finally {
            $fs.Dispose()
        }
    } catch {}
}

function Ship-WinEvents([string]$channel, [int[]]$eventIds, $state) {
    $logInfo = Get-WinEvent -ListLog $channel -ErrorAction SilentlyContinue
    if (-not $logInfo -or -not $logInfo.IsEnabled) { return }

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

# ============================================================================
# 3. FIM — MONITORAMENTO DE INTEGRIDADE DE ARQUIVOS E REGISTRO (SHA-256)
# ============================================================================
function Get-StringSha256([string]$text) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($text)
        return ([System.BitConverter]::ToString($sha.ComputeHash($bytes)) -replace "-", "").ToLowerInvariant()
    } finally {
        $sha.Dispose()
    }
}

function Invoke-FimScan {
    try {
        $items = New-Object System.Collections.Generic.List[object]

        # Arquivo hosts do sistema
        $hostsFile = "$env:SystemRoot\System32\drivers\etc\hosts"
        if (Test-Path $hostsFile) {
            $h = Get-FileHash -Path $hostsFile -Algorithm SHA256 -ErrorAction SilentlyContinue
            $fi = Get-Item $hostsFile
            if ($h) {
                $items.Add([ordered]@{
                    path = $hostsFile; item_type = "file"; sha256 = $h.Hash.ToLowerInvariant()
                    size = [uint64]$fi.Length; modified_at = $fi.LastWriteTimeUtc.ToString("o")
                })
            }
        }

        # Diretorios monitorados (ex.: C:\inetpub\wwwroot contra Webshells)
        $exts = @(".aspx", ".ashx", ".asmx", ".cshtml", ".config", ".dll", ".exe", ".ps1", ".bat", ".cmd", ".html", ".js")
        foreach ($dir in $FimDirectories) {
            if (-not (Test-Path $dir)) { continue }
            Get-ChildItem -Path $dir -Recurse -File -ErrorAction SilentlyContinue |
                Where-Object { $exts -contains $_.Extension.ToLowerInvariant() -and $_.Length -lt 25MB } |
                Select-Object -First 400 | ForEach-Object {
                    $h = Get-FileHash -Path $_.FullName -Algorithm SHA256 -ErrorAction SilentlyContinue
                    if ($h) {
                        $items.Add([ordered]@{
                            path = $_.FullName; item_type = "file"; sha256 = $h.Hash.ToLowerInvariant()
                            size = [uint64]$_.Length; modified_at = $_.LastWriteTimeUtc.ToString("o")
                        })
                    }
                }
        }

        # Chaves de persistencia Run / RunOnce no Registro
        $regPaths = @(
            "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run",
            "HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
            "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
        )
        foreach ($rp in $regPaths) {
            if (-not (Test-Path $rp)) { continue }
            $props = Get-ItemProperty -Path $rp -ErrorAction SilentlyContinue
            if (-not $props) { continue }
            foreach ($p in $props.PSObject.Properties) {
                if ($p.Name -like "PS*") { continue }
                $valStr = [string]$p.Value
                $items.Add([ordered]@{
                    path = "$rp\$($p.Name)"; item_type = "registry"
                    sha256 = (Get-StringSha256 "$($p.Name)=$valStr"); size = [uint64]$valStr.Length
                })
            }
        }

        $payload = [ordered]@{ host = $HostName; full_snapshot = $true; items = $items }
        Invoke-EngineJson -method "Post" -path "/api/v1/fim" -bodyObj $payload | Out-Null
    } catch {
        Write-Warning "Falha no FIM scan: $($_.Exception.Message)"
    }
}

# ============================================================================
# 4. SCA — AVALIACAO DE HARDENING / CIS BENCHMARK WINDOWS (SOMENTE LEITURA)
# ============================================================================
function Invoke-ScaAudit {
    try {
        $smb = Get-SmbServerConfiguration -ErrorAction SilentlyContinue
        $mp  = Get-MpComputerStatus -ErrorAction SilentlyContinue
        $fw  = @(Get-NetFirewallProfile -ErrorAction SilentlyContinue)
        $psSb = (Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -ErrorAction SilentlyContinue).EnableScriptBlockLogging
        $cmdLine = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" -ErrorAction SilentlyContinue).ProcessCreationIncludeCmdLine_Enabled
        $nla = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" -ErrorAction SilentlyContinue).UserAuthentication
        $lsaPpl = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -ErrorAction SilentlyContinue).RunAsPPL
        $guest = Get-LocalUser -SID "S-1-5-21-*-501" -ErrorAction SilentlyContinue

        $fwAllOn = ($fw.Count -gt 0) -and (($fw | Where-Object { -not $_.Enabled }).Count -eq 0)

        $checks = @(
            [ordered]@{
                id="CIS-SMB-01"; title="Protocolo SMBv1 desabilitado"; category="Network / SMB"; severity="critical"; mitre="T1210"
                passed = ($null -ne $smb -and -not $smb.EnableSMB1Protocol)
                current_value = "$($smb.EnableSMB1Protocol)"; expected_value = "False"
                remediation = "Set-SmbServerConfiguration -EnableSMB1Protocol `$false -Force"
            },
            [ordered]@{
                id="CIS-SMB-02"; title="Assinatura SMB (SMB Signing) obrigatoria"; category="Network / SMB"; severity="high"; mitre="T1557.001"
                passed = ($null -ne $smb -and [bool]$smb.RequireSecuritySignature)
                current_value = "$($smb.RequireSecuritySignature)"; expected_value = "True"
                remediation = "Set-SmbServerConfiguration -RequireSecuritySignature `$true -Force"
            },
            [ordered]@{
                id="CIS-DEF-01"; title="Windows Defender Real-Time Protection ativo"; category="Endpoint Protection"; severity="critical"; mitre="T1562.001"
                passed = ($null -ne $mp -and [bool]$mp.RealTimeProtectionEnabled)
                current_value = "$($mp.RealTimeProtectionEnabled)"; expected_value = "True"
                remediation = "Set-MpPreference -DisableRealtimeMonitoring `$false"
            },
            [ordered]@{
                id="CIS-DEF-02"; title="Windows Defender Tamper Protection ativo"; category="Endpoint Protection"; severity="medium"; mitre="T1562.001"
                passed = ($null -ne $mp -and [bool]$mp.IsTamperProtected)
                current_value = "$($mp.IsTamperProtected)"; expected_value = "True"
                remediation = "Ativar Protecao contra Violacao nas configuracoes de Seguranca do Windows."
            },
            [ordered]@{
                id="CIS-FW-01"; title="Windows Firewall habilitado em todos os perfis (Domain/Private/Public)"; category="Firewall"; severity="critical"; mitre="T1562.004"
                passed = [bool]$fwAllOn
                current_value = (($fw | ForEach-Object { "$($_.Name)=$($_.Enabled)" }) -join ", "); expected_value = "Todos True"
                remediation = "Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True"
            },
            [ordered]@{
                id="CIS-PS-01"; title="PowerShell ScriptBlock Logging (Event ID 4104) habilitado"; category="Logging & Telemetry"; severity="high"; mitre="T1059.001"
                passed = ($psSb -eq 1)
                current_value = "$psSb"; expected_value = "1"
                remediation = "Habilitar EnableScriptBlockLogging=1 via GPO em Modelos Administrativos > Windows PowerShell."
            },
            [ordered]@{
                id="CIS-AUD-01"; title="Linha de comando incluida nos eventos de criacao de processo (4688)"; category="Logging & Telemetry"; severity="medium"; mitre="T1059"
                passed = ($cmdLine -eq 1)
                current_value = "$cmdLine"; expected_value = "1"
                remediation = "Configurar ProcessCreationIncludeCmdLine_Enabled=1 via GPO."
            },
            [ordered]@{
                id="CIS-RDP-01"; title="Autenticacao no Nivel da Rede (NLA) exigida para RDP"; category="Remote Access"; severity="high"; mitre="T1021.001"
                passed = ($nla -eq 1)
                current_value = "$nla"; expected_value = "1"
                remediation = "Exigir NLA nas propriedades de Area de Trabalho Remota (UserAuthentication=1)."
            },
            [ordered]@{
                id="CIS-LSA-01"; title="Protecao adicional do processo LSASS (RunAsPPL)"; category="Credential Protection"; severity="high"; mitre="T1003.001"
                passed = ($lsaPpl -eq 1 -or $lsaPpl -eq 2)
                current_value = "$lsaPpl"; expected_value = "1 ou 2"
                remediation = "New-ItemProperty -Path HKLM:\SYSTEM\CurrentControlSet\Control\Lsa -Name RunAsPPL -Value 1 -PropertyType DWord -Force"
            },
            [ordered]@{
                id="CIS-ACC-01"; title="Conta local Convidado (Guest) desabilitada"; category="Accounts"; severity="medium"; mitre="T1078.003"
                passed = ($null -eq $guest -or -not $guest.Enabled)
                current_value = if ($guest) { "Enabled=$($guest.Enabled)" } else { "Domain/Disabled" }; expected_value = "Enabled=False"
                remediation = "Disable-LocalUser -Name Guest"
            }
        )

        $payload = [ordered]@{ host = $HostName; policy = "CorpSec Windows Hardening Baseline v1"; checks = $checks }
        Invoke-EngineJson -method "Post" -path "/api/v1/sca" -bodyObj $payload | Out-Null
    } catch {
        Write-Warning "Falha no SCA audit: $($_.Exception.Message)"
    }
}

# ============================================================================
# 5. SYSCOLLECTOR — INVENTARIO DE SOFTWARE, HOTFIXES E PORTAS EM ESCUTA
# ============================================================================
function Invoke-InventoryScan {
    try {
        $os = Get-CimInstance Win32_OperatingSystem
        $regRoots = @(
            "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*",
            "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*"
        )
        $pkgs = New-Object System.Collections.Generic.List[object]
        Get-ItemProperty -Path $regRoots -ErrorAction SilentlyContinue |
            Where-Object { $_.DisplayName -and $_.DisplayVersion } |
            Select-Object DisplayName, DisplayVersion, Publisher -Unique |
            Select-Object -First 250 | ForEach-Object {
                $pkgs.Add([ordered]@{
                    name = [string]$_.DisplayName; version = [string]$_.DisplayVersion; vendor = [string]$_.Publisher
                })
            }

        if (Get-Command dotnet -ErrorAction SilentlyContinue) {
            dotnet --list-runtimes 2>$null | ForEach-Object {
                $parts = $_ -split "\s+"
                if ($parts.Count -ge 2) {
                    $pkgs.Add([ordered]@{ name = $parts[0]; version = $parts[1]; vendor = "Microsoft" })
                }
            }
        }

        $kbs = @(Get-HotFix -ErrorAction SilentlyContinue | Select-Object -ExpandProperty HotFixID)
        $ports = New-Object System.Collections.Generic.List[object]
        Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
            Sort-Object LocalPort -Unique | Select-Object -First 80 | ForEach-Object {
                $proc = (Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName
                $ports.Add([ordered]@{
                    port = [uint16]$_.LocalPort; protocol = "TCP"; address = $_.LocalAddress; process = $proc
                })
            }

        $payload = [ordered]@{
            host = $HostName; os = $os.Caption; os_build = $os.BuildNumber
            hotfixes = $kbs; packages = $pkgs; listening_ports = $ports
        }
        Invoke-EngineJson -method "Post" -path "/api/v1/inventory" -bodyObj $payload | Out-Null
    } catch {
        Write-Warning "Falha no Syscollector: $($_.Exception.Message)"
    }
}

# ============================================================================
# 6. ACTIVE RESPONSE CONTROLADO (OPT-IN)
# ============================================================================
function Invoke-ActiveResponsePoll {
    if (-not $EnableActiveResponse) { return }
    try {
        $res = Invoke-EngineJson -method "Get" -path ("/api/v1/active-response/poll/{0}" -f [uri]::EscapeDataString($HostName))
        foreach ($act in $res.actions) {
            $ruleName = "CorpSIEM-AR-Block-$($act.target_ip)"
            $ok = $true
            $msg = ""
            try {
                if ($act.command -eq "block_ip") {
                    Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
                    New-NetFirewallRule -DisplayName $ruleName -Group "CorpSIEM-AR" -Direction Inbound -Action Block -RemoteAddress $act.target_ip -Profile Any | Out-Null
                    $msg = "Regra '$ruleName' aplicada no Windows Firewall."
                } elseif ($act.command -eq "unblock_ip") {
                    Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
                    $msg = "Regra '$ruleName' removida do Windows Firewall."
                }
            } catch {
                $ok = $false
                $msg = $_.Exception.Message
            }
            Invoke-EngineJson -method "Post" -path "/api/v1/active-response/$($act.id)/complete" -bodyObj @{ success = $ok; output = $msg } | Out-Null
        }
    } catch {}
}

$securityIds = @(4624, 4625, 4688, 4720, 4728, 4732, 4740, 4756, 4768, 4769, 5136, 5137, 5140, 5145, 5152, 5157)
$psIds       = @(4104)
$sysmonIds   = @(1, 3, 10, 11, 13, 22)

$state = Load-State
$cycle = 0
Write-Host "CorpSIEM XDR Agent v$AgentVersion iniciado em $HostName -> $EngineUrl (ActiveResponse=$EnableActiveResponse)" -ForegroundColor Cyan

do {
    Send-Heartbeat
    Ship-TextFile -path $FirewallLog -source "pfirewall" -state $state -startAtEndOnFirstRun $false
    Ship-WinEvents -channel "Security" -eventIds $securityIds -state $state
    Ship-WinEvents -channel "Microsoft-Windows-PowerShell/Operational" -eventIds $psIds -state $state
    Ship-WinEvents -channel "Microsoft-Windows-Sysmon/Operational" -eventIds $sysmonIds -state $state

    if (Test-Path $AppAuditDir) {
        Get-ChildItem -Path $AppAuditDir -Filter "*-audit-*.jsonl" -File -ErrorAction SilentlyContinue | ForEach-Object {
            Ship-TextFile -path $_.FullName -source "app_audit" -state $state -startAtEndOnFirstRun $false
        }
    }

    # FIM a cada ~10 ciclos (ou na primeira execucao)
    if ($cycle % 10 -eq 0) { Invoke-FimScan }
    # SCA a cada ~60 ciclos (ou na primeira execucao)
    if ($cycle % 60 -eq 0) { Invoke-ScaAudit }
    # Inventario / Vulnerabilidades a cada ~120 ciclos (ou na primeira execucao)
    if ($cycle % 120 -eq 0) { Invoke-InventoryScan }

    Invoke-ActiveResponsePoll

    Save-State $state
    $cycle++
    if (-not $Once) { Start-Sleep -Seconds $PollSeconds }
} while (-not $Once)
