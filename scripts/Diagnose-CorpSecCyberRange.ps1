#Requires -Version 5.1
<#
.SYNOPSIS
    CorpSec Cyber Range - FASE 0: diagnostico SOMENTE LEITURA.

.DESCRIPTION
    Coleta o inventario do DC01 (ou da estacao de dominio) sem alterar nada:
    SO, rede, funcoes, AD DS/DNS, OUs, usuarios/grupos (sem atributos sensiveis),
    GPOs e vinculos, compartilhamentos SMB + ACLs (leitura), firewall, IIS, SQL,
    recursos de hardware, auditoria e monitoramento existentes.

    NAO coleta: hashes, senhas, descricoes de usuarios, tokens, chaves, secrets.
    NAO executa: Set-*, New-*, Remove-*, Enable-*, Disable-*, Install-*.

.PARAMETER OutputRoot
    Pasta onde o relatorio sera gravado (padrao: C:\CorpSec\diag).

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Diagnose-CorpSecCyberRange.ps1
#>
[CmdletBinding()]
param(
    [string]$OutputRoot = "C:\CorpSec\diag"
)

$ErrorActionPreference = "Continue"
$stamp   = Get-Date -Format "yyyyMMdd-HHmmss"
$outDir  = Join-Path $OutputRoot "$($env:COMPUTERNAME)-$stamp"
New-Item -Path $outDir -ItemType Directory -Force | Out-Null
$logFile = Join-Path $outDir "diagnose.log"
$report  = [ordered]@{}

function Write-Log([string]$msg, [string]$level = "INFO") {
    $line = "{0} [{1}] {2}" -f (Get-Date -Format "s"), $level, $msg
    Add-Content -Path $logFile -Value $line
    $color = @{ INFO = "Gray"; OK = "Green"; WARN = "Yellow"; ERR = "Red" }[$level]
    Write-Host $line -ForegroundColor $color
}

# Executa uma secao isolada; falhas sao registradas sem interromper o diagnostico.
function Invoke-Section([string]$name, [scriptblock]$block) {
    Write-Log "Coletando: $name"
    try {
        $data = & $block
        $report[$name] = $data
        $data | ConvertTo-Json -Depth 6 | Set-Content -Path (Join-Path $outDir "$name.json") -Encoding UTF8
        Write-Log "OK: $name" "OK"
    } catch {
        $report[$name] = @{ error = $_.Exception.Message }
        Write-Log "Falha em ${name}: $($_.Exception.Message)" "WARN"
    }
}

$cs         = Get-CimInstance Win32_ComputerSystem
$isDC       = $cs.DomainRole -ge 4
$isServer   = (Get-CimInstance Win32_OperatingSystem).ProductType -ne 1
Write-Log "Host: $env:COMPUTERNAME | DomainRole: $($cs.DomainRole) | DC: $isDC"

# ---------------------------------------------------------------- Sistema
Invoke-Section "system" {
    $os  = Get-CimInstance Win32_OperatingSystem
    $cpu = Get-CimInstance Win32_Processor
    [ordered]@{
        Hostname       = $env:COMPUTERNAME
        Domain         = $cs.Domain
        PartOfDomain   = $cs.PartOfDomain
        DomainRole     = $cs.DomainRole
        OSCaption      = $os.Caption
        OSVersion      = $os.Version
        OSBuild        = $os.BuildNumber
        LastBoot       = $os.LastBootUpTime
        TimeZone       = (Get-TimeZone).Id
        CPU            = ($cpu | Select-Object -First 1).Name
        LogicalCPUs    = ($cpu | Measure-Object NumberOfLogicalProcessors -Sum).Sum
        RAM_GB         = [math]::Round($cs.TotalPhysicalMemory / 1GB, 2)
        FreeRAM_GB     = [math]::Round($os.FreePhysicalMemory * 1KB / 1GB, 2)
        Disks          = Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | ForEach-Object {
            [ordered]@{ Drive = $_.DeviceID; Size_GB = [math]::Round($_.Size/1GB,1); Free_GB = [math]::Round($_.FreeSpace/1GB,1) }
        }
    }
}

# ---------------------------------------------------------------- Rede
Invoke-Section "network" {
    Get-NetIPConfiguration | Where-Object { $_.NetAdapter.Status -eq "Up" } | ForEach-Object {
        $ip = $_.IPv4Address | Select-Object -First 1
        [ordered]@{
            Interface   = $_.InterfaceAlias
            Description = $_.InterfaceDescription
            MAC         = $_.NetAdapter.MacAddress
            IPv4        = $ip.IPAddress
            Prefix      = $ip.PrefixLength
            DHCP        = (Get-NetIPInterface -InterfaceIndex $_.InterfaceIndex -AddressFamily IPv4).Dhcp
            Gateway     = ($_.IPv4DefaultGateway | Select-Object -First 1).NextHop
            DNSServers  = $_.DNSServer.ServerAddresses
            Profile     = (Get-NetConnectionProfile -InterfaceIndex $_.InterfaceIndex -ErrorAction SilentlyContinue).NetworkCategory
        }
    }
}

Invoke-Section "listening_ports" {
    Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
        Sort-Object LocalPort -Unique | ForEach-Object {
            [ordered]@{
                Port    = $_.LocalPort
                Address = $_.LocalAddress
                Process = (Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName
            }
        }
}

# ---------------------------------------------------------------- Funcoes
if ($isServer) {
    Invoke-Section "windows_features" {
        Get-WindowsFeature | Where-Object Installed | Select-Object -ExpandProperty Name
    }
}

Invoke-Section "key_services" {
    $names = "NTDS","DNS","DHCPServer","Netlogon","KDC","W3SVC","MSSQLSERVER","MSSQL`$SQLEXPRESS",
             "Sysmon","Sysmon64","WazuhSvc","OssecSvc","WinDefend","MpsSvc","EventLog","WinRM","TermService"
    foreach ($n in $names) {
        $s = Get-Service -Name $n -ErrorAction SilentlyContinue
        [ordered]@{ Name = $n; Present = [bool]$s; Status = if ($s) { "$($s.Status)" } else { $null }; StartType = if ($s) { "$($s.StartType)" } else { $null } }
    }
}

# ---------------------------------------------------------------- AD DS
if ($isDC -and (Get-Module -ListAvailable ActiveDirectory)) {
    Import-Module ActiveDirectory

    Invoke-Section "ad_domain" {
        $d = Get-ADDomain; $f = Get-ADForest
        [ordered]@{
            DNSRoot            = $d.DNSRoot
            NetBIOSName        = $d.NetBIOSName
            DistinguishedName  = $d.DistinguishedName
            DomainMode         = "$($d.DomainMode)"
            ForestMode         = "$($f.ForestMode)"
            PDCEmulator        = $d.PDCEmulator
            DomainControllers  = (Get-ADDomainController -Filter *).HostName
            PasswordPolicy     = Get-ADDefaultDomainPasswordPolicy | Select-Object MinPasswordLength, ComplexityEnabled, LockoutThreshold, LockoutDuration, MaxPasswordAge
        }
    }

    Invoke-Section "ad_ous" {
        Get-ADOrganizationalUnit -Filter * -Properties ProtectedFromAccidentalDeletion |
            Sort-Object DistinguishedName |
            Select-Object Name, DistinguishedName, ProtectedFromAccidentalDeletion
    }

    # Apenas atributos nao sensiveis. Description/info sao omitidos de proposito.
    Invoke-Section "ad_users" {
        Get-ADUser -Filter * -Properties Department, Title, Enabled, LastLogonDate, PasswordNeverExpires, ServicePrincipalName, MemberOf, AdminCount |
            ForEach-Object {
                [ordered]@{
                    SamAccountName       = $_.SamAccountName
                    Enabled              = $_.Enabled
                    Department           = $_.Department
                    Title                = $_.Title
                    OU                   = ($_.DistinguishedName -split ",", 2)[1]
                    LastLogonDate        = $_.LastLogonDate
                    PasswordNeverExpires = $_.PasswordNeverExpires
                    HasSPN               = [bool]$_.ServicePrincipalName
                    AdminCount           = $_.AdminCount
                    Groups               = $_.MemberOf | ForEach-Object { ($_ -split ",")[0] -replace "^CN=" }
                }
            }
    }

    Invoke-Section "ad_groups" {
        Get-ADGroup -Filter * -Properties Members |
            Where-Object { $_.DistinguishedName -notlike "*CN=Builtin*" } |
            ForEach-Object {
                [ordered]@{
                    Name        = $_.Name
                    Scope       = "$($_.GroupScope)"
                    Category    = "$($_.GroupCategory)"
                    OU          = ($_.DistinguishedName -split ",", 2)[1]
                    MemberCount = @($_.Members).Count
                }
            }
    }

    Invoke-Section "ad_privileged_members" {
        $sid = (Get-ADDomain).DomainSID.Value
        foreach ($g in @("$sid-512", "$sid-519", "S-1-5-32-544", "$sid-518")) {
            $grp = Get-ADGroup -Identity $g -ErrorAction SilentlyContinue
            if ($grp) {
                [ordered]@{ Group = $grp.Name; Members = (Get-ADGroupMember $grp -Recursive | Select-Object -ExpandProperty SamAccountName) }
            }
        }
    }

    Invoke-Section "ad_computers" {
        Get-ADComputer -Filter * -Properties OperatingSystem, IPv4Address, LastLogonDate |
            Select-Object Name, DNSHostName, OperatingSystem, IPv4Address, LastLogonDate,
                @{ n = "OU"; e = { ($_.DistinguishedName -split ",", 2)[1] } }
    }
}

# ---------------------------------------------------------------- GPO
if ($isDC -and (Get-Module -ListAvailable GroupPolicy)) {
    Import-Module GroupPolicy
    Invoke-Section "gpos" {
        Get-GPO -All | ForEach-Object {
            [xml]$xml = Get-GPOReport -Guid $_.Id -ReportType Xml
            [ordered]@{
                Name             = $_.DisplayName
                Id               = "$($_.Id)"
                Status           = "$($_.GpoStatus)"
                Modified         = $_.ModificationTime
                Links            = @($xml.GPO.LinksTo | ForEach-Object { [ordered]@{ Path = $_.SOMPath; Enabled = $_.Enabled; NoOverride = $_.NoOverride } })
                ComputerSettings = [bool]$xml.GPO.Computer.ExtensionData
                UserSettings     = [bool]$xml.GPO.User.ExtensionData
            }
        }
    }
}

# ---------------------------------------------------------------- DNS
if ($isDC -and (Get-Module -ListAvailable DnsServer)) {
    Invoke-Section "dns_zones" {
        Get-DnsServerZone | Select-Object ZoneName, ZoneType, IsDsIntegrated, IsReverseLookupZone, ReplicationScope
    }
    Invoke-Section "dns_records_primary" {
        $zone = (Get-ADDomain).DNSRoot
        Get-DnsServerResourceRecord -ZoneName $zone -ErrorAction SilentlyContinue |
            Where-Object { $_.RecordType -in "A","CNAME" -and $_.HostName -notlike "_*" } |
            ForEach-Object {
                [ordered]@{
                    Name = $_.HostName; Type = $_.RecordType
                    Data = if ($_.RecordType -eq "A") { "$($_.RecordData.IPv4Address)" } else { "$($_.RecordData.HostNameAlias)" }
                }
            }
    }
}

if (Get-Module -ListAvailable DhcpServer) {
    Invoke-Section "dhcp" {
        Get-DhcpServerv4Scope -ErrorAction SilentlyContinue | ForEach-Object {
            [ordered]@{
                ScopeId = "$($_.ScopeId)"; Name = $_.Name; Start = "$($_.StartRange)"; End = "$($_.EndRange)"; State = "$($_.State)"
                Options = Get-DhcpServerv4OptionValue -ScopeId $_.ScopeId | ForEach-Object { [ordered]@{ Id = $_.OptionId; Name = $_.Name; Value = $_.Value } }
            }
        }
    }
}

# ---------------------------------------------------------------- SMB
Invoke-Section "smb_shares" {
    Get-SmbShare | ForEach-Object {
        $share = $_
        $ntfs = $null
        if ($share.Path -and (Test-Path $share.Path)) {
            $acl  = Get-Acl -Path $share.Path
            $ntfs = [ordered]@{
                Owner             = $acl.Owner
                InheritanceBroken = $acl.AreAccessRulesProtected
                Rules             = $acl.Access | ForEach-Object {
                    [ordered]@{ Identity = "$($_.IdentityReference)"; Rights = "$($_.FileSystemRights)"; Type = "$($_.AccessControlType)"; Inherited = $_.IsInherited }
                }
            }
        }
        [ordered]@{
            Name        = $share.Name
            Path        = $share.Path
            Description = $share.Description
            Special     = $share.Special
            ShareAccess = Get-SmbShareAccess -Name $share.Name -ErrorAction SilentlyContinue | ForEach-Object {
                [ordered]@{ Account = $_.AccountName; Right = "$($_.AccessRight)"; Type = "$($_.AccessControlType)" }
            }
            NTFS        = $ntfs
        }
    }
}

Invoke-Section "smb_server_config" {
    Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol, EnableSMB2Protocol, RequireSecuritySignature, EnableSecuritySignature, EncryptData
}

# ---------------------------------------------------------------- Firewall
Invoke-Section "firewall" {
    [ordered]@{
        Profiles     = Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction, LogAllowed, LogBlocked, LogFileName
        EnabledInboundAllowRules = (Get-NetFirewallRule -Direction Inbound -Enabled True -Action Allow | Measure-Object).Count
    }
}

# ---------------------------------------------------------------- IIS / SQL / .NET
Invoke-Section "iis" {
    $w3 = Get-Service W3SVC -ErrorAction SilentlyContinue
    $out = [ordered]@{ Installed = [bool]$w3; Sites = @(); AppPools = @() }
    if ($w3 -and (Get-Module -ListAvailable WebAdministration)) {
        Import-Module WebAdministration
        $out.Sites    = Get-Website | ForEach-Object { [ordered]@{ Name = $_.Name; State = $_.State; Path = $_.PhysicalPath; Bindings = ($_.Bindings.Collection | ForEach-Object { "$($_.protocol) $($_.bindingInformation)" }) } }
        $out.AppPools = Get-ChildItem IIS:\AppPools | ForEach-Object { [ordered]@{ Name = $_.Name; State = $_.State; Identity = $_.processModel.identityType } }
    }
    $out
}

Invoke-Section "sql_server" {
    $inst = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL" -ErrorAction SilentlyContinue
    [ordered]@{
        Instances = if ($inst) { $inst.PSObject.Properties | Where-Object { $_.Name -notlike "PS*" } | ForEach-Object { $_.Name } } else { @() }
    }
}

Invoke-Section "dotnet_runtimes" {
    $hosting = Get-ChildItem "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Updates\.NET" -ErrorAction SilentlyContinue | Select-Object -ExpandProperty PSChildName
    $runtimes = @()
    if (Get-Command dotnet -ErrorAction SilentlyContinue) { $runtimes = dotnet --list-runtimes 2>$null }
    [ordered]@{ HostingBundles = $hosting; Runtimes = $runtimes }
}

# ---------------------------------------------------------------- Seguranca / Telemetria
Invoke-Section "defender" {
    $mp = Get-MpComputerStatus -ErrorAction SilentlyContinue
    if ($mp) { $mp | Select-Object AMServiceEnabled, AntivirusEnabled, RealTimeProtectionEnabled, BehaviorMonitorEnabled, IsTamperProtected, AntivirusSignatureLastUpdated }
    else     { @{ Available = $false } }
}

Invoke-Section "audit_policy" {
    # auditpol e somente leitura com /get
    # Cabecalhos do CSV sao localizados (pt-BR/en-US); usa posicao: 2 = subcategoria, 4 = configuracao
    auditpol /get /category:* /r | Select-Object -Skip 1 | Where-Object { $_ } | ForEach-Object {
        $c = $_ -split ","
        if ($c.Count -ge 5) { [ordered]@{ Subcategory = $c[2]; Setting = $c[4] } }
    }
}

Invoke-Section "powershell_logging" {
    $base = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell"
    [ordered]@{
        ScriptBlockLogging = (Get-ItemProperty "$base\ScriptBlockLogging" -ErrorAction SilentlyContinue).EnableScriptBlockLogging
        ModuleLogging      = (Get-ItemProperty "$base\ModuleLogging" -ErrorAction SilentlyContinue).EnableModuleLogging
        Transcription      = (Get-ItemProperty "$base\Transcription" -ErrorAction SilentlyContinue).EnableTranscripting
        CmdLineInProcess   = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" -ErrorAction SilentlyContinue).ProcessCreationIncludeCmdLine_Enabled
    }
}

Invoke-Section "event_logs" {
    "Security","System","Microsoft-Windows-PowerShell/Operational","Microsoft-Windows-Sysmon/Operational","Directory Service","DNS Server" |
        ForEach-Object {
            $l = Get-WinEvent -ListLog $_ -ErrorAction SilentlyContinue
            [ordered]@{ Log = $_; Exists = [bool]$l; Enabled = $l.IsEnabled; MaxSize_MB = if ($l) { [math]::Round($l.MaximumSizeInBytes/1MB) } else { $null }; Records = $l.RecordCount }
        }
}

# ---------------------------------------------------------------- Conectividade
Invoke-Section "connectivity" {
    $domain = $cs.Domain
    $targets = @($domain)
    if ($isDC -and $report["ad_computers"]) {
        $targets += $report["ad_computers"] | Where-Object { $_.DNSHostName } | Select-Object -ExpandProperty DNSHostName
    }
    $targets | Select-Object -Unique | ForEach-Object {
        $dns = Resolve-DnsName -Name $_ -Type A -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress } | Select-Object -ExpandProperty IPAddress
        [ordered]@{ Target = $_; Resolves = $dns; Ping = if ($dns) { Test-Connection -ComputerName $_ -Count 1 -Quiet } else { $false } }
    }
}

# ---------------------------------------------------------------- Resumo
$summary = Join-Path $outDir "SUMMARY.md"
$sys = $report["system"]
@"
# CorpSec Cyber Range - Diagnostico ($env:COMPUTERNAME)

- Coletado em: $(Get-Date -Format "s")
- SO: $($sys.OSCaption) (build $($sys.OSBuild))
- Dominio: $($sys.Domain) | DC: $isDC
- CPU logicas: $($sys.LogicalCPUs) | RAM: $($sys.RAM_GB) GB (livre $($sys.FreeRAM_GB) GB)
- Discos: $(($sys.Disks | ForEach-Object { "$($_.Drive) $($_.Free_GB)/$($_.Size_GB) GB livres" }) -join "; ")
- Compartilhamentos: $(($report["smb_shares"] | ForEach-Object { $_.Name }) -join ", ")
- GPOs: $(($report["gpos"] | ForEach-Object { $_.Name }) -join ", ")
- IIS instalado: $($report["iis"].Installed)
- SQL Server: $(($report["sql_server"].Instances) -join ", ")

Os detalhes completos estao nos arquivos .json desta pasta.
Nenhum dado sensivel (senha, hash, token, descricao de usuario) foi coletado.
"@ | Set-Content -Path $summary -Encoding UTF8

$zip = "$outDir.zip"
Compress-Archive -Path "$outDir\*" -DestinationPath $zip -Force
Write-Log "Diagnostico concluido. Pasta: $outDir | Pacote: $zip" "OK"
