#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    CorpSec Cyber Range - Prepara a VM APP01 (servidor de aplicacoes) e a ingressa no dominio.

.DESCRIPTION
    Roda SOMENTE na VM nova APP01. Nao altera nada no DC01 alem de criar o objeto
    computador APP01 no container padrao "Computers" (efeito normal do ingresso no dominio).
    Nao cria OUs, grupos, GPOs ou registros DNS manuais.

    Etapa 1 (antes do reboot): valida pre-requisitos, IP estatico, DNS -> DC, fuso,
                               instala IIS (recursos locais, sem internet), renomeia e ingressa no dominio.
    Etapa 2 (apos o reboot):   rode de novo para validar (somente leitura).

    Use -WhatIf para ver o plano sem aplicar nada.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Prepare-APP01.ps1 -WhatIf
    powershell -ExecutionPolicy Bypass -File .\Prepare-APP01.ps1
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$NewName      = "APP01",
    [string]$IPAddress    = "192.168.10.20",
    [int]   $PrefixLength = 24,
    [string]$DnsServer    = "192.168.10.10",   # DC01 (confirmar pelo diagnostico)
    [string]$DomainName   = "corp.local",      # confirmar pelo diagnostico
    [string]$InterfaceAlias = "",
    [string]$LogDir       = "C:\CorpSec\logs"
)

$ErrorActionPreference = "Stop"
New-Item -Path $LogDir -ItemType Directory -Force | Out-Null
$logFile = Join-Path $LogDir ("prepare-app01-{0:yyyyMMdd-HHmmss}.log" -f (Get-Date))

function Write-Log([string]$msg, [string]$level = "INFO") {
    $line = "{0} [{1}] {2}" -f (Get-Date -Format "s"), $level, $msg
    Add-Content -Path $logFile -Value $line
    $color = @{ INFO = "Gray"; OK = "Green"; WARN = "Yellow"; ERR = "Red"; PLAN = "Cyan" }[$level]
    Write-Host $line -ForegroundColor $color
}

$cs = Get-CimInstance Win32_ComputerSystem
if ($cs.DomainRole -ge 4) { Write-Log "Este host e um Domain Controller. Abortando: o script e so para APP01." "ERR"; exit 1 }
if ((Get-CimInstance Win32_OperatingSystem).ProductType -eq 1) { Write-Log "Este host e uma estacao, nao um Windows Server. Abortando." "ERR"; exit 1 }

# ---------------------------------------------------------------- Ja configurado? -> so valida
if ($cs.PartOfDomain -and $cs.Domain -ieq $DomainName -and $env:COMPUTERNAME -ieq $NewName) {
    Write-Log "APP01 ja esta no dominio $DomainName. Executando apenas validacao." "OK"
    $checks = [ordered]@{
        "Nome"                 = $env:COMPUTERNAME
        "Dominio"              = $cs.Domain
        "IP $IPAddress"        = [bool](Get-NetIPAddress -IPAddress $IPAddress -ErrorAction SilentlyContinue)
        "Resolve $DomainName"  = [bool](Resolve-DnsName $DomainName -ErrorAction SilentlyContinue)
        "Canal seguro (Test-ComputerSecureChannel)" = (Test-ComputerSecureChannel -ErrorAction SilentlyContinue)
        "IIS (W3SVC)"          = "$((Get-Service W3SVC -ErrorAction SilentlyContinue).Status)"
        "Registro DNS APP01"   = ((Resolve-DnsName "$NewName.$DomainName" -ErrorAction SilentlyContinue).IPAddress -join ",")
    }
    $checks.GetEnumerator() | ForEach-Object { Write-Log ("{0,-45} {1}" -f $_.Key, $_.Value) "OK" }
    exit 0
}

# ---------------------------------------------------------------- Adaptador
$adapters = @(Get-NetAdapter | Where-Object Status -eq "Up")
if (-not $InterfaceAlias) {
    if ($adapters.Count -ne 1) {
        Write-Log "Ha $($adapters.Count) placas ativas. APP01 deve ter SOMENTE a placa host-only (sem NAT/Bridge)." "ERR"
        $adapters | ForEach-Object { Write-Log "  - $($_.Name): $($_.InterfaceDescription)" "WARN" }
        Write-Log "Remova as placas extras no VirtualBox ou informe -InterfaceAlias." "ERR"
        exit 1
    }
    $InterfaceAlias = $adapters[0].Name
}

# ---------------------------------------------------------------- Plano
Write-Log "PLANO DE MUDANCAS (somente nesta VM):" "PLAN"
Write-Log "  1. IP estatico $IPAddress/$PrefixLength em '$InterfaceAlias', sem gateway (rede isolada)" "PLAN"
Write-Log "  2. DNS -> $DnsServer" "PLAN"
Write-Log "  3. Fuso horario -> E. South America Standard Time" "PLAN"
Write-Log "  4. Instalar IIS + Windows Authentication + ferramentas de gerenciamento" "PLAN"
Write-Log "  5. Renomear para $NewName e ingressar em $DomainName (container padrao Computers)" "PLAN"
Write-Log "  6. Reiniciar" "PLAN"

# ---------------------------------------------------------------- Pre-validacao do IP (nao pode haver conflito)
if (-not (Get-NetIPAddress -InterfaceAlias $InterfaceAlias -IPAddress $IPAddress -ErrorAction SilentlyContinue)) {
    if (Test-Connection -ComputerName $IPAddress -Count 1 -Quiet) {
        Write-Log "O IP $IPAddress ja responde na rede (conflito). Escolha outro com -IPAddress." "ERR"; exit 1
    }
}

# ---------------------------------------------------------------- 1-2. Rede
if (Get-NetIPAddress -InterfaceAlias $InterfaceAlias -IPAddress $IPAddress -ErrorAction SilentlyContinue) {
    Write-Log "IP $IPAddress ja configurado." "OK"
} elseif ($PSCmdlet.ShouldProcess($InterfaceAlias, "Configurar IP estatico $IPAddress/$PrefixLength")) {
    Set-NetIPInterface -InterfaceAlias $InterfaceAlias -Dhcp Disabled
    Get-NetIPAddress -InterfaceAlias $InterfaceAlias -AddressFamily IPv4 -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
    New-NetIPAddress -InterfaceAlias $InterfaceAlias -IPAddress $IPAddress -PrefixLength $PrefixLength | Out-Null
    Write-Log "IP $IPAddress/$PrefixLength aplicado." "OK"
}
if ($PSCmdlet.ShouldProcess($InterfaceAlias, "DNS -> $DnsServer")) {
    Set-DnsClientServerAddress -InterfaceAlias $InterfaceAlias -ServerAddresses $DnsServer
    Clear-DnsClientCache
}

# ---------------------------------------------------------------- Validacao do DC antes de prosseguir
if (-not $WhatIfPreference) {
    Start-Sleep -Seconds 3
    if (-not (Test-Connection -ComputerName $DnsServer -Count 2 -Quiet)) {
        Write-Log "DC $DnsServer nao responde. Confira se APP01 esta no mesmo 'vboxnet0' e se o DHCP do VirtualBox esta desligado." "ERR"; exit 1
    }
    try {
        $srv = Resolve-DnsName "_ldap._tcp.dc._msdcs.$DomainName" -Type SRV -Server $DnsServer -ErrorAction Stop
        Write-Log "Registro SRV do dominio encontrado: $(($srv | Where-Object NameTarget | Select-Object -First 1).NameTarget)" "OK"
    } catch {
        Write-Log "Nao foi possivel localizar o DC de $DomainName via DNS. Confirme o nome do dominio (-DomainName)." "ERR"; exit 1
    }
}

# ---------------------------------------------------------------- 3. Fuso
if ((Get-TimeZone).Id -ne "E. South America Standard Time" -and $PSCmdlet.ShouldProcess("Sistema", "Fuso horario Brasilia")) {
    Set-TimeZone -Id "E. South America Standard Time"
}

# ---------------------------------------------------------------- 4. IIS (fonte local, nao precisa internet)
$features = "Web-Server","Web-Default-Doc","Web-Http-Errors","Web-Static-Content","Web-Http-Logging",
            "Web-Request-Monitor","Web-Filtering","Web-Windows-Auth","Web-Stat-Compression","Web-Mgmt-Console","Web-Scripting-Tools"
$missing = $features | Where-Object { -not (Get-WindowsFeature $_).Installed }
if ($missing -and $PSCmdlet.ShouldProcess(($missing -join ", "), "Install-WindowsFeature")) {
    Write-Log "Instalando: $($missing -join ', ')"
    Install-WindowsFeature -Name $missing | Out-Null
    Write-Log "IIS instalado." "OK"
} elseif (-not $missing) { Write-Log "IIS ja instalado." "OK" }

# ---------------------------------------------------------------- 5-6. Renomear + ingressar
if ($WhatIfPreference) { Write-Log "WhatIf: ingresso no dominio e reboot nao executados." "PLAN"; exit 0 }

Write-Log "Informe uma conta com permissao de ingresso no dominio (ex.: CORP\Administrator)." "WARN"
$cred = Get-Credential -Message "Credencial para ingressar $NewName em $DomainName"
$joinArgs = @{ DomainName = $DomainName; Credential = $cred; Force = $true }
if ($env:COMPUTERNAME -ine $NewName) { $joinArgs.NewName = $NewName }
Add-Computer @joinArgs
Write-Log "Ingresso concluido. Reiniciando em 10 s. Depois do login, rode o script de novo para validar." "OK"
Start-Sleep -Seconds 10
Restart-Computer -Force
