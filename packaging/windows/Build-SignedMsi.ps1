<#
.SYNOPSIS
    Compila o CorpSIEM Agent (Rust), empacota em .msi (WiX v4) e assina digitalmente (Authenticode SHA-256).

.DESCRIPTION
    Suporta dois modos de assinatura:
      1) Certificado corporativo OV/EV (.pfx):
         .\Build-SignedMsi.ps1 -CertPfx C:\certs\codesign.pfx -CertPassword "SENHA"
      2) Certificado autoassinado para laboratorio / distribuicao via GPO:
         .\Build-SignedMsi.ps1 -SelfSignedLab

.EXAMPLE
    .\Build-SignedMsi.ps1 -SelfSignedLab -Version 0.3.0
#>
param(
    [string]$Version = "0.4.0",
    [string]$CertPfx = "",
    [string]$CertPassword = "",
    [string]$AzureKeyVaultUri = "",
    [string]$KeyVaultCertName = "",
    [string]$KeyVaultTenantId = "",
    [string]$KeyVaultClientId = "",
    [string]$KeyVaultClientSecret = "",
    [string]$TimestampUrl = "http://timestamp.digicert.com",
    [switch]$SelfSignedLab
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$OutDir = Join-Path $Root "dist"
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null

# 1. Compilar agente Rust para Windows
$AgentExe = Join-Path $Root "agent\target\release\corpsiem-agent.exe"
if (-not (Test-Path $AgentExe)) {
    Write-Host "Compilando corpsiem-agent.exe (release)..." -ForegroundColor Cyan
    cargo build --release --manifest-path (Join-Path $Root "agent\Cargo.toml")
    if ($LASTEXITCODE -ne 0) { throw "Falha ao compilar corpsiem-agent.exe (cargo exit=$LASTEXITCODE)" }
}

# 2. Garantir launcher .cmd para o configurador desktop
$Launcher = Join-Path $PSScriptRoot "corpsiem-agent-configurator.cmd"
@"
@echo off
start "" pythonw "%~dp0corpsiem_agent_gui.py" %*
if errorlevel 1 python "%~dp0corpsiem_agent_gui.py" %*
"@ | Set-Content -Path $Launcher -Encoding ASCII

# 3. Garantir WiX Toolset v4
if (-not (Get-Command wix -ErrorAction SilentlyContinue)) {
    Write-Host "Instalando WiX Toolset v4 (dotnet tool)..." -ForegroundColor Cyan
    dotnet tool install --global wix --version 4.0.5
}

$MsiPath = Join-Path $OutDir "CorpSIEM-Agent-${Version}-x64.msi"
$WxsPath = Join-Path $PSScriptRoot "Package.wxs"
$GuiPath = Join-Path $Root "tools\agent-configurator\corpsiem_agent_gui.py"
$CfgPath = Join-Path $Root "deploy\agent.config.example.json"

Write-Host "Gerando MSI: $MsiPath" -ForegroundColor Cyan
wix build $WxsPath `
    -arch x64 `
    -d "AgentExePath=$AgentExe" `
    -d "GuiScriptPath=$GuiPath" `
    -d "LauncherCmdPath=$Launcher" `
    -d "ConfigTemplatePath=$CfgPath" `
    -o $MsiPath

# 4. Assinatura Authenticode (SHA-256 + Timestamp)
$SignTool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin" -Recurse -Filter signtool.exe -ErrorAction SilentlyContinue |
    Where-Object { $_.FullName -like "*\x64\signtool.exe" } |
    Sort-Object FullName -Descending |
    Select-Object -First 1

if ($SelfSignedLab -and -not $CertPfx) {
    Write-Host "Gerando certificado autoassinado de laboratorio (Code Signing)..." -ForegroundColor Yellow
    $Cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=CorpSIEM Lab Code Signing" -CertStoreLocation "Cert:\CurrentUser\My" -NotAfter (Get-Date).AddYears(2)
    $CertPfx = Join-Path $OutDir "corpsiem-lab-codesign.pfx"
    $SecPass = ConvertTo-SecureString -String "CorpSIEM-Lab-2026!" -Force -AsPlainText
    Export-PfxCertificate -Cert $Cert -FilePath $CertPfx -Password $SecPass | Out-Null
    $CertPassword = "CorpSIEM-Lab-2026!"
    Export-Certificate -Cert $Cert -FilePath (Join-Path $OutDir "corpsiem-lab-codesign.cer") | Out-Null
    Write-Host "Importe corpsiem-lab-codesign.cer em 'Autoridades de Certificacao Raiz Confiaveis' nas maquinas do dominio (GPO)." -ForegroundColor Yellow
}

if ($AzureKeyVaultUri -and $KeyVaultCertName) {
    if (-not (Get-Command AzureSignTool -ErrorAction SilentlyContinue)) {
        Write-Host "Instalando AzureSignTool (dotnet tool) para assinatura EV / Cloud HSM..." -ForegroundColor Cyan
        dotnet tool install --global AzureSignTool
    }
    Write-Host "Assinando $MsiPath via Cloud HSM / Azure Key Vault ($KeyVaultCertName)..." -ForegroundColor Green
    $azArgs = @(
        "sign",
        "-kvu", $AzureKeyVaultUri,
        "-kvc", $KeyVaultCertName,
        "-tr", $TimestampUrl,
        "-td", "sha256",
        "-fd", "sha256",
        "-d", "CorpSIEM Agent Installer"
    )
    if ($KeyVaultTenantId)     { $azArgs += @("-kvt", $KeyVaultTenantId) }
    if ($KeyVaultClientId)     { $azArgs += @("-kvi", $KeyVaultClientId) }
    if ($KeyVaultClientSecret) { $azArgs += @("-kvs", $KeyVaultClientSecret) }
    $azArgs += $MsiPath
    AzureSignTool @azArgs
    if ($LASTEXITCODE -ne 0) { throw "Falha ao assinar via Azure Key Vault (exit=$LASTEXITCODE)" }
} elseif ($CertPfx -and (Test-Path $CertPfx)) {
    if (-not $SignTool) {
        Write-Warning "signtool.exe nao encontrado (instale Windows SDK). MSI gerado SEM assinatura: $MsiPath"
    } else {
        Write-Host "Assinando $MsiPath com Authenticode (SHA-256)..." -ForegroundColor Green
        $signArgs = @("sign", "/fd", "SHA256", "/f", $CertPfx)
        if ($CertPassword) { $signArgs += @("/p", $CertPassword) }
        if (-not $SelfSignedLab) { $signArgs += @("/tr", $TimestampUrl, "/td", "SHA256") }
        $signArgs += @("/d", "CorpSIEM Agent Installer", $MsiPath)
        & $SignTool.FullName @signArgs
        if ($LASTEXITCODE -ne 0) { throw "Falha ao assinar o MSI (signtool exit=$LASTEXITCODE)" }
        & $SignTool.FullName verify /pa /v $MsiPath
    }
} else {
    Write-Warning "Nenhum certificado informado (-CertPfx ou -SelfSignedLab). MSI gerado sem assinatura: $MsiPath"
}

Write-Host "Concluido: $MsiPath" -ForegroundColor Green
