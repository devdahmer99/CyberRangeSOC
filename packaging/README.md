# Empacotamento — CorpSIEM Agent (`.deb` Linux e `.msi` assinado Windows)

## Linux (`.deb` — Debian / Ubuntu / Kali)
Gerar o pacote localmente:
```bash
./packaging/build-deb.sh 0.3.0 amd64
```
Instalar:
```bash
sudo dpkg -i dist/corpsiem-agent_0.3.0_amd64.deb
sudo apt-get install -f   # garante python3-tk se faltar
sudo corpsiem-agent-configurator
sudo systemctl restart corpsiem-agent
```
O arquivo `/etc/corpsiem-agent/config.json` é marcado como `conffile`, então upgrades **não sobrescrevem** o IP/API Key configurados.

## Windows (`.msi` assinado — WiX v4 + Authenticode)
No Windows com Rust, .NET SDK e Windows SDK (`signtool.exe`):

- **Com certificado comercial OV/EV (`.pfx`):**
  ```powershell
  .\packaging\windows\Build-SignedMsi.ps1 -Version 0.3.0 -CertPfx C:\certs\codesign.pfx -CertPassword "SUA_SENHA"
  ```
- **Para laboratório/domínio AD (certificado autoassinado via GPO):**
  ```powershell
  .\packaging\windows\Build-SignedMsi.ps1 -Version 0.3.0 -SelfSignedLab
  ```
  Importe `dist\corpsiem-lab-codesign.cer` em *Autoridades de Certificação Raiz Confiáveis* via GPO para que o Windows confie no instalador.

## Build automático no GitHub Actions
O workflow [build-installers.yml](../.github/workflows/build-installers.yml) gera o `.deb` e o `.msi` automaticamente. Para assinar em produção na nuvem, cadastre os secrets:
- `WIN_CODESIGN_PFX_BASE64`: arquivo `.pfx` codificado em Base64
- `WIN_CODESIGN_PASSWORD`: senha do `.pfx`
