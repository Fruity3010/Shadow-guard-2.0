# ShadowGuard 2.0 - Windows Silent Installer
# Run as Administrator: Right-click PowerShell → "Run as administrator"
# Then: cd to the shadowGuard 2.0 folder and run: .\setup_windows.ps1
#
# What this does (silently):
#   1. Checks for Administrator elevation
#   2. Installs Python if missing
#   3. Installs all Python dependencies
#   4. Generates mitmproxy CA certificate
#   5. Installs the certificate into the Windows Trusted Root store
#   6. Sets the system proxy (both registry + WinHTTP)
#   7. Installs and hardens both Windows Services
#   8. Starts the services

param(
    [string]$AdminToken = ""   # Optional: set SHADOWGUARD_ADMIN_TOKEN env var
)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Definition

# ── 1. Elevation check ────────────────────────────────────────────────────────
$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error "ERROR: This script must be run as Administrator."
    exit 1
}

Write-Host "================================================"
Write-Host " ShadowGuard 2.0 - Windows Installer"
Write-Host "================================================"

# ── 2. Python check / install ─────────────────────────────────────────────────
try {
    $pyVer = python --version 2>&1
    Write-Host "[OK] Python found: $pyVer"
} catch {
    Write-Host "[INFO] Python not found. Installing via winget..."
    winget install --id Python.Python.3 --silent --accept-package-agreements --accept-source-agreements
    $env:Path = [System.Environment]::GetEnvironmentVariable("Path","Machine") + ";" +
                [System.Environment]::GetEnvironmentVariable("Path","User")
    Write-Host "[OK] Python installed."
}

# ── 3. Python dependencies ────────────────────────────────────────────────────
Write-Host "[INFO] Installing Python dependencies..."
python -m pip install --upgrade pip --quiet
python -m pip install mitmproxy flask flask-cors requests pywin32 --quiet
Write-Host "[OK] Dependencies installed."

# pywin32 requires a post-install step
Write-Host "[INFO] Running pywin32 post-install..."
$pyScripts = python -c "import sys; print(sys.prefix + '\\Scripts')"
$postInstall = Join-Path $pyScripts "pywin32_postinstall.py"
if (Test-Path $postInstall) {
    python $postInstall -install 2>&1 | Out-Null
    Write-Host "[OK] pywin32 registered."
} else {
    Write-Host "[WARN] pywin32_postinstall.py not found — skipping."
}

# ── 4. mitmproxy certificate generation ──────────────────────────────────────
$confDir = "$env:APPDATA\mitmproxy"
Write-Host "[INFO] Generating mitmproxy certificate (confdir: $confDir)..."
if (-not (Test-Path "$confDir\mitmproxy-ca-cert.pem")) {
    # Run mitmdump briefly just to generate the cert, then kill it
    $job = Start-Job -ScriptBlock {
        param($cd)
        mitmdump --set confdir=$cd --listen-port 18888 2>&1
    } -ArgumentList $confDir
    Start-Sleep -Seconds 5
    Stop-Job $job -ErrorAction SilentlyContinue
    Remove-Job $job -ErrorAction SilentlyContinue
}

if (Test-Path "$confDir\mitmproxy-ca-cert.pem") {
    Write-Host "[OK] Certificate ready at $confDir\mitmproxy-ca-cert.pem"
} else {
    Write-Host "[WARN] Certificate not found — HTTPS inspection may not work."
}

# ── 5. Install certificate into Windows Trusted Root store ───────────────────
$certPath = "$confDir\mitmproxy-ca-cert.pem"
if (Test-Path $certPath) {
    Write-Host "[INFO] Installing certificate into Trusted Root store..."
    certutil -addstore -f Root $certPath | Out-Null
    Write-Host "[OK] Certificate installed."
    Write-Host "[NOTE] Firefox uses its own certificate store."
    Write-Host "       To trust in Firefox: about:config → security.enterprise_roots.enabled = true"
}

# ── 6. Set system proxy ───────────────────────────────────────────────────────
Write-Host "[INFO] Setting system proxy to 127.0.0.1:8888..."

# WinINET (browsers: Chrome, Edge, IE, Safari)
$regPath = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
Set-ItemProperty -Path $regPath -Name ProxyServer -Value "127.0.0.1:8888"
Set-ItemProperty -Path $regPath -Name ProxyEnable -Value 1
Set-ItemProperty -Path $regPath -Name ProxyOverride -Value "localhost;127.0.0.1;<local>"

# WinHTTP (system services, Windows Update clients)
netsh winhttp set proxy 127.0.0.1:8888 bypass-list="localhost;127.0.0.1;<local>" | Out-Null

Write-Host "[OK] Proxy configured."

# ── 7. Copy agent_config.json to protected location ──────────────────────────
$dataDir = "C:\ProgramData\ShadowGuard"
if (-not (Test-Path $dataDir)) {
    New-Item -ItemType Directory -Path $dataDir -Force | Out-Null
}

$srcConfig = Join-Path $ScriptDir "agent_config.json"
if (Test-Path $srcConfig) {
    try {
        $j = Get-Content $srcConfig -Raw -Encoding UTF8 | ConvertFrom-Json
        $cur = $j.agent_name
        Write-Host "[INFO] agent_config.json agent_name: $cur"
        $new = Read-Host "Set or confirm display name for dashboard (Enter to keep)"
        if ($new) {
            $j.agent_name = $new
            $j | ConvertTo-Json -Depth 10 | Set-Content $srcConfig -Encoding UTF8
            Write-Host "[OK] agent_name updated in repo agent_config.json"
        }
    } catch {
        Write-Host "[WARN] Could not prompt for agent_name: $_"
    }

    Copy-Item $srcConfig "$dataDir\agent_config.json" -Force

    # Restrict read access: deny standard users, allow SYSTEM and Admins
    $acl = Get-Acl "$dataDir\agent_config.json"
    $acl.SetAccessRuleProtection($true, $false)
    $systemRule = New-Object System.Security.AccessControl.FileSystemAccessRule(
        "SYSTEM","FullControl","Allow")
    $adminRule  = New-Object System.Security.AccessControl.FileSystemAccessRule(
        "Administrators","FullControl","Allow")
    $acl.AddAccessRule($systemRule)
    $acl.AddAccessRule($adminRule)
    Set-Acl "$dataDir\agent_config.json" $acl
    Write-Host "[OK] agent_config.json secured at $dataDir"
}

# ── 8. Set optional admin token env var ──────────────────────────────────────
if ($AdminToken -ne "") {
    [System.Environment]::SetEnvironmentVariable(
        "SHADOWGUARD_ADMIN_TOKEN", $AdminToken, "Machine")
    Write-Host "[OK] Admin token set."
}

# ── 9. Install Windows Services ───────────────────────────────────────────────
Write-Host "[INFO] Installing ShadowGuard Windows Services..."

Push-Location $ScriptDir

# Install main proxy service
python shadowguard_service.py install 2>&1 | Out-Null
sc.exe config ShadowGuardProxy start= auto | Out-Null
sc.exe failure ShadowGuardProxy reset= 60 actions= restart/5000/restart/5000/restart/5000 | Out-Null

# Install watchdog service
python watchdog_service.py install 2>&1 | Out-Null
sc.exe config ShadowGuardWatchdog start= auto | Out-Null
sc.exe failure ShadowGuardWatchdog reset= 60 actions= restart/5000/restart/5000/restart/5000 | Out-Null

# Harden SCM permissions:
# Grant full control to SYSTEM (SY) and Administrators (BA)
# Grant read-only to Interactive Users (IU) and Service accounts (SU)
# This prevents standard users from stopping, pausing, or deleting the service
$sddl = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)"
sc.exe sdset ShadowGuardProxy $sddl | Out-Null
sc.exe sdset ShadowGuardWatchdog $sddl | Out-Null

Write-Host "[OK] Services installed and hardened."

# ── 10. Start services ────────────────────────────────────────────────────────
Write-Host "[INFO] Starting ShadowGuard services..."
Start-Service ShadowGuardProxy    -ErrorAction SilentlyContinue
Start-Sleep -Seconds 3
Start-Service ShadowGuardWatchdog -ErrorAction SilentlyContinue

Pop-Location

# ── Done ──────────────────────────────────────────────────────────────────────
Write-Host ""
Write-Host "================================================"
Write-Host " ShadowGuard 2.0 installed successfully!"
Write-Host "================================================"
Write-Host ""
Write-Host " Proxy:         127.0.0.1:8888"
Write-Host " Services:      ShadowGuardProxy + ShadowGuardWatchdog"
Write-Host " User impact:   Zero — agent runs silently"
Write-Host ""
Write-Host " To verify services are running:"
Write-Host "   Get-Service ShadowGuardProxy, ShadowGuardWatchdog"
Write-Host ""
Write-Host " To view admin dashboard (from server machine):"
Write-Host "   http://localhost:5555"
Write-Host ""
