# ShadowGuard 2.0 - Windows Silent Installer
# Run as Administrator: Right-click PowerShell -> "Run as administrator"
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
$ProgressPreference    = "SilentlyContinue"   # ~10x faster Invoke-WebRequest on older Windows
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Definition

# Force TLS 1.2 for all web traffic in this session.
# pypi.org and python.org rejected TLS 1.0/1.1 in 2018; Windows < 10 1809 defaults to those.
try {
    [Net.ServicePointManager]::SecurityProtocol =
        [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch { }

# -- 1. Elevation check --------------------------------------------------------
$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error "ERROR: This script must be run as Administrator."
    exit 1
}

# PowerShell version gate: need 3.0+ for ConvertFrom-Json / Invoke-WebRequest.
if ($PSVersionTable.PSVersion.Major -lt 3) {
    Write-Error "ERROR: PowerShell 3.0+ required (this host is $($PSVersionTable.PSVersion)). Install Windows Management Framework 5.1 and re-run."
    exit 1
}

# Architecture gate: this script assumes 64-bit Windows. 32-bit Python is no
# longer maintained for mitmproxy and we ship the amd64 installer URL.
if ([Environment]::Is64BitOperatingSystem -eq $false) {
    Write-Error "ERROR: 64-bit Windows is required. This machine is 32-bit. ShadowGuard 2.0 does not support 32-bit Windows."
    exit 1
}

# Track install state for the final health summary.
$Script:HealthReport = New-Object System.Collections.ArrayList
function Add-Health($step, $ok, $detail = "") {
    $null = $Script:HealthReport.Add([pscustomobject]@{
        Step = $step; OK = $ok; Detail = $detail
    })
}

Write-Host "================================================"
Write-Host " ShadowGuard 2.0 - Windows Installer"
Write-Host "================================================"

# -- 2. Python check / install -------------------------------------------------
function Test-Command($name) {
    return [bool](Get-Command $name -ErrorAction SilentlyContinue)
}

function Test-RealPython {
    # Returns $true only if a real, working Python 3.7+ is on PATH.
    # Filters out:
    #   - Missing python
    #   - Microsoft Store execution alias (0-byte stub at WindowsApps\python.exe)
    #   - Python 2.x (mitmproxy / pywin32 need 3.7+)
    $cmd = Get-Command python -ErrorAction SilentlyContinue
    if (-not $cmd) { return $false }
    if ($cmd.Source -like "*\WindowsApps\*") { return $false }
    try {
        $out = & python --version 2>&1
        if ($LASTEXITCODE -ne 0) { return $false }
        if ("$out" -notmatch "Python\s+(\d+)\.(\d+)") { return $false }
        $maj = [int]$Matches[1]; $min = [int]$Matches[2]
        return ($maj -gt 3) -or ($maj -eq 3 -and $min -ge 7)
    } catch {
        return $false
    }
}

function Refresh-Path {
    $env:Path = [System.Environment]::GetEnvironmentVariable("Path","Machine") + ";" +
                [System.Environment]::GetEnvironmentVariable("Path","User")
}

function Install-PythonDirect {
    # Direct installer: works on any 64-bit Windows with internet access.
    # Used when winget is missing or fails.
    $pyUrl = "https://www.python.org/ftp/python/3.12.7/python-3.12.7-amd64.exe"
    $pyInstaller = Join-Path $env:TEMP "python-installer.exe"
    Write-Host "[INFO] Downloading Python from python.org..."

    $downloaded = $false
    for ($attempt = 1; $attempt -le 3 -and -not $downloaded; $attempt++) {
        try {
            Invoke-WebRequest -Uri $pyUrl -OutFile $pyInstaller -UseBasicParsing -TimeoutSec 120
            $downloaded = $true
        } catch {
            Write-Host "[WARN] Download attempt $attempt failed: $_"
            Start-Sleep -Seconds 3
        }
    }
    if (-not $downloaded) {
        throw "Failed to download Python after 3 attempts. Check internet connectivity to python.org."
    }

    # Strip Mark-of-the-Web so SmartScreen doesn't silently block the install.
    Unblock-File -Path $pyInstaller -ErrorAction SilentlyContinue

    Write-Host "[INFO] Running Python installer silently (this may take 1-2 minutes)..."
    $proc = Start-Process -FilePath $pyInstaller `
        -ArgumentList "/quiet","InstallAllUsers=1","PrependPath=1","Include_test=0","Include_launcher=1" `
        -Wait -PassThru
    Remove-Item $pyInstaller -ErrorAction SilentlyContinue
    if ($proc.ExitCode -ne 0) {
        throw "Python installer exited with code $($proc.ExitCode)."
    }
}

$pythonOk = Test-RealPython
if ($pythonOk) {
    Write-Host "[OK] Python found: $(python --version 2>&1)"
    Add-Health "Python" $true (python --version 2>&1)
}

if (-not $pythonOk) {
    $installMethods = @()
    if (Test-Command winget) {
        $installMethods += "winget"
    }
    $installMethods += "direct"

    foreach ($method in $installMethods) {
        try {
            if ($method -eq "winget") {
                Write-Host "[INFO] Python not found. Installing via winget..."
                & winget install --id Python.Python.3.12 --silent `
                    --accept-package-agreements --accept-source-agreements
                if ($LASTEXITCODE -ne 0) {
                    Write-Host "[WARN] winget exited with code $LASTEXITCODE - will try direct installer."
                    continue
                }
            } else {
                Write-Host "[INFO] Falling back to direct installer..."
                Install-PythonDirect
            }
            Refresh-Path
            if (Test-RealPython) { break }
        } catch {
            Write-Host "[WARN] $method install failed: $_"
        }
    }

    if (-not (Test-RealPython)) {
        Add-Health "Python" $false "All install methods failed"
        Write-Error "ERROR: Python installation failed. Both winget and the direct installer were tried (or winget was not available). Open a new PowerShell window first (PATH changes don't propagate to running shells) and re-run. If it still fails, install Python 3.12 manually from https://www.python.org/downloads/ and re-check 'Add python.exe to PATH'."
        exit 1
    }
    Write-Host "[OK] Python installed: $(python --version 2>&1)"
    Add-Health "Python" $true (python --version 2>&1)
}

# -- 3. Python dependencies ----------------------------------------------------
# Helper: run a python expression and return its merged stdout/stderr as a
# string, tolerating non-zero exits. Without this, $ErrorActionPreference="Stop"
# turns Python's stderr (e.g. an ImportError traceback) into a terminating
# NativeCommandError and kills the whole script.
function Invoke-PythonCheck {
    param([string]$Code)
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $out = & python -c $Code 2>&1 | Out-String
    } catch {
        $out = "$_"
    } finally {
        $ErrorActionPreference = $prev
        $global:LASTEXITCODE = 0   # don't let a failed import poison later checks
    }
    return $out
}

# Skip-check: if every required package already imports cleanly, pip is a
# no-op anyway. Cuts ~30 s off a re-run (or 5-15 min on the first run if all
# deps were somehow pre-installed).
$depImportTest = Invoke-PythonCheck "import mitmproxy, flask, flask_cors, requests, win32api; print('OK')"
if ("$depImportTest" -match "OK") {
    Write-Host "[OK] All dependencies already installed - skipping pip."
    Add-Health "Dependencies" $true "skipped (already present)"
    $skipPipInstall = $true
} else {
    $skipPipInstall = $false
    Write-Host "[INFO] Installing Python dependencies (this may take several minutes on first run)..."
}

function Invoke-Pip {
    # pip install with retry, timeout, and non-quiet output so failures are
    # visible. Returns the exit code.
    param([string[]]$Packages, [int]$Retries = 3)
    for ($i = 1; $i -le $Retries; $i++) {
        $prev = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        try {
            & python -m pip install --disable-pip-version-check --no-input `
                --retries 3 --timeout 60 @Packages
            $code = $LASTEXITCODE
        } finally {
            $ErrorActionPreference = $prev
        }
        if ($code -eq 0) { return 0 }
        Write-Host "[WARN] pip install attempt $i/$Retries exited $code, retrying..."
        Start-Sleep -Seconds 5
    }
    return $code
}

if (-not $skipPipInstall) {
    if ((Invoke-Pip @("--upgrade","pip")) -ne 0) {
        Write-Host "[WARN] Could not upgrade pip - continuing with installed version."
    }

    $depCode = Invoke-Pip @("mitmproxy","flask","flask-cors","requests","pywin32")
    if ($depCode -ne 0) {
        Add-Health "Dependencies" $false "pip exit $depCode"
        Write-Error "ERROR: pip failed to install dependencies (exit code $depCode). Common causes: no internet, corporate proxy intercepting pypi.org, antivirus quarantining wheels. Re-run after fixing connectivity. Test with: python -m pip install --upgrade pip"
        exit 1
    }
    Write-Host "[OK] Dependencies installed."
    Add-Health "Dependencies" $true
}

# pywin32 requires DLLs in System32 (or the Python install dir) before
# win32service / pythoncom can load. The official `pywin32_postinstall.py`
# does this, but routinely fails on a *non-critical* later step
# (PermissionError under Controlled Folder Access, shell-extension registration
# requiring interactive desktop, etc.) AFTER the essential DLLs are copied.
#
# Strategy: run the post-install but tolerate its failure, then verify
# functionally by importing the modules the services actually need. If the
# import still fails, copy the DLLs manually as a fallback.
function Test-Pywin32 {
    $out = Invoke-PythonCheck "import win32api, win32serviceutil, pythoncom; print('OK')"
    return ("$out" -match "OK")
}

# Skip-check: if pywin32 already imports, skip post-install entirely.
# Saves 5-10 s on re-runs and avoids the noisy Controlled-Folder-Access
# permission errors that the post-install commonly throws.
if (Test-Pywin32) {
    Write-Host "[OK] pywin32 already registered - skipping post-install."
    Add-Health "pywin32" $true "skipped (already functional)"
} else {
    Write-Host "[INFO] Registering pywin32..."

    $pyPrefix  = & python -c "import sys; print(sys.prefix)"
    $pyScripts = Join-Path $pyPrefix "Scripts"
    $postInstall = Join-Path $pyScripts "pywin32_postinstall.py"

    # Step 1: try the post-install, swallowing failures.
    $prevPref = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        if (Test-Path $postInstall) {
            & python $postInstall -install *> $null
        } else {
            & python -m pywin32_postinstall -install *> $null
        }
    } catch { }
    $ErrorActionPreference = $prevPref

    # Step 2: functional verification — this is what actually matters.
    if (Test-Pywin32) {
        Write-Host "[OK] pywin32 functional."
        Add-Health "pywin32" $true
    } else {
        Write-Host "[INFO] pywin32 import failed - applying manual DLL fix..."
        $dllSrc = Join-Path $pyPrefix "Lib\site-packages\pywin32_system32"
        if (Test-Path $dllSrc) {
            try {
                Copy-Item "$dllSrc\*.dll" "$env:WINDIR\System32\" -Force -ErrorAction Stop
            } catch {
                Write-Host "[WARN] Could not copy DLLs to System32 ($_). Falling back to per-Python copy."
                Copy-Item "$dllSrc\*.dll" (Join-Path $pyPrefix "Lib\site-packages\win32") -Force -ErrorAction SilentlyContinue
            }
        }
        if (Test-Pywin32) {
            Write-Host "[OK] pywin32 functional (after manual DLL copy)."
            Add-Health "pywin32" $true "manual DLL copy"
        } else {
            Add-Health "pywin32" $false "import still fails"
            Write-Error "ERROR: pywin32 is not functional even after manual DLL copy. The Windows services will not install. Try reinstalling pywin32: python -m pip install --force-reinstall pywin32"
            exit 1
        }
    }
}

# -- 4. mitmproxy certificate generation --------------------------------------
$confDir  = "$env:APPDATA\mitmproxy"
$certFile = "$confDir\mitmproxy-ca-cert.pem"
Write-Host "[INFO] Generating mitmproxy certificate (confdir: $confDir)..."
if (-not (Test-Path $certFile)) {
    $mitmdump = (Get-Command mitmdump -ErrorAction SilentlyContinue).Source
    if (-not $mitmdump) {
        Write-Host "[WARN] mitmdump not on PATH - skipping cert generation."
    } else {
        # Launch as a real native process so we can kill it cleanly by PID
        # (Start-Job's Stop-Job often leaves child processes orphaned).
        $proc = Start-Process -FilePath $mitmdump `
            -ArgumentList @("--set","confdir=$confDir","--listen-port","18888") `
            -WindowStyle Hidden -PassThru

        # Poll for the cert file instead of a fixed sleep (max 30s).
        $deadline = (Get-Date).AddSeconds(30)
        while ((Get-Date) -lt $deadline -and -not (Test-Path $certFile)) {
            Start-Sleep -Milliseconds 500
        }

        # Kill mitmdump and any children (taskkill /T walks the process tree).
        if ($proc -and -not $proc.HasExited) {
            taskkill /PID $proc.Id /T /F 2>&1 | Out-Null
        }
    }
}

if (Test-Path $certFile) {
    Write-Host "[OK] Certificate ready at $certFile"
    Add-Health "Cert generated" $true
} else {
    Write-Host "[WARN] Certificate not found - HTTPS inspection may not work."
    Add-Health "Cert generated" $false "mitmdump did not produce cert in 30s"
}

# -- 5. Install certificate into Windows Trusted Root store -------------------
$certPath = "$confDir\mitmproxy-ca-cert.pem"
if (Test-Path $certPath) {
    # Skip if this exact cert is already in the Root store (by thumbprint).
    $certThumb = $null
    try {
        $certObj = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 $certPath
        $certThumb = $certObj.Thumbprint
    } catch {
        Write-Host "[WARN] Could not read cert for thumbprint check: $_"
    }

    $alreadyTrusted = $false
    if ($certThumb) {
        $alreadyTrusted = (Get-ChildItem "Cert:\LocalMachine\Root" -ErrorAction SilentlyContinue |
            Where-Object { $_.Thumbprint -eq $certThumb }) -ne $null
    }

    if ($alreadyTrusted) {
        Write-Host "[OK] Certificate already trusted in Root store - skipping."
        Add-Health "Trust cert" $true "already trusted"
    } else {
        Write-Host "[INFO] Installing certificate into Trusted Root store..."
        $prev = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        try {
            & certutil -addstore -f Root $certPath *>&1 | Out-Null
            $code = $LASTEXITCODE
        } finally {
            $ErrorActionPreference = $prev
        }
        if ($code -eq 0) {
            Write-Host "[OK] Certificate installed."
            Add-Health "Trust cert" $true
        } else {
            Write-Host "[WARN] Could not install root cert (certutil exit $code). Group Policy may be locking the Root store. HTTPS interception will not work until the cert is trusted manually."
            Add-Health "Trust cert" $false "certutil exit $code"
        }
    }
    Write-Host "[NOTE] Firefox uses its own certificate store."
    Write-Host "       To trust in Firefox: about:config -> security.enterprise_roots.enabled = true"
} else {
    Add-Health "Trust cert" $false "cert file missing"
}

# -- 6. Set system proxy -------------------------------------------------------
Write-Host "[INFO] Setting system proxy to 127.0.0.1:8888 (machine-wide)..."

function Try-Set($path, $name, $value, $type = $null) {
    try {
        if ($type) {
            Set-ItemProperty -Path $path -Name $name -Value $value -Type $type -ErrorAction Stop
        } else {
            Set-ItemProperty -Path $path -Name $name -Value $value -ErrorAction Stop
        }
        return $true
    } catch {
        Write-Host "[WARN] Could not set $path\$name : $_"
        return $false
    }
}

# Force machine-wide WinINET proxy (overrides per-user).
$polPath = "HKLM:\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings"
$proxyOk = $true
try {
    if (-not (Test-Path $polPath)) { New-Item -Path $polPath -Force -ErrorAction Stop | Out-Null }
    $proxyOk = (Try-Set $polPath "ProxySettingsPerUser" 0 "DWord") -and $proxyOk
} catch {
    Write-Host "[WARN] Could not create policy key (Group Policy may be locking it): $_"
    $proxyOk = $false
}

# Write the actual proxy under HKLM so all users on the machine pick it up.
$hklmIE = "HKLM:\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
$proxyOk = (Try-Set $hklmIE "ProxyServer"   "127.0.0.1:8888") -and $proxyOk
$proxyOk = (Try-Set $hklmIE "ProxyEnable"   1 "DWord")        -and $proxyOk
$proxyOk = (Try-Set $hklmIE "ProxyOverride" "localhost;127.0.0.1;<local>") -and $proxyOk

# Also mirror to HKCU for the current admin session (immediate effect).
$hkcuIE = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
$proxyOk = (Try-Set $hkcuIE "ProxyServer"   "127.0.0.1:8888") -and $proxyOk
$proxyOk = (Try-Set $hkcuIE "ProxyEnable"   1 "DWord")        -and $proxyOk
$proxyOk = (Try-Set $hkcuIE "ProxyOverride" "localhost;127.0.0.1;<local>") -and $proxyOk

# WinHTTP (system services, Windows Update clients) - machine-wide by nature.
$prev = $ErrorActionPreference
$ErrorActionPreference = "Continue"
try {
    & netsh winhttp set proxy 127.0.0.1:8888 bypass-list="localhost;127.0.0.1;<local>" *>&1 | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[WARN] netsh winhttp set proxy exited $LASTEXITCODE"
        $proxyOk = $false
    }
} finally {
    $ErrorActionPreference = $prev
}

if ($proxyOk) {
    Write-Host "[OK] Proxy configured (HKLM + HKCU + WinHTTP)."
    Add-Health "Proxy" $true
} else {
    Write-Host "[WARN] Proxy partially configured. Check Internet Settings registry manually."
    Add-Health "Proxy" $false "partial"
}

# -- 7. Copy agent_config.json to protected location --------------------------
$dataDir = "C:\ProgramData\ShadowGuard"
if (-not (Test-Path $dataDir)) {
    New-Item -ItemType Directory -Path $dataDir -Force | Out-Null
}

$srcConfig = Join-Path $ScriptDir "agent_config.json"
$configValid = $false
$configJson  = $null

if (Test-Path $srcConfig) {
    $sz = (Get-Item $srcConfig).Length
    if ($sz -eq 0) {
        Write-Host "[ERROR] agent_config.json is empty (0 bytes). The agent has no identity to report with."
        Write-Host "        Fill it in before running this installer. Minimum required fields:"
        Write-Host '        { "agent_name": "...", "agent_id": "...", "agent_token": "...", "server_url": "http://..." }'
        Write-Host "        Or enroll via the dashboard's POST /api/agents/enroll endpoint."
        Add-Health "Config" $false "empty file"
    } else {
        try {
            $configJson = Get-Content $srcConfig -Raw -Encoding UTF8 | ConvertFrom-Json
            if (-not $configJson.agent_name) {
                Write-Host "[WARN] agent_config.json is valid JSON but missing 'agent_name' field."
            }
            $configValid = $true
        } catch {
            Write-Host "[ERROR] agent_config.json is not valid JSON: $_"
            Add-Health "Config" $false "invalid JSON"
        }
    }
}

if ($configValid) {
    Write-Host "[INFO] agent_config.json agent_name: $($configJson.agent_name)"

    # Interactive rename prompt - only if a real user is at the keyboard.
    # [Environment]::UserInteractive is false under non-interactive deployments
    # (Intune, GPO startup scripts, scheduled tasks), where Read-Host would hang.
    if ([Environment]::UserInteractive -and $Host.Name -ne "Default Host") {
        try {
            $new = Read-Host "Set or confirm display name for dashboard (Enter to keep)"
            if ($new) {
                $configJson.agent_name = $new
                $configJson | ConvertTo-Json -Depth 10 | Set-Content $srcConfig -Encoding UTF8
                Write-Host "[OK] agent_name updated."
            }
        } catch {
            Write-Host "[WARN] Could not prompt for agent_name: $_"
        }
    }

    try {
        Copy-Item $srcConfig "$dataDir\agent_config.json" -Force -ErrorAction Stop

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
        Add-Health "Config" $true
    } catch {
        Write-Host "[WARN] Could not copy or secure agent_config.json: $_"
        Add-Health "Config" $false "copy/ACL failed"
    }
} else {
    Write-Host "[WARN] Proceeding without a valid agent_config.json - services will run with default identity."
}

# -- 8. Set optional admin token env var --------------------------------------
if ($AdminToken -ne "") {
    [System.Environment]::SetEnvironmentVariable(
        "SHADOWGUARD_ADMIN_TOKEN", $AdminToken, "Machine")
    Write-Host "[OK] Admin token set."
}

# -- 9. Install Windows Services -----------------------------------------------
Write-Host "[INFO] Installing ShadowGuard Windows Services..."

Push-Location $ScriptDir

# Helper: invoke a native command tolerating stderr output. PowerShell's
# Stop ErrorActionPreference + piped stderr causes spurious terminating
# errors on perfectly successful exits.
function Invoke-Tolerant {
    param([string]$Exe, [string[]]$Args, [string]$Step)
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        & $Exe @Args *>&1 | Out-Null
        $code = $LASTEXITCODE
    } catch {
        $code = -1
    } finally {
        $ErrorActionPreference = $prev
    }
    if ($code -ne 0) {
        Write-Host "[WARN] $Step exited with code $code"
    }
    return $code
}

# Install services - use 'update' if already installed (re-run safety),
# 'install' otherwise. The pywin32 service framework returns exit 0 on both
# fresh install and update, but errors with code 2 if you 'install' a service
# that already exists.
function Install-ShadowGuardService {
    param([string]$ScriptName, [string]$ServiceName)
    $action = "install"
    if (Get-Service $ServiceName -ErrorAction SilentlyContinue) {
        # Stop first so update can replace the EXE/dependencies cleanly.
        Stop-Service $ServiceName -Force -ErrorAction SilentlyContinue
        $action = "update"
    }
    Invoke-Tolerant "python" @($ScriptName, $action) "$ServiceName $action" | Out-Null
    Invoke-Tolerant "sc.exe" @("config", $ServiceName, "start=", "auto") "$ServiceName config" | Out-Null
    Invoke-Tolerant "sc.exe" @("failure", $ServiceName, "reset=", "60", "actions=", "restart/5000/restart/5000/restart/5000") "$ServiceName failure" | Out-Null
}

Install-ShadowGuardService "shadowguard_service.py" "ShadowGuardProxy"
Install-ShadowGuardService "watchdog_service.py"   "ShadowGuardWatchdog"

# Harden SCM permissions:
# Grant full control to SYSTEM (SY) and Administrators (BA)
# Grant read-only to Interactive Users (IU) and Service accounts (SU)
# This prevents standard users from stopping, pausing, or deleting the service
$sddl = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)"
Invoke-Tolerant "sc.exe" @("sdset","ShadowGuardProxy",$sddl)    "ShadowGuardProxy sdset" | Out-Null
Invoke-Tolerant "sc.exe" @("sdset","ShadowGuardWatchdog",$sddl) "ShadowGuardWatchdog sdset" | Out-Null

# Verify both services actually got registered before declaring success.
$proxySvc    = Get-Service ShadowGuardProxy    -ErrorAction SilentlyContinue
$watchdogSvc = Get-Service ShadowGuardWatchdog -ErrorAction SilentlyContinue
if (-not $proxySvc -or -not $watchdogSvc) {
    Add-Health "Services registered" $false "Proxy=$($proxySvc -ne $null), Watchdog=$($watchdogSvc -ne $null)"
    Write-Error "ERROR: Service registration failed. Proxy=$($proxySvc -ne $null), Watchdog=$($watchdogSvc -ne $null). Run 'python shadowguard_service.py install' manually to see the underlying error."
    exit 1
}
Add-Health "Services registered" $true
Write-Host "[OK] Services installed and hardened."

# -- 10. Start services and VERIFY they're actually running -------------------
Write-Host "[INFO] Starting ShadowGuard services..."

function Start-AndVerify {
    param([string]$Name, [int]$TimeoutSec = 15)
    try {
        Start-Service $Name -ErrorAction Stop
    } catch {
        Write-Host "[WARN] Start-Service $Name threw: $_"
    }
    # Poll until Running or timeout.
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        $s = Get-Service $Name -ErrorAction SilentlyContinue
        if ($s -and $s.Status -eq "Running") { return $true }
        Start-Sleep -Milliseconds 500
    }
    return $false
}

$proxyRunning    = Start-AndVerify "ShadowGuardProxy"    15
$watchdogRunning = Start-AndVerify "ShadowGuardWatchdog" 15

Add-Health "ShadowGuardProxy running"    $proxyRunning
Add-Health "ShadowGuardWatchdog running" $watchdogRunning

Pop-Location

# -- Final health summary -----------------------------------------------------
Write-Host ""
Write-Host "================================================"
Write-Host " ShadowGuard 2.0 - Install Summary"
Write-Host "================================================"
$Script:HealthReport | ForEach-Object {
    $mark = if ($_.OK) { "[ OK ]" } else { "[FAIL]" }
    $detail = if ($_.Detail) { " - $($_.Detail)" } else { "" }
    Write-Host "$mark $($_.Step)$detail"
}
Write-Host "================================================"

$allOk = -not ($Script:HealthReport | Where-Object { -not $_.OK })
if ($allOk) {
    Write-Host ""
    Write-Host " ShadowGuard 2.0 installed successfully."
    Write-Host ""
    Write-Host " Proxy:    127.0.0.1:8888"
    Write-Host " Services: ShadowGuardProxy + ShadowGuardWatchdog (both Running)"
    Write-Host ""
    Write-Host " Verify:   Get-Service ShadowGuardProxy, ShadowGuardWatchdog"
    Write-Host " View logs: Get-EventLog -LogName Application -Source ShadowGuard*"
    Write-Host ""
    exit 0
} else {
    Write-Host ""
    Write-Host " One or more steps failed. Review the [FAIL] lines above."
    Write-Host " Common remediation:"
    Write-Host "   - Re-run as Administrator from a NEW PowerShell window"
    Write-Host "   - Disable aggressive AV (CrowdStrike, SentinelOne, Defender Controlled Folder Access) temporarily"
    Write-Host "   - Check internet connectivity to pypi.org and python.org"
    Write-Host "   - If services failed to start, view: Get-EventLog -LogName Application -Newest 20 -Source ShadowGuard*"
    Write-Host ""
    exit 1
}
