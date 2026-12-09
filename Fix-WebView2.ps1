<#
.SYNOPSIS
    Repairs registry/service/file changes that block the Microsoft Edge WebView2
    Runtime, and optionally installs it.

.DESCRIPTION
    Companion to Win11-EdgeBGone. Edge removal scripts (and some "debloat" tools)
    often break WebView2 because it is installed and updated by Microsoft Edge
    Update. This script:

      REPAIR
        - Finds and removes EdgeUpdate policy values that block WebView2
          (InstallDefault=0, UpdateDefault=0, Install/Update{WebView2}=0)
        - Optionally keeps Edge itself blocked (default) while allowing WebView2
        - Re-enables the Edge Update services (edgeupdate, edgeupdatem)
        - Restores MicrosoftEdgeUpdate.exe if it was renamed to .bak
        - Backs up every policy key to a .reg file before touching it

      INSTALL
        - Downloads the official Evergreen Bootstrapper from Microsoft,
          verifies its digital signature, and installs silently
        - Falls back to the Evergreen Standalone installer, then to winget
        - Can also install from a local/offline installer (-InstallerPath)

.PARAMETER Action
    Menu (default), Status, Repair, Install, or All (Repair + Install).

.PARAMETER InstallerPath
    Path to a local WebView2 installer (bootstrapper or standalone .exe).

.PARAMETER AllowEdge
    Also lift the block on Edge itself. By default, if you had blocked all
    EdgeUpdate installs, Edge stays blocked and only WebView2 is allowed.

.PARAMETER Force
    Reinstall WebView2 even if it already appears to be installed.

.PARAMETER NoPause
    Do not wait for Enter at the end (for scripted use).

.EXAMPLE
    .\Fix-WebView2.ps1
    Interactive menu.

.EXAMPLE
    .\Fix-WebView2.ps1 -Action All -NoPause
    Repair blocks and install WebView2 without prompts.
#>
[CmdletBinding()]
param(
    [ValidateSet('Menu', 'Status', 'Repair', 'Install', 'All')]
    [string]$Action = 'Menu',
    [string]$InstallerPath,
    [switch]$AllowEdge,
    [switch]$Force,
    [switch]$NoPause
)

$ErrorActionPreference = 'Stop'
$ProgressPreference    = 'SilentlyContinue'

# ----------------------------------------------------------------------------
# Constants
# ----------------------------------------------------------------------------
$WV2Guid  = '{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}'   # WebView2 Runtime
$EdgeGuid = '{56EB18F8-B008-4CBD-B6D2-8C97FE7E9062}'   # Edge Stable

$Urls = @{
    Bootstrapper = 'https://go.microsoft.com/fwlink/p/?LinkId=2124703'
    StandaloneX64   = 'https://go.microsoft.com/fwlink/?linkid=2124701'
    StandaloneX86   = 'https://go.microsoft.com/fwlink/?linkid=2099617'
    StandaloneARM64 = 'https://go.microsoft.com/fwlink/?linkid=2099616'
}

$PolicyRoots = @(
    'HKLM:\SOFTWARE\Policies\Microsoft\EdgeUpdate',
    'HKLM:\SOFTWARE\WOW6432Node\Policies\Microsoft\EdgeUpdate',
    'HKCU:\SOFTWARE\Policies\Microsoft\EdgeUpdate'
)

$ClientKeys = @(
    "HKLM:\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\$WV2Guid",
    "HKLM:\SOFTWARE\Microsoft\EdgeUpdate\Clients\$WV2Guid",
    "HKCU:\SOFTWARE\Microsoft\EdgeUpdate\Clients\$WV2Guid"
)

$WorkDir = Join-Path $env:TEMP 'WebView2Fix'

# ----------------------------------------------------------------------------
# Output helpers
# ----------------------------------------------------------------------------
function Write-Step($m) { Write-Host "`n>> $m" -ForegroundColor Yellow }
function Write-Ok($m)   { Write-Host "   [OK]   $m" -ForegroundColor Green }
function Write-Info($m) { Write-Host "   [..]   $m" -ForegroundColor Gray }
function Write-Warn2($m){ Write-Host "   [WARN] $m" -ForegroundColor DarkYellow }
function Write-Bad($m)  { Write-Host "   [FAIL] $m" -ForegroundColor Red }

# ----------------------------------------------------------------------------
# Elevation / 64-bit handling
# ----------------------------------------------------------------------------
function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    return ([Security.Principal.WindowsPrincipal]$id).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}

$ScriptBound = $PSBoundParameters   # capture at script scope for relaunching

function Get-ScriptArgs([switch]$Quote) {
    $file = if ($Quote) { "`"$PSCommandPath`"" } else { $PSCommandPath }
    $list = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $file)
    foreach ($k in $ScriptBound.Keys) {
        $v = $ScriptBound[$k]
        if ($v -is [System.Management.Automation.SwitchParameter]) {
            if ($v.IsPresent) { $list += "-$k" }
        } else {
            $list += "-$k"
            $list += $(if ($Quote) { "`"$v`"" } else { "$v" })
        }
    }
    return $list
}

if (-not $PSCommandPath) {
    Write-Host 'Please save this as a .ps1 file and run it, rather than pasting it.' -ForegroundColor Red
    return
}

if (-not (Test-IsAdmin)) {
    Write-Host 'Administrator rights are required. Requesting elevation...' -ForegroundColor Cyan
    try {
        Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList (Get-ScriptArgs -Quote)
    } catch {
        Write-Host 'Elevation was cancelled or failed. Run this script as Administrator.' -ForegroundColor Red
    }
    return
}

if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    # Registry redirection would hide the real keys from 32-bit PowerShell.
    $ps64 = Join-Path $env:windir 'sysnative\WindowsPowerShell\v1.0\powershell.exe'
    & $ps64 @(Get-ScriptArgs)
    return
}

try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch { }

# ----------------------------------------------------------------------------
# Detection
# ----------------------------------------------------------------------------
function Get-WebView2State {
    $version = $null
    foreach ($k in $ClientKeys) {
        if (Test-Path $k) {
            $pv = (Get-ItemProperty -Path $k -Name 'pv' -ErrorAction SilentlyContinue).pv
            if ($pv -and $pv -ne '0.0.0.0') { $version = $pv; break }
        }
    }

    $exeRoots = @(
        "${env:ProgramFiles(x86)}\Microsoft\EdgeWebView\Application",
        "$env:ProgramFiles\Microsoft\EdgeWebView\Application",
        "$env:LOCALAPPDATA\Microsoft\EdgeWebView\Application"
    )
    $exe = $null
    foreach ($r in $exeRoots) {
        if ($r -and (Test-Path $r)) {
            $exe = Get-ChildItem -Path $r -Filter 'msedgewebview2.exe' -Recurse -Depth 2 `
                       -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($exe) { break }
        }
    }

    [pscustomobject]@{
        Registered = [bool]$version
        Version    = $version
        ExePresent = [bool]$exe
        ExePath    = if ($exe) { $exe.FullName } else { $null }
        Installed  = ([bool]$version -and [bool]$exe)
    }
}

function Get-BlockingPolicies {
    $names = @('InstallDefault', 'UpdateDefault', "Install$WV2Guid", "Update$WV2Guid")
    $found = @()
    foreach ($root in $PolicyRoots) {
        if (-not (Test-Path $root)) { continue }
        $props = Get-ItemProperty -Path $root -ErrorAction SilentlyContinue
        foreach ($n in $names) {
            $val = $props.$n
            if ($null -ne $val -and [int]$val -eq 0) {
                $found += [pscustomobject]@{ Root = $root; Name = $n; Value = [int]$val }
            }
        }
    }
    return $found
}

function Get-UpdateServiceInfo {
    foreach ($n in 'edgeupdate', 'edgeupdatem') {
        $s = Get-Service -Name $n -ErrorAction SilentlyContinue
        if ($s) {
            $mode = (Get-CimInstance Win32_Service -Filter "Name='$n'" -ErrorAction SilentlyContinue).StartMode
            [pscustomobject]@{ Name = $n; Exists = $true; StartMode = $mode; Status = $s.Status }
        } else {
            [pscustomobject]@{ Name = $n; Exists = $false; StartMode = $null; Status = $null }
        }
    }
}

function Get-UpdaterBinaries {
    @(
        "${env:ProgramFiles(x86)}\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe",
        "$env:ProgramFiles\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe"
    )
}

# ----------------------------------------------------------------------------
# STATUS
# ----------------------------------------------------------------------------
function Show-Status {
    Write-Step 'Checking WebView2 status'

    $st = Get-WebView2State
    if ($st.Installed) {
        Write-Ok "WebView2 Runtime installed (version $($st.Version))"
    } elseif ($st.Registered -and -not $st.ExePresent) {
        Write-Bad "Registered (version $($st.Version)) but files are missing - needs reinstall"
    } elseif (-not $st.Registered -and $st.ExePresent) {
        Write-Bad 'Files present but registry registration is missing - needs reinstall'
    } else {
        Write-Bad 'WebView2 Runtime is NOT installed'
    }

    $blocks = @(Get-BlockingPolicies)
    if ($blocks.Count -gt 0) {
        foreach ($b in $blocks) { Write-Bad "Blocking policy: $($b.Root)\$($b.Name) = $($b.Value)" }
    } else {
        Write-Ok 'No blocking EdgeUpdate policies found'
    }

    foreach ($s in Get-UpdateServiceInfo) {
        if (-not $s.Exists) {
            Write-Info "Service '$($s.Name)' not present (created again by the installer)"
        } elseif ($s.StartMode -eq 'Disabled') {
            Write-Bad "Service '$($s.Name)' is Disabled"
        } else {
            Write-Ok "Service '$($s.Name)': $($s.StartMode)"
        }
    }

    foreach ($b in Get-UpdaterBinaries) {
        if ((Test-Path "$b.bak") -and -not (Test-Path $b)) {
            Write-Bad "Updater renamed: $b.bak"
        }
    }
}

# ----------------------------------------------------------------------------
# REPAIR
# ----------------------------------------------------------------------------
function Backup-PolicyKeys {
    $existing = $PolicyRoots | Where-Object { Test-Path $_ }
    if (-not $existing) { return }

    $dir = Join-Path $WorkDir 'backup'
    New-Item -Path $dir -ItemType Directory -Force | Out-Null
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $i = 0
    foreach ($k in $existing) {
        $i++
        $regPath = ($k -replace '^HKLM:\\', 'HKLM\') -replace '^HKCU:\\', 'HKCU\'
        $file = Join-Path $dir "EdgeUpdatePolicy-$stamp-$i.reg"
        & reg.exe export $regPath $file /y 2>&1 | Out-Null
        if (Test-Path $file) { Write-Info "Backed up $k -> $file" }
    }
}

function Repair-Policies {
    Write-Step 'Removing registry policies that block WebView2'

    $blocks = @(Get-BlockingPolicies)
    if ($blocks.Count -eq 0) {
        Write-Ok 'Nothing to fix - no blocking policies present'
        return
    }

    Backup-PolicyKeys

    # Did the user block *everything* by default? If so, keep Edge blocked
    # (unless -AllowEdge) so only WebView2 gets through.
    $hadDefaultBlock = [bool]($blocks | Where-Object { $_.Name -eq 'InstallDefault' })

    foreach ($b in $blocks) {
        Remove-ItemProperty -Path $b.Root -Name $b.Name -Force
        Write-Ok "Removed $($b.Root)\$($b.Name)"
    }

    if ($hadDefaultBlock -and -not $AllowEdge) {
        $hklm = $PolicyRoots[0]
        if (-not (Test-Path $hklm)) { New-Item -Path $hklm -Force | Out-Null }
        Set-ItemProperty -Path $hklm -Name "Install$EdgeGuid" -Value 0 -Type DWord -Force
        Write-Ok 'Edge browser stays blocked (per-app policy). Use -AllowEdge to lift that too.'
    }

    # Clean up now-empty policy keys we are not using.
    foreach ($root in $PolicyRoots) {
        if (Test-Path $root) {
            $item = Get-Item $root
            if ($item.ValueCount -eq 0 -and $item.SubKeyCount -eq 0) {
                Remove-Item -Path $root -Force
                Write-Info "Removed empty key $root"
            }
        }
    }
}

function Repair-Services {
    Write-Step 'Re-enabling Edge Update services'

    # Restore renamed updater first so the service has something to run.
    foreach ($bin in Get-UpdaterBinaries) {
        if ((Test-Path "$bin.bak") -and -not (Test-Path $bin)) {
            Rename-Item -Path "$bin.bak" -NewName (Split-Path $bin -Leaf) -Force
            Write-Ok "Restored $bin"
        }
    }

    $modes = @{ 'edgeupdate' = 'delayed-auto'; 'edgeupdatem' = 'demand' }
    $any = $false
    foreach ($n in $modes.Keys) {
        if (Get-Service -Name $n -ErrorAction SilentlyContinue) {
            $any = $true
            & sc.exe config $n start= $modes[$n] | Out-Null
            Write-Ok "Service '$n' set to $($modes[$n])"
        }
    }

    if (Get-Service -Name 'MicrosoftEdgeElevationService' -ErrorAction SilentlyContinue) {
        & sc.exe config MicrosoftEdgeElevationService start= demand | Out-Null
        Write-Ok "Service 'MicrosoftEdgeElevationService' set to demand"
    }

    if (-not $any) {
        Write-Info 'Edge Update services are not registered; the installer will recreate them.'
    }
}

function Invoke-Repair {
    Repair-Policies
    Repair-Services
}

# ----------------------------------------------------------------------------
# INSTALL
# ----------------------------------------------------------------------------
function Get-OsArch {
    $a = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
    switch ($a.ToUpper()) {
        'AMD64' { 'X64' }
        'ARM64' { 'ARM64' }
        default { 'X86' }
    }
}

function Test-MicrosoftSignature($path) {
    $sig = Get-AuthenticodeSignature -FilePath $path
    return ($sig.Status -eq 'Valid' -and $sig.SignerCertificate.Subject -match 'O=Microsoft Corporation')
}

function Invoke-Installer($path, $label) {
    if (-not (Test-Path $path)) { Write-Bad "$label not found: $path"; return $false }

    if (-not (Test-MicrosoftSignature $path)) {
        Write-Bad "$label does not have a valid Microsoft signature - refusing to run it"
        return $false
    }
    Write-Ok "$label signature verified (Microsoft Corporation)"

    Write-Info "Running $label (silent)..."
    $p = Start-Process -FilePath $path -ArgumentList '/silent', '/install' -Wait -PassThru
    Write-Info ("Installer exit code: {0} (0x{1:X8})" -f $p.ExitCode, $p.ExitCode)

    Start-Sleep -Seconds 3
    return (Get-WebView2State).Installed
}

function Get-RemoteInstaller($url, $fileName) {
    New-Item -Path $WorkDir -ItemType Directory -Force | Out-Null
    $dest = Join-Path $WorkDir $fileName
    if (Test-Path $dest) { Remove-Item $dest -Force }
    Write-Info "Downloading $fileName ..."
    Invoke-WebRequest -Uri $url -OutFile $dest -UseBasicParsing
    return $dest
}

function Invoke-Install {
    Write-Step 'Installing WebView2 Runtime'

    $state = Get-WebView2State
    if ($state.Installed -and -not $Force) {
        Write-Ok "Already installed (version $($state.Version)). Use -Force to reinstall."
        return $true
    }

    # 1) User-supplied installer
    if ($InstallerPath) {
        if (Invoke-Installer $InstallerPath 'Local installer') {
            Write-Ok "WebView2 installed (version $((Get-WebView2State).Version))"
            return $true
        }
        Write-Warn2 'Local installer did not result in a working install; trying online sources.'
    }

    # 2) Evergreen Bootstrapper
    try {
        $f = Get-RemoteInstaller $Urls.Bootstrapper 'MicrosoftEdgeWebview2Setup.exe'
        if (Invoke-Installer $f 'Evergreen Bootstrapper') {
            Write-Ok "WebView2 installed (version $((Get-WebView2State).Version))"
            return $true
        }
    } catch {
        Write-Warn2 "Bootstrapper download/run failed: $($_.Exception.Message)"
    }

    # 3) Evergreen Standalone installer
    try {
        $arch = Get-OsArch
        $url  = $Urls["Standalone$arch"]
        Write-Info "Trying Standalone installer ($arch)..."
        $f = Get-RemoteInstaller $url "MicrosoftEdgeWebView2RuntimeInstaller$arch.exe"
        if (Invoke-Installer $f 'Evergreen Standalone installer') {
            Write-Ok "WebView2 installed (version $((Get-WebView2State).Version))"
            return $true
        }
    } catch {
        Write-Warn2 "Standalone download/run failed: $($_.Exception.Message)"
    }

    # 4) winget
    if (Get-Command winget.exe -ErrorAction SilentlyContinue) {
        Write-Info 'Trying winget...'
        & winget.exe install --id Microsoft.EdgeWebView2Runtime --exact --silent `
            --accept-package-agreements --accept-source-agreements | Out-Host
        Start-Sleep -Seconds 3
        if ((Get-WebView2State).Installed) {
            Write-Ok "WebView2 installed via winget (version $((Get-WebView2State).Version))"
            return $true
        }
    }

    Write-Bad 'All install methods failed.'
    Write-Info 'Things to check: internet/proxy access to go.microsoft.com, antivirus, or a hosts-file'
    Write-Info 'block on Microsoft domains. For offline machines, download the Standalone installer'
    Write-Info 'elsewhere and run:  .\Fix-WebView2.ps1 -Action Install -InstallerPath <path-to-exe>'
    return $false
}

# ----------------------------------------------------------------------------
# Run
# ----------------------------------------------------------------------------
function Show-Menu {
    while ($true) {
        Write-Host ''
        Write-Host '=============================================' -ForegroundColor Cyan
        Write-Host '  WebView2 Fix & Install'                      -ForegroundColor Cyan
        Write-Host '=============================================' -ForegroundColor Cyan
        Write-Host '  1) Repair blocks AND install WebView2 (recommended)'
        Write-Host '  2) Repair blocks only (registry / services / files)'
        Write-Host '  3) Install WebView2 only'
        Write-Host '  4) Check status'
        Write-Host '  5) Exit'
        $c = Read-Host 'Choose 1-5'
        switch ($c) {
            '1' { Invoke-Repair; Invoke-Install | Out-Null; Show-Status }
            '2' { Invoke-Repair; Show-Status }
            '3' { Invoke-Install | Out-Null; Show-Status }
            '4' { Show-Status }
            '5' { return }
            default { Write-Warn2 'Please enter a number from 1 to 5.' }
        }
    }
}

try {
    New-Item -Path $WorkDir -ItemType Directory -Force | Out-Null
    $exitCode = 0

    switch ($Action) {
        'Menu'    { Show-Menu }
        'Status'  { Show-Status }
        'Repair'  { Invoke-Repair; Show-Status }
        'Install' { if (-not (Invoke-Install)) { $exitCode = 1 }; Show-Status }
        'All'     { Invoke-Repair; if (-not (Invoke-Install)) { $exitCode = 1 }; Show-Status }
    }
}
catch {
    Write-Bad $_.Exception.Message
    $exitCode = 1
}

if ($Action -ne 'Menu' -and -not $NoPause) {
    Write-Host ''
    Read-Host 'Press Enter to exit' | Out-Null
}
exit $exitCode
