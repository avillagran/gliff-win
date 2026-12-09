<#
.SYNOPSIS
    Install or upgrade gliff-win as the elevated GliffWin Windows service,
    optionally with computer-use agent (CUA) control.

.DESCRIPTION
    Downloads gliff-win.exe and runs `gliff-win.exe --install` elevated (one UAC
    prompt), forwarding the requested options. Safe to re-run for upgrades.

    Works piped into Invoke-Expression; set the GLIFF_* environment variables
    to choose options in that form:

        $env:GLIFF_WITH_CUA = 1; $env:GLIFF_ALLOW_CUA = 1
        irm https://raw.githubusercontent.com/avillagran/gliff-win/main/scripts/install.ps1 | iex

.PARAMETER InstallCua
    Download and SHA-256-verify the official cua-driver.exe into
    C:\ProgramData\gliff-win\bin (--install-cua). Env: GLIFF_WITH_CUA=1.

.PARAMETER AllowCua
    Enable CUA agent control in C:\ProgramData\gliff-win\cua.json
    (--allow-cua). Env: GLIFF_ALLOW_CUA=1.

.PARAMETER DisableCua
    Disable CUA agent control and stop any running driver daemon
    (--disable-cua). Computer use is otherwise enabled by default in
    Background (Standard) mode. Env: GLIFF_DISABLE_CUA=1.

.PARAMETER CuaMode
    CUA driver permission mode (--cua-permission-mode): Standard, shown as
    "Background (Standard)" (the default), or Unrestricted, shown as
    "Full Control (Unrestricted)". Alias: -CuaPermissionMode.
    Env: GLIFF_CUA_PERMISSION_MODE (GLIFF_CUA_MODE is accepted as an alias).

.PARAMETER AddKey
    OpenSSH public key to pre-authorize (--add-key). Env: GLIFF_ADD_KEY.

.PARAMETER NoPromptNewKeys
    Never show the desktop approval prompt for unknown SSH keys
    (--no-prompt-new-keys). Env: GLIFF_NO_PROMPT_NEW_KEYS=1.

.PARAMETER Url
    Where to download gliff-win.exe from (default: the latest GitHub release).
    Env: GLIFF_URL.

.PARAMETER Sha256
    Expected SHA-256 of the downloaded gliff-win.exe (64 hex digits). When
    set, the installer refuses to elevate a file that does not match. The
    computed hash is always printed before the UAC prompt. Env: GLIFF_SHA256.

.EXAMPLE
    & ([scriptblock]::Create((irm https://raw.githubusercontent.com/avillagran/gliff-win/main/scripts/install.ps1))) -InstallCua -AllowCua
#>
param(
    [switch]$InstallCua,
    [switch]$AllowCua,
    [switch]$DisableCua,
    [ValidateSet('Standard', 'Unrestricted')]
    [Alias('CuaPermissionMode')]
    [string]$CuaMode,
    [string]$AddKey,
    [switch]$NoPromptNewKeys,
    [string]$Url,
    [string]$Sha256
)

# No `exit` anywhere: under `irm | iex` it would close the caller's window.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

function Test-GliffFlag([string]$Value) {
    return $Value -match '^(1|true|yes|on)$'
}

# Quote one argument for the Windows command-line parser (CommandLineToArgvW):
# backslashes are literal except before a double quote, so the run before an
# embedded quote and the trailing run before the closing quote are doubled.
function ConvertTo-WinArg([string]$Value) {
    $sb = [System.Text.StringBuilder]::new('"')
    $backslashes = 0
    foreach ($c in $Value.ToCharArray()) {
        if ($c -eq [char]'\') {
            $backslashes++
        } elseif ($c -eq [char]'"') {
            [void]$sb.Append([char]'\', $backslashes * 2 + 1).Append('"')
            $backslashes = 0
        } else {
            if ($backslashes -gt 0) { [void]$sb.Append([char]'\', $backslashes) }
            [void]$sb.Append($c)
            $backslashes = 0
        }
    }
    if ($backslashes -gt 0) { [void]$sb.Append([char]'\', $backslashes * 2) }
    return $sb.Append('"').ToString()
}

if (-not $InstallCua) { $InstallCua = Test-GliffFlag $env:GLIFF_WITH_CUA }
if (-not $AllowCua) { $AllowCua = Test-GliffFlag $env:GLIFF_ALLOW_CUA }
if (-not $DisableCua) { $DisableCua = Test-GliffFlag $env:GLIFF_DISABLE_CUA }
if (-not $NoPromptNewKeys) { $NoPromptNewKeys = Test-GliffFlag $env:GLIFF_NO_PROMPT_NEW_KEYS }
if (-not $CuaMode) {
    if ($env:GLIFF_CUA_PERMISSION_MODE) { $CuaMode = $env:GLIFF_CUA_PERMISSION_MODE }
    elseif ($env:GLIFF_CUA_MODE) { $CuaMode = $env:GLIFF_CUA_MODE }
}
if (-not $AddKey -and $env:GLIFF_ADD_KEY) { $AddKey = $env:GLIFF_ADD_KEY }
if (-not $Sha256 -and $env:GLIFF_SHA256) { $Sha256 = $env:GLIFF_SHA256 }
if ($Sha256) {
    $Sha256 = $Sha256.Trim()
    if ($Sha256 -notmatch '^[0-9A-Fa-f]{64}$') {
        throw "-Sha256 must be 64 hexadecimal digits (got '$Sha256')."
    }
}
if (-not $Url) {
    $Url = if ($env:GLIFF_URL) { $env:GLIFF_URL } else {
        'https://github.com/avillagran/gliff-win/releases/latest/download/gliff-win.exe'
    }
}

if ($AllowCua -and $DisableCua) {
    throw 'Cannot combine -AllowCua and -DisableCua.'
}

$gliffArgs = @('--install')
if ($AddKey) {
    if ($AddKey.Contains('"')) { throw 'The -AddKey public key must not contain double quotes.' }
    $gliffArgs += "--add-key $(ConvertTo-WinArg $AddKey.Trim())"
}
if ($NoPromptNewKeys) { $gliffArgs += '--no-prompt-new-keys' }
if ($CuaMode) {
    if ($CuaMode -notin @('Standard', 'Unrestricted')) {
        throw "Unknown CUA mode '$CuaMode' (expected Standard or Unrestricted)."
    }
    $gliffArgs += "--cua-permission-mode $($CuaMode.ToLowerInvariant())"
}
if ($AllowCua) { $gliffArgs += '--allow-cua' }
if ($DisableCua) { $gliffArgs += '--disable-cua' }
if ($InstallCua) { $gliffArgs += '--install-cua' }
$argLine = $gliffArgs -join ' '

# Windows PowerShell 5.1 may still default to TLS 1.0.
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$exe = Join-Path $env:TEMP 'gliff-win.exe'
Write-Host "Downloading $Url"
Invoke-WebRequest -UseBasicParsing -Uri $Url -OutFile $exe
Unblock-File -Path $exe -ErrorAction SilentlyContinue

# Show (and, with -Sha256, check) what is about to run elevated.
$actualHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $exe).Hash.ToLowerInvariant()
Write-Host "SHA-256 of the downloaded gliff-win.exe: $actualHash"
if ($Sha256) {
    if ($actualHash -ne $Sha256.ToLowerInvariant()) {
        Remove-Item -LiteralPath $exe -Force -ErrorAction SilentlyContinue
        throw "SHA-256 mismatch for $Url (expected $($Sha256.ToLowerInvariant()), got $actualHash); not elevating it."
    }
    Write-Host 'SHA-256 matches the expected value.'
}

Write-Host "Running gliff-win.exe $argLine (approve the UAC prompt)"
$proc = Start-Process -FilePath $exe -ArgumentList $argLine -Verb RunAs -Wait -PassThru
$log = Join-Path $env:ProgramData 'gliff-win\install.log'
if ($proc.ExitCode -ne 0) {
    throw "gliff-win --install failed (exit code $($proc.ExitCode)); see $log"
}

Write-Host 'gliff-win is installed and the GliffWin service is running.'
if ($DisableCua) {
    Write-Host 'CUA agent control is disabled and any running driver was stopped; check it from Linux/macOS with: ssh winpc status'
} elseif ($AllowCua -or $InstallCua -or $CuaMode) {
    Write-Host 'CUA settings applied; check them from Linux/macOS with: ssh winpc status'
}
