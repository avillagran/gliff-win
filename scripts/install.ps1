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

.PARAMETER CuaMode
    CUA driver permission mode: Standard (default) or Unrestricted
    (--cua-permission-mode). Env: GLIFF_CUA_MODE.

.PARAMETER AddKey
    OpenSSH public key to pre-authorize (--add-key). Env: GLIFF_ADD_KEY.

.PARAMETER NoPromptNewKeys
    Never show the desktop approval prompt for unknown SSH keys
    (--no-prompt-new-keys). Env: GLIFF_NO_PROMPT_NEW_KEYS=1.

.PARAMETER Url
    Where to download gliff-win.exe from (default: the latest GitHub release).
    Env: GLIFF_URL.

.EXAMPLE
    & ([scriptblock]::Create((irm https://raw.githubusercontent.com/avillagran/gliff-win/main/scripts/install.ps1))) -InstallCua -AllowCua
#>
param(
    [switch]$InstallCua,
    [switch]$AllowCua,
    [switch]$DisableCua,
    [ValidateSet('Standard', 'Unrestricted')]
    [string]$CuaMode,
    [string]$AddKey,
    [switch]$NoPromptNewKeys,
    [string]$Url
)

# No `exit` anywhere: under `irm | iex` it would close the caller's window.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

function Test-GliffFlag([string]$Value) {
    return $Value -match '^(1|true|yes|on)$'
}

if (-not $InstallCua) { $InstallCua = Test-GliffFlag $env:GLIFF_WITH_CUA }
if (-not $AllowCua) { $AllowCua = Test-GliffFlag $env:GLIFF_ALLOW_CUA }
if (-not $DisableCua) { $DisableCua = Test-GliffFlag $env:GLIFF_DISABLE_CUA }
if (-not $NoPromptNewKeys) { $NoPromptNewKeys = Test-GliffFlag $env:GLIFF_NO_PROMPT_NEW_KEYS }
if (-not $CuaMode -and $env:GLIFF_CUA_MODE) { $CuaMode = $env:GLIFF_CUA_MODE }
if (-not $AddKey -and $env:GLIFF_ADD_KEY) { $AddKey = $env:GLIFF_ADD_KEY }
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
    $gliffArgs += "--add-key `"$($AddKey.Trim())`""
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

Write-Host "Running gliff-win.exe $argLine (approve the UAC prompt)"
$proc = Start-Process -FilePath $exe -ArgumentList $argLine -Verb RunAs -Wait -PassThru
$log = Join-Path $env:ProgramData 'gliff-win\install.log'
if ($proc.ExitCode -ne 0) {
    throw "gliff-win --install failed (exit code $($proc.ExitCode)); see $log"
}

Write-Host 'gliff-win is installed and the GliffWin service is running.'
if ($AllowCua -or $InstallCua -or $CuaMode) {
    Write-Host 'CUA settings applied; check them from Linux/macOS with: ssh winpc status'
}
