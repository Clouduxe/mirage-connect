# Mirage Connect installer for Windows: True IP for your game server, through Clouduxe Mirage.
#
#   Run PowerShell as Administrator, then:
#   & ([scriptblock]::Create((irm https://downloads.clouduxe.com/mirage-connect/install.ps1)))
#   (it asks for the token; -Token <token> works too, inside this same PowerShell process)
#
# Downloads the current release, checks its SHA-256 and that every file is signed by its pinned publisher, then
# runs `mirage-connect.exe enroll` with the token in its environment (never on a command line), which makes this
# server's tunnel key (it never leaves this server) and installs the MirageConnect service.
param(
    [string]$Token,
    [switch]$NoLock
)
# The certificate thumbprints each file must be signed with (filled in for each release: Clouduxe's code-signing
# certificate for mirage-connect.exe, and the drivers' own publishers). Empty: this installer refuses to run.
$Publishers = @{
    'mirage-connect.exe' = @()
    'wintun.dll'         = @()
    'WinDivert.dll'      = @()
    'WinDivert64.sys'    = @()
}
$ErrorActionPreference = 'Stop'
$Base = 'https://downloads.clouduxe.com/mirage-connect/latest'
$Zip = 'mirage-connect-x86_64-pc-windows-msvc.zip'

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { throw 'Run PowerShell as Administrator.' }
if (-not $Token) { $Token = (Read-Host 'Paste the token from the panel').Trim() }
if ($Token -notmatch '^[A-Za-z0-9_-]{43}$') { throw 'That is not a Mirage token: copy it again from the panel.' }
if (-not [Environment]::Is64BitOperatingSystem) { throw 'This release is for 64-bit Windows only.' }

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$work = Join-Path $env:TEMP ('mirage-connect-' + [guid]::NewGuid())
New-Item -ItemType Directory -Path $work | Out-Null
try {
    Write-Host 'mirage: downloading Mirage Connect'
    Invoke-WebRequest -UseBasicParsing -Uri "$Base/$Zip" -OutFile "$work\$Zip"
    Invoke-WebRequest -UseBasicParsing -Uri "$Base/SHA256SUMS" -OutFile "$work\SHA256SUMS"
    $want = (Get-Content "$work\SHA256SUMS" | Where-Object { $_ -match "\s\*?$([regex]::Escape($Zip))$" } |
        ForEach-Object { ($_ -split '\s+')[0] }) | Select-Object -First 1
    $got = (Get-FileHash -Algorithm SHA256 "$work\$Zip").Hash.ToLower()
    if (-not $want -or $want -ne $got) { throw 'The download does not match its checksum; try again.' }
    Expand-Archive -Path "$work\$Zip" -DestinationPath "$work\app"
    foreach ($f in $Publishers.Keys) {
        if ($Publishers[$f].Count -eq 0) { throw "This installer has no pinned publisher for $f yet; not installing." }
        $sig = Get-AuthenticodeSignature "$work\app\$f"
        if ($sig.Status -ne 'Valid') { throw "$f is not validly signed ($($sig.Status)); not installing." }
        if ($Publishers[$f] -notcontains $sig.SignerCertificate.Thumbprint) {
            throw "$f is signed by an unexpected publisher ($($sig.SignerCertificate.Subject)); not installing."
        }
    }
    $enrollArgs = @('enroll')
    if ($NoLock) { $enrollArgs += '--no-lock' }
    $env:MIRAGE_CONNECT_TOKEN = $Token
    try { & "$work\app\mirage-connect.exe" @enrollArgs } finally { Remove-Item Env:MIRAGE_CONNECT_TOKEN }
    if ($LASTEXITCODE -ne 0) { throw "Mirage Connect could not enroll (exit $LASTEXITCODE)." }
}
finally {
    Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
}
