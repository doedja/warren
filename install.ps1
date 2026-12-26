<#
warren installer for Windows.

  # put this device on a network (HUB: the hub's address, or a join code):
  & ([scriptblock]::Create((irm https://raw.githubusercontent.com/doedja/warren/main/install.ps1))) -Up HUB

  # install the binary only:
  irm https://raw.githubusercontent.com/doedja/warren/main/install.ps1 | iex

  # get the latest version and restart what runs, or remove everything:
  & ([scriptblock]::Create((irm https://raw.githubusercontent.com/doedja/warren/main/install.ps1))) -Upgrade
  & ([scriptblock]::Create((irm https://raw.githubusercontent.com/doedja/warren/main/install.ps1))) -Uninstall

Devices set up before 0.6 update themselves with the flags they were installed
with (-Join, or -Hub and -Token), so those keep working.
#>
param(
  [string]$Up,
  [switch]$Upgrade,
  [string]$Join,
  [string]$Hub,
  [string]$Token,
  [string]$HubFingerprint,
  [string]$Name,
  [switch]$Tls,
  [switch]$NoTls,
  [switch]$Insecure,
  [switch]$AutoUpdate,
  [switch]$Uninstall
)
$ErrorActionPreference = 'Stop'
$repo = 'doedja/warren'
$dir = Join-Path $env:LOCALAPPDATA 'warren'
$exe = Join-Path $dir 'warren.exe'
# Where `warren up` puts the copy the service runs.
$serviceDir = Join-Path $env:ProgramFiles 'warren'
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltinRole]::Administrator)
$tasks = 'warren', 'warren-node'

function Test-Task($name) { [bool](Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue) }
# schtasks writes to stderr when there is no such task, which
# $ErrorActionPreference='Stop' would turn into a fatal error.
function Stop-Warren {
  foreach ($t in $tasks) { try { schtasks /End /TN $t 2>$null | Out-Null } catch {} }
  Get-Process warren -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
  Start-Sleep -Milliseconds 500
}

# Make `warren` work in every new terminal, and in this one, from one place.
function Set-Home($new) {
  $before = [Environment]::GetEnvironmentVariable('Path', 'User')
  $paths = @($before -split ';' | Where-Object { $_ -and $_ -notin $dir, $serviceDir })
  if ($new) {
    $paths += $new
    if (($env:Path -split ';') -notcontains $new) { $env:Path += ";$new" }
  }
  $after = $paths -join ';'
  if ($after -ne $before) { [Environment]::SetEnvironmentVariable('Path', $after, 'User') }
}

if (($Uninstall -or $Upgrade) -and -not $isAdmin -and (Test-Path $serviceDir)) {
  Write-Error 'warren: this needs an elevated PowerShell (Run as Administrator), since warren runs as a service here.'
  return
}

if ($Uninstall) {
  foreach ($d in $serviceDir, $dir) {
    $found = Join-Path $d 'warren.exe'
    if (Test-Path $found) { & $found uninstall; break }
  }
  Stop-Warren
  Remove-Item -Recurse -Force $dir, $serviceDir -ErrorAction SilentlyContinue
  Set-Home $null
  Write-Host 'warren: uninstalled.'
  return
}

$arch = $env:PROCESSOR_ARCHITECTURE
if ($arch -ne 'AMD64') {
  Write-Error "warren: only x86_64 Windows binary is published (got $arch). Build from source: cargo install --git https://github.com/$repo warren"
  return
}
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
# Assets are version-stamped (warren-<tag>-windows-x86_64.zip); resolve the tag.
$tag = (Invoke-RestMethod -Uri "https://api.github.com/repos/$repo/releases/latest" -UseBasicParsing).tag_name
if (-not $tag) { Write-Error 'warren: could not resolve the latest release tag.'; return }
$url = "https://github.com/$repo/releases/download/$tag/warren-$tag-windows-x86_64.zip"
# Checksum asset is named after the archive WITHOUT its extension (.sha256, not .zip.sha256).
$sumUrl = "https://github.com/$repo/releases/download/$tag/warren-$tag-windows-x86_64.sha256"

# Everything goes to a new directory first. As an administrator that is one only
# administrators can write to: what is in it will run with their rights.
$work = if ($isAdmin) { $env:ProgramFiles } else { $env:TEMP }
$work = Join-Path $work "warren-setup-$([guid]::NewGuid())"
New-Item -ItemType Directory -Path $work | Out-Null
try {
$unpacked = Join-Path $work 'new'
$zip = Join-Path $work 'warren.zip'
Write-Host "warren: downloading $url"
Invoke-WebRequest -Uri $url -OutFile $zip -UseBasicParsing
# Verify against the sha256 published next to the asset before extracting or
# running anything. Fail closed; set $env:WARREN_SKIP_VERIFY=1 to bypass.
if ($env:WARREN_SKIP_VERIFY -ne '1') {
  # Download to a file and read as text. Invoke-WebRequest's .Content is a byte
  # array for octet-stream responses (GitHub serves the asset that way), which
  # would stringify the bytes instead of giving us the hash line.
  $sumfile = Join-Path $work 'warren.sha256'
  try {
    Invoke-WebRequest -Uri $sumUrl -OutFile $sumfile -UseBasicParsing
  } catch {
    Write-Error 'warren: could not fetch checksum. Set $env:WARREN_SKIP_VERIFY=1 to bypass (not recommended).'; return
  }
  $sumline = Get-Content $sumfile -Raw
  $expected = (($sumline -split '\s+')[0]).Trim().ToLower()
  $actual = (Get-FileHash -Algorithm SHA256 -Path $zip).Hash.ToLower()
  if ($expected -ne $actual) {
    Write-Error "warren: checksum mismatch (expected $expected, got $actual). Aborting."; return
  }
  Write-Host 'warren: checksum verified (sha256).'
}
Expand-Archive -Path $zip -DestinationPath $unpacked
$found = Get-ChildItem -Path $unpacked -Recurse -Filter warren.exe | Select-Object -First 1
if (-not $found) { Write-Error 'warren: warren.exe not found in archive.'; return }

# The older service runs this copy, and a new binary replaces the service's own.
$running = @($tasks | Where-Object { Test-Task $_ })
if ($Upgrade -or $Join -or $Hub) { Stop-Warren }
$targets = @($dir)
if ($Upgrade) {
  $targets = @($dir, $serviceDir | Where-Object { Test-Path (Join-Path $_ 'warren.exe') })
  if (-not $targets) { Write-Error "warren: nothing to upgrade; warren isn't installed here."; return }
}
foreach ($d in $targets) {
  New-Item -ItemType Directory -Force -Path $d | Out-Null
  # wintun.dll, the driver for the network interface, comes along.
  Copy-Item (Join-Path $found.DirectoryName '*') $d -Recurse -Force
}
} finally {
  Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
}

if ($Upgrade) {
  Write-Host "warren: updated to $tag"
  foreach ($t in $running) { schtasks /Run /TN $t | Out-Null; Write-Host "warren: restarted $t" }
  return
}
Write-Host "warren: installed at $exe"

Set-Home $dir

if ($Up) {
  # Asks for administrator rights itself, once, to set up the service.
  $a = @('up', $Up)
  if ($Name) { $a += @('--name', $Name) }
  if ($NoTls) { $a += '--no-tls' }
  if ($AutoUpdate) { $a += '--auto-update' }
  & $exe @a
  # The service has its own copy, which updates itself. Use that one from here on.
  if (Test-Path (Join-Path $serviceDir 'warren.exe')) {
    Set-Home $serviceDir
    Remove-Item -Recurse -Force $dir -ErrorAction SilentlyContinue
  }
  return
}

if (($Join -or $Hub) -and -not $isAdmin) {
  Write-Error 'warren: registering the startup service needs an elevated PowerShell (Run as Administrator).'
  return
}

if ($Join) {
  $a = @('node', 'install', '--join', $Join)
  if ($Name) { $a += @('--name', $Name) }
  if ($AutoUpdate) { $a += '--auto-update' }
  & $exe @a
} elseif ($Hub) {
  $a = @('node', 'install', '--hub', $Hub)
  if ($Token) { $a += @('--token', $Token) }
  if ($Tls) { $a += '--tls' }
  if ($HubFingerprint) { $a += @('--hub-fingerprint', $HubFingerprint) }
  if ($Insecure) { $a += '--insecure' }
  if ($Name) { $a += @('--name', $Name) }
  if ($AutoUpdate) { $a += '--auto-update' }
  & $exe @a
} else {
  Write-Host 'Next: warren up HUB   (HUB: the address of your hub, or a join code from it)'
}
