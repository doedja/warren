# Run install.ps1 with the build in target/debug in place of a release.
param([string]$Up, [string]$Name, [switch]$Upgrade, [switch]$Uninstall)
$ErrorActionPreference = 'Stop'
$global:built = Join-Path $env:TEMP 'warren-built.zip'
Compress-Archive target/debug/warren.exe, target/debug/wintun.dll $built -Force

function Invoke-RestMethod { [pscustomobject]@{ tag_name = 'v0.0.0' } }
function Invoke-WebRequest($Uri, $OutFile, [switch]$UseBasicParsing) {
  if ($Uri -like '*.sha256') { "$((Get-FileHash $built).Hash)  warren.zip" | Set-Content $OutFile }
  else { Copy-Item $built $OutFile }
}
# As in the command people paste.
& ([scriptblock]::Create((Get-Content -Raw install.ps1))) @PSBoundParameters
