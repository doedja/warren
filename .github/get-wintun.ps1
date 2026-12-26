# Put wintun.dll, the driver behind the network interface on Windows, in a folder.
param([Parameter(Mandatory)][string]$To, [string]$Arch = 'amd64')
$ErrorActionPreference = 'Stop'
$zip = Join-Path ([IO.Path]::GetTempPath()) 'wintun.zip'
$unpacked = Join-Path ([IO.Path]::GetTempPath()) 'wintun-unpacked'
Invoke-WebRequest https://www.wintun.net/builds/wintun-0.14.1.zip -OutFile $zip -UseBasicParsing
$expected = '07C256185D6EE3652E09FA55C0B673E2624B565E02C4B9091C79CA7D2F24EF51'
if ((Get-FileHash $zip -Algorithm SHA256).Hash -ne $expected) { throw 'wintun.zip is not the file we expect' }
Expand-Archive $zip $unpacked -Force
Copy-Item (Join-Path $unpacked "wintun/bin/$Arch/wintun.dll") $To
Copy-Item (Join-Path $unpacked 'wintun/LICENSE.txt') (Join-Path $To 'wintun-LICENSE.txt')
