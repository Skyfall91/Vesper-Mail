param([string]$Source = $PSScriptRoot)
$ErrorActionPreference = 'Stop'
$install = Join-Path $env:LOCALAPPDATA 'Programs/Vesper Mail'
if (-not (Test-Path (Join-Path $Source 'VesperMail.exe'))) { throw "VesperMail.exe was not found in $Source" }
New-Item -ItemType Directory -Force -Path $install | Out-Null
Copy-Item -Path (Join-Path $Source '*') -Destination $install -Recurse -Force
$shortcutPath = Join-Path ([Environment]::GetFolderPath('Programs')) 'Vesper Mail.lnk'
$shell = New-Object -ComObject WScript.Shell
$shortcut = $shell.CreateShortcut($shortcutPath)
$shortcut.TargetPath = Join-Path $install 'VesperMail.exe'
$shortcut.WorkingDirectory = $install
$shortcut.Save()
Write-Host "Installed Vesper Mail to $install. Mail data remains in LocalAppData after uninstall."
