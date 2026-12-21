$ErrorActionPreference = 'Stop'
$install = Join-Path $env:LOCALAPPDATA 'Programs/Vesper Mail'
$shortcutPath = Join-Path ([Environment]::GetFolderPath('Programs')) 'Vesper Mail.lnk'
Remove-Item -LiteralPath $shortcutPath -Force -ErrorAction SilentlyContinue
Remove-Item -LiteralPath $install -Recurse -Force -ErrorAction SilentlyContinue
Write-Host "Removed Vesper Mail. Mail data in LocalAppData was kept."
