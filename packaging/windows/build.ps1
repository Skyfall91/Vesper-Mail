$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$out = Join-Path $root 'dist/windows'
$target = 'x86_64-pc-windows-msvc'
if (-not $env:WEBVIEW2_SDK_DIR) { throw 'Set WEBVIEW2_SDK_DIR to the Microsoft WebView2 SDK directory.' }
$sdkInclude = Join-Path $env:WEBVIEW2_SDK_DIR 'build/native/include'
$sdkLib = Join-Path $env:WEBVIEW2_SDK_DIR 'build/native/x64'
if (-not (Test-Path (Join-Path $sdkInclude 'WebView2.h'))) { throw 'WebView2.h was not found under WEBVIEW2_SDK_DIR.' }
rustup target add $target
cargo build --release --lib --target $target --manifest-path (Join-Path $root 'Cargo.toml')
New-Item -ItemType Directory -Force -Path $out | Out-Null
$dll = Join-Path $root "target/$target/release/vesper_mail.dll"
$importLib = Join-Path $root "target/$target/release/vesper_mail.dll.lib"
Copy-Item $dll $out -Force
$work = Join-Path $root 'work'
New-Item -ItemType Directory -Force -Path $work | Out-Null
$resourceScript = Join-Path $work 'VesperMail.rc'
$resourceFile = Join-Path $out 'VesperMail.res'
$iconPath = (Join-Path $PSScriptRoot 'VesperMail.ico').Replace('\', '/')
'201 ICON "' + $iconPath + '"' | Set-Content -Encoding ascii $resourceScript
& rc.exe /nologo /fo $resourceFile $resourceScript
if ($LASTEXITCODE -ne 0) { throw 'Windows icon resource compilation failed.' }
$source = Join-Path $PSScriptRoot 'Main.cpp'
$exe = Join-Path $out 'VesperMail.exe'
& cl.exe /nologo /std:c++20 /EHsc /DUNICODE /D_UNICODE "/I$sdkInclude" $source $importLib `
  (Join-Path $sdkLib 'WebView2LoaderStatic.lib') "/MANIFESTINPUT:$(Join-Path $PSScriptRoot 'VesperMail.manifest')" `
  /link $resourceFile /SUBSYSTEM:WINDOWS /OUT:$exe user32.lib shell32.lib ole32.lib shlwapi.lib
if ($LASTEXITCODE -ne 0) { throw 'Windows native app compilation failed.' }
Copy-Item (Join-Path $PSScriptRoot 'install.ps1') $out -Force
Copy-Item (Join-Path $PSScriptRoot 'uninstall.ps1') $out -Force
Copy-Item (Join-Path $PSScriptRoot 'install.cmd') $out -Force
Compress-Archive -Path (Join-Path $out '*') -DestinationPath (Join-Path $root 'dist/Vesper-Mail-Windows.zip') -Force
Write-Host "Built Windows app and installer archive under $out"
