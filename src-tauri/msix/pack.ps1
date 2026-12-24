# Packs the built app as an unsigned MSIX for the Microsoft Store, which signs it.
# Build first: cargo tauri build --no-bundle -- --locked
# Identity values come from Partner Center > Product identity. They are public, not secrets.
$ErrorActionPreference = 'Stop'

$tauri = Split-Path $PSScriptRoot -Parent
$out = Join-Path $tauri 'target/msix'
$layout = Join-Path $out 'layout'

function Get-Setting([string]$Name, [string]$Placeholder) {
  $value = [Environment]::GetEnvironmentVariable($Name)
  if ($value) { return $value }
  Write-Warning "$Name is not set. Using a placeholder, so the Store will reject this package."
  $Placeholder
}

# The Store does not accept 0 as the first number, and the fourth must be 0.
# So the first number is always one higher than the app's: 0.1.0 becomes 1.1.0.0.
$version = (Get-Content (Join-Path $tauri 'tauri.conf.json') -Raw | ConvertFrom-Json).version
if ($version -notmatch '^(\d+)\.(\d+)\.(\d+)$') { throw "Unsupported version: $version" }
$packageVersion = '{0}.{1}.{2}.0' -f ([int]$Matches[1] + 1), $Matches[2], $Matches[3]

$values = @{
  IDENTITY_NAME          = Get-Setting 'MSIX_IDENTITY_NAME' 'Placeholder.CACHelper'
  PUBLISHER              = Get-Setting 'MSIX_PUBLISHER' 'CN=Placeholder'
  PUBLISHER_DISPLAY_NAME = Get-Setting 'MSIX_PUBLISHER_DISPLAY_NAME' 'Placeholder'
  VERSION                = $packageVersion
}

if (Test-Path $out) { Remove-Item $out -Recurse -Force }
New-Item -ItemType Directory -Force (Join-Path $layout 'Assets') | Out-Null
Copy-Item (Join-Path $tauri 'target/release/cac-helper.exe') $layout
Copy-Item (Join-Path $tauri 'icons/StoreLogo.png'), (Join-Path $tauri 'icons/Square44x44Logo.png'),
  (Join-Path $tauri 'icons/Square150x150Logo.png') (Join-Path $layout 'Assets')

$manifest = Get-Content (Join-Path $PSScriptRoot 'AppxManifest.xml') -Raw
foreach ($key in $values.Keys) {
  $manifest = $manifest.Replace("{{$key}}", [Security.SecurityElement]::Escape($values[$key]))
}
[IO.File]::WriteAllText((Join-Path $layout 'AppxManifest.xml'), $manifest)

$makeappx = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\10.*\x64\makeappx.exe" |
  Sort-Object { [version]$_.Directory.Parent.Name } | Select-Object -Last 1
if (-not $makeappx) { throw 'makeappx.exe not found. Install the Windows SDK.' }

$package = Join-Path $out "cac-helper_${packageVersion}_x64.msix"
& $makeappx.FullName pack /d $layout /p $package /o
if ($LASTEXITCODE) { throw "makeappx failed with exit code $LASTEXITCODE" }
"Packed $package"
