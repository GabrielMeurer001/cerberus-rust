# Monta o pacote de release do Cerberus (F4.5/F5): binários, regras, avisos de terceiros, SBOMs
# CycloneDX e SHA256SUMS. Roda igual na máquina local e no workflow de release.
# Uso: pwsh tools/package_release.ps1 [-Out dist] [-SkipBuild]
param(
    [string]$Out = "dist",
    [switch]$SkipBuild
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
if (-not [IO.Path]::IsPathRooted($Out)) { $Out = Join-Path $root $Out }

function Invoke-Checked([string]$what, [scriptblock]$block) {
    & $block
    if ($LASTEXITCODE -ne 0) { throw "$what falhou (código $LASTEXITCODE)" }
}

if (-not $SkipBuild) {
    Invoke-Checked "build da CLI" { cargo build --release --locked }
    Push-Location frontend
    Invoke-Checked "npm ci" { npm ci }
    Invoke-Checked "build do app desktop" { npx tauri build --no-bundle }
    Pop-Location
}

if (Test-Path $Out) { Remove-Item -Recurse -Force $Out }
New-Item -ItemType Directory -Force $Out | Out-Null
Copy-Item target/release/cerberus.exe, frontend/src-tauri/target/release/cerberus-desktop.exe, `
    rules/cerberus-base.yar, THIRD_PARTY_NOTICES.md, NOTAS-DE-RELEASE.md $Out
foreach ($license in Get-ChildItem -File -Filter "LICENSE*" -ErrorAction SilentlyContinue) {
    Copy-Item $license.FullName $Out
}

# SBOM do núcleo e do shell. O unrar_sys aparece como MIT/Apache, mas compila o UnRAR, que tem
# licença própria: o SBOM declara as duas (ADR-013).
function Add-UnrarLicense([string]$sbom) {
    $doc = Get-Content $sbom -Raw | ConvertFrom-Json
    $marked = 0
    foreach ($component in @($doc.components)) {
        if ($component.name -eq "unrar_sys") {
            $component | Add-Member -Force -NotePropertyName licenses -NotePropertyValue @(
                @{ expression = "(MIT OR Apache-2.0) AND LicenseRef-UnRAR" })
            $marked++
        }
    }
    if ($marked -eq 0) { throw "unrar_sys ausente em $sbom" }
    # UTF-8 sem BOM no PowerShell 5.1 e no 7.
    [IO.File]::WriteAllText((Resolve-Path $sbom), ($doc | ConvertTo-Json -Depth 64), (New-Object Text.UTF8Encoding $false))
}
foreach ($crate in @(@{ Dir = "."; Name = "sbom-cerberus" }, @{ Dir = "frontend/src-tauri"; Name = "sbom-cerberus-desktop" })) {
    Push-Location $crate.Dir
    Invoke-Checked "SBOM $($crate.Name)" { cargo cyclonedx --format json --override-filename $crate.Name }
    Pop-Location
    $file = Join-Path $crate.Dir "$($crate.Name).json"
    Add-UnrarLicense $file
    Move-Item -Force $file (Join-Path $Out "$($crate.Name).cdx.json")
}
Push-Location frontend
$frontendSbom = (npm sbom --sbom-format cyclonedx --omit dev) -join "`n"
if ($LASTEXITCODE -ne 0) { throw "SBOM do frontend falhou" }
[IO.File]::WriteAllText((Join-Path $Out "sbom-cerberus-frontend.cdx.json"), $frontendSbom, (New-Object Text.UTF8Encoding $false))
Pop-Location

# SHA256SUMS no formato do sha256sum (hash, dois espaços, nome).
$sums = Get-ChildItem -File $Out | Where-Object Name -ne "SHA256SUMS" | Sort-Object Name | ForEach-Object {
    "{0}  {1}" -f (Get-FileHash -Algorithm SHA256 $_.FullName).Hash.ToLower(), $_.Name
}
Set-Content -Encoding ascii (Join-Path $Out "SHA256SUMS") $sums
Get-ChildItem -File $Out | Select-Object Name, @{ n = "MB"; e = { [math]::Round($_.Length / 1MB, 2) } } | Format-Table -AutoSize
