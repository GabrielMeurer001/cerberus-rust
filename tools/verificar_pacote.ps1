# Confere um pacote de release montado por tools/package_release.ps1 (A27, REL-01): arquivos
# obrigatórios, SHA256SUMS completo e correto, SBOMs CycloneDX válidos, nada de desenvolvimento e a
# CLI do pacote analisando um arquivo inerte. Sai com código 1 no primeiro conjunto de falhas.
# Uso: pwsh tools/verificar_pacote.ps1 [-Pacote dist]
param([string]$Pacote = "dist")
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
if (-not [IO.Path]::IsPathRooted($Pacote)) { $Pacote = Join-Path $root $Pacote }
$falhas = New-Object System.Collections.Generic.List[string]
function Conferir([string]$nome, [bool]$ok, [string]$detalhe = "") {
    if ($ok) { Write-Output "PASS $nome" } else { Write-Output "FAIL $nome $detalhe"; $falhas.Add($nome) }
}

# 1. Arquivos obrigatórios, inclusive as duas licenças de MIT OR Apache-2.0.
$obrigatorios = @(
    "cerberus.exe", "cerberus-desktop.exe", "cerberus-base.yar", "THIRD_PARTY_NOTICES.md",
    "NOTAS-DE-RELEASE.md", "LICENSE-MIT", "LICENSE-APACHE", "SHA256SUMS",
    "sbom-cerberus.cdx.json", "sbom-cerberus-desktop.cdx.json", "sbom-cerberus-frontend.cdx.json"
)
foreach ($arquivo in $obrigatorios) {
    Conferir "arquivo $arquivo" (Test-Path -PathType Leaf (Join-Path $Pacote $arquivo))
}

# 2. SHA256SUMS: cada linha confere e todo arquivo do pacote está listado.
$somas = Join-Path $Pacote "SHA256SUMS"
if (Test-Path $somas) {
    $listados = @{}
    foreach ($linha in Get-Content $somas) {
        if ($linha -notmatch '^([0-9a-f]{64})  (.+)$') { Conferir "SHA256SUMS linha válida" $false $linha; continue }
        $listados[$Matches[2]] = $true
        $caminho = Join-Path $Pacote $Matches[2]
        $ok = (Test-Path $caminho) -and ((Get-FileHash -Algorithm SHA256 $caminho).Hash.ToLower() -eq $Matches[1])
        Conferir "soma de $($Matches[2])" $ok
    }
    foreach ($f in Get-ChildItem -File $Pacote | Where-Object Name -ne "SHA256SUMS") {
        Conferir "$($f.Name) listado no SHA256SUMS" $listados.ContainsKey($f.Name)
    }
}

# 3. SBOMs CycloneDX, com o UnRAR declarado no do núcleo (ADR-013).
foreach ($sbom in Get-ChildItem -File $Pacote -Filter "*.cdx.json") {
    try {
        $doc = Get-Content $sbom.FullName -Raw | ConvertFrom-Json
        Conferir "SBOM $($sbom.Name) é CycloneDX" ($doc.bomFormat -eq "CycloneDX")
    } catch { Conferir "SBOM $($sbom.Name) é JSON" $false $_.Exception.Message }
}
$nucleo = Join-Path $Pacote "sbom-cerberus.cdx.json"
if (Test-Path $nucleo) {
    Conferir "SBOM declara a licença do UnRAR" ((Get-Content $nucleo -Raw) -match "LicenseRef-UnRAR")
}

# 4. Nada de artefato de desenvolvimento.
$proibidos = Get-ChildItem -Recurse -Force $Pacote | Where-Object {
    $_.Name -match '\.(pdb|d|ilk|exp|lib|sqlite)$' -or $_.Name -in @('.git', 'node_modules', 'target')
}
Conferir "sem artefatos de desenvolvimento" ($null -eq $proibidos) (($proibidos | ForEach-Object Name) -join ', ')

# 5. A CLI do pacote analisa um arquivo inerte com as regras do pacote e devolve o relatório.
$cli = Join-Path $Pacote "cerberus.exe"
if (Test-Path $cli) {
    $tmp = New-Item -ItemType Directory -Force (Join-Path ([IO.Path]::GetTempPath()) "cerberus-pacote-$PID")
    try {
        $amostra = Join-Path $tmp "notas.txt"
        Set-Content -Encoding ascii $amostra "texto inerte"
        $vazia = Join-Path $tmp "vazia.json"
        Set-Content -Encoding ascii $vazia '{"name":"vazia","version":"1","entries":[]}'
        $saida = & $cli scan --rules (Join-Path $Pacote "cerberus-base.yar") --hashes $vazia $amostra 2>$null
        $codigo = $LASTEXITCODE
        $relatorio = $null
        try { $relatorio = ($saida -join "`n") | ConvertFrom-Json } catch {}
        Conferir "CLI do pacote analisa arquivo inerte" ($codigo -eq 0 -and $relatorio.schema_version -and $relatorio.subjects.Count -eq 1) "código $codigo"
    } finally { Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue }
}

if ($falhas.Count) { Write-Output "$($falhas.Count) falha(s)"; exit 1 }
Write-Output "pacote conferido"
