# Compila os fixtures .NET inertes do T-YARA-04 (tests/fixtures/dotnet/src/*.cs) com o csc do
# .NET Framework que vem no Windows. Nenhum fixture tem ponto de entrada nem é executado: só o
# compilador grava as referências de assembly e os nomes de membros que as regras procuram.
# Uso: powershell -NoProfile -File tools/gerar_fixtures_dotnet.ps1
$ErrorActionPreference = 'Stop'
$dir = Join-Path $PSScriptRoot '..\tests\fixtures\dotnet'
$csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
Push-Location $dir
try {
    & $csc -nologo -target:library -out:BepInEx.dll src\BepInEx.cs
    if ($LASTEXITCODE -ne 0) { throw 'BepInEx.dll' }
    foreach ($f in 'mod_baixa_executa', 'mod_persistencia', 'mod_credenciais', 'mod_shell_oculto', 'mod_benigno') {
        & $csc -nologo -target:library -r:BepInEx.dll "-out:$f.dll" "src\$f.cs"
        if ($LASTEXITCODE -ne 0) { throw $f }
    }
    & $csc -nologo -target:library -out:ferramenta_sem_loader.dll src\ferramenta_sem_loader.cs
    if ($LASTEXITCODE -ne 0) { throw 'ferramenta_sem_loader' }
} finally {
    Pop-Location
}
