@echo off
rem Abre o app desktop do Cerberus em modo de desenvolvimento (Tauri + Vite).
rem Fechar a janela do app encerra tudo.
setlocal
cd /d "%~dp0frontend" || goto :erro

where npm >nul 2>nul || (echo npm nao encontrado. Instale o Node.js. & goto :erro)
where cargo >nul 2>nul || (echo cargo nao encontrado. Instale o Rust. & goto :erro)

if not exist node_modules (
    echo Instalando dependencias do frontend...
    call npm install || goto :erro
)

echo Compilando e abrindo o Cerberus (a primeira vez demora)...
call npx tauri dev || goto :erro
exit /b 0

:erro
echo.
echo Nao foi possivel abrir o Cerberus.
pause
exit /b 1
