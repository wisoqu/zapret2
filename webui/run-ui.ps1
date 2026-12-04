$ErrorActionPreference = 'Stop'
$scriptPath = Join-Path $PSScriptRoot 'server.py'

if (-not (Test-Path -LiteralPath $scriptPath)) {
    Write-Host "Не найден файл панели: $scriptPath" -ForegroundColor Red
    exit 1
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
$isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host 'Для управления WinDivert нужны права администратора. Открою запрос UAC…' -ForegroundColor Yellow
    $quotedPath = '"' + $PSCommandPath.Replace('"', '""') + '"'
    Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList "-NoProfile -File $quotedPath"
    exit 0
}

$pythonLauncher = Get-Command 'py.exe' -ErrorAction SilentlyContinue
if ($pythonLauncher) {
    Write-Host 'Запускаю локальную панель на http://127.0.0.1:8765' -ForegroundColor Green
    Write-Host 'Не закрывайте это окно, пока используете панель.' -ForegroundColor DarkGray
    & $pythonLauncher.Source -3 $scriptPath
    exit $LASTEXITCODE
}

$python = Get-Command 'python.exe' -ErrorAction SilentlyContinue
if (-not $python) { $python = Get-Command 'python' -ErrorAction SilentlyContinue }
if (-not $python) {
    Write-Host 'Python 3 не найден. Установите Python 3 и запустите этот файл снова.' -ForegroundColor Red
    exit 1
}

Write-Host 'Запускаю локальную панель на http://127.0.0.1:8765' -ForegroundColor Green
Write-Host 'Не закрывайте это окно, пока используете панель.' -ForegroundColor DarkGray
& $python.Source $scriptPath
exit $LASTEXITCODE
