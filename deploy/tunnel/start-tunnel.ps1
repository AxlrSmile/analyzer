# Public link to the analyzer running on this laptop: Cloudflare quick tunnel + password (Caddy).
# Before running: Ollama is running, and the web app is started with run-web.ps1 (http://127.0.0.1:8080).
# Stop with Enter (or close the window): the tunnel and the proxy are stopped, the link stops working.
$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot

function Find-Tool([string]$name) {
    $cmd = Get-Command $name -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    throw "$name не найден. Установите: winget install $(if ($name -eq 'caddy') {'CaddyServer.Caddy'} else {'Cloudflare.cloudflared'}) и откройте новое окно PowerShell."
}
$caddy = Find-Tool 'caddy'
$cloudflared = Find-Tool 'cloudflared'

try { Invoke-WebRequest -UseBasicParsing http://127.0.0.1:8080/ -TimeoutSec 3 | Out-Null }
catch { throw 'Анализатор не отвечает на http://127.0.0.1:8080. Сначала запустите run-web.ps1 в папке проекта.' }

# New random password for every run.
$bytes = New-Object byte[] 15
[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
$password = ([Convert]::ToBase64String($bytes) -replace '[+/=]', '').Substring(0, 16)
$hash = (& $caddy hash-password --plaintext $password).Trim()

$env:DEMO_USER = 'demo'
$env:DEMO_PASSWORD_HASH = $hash
$log = Join-Path $env:TEMP 'analyzer-tunnel'
New-Item -ItemType Directory -Force $log | Out-Null

$proxy = Start-Process -FilePath $caddy -ArgumentList 'run', '--config', "`"$here\Caddyfile`"", '--adapter', 'caddyfile' `
    -RedirectStandardOutput "$log\caddy-out.txt" -RedirectStandardError "$log\caddy-err.txt" -WindowStyle Hidden -PassThru
Start-Sleep -Seconds 2
if ($proxy.HasExited) { Get-Content "$log\caddy-err.txt" -Tail 20; throw 'Caddy не запустился (см. выше).' }

$tunnel = Start-Process -FilePath $cloudflared -ArgumentList 'tunnel', '--no-autoupdate', '--url', 'http://127.0.0.1:8081' `
    -RedirectStandardOutput "$log\tunnel-out.txt" -RedirectStandardError "$log\tunnel-err.txt" -WindowStyle Hidden -PassThru

$url = $null
for ($i = 0; $i -lt 60 -and -not $url; $i++) {
    Start-Sleep -Seconds 1
    $m = Select-String -Path "$log\tunnel-err.txt" -Pattern 'https://[a-z0-9-]+\.trycloudflare\.com' -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($m) { $url = $m.Matches[0].Value }
    if ($tunnel.HasExited) { break }
}

try {
    if (-not $url) { Get-Content "$log\tunnel-err.txt" -Tail 20; throw 'Туннель не выдал адрес (см. выше).' }
    Write-Host ''
    Write-Host "Ссылка:  $url" -ForegroundColor Green
    Write-Host 'Логин:   demo'
    Write-Host "Пароль:  $password"
    Write-Host ''
    Write-Host 'Демо: не загружайте настоящий код. Ссылка меняется при каждом запуске.'
    Read-Host 'Нажмите Enter, чтобы остановить туннель'
} finally {
    foreach ($p in $tunnel, $proxy) { if ($p -and -not $p.HasExited) { Stop-Process -Id $p.Id -Force } }
    Write-Host 'Туннель и прокси остановлены.'
}
