# Keeps trying to create the Always Free Ampere A1 VM until Oracle has capacity.
# Needs: OCI CLI with ~/.oci/config (API key), the VCN with a "public" subnet, ~/.ssh/oracle_demo.pub.
# Run:  powershell -ExecutionPolicy Bypass -File retry-launch.ps1
# Stops by itself when the VM exists. Ctrl+C stops it at any time. Do not run the Cloud Shell loop at the same time.
param(
    [int]$Ocpus = 4,
    [int]$MemoryGb = 24,
    [string]$Name = 'analyzer-demo',
    [string]$SshKey = "$HOME\.ssh\oracle_demo.pub",
    [int]$RetrySeconds = 120
)
$ErrorActionPreference = 'Stop'

if (-not (Get-Command oci -ErrorAction SilentlyContinue)) { throw 'OCI CLI не найден: winget install Oracle.OCI-CLI, затем новое окно PowerShell.' }
if (-not (Test-Path $SshKey)) { throw "Нет SSH-ключа $SshKey" }
$config = "$HOME\.oci\config"
if (-not (Test-Path $config)) { throw "Нет $config. Сначала настройте API-ключ." }
$tenancy = (Select-String -Path $config -Pattern '^\s*tenancy\s*=\s*(\S+)' | Select-Object -First 1).Matches[0].Groups[1].Value

function Invoke-Oci([string[]]$OciArgs) {
    $ErrorActionPreference = 'Continue'
    $out = & oci @OciArgs 2>&1 | ForEach-Object { "$_" }
    return [pscustomobject]@{ Ok = ($LASTEXITCODE -eq 0); Text = ($out -join "`n") }
}
function Get-Data([string[]]$OciArgs) {
    $r = Invoke-Oci $OciArgs
    if (-not $r.Ok) { throw $r.Text }
    if (-not $r.Text.Trim()) { return @() }
    return ($r.Text | ConvertFrom-Json).data
}
function Get-ExistingVm {
    Get-Data @('compute', 'instance', 'list', '-c', $tenancy, '--all') |
        Where-Object { $_.'display-name' -eq $Name -and $_.'lifecycle-state' -notin 'TERMINATED', 'TERMINATING' } |
        Select-Object -First 1
}

# Keep the laptop awake while the script runs (released automatically when it exits).
Add-Type -Namespace Win32 -Name Power -MemberDefinition '[DllImport("kernel32.dll")] public static extern uint SetThreadExecutionState(uint flags);'
[void][Win32.Power]::SetThreadExecutionState([uint32]2147483649)

Write-Host 'Ищу зону, подсеть и образ...'
$ad = (Get-Data @('iam', 'availability-domain', 'list', '-c', $tenancy) | Select-Object -First 1).name
$subnet = (Get-Data @('network', 'subnet', 'list', '-c', $tenancy, '--all') |
    Where-Object { $_.'display-name' -like '*public*' } | Select-Object -First 1).id
$image = (Get-Data @('compute', 'image', 'list', '-c', $tenancy, '--operating-system', 'Canonical Ubuntu',
        '--operating-system-version', '22.04', '--shape', 'VM.Standard.A1.Flex', '--sort-by', 'TIMECREATED') |
    Select-Object -First 1).id
if (-not $ad -or -not $subnet -or -not $image) { throw "Не нашлось: AD=$ad SUBNET=$subnet IMAGE=$image" }
Write-Host "AD: $ad"
Write-Host "Подсеть: $subnet"
Write-Host "Образ: $image"

$shapeFile = Join-Path $env:TEMP 'oci-a1-shape.json'
Set-Content -Path $shapeFile -Value ('{"ocpus": ' + $Ocpus + ', "memoryInGBs": ' + $MemoryGb + '}') -Encoding ASCII

$vm = $null
while (-not $vm) {
    $vm = Get-ExistingVm
    if ($vm) { break }
    $r = Invoke-Oci @('compute', 'instance', 'launch', '--availability-domain', $ad, '-c', $tenancy,
        '--shape', 'VM.Standard.A1.Flex', '--shape-config', "file://$shapeFile",
        '--image-id', $image, '--subnet-id', $subnet, '--assign-public-ip', 'true',
        '--display-name', $Name, '--ssh-authorized-keys-file', $SshKey)
    if ($r.Ok) { $vm = ($r.Text | ConvertFrom-Json).data; Write-Host 'ГОТОВО: машина создаётся' -ForegroundColor Green; break }
    $now = Get-Date -Format 'HH:mm:ss'
    if ($r.Text -match '(?i)capacity') { Write-Host "$now нет мест, повтор через $RetrySeconds с"; Start-Sleep $RetrySeconds }
    elseif ($r.Text -match 'TooManyRequests') { Write-Host "$now слишком часто, пауза 5 мин"; Start-Sleep 300 }
    elseif ($r.Text -match '(?i)NotAuthenticated|timed out|ConnectionError|ProxyError') { Write-Host "$now сеть или вход, повтор через $RetrySeconds с"; Start-Sleep $RetrySeconds }
    else { Write-Host 'Другая ошибка:' -ForegroundColor Red; Write-Host $r.Text; exit 1 }
}

Write-Host "Машина: $($vm.id)"
Write-Host 'Жду статус RUNNING и публичный IP...'
for ($i = 0; $i -lt 60; $i++) {
    $state = (Get-Data @('compute', 'instance', 'get', '--instance-id', $vm.id)).'lifecycle-state'
    if ($state -eq 'RUNNING') {
        $ip = (Get-Data @('compute', 'instance', 'list-vnics', '--instance-id', $vm.id) | Select-Object -First 1).'public-ip'
        Write-Host "RUNNING. Публичный IP: $ip" -ForegroundColor Green
        Write-Host "Подключение: ssh -i `"$HOME\.ssh\oracle_demo`" ubuntu@$ip"
        exit 0
    }
    Start-Sleep 10
}
Write-Host 'Машина создаётся дольше обычного, проверьте её в консоли: Compute -> Instances.'
