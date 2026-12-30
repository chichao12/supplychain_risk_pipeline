# 服务器重连观察者：恢复后自动补传并执行 probe19（app-only VDB 扫描验证）
$n = 0
$max = 45   # 2min x 45 = 90 min 上限
while ($n -lt $max) {
    ssh -o ConnectTimeout=10 -o BatchMode=yes cve-lab 'echo UP' 2>$null | Out-Null
    if ($LASTEXITCODE -eq 0) {
        Write-Output "SERVER_BACK_AT_POLL${n}"
        scp "$PSScriptRoot\probe19_scan_apponly.sh" cve-lab:/opt/scrp/
        ssh cve-lab 'bash /opt/scrp/probe19_scan_apponly.sh'
        exit 0
    }
    if ($n -eq 0 -or ($n % 5 -eq 0)) { Write-Output "poll#${n} still down" }
    $n++
    Start-Sleep -Seconds 120
}
Write-Output 'RECONNECT_TIMEOUT_90MIN'
