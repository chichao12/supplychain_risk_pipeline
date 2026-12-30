# dep-scan 完成观察者：轮询 done.marker，出现后输出退出码 + 日志尾部 + 输出目录清单
# 用法: powershell -ExecutionPolicy Bypass -File scripts\watch_depscan.ps1
$n = 0
$max = 60   # 60 分钟上限
while ($n -lt $max) {
    $o = ssh -o ConnectTimeout=10 cve-lab 'if [ -f /opt/scrp/probe/dep-scan-mocha/done.marker ]; then echo MARKER=$(cat /opt/scrp/probe/dep-scan-mocha/done.marker); echo ---LOG-TAIL---; tail -25 /opt/scrp/logs/depscan-mocha.log; echo ---OUT-DIR---; ls -la /opt/scrp/probe/dep-scan-mocha/; echo ---DISK---; df -h /mnt/volume_DATA | tail -1; else echo WAITING; fi' 2>$null
    if ("$o" -match 'MARKER=(\d+)') {
        Write-Output $o
        break
    } else {
        if ($n -eq 0 -or ($n % 5 -eq 0)) { Write-Output "poll#${n} $o" }
    }
    $n++
    Start-Sleep -Seconds 60
}
if ($n -ge $max) { Write-Output 'WATCH_TIMEOUT_60MIN' }
