# E2E mocha 完成观察者：轮询 done 标记，出现后打印退出码 + 输出尾部
# 用法: powershell -ExecutionPolicy Bypass -File scripts\watch_e2e_mocha.ps1
$n = 0
$max = 45   # 60s x 45 = 45min 上限
while ($n -lt $max) {
    $o = ssh -o ConnectTimeout=15 cve-lab 'if [ -f /opt/scrp/logs/e2e-mocha.done ]; then echo DONE=$(cat /opt/scrp/logs/e2e-mocha.done); echo ---OUT-TAIL---; tail -75 /opt/scrp/logs/e2e-mocha.out; else echo WAITING; tail -2 /opt/scrp/logs/e2e-mocha.out 2>/dev/null; fi' 2>$null
    if ("$o" -match 'DONE=\d+') {
        Write-Output $o
        break
    } else {
        if ($n -eq 0 -or ($n % 5 -eq 0)) { Write-Output "poll#${n} $o" }
    }
    $n++
    Start-Sleep -Seconds 60
}
if ($n -ge $max) { Write-Output 'E2E_WATCH_TIMEOUT_45MIN' }
