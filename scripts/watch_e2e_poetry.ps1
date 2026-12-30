# E2E poetry 完成观察者：轮询 done 标记（ORT analyze ~2m15s + 全流程，预计 10-20 分钟）
# 用法: powershell -ExecutionPolicy Bypass -File scripts\watch_e2e_poetry.ps1
$n = 0
$max = 40   # 60s x 40 = 40min 上限
while ($n -lt $max) {
    $o = ssh -o ConnectTimeout=15 cve-lab 'if [ -f /opt/scrp/logs/e2e-poetry.done ]; then echo DONE=$(cat /opt/scrp/logs/e2e-poetry.done); echo ---OUT-TAIL---; tail -75 /opt/scrp/logs/e2e-poetry.out; else echo WAITING; tail -2 /opt/scrp/logs/e2e-poetry.out 2>/dev/null; fi' 2>$null
    if ("$o" -match 'DONE=\d+') {
        Write-Output $o
        break
    } else {
        if ($n -eq 0 -or ($n % 5 -eq 0)) { Write-Output "poll#${n} $o" }
    }
    $n++
    Start-Sleep -Seconds 60
}
if ($n -ge $max) { Write-Output 'E2E_WATCH_TIMEOUT_40MIN' }
