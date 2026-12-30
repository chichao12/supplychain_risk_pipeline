# E2E maven 观察者：轮询服务器 done marker，完成后打印结果摘要
# 用法: powershell -File scripts\watch_e2e_maven.ps1
$doneFile = "/opt/scrp/logs/e2e-maven.done"
$n = 0
$max = 60   # 2min x 60 = 120 min 上限
while ($n -lt $max) {
    $o = ssh -o ConnectTimeout=10 -o BatchMode=yes cve-lab "if [ -f $doneFile ]; then echo DONE_RC=`$(cat $doneFile); echo ---LOG-TAIL---; tail -60 /opt/scrp/logs/e2e-maven.log; echo ---OUT-TAIL---; tail -8 /opt/scrp/logs/e2e-maven.out; else echo WAITING; fi" 2>$null
    if ("$o" -match 'DONE_RC=(\d+)') {
        Write-Output "E2E_MAVEN_FINISHED poll#${n} rc=$($Matches[1])"
        $o | Out-String | Write-Output
        exit 0
    }
    if ($n -eq 0 -or ($n % 5 -eq 0)) {
        Write-Output "poll#${n} still running: $(($o | Select-String 's0\d|E2E_EXIT' | Select-Object -Last 2) -join ' | ')"
    }
    $n++
    Start-Sleep -Seconds 120
}
Write-Output 'E2E_MAVEN_WATCH_TIMEOUT'
