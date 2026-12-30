# 服务器恢复后执行：重传全部修复文件 + 部署校验
# 用法: powershell -File scripts\resync.ps1
$ErrorActionPreference = "Stop"
$ROOT = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path

$files = @(
    "pipeline\compliance.py", "pipeline\models.py", "pipeline\gh.py",
    "pipeline\orchestrator.py",
    "pipeline\adapters\ort_analyzer.py", "pipeline\adapters\depscan.py",
    "config\rules.yaml"
)
foreach ($f in $files) {
    $src = Join-Path $ROOT $f
    # 目录映射: config\ -> /opt/scrp/app/config/，pipeline\adapters\ -> .../adapters/
    if ($f -like "config\*") {
        $dst = "/opt/scrp/app/config/"
    } elseif ($f -like "pipeline\adapters\*") {
        $dst = "/opt/scrp/app/pipeline/adapters/"
    } else {
        $dst = "/opt/scrp/app/pipeline/"
    }
    scp $src ("cve-lab:" + $dst)
    Write-Output "SENT $f -> $dst"
}

scp "$ROOT\scripts\server_recover.sh" "cve-lab:/opt/scrp/"
Write-Output "RECOVER_CHECK:"
ssh cve-lab "bash /opt/scrp/server_recover.sh"
