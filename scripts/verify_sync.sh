#!/usr/bin/env bash
set -u
# 注意：runner.py 本就位于 pipeline/ 根目录（曾误删真模块致 poetry 四跑
# s04/s06 ModuleNotFoundError，已从本地恢复）
echo "runner.py: $(ls -la /opt/scrp/app/pipeline/runner.py | awk '{print $5, $NF}')"
echo "双文件模板存在: $(grep -c '_ORT_REPO_TMPL' /opt/scrp/app/pipeline/adapters/ort_analyzer.py)"
echo "load_subjects 修复存在: $(grep -c 'setdefault(s.key, s)' /opt/scrp/app/pipeline/orchestrator.py)"
python3 -c "
import sys; sys.path.insert(0, '/opt/scrp/app')
from pipeline.runner import ToolExecutor
import pipeline.orchestrator, pipeline.adapters
print('IMPORT_OK')"
