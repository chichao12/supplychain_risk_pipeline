#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# A4 假绿防线：断言 run 产物比应用代码新。
#
# 背景：改代码/换镜像后若误跑旧产物或命中旧缓存层，报告照样"绿"但结论
# 属于旧代码——假绿。本脚本在 e2e 收尾处硬断言：run 目录内产物的最新
# mtime 必须晚于 app 目录全部 *.py 的最新 mtime（fail-closed）。
#
# 用法: assert_fresh_run.sh <run_dir> <app_dir> [label]
# 退出: 0 = 新鲜；1 = 过期 / 产物缺失 / 目录不存在（一律视为失败）
set -u
RUN_DIR=${1:?用法: assert_fresh_run.sh <run_dir> <app_dir> [label]}
APP_DIR=${2:?缺 app_dir}
LABEL=${3:-e2e}

if [ ! -d "$RUN_DIR" ]; then
  echo "A4_FAIL [$LABEL]: run 目录不存在: $RUN_DIR"
  exit 1
fi
if [ ! -d "$APP_DIR" ]; then
  echo "A4_FAIL [$LABEL]: app 目录不存在: $APP_DIR"
  exit 1
fi

# 关键产物存在性（缺一即假绿嫌疑）
for rel in state.json normalized; do
  if [ ! -e "$RUN_DIR/$rel" ]; then
    echo "A4_FAIL [$LABEL]: 关键产物缺失: $RUN_DIR/$rel"
    exit 1
  fi
done

app_mtime=$(find "$APP_DIR" -name '*.py' -type f -printf '%T@\n' 2>/dev/null | sort -n | tail -1)
run_mtime=$(find "$RUN_DIR" -type f -printf '%T@\n' 2>/dev/null | sort -n | tail -1)
if [ -z "$app_mtime" ] || [ -z "$run_mtime" ]; then
  echo "A4_FAIL [$LABEL]: mtime 采集失败 (app=$app_mtime run=$run_mtime)"
  exit 1
fi

newer=$(awk -v r="$run_mtime" -v a="$app_mtime" 'BEGIN{print (r>a) ? 1 : 0}')
if [ "$newer" != "1" ]; then
  echo "A4_FAIL [$LABEL]: 产物不比代码新"
  echo "  app  最新代码 mtime: $app_mtime ($(find "$APP_DIR" -name '*.py' -type f -newer "$RUN_DIR/state.json" -printf '%p\n' 2>/dev/null | head -5))"
  echo "  run  最新产物 mtime: $run_mtime"
  echo "  => 存在比本次 run 更新的代码改动；本次结论可能属于旧代码（假绿）"
  exit 1
fi

echo "A4_OK [$LABEL]: run 产物新鲜（产物 mtime $run_mtime > 代码 mtime $app_mtime）"
exit 0
