#!/usr/bin/env python3
"""E2E run 诊断：stages / image_lock / 关键日志尾部。"""
import json
import sys
from pathlib import Path

run = Path(sys.argv[1] if len(sys.argv) > 1 else "/opt/scrp/runs/e2e-maven")
st = json.loads((run / "state.json").read_text(encoding="utf-8"))
for k, v in (st.get("stages") or {}).items():
    print(k, v.get("status"), (v.get("error") or "")[:300])
print("image_lock:", json.dumps(st.get("image_lock"), ensure_ascii=False)[:200])
print("inputs:", json.dumps(st.get("inputs"), ensure_ascii=False)[:200])

for log in ("s04_dependencies", "s05_components", "s06_scan", "s09_report"):
    p = run / "logs" / f"{log}.log"
    print(f"--- {log} ---")
    if p.exists():
        lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
        print("\n".join(lines[-10:]))
    else:
        print("MISSING")
