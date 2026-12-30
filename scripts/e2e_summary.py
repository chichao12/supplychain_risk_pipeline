# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 chichao_12
#!/usr/bin/env python3
"""E2E 运行结果摘要打印。用法: python3 e2e_summary.py /opt/scrp/runs/<run_id>"""
import json
import sys
from pathlib import Path

run = Path(sys.argv[1])
st = json.loads((run / "state.json").read_text(encoding="utf-8"))
print("=== stages ===")
for name in ("s01_identify", "s02_software_metadata", "s03_fetch_sources",
             "s04_dependencies", "s05_components", "s06_scan",
             "s07_normalize", "s08_compliance", "s09_report"):
    s = st["stages"].get(name) or {}
    print(f"{name}: {s.get('status')} err={s.get('error')}")
norm = run / "normalized"
fj = norm / "findings.json"
if fj.exists():
    d = json.loads(fj.read_text(encoding="utf-8"))
    fs = d.get("findings") or []
    print(f"findings: total={len(fs)} dedup_removed={d.get('dedup_removed')}")
    for f in fs[:8]:
        print(f"  [{f.get('severity')}] {f.get('identifier')} @ "
              f"{str(f.get('subject_key') or '')[:50]}")
cj = norm / "compliance.json"
if cj.exists():
    d = json.loads(cj.read_text(encoding="utf-8"))
    rec = d.get("recommendation") or {}
    print("recommendation:", rec.get("recommendation"))
    print("assessed subjects:", len(d.get("assessments") or {}))
rep = run / "report"
print("report files:", sorted(p.name for p in rep.glob("*"))
      if rep.exists() else "MISSING")
