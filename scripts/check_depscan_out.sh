#!/usr/bin/env bash
# dep-scan 输出结构核对：验证实际 JSON 字段与 adapters/depscan.py 解析假设的匹配度
# 前置：probe12 完成（done.marker 存在）
set -u
M=/opt/scrp/probe/dep-scan-mocha
echo "=== marker(退出码) ==="
cat $M/done.marker 2>/dev/null || echo NO_MARKER
echo "=== output files ==="
ls -la $M/
python3 - "$M" <<'EOF'
import json, sys, pathlib
m = pathlib.Path(sys.argv[1])
EXPECT = ("id", "cve_id", "osv_id", "purl", "package", "version", "severity",
          "cvss_score", "fix_version", "fix_versions", "kev", "cisa_kev",
          "aliases", "related_ids", "short_description", "summary",
          "description", "related_urls")
files = sorted(m.glob("*.json"))
if not files:
    print("NO_JSON_OUTPUT")
    sys.exit(0)
for p in files:
    print(f"--- {p.name}  {p.stat().st_size} bytes")
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception as e:
        print("  PARSE_FAIL:", e)
        continue
    if isinstance(data, list):
        print(f"  JSON array, {len(data)} items")
        items = data
    elif isinstance(data, dict):
        print("  dict keys:", sorted(data.keys())[:20])
        if "runs" in data:   # SARIF
            items = []
            for r in data["runs"]:
                for res in r.get("results") or []:
                    flat = dict(res.get("properties") or {})
                    flat.setdefault("id", res.get("ruleId") or "")
                    items.append(flat)
            print(f"  SARIF: runs={len(data['runs'])} flattened results={len(items)}")
        else:
            items = []
    else:
        items = []
    if items:
        it = items[0]
        print("  item[0] keys:", sorted(it.keys())[:40])
        print("  --- adapter 期望字段命中情况 ---")
        for k in EXPECT:
            if k in it:
                print(f"  HIT  {k} = {str(it[k])[:100]}")
        miss = [k for k in EXPECT if k not in it]
        print("  MISS:", miss)
        # severity 分布抽样
        from collections import Counter
        sev = Counter(str(i.get("severity")) for i in items)
        print("  severity 分布:", dict(sev))
EOF
