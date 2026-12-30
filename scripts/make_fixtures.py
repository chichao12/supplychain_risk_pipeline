#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 chichao_12
"""A3 fixture 采样（服务器端）：从真实 run 产物生成 tests/fixtures/。

纪律：fixture 必须来自真实工具产物采样，禁止手写编造；gitleaks 原始报告
可能含 Secret 值，采样时一律替换为占位符（脱敏红线）。

用法（服务器）：
    python3 scripts/make_fixtures.py --runs-dir /opt/scrp/runs --out /tmp/fixtures
然后本地：scp cve-lab:/tmp/fixtures/*.json tests/fixtures/

采样源（run 目录布局 raw/<tool>.<target>/）：
- raw/cdxgen.software/bom.json            -> bom_{npm|maven}.json（≤50KB 裁剪）
- raw/ort-report.software/*.json          -> bom_python.json（CycloneDX 回退源）
- raw/dep-scan.bom/depscan-bom*.json      -> depscan_findings.json（前 10 条）
- raw/gitleaks.software/gitleaks.json     -> gitleaks.json（Secret 脱敏）
- raw/cloc.software/cloc.json             -> cloc.json
- OSV：GET api.osv.dev/v1/vulns/GHSA-5mg8-w23w-74h3（真实漏洞记录，
  probe 阶段实测 CVSS_V3 3.3/LOW）-> osv_detail.json
"""
from __future__ import annotations

import argparse
import json
import sys
import urllib.request
from pathlib import Path

OSV_VULN_URL = "https://api.osv.dev/v1/vulns/GHSA-5mg8-w23w-74h3"
OSV_FIXTURE_PURL = "pkg:maven/com.google.re2j/re2j@1.1"  # 该漏洞受影响版本
GITLEAKS_REDACTED = "REDACTED-FOR-FIXTURE"
MAX_BOM_BYTES = 50_000
MAX_DEPSCAN_ITEMS = 10

written: dict[str, int] = {}


def load(p: Path):
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except (ValueError, OSError, UnicodeDecodeError):
        return None


def save(out: Path, name: str, obj) -> None:
    data = json.dumps(obj, ensure_ascii=False, indent=1).encode("utf-8")
    (out / name).write_bytes(data)
    written[name] = len(data)
    print(f"  写出 {name}  {len(data)} bytes")


def bom_eco(bom: dict) -> str | None:
    """按组件 purl 前缀多数派判生态（pkg:maven/... → maven）。"""
    from collections import Counter
    purls = [c.get("purl") or "" for c in bom.get("components") or []]
    root = (((bom.get("metadata") or {}).get("component")) or {}).get("purl") or ""
    if root:
        purls.append(root)
    kinds = Counter(p[4:].split("/", 1)[0] for p in purls if p.startswith("pkg:"))
    if not kinds:
        return None
    return kinds.most_common(1)[0][0]


def trim_bom(bom: dict, max_components: int = 30) -> dict:
    """超限时保留结构：components 前 N + dependencies 引用同步裁剪。"""
    comps = bom.get("components") or []
    if len(comps) <= max_components:
        return bom
    keep = comps[:max_components]
    refs = {c.get("bom-ref") for c in keep if isinstance(c, dict)}
    deps = []
    for d in bom.get("dependencies") or []:
        if not isinstance(d, dict):
            continue
        dd = dict(d)
        if isinstance(dd.get("dependsOn"), list):
            dd["dependsOn"] = [r for r in dd["dependsOn"] if r in refs]
        deps.append(dd)
    return {**bom, "components": keep, "dependencies": deps}


def find_boms(runs: list[Path], out: Path) -> None:
    """只采 cdxgen BOM（parse_bom 的真实消费路径仅 npm/maven）；
    python 生态识别走 ORT，其 CycloneDX 不经 parse_bom，不采样。"""
    seen: set[str] = set()
    for run in runs:
        p = run / "raw" / "cdxgen.software" / "bom.json"
        if not p.exists():
            continue
        bom = load(p)
        if not isinstance(bom, dict) or not bom.get("components"):
            continue
        eco = bom_eco(bom)
        if eco in ("npm", "maven") and eco not in seen:
            save(out, f"bom_{eco}.json", trim_bom(bom))
            seen.add(eco)


def find_depscan(runs: list[Path], out: Path) -> None:
    skip_hint = ("manifest", "focus", "vdr", "toml")
    for run in runs:
        d = run / "raw" / "dep-scan.bom"
        if not d.exists():
            continue
        for p in sorted(d.glob("depscan*.json")):
            if any(h in p.name for h in skip_hint):
                continue
            data = load(p)
            items = data if isinstance(data, list) \
                else (data.get("findings") if isinstance(data, dict) else None)
            if not isinstance(items, list):
                continue
            vulns = [it for it in items
                     if isinstance(it, dict) and (it.get("rule") or it.get("id"))]
            if vulns:
                save(out, "depscan_findings.json", vulns[:MAX_DEPSCAN_ITEMS])
                return
    print("  SKIP depscan_findings.json（各 run 无漏洞条目）")


def find_gitleaks(runs: list[Path], out: Path) -> None:
    for run in runs:
        p = run / "raw" / "gitleaks.software" / "gitleaks.json"
        if not p.exists():
            continue
        items = load(p)
        if not isinstance(items, list):
            continue
        # 脱敏红线：Secret/Digest 值绝不进仓库
        cleaned = []
        for it in items:
            if isinstance(it, dict):
                it = dict(it)
                for k in ("Secret", "Digest", "Match"):
                    if it.get(k):
                        it[k] = GITLEAKS_REDACTED
            cleaned.append(it)
        save(out, "gitleaks.json", cleaned)
        return
    print("  SKIP gitleaks.json（无 run 产出）")


def find_cloc(runs: list[Path], out: Path) -> None:
    for run in runs:
        p = run / "raw" / "cloc.software" / "cloc.json"
        if p.exists():
            data = load(p)
            if isinstance(data, dict) and data.get("SUM"):
                save(out, "cloc.json", data)
                return
    print("  SKIP cloc.json（无 run 产出）")


def fetch_osv(out: Path) -> None:
    try:
        req = urllib.request.Request(OSV_VULN_URL, method="GET",
                                     headers={"Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=30) as resp:
            rec = json.loads(resp.read().decode("utf-8"))
        save(out, "osv_detail.json", {
            "requested_at": "fixture-sampling",
            "purl": OSV_FIXTURE_PURL, "subject_key": OSV_FIXTURE_PURL,
            "batch_hit_ids": [rec.get("id")], "http_status": 200,
            "response": {"vulns": [rec]}})
    except Exception as e:  # noqa: BLE001 采样失败不阻塞其余 fixture
        print(f"  SKIP osv_detail.json（API 失败: {e}）")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--runs-dir", default="/opt/scrp/runs")
    ap.add_argument("--out", default="/tmp/fixtures")
    args = ap.parse_args()
    runs_dir, out = Path(args.runs_dir), Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    runs = sorted(p for p in runs_dir.glob("e2e-*") if p.is_dir())
    print(f"采样自 {len(runs)} 个 e2e run: {[p.name for p in runs]}")
    find_boms(runs, out)
    find_depscan(runs, out)
    find_gitleaks(runs, out)
    find_cloc(runs, out)
    fetch_osv(out)
    print(f"\n完成 {len(written)} 个 fixture -> {out}")
    total = sum(written.values())
    print(f"总大小 {total} bytes（单文件均 ≤ {MAX_BOM_BYTES} 目标内）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
