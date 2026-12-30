#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 chichao_12
"""A3 工具产物契约测试：真实工具产物固化为 fixture，断言解析函数契约。

纪律（对应 images.lock 更新流程）：**改镜像/改适配器解析逻辑，先跑本测试**，
全绿后才允许进 E2E。fixture 由 scripts/make_fixtures.py 在服务器上从真实
run 产物采样生成（tests/fixtures/），禁止手写编造。

用法：
    python3 scripts/test_contract.py            # 全量（需 fixtures 就位）
    python3 scripts/test_contract.py --unit-only # 仅单元断言（无 fixture 依赖）

退出码：0=全绿；1=有断言失败（禁止部署/升级镜像）。
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

# Windows GBK 控制台兼容（服务器 Linux UTF-8 下同样安全）
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except (AttributeError, ValueError):
    pass

FIXTURES = ROOT / "tests" / "fixtures"

FAILURES: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"  PASS {name}")
    else:
        FAILURES.append(name)
        print(f"  FAIL {name}  {detail}")


def unit_tests() -> None:
    print("[unit] osv.cvss3_base_score —— 规范算法（含 Roundup）")
    from pipeline.adapters.osv import cvss3_base_score
    # 官方对齐样本：GHSA-5mg8-w23w-74h3 (3.3) 与网络向线上限 (9.8/10.0)
    check("cvss 3.3 样本",
          cvss3_base_score("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N") == 3.3)
    check("cvss 9.8 样本",
          cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8)
    check("cvss scope-changed 上限",
          cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H") == 10.0)
    check("cvss 零影响", cvss3_base_score(
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N") == 0.0)
    check("cvss 坏向量 -> None", cvss3_base_score("not-a-vector") is None)

    print("[unit] osv.parse_vuln_record —— 记录->Finding 契约")
    from pipeline.adapters.osv import parse_vuln_record
    rec = {"id": "GHSA-5mg8-w23w-74h3", "summary": "s", "aliases": ["CVE-2020-8929"],
           "database_specific": {"severity": "LOW", "cwe_ids": ["CWE-5"]},
           "published": "2020-01-01",
           "severity": [{"type": "CVSS_V3",
                         "score": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N"}],
           "affected": [{"package": {"purl": "pkg:maven/x/y@1.0"},
                         "ranges": [{"events": [{"introduced": "0"},
                                                {"fixed": "1.2"}]}]}],
           "references": [{"url": "https://a"}]}
    f = parse_vuln_record(rec, "pkg:maven/x/y@1.0", "v", "p", "l")
    check("identifier=id", f is not None and f.identifier == "GHSA-5mg8-w23w-74h3")
    check("定性 LOW 生效", f is not None and f.severity == "low")
    check("CVSS 现算入 extra", f is not None and f.extra["cvss_score"] == 3.3)
    check("修复版本", f is not None and f.extra["fix_version"] == "1.2")
    check("别名进 aliases", f is not None and "CVE-2020-8929" in f.aliases)
    check("kev 不编造", f is not None and f.extra["kev"] is None)
    check("非 dict/无 id -> None",
          parse_vuln_record({"x": 1}, "k", "v", "p", "l") is None)
    # CVSS_V4-only：不冒算
    f4 = parse_vuln_record({"id": "GHSA-V4", "severity": [
        {"type": "CVSS_V4", "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}],
        "database_specific": {}}, "pkg:npm/a@1", "v", "p", "l")
    check("V4-only 不冒算 -> unknown+needs_review",
          f4 is not None and f4.severity == "unknown" and f4.needs_review)

    print("[unit] cdxgen.parse_bom —— CycloneDX 纯解析")
    from pipeline.adapters.cdxgen import parse_bom
    bom = {"metadata": {"component": {"bom-ref": "root", "purl": "pkg:npm/r@1"}},
           "components": [{"bom-ref": "c1", "purl": "pkg:npm/a@1.0"},
                          {"bom-ref": "c2", "purl": "pkg:npm/b@2.0"},
                          {"purl": ""}],
           "dependencies": [{"ref": "root", "dependsOn": ["c1", "c2"]}]}
    pb = parse_bom(bom)
    check("组件数", len(pb["components"]) == 2)
    check("直接依赖", pb["direct_purls"] == {"pkg:npm/a@1.0", "pkg:npm/b@2.0"})
    check("根组件", pb["root"].get("purl") == "pkg:npm/r@1")

    print("[unit] gitleaks.parse_gitleaks_item —— 脱敏红线")
    from pipeline.adapters.gitleaks import parse_gitleaks_item
    fg = parse_gitleaks_item({"RuleID": "aws-key", "Description": "AWS",
                              "File": "src/a.py", "StartLine": 12,
                              "Secret": "AKIA***REAL"},
                             "pkg:npm/r@1", "gitleaks", "8", "rep")
    check("规则 ID", fg.identifier == "aws-key")
    check("Secret 值绝不写入", "AKIA***REAL" not in json.dumps(fg.to_dict()))
    check("needs_review", fg.needs_review is True)

    print("[unit] cloc.parse_cloc")
    from pipeline.adapters.cloc import parse_cloc
    pc = parse_cloc({"header": {"cloc_version": "1.90"}, "SUM": {"code": 100},
                     "Python": {"code": 80}, "Shell": {"code": 20}})
    check("代码行", pc["code"] == 100)
    check("语言", pc["languages"] == {"Python": 80, "Shell": 20})
    check("版本", pc["version"] == "1.90")

    print("[unit] gh.parse_pom_licenses —— 命名空间无关")
    from pipeline.gh import parse_pom_licenses
    lic = parse_pom_licenses(
        '<project xmlns="http://maven.apache.org/POM/4.0.0">'
        "<licenses><license><name>Apache-2.0</name></license></licenses></project>")
    check("带 xmlns 解析", lic == ["Apache-2.0"])
    check("无 licenses -> None",
          parse_pom_licenses("<project><name>x</name></project>") is None)

    print("[unit] maven_resolver.interpolate / parse_pom")
    from pipeline.maven_resolver import interpolate, parse_pom
    props = {"hamcrest.version": "1.3", "project.version": "2.10.1",
             "project.groupId": "com.google.code.gson",
             "pom.version": "2.10.1", "pom.groupId": "com.google.code.gson"}
    check("属性插值", interpolate("${hamcrest.version}", props) == "1.3")
    check("project.* 别名",
          interpolate("${project.groupId}:${project.version}", props)
          == "com.google.code.gson:2.10.1")
    check("pom.* 别名", interpolate("${pom.groupId}", props) == "com.google.code.gson")
    check("未定义保留原样", interpolate("${nope}", props) == "${nope}")
    pom_text = ('<?xml version="1.0"?>'
                '<project xmlns="http://maven.apache.org/POM/4.0.0">'
                "<parent><groupId>g</groupId><artifactId>p</artifactId>"
                "<version>1</version></parent>"
                "<artifactId>child</artifactId>"
                "<properties><foo.version>9.9</foo.version></properties>"
                "<dependencies><dependency><groupId>x</groupId><artifactId>y</artifactId>"
                "<version>${foo.version}</version>"
                "<exclusions><exclusion><groupId>z</groupId>"
                "<artifactId>w</artifactId></exclusion></exclusions>"
                "</dependency></dependencies>"
                "<dependencyManagement><dependencies>"
                "<dependency><groupId>b</groupId><artifactId>om</artifactId>"
                "<version>2</version><scope>import</scope><type>pom</type>"
                "</dependency></dependencies></dependencyManagement>"
                "<profiles><profile><dependencies><dependency>"
                "<groupId>profile-dep</groupId><artifactId>hidden</artifactId>"
                "</dependency></dependencies></profile></profiles></project>")
    raw = parse_pom(pom_text)
    check("parent 继承坐标", raw is not None and raw.group == "g"
          and raw.version == "1")
    check("顶层依赖且**不含 profiles 依赖**（probe39 教训）",
          raw is not None and len(raw.deps) == 1
          and raw.deps[0].artifact == "y")
    check("exclusions 解析", raw is not None
          and raw.deps[0].exclusions == [("z", "w")])
    check("BOM import 识别", raw is not None and raw.dep_mgmt
          and raw.dep_mgmt[0].scope == "import")

    print("[unit] images —— 锁定清单完整性")
    from pipeline.images import image_ref, load_lock
    lock = load_lock()
    check("三镜像登记", set(lock) == {"depscan", "ort", "gitleaks"},
          str(set(lock)))
    for key, img in lock.items():
        check(f"{key} digest 格式", img.digest.startswith("sha256:")
              and len(img.digest) == 71, img.digest)
        check(f"{key} 引用含 digest", "@" in image_ref(key))
    try:
        image_ref("no-such-key")
        check("未登记键拒绝", False)
    except KeyError:
        check("未登记键拒绝", True)

    print("[unit] depscan._parse_finding —— v7 schema 合成最小样本")
    from pipeline.adapters.depscan import _parse_finding
    dsi = {"id": "dsf1:abc123", "rule": "GHSA-x", "title": "t",
           "severity": "HIGH",
           "components": ["pkg:npm/lodash@4.17.15"],
           "matched_by": "pkg:npm/lodash@4.17.15",
           "fix": {"fixed_versions": ["4.17.21"]},
           "exploitability": {"grade": "A"},
           "properties": [{"name": "depscan:insights", "value": "x"}],
           "references": [{"url": "https://github.com/advisories/GHSA-yyyy-yyyy-yyyy"}]}
    dl = _parse_finding(dsi, Path("f"), None, {}, "v")
    check("单组件拆一条", len(dl) == 1)
    check("identifier=rule", dl and dl[0].identifier == "GHSA-x")
    check("kev 缺证据 -> None 不编造", dl and dl[0].extra["kev"] is None)
    check("GHSA 别名提取", dl and "GHSA-YYYY-YYYY-YYYY" in dl[0].aliases)
    check("非 dict -> 空列表", _parse_finding("bad", Path("f"), None, {}, "v") == [])

    print("[unit] adapters —— 无浮动标签残留（A1 红线）")
    bad = []
    for py in (ROOT / "pipeline" / "adapters").glob("*.py"):
        if py.name == "__init__.py":
            continue
        txt = py.read_text(encoding="utf-8")
        for line_no, line in enumerate(txt.splitlines(), 1):
            s = line.strip()
            if s.startswith("#") or not s:
                continue
            if ":latest" in s and "image_ref" not in s:
                bad.append(f"{py.name}:{line_no}")
    check("执行路径无 :latest 字面量", not bad, str(bad))


def fixture_tests() -> None:
    print("[fixture] 加载 tests/fixtures/")
    if not FIXTURES.exists():
        FAILURES.append("fixtures 缺失")
        print("  FAIL fixtures 目录不存在——先在服务器跑 scripts/make_fixtures.py")
        return

    from pipeline.adapters.cdxgen import parse_bom
    from pipeline.adapters.cloc import parse_cloc
    from pipeline.adapters.gitleaks import parse_gitleaks_item
    from pipeline.adapters.osv import parse_vuln_record
    from pipeline.adapters.depscan import _parse_finding

    for name in ("bom_npm.json", "bom_maven.json", "bom_python.json"):
        p = FIXTURES / name
        if not p.exists():
            print(f"  SKIP {name}（未采样）")
            continue
        bom = json.loads(p.read_text(encoding="utf-8"))
        pb = parse_bom(bom)
        check(f"{name} 根组件有 purl", bool((pb["root"] or {}).get("purl")))
        check(f"{name} 组件 ≥1", len(pb["components"]) >= 1,
              f"got {len(pb['components'])}")
        check(f"{name} 组件均有 pkg: purl",
              all((c.get("purl") or "").startswith("pkg:")
                  for c in pb["components"]))
        direct = {p_ for p_ in pb["direct_purls"]}
        check(f"{name} 直接依赖 ⊆ 组件集",
              direct <= {c.get("purl") for c in pb["components"]})

    p = FIXTURES / "gitleaks.json"
    if p.exists():
        items = json.loads(p.read_text(encoding="utf-8"))
        check("gitleaks fixture 是数组", isinstance(items, list))
        if isinstance(items, list) and items:
            f = parse_gitleaks_item(items[0], "k", "gitleaks", "8", "rep")
            check("gitleaks 首条可解析", bool(f.identifier))
            check("gitleaks 真实 Secret 值不落 Finding",
                  not any(str(items[0].get("Secret") or "") and
                          items[0]["Secret"] in json.dumps(f.to_dict())
                          for _ in [0]))

    p = FIXTURES / "cloc.json"
    if p.exists():
        data = json.loads(p.read_text(encoding="utf-8"))
        pc = parse_cloc(data)
        check("cloc SUM.code 存在", isinstance(pc["code"], int))
        check("cloc 语言非空", len(pc["languages"]) >= 1)

    p = FIXTURES / "depscan_findings.json"
    if p.exists():
        items = json.loads(p.read_text(encoding="utf-8"))
        check("depscan fixture 是数组", isinstance(items, list))
        if isinstance(items, list) and items:
            # 真实签名：(it, src, ctx, purl2key, tool_version) -> list[Finding]；
            # _parse_finding 不引用 ctx，测试可传 None
            fl = _parse_finding(items[0], Path("fixture"), None, {}, "fixture")
            check("depscan 首条可解析为 list[Finding]",
                  isinstance(fl, list) and len(fl) >= 1
                  and bool(fl[0].identifier) and fl[0].tool == "dep-scan")

    p = FIXTURES / "osv_detail.json"
    if p.exists():
        doc = json.loads(p.read_text(encoding="utf-8"))
        vulns = (doc.get("response") or {}).get("vulns") or []
        check("osv fixture 含 vulns", len(vulns) >= 1)
        if vulns:
            f = parse_vuln_record(vulns[0], doc.get("purl") or "pkg:x@1",
                                  "v", "rep", "l")
            check("osv 首条记录可解析", f is not None and bool(f.identifier))
            check("osv 记录严重度可判定（或如实 unknown）",
                  f is not None and f.severity in
                  ("critical", "high", "medium", "low", "info", "unknown"))


def main() -> int:
    unit_only = "--unit-only" in sys.argv
    print("=== A3 契约测试 ===")
    unit_tests()
    if not unit_only:
        fixture_tests()
    print("===================")
    if FAILURES:
        print(f"结果: {len(FAILURES)} 项失败 -> {FAILURES}")
        print("禁止部署/换镜像：先修复解析契约或更新 fixture（make_fixtures.py）")
        return 1
    print("结果: 全绿")
    return 0


if __name__ == "__main__":
    sys.exit(main())
