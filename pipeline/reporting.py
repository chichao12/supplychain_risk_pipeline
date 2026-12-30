# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 chichao_12
"""阶段 9：量化评估报告生成（JSON + 自包含 HTML）。"""
from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any

SEV_COLORS = {"critical": "#b91c1c", "high": "#ea580c", "medium": "#ca8a04",
              "low": "#2563eb", "info": "#64748b", "unknown": "#6b7280"}
REC_COLORS = {"推荐使用": "#16a34a", "有条件推荐": "#ca8a04",
              "暂不推荐": "#dc2626", "证据不足，无法推荐": "#6b7280"}
DIM_NAMES = {"technical_security": "A. 技术安全", "legal_compliance": "B. 合法合规",
             "supply_chain": "C. 软件供应链管理"}


def build_report_payload(ctx: dict[str, Any]) -> dict:
    """ctx = orchestrator 汇总的最终上下文（subjects, findings, tool_runs,
    rule_results, assessments, recommendation, limitations, run_info）。"""
    return ctx


def write_json(payload: dict, path: Path) -> Path:
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return path


def write_html(payload: dict, path: Path) -> Path:
    e = html.escape
    sw = payload["software"]
    rec = payload.get("recommendation", {})
    scores = payload.get("assessment", {})
    css = """
    :root{--bg:#0f172a;--card:#1e293b;--tx:#e2e8f0;--mut:#94a3b8;--line:#334155;--acc:#38bdf8}
    *{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--tx);
    font:14px/1.6 "Segoe UI","Microsoft YaHei",system-ui,sans-serif}
    .wrap{max-width:1180px;margin:0 auto;padding:24px}
    h1{font-size:22px;margin:0 0 4px}h2{font-size:17px;border-left:4px solid var(--acc);
    padding-left:10px;margin:34px 0 12px}h3{font-size:14px;margin:18px 0 8px;color:var(--acc)}
    .mut{color:var(--mut)}.sm{font-size:12px}
    .card{background:var(--card);border:1px solid var(--line);border-radius:10px;
    padding:16px;margin:10px 0}
    .grid{display:grid;gap:12px}.g3{grid-template-columns:repeat(3,1fr)}
    .g4{grid-template-columns:repeat(4,1fr)}
    table{width:100%;border-collapse:collapse;font-size:13px}
    th,td{padding:7px 10px;border-bottom:1px solid var(--line);text-align:left;
    vertical-align:top}th{color:var(--mut);font-weight:600;white-space:nowrap}
    .pill{display:inline-block;padding:2px 10px;border-radius:99px;font-size:12px;
    font-weight:600;color:#fff}
    .bar{height:8px;border-radius:6px;background:#0b1220;overflow:hidden;margin:6px 0}
    .bar>i{display:block;height:100%}
    code{background:#0b1220;padding:1px 6px;border-radius:5px;font-size:12px;color:#7dd3fc}
    .warn{border-left:4px solid #ea580c;padding:8px 12px;background:#1c1917;border-radius:6px}
    .disclaim{font-size:12px;color:var(--mut);border:1px dashed var(--line);
    padding:10px;border-radius:8px;margin-top:20px}
    """
    def sev_pill(s: str) -> str:
        c = SEV_COLORS.get(s, "#6b7280")
        return f'<span class="pill" style="background:{c}">{e(s.upper())}</span>'

    def rec_pill(r: str) -> str:
        c = REC_COLORS.get(r, "#6b7280")
        return f'<span class="pill" style="background:{c}">{e(r)}</span>'

    def kv_table(rows: list[tuple[str, str]]) -> str:
        return "<table>" + "".join(
            f"<tr><th style='width:220px'>{e(k)}</th><td>{v}</td></tr>" for k, v in rows) + "</table>"

    def meta_cell(v: dict) -> str:
        if v is None:
            return "<span class='mut'>-</span>"
        val = v.get("value")
        if val is None:
            reason = v.get("missing_reason") or "unknown"
            return f"<span class='mut'>Unknown</span> <span class='sm mut'>({e(str(reason))[:60]})</span>"
        conf = v.get("confidence", "")
        return f"{e(str(val)[:80])} <span class='sm mut'>[{e(conf)}]</span>"

    # --- 软件基本信息 ---
    md = sw.get("metadata", {})
    basic = kv_table([
        ("软件名称 / 评估版本", f"{e(sw['name'])} @ {e(sw['version'])}"),
        ("PURL", f"<code>{e(sw['purl'])}</code>"),
        ("Commit SHA / 定位依据", f"<code>{e(str(sw.get('commit_sha') or ''))}</code> / {e(str(sw.get('declared_version_basis') or ''))}"),
        ("仓库地址", f"<code>{e(str(sw.get('repo_url') or ''))}</code>"),
        ("描述", meta_cell(md.get("description"))),
        ("GitHub 许可证（声明）", meta_cell(md.get("license"))),
        ("创建时间 / 最近推送", f"{meta_cell(md.get('created_at'))} / {meta_cell(md.get('pushed_at'))}"),
        ("版本发布时间", meta_cell(md.get("tag_published_at"))),
        ("是否归档", meta_cell(md.get("archived"))),
        ("主要语言 / 语言占比", f"{meta_cell(md.get('primary_language'))} / {meta_cell(md.get('languages'))}"),
        ("代码规模 (cloc)", meta_cell(md.get("code_profile"))),
        ("安全策略 (SECURITY.md)", meta_cell(md.get("security_policy"))),
    ])

    # --- 扫描范围与工具 ---
    tools_rows = "".join(
        f"<tr><td>{e(t['tool'])}</td><td>{e(t.get('version') or '?')}</td>"
        f"<td>{sev_pill(t['status']) if t['status'] in ('failed','timeout') else e(t['status'])}</td>"
        f"<td>{e(str(t.get('error') or '')[:120])}</td>"
        f"<td class='sm'><code>{e(str(t.get('raw_output') or ''))}</code></td></tr>"
        for t in payload.get("tool_runs", []))
    # --- 组件清单 ---
    comp_rows = ""
    for c in payload.get("components", []):
        cm = c.get("metadata", {})
        risk = c.get("risk", {})
        comp_rows += (
            f"<tr><td>{e(c['name'])}<div class='sm mut'>{e(str(c.get('dep_type') or ''))}"
            f" · 声明: {e(str(c.get('declared_version') or '?'))}</div></td>"
            f"<td>{e(c['version'])}<div class='sm mut'>{e(str(c.get('declared_version_basis') or ''))}</div></td>"
            f"<td class='sm'><code>{e(c['purl'])}</code></td>"
            f"<td>{meta_cell(cm.get('declared_license'))}</td>"
            f"<td>{meta_cell(cm.get('detected_license'))}</td>"
            f"<td>{meta_cell(cm.get('publish_time') or cm.get('upload_time'))}</td>"
            f"<td>{meta_cell(cm.get('repository') or cm.get('home_page'))}</td>"
            f"<td>{sev_pill(risk.get('level', 'unknown').lower())}</td></tr>")
    # --- 漏洞 ---
    vuln_rows = ""
    for f_ in payload.get("top_findings", []):
        vuln_rows += (
            f"<tr><td>{e(f_['subject_key'])}</td><td class='sm'>{e(f_['identifier'])}"
            f"<div class='sm mut'>别名: {e(', '.join(f_.get('aliases', []) or []))}</div></td>"
            f"<td>{sev_pill(f_['severity'])}</td>"
            f"<td>{e(f_['title'] or '')[:80]}</td>"
            f"<td class='sm'>{e(f_['tool'])}<br>"
            f"<span class='mut'>{e(f_['evidence_path'])}</span></td>"
            f"<td>{'是' if f_.get('needs_review') else '否'}</td></tr>")
    # --- 维度评分 ---
    dim_html = ""
    dims = (scores or {}).get("dimensions", {})
    for dim, name in DIM_NAMES.items():
        d = dims.get(dim)
        if not d:
            continue
        score = d.get("score")
        cov = d.get("coverage", 0)
        color = "#16a34a" if (score or 0) >= 80 else ("#ca8a04" if (score or 0) >= 50 else "#dc2626")
        dim_html += f"""
        <div class="card">
          <b>{e(name)}</b>
          <div class="grid g4">
            <div>评分<br><span style="font-size:26px;color:{color}">{e(str(score if score is not None else 'N/A'))}</span></div>
            <div>证据覆盖率<br><span style="font-size:22px">{e(str(cov))}%</span></div>
            <div>规则计数<br><span class="sm">PASS {d['counts']['pass']} / FAIL {d['counts']['fail']} /
                UNKNOWN {d['counts']['unknown']} / N/A {d['counts']['na']}</span></div>
            <div class="sm">未通过: {e(', '.join(d.get('fail_rules', [])) or '无')}<br>
                证据不足: {e(', '.join(d.get('unknown_rules', [])) or '无')}</div>
          </div>
          <div class="bar"><i style="width:{score or 0}%;background:{color}"></i></div>
        </div>"""

    # --- 高风险与建议 ---
    rec_rows = "".join(
        f"<tr><td>{e(str(x.get('priority', '')))}</td><td>{e(x.get('title', ''))}</td>"
        f"<td>{sev_pill(x.get('severity', 'unknown'))}</td>"
        f"<td class='sm'>{e(x.get('action', ''))}</td>"
        f"<td class='sm mut'>{e(x.get('trace', ''))}</td></tr>"
        for x in payload.get("priorities", []))

    lim = "".join(f"<li>{e(x)}</li>" for x in payload.get("limitations", []))
    missing = "".join(f"<li>{e(x)}</li>" for x in payload.get("uncovered", []))

    # 证据质量段（A2）：影响结论可信度的元事实（VDB 快照新鲜度 / Scorecard）
    eq_rows = ""
    for k, v in (payload.get("evidence_quality") or {}).items():
        if not isinstance(v, dict):
            continue
        val, miss = v.get("value"), v.get("missing_reason") or ""
        if k == "scorecard_low_checks" and isinstance(val, list):
            shown = e("；".join(
                f"{x.get('name')}({x.get('score')})" for x in val)) or \
                "<span class='mut'>None</span>"
        elif val is None:
            shown = f"<span class='mut'>Unknown（{e(miss or '无证据')}）</span>"
        else:
            shown = e(str(val))
        eq_rows += (f"<tr><td>{e(k)}</td><td>{shown}</td>"
                    f"<td class='sm mut'>{e(str(v.get('source') or ''))}</td>"
                    f"<td class='sm'>{e(str(v.get('confidence') or ''))}</td></tr>")

    doc = f"""<!DOCTYPE html><html lang="zh"><head><meta charset="utf-8">
<title>供应链风险评估报告 - {e(sw['name'])} {e(sw['version'])}</title><style>{css}</style></head>
<body><div class="wrap">
<h1>开源软件供应链风险自动化评估报告</h1>
<div class="mut sm">{e(payload['run_info']['policy_name'])} · 生成时间 {e(payload['run_info']['generated_at'])} · run_id: {e(payload['run_info']['run_id'])}</div>

<h2>1. 软件基本信息与评估范围</h2>
<div class="card">{basic}
<div class="sm mut">扫描范围：目标软件 + 全部直接依赖组件；传递依赖信息单独保留，不计入直接依赖口径。</div></div>

<h2>2. 评估结论</h2>
<div class="card" style="display:flex;gap:20px;align-items:center">
  <div>{rec_pill(rec.get('recommendation', '证据不足，无法推荐'))}</div>
  <div class="sm">综合得分：{e(str(scores.get('overall_score') if scores else None))}
   &nbsp;|&nbsp; 依据：{'；'.join(e(r) for r in rec.get('reasons', []))}<br>
   <span class="mut">可追溯至：{e(', '.join(rec.get('trace', [])))}</span></div>
</div>
<div class="grid g3">{dim_html}</div>

<h2>3. 直接依赖组件清单</h2>
<div class="card"><table><tr><th>组件</th><th>解析版本 / 依据</th><th>PURL</th>
<th>声明许可证</th><th>检测许可证</th><th>发布时间</th><th>仓库/主页</th><th>风险</th></tr>
{comp_rows}</table>
<div class="sm mut">组件元数据由 PyPI/npm registry、Maven Central 与源码检测补全；Unknown 表示无可靠来源，未编造。
无法定位版本或源码的组件保留缺失原因（见 JSON 报告 components[].unknown_reason）。</div></div>

<h2>4. 扫描工具执行情况</h2>
<div class="card"><table><tr><th>工具</th><th>版本</th><th>状态</th><th>错误/说明</th><th>原始证据</th></tr>
{tools_rows}</table></div>

<h2>5. 高风险发现（Top）</h2>
<div class="card"><table><tr><th>对象</th><th>标识</th><th>严重度</th><th>标题</th><th>工具/证据</th><th>需人工复核</th></tr>
{vuln_rows or '<tr><td colspan=6 class=mut>无高危发现记录</td></tr>'}</table></div>

<h2>6. 处理优先级与建议措施</h2>
<div class="card"><table><tr><th>优先级</th><th>问题</th><th>严重度</th><th>建议</th><th>追溯</th></tr>
{rec_rows or '<tr><td colspan=5 class=mut>无</td></tr>'}</table></div>

<h2>7. 证据质量与评估局限</h2>
<div class="card"><table>
<tr><th>证据质量项</th><th>值</th><th>来源</th><th>可信度</th></tr>
{eq_rows or '<tr><td colspan=4 class=mut>无证据质量元数据</td></tr>'}</table>
<div class="sm mut">证据质量说明漏洞库快照与评分数据的时点口径：VDB 快照过旧时，
"未发现漏洞"仅覆盖快照时点已知的漏洞，不应误读为"组件干净"。</div></div>
<div class="warn sm"><b>局限：</b><ul>{lim or '<li>无</li>'}</ul></div>
<div class="warn sm"><b>未覆盖/证据不足：</b><ul>{missing or '<li>无</li>'}</ul></div>

<div class="disclaim">
合规结论仅代表当前评估策略（{e(payload['run_info']['policy_name'])}）下的规则符合情况，
不构成法律合规认证。评分方法：维度分 = Σ(PASS 规则权重)/Σ(适用规则权重)，
证据覆盖率 = (PASS+FAIL)/适用规则数；UNKNOWN 表示证据不足而非合规。
工具未发现问题不等于该项不存在问题。
</div>
</div></body></html>"""
    path.write_text(doc, encoding="utf-8")
    return path
