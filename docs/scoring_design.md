# 评分模型设计（C：仅设计，未实施）

> 状态：**设计稿**。本文档描述下一代评分模型的目标形态；现行实现
> （`pipeline/compliance.py` 的规则评估 + 维度扣分）保持不变。
> 实施前需先完成本文"未决问题"清单的决策。

## 1. 目标与现状差距

现行评分：每条规则 PASS/FAIL/UNKNOWN，维度内按规则结果聚合扣分，
维度加权得综合分。问题：

| # | 现状 | 差距 |
|---|------|------|
| 1 | 所有 FAIL 等权 | CVSS 9.8 的 FAIL 与 license 缺失的 FAIL 同扣 1 分，与直觉严重背离 |
| 2 | UNKNOWN 不扣分也不减分 | 证据缺失与"确认干净"在分数上不可区分 |
| 3 | 无漏洞可达性概念 | 组件存在漏洞即扣分，不区分深度/是否有修复版/是否被实际利用 |
| 4 | 无置信度输出 | 90 分（证据充分）与 90 分（大半 UNKNOWN）呈现相同 |

## 2. 设计原则

1. **证据驱动，缺失显性**：每条输入都带 `source/confidence`（现有
   MetaValue 体系）；缺失一律 Unknown，**既不奖也不罚**，但直接压低
   置信区间半宽——用"分数 ± 置信"取代单一数字。
2. **可解释优先**：任何分数变化必须能回溯到具体的 finding/规则/元数据
   字段（现有 trace 体系扩展）。
3. **可复现**：同输入同输出；权重与阈值全部落配置文件
   （`config/scoring.yaml`）并记录进报告 `run_info.scoring_profile`。
4. **单调性**：新增更严重的发现只会降低分数；补齐证据只会收窄置信区间
   或抬升 UNKNOWN 项，绝不反向。

## 3. 维度与权重（v2 提案）

四个维度沿用现有体系，权重基于"风险传导速度"设定（被攻破后多久影响
最终用户）：

| 维度 | v2 权重 | 理由 |
|------|--------:|------|
| TECHNICAL_SECURITY | 0.40 | 漏洞可直接远程利用，传导最快 |
| SUPPLY_CHAIN_INTEGRITY（构建/来源可信） | 0.25 | 传导需要一次发布/构建周期，但影响面大（后门类） |
| LEGAL_COMPLIANCE（许可证） | 0.20 | 不直接影响机密性/完整性，但有诉讼与禁用风险 |
| MAINTAINABILITY（维护活跃度/依赖健康） | 0.15 | 间接影响：陈旧组件修复滞后 |

综合分 = Σ 维度分 × 权重；维度分自身为 0-100。权重进
`config/scoring.yaml`，报告披露所用 profile 版本。

## 4. 漏洞发现 → 扣分映射（v2 核心）

现行：漏洞类 FAIL 统一扣固定分。v2 改为**按漏洞条目逐条计分**：

```
risk(vuln) = base(severity)
           × (1 + kev_boost + epss_boost + exploitability_boost)
           × fix_penalty_factor
```

| 因子 | 取值 | 数据来源（均已接入） |
|------|------|---------------------|
| base | critical 25 / high 15 / medium 8 / low 3 / info 0 | severity 归一化（双源合并后） |
| kev_boost | +0.8（在 KEV 目录） | **暂无数据源**——OSV API 不含 KEV（`extra["kev"]` 恒 None），需接 CISA KEV feed（新增只读源）；接入前该因子恒为中性 0 |
| epss_boost | min(0.6, epss × 0.6)，epss ∈ [0,1] | **暂无数据源**——需接 FIRST EPSS API（新增只读源）；接入前恒 0 |
| exploitability_boost | exploitability.grade A/B → +0.3/+0.15 | dep-scan `exploitability.grade`（已有） |
| fix_penalty_factor | 有修复版 1.0；无修复版 1.3 | OSV `ranges[].fixed` / dep-scan `fix.fixed_versions`（已有） |

设计约束：

- **不冒算**：severity=unknown（如 CVSS_V4-only 记录）按 base=8 中位
  起评并标记 needs_review，不按最高扣；KEV/EPSS 缺证据一律中性，
  绝不用 False/0 冒充"已确认安全"。
- **同漏洞多来源**：经 s07 并查集合并后的唯一漏洞才计分一次，
  `cross_tool_confirmed` 额外 +0.1 置信标记（不加分，只加置信）。
- **上限**：单维度扣分上限 100（保底 0 分），单组件贡献上限 40
  （防一个组件的洞清空整维度，其余组件失去区分度）。

## 5. 证据覆盖率 → 置信区间

每维度维护两个数：

- `coverage` = 有证据规则数 / 适用规则数（现有证据覆盖率口径扩展到
  组件级元数据字段：registry 补全、Scorecard、downloads 等均计入分母）；
- 置信区间按**保守的规则化近似**（不引入统计库依赖）：

```
half_width = 50 × (1 − coverage)^1.5     # coverage=1 → ±0；coverage=0 → ±50
score_reported = f"{score} ± {half_width:.0f}"
```

展示规则：

- `half_width ≤ 10`：正常呈现；
- `10 < half_width ≤ 25`：报告标注"结论中等可信"；
- `half_width > 25`：推荐语降级为"证据不足，建议补充扫描后复核"
  （与现有 recommendation 体系衔接：即便高分也不自动进"可推荐"档）。

这样 A2（VDB 新鲜度）等元事实自然进入 coverage 分母：VDB 快照过期时
漏洞维度的"未发现"按半证据计。

## 6. 阈值与敏感性分析

推荐档位沿用现有三档，但阈值迁移到**分数+置信**二维：

| 档位 | 条件（v2） |
|------|-----------|
| 可推荐 | score ≥ 80 且 half_width ≤ 15 且无未缓解 critical/high FAIL |
| 有条件推荐 | 65 ≤ score < 80，或 half_width > 15 |
| 不推荐 | score < 65 或存在 KEV 命中未修复的 critical |

**敏感性分析要求**（实施时以既有 E2E run 回放验证）：

1. 对 gson / mocha / poetry 三个既有 run 做参数扫描：
   - base 档 ±5 分、kev_boost ∈ {0.5, 0.8, 1.2}、权重四组
     （0.40/0.25/0.20/0.15 与 0.35/0.30/0.20/0.15 两套）；
2. 记录每次扫描的**档位是否翻转**：期望至少 90% 的组合下三仓库档位
   不变；若翻转，必须在报告 reasons 中暴露"该结论对参数 X 敏感"；
3. 边界样本：人为构造 KEV 命中 + 无修复版 critical 的合成 finding
   （仅用于测试夹具，不进产物），断言其单独即可把 90 分维度拖到
   ≤ 60（保证"一个致命洞不至于被平均分稀释"）。

## 7. 迁移路径

1. `config/scoring.yaml`（权重/因子/阈值，含 profile 版本号）；
2. `pipeline/scoring_v2.py` 纯函数：输入 findings + subjects + metadata，
   输出 `{dimension_scores, overall, confidence, sensitivity_flags}`；
3. 与现行 `score_subject` 并行跑 2 个版本（报告同时给 v1/v2），观察
   一个 E2E 周期无回归后切换默认，v1 保留为 `--scoring-profile legacy`；
4. 报告渲染增加"评分档案"段（profile、权重、敏感性标志）。

## 8. 未决问题（实施前必须决策）

| # | 问题 | 倾向 |
|---|------|------|
| 1 | KEV/EPSS 数据源是否引入（新增两个只读 API 依赖） | 引入 KEV（下载式静态 feed，低频更新）；EPSS 可后置 |
| 2 | 传递闭包组件（B2 新增，无 registry 元数据）如何计 coverage | 计入分母但标记 `meta_basis=transitive-closure`，其 Unknown 不重复惩罚（漏洞扫描已覆盖） |
| 3 | license 冲突类 FAIL 的分值（现行统一档） | 拆 viral(copyleft-strong) 20 / weak 10 / unknown 5 |
| 4 | 置信区间用规则化近似还是 Wilson 区间 | 先规则化（零依赖、可解释）， Wilson 列为后续增强 |
| 5 | Scorecard 低分检查项（已有数据）是否直接进 MAINTAINABILITY 扣分 | 进，每项 ≤2 分、总量 ≤10，权重已预留 |
