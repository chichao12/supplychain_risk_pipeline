# 测试报告（Demo 验证状态）

> 状态截至 2026-12-30。✅=已实测通过（附证据位置）；⏳=待验证（依赖服务器可用）。
> 原则：以下所有"通过"结论均有可复现的脚本/产物；未验证项如实标注，不提前宣称。

## 1. 验证环境

| 环境 | 配置 |
|---|---|
| cve-lab 服务器 | Ubuntu 22.04, 2 vCPU / 4 GB RAM / 根盘+数据盘, Docker 29.7, Python 3.10.12 |
| 本地（Windows） | Python 3.13，与服务器 3.10 兼容性靠 `tomli` 条件依赖保障 |
| Demo 对象 | Python: `python-poetry/poetry@1.7.1`；JS: `mochajs/mocha@v10.2.0`；Maven: `google/gson@gson-parent-2.10.1` |

## 2. 服务器探针实测（✅，产物在 `/opt/scrp/probe/`）

| 探针 | 结果 | 产物 |
|---|---|---|
| ORT analyze（poetry@1.7.1，Poetry 分析器） | 30 个包定义，2m15s | `probe/ort-poetry/` |
| ORT advise（OSV 咨询，同仓库） | 6 个包有漏洞，共 98 条建议项 | `probe/ort-advise/advisor-result.json`（757 KB） |
| ORT report（CycloneDX） | BOM 正常产出 | `probe/ort-report/bom.cyclonedx.json`（109 KB） |
| cdxgen（mocha v10.2.0，静态） | 1709 组件 / 4.6s / 只读挂载 | `probe/cdxgen-mocha/` |
| gitleaks（mocha 源码） | 0 处泄漏 | `probe/gitleaks/mocha.json` |
| cloc（mocha 源码） | 78,537 行 / 11 种语言 | `probe/cloc/mocha.json` |
| dep-scan v7（mocha BOM） | ✅ probe19 通过：app-only VDB 命中后 exit=0 / 23s / 362 条发现（23C/180H/126M/33L）；输出 schema 已按实测核对并重写适配器（缺陷 #8） | `probe/dep-scan-mocha/` |
| cdxgen maven 执行安全对照实验（gson@gson-parent-2.10.1） | ✅ 三配置定案：宽松+mvn 在位 **45 组件**（cdxgen 执行了 mvn 构建）/ E2E 资源限制+mvn 在位 8 / E2E 限制+tmpfs 遮蔽 `/opt/maven`、`/opt/gradle` **8（与 E2E 产物逐组件一致）**——促成 `block_paths` 确定性遮蔽修复（缺陷 #22，边界 #9） | `probe/maven-exec-exp/{A,B,C}` |

工具能力边界与运维教训详见 `docs/tool_matrix.md`。

## 3. 流水线本地验证（✅，Windows 本机可复现）

### 3.1 阶段 1-3 冒烟（`scripts/smoke_s01_s03.py`，真实 GitHub API + git clone）
- ✅ s01 版本定位：`v10.2.0` → commit `202e9b8b4d1b…`，定位依据 `annotated-tag`；
- ✅ s02 软件元数据：14 个字段，仅 1 个 Unknown（`tag_published_at`，GitHub 不提供 tag
  独立发布时间——如实标注，未编造）；
- ✅ s03 源码获取：git clone + SHA 校验通过，`package-lock.json` 存在；
- ✅ 生态识别：npm；依赖分类 21 runtime + 70 dev（读 package.json，静态）。

### 3.2 规则引擎与评分（`pipeline/compliance.py`，场景化验证）
- ✅ 脏场景（1 Critical / 2 High / kev=0 / secrets=0 / 有 LICENSE 文件）：
  `T-VULN-CRITICAL` 正确 **FAIL**；整体分 22.1 → 推荐 **"暂不推荐"**（附 reasons/trace）；
- ✅ 干净场景（全 0 计数 + 有声明依据）：7 条 **PASS**、0 条 FAIL；
- ✅ 低覆盖场景（大部分规则证据缺失）：证据覆盖率 28.6% < 阈值 40% →
  **"证据不足，无法推荐"**（策略分支正确，见 report-smoke 实际渲染）；
- ✅ UNKNOWN 语义：特征无工具产出时判 UNKNOWN 而非 PASS（"未扫描不判 PASS"原则生效）。

### 3.3 阶段 7-9 链路冒烟（`scripts/smoke_s07_s09.py`，14 项断言全过）
- ✅ 跨工具去重：3 条原始发现（含 1 组 CVE 别名重复）→ 2 条，合并项保留
  `tools=[dep-scan, ort-advise]` 与 `cross_tool_confirmed=true`；
- ✅ 组件覆盖完整性：**全部 21 个直接组件都被评估**（1 软件 + 21 组件）；
  无许可证元数据的 19 个组件 L-DECL-EXISTS=UNKNOWN（证据不足而非 PASS/FAIL），
  有声明许可证的 2 个组件 = PASS；
- ✅ 报告产出：HTML/JSON 落盘，含推荐结论 pill、组件行、漏洞优先级；
- ✅ `--skip-scan` 链路：占位空产物 → s07-s09 优雅推进（不崩溃），推荐正确判为
  "证据不足，无法推荐"。

### 3.4 报告渲染（`scripts/smoke_report.py`，payload 结构与 s09 同构）
- ✅ JSON 报告：写出/回读键集合一致；
- ✅ HTML 报告：7 个章节 + 免责声明完整；推荐结论 pill、严重度 pill（大写）、
  组件清单、工具执行状态（含 empty/failed）、局限说明、综合得分全部渲染。

### 3.5 代码质量
- ✅ 全模块 `py_compile` + 导入检查通过（本地 3.13 与服务器 3.10.12 双环境）；
- ✅ CLI（`python -m pipeline assess --help`）在服务器实测输出正常。

## 4. 关键缺陷修复记录（本阶段发现并已修复）

| # | 缺陷 | 根因 | 修复 |
|---|---|---|---|
| 1 | 全部规则误判 UNKNOWN | `_evaluate_condition` 的 replace 链顺序缺陷：`<=` 先被替换成 ` <= `，又被后续 `<`→` < ` 拆成 `<`+`=`，抛"不安全片段"被 except 吞掉 | 复合运算符先用哨兵字符（\x01-\x04）保护再做单字符替换 |
| 2 | 漏洞规则极性反了 | rules.yaml 7 条规则写成违规态（`vuln.critical >= 1`），而引擎语义是"条件为真=PASS" | 统一改写为健康态（`vuln.critical == 0` 等，`scripts/fix_rules_polarity.py` 迁移） |
| 3 | `RuleResult` 构造缺 status | 必填字段无默认值 | 默认 `"UNKNOWN"`（构造后即被覆盖） |
| 4 | ORT 适配器把工具名当版本 | 误用 `run.tool`（str）当版本 | 改 `run.version`（3 处） |
| 5 | GitHub 版本化端点拼接错误 | URL 拼接逻辑 | 已修复并通过 s01 实测 |
| 6 | `--skip-scan` 时 s07 崩溃 | s06 被跳过后 `findings_raw.json` 不存在，s07 无防御读取 | skip 分支写入空扫描占位产物 + s07 改为文件缺失时按空发现推进 |
| 7 | 元数据缺失的直接组件被静默跳过评估 | s08 只评估"有特征条目"的组件，违背"未扫描不判 PASS" | s08 对 component_summary.direct 中缺失特征的组件补空 Features → 相关规则 UNKNOWN |
| 8 | dep-scan v7 适配器解析假设与实际输出 schema 完全不符 | 适配器按 v6 习惯假设裸数组 + `id/purl/cvss_score/aliases` 字段；实测 v7 `depscan.findings.json` 为 `{"findings":[...]}` 包裹，字段为 `rule`（编号）/`components`（purl 列表）/`fix.fixed_versions`/`exploitability.grade`，无 cvss_score/kev/aliases 字段 | 探针 probe19 在 E2E 前拦住（否则 362 条发现解析为 0）；按实测 schema 重写解析层，`scripts/test_depscan_parse.py` 17 断言回归通过（GHSA 别名从 references URL 提取，供跨工具去重；KEV 缺证据记 None 不判 False） |
| 9 | E2E 首跑 s04 cdxgen 写 BOM 失败（EACCES /out/bom.json） | 工具容器以 uid 1000 运行，宿主 root 建的输出目录默认 755——`tool_raw_dir` 统一入口漏了 chmod（此前只给 dep-scan `/out` 手工加过） | `RunPaths.tool_raw_dir()` 幂等 `chmod 0o777`（覆盖 cdxgen/dep-scan/gitleaks/cloc 全部工具输出目录）；顺带用此次失败实测断点续跑（s01-s03 done 复用，从 s04 继续） |
| 10 | dep-scan 二跑又 ENOSPC：VDB 挂载被无视 | 适配器设 `env={"HOME": "/tmp"}`，depscan 按 `$HOME/.local/share/vdb` 解析 VDB 路径，挂载在 `/home/owasp/.local/share/vdb` 的数据盘不生效 → 触发重新下载进容器 `/tmp`（tmpfs≈内存一半 1.9G，解压 1.8G 撞墙）。probe19 成功恰因未设 HOME 覆盖 | 挂载点改为 `/tmp/.local/share/vdb` 与 HOME 对齐（`adapters/depscan.py`，注释记录机理） |
| 11 | 软件对象 key 版本重复（`pkg:github/mochajs/mocha@v10.2.0@v10.2.0`） | `Subject.key` 无条件追加 `@{version}`，而 purl 规范本身已含版本段 | `key` 仅在 purl 未以 `@{version}` 结尾时追加（models.py，本地断言 3 场景通过）；全部 key 统一经此属性派生，改动全局一致 |
| 12 | 手工重置 s06-s09 后续跑，四阶段全挂 `KeyError: 'outputs'` | 重置脚本手写的 stage 字典缺 `outputs`/`log` 键；`RunState.load()` 只对缺失的阶段名兜底，不补已有阶段缺失的键（各阶段逻辑实际全部跑完、产物齐全，只在 `done()` 记账时崩） | `load()` 前向兼容下沉到键级：已存在阶段逐键 `setdefault` 补全（本地断言：手改坏状态文件加载后 outputs 可用）；重置脚本改为只改 status/error、保结构 |
| 13 | 软件级漏洞聚合不生效（修复后重跑仍"证据不足"） | `ToolRun.tool` 在 runner 执行后被覆盖为 docker 镜像名（`docker:ghcr.io/owasp-dep-scan/depscan:latest`），聚合代码按 `startswith("dep-scan")` 匹配 → False → dep_ok 恒 False | 匹配条件改子串（`"depscan" in tool.lower()`）；回归测试数据同步改用真实镜像名格式（`scripts/test_agg_features.py` 3 场景） |
| 14 | 修复 #13 前一轮重置了 s08/s09 却没生效 | `_build_features` 在 s07_normalize 调用（features.json 是 s07 产物），s08 只读缓存文件——重置错阶段 | 重置改为 s07-s09；记录阶段职责：s07 = 归一化+去重+特征构建，s08 = 纯评估（读缓存） |
| 15 | 评估主体 374 中存在同组件双评估（约 137 个重复） | #11 修复后 s06/s07 用新 key，但 s05 产物 `component_summary.direct` 仍是旧双版本 key（`pkg:npm/debug@4.3.4@4.3.4`）的缓存；s08 把 direct 与 features 按 key 求并集时格式不匹配 → 同一组件两个 key 各评一次 | 待 poetry E2E 完成后重置 s05-s09 重建（s05 幂等，只读 BOM+registry）；评估结论不受影响（重复主体评估结果一致），仅主体计数虚高 |
| 16 | poetry E2E 一跑 s04 失败：ORT 拒绝配置文件（UnrecognizedPropertyException） | `:latest` 镜像漂移：ORT 102.0.0（2026-12-17 构建）把 analyzer 配置从 RepositoryConfiguration 移入全局配置——`--repository-configuration-file` 不再接受 `ort.analyzer` 键 | 双文件分治：全局 `ort -c config.yml`（analyzer 块）+ `--repository-configuration-file repo.yml`（顶层 excludes，见 #17）；probe23 --dry-run / probe30 真跑双验证 |
| 17 | poetry 二跑 s04 失败：ORT exit=2，error 只有 JVM 警告无实质原因 | 两个叠加缺陷：① excludes 写在全局 config 里不生效，poetry 仓库 `tests/fixtures/` 的 8 个故意损坏 poetry.lock 被 ORT 解析报 unresolved errors → exit=2（excludes 属 RepositoryConfiguration，见 tool_matrix 边界 #3c）；② ORT 真错误写 stdout、JVM 警告写满 stderr，runner 只取 stderr 当 error → 观测盲区 | ①双文件分传（probe30 验证 exit=0、1 project/30 packages/0 errors、2m13s）；②runner 改双通道各取尾部合并（四跑 error 已含完整 stdout 错误，观测修复生效） |
| 18 | mocha #15 修复后报告 `components` 段变空（HTML 从 107KB 缩到 38KB）；poetry 四跑 s04/s06 报 ModuleNotFoundError | 双层根因：① s04 产物 `components_npm.json` 是 #11 修复前代码生成的，磁盘 key 仍是旧双版本格式；② `_load_subjects` 信任磁盘存储键 → s05 重建后 `component_summary.direct`（新 key）与 `components.json`（旧 key）不匹配 → s09 `comps.get(key)` 全部落空。**运维连环失误**：先 `scp ort_analyzer.py cve-lab:/opt/scrp/app/pipeline/` 少了 adapters/ 子目录（三跑仍跑旧版适配器）；后清理"多余文件"时误删真模块 runner.py（其正确位置就在 pipeline/ 根目录），poetry 四跑 s04/s06 崩溃 | `_load_subjects` 改为按字段重算 `s.key`（`out.setdefault(s.key, s)`）——磁盘旧产物在消费端自动归一化，无需重跑 s04 容器（mocha 三次重置后 components 恢复 137 行）；runner.py 从本地恢复；verify_sync.sh 增加真实类名导入验证（`from pipeline.runner import ToolExecutor`）；教训：scp 目标路径必须写全文件路径，删除前先确认模块归属 |
| 19 | poetry 五跑 s04 失败：`Error: None of the output files [/out/analyzer-result.json] must exist yet` | ORT 102 默认拒绝覆盖已存在输出，且 analyze 无 force CLI 旗标；断点续跑复用 tool raw 目录，三跑残留的 analyzer-result.json 挡住重跑（ort advise 的 advisor-result.json、report 插件的 bom.cyclonedx.json 同理） | 三处 ORT 调用（analyzer/advise/report）统一在 docker_run 前清理预期输出文件；probe31 确认 analyze help 无 force 选项 |
| 20 | poetry 六跑：ORT advise 真实执行成功（advisor-result.json 756KB、tool_runs ok），但 0 条发现进入 findings_raw → `dedup_removed=0`，跨工具去重未演示 | 四层叠加：① ORT 102 `advisor.results` 是 **dict**（ORT 包 id → AdvisorRun 列表），不是适配器假设的平铺数组；② 漏洞记录在 AdvisorRun **顶层** `vulnerabilities`，无 `result` 包装——旧解析路径静默得 0 且不报错；③ 记录无 `rating` 字段，严重度在 `references[].severity`（定性标签）+ score/vector；④ extras 里 `ort_id2key` 实际是 purl 键 map（orchestrator 直接把 purl2key 双传入），ORT id（`PyPI::deepdiff:6.6.1`）永远查不到。**第五层（pipeline 级）**：即使解析对了，旧去重键要求 id 集合完全相等——dep-scan 输出 CVE+GHSA 别名集、ORT 输出 GHSA/PYSEC 集，永不相等 | 解析器按 probe32-37 实测 schema 重写（results dict 遍历 + 旧路径兜底；id→purl 映射从 analyzer-result.json 的 `analyzer.result.packages` 构建；严重度取 references[].severity 最高定性级别；GHSA 别名从 references URL 提取——与 dep-scan 同法对称）；s07 去重改为**同主体 + id/别名交集**（并查集），主记录取簇内最早出现者，跨工具命中记 `cross_tool_confirmed`；test_advise_parse.sh 用真实产物预验证：141 条漏洞/13 组件、deepdiff 的 ORT 记录（GHSA-54JJ-PX8X-5W5Q）与 dep-scan CVE-2026-33155 别名交集命中 |
| 21 | poetry"七跑"假绿：watcher 立即报全 done/68 findings/exit=0，但新代码从未执行（advisor-result mtime 早于 scp 时间） | `reset_and_resume.sh` 通用脚本**写死 mocha**：`rm e2e-mocha.done` + `nohup resume_e2e_mocha.sh`——传入 poetry 的 run_dir 后 reset 部分生效（s06-s09 变 pending），但启动的是 mocha 空转（秒退 exit=0）；poetry 的 done marker 是六跑残留，watcher 第一轮轮询即命中旧 marker → 回放六跑的 out 文件当作新结果。**假绿的三个破绽**：stages 全 done 却与 reset 输出矛盾、数字与六跑一字不差、产物 mtime 早于代码 mtime | reset_and_resume.sh 参数化：`reset_and_resume.sh <run_dir> <runner_script> <stage...>`，done/out 路径由 `basename(run_dir)` 推导；验证手段固化：**新跑之后核对产物 mtime > 代码 mtime**；mocha 完整性复查未受损（全 done、report 109KB/425KB） |
| 22 | cdxgen maven 模式**执行 mvn 构建**——违反"不执行目标构建"硬规则，且流水线此前只是"碰巧"安全 | depscan 镜像内置 mvn 3.10.3/gradle 9.9.4（`/opt/maven`、`/opt/gradle`）；cdxgen `-t maven` 检测到 mvn 即执行构建生成完整依赖树（宽松环境 gson 实测 **45 组件**）。E2E 里 mvn 被容器资源限制（1500m/1.5cpu/pids256）杀死，cdxgen 才降级为静态 pom 解析（8 组件）——执行安全靠资源限制的**副作用**而非设计，换台宽松机器即违规且 BOM 不可复现（A vs B 差 37 组件） | 三配置对照实验定案后（`exp_maven_exec_safety2.sh`），runner 新增 `block_paths` 参数（空 tmpfs ro 遮蔽镜像内路径），`CdxgenAdapter(target="maven")` 强制 `block_paths=["/opt/maven","/opt/gradle"]`——把巧合安全升级为**确定性设计**；实验 C 与 E2E 产物逐组件一致，修复不改变行为（详见 tool_matrix 边界 #9） |
| 23 | Maven Central solrsearch 连续请求限流：gson E2E 一跑 8 组件仅 3 个补全成功、5 个 `network_error`（junit@4.13.2 等 Central 上明确存在的坐标也被限流拒绝） | search.maven.org solrsearch 对连续请求限流（同一流水线循环内 8 连发）；单次失败即记 `_error`，无退避 | `MavenCentralClient.version_meta` 对 `network_error` 加 1.2s 退避重试一次；二跑命中 3/8 → **5/8**（gson/guava 新命中），余 3 个仍限流——**如实记 Unknown 附原因，不编造**（设计语义生效）；残留边界已登记（tool_matrix 边界 #9 末条） |
| 24 | 优化版 E2E maven 首跑 s09 崩溃：`AttributeError: 'MetaValue' object has no attribute 'to_dict'` → E2E_RC=3、report 空（s01-s08 全 done，OSV 双源合并/registry 补全/A4 断言均正常） | A2 新增的 `evidence.py::evidence_quality_view` 调用了 MetaValue 上不存在的 `to_dict()` 方法（笔误——MetaValue 是 dataclass，从未定义该方法） | 改用 `dataclasses.asdict()`（与 Subject/ToolRun 序列化同法）；本地+服务器单测全绿 |
| 25 | cdxgen maven 静态 BOM 的 `dependencies` 为**空数组** → `direct_purls` 恒空 → maven_resolver 空转（0 节点），B2 传递闭包完全未生效 | cdxgen `-t maven` 遮蔽 mvn 后降级为静态 pom 解析，只填 components 不填依赖图（fixture 实测 deps count=0；root `gson-parent@2.10.1?type=pom` 甚至不在 packages 里） | s04 对 maven 增加回退：`direct_purls` 为空时以 BOM components 全集（8 个 `pkg:maven` purl）作 resolver roots——静态解析口径下 BOM 全集即 pom.xml 顶层直接依赖；传递闭包由 repo1 POM 递归补齐 |
| 26 | resolver roots 解析把 purl qualifier 吃进版本号（`gson@2.10.1?type=jar` → version=`2.10.1?type=jar`）→ repo1 POM 404、0 节点 | cdxgen 组件 purl 全部带 `?type=jar` qualifier（fixture 8/8 实锤）；`resolve_roots` 正则 `@(.+)$` 贪婪匹配到行尾 | 正则改 `@([^?]+)` 剥离 qualifier（maven_resolver.py，本地单测覆盖） |

## 5. 待验证项（服务器恢复后执行，⏳）

1. **dep-scan 输出结构核对**：✅ probe19 完成——app-only VDB 命中后扫描 exit=0、
   仅 23 秒，362 条发现（23 critical / 180 high / 126 medium / 33 low；
   rule 前缀 352 CVE + 10 GHSA）；schema 与适配器原假设不符（缺陷 #8），已按实测重写；
2. **E2E（mocha）**：✅ 完成（2026-12-30，共七跑）。一跑 s04 cdxgen EACCES（#9）；
   二跑 dep-scan VDB 挂载被 HOME 覆盖无视（#10）——但 dep-scan 失败后 s08 正确判
   "证据不足，无法推荐"，漏洞维度证据门禁按设计生效（未扫描不判 PASS 的正面验证）；
   三跑 dep-scan 成功（363 条发现），状态重置缺键致记账崩（#12）；四跑记账修复；
   五/六跑暴露聚合两处缺陷（#13 工具名被镜像名覆盖、#14 重置错阶段）；七跑全绿。
   **最终结果**：9 阶段全 done / exit=0；363 条发现（362 漏洞 23C/180H/126M/33L +
   1 代码画像）；374 主体评估；recommendation=**暂不推荐**（理由：未修复 Critical 23
   超上限 0、High 180 超上限 3，trace 指向 vuln.*/policy thresholds）；技术安全
   coverage 42.9%（3/7 有证据：2 FAIL + T-SECRET-CONFIRMED PASS），SAST/MISCONFIG/KEV
   无证据保持 UNKNOWN；legal 92.9 分/80% 覆盖、supply_chain 93.3 分/87.5% 覆盖，
   综合分 55.9；report.html/report.json 生成；断点续跑（s01-s03 复用）与缓存验证通过；
3. **E2E（poetry）**：✅ 完成（2026-12-30，共七跑）。一~五跑失败链与修复见缺陷
   #16-#19；六跑 9 阶段全绿但 ORT advise 0 条发现（#20）；**七跑（真跑）全绿：
   9 阶段 done、exit=0；findings_raw 209 条**（dep-scan 67 + cloc 1 + ort-advise
   141），交集去重**合并 115 条**（84 个跨工具确认主体、12 个评级分歧），
   去重后 94 条（3C/33H/31M/26L/1info）；**recommendation=暂不推荐**
   （Critical 3 超上限 0 [deepdiff CVE-2025-58367、virtualenv CVE-2024-53899
   评级分歧 high→critical、certifi GHSA-6q48 仅 ORT 报]、High 33 超上限 3；
   含 poetry 自身 high GHSA-2599-h6xx-hpxp——评估对象自身漏洞被第二漏洞源
   抓到）；assessed subjects 63（22 直接 + 40 传递 + software）；tech coverage
   42.9%、legal 92.9/80%、supply 93.3/87.5%；report.html 55KB + report.json
   116KB 已拉回 `artifacts\e2e-poetry\`。跨工具去重演示闭环 ✓
4. **E2E（maven/gson）**：✅ 完成（2026-12-30，共两跑）。**样例选型**：原候选
   junit-framework@r6.1.3 经 GitHub API 核实为纯 Gradle 项目（41 个根条目无
   pom.xml），换 `google/gson@gson-parent-2.10.1`（聚合 POM + gson/extras/
   metrics/proto 4 子模块递归解析 + Apache-2.0）。**一跑全绿但深挖出执行安全
   设计漏洞**：9 阶段 done、exit=0、16 条发现（7H/7M/1L/1I）、recommendation=
   暂不推荐、9 subjects、BOM 8 组件全 `pkg:maven`——但实验发现 depscan 镜像
   内置 mvn/gradle，cdxgen maven 模式检测到即执行构建，此前合规只是资源限制
   碰巧杀死 mvn（缺陷 #22）→ 三配置对照实验 → `block_paths` 确定性遮蔽修复；
   registry 3/8（5 个 network_error，缺陷 #23）。**二跑（修复后代码）**：
   9 阶段 done、exit=0；BOM 8 组件与遮蔽实验 C **逐组件一致**（修复不改变行为，
   确定性保证生效）；findings/recommendation 与一跑一致；registry 命中 3/8 →
   **5/8**（重试生效）；产物 mtime（07:21-07:25）> 代码 mtime（07:21:17）非假绿；
   report.html 30KB + report.json 47KB 已拉回 `artifacts\e2e-maven\`。
   ~~路径语义定案~~（已被优化轮 B2 收敛，历史事实保留）：maven 产物原为
   直接依赖全集（cdxgen 静态解析 pom），传递链缺失——优化轮 `maven_resolver`
   以 repo1 POM 递归补齐传递闭包（见下方第 7 条与 tool_matrix 边界 #11）
5. **ScanCode.io 服务器安装验证**：✅ 通道验证通过（2026-12-30）——PyPI 最新
   scancodeio 36.1.0 可达（pip index 正常返回 44 个版本历史）、Docker 镜像
   `ghcr.io/aboutcode-org/scancode.io:latest` amd64 manifest 可查；完整安装与
   扫描冒烟不接入本轮 Demo 流水线（按约定仅验证可用性）；
6. 服务器断点续跑/缓存行为实测（→ 并入 #2 的 resume 续跑一并验证）。
7. **优化版 E2E 三连（A1-A4 + B1-B6 优化轮，2026-12-30）**：✅ 完成——
   maven/mocha/poetry 各一跑全绿（`E2E_EXIT=0` ×3、`A4_OK` ×3、
   `image_lock verified=true` ×3，三连总时长约 5.5 分钟）：
   - **maven（gson）**：cdxgen 8 组件 → **`maven_resolver` 传递闭包 39 节点**
     （poms_loaded 61 / conflicts 17 / skipped 72）→ **`components_maven` 47 条**
     （8 直接 + 39 传递，`basis=transitive-closure(repo1-pom-metadata)`）；
     s05 registry **47/47 成功**（solrsearch 时代 5/8 → repo1 直查时代 47/47）；
     s06 dep-scan 34 条 + **OSV 直连**（47 purl 命中 8 组件）34 条 = 69 原始发现；
     48 主体评估（features 29 + 直接兜底 19，口径核查对齐）；
     recommendation=暂不推荐。首跑 s09 崩（#24）、resolver 空转（#25）、
     qualifier 吃版本（#26）三缺陷修复部署后重跑全绿；报告已拉回
     `artifacts\e2e-maven\report\`。
   - **mocha**：cdxgen 1709 组件 / 91 直接；s05 补全 直接 137（registry
     137/137）/ 传递 1572；dep-scan 362 条 + **OSV 直连在 1709 purl 规模
     正常工作**（命中 125 组件）378 条 = 741 原始发现；244 主体
     （features 237 + 直接兜底 7，核查对齐——**旧 374 为缺陷 #15 的
     虚高口径**，同组件双评估）；**npm downloads 137/137 直接组件有值**
     （B6）；attestations 137 个直接组件均如实记"该版本未发布 provenance
     attestations"（mocha 10.2.0 时代依赖包早于 provenance 普及，
     Unknown 语义不编造，B5）；Scorecard 6.2 + 低分项 6 个（B4）。
   - **poetry**：ORT 分析 62 组件；dep-scan 67 条 + **OSV 直连 141 条**——
     与旧 ORT advise 七跑的 141 条完全一致（**OSV API 直连替代的数据
     等效性交叉验证**）= 209 原始发现；63 主体（22 直接 + 40 传递 +
     software，与旧口径一致）；license 62/62（ORT BOM 来源）；Scorecard
     3.1 + 低分项 9 个。
   - **证据质量段（A2）**：三 run 均 `vdb_age_days=0`、`vdb_is_current=True`
     （上游 v7.0.11 / 2026-12-22）、`vdb_cve_count=935590`；Scorecard
     总分与低分检查项进 HTML"证据质量"段（渲染验证 ✓）。验收核查脚本
     `scripts/verify_b2b6.py` 逐 run 输出存档 `artifacts\verify-e2e-*.txt`；
     报告三份拉回 `artifacts\e2e-{maven,mocha,poetry}\report\`。
