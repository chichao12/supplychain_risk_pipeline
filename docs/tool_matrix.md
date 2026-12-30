# 扫描底座工具能力边界矩阵（基于 2026-12-29/30 cve-lab 服务器实测）

> 实测环境：Ubuntu 22.04, 2 vCPU / 4 GB RAM, Docker 29.7；镜像均为官方最新版。
> 所有结论均来自真实运行记录，运行日志与原始输出保存在服务器 `/opt/scrp/probe/` 与 `/opt/scrp/logs/`。

## 1. 工具适用性矩阵

| 工具 | 版本(实测) | 许可证 | 在流水线中的角色 | 实测状态 |
|---|---|---|---|---|
| OSS Review Toolkit (ORT) | 102.0.0 (ghcr.io/oss-review-toolkit/ort) | Apache-2.0 | 依赖识别(Poetry)、漏洞咨询(OSV)、许可证/版权扫描(内置ScanCode)、SBOM/报告生成 | ✅ Poetry 分析成功；NPM 见边界#1；102 配置重构见边界#3b |
| OWASP dep-scan | v7 (ghcr.io/owasp-dep-scan/depscan) | MIT | BOM 级漏洞分析（VDB：OSV/GHSA/CISA KEV/EPSS）、许可证合规 profile、可达性 | ✅ app-only VDB（2.1G）就绪；扫描结果见边界 #6 与 probe19 |
| cdxgen (dep-scan 内置) | 13.12.0 | Apache-2.0 | JS 锁文件静态解析 → CycloneDX BOM | ✅ mocha 1709 组件/4.6s/只读挂载 |
| ScanCode.io | 待实测安装 | Apache-2.0 (+CC-BY-4.0 数据) | 目标源码许可证/版权/包检测；find_vulnerabilities 管道 | ⏳ 探测中 |
| gitleaks | 8.30.1 (ghcr.io/gitleaks/gitleaks) | MIT | 敏感信息/硬编码凭据检测 | ✅ 可运行 |
| cloc | 1.90 (apt, Perl) | GPL-2.0+ | 代码画像（文件数/代码行/语言占比） | ✅ 可运行 |

## 2. 实测确认的能力边界（重要）

### 边界 #1：ORT NPM 分析器不满足执行安全约束（已确认，附错误证据）
- **现象**：`ort analyze` 对含 `package-lock.json` 的 mocha 仓库报
  `ENOENT: no such file or directory, mkdir '/ws/mocha/node_modules'`（severity=ERROR，
  packages=0）。ORT NPM 分析器需要运行 `npm` 并创建 `node_modules`。
- **风险**：npm 安装流程可能触发依赖的 install 生命周期脚本，违反"不得执行目标软件及其
  依赖中的安装脚本"约束；且与只读挂载冲突。
- **缓解（已实测）**：JS 生态改用 **cdxgen**（dep-scan 内置引擎）纯静态解析
  `package-lock.json`：只读挂载下 8.3s 产出 1709 组件的 CycloneDX BOM，无 node_modules 创建。
- **结论**：JS 依赖识别 = cdxgen（静态）；ORT 仅用于 Python 生态。

### 边界 #2：cdxgen Python 模式有执行风险（已确认，附警告证据）
- **现象**：cdxgen 对 poetry 仓库产出 139 组件 BOM，但输出明示警告：
  `Notice: pip/uv install invoked without '--only-binary'. This allows executing
  untrusted setup.py scripts. Only run cdxgen in trusted directories.`
- **风险**：可能执行目标依赖的 setup.py，违反安全约束。
- **缓解**：Python 生态依赖识别改用 **ORT Poetry 分析器**（内部调用 `poetry export`
  ——Poetry 工具自身读锁文件/pyproject 转换，不执行目标代码；实测成功解析 30 个包）。
- **结论**：Python 依赖识别 = ORT Poetry；cdxgen 仅用于 JS。

### 边界 #3：ORT Poetry 分析器运行慢且含解析瑕疵（已确认）
- **现象**：poetry@1.7.1 全仓分析 2m15s（因对每个 poetry.lock 执行 `poetry export`）；
  需 `skip_excluded: true` + 路径排除 `tests/**`，否则会把测试夹具当项目（38 个定义文件）。
- **瑕疵**：python-inspector 警告部分包（tomli/colorama/exceptiongroup）出现在依赖中
  但未进包清单（上游工具缺陷，如实记录；影响：极少数包的依赖边缺失，包本体仍被识别）。
- **配置要点**：`.ort.yml` 字段名为 **snake_case**（`enabled_package_managers`）；
  排除 PIP/GitHubAction 分析器（PIP 需 venv 执行、GH Actions 非软件依赖）。

### 边界 #3b：ORT `:latest` 标签漂移——102.0.0（2026-12 镜像）配置机制重构（已确认）
- **现象**：poetry E2E 一跑 s04 失败：`--repository-configuration-file` 传入含
  `ort.analyzer` 块的配置报 `UnrecognizedPropertyException`，合法字段只剩
  resolutions/excludes/includes/curations/package_configurations。
- **根因**：`:latest` 镜像被上游更新（2026-12-17 构建，ORT 102.0.0）；
  analyzer 配置从 RepositoryConfiguration 移入**全局配置文件**
  （`ort -c /cfg/config.yml analyze ...`，配合 `-P` 可内联覆盖键值）。
- **验证**：probe23 `--dry-run` 秒级确认新配置生效（"The following 1 package
  manager(s) are enabled: Poetry"）。
- **教训**：底座工具一律锁 digest（`@sha256:...`）或自托管镜像标签，`:latest`
  在评测型流水线里不可接受——本次探针验证与 E2E 间隔 24h 即被打破。

### 边界 #3c：ORT 102 双配置文件分治——excludes 属 RepositoryConfiguration（已确认）
- **现象**：poetry 仓库 `tests/fixtures/` 含 8 个故意损坏的 poetry.lock
  （incompatible_lock/old_lock 等，本就是锁文件回归测试用例）；全局 config 里
  写 excludes.paths **不生效**（probe27：仍 8 errors、exit=2、40 packages）。
- **定位**：一跑报错的合法字段列表即答案——excludes 是 **RepositoryConfiguration**
  的顶层字段（无 `ort:` 包装），不属于全局 config。
- **正确姿势（probe30 实测）**：双文件分传——
  `ort -c global.yml analyze ... --repository-configuration-file repo.yml`，
  repo.yml 顶层 `excludes.paths`（pattern `tests/**`，reason 枚举 `TEST_OF`）。
  结果：exit=0、**1 project / 30 packages**（12 projects 中 11 个夹具被排除）、
  0 unresolved errors、2m13s（与旧版探针 2m15s 一致）。
- **附带发现**：ORT 的真实错误写 stdout、JVM 警告写满 stderr——runner 若只取
  stderr 当 error 会完全丢失错误原因（已修：双通道各取尾部）。

### 边界 #4：ORT advise/scanner 需要内存硬限制（事故记录）
- **现象**：对 poetry 仓库运行 `ort scan`（下载 30 个依赖包源码 + ScanCode 扫描）时，
  未加 `--memory` 的容器在 4GB 主机上触发内存压力，导致宿主机 SSH 失联（OOM）。
- **缓解**：流水线中所有容器统一加 `--memory` + `--memory-swap`（同值，禁额外 swap）
  + `--cpus` + `--pids-limit`；ORT 的 JVM 堆上限设为容器内存的 75%。
- **结论**：资源硬限制是流水线强制项，不是可选项。

### 边界 #5：匿名 GitHub API 限额 60 次/小时
- 元数据采集（repo/commits/releases/contributors/languages/contents 探测）合计单仓库
  约 7-10 次请求；无 token 时多仓库评估会迅速触顶。
- **缓解**：磁盘缓存 + 失败字段标记 Unknown（附原因"rate-limited"），不编造；
  建议配置 GITHUB_TOKEN（流水线支持 `--github-token`）。

### 边界 #6：dep-scan VDB 引导是资源事故高发点（三次宿主机失联的直接原因）
- **现象**：depscan v7 默认 `full` flavor 会把漏洞数据库镜像
  （`ghcr.io/appthreat/vdb7-full`，压缩包 1005M+158M，解压后 `data.vdb7` 单文件
  **7.9G**）下载到 `~/.local/share/vdb`，峰值需求 ~10.2G、落地 ~8.9G。
  4GB/30G 环境实测三连败：
  1. 下载写容器可写层 → 根分区 100% → 宿主失联（前两次事故）；
  2. 挂载到 30G 共享数据盘后，峰值 10.2G > 可用 9G（共享盘其他项目占 20G）→
     `ENOSPC` 三次重试全败（第三次）。
- **最终解法（实测通过）**：**app-only flavor**——
  `depscan vdb download --flavor app-only`（注意 download 子命令旗标是 `--flavor`，
  scan 子命令才是 `--vdb-flavor`）。压缩包仅 171M+26M，落地 `data.vdb7` 1.8G +
  `data.index.vdb7` 268M ≈ **2.1G（full 的 1/4）**，93.6 万条元数据。
- **覆盖范围代价（需在报告局限中声明）**：app-only 只含应用生态公告
  （npm/PyPI/Go/Maven 等），**不含 OS 发行版公告**（对应用依赖扫描无影响）；
  NVD 数据取默认时间窗，GHSA/OSV 公告全历史。若需 OS 公告须用 full-2y/full-10y。
- **运维强制项**：VDB 目录持久化在数据盘并挂载 `/home/owasp/.local/share/vdb`
  （`chmod 777`，容器 uid 1000 可写）；`/out` 输出目录同样必须 `chmod 777`；
  flavor 必须与 VDB_HOME 已下载变体一致，否则触发重新下载；
  容器统一 `--memory`/`--memory-swap`/`--cpus`/`--pids-limit`；重型容器不并发。
- **实测扫描（probe19，2026-12-30）**：VDB 本地命中后，mocha BOM 扫描 exit=0、
  **仅 23 秒**。产出 `depscan.findings.json`（1MB，362 条发现：23 critical /
  180 high / 126 medium / 33 low；rule 前缀 352 CVE + 10 GHSA）、`depscan.sarif`、
  `bom.vdr.json`、`depscan.manifest.json`（自带 depscanVersion，适配器直读版本省一次容器）、
  `evidence.db`。发现 schema（v7 实测）：`rule`=编号、`components`=purl 列表
  （一条可涉多组件）、`fix.fixed_versions`、`exploitability.grade`、`match_via`；
  **无 cvss_score / kev / aliases 字段**（KEV 缺证据记 Unknown，不判 False）；
  GHSA 别名须从 references URL 提取（适配器已实现，跨工具去重依赖它）。
- 流水线适配器默认 `app-only`，可用 `PIPELINE_VDB_FLAVOR` 覆盖。
- **流水线内 E2E 实测（mocha，2026-12-30）**：与 probe19 一致——VDB 热缓存下
  dep-scan 阶段 ~25 秒，362 条漏洞发现全部正确解析并映射到组件 purl
  （如 CVE-2024-4068 → pkg:npm/braces@3.0.2）；`depscan.manifest.json` 的
  depscanVersion 直读省一次容器启动。注意 ToolRun.tool 在 runner 执行后会被
  覆盖为镜像名（`docker:ghcr.io/...`），下游按 tool 名过滤时须用子串匹配。

### 边界 #7：dep-scan 镜像入口约定（exec 127 教训）
- **现象**：镜像 ENTRYPOINT 为空、CMD 为 `["depscan","scan"]`。`docker run <img>
  scan ...` 会把 `scan` 当可执行文件 → `exec: "scan": executable file not found`。
- **正确用法**：`docker run ... <img> depscan scan --src <dir> -o <out.json> ...`
  （必须完整传 `depscan scan` 两个词）。
- 附：gitleaks 大仓库需加 `--max-target-megabytes 0`（跳过大小上限）；cloc JSON
  汇总行数键名为 `code`。

### 边界 #8：ORT 102 advise 输出 schema 与文档/旧版差异大（probe32-37 实测）
- **实测 schema**（poetry@1.7.1，141 条漏洞）：`advisor.results` 是 **dict**
  （ORT 包 id 如 `PyPI::deepdiff:6.6.1` → AdvisorRun 列表）；漏洞记录在
  AdvisorRun **顶层** `vulnerabilities`（无 `result` 包装）；记录字段
  `id(GHSA/PYSEC)/summary/description/references[]/first_fixed_versions`，
  **无 `package`、无 `rating`、无 `aliases`**——严重度在
  `references[].severity`（定性标签）+ score/vector；GHSA 别名需从
  `references[].url` 自行提取（PYS 记录的引用 URL 带 GHSA）。
- **影响**：按旧 schema 写解析器会静默得 0 条且不报错（缺陷 #20）。
- **跨工具去重实测**（poetry 七跑，2026-12-30）：dep-scan 67 + cloc 1 +
  ORT/OSV 141 = 209 条原始发现，交集去重合并 **115 条**（84 个跨工具
  确认主体，12 个主体存在评级分歧 `severity_variance`），去重后 94 条。
- **多源语义**：合并取高严重度 + ORT 补盲（app-only VDB 快照没有的
  2026 新 GHSA、poetry 自身 high GHSA-2599-h6xx-hpxp）→ 软件级计数
  1C/18H → 3C/33H（CVE-2024-53899 评级分歧 high→critical 是合理跃升）。

### 边界 #9：cdxgen maven 模式会执行 mvn 构建——必须遮蔽工具链（gson 实测，exp_maven_exec_safety2）
- **发现**：depscan 镜像（ghcr.io/owasp-dep-scan/depscan:latest）内置
  mvn 3.10.3 与 gradle 9.9.4（`/opt/maven`、`/opt/gradle`）。cdxgen
  `-t maven` 检测到 mvn 可用即**执行 `mvn` 构建生成完整依赖树**——
  在资源宽松环境下对 gson@gson-parent-2.10.1 产出 **45 组件**
  （含全部传递依赖）。这直接违反"不执行目标安装/构建脚本"硬规则。
- **三配置对照实验**（同源码、同 entrypoint）：
  | 配置 | 组件数 | 行为 |
  |---|---|---|
  | A 宽松 + mvn 在位 | 45 | cdxgen 执行 mvn 构建出完整树 |
  | B E2E 限制（1500m/1.5cpu/pids256/read-only）+ mvn 在位 | 8 | mvn 被限制杀死 → cdxgen 降级 |
  | C E2E 限制 + tmpfs 遮蔽 /opt/maven、/opt/gradle | 8（与 B 逐组件一致） | 无 mvn 可执行，静态解析 |
- **降级行为**（cdxgen 日志原文）：*"Falling back to parsing pom.xml
  files. Only direct dependencies would get included!"* → 静态解析
  pom.xml，**产物为直接依赖全集**（8 组件）；BOM 的 dependencies 图
  不含根节点连线（`direct_purls=[]`），直接/传递区分改由清单分类
  （`read_pom_xml` 的 scope=test/provided/optional）补齐。
- **流水线处置**：`CdxgenAdapter(target="maven")` 的 docker_run 强制
  `block_paths=["/opt/maven", "/opt/gradle"]`（runner 以空 tmpfs ro
  遮蔽）——把"资源限制的副作用挡住了 mvn"（巧合安全）升级为
  **确定性设计保证**。C 与 E2E 产物逐组件一致，修复不改变行为。
- **登记的残留边界**：静态解析拿不到传递依赖 → maven 生态漏洞扫描
  覆盖为直接依赖全集（不含深传递链）；`maven-pom-resolved` 的版本
  由 cdxgen 解析 pom（父 POM/属性单层展开）得出，registry 侧仅
  solrsearch 索引元数据（时间戳/打包类型），license 不可得（Unknown）；
  solrsearch 对连续请求限流（gson 二跑 8 发 3 个 `network_error`，
  1.2s 退避重试救回 2 个 → 5/8 命中），未命中如实记 Unknown 附原因。

## 3. 生态 → 工具映射（流水线采用）

| 阶段 | Python (poetry.lock / Pipfile.lock) | JavaScript (package-lock.json / yarn.lock) | Maven (pom.xml) |
|---|---|---|---|
| 依赖识别+元数据 | ORT analyze (Poetry) | cdxgen -t npm（静态） | cdxgen -t maven（遮蔽 mvn/gradle，静态 pom 解析） |
| 漏洞分析 | ORT advise (OSV) + dep-scan(VDB, KEV/EPSS) + ScanCode.io find_vulnerabilities(OSV) | 同左（BOM 由 cdxgen/ORT 产出） | 同左（BOM 由 cdxgen 产出，覆盖直接依赖全集） |
| 许可证/版权扫描 | ORT scanner (ScanCode) + ScanCode.io | ORT scanner 或 ScanCode.io（对直接依赖包源码抽样） | 同左 |
| 敏感信息 | gitleaks（目标软件源码） | 同左 | 同左 |
| 代码画像 | cloc | 同左 | 同左 |
| 供应链健康 | GitHub API（归档/发布频率/安全策略等，本流水线实现）+ （可选）OpenSSF Scorecard | 同左 | 同左 |

## 4. 覆盖缺口（暂无成熟开源工具直接支持、由本流水线自研薄层实现）

- 统一证据模型、跨工具漏洞去重（CVE/GHSA 别名归并）与量化评分；
- 可配置 YAML 评估规则引擎（ORT 自带 Kotlin RuleEngine 面向许可证策略，语法重、
  不覆盖安全/供应链维度，Demo 未采用，已记录为备选）；
- HTML 量化评估报告与四档使用推荐；
- 断点续跑与结果缓存编排。
