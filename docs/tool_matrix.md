# 扫描底座工具能力边界矩阵（基于 2026-12-29/30 cve-lab 服务器实测）

> 实测环境：Ubuntu 22.04, 2 vCPU / 4 GB RAM, Docker 29.7；镜像均为官方最新版。
> 所有结论均来自真实运行记录，运行日志与原始输出保存在服务器 `/opt/scrp/probe/` 与 `/opt/scrp/logs/`。

## 1. 工具适用性矩阵

| 工具 | 版本(实测) | 许可证 | 在流水线中的角色 | 实测状态 |
|---|---|---|---|---|
| OSS Review Toolkit (ORT) | 102.0.0 (ghcr.io/oss-review-toolkit/ort) | Apache-2.0 | 依赖识别(Poetry)、许可证/版权扫描(内置ScanCode)、SBOM/报告生成。~~漏洞咨询(advise/OSV)~~ 已退役：OSV API 直连替代（代码保留不接线，见边界 #10） | ✅ Poetry 分析成功；NPM 见边界#1；102 配置重构见边界#3b |
| OWASP dep-scan | v7 (ghcr.io/owasp-dep-scan/depscan) | MIT | BOM 级漏洞分析（VDB：OSV/GHSA/CISA KEV/EPSS）、许可证合规 profile、可达性 | ✅ app-only VDB（2.1G）就绪；扫描结果见边界 #6 与 probe19 |
| cdxgen (dep-scan 内置) | 13.12.0 | Apache-2.0 | JS 锁文件 + Maven pom.xml 静态解析 → CycloneDX BOM（maven 遮蔽 mvn/gradle，见边界 #9） | ✅ mocha 1709 组件/4.6s/只读挂载；gson 8 组件（BOM 依赖图为空，见边界 #11） |
| OSV.dev API | v1 (api.osv.dev, HTTP 直连) | CC-BY-4.0 (数据) | 漏洞第二源：querybatch 批量命中 + 逐 purl 详情（CVSS_V3/V4、aliases、修复版本）；替代 ORT advise | ✅ gson E2E：8 purl 查询命中 3 组件，双源合并 `tools=[dep-scan, osv]`；见边界 #10 |
| Maven Central repo1 | repo1.maven.org（静态文件服务） | — | Maven 注册表元数据：POM 下载（license/依赖闭包）+ HEAD `Last-Modified`（发布时间）；**solrsearch 索引已退役**（限流，见边界 #9） | ✅ gson E2E registry 补全 8/8；传递闭包解析器（`maven_resolver`）基于 repo1 POM 递归，见边界 #11 |
| OpenSSF Scorecard API | v4 (api.securityscorecards.dev, HTTP) | Apache-2.0 | 仓库级供应链健康检查（总分 0-10 + 低分检查项）进报告"证据质量"段 | ✅ gson/mocha E2E 采集成功；见边界 #12 |
| npm registry / downloads API | registry.npmjs.org + api.npmjs.org | — | npm 组件元数据（含 `dist.attestations` provenance）+ 近一周下载量 | ✅ mocha E2E 补全含 attestations/downloads 字段；见边界 #12 |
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
- **登记的残留边界**（优化轮已收敛两项，历史事实保留）：静态解析的 BOM
  依赖图为空（`direct_purls=[]`）——优化轮 s04 以 BOM 组件全集作
  resolver roots，**传递闭包由 `maven_resolver` 以 repo1 POM 递归补齐**
  （见边界 #11），"仅直接依赖"的覆盖缺口已消除；~~registry 侧仅
  solrsearch 索引元数据（时间戳/打包类型），license 不可得（Unknown）；
  solrsearch 对连续请求限流（gson 二跑 8 发 3 个 `network_error`，
  1.2s 退避重试救回 2 个 → 5/8 命中）~~——**solrsearch 已退役**（B3），
  改为 repo1.maven.org 直查：POM `<licenses>` 得 license、HEAD
  `Last-Modified` 得发布时间，gson E2E 补全 **8/8**（描述/打包类型等
  repo1 不直接提供的字段仍如实 Unknown，不编造）。

### 边界 #10：OSV API 直连替代 ORT advise（B1，已实测）
- **动机**：ORT advise 是漏洞数据链路中最重的一环（拉起 ORT 容器 +
  OSV 批量查询 + 102 版 schema 漂移，见边界 #8 四层缺陷）；且
  dep-scan VDB（app-only）与 OSV 线上数据存在快照时差——双源交叉
  才能把"新公告"补进结果。
- **实现**：`adapters/osv.py`——① `/v1/querybatch` 分片（≤1000 purl/请求）
  拿命中组件 → vuln id 列表；② 命中组件逐个 `/v1/query` 取详情并落盘
  `raw/osv.software/details/{purl}.json`（证据留存）；③ 解析出
  CVSS_V3/V4、aliases、修复版本，经统一 Finding 进 s07 与 dep-scan
  交集去重。
- **实测**（优化版 gson E2E，2026-12-30）：47 purl 查询（直接 8 + 传递 39）、
  命中 8 组件、34 条发现；与 dep-scan 34 条并轨去重（69 原始发现）。
  poetry 生态 62 purl 命中 13 组件 141 条——与旧 ORT advise 的 141 条
  完全一致（**数据等效性交叉验证**）；mocha 1709 purl 命中 125 组件
  378 条（大规模分片实测）——**双源合并实证生效**。
- **不冒算语义**：CVSS_V3 用本地规范算法（含 Roundup）；仅 CVSS_V4
  的记录不冒算 → severity=Unknown + needs_review；OSV 记录不含 KEV
  → `extra["kev"]=None` 不编造（KEV 引入须另接 CISA feed，评分设计
  文档已登记为未决项）。

### 边界 #11：cdxgen maven BOM 依赖图为空 + purl qualifier（B2 前置缺陷，#25/#26）
- **实测事实**：静态解析（遮蔽 mvn）产出的 BOM `dependencies` 为**空数组**——
  cdxgen 的 maven 依赖图只有构建模式能生成；fixture（真实产物采样）
  8 组件 purl 全部带 `?type=jar` qualifier，root（`gson-parent?type=pom`）
  不在 components 里。
- **两个直接后果**：① `direct_purls` 恒空 → 旧逻辑 resolver 空转 0 节点；
  ② roots 正则 `@(.+)$` 把 qualifier 吃进版本号 → repo1 POM 404。
- **修复**：① s04 对 maven 回退用 BOM 组件全集作 roots（静态口径下
  全集即 pom.xml 顶层直接依赖）；② 正则改 `@([^?]+)` 剥离 qualifier。
- **传递闭包解析器（B2）**：`pipeline/maven_resolver.py` 以 repo1 POM
  纯元数据递归（**不执行任何构建**）：parent 链 + properties 插值 +
  dependencyManagement 合并（BOM import 支持）+ nearest-wins BFS +
  exclusions 累积 + relocation 跟随（≤4 跳）；上限 500 节点/深度 20；
  命名空间无关解析，profiles 不解析（跳过项如实登记）。产物标注
  `basis=transitive-closure(repo1-pom-metadata)`。
- **实证**（优化版 gson E2E 三连，2026-12-30）：resolver roots 8 /
  poms_loaded 61 / **resolved 39 节点** / conflicts 17 / skipped 72 →
  `components_maven` **47 条**（8 直接 + 39 传递）；s05 registry **47/47
  成功**（含传递组件 POM license 补齐 22 个有值）；漏洞扫描覆盖从 8 直接
  组件扩展到 直接+传递 全集（OSV 47 purl / dep-scan 34 条均作用于
  合并后 BOM）。三缺陷修复链 #25/#26（BOM 空图回退 + qualifier 剥离）
  见 TEST_REPORT。

### 边界 #12：仓库级供应链元数据三源 + VDB 快照新鲜度（B4/B5/B6/A2）
- **OpenSSF Scorecard（B4）**：`GET api.securityscorecards.dev/projects/
  github.com/{owner}/{repo}` → 总分 + `checks[]`（取低分项 ≤4 记入
  `scorecard_low_checks`）；API 不可达时记 Unknown 附原因，不编造。
  数据进 s02 软件元数据与报告"证据质量"段。
- **npm downloads（B6）**：`GET api.npmjs.org/downloads/point/last-week/
  {pkg}`（scoped 包 `/` 编码为 `%2F`，`@` 保持原样）；404=包不存在（干净可判），
  其余失败 Unknown 附原因。
- **npm provenance（B5）**：registry `dist.attestations` 字段（npm publish
  `--provenance` 生成）——有则记证明 URL + 状态，无则 Unknown
  （"未发布 provenance"与"无法查询"分开表述）。
- **VDB 快照新鲜度（A2）**：`evidence.py` 读 `vdb.meta`（本地创建时间/
  CVE 计数/schema 版本）+ GitHub `AppThreat/vulnerability-db` latest
  release（上游发布时间），派生 `vdb_age_days` 与 `vdb_is_current`
  （本地 ≥ 上游）；进 s02 与报告"证据质量"段——**VDB 过期时"未发现
  漏洞"仅覆盖快照时点**，报告明示。
- **镜像 digest 锁定（A1）**：`config/images.lock` 登记 name@sha256，
  `pipeline/images.py` 统一解析；执行点全部走 `image_ref()`，`:latest`
  字面量有契约测试红线（test_contract 扫描 adapters 源码）。

## 3. 生态 → 工具映射（流水线采用）

| 阶段 | Python (poetry.lock / Pipfile.lock) | JavaScript (package-lock.json / yarn.lock) | Maven (pom.xml) |
|---|---|---|---|
| 依赖识别+元数据 | ORT analyze (Poetry) | cdxgen -t npm（静态） | cdxgen -t maven（遮蔽 mvn/gradle，静态 pom 解析）+ maven_resolver 传递闭包（repo1 POM 递归，不执行构建） |
| 漏洞分析 | dep-scan(VDB) + **OSV API 直连**（双源合并；ORT advise 已退役） | 同左（BOM 由 cdxgen/ORT 产出） | 同左（BOM 由 cdxgen 产出，传递闭包由 maven_resolver 补齐 → 扫描覆盖 直接+传递 全集） |
| 许可证/版权扫描 | ORT scanner (ScanCode) + ScanCode.io | ORT scanner 或 ScanCode.io（对直接依赖包源码抽样） | 传递组件 license 取自 repo1 POM `<licenses>`（元数据，不执行构建） |
| 敏感信息 | gitleaks（目标软件源码） | 同左 | 同左 |
| 代码画像 | cloc | 同左 | 同左 |
| 供应链健康 | GitHub API + OpenSSF Scorecard API（B4）+ npm downloads/provenance（B6/B5，npm 生态） | 同左 | 同左（Scorecard；Maven 注册表侧为 repo1 直查） |

## 4. 覆盖缺口（暂无成熟开源工具直接支持、由本流水线自研薄层实现）

- 统一证据模型、跨工具漏洞去重（CVE/GHSA 别名归并）与量化评分；
- 可配置 YAML 评估规则引擎（ORT 自带 Kotlin RuleEngine 面向许可证策略，语法重、
  不覆盖安全/供应链维度，Demo 未采用，已记录为备选）；
- HTML 量化评估报告与四档使用推荐；
- 断点续跑与结果缓存编排。

优化轮新增（A/B，2026-12-30）：

- OSV API 直连适配器（querybatch 分片 + 逐 purl 详情 + CVSS_V3 本地
  规范算法，ORT advise 的轻量替代）；
- Maven 传递闭包解析器 `maven_resolver`（repo1 POM 纯元数据递归，
  不执行构建——开源界仅有执行 mvn 的方案与单层 POM 读取器，二者均
  不满足"不执行目标构建"硬规则）；
- 证据质量元数据层（VDB 快照新鲜度 / Scorecard / npm downloads /
  provenance 统一 MetaValue 语义 + 报告"证据质量"段）；
- 可信度与可复现性基建：镜像 digest 锁定（images.lock，fail-closed）、
  工具产物契约测试（真实采样 fixtures，改镜像先跑）、假绿防线
  （产物 mtime 必须晚于代码 mtime 的硬断言）；
- 下一代评分模型设计（`docs/scoring_design.md`，仅设计未实施）。
