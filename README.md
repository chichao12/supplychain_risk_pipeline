# 开源软件供应链风险自动化评估流水线（Demo）

输入 GitHub 仓库 URL + 版本（Tag / Release / Commit SHA），自动完成 9 阶段评估，
输出结构化、量化、可追溯的 HTML / JSON 风险评估报告。

> 设计原则：**不重复造轮子**——依赖识别、漏洞分析、敏感信息、代码画像复用 ORT /
> dep-scan / cdxgen / gitleaks / cloc 等成熟开源工具；自研仅限编排、元数据补全、
> 统一证据模型、跨工具去重、规则引擎、量化评分与报告（工具能力边界实测见
> `docs/tool_matrix.md`）。
>
> 优化轮（2026-12-30）：漏洞第二源由 ORT advise 更换为 **OSV API 直连**；
> Maven 生态经 **repo1 POM 纯元数据递归**补齐传递闭包（不执行构建）；
> Maven Central 元数据改 repo1 直查（solrsearch 限流退役）；新增 OpenSSF
> Scorecard / npm downloads / npm provenance 采集与 **VDB 快照新鲜度**
> 证据质量披露；落地镜像 digest 锁定、工具产物契约测试与假绿防线；
> 下一代评分模型见 `docs/scoring_design.md`（仅设计）。

## 9 阶段流水线

| # | 阶段 | 实现 |
|---|---|---|
| 1 | 版本识别 | GitHub API：Tag/Release/SHA 精确定位 commit；无法定位即报错终止，**绝不静默改用最新版** |
| 2 | 软件元数据 | GitHub / PyPI / npm / Maven Central API；每个字段记录来源、采集时间、可信度；缺失标 Unknown（附原因），不编造 |
| 3 | 源码获取 | `git clone` + commit SHA 校验；源码只读使用，**不执行任何目标安装/构建/测试脚本** |
| 4 | 依赖识别 | Python: ORT Poetry 分析器（读锁文件）；JS: cdxgen 静态解析锁文件；Maven: cdxgen 静态解析 pom.xml（容器内遮蔽镜像内置 mvn/gradle，确定性不执行构建）+ **maven_resolver 传递闭包**（repo1 POM 递归：parent/properties/depMgmt/BOM import/nearest-wins/exclusions/relocation）；区分直接/传递、运行时/开发/可选、精确版本/版本范围 |
| 5 | 组件补全 | registry 元数据补全：PyPI / npm（含近一周下载量与 provenance attestations）/ **Maven Central repo1 直查**（POM license + HEAD Last-Modified 发布时间；solrsearch 限流已退役）；覆盖直接 + 传递组件，每个字段记录来源与可信度，缺失标 Unknown 附原因 |
| 6 | 多维扫描 | dep-scan v7（漏洞/许可证）、**OSV API 直连**（第二漏洞源：querybatch 批量 + 逐 purl 详情，CVSS 双源合并）、gitleaks（敏感信息）、cloc（代码画像）、OpenSSF Scorecard（仓库级供应链健康）；cloc 在宿主机运行，容器工具设资源硬限制 + **镜像 digest 锁定** |
| 7 | 归一化去重 | 统一证据模型；CVE/GHSA 别名归并；工具未发现 ≠ 不存在问题 |
| 8 | 合规判定 | 可配置 YAML 规则（`config/rules.yaml`）；判定 PASS/FAIL/UNKNOWN/N/A；**未扫描不判 PASS** |
| 9 | 量化报告 | 评分与证据覆盖率**分开统计**；HTML/JSON 报告 + 四档推荐 + **证据质量段**（VDB 快照新鲜度 / Scorecard 低分项等元事实——快照过期时"未发现漏洞"仅覆盖快照时点） |

## 快速开始

建议使用带锁文件的公开仓库。请按下列命令操作，scripts/ 中历史实验脚本可能改动固定路径，不属于安装步骤。

```bash
# Linux + Git、cloc、Docker，建议在独立虚拟环境中运行
python3 -m pip install -r requirements.txt
python3 scripts/test_contract.py
python3 -c 'from pipeline.images import load_lock; import subprocess; [subprocess.run(["docker","pull",i.ref],check=True) for i in load_lock().values()]'

# 完整评估（需要 docker + 已拉取扫描镜像；服务器上执行）
python3 -m pipeline assess \
  --repo https://github.com/mochajs/mocha --version v10.2.0 \
  --out ./runs

# Maven 多模块项目（聚合 POM + 子模块递归解析）
python3 -m pipeline assess \
  --repo https://github.com/google/gson --version gson-parent-2.10.1 \
  --out ./runs

# 仅跑阶段 1-5（依赖识别与元数据，不启动扫描容器）
python3 -m pipeline assess --repo ... --version ... --skip-scan --out ./runs
```

GitHub 凭证（可选，建议配置以避免匿名 60 次/小时的 API 限额）：在仓库根目录创建 `.env`
（已 gitignore，勿入库）写入 `GITHUB_TOKEN=<你的 PAT>`，`scripts/e2e_*.sh` 会自动加载；
直接运行 Python CLI 时，请在进程环境中设置 `GITHUB_TOKEN`，CLI 不会自动读取 `.env`。可用 `bash scripts/check_token.sh` 验证 token 是否生效（只打印限额，不打印 token）。

运行产物（`--out` 目录下，重复运行请使用新目录，续跑使用 resume。按 run-id 组织）：

```
runs/<run-id>/
├── state.json      # 断点续跑状态（每阶段独立，失败可重入）
├── raw/<tool>/     # 各工具原始输出（证据留存）
├── cache/          # 元数据与源码缓存
├── logs/           # 每阶段独立日志
└── report/         # report.html 和 report.json
```

## 执行安全约束（强制）

- 不执行目标软件及其依赖的安装/构建/测试脚本（各工具组合均按此约束选型验证）；
  - 已知陷阱：depscan 镜像内置 mvn/gradle，cdxgen maven 模式检测到即执行
    `mvn` 构建——流水线强制以空 tmpfs 只读遮蔽 `/opt/maven`、`/opt/gradle`，
    使 cdxgen 确定性降级为静态解析 pom.xml（三配置对照实验见
    `docs/tool_matrix.md` 边界 #9）；
- 扫描工具容器隔离，源码只读挂载；
- 所有容器 `--memory` / `--memory-swap` / `--cpus` / `--pids-limit` 硬限制；
- 不上传源码；报告中敏感信息脱敏。

## 目录结构

```
pipeline/            # 编排与核心模型
├── cli.py           # 命令行入口
├── orchestrator.py  # 9 阶段编排（状态机、断点续跑、缓存）
├── gh.py            # GitHub / PyPI / npm / Maven Central(repo1 直查) 元数据客户端（带缓存与限额处理）
├── supplychain.py   # OpenSSF Scorecard + npm 近一周下载量（B4/B6）
├── images.py        # 镜像 digest 锁定解析（config/images.lock，fail-closed，A1）
├── evidence.py      # VDB 快照新鲜度等证据质量元数据（A2）
├── maven_resolver.py# Maven 传递闭包（repo1 POM 纯元数据递归，B2）
├── manifests.py     # 静态清单解析（package.json / pyproject / poetry.lock / pom.xml）
├── compliance.py    # YAML 规则引擎 + 评分 + 推荐
├── reporting.py     # HTML/JSON 报告（含证据质量段）
├── models.py        # Subject / Finding / ToolRun / MetaValue 统一证据模型
├── state.py, runner.py, staticdeps.py
└── adapters/        # ort_analyzer / cdxgen / depscan / osv(直连) / ort_advise(已退役,保留) / gitleaks / cloc
config/rules.yaml    # 可配置评估规则与策略（与代码分离）
config/images.lock   # 扫描镜像 name@sha256 锁定清单（A1）
docs/tool_matrix.md  # 成熟工具能力边界实测矩阵（含事故与教训）
docs/scoring_design.md # 下一代评分模型设计（C，仅设计未实施）
tests/fixtures/      # 真实工具产物采样契约 fixtures（A3，含脱敏）
TEST_REPORT.md       # 验证状态（已测/待测如实分开）
scripts/             # 冒烟与探针脚本（可复现验证）；test_contract.py=契约测试、
                     # assert_fresh_run.sh=假绿防线（A4）、make_fixtures.py=fixture 采样
```

## 可信度与可复现性（A1-A4）

- **A1 镜像 digest 锁定**：全部扫描镜像以 `name@sha256:...` 执行（fail-closed——
  无锁定记录即报错，绝不回退 `:latest`；`:latest` 字面量有契约测试红线）；
- **A2 证据质量披露**：VDB 快照本地事实（创建时间/CVE 计数）对照上游
  latest release，派生 `vdb_age_days`/`vdb_is_current` 进报告——漏洞库过期
  时"未发现"≠"干净"；
- **A3 工具产物契约测试**：`scripts/test_contract.py` 以**真实工具产物采样**
  的 fixtures 断言解析函数行为（`tests/fixtures/`，gitleaks 采样已脱敏）；
  升级扫描镜像前先跑，schema 漂移在 CI 层拦截而非 E2E 现场爆雷；
- **A4 假绿防线**：E2E 收尾硬断言 run 产物 mtime 晚于应用代码 mtime，
  违规置 RC=95——"改完代码误跑旧产物"的绿灯不可能出现。

## Demo 对象（端到端实测，2026-12-30 优化版三连）

- **Python**: `python-poetry/poetry@1.7.1`（ORT Poetry 分析器路径）——
  62 组件、209 原始发现（dep-scan 67 + OSV 直连 141，与旧 ORT advise
  数据完全一致）、63 主体、Scorecard 3.1；
- **JavaScript**: `mochajs/mocha@v10.2.0`（cdxgen 静态解析路径）——
  1709 组件、741 原始发现（dep-scan 362 + OSV 直连 378，1709 purl
  规模）、244 主体、npm downloads 137/137、Scorecard 6.2；
- **Maven**: `google/gson@gson-parent-2.10.1`（聚合 POM + 4 子模块）——
  cdxgen 8 直接组件 + **maven_resolver 传递闭包 39 节点 = 47 组件**、
  repo1 registry 补全 47/47、69 原始发现（dep-scan 34 + OSV 直连 34）、
  48 主体、Scorecard 9.4。

以下为旧版本实验记录，不代表当前版本的验收结果。三 run 均 `E2E_EXIT=0`、A4 假绿防线通过、镜像 digest 锁定 verified、
VDB 快照新鲜度 vdb_age_days=0 / vdb_is_current=True；推荐结论均为
"暂不推荐"（附 reasons/trace）。报告存档 `artifacts\e2e-*/report/`，
核查输出 `artifacts/verify-e2e-*.txt`。

各生态实测数据、缺陷账本与工具能力边界：见 `TEST_REPORT.md` 与 `docs/tool_matrix.md`。

## License & Acknowledgements

本项目以 [Apache-2.0](LICENSE) 许可证发布（Copyright (c) 2026 chichao_12）。

复用的开源工具及其许可见 [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)、
[NOTICE](NOTICE)：

| 工具 | 用途 | 来源 |
|---|---|---|
| ORT (OSS Review Toolkit) | Poetry 依赖分析 / OSV advise / ScanCode 扫描 | https://github.com/oss-review-toolkit/ort |
| dep-scan (OWASP) | 漏洞扫描（VDB / KEV / EPSS） | https://github.com/owasp-dep-scan/dep-scan |
| cdxgen | npm / maven 静态 BOM 生成 | https://github.com/CycloneDX/cdxgen |
| gitleaks | 敏感信息扫描 | https://github.com/gitleaks/gitleaks |
| cloc | 代码画像 | https://github.com/AlDanial/cloc |

外部数据源：GitHub API、PyPI、npm registry、Maven Central（search.maven.org）、
OSV（Open Source Vulnerabilities）。VDB 漏洞库快照由 OWASP dep-scan 项目提供。

## 扫描完整性

Linux 下默认将 app-only 漏洞库持久化到 `~/.cache/scrp/vdb`，可设置 `PIPELINE_VDB_DIR` 指向可写磁盘目录，预留数 GB 空间。首次需要联网下载。请优先选择包含锁文件的版本。无法绑定具体版本的包不计入漏洞命中，也不能据此判定无漏洞。退出码 3 表示阶段异常或扫描不完整，请检查 state.json 和 report/report.json。退出码 0 表示流程完成，风险结论见 recommendation。旧版运行请重新 assess。
