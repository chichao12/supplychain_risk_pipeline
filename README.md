# 开源软件供应链风险自动化评估流水线（Demo）

输入 GitHub 仓库 URL + 版本（Tag / Release / Commit SHA），自动完成 9 阶段评估，
输出结构化、量化、可追溯的 HTML / JSON 风险评估报告。

> 设计原则：**不重复造轮子**——依赖识别、漏洞分析、敏感信息、代码画像复用 ORT /
> dep-scan / cdxgen / gitleaks / cloc 等成熟开源工具；自研仅限编排、元数据补全、
> 统一证据模型、跨工具去重、规则引擎、量化评分与报告（工具能力边界实测见
> `docs/tool_matrix.md`）。

## 9 阶段流水线

| # | 阶段 | 实现 |
|---|---|---|
| 1 | 版本识别 | GitHub API：Tag/Release/SHA 精确定位 commit；无法定位即报错终止，**绝不静默改用最新版** |
| 2 | 软件元数据 | GitHub / PyPI / npm / Maven Central API；每个字段记录来源、采集时间、可信度；缺失标 Unknown（附原因），不编造 |
| 3 | 源码获取 | `git clone` + commit SHA 校验；源码只读使用，**不执行任何目标安装/构建/测试脚本** |
| 4 | 依赖识别 | Python: ORT Poetry 分析器（读锁文件）；JS: cdxgen 静态解析锁文件；Maven: cdxgen 静态解析 pom.xml（容器内遮蔽镜像内置 mvn/gradle，确定性不执行构建）；区分直接/传递、运行时/开发/可选、精确版本/版本范围 |
| 5 | 组件补全 | 直接依赖的 registry 元数据补全（PyPI / npm / Maven Central；Demo 限直接依赖；深度扫描仅抽样 ≤5 个） |
| 6 | 多维扫描 | dep-scan v7（漏洞/许可证）、ORT advise+OSV（第二漏洞源）、gitleaks（敏感信息）、cloc（代码画像）；全部容器化 + 资源硬限制 |
| 7 | 归一化去重 | 统一证据模型；CVE/GHSA 别名归并；工具未发现 ≠ 不存在问题 |
| 8 | 合规判定 | 可配置 YAML 规则（`config/rules.yaml`）；判定 PASS/FAIL/UNKNOWN/N/A；**未扫描不判 PASS** |
| 9 | 量化报告 | 评分与证据覆盖率**分开统计**；HTML/JSON 报告 + 四档推荐（推荐使用/有条件推荐/暂不推荐/证据不足无法推荐） |

## 快速开始

```bash
pip install -r requirements.txt

# 完整评估（需要 docker + 已拉取扫描镜像；服务器上执行）
python3 -m pipeline assess \
  --repo https://github.com/mochajs/mocha --version v10.2.0 \
  --out ./runs [--github-token <your_github_token>]

# Maven 多模块项目（聚合 POM + 子模块递归解析）
python3 -m pipeline assess \
  --repo https://github.com/google/gson --version gson-parent-2.10.1 \
  --out ./runs

# 仅跑阶段 1-5（依赖识别与元数据，不启动扫描容器）
python3 -m pipeline assess --repo ... --version ... --skip-scan --out ./runs
```

运行产物（`--out` 目录下，按 run-id 组织）：

```
runs/<run-id>/
├── state/          # 断点续跑状态（每阶段独立，失败可重入）
├── raw/<tool>/     # 各工具原始输出（证据留存）
├── cache/          # 元数据与源码缓存
├── logs/           # 每阶段独立日志
└── report.html / report.json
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
├── gh.py            # GitHub / PyPI / npm / Maven Central 元数据客户端（带缓存与限额处理）
├── manifests.py     # 静态清单解析（package.json / pyproject / poetry.lock / pom.xml）
├── compliance.py    # YAML 规则引擎 + 评分 + 推荐
├── reporting.py     # HTML/JSON 报告
├── models.py        # Subject / Finding / ToolRun / MetaValue 统一证据模型
├── state.py, runner.py, staticdeps.py
└── adapters/        # ort_analyzer / cdxgen / depscan / ort_advise / gitleaks / cloc
config/rules.yaml    # 可配置评估规则与策略（与代码分离）
docs/tool_matrix.md  # 成熟工具能力边界实测矩阵（含事故与教训）
TEST_REPORT.md       # 验证状态（已测/待测如实分开）
scripts/             # 冒烟与探针脚本（可复现验证）
```

## Demo 对象（端到端实测）

- **Python**: `python-poetry/poetry@1.7.1`（ORT Poetry 分析器路径）
- **JavaScript**: `mochajs/mocha@v10.2.0`（cdxgen 静态解析路径）
- **Maven**: `google/gson@gson-parent-2.10.1`（聚合 POM + 4 子模块递归解析路径；
  直接依赖全集 8 组件，实测数字见 `TEST_REPORT.md`）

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
