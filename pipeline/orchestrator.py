# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 chichao_12
"""流水线编排器：9 个阶段，独立日志 + 结构化输出 + 断点续跑。"""
from __future__ import annotations

import json
import os
import re
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional

import yaml

from .compliance import Features, evaluate_rules, recommend, score_subject
from .evidence import evidence_quality_view, vdb_freshness
from .gh import HttpCache, SourceClient
from .images import assert_usable, image_ref
from .manifests import (detect_ecosystems, read_package_json,
                        read_poetry_lock, read_pom_xml, read_pyproject_toml)
from .maven_resolver import MavenResolver
from .models import (Finding, FindingType, MetaValue, SEVERITY_ORDER,
                     Subject, now_iso)
from .reporting import write_html, write_json
from .state import RunState
from .staticdeps import extract_setup_cfg, extract_setup_py_deps
from .supplychain import ScorecardClient, npm_downloads_meta

DEFAULT_RULES_PATH = Path(__file__).resolve().parent.parent / "config" / "rules.yaml"


def parse_repo_url(url: str) -> tuple[str, str]:
    m = re.match(r"^(?:https?://|git@)github\.com[:/]([\w.-]+)/([\w.-]+?)(?:\.git)?/?$", url)
    if not m:
        raise ValueError(f"无法解析 GitHub 仓库 URL: {url}")
    return m.group(1), m.group(2)


def versioned_purl(purl, version):
    import re
    from urllib.parse import unquote
    tail = str(purl).split("?")[0].split("#")[0].rsplit("/", 1)[-1]
    value = str(version or "").strip()
    return (bool(value) and value.lower() not in {"unknown", "latest", "unspecified", "none"}
            and not re.search(r"[~^*<>=|,(){}\[\]\s]", value)
            and not re.search(r"(^|\.)[xX]($|\.)", value)
            and str(purl).startswith("pkg:") and "@" in tail
            and unquote(tail.rsplit("@", 1)[1]) == value)


class Orchestrator:
    def __init__(self, state: RunState, github_token: Optional[str] = None,
                 rules_path: Optional[str] = None, skip_scan: bool = False,
                 skip_image_lock: bool = False):
        self.st = state
        self.rules_path = rules_path
        self.skip_scan = skip_scan
        self.skip_image_lock = skip_image_lock
        self.cache = HttpCache(state.paths.cache)
        self.gh = SourceClient(self.cache, token=github_token or
                               os.environ.get("GITHUB_TOKEN"))
        self.executor = None  # 延迟构建（阶段4/6）

    # ---------- 构造 ----------
    @classmethod
    def from_cli(cls, args) -> "Orchestrator":
        owner, name = parse_repo_url(args.repo)
        import re
        import uuid
        label = re.sub(r"[^A-Za-z0-9_.-]", "_", f"{name}-{args.version}")[:100]
        run_id = args.run_id or f"{label}-{uuid.uuid4().hex[:12]}"
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,180}", run_id) or run_id in (".", ".."):
            raise PipelineError("Invalid run id")
        run_dir = (Path(args.out) / run_id).absolute()
        if run_dir.exists():
            raise PipelineError("Run already exists. Use resume or choose another run id.")
        run_dir.mkdir(parents=True, exist_ok=False)
        st = RunState(run_dir, inputs={"repo_url": args.repo, "owner": owner,
                                       "repo": name, "version": args.version,
                                       "skip_scan": args.skip_scan,
                                       "rules_path": str(Path(args.config).resolve()) if args.config else None,
                                       "skip_image_lock": bool(
                                           getattr(args, "skip_image_lock", False))})
        return cls(st, github_token=args.github_token,
                   rules_path=args.config, skip_scan=args.skip_scan,
                   skip_image_lock=bool(getattr(args, "skip_image_lock", False)))

    @classmethod
    def resume(cls, run_dir: Path, skip_scan: bool = False,
               skip_image_lock: bool = False) -> "Orchestrator":
        st = RunState.load(run_dir)
        inp = st.data.get("inputs", {})
        return cls(st, rules_path=inp.get("rules_path"),
                   skip_scan=skip_scan or bool(inp.get("skip_scan")),
                   skip_image_lock=skip_image_lock or bool(
                       inp.get("skip_image_lock")))

    # ---------- 主流程 ----------
    def run(self) -> int:
        st = self.st
        # ---- A1 镜像锁定预检（fail-closed）：缺镜像/digest 漂移 → 拒绝运行 ----
        if self.skip_image_lock:
            st.data["image_lock"] = {"verified": False,
                                     "skipped": "显式豁免 --skip-image-lock"}
            st.log("preflight_image_lock", "镜像锁定预检被显式跳过（--skip-image-lock）")
        else:
            try:
                assert_usable()
                st.data["image_lock"] = {"verified": True, "skipped": None}
                st.log("preflight_image_lock", "镜像锁定预检通过（config/images.lock 全部一致）")
            except RuntimeError as e:
                st.data["image_lock"] = {"verified": False,
                                         "error": str(e)[:2000]}
                st.log("preflight_image_lock", "预检失败，拒绝运行:\n" + str(e))
                st.save()
                return 2
            st.save()

        steps = [
            ("s01_identify", self.s01_identify),
            ("s02_software_metadata", self.s02_software_metadata),
            ("s03_fetch_sources", self.s03_fetch_sources),
            ("s04_dependencies", self.s04_dependencies),
            ("s05_components", self.s05_components),
            ("s06_scan", self.s06_scan),
            ("s07_normalize", self.s07_normalize),
            ("s08_compliance", self.s08_compliance),
            ("s09_report", self.s09_report),
        ]
        rc = 0
        for name, fn in steps:
            if name == "s06_scan" and self.skip_scan:
                st.skipped(name, "--skip-scan 指定，跳过扫描（后续阶段将以证据不足运行）")
                self._write_empty_scan_outputs()
                st.save()
                continue
            if st.is_done(name):
                st.log(name, f"已完成，跳过（断点续跑）")
                continue
            st.begin(name)
            st.save()
            st.log(name, f"阶段开始")
            try:
                outputs = fn()
                st.done(name, outputs=[str(o) for o in (outputs or [])])
                st.log(name, f"阶段完成")
            except PipelineError as e:
                st.failed(name, str(e))
                st.log(name, f"阶段失败: {e}")
                st.save()
                return 1  # 致命失败（如版本无法定位）终止流水线
            except Exception as e:  # 非致命：记录后继续后续阶段（以证据缺失推进）
                import traceback
                st.failed(name, f"{type(e).__name__}: {e}")
                st.log(name, "阶段异常:\n" + traceback.format_exc())
                rc = 3
            st.save()
        st.data["finished_at"] = now_iso()
        st.save()
        if not self.skip_scan and (st.data.get("unresolved_components") or st.data.get("unmatched_findings")
                                   or any(t.get("status") != "ok" for t in st.data.get("tool_runs_scan", []))):
            return 3
        return rc

    # ---------- 阶段 1：软件及版本识别 ----------
    def s01_identify(self) -> list[Path]:
        st, inp = self.st, self.st.data["inputs"]
        owner, name, version = inp["owner"], inp["repo"], inp["version"]
        res = self.gh.resolve_version(owner, name, version)
        if not res["ok"]:
            raise PipelineError(f"目标版本无法定位: {res['error']}")
        subject = Subject(kind="software", name=name, version=version,
                          purl=f"pkg:github/{owner}/{name}@{version}",
                          ecosystem="github", repo_url=inp["repo_url"],
                          commit_sha=res["commit_sha"],
                          declared_version_basis=res["basis"])
        self._write_subject(subject, "software.json")
        st.artifact("software_subject", str(st.paths.normalized / "software.json"))
        st.log("s01_identify", f"识别成功: {subject.purl} -> commit {res['commit_sha'][:12]} ({res['basis']})")
        return [st.paths.normalized / "software.json"]

    # ---------- 阶段 2：软件元数据采集 ----------
    def s02_software_metadata(self) -> list[Path]:
        st, inp = self.st, self.st.data["inputs"]
        owner, name = inp["owner"], inp["repo"]
        sw = self._read_subject("software.json")
        fields: dict[str, Any] = {}
        fields.update(self.gh.repo(owner, name))
        fields["tag_published_at"] = self.gh.tag_published_at(owner, name, sw.commit_sha)
        fields["releases_1y"] = self.gh.release_frequency(owner, name)
        fields["contributors"] = self.gh.contributors(owner, name)
        fields["security_policy"] = self.gh.has_security_policy(owner, name)
        fields["languages"] = self.gh.languages(owner, name)
        # A2：VDB 快照新鲜度显性化（本地事实 + 上游 release 对比）
        fields.update(vdb_freshness(self.st.paths.cache))
        # B4：OpenSSF Scorecard 项目级评分（独立服务，不占 GitHub 配额）
        fields.update(ScorecardClient(self.cache).project(owner, name))
        sw.metadata.update(fields)
        self._write_subject(sw, "software.json")
        vdb_cur = fields.get("vdb_is_current")
        sc = fields.get("scorecard_score")
        st.log("s02_software_metadata", f"元数据字段: {len(fields)} 个"
               f"（Unknown: {sum(1 for v in fields.values() if v.value is None)}）"
               f"；VDB 快照当前={'是' if (vdb_cur and vdb_cur.value) else '否/未知'}"
               f"；Scorecard={sc.value if sc and sc.value is not None else '无证据'}")
        return [st.paths.normalized / "software.json"]

    def _write_empty_scan_outputs(self) -> None:
        """--skip-scan 时写入空扫描产物，保证 s07-s09 以"证据不足"优雅推进，
        而不是因输入文件缺失而崩溃。"""
        norm = self.st.paths.normalized
        norm.mkdir(parents=True, exist_ok=True)
        (norm / "findings_raw.json").write_text("[]", encoding="utf-8")
        (norm / "tool_runs.json").write_text("[]", encoding="utf-8")

    # ---------- 阶段 3：目标版本源码获取 ----------
    def s03_fetch_sources(self) -> list[Path]:
        st = self.st
        inp = st.data["inputs"]
        sw = self._read_subject("software.json")
        dest = st.paths.src
        marker = dest / ".cloned_sha"
        if marker.exists() and marker.read_text().strip() == sw.commit_sha:
            st.log("s03_fetch_sources", "源码缓存命中，跳过 clone")
            sw.source_dir = str(dest)
            self._write_subject(sw, "software.json")
            return [dest]
        import shutil
        shutil.rmtree(dest, ignore_errors=True)
        r = subprocess.run(
            ["git", "clone", "--no-tags", "--quiet",
             "--branch", inp["version"], "--depth", "1",
             inp["repo_url"], str(dest)],
            capture_output=True, text=True)
        if r.returncode != 0:
            # tag 可能是附注 tag/非分支引用，改用全量 checkout
            r = subprocess.run(["git", "clone", "--quiet", inp["repo_url"], str(dest)],
                               capture_output=True, text=True)
            if r.returncode == 0:
                subprocess.run(["git", "-C", str(dest), "checkout", "--quiet",
                                sw.commit_sha], check=True, capture_output=True)
        if r.returncode != 0:
            raise PipelineError(f"源码 clone 失败: {(r.stderr or '')[-500:]}")
        # 校验 checkout 的 commit 与识别结果一致
        sha = subprocess.run(["git", "-C", str(dest), "rev-parse", "HEAD"],
                             capture_output=True, text=True).stdout.strip()
        if sha != sw.commit_sha:
            raise PipelineError(f"checkout commit {sha} 与识别结果 {sw.commit_sha} 不一致，中止")
        marker.write_text(sha)
        sw.source_dir = str(dest)
        self._write_subject(sw, "software.json")
        st.log("s03_fetch_sources", f"源码就绪: {dest} @ {sha[:12]}（只读使用）")
        return [dest]

    # ---------- 阶段 4：依赖识别（BOM 生成） ----------
    def s04_dependencies(self) -> list[Path]:
        from .adapters import AdapterContext, CdxgenAdapter, OrtAnalyzerAdapter
        from .runner import ToolExecutor
        from .manifests import detect_unsupported

        st = self.st
        sw = self._read_subject("software.json")
        src = Path(sw.source_dir or "")
        if not src.exists():
            raise PipelineError(f"源码目录不存在: {src}（阶段3应已完成）")
        if self.executor is None:
            self.executor = ToolExecutor(memory="1500m", cpus="1.5", pids=256)

        ctx = AdapterContext(run_paths=st.paths, executor=self.executor,
                             subjects={"software": sw})
        ecosystems = detect_ecosystems(src)
        unsupported = detect_unsupported(src)
        st.log("s04_dependencies", f"识别到生态: {ecosystems}"
               + (f"（不支持，记边界: {unsupported}）" if unsupported else ""))
        if not ecosystems:
            hint = "；gradle 项目不在 Demo 支持范围（build.gradle 为可执行脚本，" \
                   "静态解析约束下无法可靠定版）" if unsupported else ""
            raise PipelineError("未能识别任何受支持的包管理清单"
                                "（python/npm/maven）" + hint)

        out: list[Path] = []
        summary: dict[str, Any] = {"ecosystems": ecosystems, "tools": {}}
        identify_runs: list[dict] = []
        if "npm" in ecosystems:
            r = CdxgenAdapter(target="npm").execute(ctx)
            identify_runs.append(r.run.to_dict())
            if r.run.status != "ok":
                raise PipelineError(f"cdxgen 失败: {r.run.error}")
            summary["tools"]["cdxgen"] = r.extras
            out.append(Path(r.extras["bom_path"]))
            self._dump_subjects(r.packages, "components_npm.json")
            out.append(st.paths.normalized / "components_npm.json")
            st.log("s04_dependencies",
                   f"cdxgen: {r.extras.get('total_components')} 组件 / "
                   f"直接 {len(r.extras.get('direct_purls') or [])}")
        if "maven" in ecosystems:
            r = CdxgenAdapter(target="maven").execute(ctx)
            identify_runs.append(r.run.to_dict())
            if r.run.status != "ok":
                raise PipelineError(f"cdxgen(maven) 失败: {r.run.error}")
            summary["tools"]["cdxgen-maven"] = r.extras
            out.append(Path(r.extras["bom_path"]))
            direct_maven = list(r.extras.get("direct_purls") or [])
            # cdxgen maven 静态模式的 BOM dependencies 为空图（实测），无法据此
            # 判直接依赖 → 回退：components 全集即直接依赖（pom.xml 顶层口径）
            if not direct_maven:
                direct_maven = sorted({s.purl for s in r.packages.values()
                                       if str(s.purl).startswith("pkg:maven/")})
            st.log("s04_dependencies",
                   f"cdxgen(maven): {r.extras.get('total_components')} 组件 / "
                   f"直接 {len(direct_maven)}")

            # ---- B2：Maven 传递闭包（repo1 POM 纯元数据递归，不执行构建） ----
            from .models import Confidence as _Conf
            mv_out = MavenResolver(self.cache).resolve_roots(direct_maven)
            existing_purls = {s.purl for s in r.packages.values()}
            added = 0
            for n in mv_out.nodes:
                if n.purl in existing_purls:
                    continue
                subj = Subject(kind="component", name=n.artifact,
                               version=n.version, purl=n.purl,
                               ecosystem="maven",
                               declared_version_basis=
                               "transitive-closure(repo1-pom-metadata)",
                               dep_type="runtime")
                subj.metadata["identified_by"] = MetaValue(
                    True, "maven-resolver (repo1 POM 元数据递归，未执行构建)",
                    now_iso(), _Conf.MEDIUM.value)
                if n.licenses:
                    subj.metadata["declared_license"] = MetaValue(
                        ", ".join(n.licenses), "repo1.maven.org (POM <licenses>)",
                        now_iso(), _Conf.MEDIUM.value)
                r.packages.setdefault(subj.key, subj)
                added += 1
            # BOM 合并：解析出的传递组件以 CycloneDX 条目追加（依赖图不重写——
            # dep-scan --target-kind bom 只扫 components 列表）
            merged_path = self._merge_maven_bom(r.extras["bom_path"],
                                                [n for n in mv_out.nodes
                                                 if n.purl not in existing_purls])
            if merged_path:
                r.extras["bom_path"] = str(merged_path)
                summary["tools"]["cdxgen-maven"]["bom_path"] = str(merged_path)
                out.append(merged_path)
            mv_run = {
                "tool": "maven-resolver",
                "version": "repo1-pom-metadata",
                "status": "ok" if mv_out.nodes else ("empty" if not mv_out.errors
                                                     else "failed"),
                "error": "; ".join(mv_out.errors)[:800] or None,
                "raw_output": None,
                "findings_count": 0,
                "subject_keys": [],
                "stats": mv_out.stats,
                "conflicts": mv_out.conflicts[:20],
                "skipped": mv_out.skipped[:20],
                "relocations": mv_out.relocations[:10],
            }
            identify_runs.append(mv_run)
            summary["tools"]["maven-resolver"] = {
                "roots": len(direct_maven),
                "added_components": added,
                "resolved_total": len(mv_out.nodes),
                "conflicts": len(mv_out.conflicts),
                "skipped": len(mv_out.skipped),
                "stats": mv_out.stats,
            }
            self._dump_subjects(r.packages, "components_maven.json")
            out.append(st.paths.normalized / "components_maven.json")
            st.log("s04_dependencies",
                   f"maven-resolver: 解析 {len(mv_out.nodes)} 节点，"
                   f"新增传递组件 {added}，冲突 {len(mv_out.conflicts)}，"
                   f"跳过登记 {len(mv_out.skipped)}"
                   + (f"；错误 {len(mv_out.errors)}" if mv_out.errors else ""))
        if "python" in ecosystems:
            r = OrtAnalyzerAdapter().execute(ctx)
            identify_runs.append(r.run.to_dict())
            if r.run.status != "ok":
                raise PipelineError(f"ORT 分析器失败: {r.run.error}")
            summary["tools"]["ort-analyzer"] = r.extras
            out.append(Path(r.extras["analyzer_result_path"]))
            self._dump_subjects(r.packages, "components_python.json")
            out.append(st.paths.normalized / "components_python.json")
            st.log("s04_dependencies",
                   f"ort-analyzer: {r.extras.get('total_components')} 组件 / "
                   f"直接 {len(r.extras.get('direct_keys') or [])}")

        st.data["tool_runs"] = identify_runs
        (st.paths.normalized / "deps_summary.json").write_text(
            json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
        out.append(st.paths.normalized / "deps_summary.json")
        st.artifact("deps_summary", str(st.paths.normalized / "deps_summary.json"))
        return out

    def _merge_maven_bom(self, bom_path: str, new_nodes: list) -> Optional[Path]:
        """把 maven-resolver 的传递组件追加进 cdxgen BOM（CycloneDX 条目），
        写 normalized/bom.maven.merged.json。依赖图 dependsOn 不重写：
        dep-scan --target-kind bom 只消费 components 列表。"""
        try:
            bom = json.loads(Path(bom_path).read_text(encoding="utf-8"))
        except (ValueError, OSError):
            return None
        if not isinstance(bom, dict):
            return None
        existing = {c.get("purl") for c in (bom.get("components") or [])
                    if isinstance(c, dict)}
        added = [{"type": "library", "name": n.artifact, "version": n.version,
                  "purl": n.purl,
                  "comment": "transitive-closure(repo1-pom-metadata)"}
                 for n in new_nodes if n.purl not in existing]
        if not added:
            return None
        merged = dict(bom)
        merged["components"] = list(bom.get("components") or []) + added
        out = self.st.paths.normalized / "bom.maven.merged.json"
        out.write_text(json.dumps(merged, ensure_ascii=False, indent=2),
                       encoding="utf-8")
        return out

    # ---------- 阶段 5：组件补全与分类 ----------
    def s05_components(self) -> list[Path]:
        st = self.st
        sw = self._read_subject("software.json")
        src = Path(sw.source_dir or "")
        raw: dict[str, Subject] = {}
        for f in ("components_npm.json", "components_python.json",
                  "components_maven.json"):
            p = st.paths.normalized / f
            if p.exists():
                for key, s in self._load_subjects(p).items():
                    raw.setdefault(key, s)

        direct_purls: set[str] = set()
        summary = {}
        sp = st.paths.normalized / "deps_summary.json"
        if sp.exists():
            summary = json.loads(sp.read_text(encoding="utf-8"))
        for tinfo in (summary.get("tools") or {}).values():
            for purl in tinfo.get("direct_purls") or []:
                direct_purls.add(purl)
            for k in tinfo.get("direct_keys") or []:
                if k in raw:
                    raw[k].dep_type = "runtime"

        # 清单分类：直接依赖的 dep_type / 声明版本约束 / 锁文件定版依据
        pkg_json = read_package_json(src)
        pyproject = read_pyproject_toml(src)
        poetry_lock = read_poetry_lock(src)
        pom = read_pom_xml(src)
        decl_index: dict[str, tuple[str, str]] = {}   # 小写名 -> (类型, 约束)
        for slot, mapping in (("runtime", pkg_json["runtime"]), ("dev", pkg_json["dev"]),
                              ("optional", pkg_json["optional"]), ("peer", pkg_json["peer"])):
            for n, rng in mapping.items():
                decl_index.setdefault(n.lower(), (slot, str(rng)))
        for n, spec in pyproject["runtime"].items():
            decl_index.setdefault(n.lower(), ("runtime", str(spec)))
        for n, spec in pyproject["dev"].items():
            decl_index.setdefault(n.lower(), ("dev", str(spec)))
        for n, spec in pyproject["optional"].items():
            decl_index.setdefault(n.lower(), ("optional", str(spec)))
        for slot in ("runtime", "test", "provided", "optional"):
            for n, ver in pom.get(slot, {}).items():
                # maven artifactId 可能与其它生态同名——只在无记录时登记，避免覆盖
                decl_index.setdefault(n.lower(), (slot, str(ver) or "unknown(managed)"))

        direct_components: list[Subject] = []
        transitive_count = 0
        for s in raw.values():
            base_name = (s.purl.rsplit("/", 1)[-1].split("@")[0].lower()
                         if "/" in s.purl else s.name.lower())
            if base_name in decl_index:
                s.dep_type = s.dep_type or decl_index[base_name][0]
                s.declared_version = decl_index[base_name][1]
                direct_components.append(s)
            elif s.purl in direct_purls or s.dep_type:
                direct_components.append(s)
            else:
                transitive_count += 1
            if not versioned_purl(s.purl, s.version):
                s.declared_version_basis = "unresolved"
            elif s.name.lower() in poetry_lock:
                s.declared_version_basis = "exact-pin(poetry.lock)"
                if s.version == "unknown":
                    s.version = poetry_lock[s.name.lower()]
            elif (src / "package-lock.json").exists() and s.ecosystem == "npm":
                s.declared_version_basis = "exact-pin(package-lock.json)"

        # registry 元数据补全（仅直接依赖，控制 API 用量；失败降级 Unknown）
        reg_meta = self._enrich_registry(direct_components)
        st.log("s05_components",
               f"组件补全: 直接 {len(direct_components)} / 传递 {transitive_count}；"
               f"registry 元数据成功 {reg_meta['ok']} 失败 {reg_meta['failed']}")

        # 深度扫描抽样（默认最多 5 个；Demo 未接入深度扫描工具，仅标注边界）
        sampled = [s.key for s in direct_components[:5]]

        self._dump_subjects(raw, "components.json")
        (st.paths.normalized / "component_summary.json").write_text(json.dumps({
            "direct": [s.key for s in direct_components],
            "direct_count": len(direct_components),
            "transitive_count": transitive_count,
            "total": len(raw),
            "registry_enriched": reg_meta,
            "sampled_for_deep_scan": sampled,
            "deep_scan_note": "Demo 未接入组件级深度扫描工具，抽样仅标注边界；未扫描不判 PASS",
        }, ensure_ascii=False, indent=2), encoding="utf-8")
        st.artifact("components", str(st.paths.normalized / "components.json"))
        st.artifact("component_summary", str(st.paths.normalized / "component_summary.json"))
        return [st.paths.normalized / "components.json",
                st.paths.normalized / "component_summary.json"]

    def _enrich_registry(self, comps: list[Subject]) -> dict:
        from .gh import MavenCentralClient, NpmClient, PyPIClient
        ok = failed = 0
        for s in comps:
            try:
                if s.ecosystem == "npm":
                    meta = NpmClient(self.cache).version_meta(s.name, s.version)
                    # B6：npm 近一周下载量（同一次补全内完成）
                    meta.update(npm_downloads_meta(s.name, self.cache))
                elif s.ecosystem == "pypi":
                    meta = PyPIClient(self.cache).version_meta(s.name, s.version)
                elif s.ecosystem == "maven" and s.purl.startswith("pkg:maven/"):
                    # pkg:maven/<group>/<artifact>@<version>
                    body = s.purl[len("pkg:maven/"):]
                    g, _, rest = body.partition("/")
                    a = rest.split("@", 1)[0]
                    meta = MavenCentralClient(self.cache).version_meta(g, a, s.version)
                else:
                    continue
            except Exception as e:  # 网络等异常 → Unknown 降级，不中断
                s.metadata["registry_enrich_error"] = MetaValue(
                    None, "registry", now_iso(), "unknown", missing_reason=str(e)[:120])
                failed += 1
                continue
            s.metadata.update(meta)
            ok += 1
        return {"ok": ok, "failed": failed}

    # ---------- 阶段 6：多维度扫描 ----------
    def s06_scan(self) -> list[Path]:
        from .adapters import (AdapterContext, ClocAdapter, DepscanAdapter,
                               GitleaksAdapter, OsvAdapter)
        from .runner import ToolExecutor

        st = self.st
        sw = self._read_subject("software.json")
        norm = st.paths.normalized
        if self.executor is None:
            self.executor = ToolExecutor(memory="1500m", cpus="1.5", pids=256)

        # 全量组件 -> 扫描对象映射表（purl -> subject.key）
        raw = self._load_subjects(norm / "components.json") \
            if (norm / "components.json").exists() else {}
        purl2key = {s.purl: s.key for s in raw.values() if versioned_purl(s.purl, s.version)}
        st.data["unresolved_components"] = sum(not versioned_purl(s.purl, s.version) for s in raw.values())
        st.data["versioned_components"] = len(purl2key)
        ctx = AdapterContext(run_paths=st.paths, executor=self.executor,
                             subjects={"software": sw},
                             extras={"purl2key": purl2key, "ort_id2key": purl2key})

        scan_runs: list[dict] = []
        findings: list[Finding] = []
        summary = json.loads((norm / "deps_summary.json").read_text(encoding="utf-8")) \
            if (norm / "deps_summary.json").exists() else {}

        # 6.1 python 生态：ORT analyzer-result -> CycloneDX BOM
        py_bom = self._ort_cyclonedx_bom(summary, ctx)

        # 6.2 dep-scan：对每个生态 BOM 各跑一次
        bom_files = [t["bom_path"] for t in (summary.get("tools") or {}).values()
                     if t.get("bom_path")]
        if py_bom:
            bom_files.append(str(py_bom))
        for bom in bom_files:
            r = DepscanAdapter(bom_path=bom).execute(ctx)
            scan_runs.append(r.run.to_dict())
            findings += r.findings
            st.log("s06_scan", f"dep-scan({Path(bom).parent.name}): "
                   f"status={r.run.status} findings={len(r.findings)} err={r.run.error}")

        # 6.3 gitleaks（敏感信息）
        r = GitleaksAdapter().execute(ctx)
        scan_runs.append(r.run.to_dict())
        findings += r.findings
        st.log("s06_scan", f"gitleaks: status={r.run.status} findings={len(r.findings)}")

        # 6.4 cloc（代码画像；同时写回 software.code_profile 元数据）
        r = ClocAdapter().execute(ctx)
        scan_runs.append(r.run.to_dict())
        findings += r.findings
        self._write_subject(sw, "software.json")
        st.log("s06_scan", f"cloc: status={r.run.status}")

        # 6.5 OSV API 直连（B1：全生态第二漏洞来源，替代 ORT advise——
        # 统一查询路径彻底消灭 ORT advise schema 漂移，见 TEST_REPORT 缺陷 #20）。
        # 与 dep-scan（VDB 本地快照）构成双源，s07 按编号/别名并查集合并。
        all_purls = sorted(purl2key)
        r = OsvAdapter(all_purls).execute(ctx)
        scan_runs.append(r.run.to_dict())
        findings += r.findings
        st.log("s06_scan",
               f"osv: status={r.run.status} 查询={len(all_purls)} purl / "
               f"命中组件={r.extras.get('components_with_hits')} "
               f"findings={len(r.findings)} err={r.run.error}")

        eligible = set(purl2key.values())
        kept = [f for f in findings if f.finding_type != "vulnerability" or f.subject_key in eligible]
        st.data["unmatched_findings"] = len(findings) - len(kept)
        findings = kept
        st.data["tool_runs_scan"] = scan_runs
        (norm / "findings_raw.json").write_text(
            json.dumps([f.to_dict() for f in findings], ensure_ascii=False, indent=2),
            encoding="utf-8")
        (norm / "tool_runs.json").write_text(
            json.dumps(scan_runs, ensure_ascii=False, indent=2), encoding="utf-8")
        st.artifact("findings_raw", str(norm / "findings_raw.json"))
        st.log("s06_scan", f"扫描完成: 共 {len(findings)} 条原始发现")
        return [norm / "findings_raw.json", norm / "tool_runs.json"]

    def _ort_cyclonedx_bom(self, summary: dict, ctx: Any) -> Optional[Path]:
        """python 生态：ORT analyzer-result -> CycloneDX BOM（report 插件）。"""
        for tinfo in (summary.get("tools") or {}).values():
            arp = tinfo.get("analyzer_result_path")
            if not arp:
                continue
            out_dir = ctx.run_paths.tool_raw_dir("ort-report", "software")
            # ORT 102 默认拒绝覆盖已存在输出（缺陷 #19 同因）：跑前清理
            stale_bom = out_dir / "bom.cyclonedx.json"
            if stale_bom.exists():
                stale_bom.unlink()
            run = ctx.executor.docker_run(
                image_ref("ort"),   # A1: name@digest，禁止浮动标签
                ["report", "-i", "/in/analyzer-result.json", "-o", "/out",
                 "-f", "CycloneDX"],
                ro_mounts={arp: "/in/analyzer-result.json"},
                rw_mounts={str(out_dir): "/out"},
                env={"HOME": "/tmp", "JAVA_TOOL_OPTIONS": "-Xmx1100m"},
                memory="1500m", memory_swap="1800m", timeout=900, user="root")
            bom = out_dir / "bom.cyclonedx.json"
            if run.status == "ok" and bom.exists():
                return bom
        return None

    # ---------- 阶段 7：归一化去重 ----------
    def s07_normalize(self) -> list[Path]:
        st = self.st
        sw = self._read_subject("software.json")
        norm = st.paths.normalized
        frp = norm / "findings_raw.json"
        findings = [Finding(**{**d, "aliases": d.get("aliases") or [],
                               "extra": d.get("extra") or {}})
                    for d in (json.loads(frp.read_text(encoding="utf-8"))
                              if frp.exists() else [])]

        merged: dict[str, Finding] = {}
        dup_removed = 0

        def _merge_into(keep: Finding, f: Finding) -> None:
            nonlocal dup_removed
            dup_removed += 1
            for a in f.aliases:
                if a.lower() not in {x.lower() for x in keep.aliases}:
                    keep.aliases.append(a)
            tools = keep.extra.setdefault("tools", [keep.tool])
            if f.tool not in tools:
                tools.append(f.tool)
            if f.severity != keep.severity:
                keep.extra["severity_variance"] = [keep.severity, f.severity]
            if SEVERITY_ORDER.get(f.severity, 0) > SEVERITY_ORDER.get(keep.severity, 0):
                keep.severity = f.severity
            keep.extra["cross_tool_confirmed"] = True

        def _ids(f: Finding) -> set[str]:
            return {f.identifier.lower()} | {a.lower() for a in f.aliases}

        # 漏洞类去重（缺陷 #20 语义修复）：同主体 + id/别名交集 → 同一漏洞，
        # 并查集分组合并。旧实现按 dedup_key（id 集合完全相等）合并——
        # dep-scan 输出 CVE+GHSA 别名集，ORT/OSV 输出 GHSA/PYSEC 集，
        # 两工具集合永不相等 → 跨工具去重从未生效。
        groups: dict[str, list[int]] = {}
        for i, f in enumerate(findings):
            if f.finding_type == FindingType.VULNERABILITY.value:
                groups.setdefault(f.subject_key, []).append(i)
        parent = list(range(len(findings)))

        def find(x: int) -> int:
            while parent[x] != x:
                parent[x] = parent[parent[x]]
                x = parent[x]
            return x

        for idxs in groups.values():
            for a in range(len(idxs)):
                for b in range(a + 1, len(idxs)):
                    fa, fb = findings[idxs[a]], findings[idxs[b]]
                    if _ids(fa) & _ids(fb):
                        ra, rb = find(idxs[a]), find(idxs[b])
                        if ra != rb:
                            parent[max(ra, rb)] = min(ra, rb)
        clusters: dict[int, list[int]] = {}
        for idxs in groups.values():
            for i in idxs:
                clusters.setdefault(find(i), []).append(i)
        for idxs in clusters.values():
            keep = findings[idxs[0]]          # 簇内最早出现者为主记录
            for i in idxs[1:]:
                _merge_into(keep, findings[i])
            merged[f"{keep.subject_key}|{sorted(_ids(keep))}"] = keep

        # 非漏洞类：保持 dedup_key 精确键去重
        for f in findings:
            if f.finding_type == FindingType.VULNERABILITY.value:
                continue
            k = f.dedup_key()
            if k not in merged:
                merged[k] = f
            else:
                _merge_into(merged[k], f)

        deduped = list(merged.values())
        feats_by_subject = self._build_features(deduped, sw)
        (norm / "findings.json").write_text(
            json.dumps({"dedup_removed": dup_removed,
                        "findings": [f.to_dict() for f in deduped]},
                       ensure_ascii=False, indent=2), encoding="utf-8")
        (norm / "features.json").write_text(
            json.dumps({k: v.d for k, v in feats_by_subject.items()},
                       ensure_ascii=False, indent=2), encoding="utf-8")
        st.artifact("findings", str(norm / "findings.json"))
        st.artifact("features", str(norm / "features.json"))
        st.log("s07_normalize",
               f"去重: {len(findings)} -> {len(deduped)}（合并 {dup_removed} 条跨工具重复）")
        return [norm / "findings.json", norm / "features.json"]

    def _build_features(self, findings: list[Finding], sw: Subject) -> dict[str, Features]:
        st = self.st
        norm = st.paths.normalized
        out: dict[str, Features] = {}
        sw_key = sw.key

        def feats(key: str, kind: str) -> Features:
            f = out.get(key)
            if f is None:
                f = out[key] = Features(key)
                f.set("subject.kind", kind)
            return f

        f_sw = feats(sw_key, "software")
        for f in findings:
            ft = feats(f.subject_key, "software" if f.subject_key == sw_key else "component")
            if f.finding_type == "vulnerability":
                if f.severity in ("critical", "high"):
                    slot = f"vuln.{f.severity}"
                    ft.set(slot, (ft.get(slot) or 0) + 1)
                if f.extra.get("kev"):
                    ft.set("vuln.kev", (ft.get("vuln.kev") or 0) + 1)
            elif f.finding_type == "secret":
                ft.set("secrets.confirmed", (ft.get("secrets.confirmed") or 0) + 1)

        # ---- 软件级漏洞/泄密聚合 ----
        # 软件级规则语义是"使用该软件会引入多少漏洞/泄密"，必须聚合全依赖树；
        # 但只有扫描确实执行成功（tool_runs status=ok）才允许以 0 落特征
        # （扫描 0 命中是证据），扫描失败/跳过则保持未设置 → 规则门禁 UNKNOWN
        # （未扫描不判 PASS，二跑 dep-scan 失败即如此降级为"证据不足"）。
        runs_scan = self.st.data.get("tool_runs_scan") or []
        # 注意：runner 执行后 ToolRun.tool 会被覆盖为 docker 镜像名
        # （如 docker:ghcr.io/owasp-dep-scan/depscan:latest），用子串匹配
        dep_runs = [t for t in runs_scan if "depscan" in str(t.get("tool")).lower()]
        dep_ok = (bool(dep_runs) and all(t.get("status") == "ok" for t in dep_runs)
                  and self.st.data.get("versioned_components", 0) > 0
                  and not self.st.data.get("unresolved_components")
                  and not self.st.data.get("unmatched_findings"))
        gitleaks_ok = any("gitleaks" in str(t.get("tool") or "").lower()
                          and t.get("status") == "ok" for t in runs_scan)
        # Count direct and component findings once. Preserve positive evidence
        # from other sources even if the primary scanner failed.
        for slot in ("vuln.critical", "vuln.high", "vuln.kev"):
            total = sum(ft.get(slot) or 0 for ft in out.values())
            if total or (dep_ok and slot != "vuln.kev"):
                f_sw.set(slot, total)
        if gitleaks_ok:
            # gitleaks ok 且该软件无泄密发现 → 已扫描未发现 = 0（规则 PASS 依据）
            if not f_sw.get("secrets.confirmed"):
                f_sw.set("secrets.confirmed", 0)

        # ---- 软件级特征 ----
        md = sw.metadata
        mvals = list(md.values())
        known = [v for v in mvals if v.value is not None]
        f_sw.set("subject.metadata_coverage",
                 round(100 * len(known) / len(mvals), 1) if mvals else 0.0)

        archived = (md.get("archived") or MetaValue()).value
        pushed = (md.get("pushed_at") or MetaValue()).value
        active = None
        if isinstance(archived, bool) and isinstance(pushed, str) and pushed:
            try:
                dt = datetime.fromisoformat(pushed.replace("Z", "+00:00"))
                active = (not archived) and \
                    (datetime.now(timezone.utc) - dt) <= timedelta(days=730)
            except ValueError:
                active = None
        f_sw.set("maintenance.active", active)
        r1y = (md.get("releases_1y") or MetaValue()).value
        f_sw.set("maintenance.releases_1y", r1y if isinstance(r1y, (int, float)) else None)
        pol = (md.get("security_policy") or MetaValue()).value
        f_sw.set("process.security_policy", pol if isinstance(pol, bool) else None)

        src = Path(sw.source_dir or "")
        lic_files = []
        if src.exists():
            lic_files = [p.name for p in src.glob("LICENSE*")] + \
                        [p.name for p in src.glob("COPYING*")]
        f_sw.set("license.files_present", len(lic_files))

        # ---- 组件级特征 ----
        comp_path = norm / "components.json"
        comp_sum_path = norm / "component_summary.json"
        if comp_path.exists():
            comps = self._load_subjects(comp_path)
            declared_licenses: dict[str, str] = {}
            for s in comps.values():
                dv = s.metadata.get("declared_license")
                if dv is not None and dv.value:
                    declared_licenses[s.key] = str(dv.value)
                    ft = feats(s.key, "component")
                    ft.set("license.declared_present", True)
                    ft.set("license.detected", str(dv.value))

            sw_lic = (md.get("license") or MetaValue()).value
            manifest_lic = self._manifest_license(src)
            if sw_lic:
                f_sw.set("license.declared_present", True)
                f_sw.set("license.declared", str(sw_lic))
            f_sw.set("license.consistent",
                     self._lic_consistent(str(sw_lic), manifest_lic)
                     if sw_lic and manifest_lic else None)

            cs = json.loads(comp_sum_path.read_text(encoding="utf-8")) \
                if comp_sum_path.exists() else {}
            direct_keys = set(cs.get("direct") or [])
            f_sw.set("supply.direct_count", cs.get("direct_count"))
            f_sw.set("supply.transitive_count", cs.get("transitive_count"))
            if direct_keys:
                unresolved = sum(1 for k in direct_keys
                                 if k in comps and comps[k].version == "unknown")
                pinned = sum(1 for k in direct_keys if k in comps and
                             str(comps[k].declared_version_basis or "").startswith("exact-pin"))
                f_sw.set("supply.unresolved_components", unresolved)
                f_sw.set("supply.pinned_ratio", round(pinned / len(direct_keys), 3))
                f_sw.set("supply.sbom_coverage",
                         round(1 - unresolved / len(direct_keys), 3))
            else:
                f_sw.set("supply.unresolved_components", None)
                f_sw.set("supply.pinned_ratio", None)
                f_sw.set("supply.sbom_coverage", None)
            f_sw.set("supply.source_traceable",
                     bool(sw.commit_sha) and bool(sw.source_dir) and src.exists())
            f_sw.set("code_profile.complete",
                     (md.get("code_profile") or MetaValue()).value is not None)

            # 许可证场景冲突（直接依赖 vs 软件许可证 × 配置场景）
            scenario = self._license_scenario()
            if sw_lic and scenario.get("distribute"):
                conflicts = sum(
                    1 for k, lic in declared_licenses.items()
                    if self._license_class(lic) == "conflict")
                f_sw.set("license.conflicts", conflicts)
            else:
                # 场景未声明分发 → 条件性风险，交由规则判 UNKNOWN + 复核说明
                f_sw.set("license.conflicts", None)
            f_sw.set("copyright.present", None)  # 无版权检测工具 → 证据不足
        return out

    def _manifest_license(self, src: Path) -> Optional[str]:
        """清单内声明的许可证（package.json / pyproject.toml），作为与 GitHub
        声明相互印证的第二来源。"""
        try:
            lic = json.loads((src / "package.json").read_text(encoding="utf-8")).get("license")
            if isinstance(lic, str) and lic.strip():
                return lic
        except (ValueError, OSError):
            pass
        pp = src / "pyproject.toml"
        if pp.exists():
            try:
                import tomllib
            except ImportError:
                try:
                    import tomli as tomllib  # type: ignore
                except ImportError:
                    return None
            try:
                data = tomllib.loads(pp.read_text(encoding="utf-8"))
            except Exception:
                return None
            lic = ((data.get("tool") or {}).get("poetry") or {}).get("license") \
                or (data.get("project") or {}).get("license")
            if isinstance(lic, str) and lic.strip():
                return lic
            if isinstance(lic, dict) and isinstance(lic.get("text"), str):
                return lic["text"]
        return None

    @staticmethod
    def _lic_consistent(a: str, b: str) -> bool:
        au, bu = a.strip().upper(), b.strip().upper()
        return au == bu or au in bu or bu in au

    def _license_scenario(self) -> dict:
        return ((self._rules_cfg().get("policy") or {}).get("license_scenario") or {})

    def _license_class(self, lic: str) -> str:
        """ok / conditional / conflict —— 基于词边界匹配，避免 LGPL 误吞 GPL。"""
        matrix = self._rules_cfg().get("license_matrix") or {}
        u = lic.upper()
        for group, result in (("strong_copyleft", "conflict"),
                              ("weak_copyleft", "conditional"),
                              ("permissive", "ok")):
            for token in matrix.get(group, []):
                if re.search(r"(?<![A-Za-z])" + re.escape(str(token).upper()), u):
                    return result
        return "conditional"  # 无法归类 → 条件性风险

    def _rules_cfg(self) -> dict:
        path = Path(self.rules_path or DEFAULT_RULES_PATH)
        return yaml.safe_load(path.read_text(encoding="utf-8"))

    # ---------- 阶段 8：合规判定 ----------
    def s08_compliance(self) -> list[Path]:
        st = self.st
        norm = st.paths.normalized
        cfg = self._rules_cfg()
        raw_feats = json.loads((norm / "features.json").read_text(encoding="utf-8"))
        feats_by_subject: dict[str, Features] = {}
        for k, d in raw_feats.items():
            f = Features(k)
            f.d = d
            feats_by_subject[k] = f
        sw_key = self._read_subject("software.json").key

        # 保证每个直接组件都被评估：特征为空的组件 → 相关规则 UNKNOWN（证据不足），
        # 而不是被静默跳过（"未扫描不判 PASS"原则）
        comp_sum_path = norm / "component_summary.json"
        if comp_sum_path.exists():
            cs = json.loads(comp_sum_path.read_text(encoding="utf-8"))
            for k in cs.get("direct") or []:
                if k not in feats_by_subject:
                    f_empty = Features(k)
                    f_empty.set("subject.kind", "component")
                    feats_by_subject[k] = f_empty

        # 组件级只评估少数适用规则（组件特征采集范围有限，其余规则强行评估会
        # 全部 UNKNOWN 淹没报告；软件级评估全部规则）
        comp_rule_ids = {"T-VULN-CRITICAL", "T-VULN-HIGH", "T-VULN-KEV", "L-DECL-EXISTS"}
        assessments: dict[str, Any] = {}
        for key, feats in feats_by_subject.items():
            sub_cfg = dict(cfg)
            if key != sw_key:
                sub_cfg["rules"] = [r for r in cfg["rules"] if r["id"] in comp_rule_ids]
            assessments[key] = evaluate_rules({key: feats}, key, sub_cfg)[key]

        scored = {k: score_subject(a, cfg.get("dimension_weights"))
                  for k, a in assessments.items()}
        rec = recommend(feats_by_subject[sw_key], scored[sw_key], cfg["policy"])
        (norm / "compliance.json").write_text(json.dumps({
            "assessments": {k: {"results": [r.to_dict() for r in a.results]}
                            for k, a in assessments.items()},
            "scores": scored,
            "recommendation": rec,
        }, ensure_ascii=False, indent=2), encoding="utf-8")
        st.artifact("compliance", str(norm / "compliance.json"))
        st.log("s08_compliance",
               f"判定完成: 推荐={rec['recommendation']}, "
               f"综合分={scored[sw_key].get('overall_score')}")
        return [norm / "compliance.json"]

    # ---------- 阶段 9：报告 ----------
    def s09_report(self) -> list[Path]:
        st = self.st
        sw = self._read_subject("software.json")
        sw_key = sw.key
        norm = st.paths.normalized
        findings_doc = json.loads((norm / "findings.json").read_text(encoding="utf-8"))
        comp_doc = json.loads((norm / "component_summary.json").read_text(encoding="utf-8"))
        compliance = json.loads((norm / "compliance.json").read_text(encoding="utf-8"))
        tool_runs = (st.data.get("tool_runs") or []) + (st.data.get("tool_runs_scan") or [])

        def sev_rank(s: str) -> int:
            return SEVERITY_ORDER.get(s, 0)

        all_f = findings_doc["findings"]
        top = sorted((f for f in all_f if f["severity"] in ("critical", "high", "medium")),
                     key=lambda f: (-sev_rank(f["severity"]), f["subject_key"]))[:50]

        # 组件风险分级（按合并后漏洞最高严重度）
        vuln_by_subject: dict[str, str] = {}
        for f in all_f:
            if f["finding_type"] == "vulnerability":
                cur = vuln_by_subject.get(f["subject_key"])
                if cur is None or sev_rank(f["severity"]) > sev_rank(cur):
                    vuln_by_subject[f["subject_key"]] = f["severity"]
        comps = self._load_subjects(norm / "components.json")
        comp_rows = []
        for key in comp_doc["direct"]:
            s = comps.get(key)
            if s:
                comp_rows.append({**s.to_dict(),
                                  "risk": {"level": vuln_by_subject.get(key, "none")}})

        sw_assess = compliance["assessments"].get(sw_key, {"results": []})
        unknown_rules = [r["rule_id"] for r in sw_assess["results"]
                         if r["status"] == "UNKNOWN"]
        fail_rules = [r for r in sw_assess["results"] if r["status"] == "FAIL"]
        failed_tools = [t for t in tool_runs
                        if t.get("status") in ("failed", "timeout", "empty")]

        priorities = []
        for i, f_ in enumerate([f for f in top if f["severity"] in ("critical", "high")][:10], 1):
            name = f_["subject_key"].rsplit("/", 1)[-1].split("@")[0]
            fix = (f_.get("extra") or {}).get("fix_version")
            priorities.append({
                "priority": i, "severity": f_["severity"],
                "title": f"[{name}] {f_['title']}"[:150],
                "action": (f"核查 {f_['identifier']} 对实际使用方式的影响；"
                           + (f"升级至 {fix}" if fix else "关注上游修复进展")),
                "trace": f_["evidence_path"]})
        for r in fail_rules:
            priorities.append({
                "priority": len(priorities) + 1,
                "severity": r.get("severity", "unknown"),
                "title": f"规则未通过 {r['rule_id']}: {r['rationale'][:100]}",
                "action": "按规则处置并人工复核",
                "trace": "normalized/compliance.json"})
        for t in failed_tools:
            priorities.append({
                "priority": len(priorities) + 1, "severity": "unknown",
                "title": f"工具执行异常: {t['tool']} ({t['status']})",
                "action": "相关维度按证据不足处理；修复后可断点续跑",
                "trace": str(t.get("error") or "")[:120]})

        # 生态口径（s04 summary）：maven 传递闭包已由 B2 解析器补全时，
        # "传递依赖仅登记"的旧限制表述需相应收窄
        deps_summary = {}
        dsp = norm / "deps_summary.json"
        if dsp.exists():
            try:
                deps_summary = json.loads(dsp.read_text(encoding="utf-8"))
            except ValueError:
                deps_summary = {}
        maven_resolved = bool((deps_summary.get("tools") or {}).get("maven-resolver"))
        transitive_note = (
            f"传递依赖 {comp_doc.get('transitive_count')} 个：maven 生态经 repo1 POM "
            f"元数据递归补全闭包与声明 license（未执行构建，nearest-wins）；"
            f"registry 发布时间等元数据仍仅直接依赖补全"
            if maven_resolved else
            f"传递依赖 {comp_doc.get('transitive_count')} 个仅登记并参与漏洞扫描，"
            f"不做 registry 元数据补全")
        limitations = [
            "组件级深度扫描未执行（仅抽样标注，最多 5 个直接依赖）",
            "SAST / 配置核查类规则（T-SAST-*、T-MISCONFIG）未接入对应工具 → UNKNOWN 而非 PASS",
            "版权声明检测（L-COPYRIGHT-PRESENT）无工具覆盖 → UNKNOWN",
            "gitleaks 仅扫描当前源码树，不含 git 历史",
            transitive_note,
            f"可按版本查询的组件 {st.data.get('versioned_components', 0)} 个，未解析版本 {st.data.get('unresolved_components', 0)} 个，排除无法绑定组件版本的发现 {st.data.get('unmatched_findings', 0)} 条。",
            "漏洞来源以各工具实际状态为准：dep-scan VDB（本地快照，新鲜度见证据质量段）"
            "+ OSV API（在线查询，仅发送包名+版本元数据）",
        ] + [f"工具异常: {t['tool']} ({t['status']})" for t in failed_tools]
        uncovered = [f"{rid}: 证据不足（相关工具未产出/失败）" for rid in unknown_rules]

        payload = {
            "software": sw.to_dict(),
            "components": comp_rows,
            "tool_runs": tool_runs,
            "top_findings": top,
            "priorities": priorities,
            "assessment": compliance["scores"].get(sw_key, {}),
            "recommendation": compliance["recommendation"],
            "limitations": limitations,
            "uncovered": uncovered,
            # A2：证据质量段（VDB 快照新鲜度 / Scorecard 等影响结论可信度的元事实）
            "evidence_quality": evidence_quality_view(sw.metadata),
            "run_info": {
                "policy_name": str((self._rules_cfg().get("policy") or {}).get("name")),
                "generated_at": now_iso(),
                "run_id": st.data["run_id"],
            },
            "scan_scope": {"versioned": st.data.get("versioned_components"),
                           "unresolved": st.data.get("unresolved_components"),
                           "excluded_findings": st.data.get("unmatched_findings")},
            "dedup": {"retained": len(all_f), "raw": len(all_f) + findings_doc.get("dedup_removed", 0),
                      "merged": findings_doc.get("dedup_removed", 0)},
        }
        json_path = write_json(payload, st.paths.report / "report.json")
        html_path = write_html(payload, st.paths.report / "report.html")
        st.artifact("report_json", str(json_path))
        st.artifact("report_html", str(html_path))
        st.log("s09_report", f"报告生成: {json_path} / {html_path}")
        return [json_path, html_path]

    # ---------- helpers ----------
    def _write_subject(self, subject: Subject, fname: str) -> None:
        p = self.st.paths.normalized / fname
        p.write_text(json.dumps(subject.to_dict(), ensure_ascii=False, indent=2),
                     encoding="utf-8")

    def _read_subject(self, fname: str) -> Subject:
        data = json.loads((self.st.paths.normalized / fname).read_text(encoding="utf-8"))
        md = data.pop("metadata", {})
        subj = Subject(**data)
        subj.metadata = {k: MetaValue(**v) for k, v in md.items()}
        return subj

    def _dump_subjects(self, subjects: dict[str, Subject], fname: str) -> None:
        p = self.st.paths.normalized / fname
        p.write_text(json.dumps({k: s.to_dict() for k, s in subjects.items()},
                                ensure_ascii=False), encoding="utf-8")

    def _load_subjects(self, path: Path) -> dict[str, Subject]:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        out = {}
        for _stored_key, d in data.items():
            md = d.pop("metadata", {})
            s = Subject(**d)
            s.metadata = {k: MetaValue(**v) for k, v in md.items()}
            # key 按字段重算（#11 规则），不信任磁盘上的存储键——
            # 修复前代码生成的产物（如 pkg:npm/x@1.0@1.0 双版本后缀）
            # 在读取时自动归一化（缺陷 #18）
            out.setdefault(s.key, s)
        return out


class PipelineError(Exception):
    """致命错误：中断流水线（如目标版本无法定位）。"""
