# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 chichao_12
"""Maven 传递依赖解析器（B2）：纯元数据递归，绝不执行构建。

背景：cdxgen 在"遮蔽 mvn/gradle"的执行安全约束下只能静态解析 pom.xml，
产物为**直接依赖**全集（实测 gson 8 组件）。传递闭包缺失导致组件清单
严重不完整。本模块以 repo1.maven.org 的 POM 元数据补齐传递闭包：

- 只做 HTTP GET/HEAD POM 文本（与浏览器下载无异的只读元数据访问），
  不运行 mvn/gradle/任何目标构建脚本（硬规则）；
- parent 链递归（Maven 继承语义）；properties 多层插值（含
  ${project.version}/${project.groupId}/${pom.*}/${parent.*} 别名）；
- dependencyManagement 有效集合并：祖先链（外层先）→ BOM import
  （scope=import type=pom，按声明顺序）→ 自身最后（自身赢）；
- BFS 遍历天然实现 nearest-wins：同 (g,a) 不同版本先到先得，后者记 conflict；
- exclusions 沿路径累积生效；<relocation> 跟随迁移坐标；
- 不支持（如实登记 skipped，不冒算）：profile 激活依赖（我们只读
  <project> 顶层 <dependencies>，profiles 不解析——probe39 教训：
  朴素正则会把 profiles 里的依赖也抓进来）、system scope、
  optional=true 的传递依赖（Maven 语义即不传递）、test/provided scope
  的传递遍历（test 类库不进入运行时组件清单）；
- 失控防护：max_nodes(500)/max_depth(20)，超限记 skipped 并停止该分支。

边界：解析出的传递组件缺"项目内声明信息"（无清单条目），dep_type=runtime
由 orchestrator 标注 basis=transitive-closure(repo1-pom-metadata)。
版本冲突以 BFS 最近者为准并保留完整 conflict 记录供报告披露。
"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from collections import deque
from dataclasses import dataclass, field
from typing import Optional

from .gh import HttpCache, MavenCentralClient, parse_pom_licenses
from .models import now_iso

PROP_RE = re.compile(r"\$\{([^}]+)\}")
MAX_INTERP_ITER = 10
MAX_RELOCATIONS = 4

_TRANSITIVE_SKIP_SCOPES = {"test", "provided"}   # 运行时组件清单不收录
_UNSUPPORTED_SCOPES = {"system"}                  # 不支持，如实登记


def interpolate(value: Optional[str], props: dict[str, str]) -> Optional[str]:
    """${...} 多层插值；无法解析的占位符原样保留（调用方据此判 unresolved）。"""
    if not isinstance(value, str):
        return value
    for _ in range(MAX_INTERP_ITER):
        m = PROP_RE.search(value)
        if not m:
            break
        repl = props.get(m.group(1))
        if repl is None:
            break  # 未定义属性：保留原样（traversal 时判定 unresolved）
        value = value[:m.start()] + repl + value[m.end():]
    return value


def _strip_ns(root: ET.Element) -> ET.Element:
    for el in root.iter():
        if isinstance(el.tag, str) and "}" in el.tag:
            el.tag = el.tag.rsplit("}", 1)[-1]
    return root


def _txt(el: Optional[ET.Element]) -> Optional[str]:
    if el is None or el.text is None:
        return None
    t = el.text.strip()
    return t or None


@dataclass
class DepEntry:
    group: Optional[str]
    artifact: Optional[str]
    version: Optional[str] = None
    scope: Optional[str] = None
    dep_type: str = "jar"
    optional: bool = False
    exclusions: list[tuple[str, str]] = field(default_factory=list)

    @property
    def complete(self) -> bool:
        return bool(self.group and self.artifact and self.version)


def _parse_dep_el(el: ET.Element) -> DepEntry:
    exs = []
    exs_el = el.find("exclusions")
    if exs_el is not None:
        for ex in exs_el.findall("exclusion"):
            exs.append((_txt(ex.find("groupId")) or "*",
                        _txt(ex.find("artifactId")) or "*"))
    return DepEntry(
        group=_txt(el.find("groupId")),
        artifact=_txt(el.find("artifactId")),
        version=_txt(el.find("version")),
        scope=_txt(el.find("scope")),
        dep_type=_txt(el.find("type")) or "jar",
        optional=(_txt(el.find("optional")) or "").lower() == "true",
        exclusions=exs,
    )


@dataclass
class RawPom:
    group: Optional[str]
    artifact: Optional[str]
    version: Optional[str]
    packaging: str
    parent: Optional[tuple[str, str, str]]
    props: dict[str, str]
    deps: list[DepEntry]          # 顶层 <dependencies>（未插值）
    dep_mgmt: list[DepEntry]      # 顶层 <dependencyManagement><dependencies>（未插值）
    licenses: Optional[list[str]]
    relocation: Optional[dict]


def parse_pom(text: str) -> Optional[RawPom]:
    """POM 文本 -> RawPom（只取 <project> 顶层节点，profiles 不解析）。"""
    try:
        root = _strip_ns(ET.fromstring(text.encode("utf-8")))
    except ET.ParseError:
        return None
    if root.tag != "project":
        return None

    parent_t = root.find("parent")
    parent = None
    if parent_t is not None:
        pg, pa, pv = (_txt(parent_t.find("groupId")),
                      _txt(parent_t.find("artifactId")),
                      _txt(parent_t.find("version")))
        if pg and pa and pv:
            parent = (pg, pa, pv)

    props: dict[str, str] = {}
    props_el = root.find("properties")
    if props_el is not None:
        for c in props_el:
            if isinstance(c.tag, str) and c.text and c.text.strip():
                props[c.tag] = c.text.strip()

    deps_el = root.find("dependencies")
    deps = [_parse_dep_el(d) for d in deps_el.findall("dependency")] \
        if deps_el is not None else []
    mgmt = []
    mgmt_el = root.find("dependencyManagement")
    if mgmt_el is not None:
        mgmt_deps = mgmt_el.find("dependencies")
        if mgmt_deps is not None:
            mgmt = [_parse_dep_el(d) for d in mgmt_deps.findall("dependency")]

    reloc = None
    dm = root.find("distributionManagement")
    if dm is not None:
        r = dm.find("relocation")
        if r is not None:
            reloc = {"group": _txt(r.find("groupId")),
                     "artifact": _txt(r.find("artifactId")),
                     "version": _txt(r.find("version")),
                     "message": _txt(r.find("message"))}

    return RawPom(
        group=_txt(root.find("groupId")) or (parent[0] if parent else None),
        artifact=_txt(root.find("artifactId")),
        version=_txt(root.find("version")) or (parent[2] if parent else None),
        packaging=_txt(root.find("packaging")) or "jar",
        parent=parent, props=props, deps=deps, dep_mgmt=mgmt,
        licenses=parse_pom_licenses(text), relocation=reloc,
    )


@dataclass
class EffPom:
    """有效 POM（完成 parent 合并 + 插值 + depMgmt 合并）。"""
    group: str
    artifact: str
    version: str
    props_eff: dict[str, str]
    deps: list[DepEntry]                       # 已插值；unresolved 项 complete=False
    dep_mgmt_eff: dict[tuple[str, str], dict]  # (g,a) -> {version,scope,exclusions,optional}
    licenses: Optional[list[str]]
    relocation: Optional[dict]


@dataclass
class ResolvedNode:
    group: str
    artifact: str
    version: str
    depth: int
    scope: Optional[str] = None
    licenses: Optional[list[str]] = None

    @property
    def purl(self) -> str:
        return f"pkg:maven/{self.group}/{self.artifact}@{self.version}"

    @property
    def ga(self) -> str:
        return f"{self.group}:{self.artifact}"


@dataclass
class ResolveOutcome:
    nodes: list[ResolvedNode] = field(default_factory=list)
    conflicts: list[dict] = field(default_factory=list)
    skipped: list[dict] = field(default_factory=list)
    relocations: list[dict] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    stats: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "nodes": [{"purl": n.purl, "ga": n.ga, "version": n.version,
                       "depth": n.depth, "licenses": n.licenses}
                      for n in self.nodes],
            "conflicts": self.conflicts, "skipped": self.skipped,
            "relocations": self.relocations, "errors": self.errors[:20],
            "stats": self.stats,
        }


class MavenResolver:
    def __init__(self, cache: HttpCache, max_nodes: int = 500,
                 max_depth: int = 20):
        self.cache = cache
        self.mc = MavenCentralClient(cache)
        self.max_nodes = max_nodes
        self.max_depth = max_depth
        self._raw: dict[tuple[str, str, str], Optional[RawPom]] = {}
        self._eff: dict[tuple[str, str, str], Optional[EffPom]] = {}
        self._poms_loaded = 0

    # ---------- POM 加载与有效化 ----------
    def _fetch_pom(self, g: str, a: str, v: str) -> Optional[RawPom]:
        key = (g, a, v)
        if key in self._raw:
            return self._raw[key]
        text, _ = self.cache.get(self.mc.pom_url(g, a, v))
        pom = parse_pom(text) if isinstance(text, str) else None
        if pom is not None:
            self._poms_loaded += 1
        self._raw[key] = pom
        return pom

    def load_effective(self, g: str, a: str, v: str,
                       depth: int = 0) -> Optional[EffPom]:
        """加载并有效化 POM（parent 递归 / 插值 / depMgmt 合并）。"""
        key = (g, a, v)
        if key in self._eff:
            return self._eff[key]
        if depth > self.max_depth:
            return None
        raw = self._fetch_pom(g, a, v)
        if raw is None:
            self._eff[key] = None
            return None

        parent_eff: Optional[EffPom] = None
        if raw.parent:
            pg, pa, pv = raw.parent
            # parent 坐标自身可能含占位符（罕见）：用本 POM props 先插值
            pg = interpolate(pg, raw.props) or pg
            pa = interpolate(pa, raw.props) or pa
            pv = interpolate(pv, raw.props) or pv
            parent_eff = self.load_effective(pg, pa, pv, depth + 1)

        # ---- properties 有效集：parent 链下沉，自身覆盖 ----
        props_eff: dict[str, str] = dict(parent_eff.props_eff) if parent_eff else {}
        props_eff.update(raw.props)
        own_group = raw.group or (parent_eff.group if parent_eff else g)
        own_version = raw.version or (parent_eff.version if parent_eff else v)
        # Maven 内置坐标属性（含 pom.* 别名）
        for alias_group in ("project", "pom"):
            props_eff[f"{alias_group}.groupId"] = own_group
            props_eff[f"{alias_group}.artifactId"] = raw.artifact or a
            props_eff[f"{alias_group}.version"] = own_version
        if parent_eff:
            props_eff.setdefault("parent.groupId", parent_eff.group)
            props_eff.setdefault("parent.version", parent_eff.version)
            props_eff.setdefault("project.parent.groupId", parent_eff.group)
            props_eff.setdefault("project.parent.version", parent_eff.version)

        def interp_dep(d: DepEntry) -> DepEntry:
            return DepEntry(
                group=interpolate(d.group, props_eff),
                artifact=interpolate(d.artifact, props_eff),
                version=interpolate(d.version, props_eff),
                scope=interpolate(d.scope, props_eff),
                dep_type=interpolate(d.dep_type, props_eff) or "jar",
                optional=d.optional,
                exclusions=list(d.exclusions),
            )

        deps = [interp_dep(d) for d in raw.deps]

        # ---- depMgmt 有效集：parent(先) → BOM import(声明序) → 自身(最后, 赢) ----
        mgmt_eff: dict[tuple[str, str], dict] = {}
        if parent_eff:
            mgmt_eff = {k: dict(v) for k, v in parent_eff.dep_mgmt_eff.items()}
        for d in raw.dep_mgmt:
            d2 = interp_dep(d)
            if d2.scope == "import" and d2.dep_type == "pom" and d2.complete:
                bom_eff = self.load_effective(d2.group, d2.artifact, d2.version,
                                              depth + 1)
                if bom_eff:
                    for bk, bv in bom_eff.dep_mgmt_eff.items():
                        mgmt_eff.setdefault(bk, dict(bv))
                continue
            if not (d2.group and d2.artifact):
                continue
            mgmt_eff[(d2.group, d2.artifact)] = {
                "version": d2.version, "scope": d2.scope,
                "exclusions": list(d2.exclusions), "optional": d2.optional}

        eff = EffPom(group=own_group, artifact=raw.artifact or a,
                     version=own_version, props_eff=props_eff, deps=deps,
                     dep_mgmt_eff=mgmt_eff, licenses=raw.licenses,
                     relocation=raw.relocation)
        self._eff[key] = eff
        return eff

    # ---------- BFS 遍历（nearest-wins） ----------
    def resolve_roots(self, root_purls: list[str]) -> ResolveOutcome:
        out = ResolveOutcome()
        roots: list[tuple[str, str, str]] = []
        for purl in root_purls or []:
            # CycloneDX purl 可能带 qualifier（pkg:maven/g/a@1.0?type=jar）→ 剥离
            m = re.match(r"^pkg:maven/([^/@]+)/([^/@]+)@([^?]+)", purl)
            if m:
                roots.append((m.group(1), m.group(2), m.group(3)))
            else:
                out.errors.append(f"无法解析 root purl: {purl}")
        out.stats = {"roots": len(roots), "poms_loaded": 0}

        visited: dict[tuple[str, str], ResolvedNode] = {}

        def record_skip(coord: str, reason: str) -> None:
            out.skipped.append({"coord": coord, "reason": reason})

        queue: deque = deque()
        for g, a, v in roots:
            queue.append((g, a, v, 1, frozenset()))

        limit_hit = False
        while queue:
            g, a, v, depth, inherited_ex = queue.popleft()
            if (g, a) in visited:
                kept = visited[(g, a)]
                if kept.version != v:
                    out.conflicts.append({
                        "ga": f"{g}:{a}", "kept": kept.version, "discarded": v,
                        "rule": "nearest-wins(BFS 先到先得)"})
                continue
            if len(visited) >= self.max_nodes:
                if not limit_hit:
                    record_skip(f"{g}:{a}:{v}",
                                f"达到节点上限 {self.max_nodes}，遍历截断")
                    limit_hit = True
                continue
            if depth > self.max_depth:
                record_skip(f"{g}:{a}:{v}", f"超过深度上限 {self.max_depth}")
                continue

            eff = self.load_effective(g, a, v)
            # relocation 跟随（带环保护）
            hops = 0
            while eff is not None and eff.relocation and hops < MAX_RELOCATIONS:
                r = eff.relocation
                ng = r.get("group") or g
                na = r.get("artifact") or a
                nv = r.get("version") or v
                out.relocations.append({
                    "from": f"{g}:{a}:{v}", "to": f"{ng}:{na}:{nv}",
                    "message": r.get("message") or ""})
                g, a, v = ng, na, nv
                hops += 1
                if (g, a) in visited:
                    eff = None
                    break
                eff = self.load_effective(g, a, v)
            if eff is None:
                out.errors.append(f"POM 获取/解析失败: {g}:{a}:{v}")
                record_skip(f"{g}:{a}:{v}", "POM 不可得（坐标不存在或解析失败）")
                continue

            node = ResolvedNode(group=eff.group, artifact=eff.artifact,
                                version=eff.version, depth=depth,
                                licenses=eff.licenses)
            visited[(g, a)] = node
            out.nodes.append(node)

            managed = eff.dep_mgmt_eff
            for d in eff.deps:
                if not (d.group and d.artifact):
                    record_skip(str(d.artifact or "?"), "依赖缺 groupId/artifactId")
                    continue
                ga = (d.group, d.artifact)
                if ga in inherited_ex or any(
                        (ge == "*" or ge == d.group) and (ae == "*" or ae == d.artifact)
                        for ge, ae in inherited_ex):
                    record_skip(f"{d.group}:{d.artifact}", "被上级 exclusions 排除")
                    continue
                m = managed.get(ga) or {}
                version = d.version or m.get("version")
                scope = d.scope or m.get("scope")
                if d.optional or m.get("optional"):
                    record_skip(f"{d.group}:{d.artifact}", "optional=true（Maven 不传递）")
                    continue
                if scope in _UNSUPPORTED_SCOPES:
                    record_skip(f"{d.group}:{d.artifact}",
                                f"scope={scope} 不支持（如实登记，不解析）")
                    continue
                if scope in _TRANSITIVE_SKIP_SCOPES:
                    record_skip(f"{d.group}:{d.artifact}",
                                f"scope={scope} 不进入运行时传递闭包")
                    continue
                if not version:
                    record_skip(f"{d.group}:{d.artifact}",
                                "版本缺失且无 dependencyManagement 管理")
                    continue
                if "${" in str(version):
                    record_skip(f"{d.group}:{d.artifact}:{version}",
                                "版本占位符无法解析（属性未定义）")
                    continue
                if d.dep_type not in ("jar", None, "bundle", "war"):
                    record_skip(f"{d.group}:{d.artifact}",
                                f"type={d.dep_type} 非常规构件，不解析")
                    continue
                child_ex = frozenset(set(inherited_ex) | set(d.exclusions)
                                     | set(m.get("exclusions") or []))
                queue.append((d.group, d.artifact, str(version), depth + 1, child_ex))

        out.stats["poms_loaded"] = self._poms_loaded
        out.stats["resolved"] = len(out.nodes)
        out.stats["conflicts"] = len(out.conflicts)
        out.stats["skipped"] = len(out.skipped)
        out.stats["generated_at"] = now_iso()
        return out
