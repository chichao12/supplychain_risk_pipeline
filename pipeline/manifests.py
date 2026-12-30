# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 chichao_12
"""静态清单解析（只读、不执行任何目标代码）：
package.json / pyproject.toml / poetry.lock / setup.py / pom.xml。

用途：
- 依赖类型分类（运行时/开发/可选/构建）与声明版本约束提取；
- 无锁文件场景下的兜底依赖识别（仅名称，版本标 unresolved）。
"""
from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path

try:
    import tomllib  # Python >= 3.11
except ImportError:  # pragma: no cover
    try:
        import tomli as tomllib  # type: ignore
    except ImportError:
        tomllib = None


def detect_ecosystems(src: Path) -> list[str]:
    eco: list[str] = []
    if any((src / f).exists() for f in
           ("poetry.lock", "Pipfile.lock", "setup.py", "setup.cfg", "pyproject.toml")):
        eco.append("python")
    if any((src / f).exists() for f in
           ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "package.json")):
        eco.append("npm")
    if (src / "pom.xml").exists():
        eco.append("maven")
    return eco


def detect_unsupported(src: Path) -> list[str]:
    """识别到但不支持（Demo 边界）的生态，用于给出明确的失败原因。"""
    out: list[str] = []
    if any((src / f).exists() for f in ("build.gradle", "build.gradle.kts",
                                        "settings.gradle", "settings.gradle.kts")):
        out.append("gradle")
    return out


def read_package_json(src: Path) -> dict:
    """package.json → {runtime/dev/optional/peer: {name: range}}。"""
    out: dict = {"runtime": {}, "dev": {}, "optional": {}, "peer": {}}
    p = src / "package.json"
    if not p.exists():
        return out
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (ValueError, OSError):
        return out
    for key, slot in (("dependencies", "runtime"), ("devDependencies", "dev"),
                      ("optionalDependencies", "optional"), ("peerDependencies", "peer")):
        v = data.get(key)
        if isinstance(v, dict):
            out[slot] = {str(k): str(s) for k, s in v.items()}
    return out


_NAME_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*")


def _split_req(req: str) -> tuple[str, str]:
    m = _NAME_RE.match(req.strip())
    if not m:
        return req.strip(), ""
    name = m.group(1)
    return name, req.strip()[len(name):].strip()


def read_pyproject_toml(src: Path) -> dict:
    """pyproject.toml → {runtime/dev/optional: {name: spec}, python_requires}。"""
    out: dict = {"runtime": {}, "dev": {}, "optional": {}, "python_requires": None}
    p = src / "pyproject.toml"
    if tomllib is None:
        out["_parse_error"] = "未安装 tomllib/tomli，无法静态解析 pyproject.toml"
        return out
    if not p.exists():
        return out
    try:
        data = tomllib.loads(p.read_text(encoding="utf-8"))
    except Exception as e:  # tomllib.TOMLDecodeError 等
        out["_parse_error"] = f"pyproject.toml 解析失败: {e}"
        return out
    poetry = (data.get("tool") or {}).get("poetry") or {}
    for k, v in (poetry.get("dependencies") or {}).items():
        if k == "python":
            out["python_requires"] = str(v)
        else:
            out["runtime"][k] = v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)
    for k, v in ((poetry.get("group") or {}).get("dev", {}) or {}).get("dependencies", {}).items():
        out["dev"][k] = v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)
    proj = data.get("project") or {}
    for req in proj.get("dependencies") or []:
        n, spec = _split_req(str(req))
        out["runtime"][n] = spec
    for _, reqs in (proj.get("optional-dependencies") or {}).items():
        if isinstance(reqs, list):
            for req in reqs:
                n, spec = _split_req(str(req))
                out["optional"][n] = spec
    return out


def read_poetry_lock(src: Path) -> dict[str, str]:
    """poetry.lock → {name: 精确版本}（逐行正则，不引入 toml 依赖）。"""
    p = src / "poetry.lock"
    pinned: dict[str, str] = {}
    if not p.exists():
        return pinned
    name: str | None = None
    for raw in p.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if line.startswith("[[package]]"):
            name = None
        elif line.startswith("name ="):
            name = line.split("=", 1)[1].strip().strip('"').lower()
        elif line.startswith("version =") and name:
            pinned[name] = line.split("=", 1)[1].strip().strip('"')
    return pinned


_POM_SKIP_DIRS = {"test", "tests", "resources", "target", "fixtures",
                  "node_modules", "it", "archetype-resources"}


def _pom_strip_ns(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _pom_text(el: ET.Element | None) -> str | None:
    if el is None or el.text is None:
        return None
    t = el.text.strip()
    return t or None


def _read_single_pom(p: Path, props: dict[str, str], out: dict) -> None:
    """解析单个 pom.xml 的 <dependencies>；版本原样保留（含 ${prop} 引用），
    仅用该 pom 自身 <properties> 做一层引用展开——不跨文件追父 POM，不猜测。"""
    try:
        root = ET.parse(p).getroot()
    except ET.ParseError:
        out["_parse_errors"].append(str(p.relative_to(out["_root"])))
        return
    if _pom_strip_ns(root.tag) != "project":
        return
    # 本 pom 局部属性（同名以根 pom 为准，仅作引用展开兜底）
    local_props: dict[str, str] = {}
    for child in root:
        if _pom_strip_ns(child.tag) == "properties":
            for pv in child:
                local_props[_pom_strip_ns(pv.tag)] = (pv.text or "").strip()
    merged = {**local_props, **props}

    def resolve(v: str | None) -> str | None:
        if v is None:
            return None
        m = re.fullmatch(r"\$\{([^}]+)\}", v.strip())
        if m:
            return merged.get(m.group(1))  # 解析不了则返回 None（Unknown，不编造）
        return v.strip() or None

    for child in root:
        if _pom_strip_ns(child.tag) != "dependencies":
            continue
        for dep in child:
            if _pom_strip_ns(dep.tag) != "dependency":
                continue
            ga = version = scope = None
            optional = False
            for f in dep:
                t = _pom_strip_ns(f.tag)
                if t == "artifactId":
                    ga = _pom_text(f)
                elif t == "version":
                    version = _pom_text(f)
                elif t == "scope":
                    scope = _pom_text(f)
                elif t == "optional":
                    optional = (_pom_text(f) or "").lower() == "true"
            if not ga:
                continue
            slot = ("optional" if optional
                    else "test" if scope == "test"
                    else "provided" if scope == "provided"
                    else "runtime")
            out[slot][ga] = resolve(version) or ""
    out["_parsed_files"] += 1


def read_pom_xml(src: Path) -> dict:
    """pom.xml → {runtime/test/provided/optional: {artifactId: version_spec}}。

    范围：根 pom + 递归子模块（跳过 test/resources/target 等目录，上限 200 个
    文件）；纯 XML 解析，绝不执行 mvn/gradle。属性引用只做单层展开，
    由父 POM / dependencyManagement 决定的版本标 Unknown（None→""）。
    """
    out: dict = {"runtime": {}, "test": {}, "provided": {}, "optional": {},
                 "_parsed_files": 0, "_parse_errors": [], "_root": src}
    root_pom = src / "pom.xml"
    if not root_pom.exists():
        return out
    # 根 pom 的 properties 供子模块引用展开
    root_props: dict[str, str] = {}
    try:
        root_el = ET.parse(root_pom).getroot()
        if _pom_strip_ns(root_el.tag) == "project":
            for child in root_el:
                if _pom_strip_ns(child.tag) == "properties":
                    for pv in child:
                        root_props[_pom_strip_ns(pv.tag)] = (pv.text or "").strip()
    except ET.ParseError:
        out["_parse_errors"].append("pom.xml")
        return out
    poms = [root_pom]
    for p in src.rglob("pom.xml"):
        if p == root_pom or len(poms) >= 200:
            continue
        if any(part in _POM_SKIP_DIRS for part in p.parts):
            continue
        poms.append(p)
    for p in poms:
        _read_single_pom(p, root_props, out)
    parsed = out.pop("_parsed_files")
    errors = out.pop("_parse_errors")
    out.pop("_root", None)
    out["_meta"] = {"parsed_files": parsed, "parse_errors": errors[:10]}
    return out
