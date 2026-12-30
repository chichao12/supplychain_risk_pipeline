# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 chichao_12
"""setup.py 静态解析（安全兜底，仅在无锁文件场景使用）。

能力边界说明（为什么需要这个模块）：
- ORT 的 PIP 分析器需要创建 venv 并执行 pip 安装流程，会执行目标项目 setup.py，
  与"不得执行目标软件代码"的硬约束冲突（边界记录见 docs/tool_matrix.md）；
- 因此对"仅有 setup.py / setup.cfg、无锁文件"的 Python 项目，本模块用 Python ast
  对 setup.py 做纯静态字面量提取（不 import、不执行），配合 PyPI API 解析版本。
- 若 setup.py 使用动态计算（变量拼接/函数调用）无法静态求值，则放弃并记录
  "依赖识别失败原因"，不猜测。
"""
from __future__ import annotations

import ast
from typing import Optional


def extract_setup_py_deps(text: str) -> dict:
    """从 setup.py 源码静态提取 install_requires / extras_require / python_requires。

    返回 {"install_requires": [...], "extras": {name: [...]},
          "python_requires": str|None, "unresolved": [原因列表]}
    """
    out: dict = {"install_requires": [], "extras": {},
                 "python_requires": None, "unresolved": []}
    try:
        tree = ast.parse(text)
    except SyntaxError as e:
        out["unresolved"].append(f"setup.py 语法解析失败: {e}")
        return out

    call = None
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and getattr(node.func, "id", "") in ("setup", "find_packages") \
                and getattr(node.func, "id", "") == "setup":
            call = node
            break
    if call is None:
        # setuptools.setup(...) 形式：func 为 Attribute
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                    and node.func.attr == "setup":
                call = node
                break

    def lit(node) -> Optional[object]:
        if node is None:
            return None
        try:
            return ast.literal_eval(node)
        except (ValueError, SyntaxError):
            return None

    if call is None:
        out["unresolved"].append("未找到 setup() 调用（可能是纯声明式 pyproject 项目）")
        return out

    for kw in call.keywords:
        if kw.arg == "install_requires":
            v = lit(kw.value)
            if isinstance(v, list):
                out["install_requires"] = [str(x) for x in v]
            else:
                out["unresolved"].append("install_requires 非字面量（动态生成），无法静态求值")
        elif kw.arg == "extras_require":
            v = lit(kw.value)
            if isinstance(v, dict):
                out["extras"] = {str(k): [str(x) for x in vs] for k, vs in v.items()
                                 if isinstance(vs, list)}
            else:
                out["unresolved"].append("extras_require 非字面量")
        elif kw.arg == "python_requires":
            v = lit(kw.value)
            if isinstance(v, str):
                out["python_requires"] = v

    return out


def extract_setup_cfg(text: str) -> dict:
    """setup.cfg [options] install_requires（多行列表）。"""
    out = {"install_requires": [], "extras": {}, "python_requires": None}
    section: Optional[str] = None
    collecting = False
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("["):
            section = line.strip("[]")
            collecting = False
            continue
        key = line.split("=", 1)[0].strip() if "=" in line else ""
        if section == "options":
            if key == "install_requires":
                out["install_requires"] = [x.strip() for x in line.split("=", 1)[1].split(";")
                                           if x.strip()] if "=" in line else []
                collecting = "=" in line and not line.rstrip().endswith(";")
                continue
            if key == "python_requires" and "=" in line:
                out["python_requires"] = line.split("=", 1)[1].strip()
                continue
        if section == "options.extras_require" and "=" in line:
            k, v = line.split("=", 1)
            out["extras"][k.strip()] = [x.strip() for x in v.split(";") if x.strip()]
            continue
        if collecting and line and not line.startswith("#"):
            if line.endswith(";"):
                collecting = False
                line = line.rstrip(";")
            out["install_requires"].append(line.strip())
    return out
