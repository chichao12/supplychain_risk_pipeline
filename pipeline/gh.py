# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 chichao_12
"""带磁盘缓存的 HTTP 客户端与 GitHub / PyPI / npm / Maven Central 元数据来源。

安全与合规约束：
- 仅查询公开 API（GitHub、PyPI、npm、Maven Central、OSV），不上传任何源码内容；
- 所有响应按 URL 缓存到 run 的 cache/http/，避免重复请求并支持断点续跑；
- GitHub 匿名限额 60 次/小时：客户端记录剩余额度，超限时把字段标记 Unknown
  并记录原因，不允许编造。
"""
from __future__ import annotations

import hashlib
import json
import time
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any, Optional
from urllib.parse import quote

import requests

from .models import MetaValue, Confidence, now_iso

UA = "supply-chain-risk-pipeline/0.1 (local demo; static analysis only)"


class HttpCache:
    def __init__(self, cache_dir: Path, ttl_seconds: int = 86400):
        self.dir = Path(cache_dir) / "http"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.ttl = ttl_seconds

    def _path(self, url: str, prefix: str = "") -> Path:
        safe = "".join(c if c.isalnum() or c in "-_." else "_" for c in url)[:180]
        return self.dir / f"{prefix}{safe}.json"

    def get(self, url: str, headers: Optional[dict] = None,
            timeout: int = 30) -> tuple[Optional[Any], dict]:
        """返回 (payload|None, meta)。meta 含 status/cache/ratelimit 信息。"""
        p = self._path(url)
        if p.exists():
            rec = json.loads(p.read_text(encoding="utf-8"))
            if time.time() - rec["ts"] < self.ttl:
                return rec["payload"], {"status": rec["status"], "cache": "hit",
                                        "ratelimit_remaining": rec.get("rl")}
        try:
            r = requests.get(url, headers={"User-Agent": UA, **(headers or {})},
                             timeout=timeout)
        except requests.RequestException as e:
            return None, {"status": "network_error", "error": str(e), "cache": "miss"}
        rec = {"ts": time.time(), "status": r.status_code, "rl": r.headers.get("x-ratelimit-remaining")}
        if r.status_code == 200:
            try:
                rec["payload"] = r.json()
            except ValueError:
                rec["payload"] = r.text
            p.write_text(json.dumps(rec, ensure_ascii=False), encoding="utf-8")
            return rec["payload"], {"status": 200, "cache": "miss",
                                    "ratelimit_remaining": rec["rl"]}
        return None, {"status": r.status_code, "cache": "miss",
                      "ratelimit_remaining": rec["rl"]}

    def post_json(self, url: str, body: dict,
                  timeout: int = 60) -> tuple[Optional[Any], dict]:
        """POST JSON 并缓存响应（B1: OSV querybatch/query）。
        缓存键 = url + 请求体 sha256（同请求体 24h 内不重发）。仅缓存 200。"""
        raw = json.dumps(body, ensure_ascii=False, separators=(",", ":"))
        key = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
        p = self._path(url, prefix=f"post_{key}_")
        if p.exists():
            rec = json.loads(p.read_text(encoding="utf-8"))
            if time.time() - rec["ts"] < self.ttl:
                return rec.get("payload"), {"status": rec["status"], "cache": "hit"}
        try:
            r = requests.post(url, data=raw.encode("utf-8"),
                              headers={"User-Agent": UA,
                                       "Content-Type": "application/json"},
                              timeout=timeout)
        except requests.RequestException as e:
            return None, {"status": "network_error", "error": str(e), "cache": "miss"}
        rec = {"ts": time.time(), "status": r.status_code}
        if r.status_code == 200:
            try:
                rec["payload"] = r.json()
            except ValueError:
                rec["payload"] = None
            p.write_text(json.dumps(rec, ensure_ascii=False), encoding="utf-8")
            return rec["payload"], {"status": 200, "cache": "miss"}
        return None, {"status": r.status_code, "cache": "miss"}

    def head(self, url: str, timeout: int = 30) -> dict:
        """HEAD 请求并缓存响应头要点（B3: repo1 POM Last-Modified = 发布时间）。
        返回 {"status": int|str, "last_modified": str|None, "cache": hit|miss}。"""
        p = self._path(url, prefix="head_")
        if p.exists():
            rec = json.loads(p.read_text(encoding="utf-8"))
            if time.time() - rec["ts"] < self.ttl:
                return {**rec, "cache": "hit"}
        try:
            r = requests.head(url, headers={"User-Agent": UA}, timeout=timeout,
                              allow_redirects=True)
        except requests.RequestException as e:
            return {"status": "network_error", "last_modified": None,
                    "error": str(e), "cache": "miss"}
        rec = {"ts": time.time(), "status": r.status_code,
               "last_modified": r.headers.get("last-modified"),
               "content_length": r.headers.get("content-length")}
        if r.status_code == 200:
            p.write_text(json.dumps(rec, ensure_ascii=False), encoding="utf-8")
        return {**rec, "cache": "miss"}


class SourceClient:
    """GitHub 仓库/版本元数据。全部字段带来源与可信度，失败标记 Unknown。"""

    def __init__(self, cache: HttpCache, token: Optional[str] = None):
        self.cache = cache
        self.h = {"Authorization": f"token {token}"} if token else {}

    def _meta(self, value: Any, source: str, confidence: str = Confidence.HIGH.value,
              missing: Optional[str] = None) -> MetaValue:
        if value is None:
            return MetaValue(value=None, source=source,
                             confidence=Confidence.UNKNOWN.value, missing_reason=missing or "not provided by source")
        return MetaValue(value=value, source=source, collected_at=now_iso(), confidence=confidence)

    def repo(self, owner: str, name: str) -> dict[str, MetaValue]:
        url = f"https://api.github.com/repos/{owner}/{name}"
        payload, meta = self.cache.get(url, headers=self.h)
        out: dict[str, MetaValue] = {}
        src = "github-api:/repos/{o}/{n}".format(o=owner, n=name)
        if payload is None:
            reason = f"github api status={meta['status']}"
            if meta.get("status") == 403:
                reason += " (rate-limited)"
            for k in ("description", "created_at", "pushed_at", "archived",
                      "license", "language", "open_issues", "stargazers_count", "html_url"):
                out[k] = self._meta(None, src, missing=reason)
            return out
        lic = (payload.get("license") or {}).get("spdx_id")
        out.update({
            "description": self._meta(payload.get("description"), src),
            "created_at": self._meta(payload.get("created_at"), src),
            "pushed_at": self._meta(payload.get("pushed_at"), src),
            "archived": self._meta(payload.get("archived"), src),
            "license": self._meta(None if lic in (None, "NOASSERTION") else lic, src,
                                  missing=None if lic else "license unknown to GitHub"),
            "primary_language": self._meta(payload.get("language"), src),
            "open_issues": self._meta(payload.get("open_issues_count"), src),
            "stars": self._meta(payload.get("stargazers_count"), src, Confidence.MEDIUM.value),
            "html_url": self._meta(payload.get("html_url"), src),
        })
        return out

    def resolve_version(self, owner: str, name: str, version: str) -> dict[str, Any]:
        """把 Tag/Release 名或 Commit SHA 解析为确定的 commit SHA + 定位方式。

        返回 {"ok": bool, "commit_sha": str|None, "basis": str, "error": str|None}
        定位失败时报错，绝不回退到最新版本。
        """
        base = f"https://api.github.com/repos/{owner}/{name}"
        if len(version) == 40 and all(c in "0123456789abcdefABCDEF" for c in version):
            payload, meta = self.cache.get(f"{base}/commits/{version}", headers=self.h)
            if payload:
                return {"ok": True, "commit_sha": payload["sha"], "basis": "commit-sha"}
            return {"ok": False, "commit_sha": None, "basis": "commit-sha",
                    "error": f"commit {version} not found (status={meta['status']})"}
        # tag -> sha（含附注 tag 解引用）
        payload, meta = self.cache.get(f"{base}/git/ref/tags/{quote(version)}", headers=self.h)
        if payload:
            obj = payload["object"]
            if obj["type"] == "commit":
                return {"ok": True, "commit_sha": obj["sha"], "basis": "git-tag"}
            if obj["type"] == "tag":
                payload2, _ = self.cache.get(f"{base}/git/tags/{obj['sha']}", headers=self.h)
                if payload2 and payload2.get("object", {}).get("type") == "commit":
                    return {"ok": True, "commit_sha": payload2["object"]["sha"],
                            "basis": "annotated-tag"}
        # release 名 -> tag
        payload, meta = self.cache.get(f"{base}/releases/tags/{quote(version)}", headers=self.h)
        if payload and payload.get("tag_name"):
            r2 = self.resolve_version(owner, name, payload["tag_name"])
            if r2["ok"]:
                r2["basis"] = "release->" + r2["basis"]
                r2["published_at"] = payload.get("published_at")
            return r2
        return {"ok": False, "commit_sha": None, "basis": None,
                "error": f"version '{version}' 无法定位为 Tag/Release/Commit"
                         f"（api status={meta['status']}）；按规范禁止以最新版本替代"}

    def tag_published_at(self, owner: str, name: str, commit_sha: str) -> MetaValue:
        payload, meta = self.cache.get(f"{base_url(owner, name)}/commits/{commit_sha}", headers=self.h)
        if payload:
            c = payload.get("commit", {})
            return self._meta(c.get("committer", {}).get("date") or c.get("author", {}).get("date"),
                              "github-api:/commits")
        return self._meta(None, "github-api:/commits", missing=f"status={meta['status']}")

    def release_frequency(self, owner: str, name: str) -> MetaValue:
        """最近一年 release 数（发布时间列表），用于维护活跃度。"""
        payload, meta = self.cache.get(f"{base_url(owner, name)}/releases?per_page=100", headers=self.h)
        if isinstance(payload, list):
            dates = [r.get("published_at") for r in payload if r.get("published_at")]
            return self._meta(dates, "github-api:/releases", Confidence.MEDIUM.value)
        return self._meta(None, "github-api:/releases", missing=f"status={meta['status']}")

    def contributors(self, owner: str, name: str) -> MetaValue:
        payload, meta = self.cache.get(
            f"{base_url(owner, name)}/contributors?per_page=1&anon=true", headers=self.h)
        if payload is not None:
            # GitHub 在 Link 头给出末页页码 = 贡献者数量；匿名请求缓存里拿不到 header，
            # 退化用返回长度估计（仅首页1条时不可靠，标 MEDIUM/LOW）。
            return self._meta(max(1, len(payload)), "github-api:/contributors (估计)",
                              Confidence.LOW.value)
        return self._meta(None, "github-api:/contributors", missing=f"status={meta['status']}")

    def has_security_policy(self, owner: str, name: str) -> MetaValue:
        for path in ("SECURITY.md", ".github/SECURITY.md", "docs/SECURITY.md"):
            _, meta = self.cache.get(f"{base_url(owner, name)}/contents/{path}", headers=self.h)
            if meta["status"] == 200:
                return self._meta(True, f"github-api:/contents/{path}")
        return self._meta(False, "github-api:/contents (SECURITY.md 探测)",
                          missing="无 SECURITY.md")

    def languages(self, owner: str, name: str) -> MetaValue:
        payload, meta = self.cache.get(f"{base_url(owner, name)}/languages", headers=self.h)
        if payload:
            total = sum(payload.values()) or 1
            return self._meta({k: round(v / total * 100, 1) for k, v in payload.items()},
                              "github-api:/languages")
        return self._meta(None, "github-api:/languages", missing=f"status={meta['status']}")


def base_url(owner: str, name: str) -> str:
    return f"https://api.github.com/repos/{owner}/{name}"


class PyPIClient:
    def __init__(self, cache: HttpCache):
        self.cache = cache

    def package(self, name: str, version: Optional[str] = None) -> tuple[Optional[dict], dict]:
        # 指定版本时用版本化端点：info/urls 对应确切版本，而非最新版
        url = (f"https://pypi.org/pypi/{quote(name)}/json" if not version
               else f"https://pypi.org/pypi/{quote(name)}/{quote(version)}/json")
        return self.cache.get(url)

    def version_meta(self, name: str, version: str) -> dict[str, MetaValue]:
        src = "pypi-json-api"
        data, meta = self.package(name, version)
        if not data:
            return {"_error": self._mv(None, src, missing=f"status={meta['status']}")}
        info = data.get("info", {})
        urls = data.get("urls") or []
        lic = info.get("license") or None
        return {
            "summary": self._mv(info.get("summary"), src),
            "declared_license": self._mv(lic, src, Confidence.MEDIUM.value),
            "home_page": self._mv(info.get("home_page") or info.get("project_url"), src),
            "upload_time": self._mv(urls[0].get("upload_time") if urls else None, src),
            "yanked": self._mv(info.get("yanked"), src),
            "requires_dist": self._mv(info.get("requires_dist"), src),
        }

    @staticmethod
    def _mv(v, source, confidence=Confidence.MEDIUM.value, missing="not provided"):
        if v is None or v == "":
            return MetaValue(None, source, confidence=Confidence.UNKNOWN.value, missing_reason=missing)
        return MetaValue(v, source, now_iso(), confidence)


class MavenCentralClient:
    """Maven Central 元数据：repo1.maven.org 直查（B3：solrsearch 已退役）。

    退役原因（probe39 实测）：search.maven.org solrsearch 对连续请求限流
    （5/8 network_error）；且仅提供索引元数据，无 license。repo1 直查：
    - HEAD POM 的 Last-Modified = 该版本精确发布时间（与 solrsearch 旧值一致，
      protobuf-java 4.0.0-rc-2 双源对齐验证）；
    - GET POM 可解析 declared license / parent 等（B2 递归解析的数据基座）；
    - 404 干净可判（组件坐标不存在）。
    边界：描述、打包类型等字段 repo1 不直接提供 → 保持 Unknown，不编造。
    """

    REPO1 = "https://repo1.maven.org/maven2"

    def __init__(self, cache: HttpCache):
        self.cache = cache

    @staticmethod
    def pom_url(group: str, artifact: str, version: str) -> str:
        path = "/".join(group.split(".")) + f"/{artifact}/{version}/{artifact}-{version}.pom"
        return f"{MavenCentralClient.REPO1}/{path}"

    def version_meta(self, group: str, artifact: str, version: str) -> dict[str, MetaValue]:
        src = "repo1.maven.org (HEAD+POM)"
        url = self.pom_url(group, artifact, version)
        # HEAD：Last-Modified = 发布时间（404 = 组件不存在，干净可判）
        h = self.cache.head(url)
        published: Optional[str] = None
        if h.get("status") == 200 and h.get("last_modified"):
            try:
                published = parsedate_to_datetime(h["last_modified"]) \
                    .astimezone(timezone.utc).isoformat()
            except (TypeError, ValueError):
                published = None
        out = {
            "maven_last_published": self._mv(published, src,
                                             missing=None if published else
                                             f"POM HEAD status={h.get('status')}"),
            "maven_pom_url": self._mv(url, src),
        }
        # GET POM：declared license（解析失败/无 license 节点 → Unknown，不编造）
        pom_text, _ = self.cache.get(url)
        licenses: Optional[list[str]] = None
        if isinstance(pom_text, str) and pom_text:
            licenses = parse_pom_licenses(pom_text)
        out["maven_licenses"] = self._mv(
            licenses, src,
            missing=("POM 不可获取" if not isinstance(pom_text, str)
                     else "POM 未声明 license" if licenses is None else ""))
        return out

    @staticmethod
    def _mv(v, source, confidence=Confidence.MEDIUM.value, missing="not provided"):
        if v is None or v == "":
            return MetaValue(None, source, confidence=Confidence.UNKNOWN.value,
                             missing_reason=missing or "not provided")
        return MetaValue(v, source, now_iso(), confidence)


def parse_pom_licenses(pom_text: str) -> Optional[list[str]]:
    """POM 文本 -> license name 列表；无 <licenses> 节点返回 None。
    命名空间无关解析（POM 可能带默认 xmlns）；解析失败回退正则。"""
    import re
    import xml.etree.ElementTree as ET

    def strip_ns(tag: str) -> str:
        return tag.rsplit("}", 1)[-1]

    try:
        root = ET.fromstring(pom_text.encode("utf-8"))
        for el in root.iter():
            if strip_ns(el.tag) == "licenses":
                names = []
                for lic in el:
                    if strip_ns(lic.tag) != "license":
                        continue
                    for child in lic:
                        if strip_ns(child.tag) == "name" and (child.text or "").strip():
                            names.append(child.text.strip())
                return names or None
        return None
    except ET.ParseError:
        m = re.search(r"<licenses>(.*?)</licenses>", pom_text, re.S)
        if not m:
            return None
        return [n.strip() for n in re.findall(r"<name>(.*?)</name>", m.group(1), re.S)
                if n.strip()] or None


class NpmClient:
    def __init__(self, cache: HttpCache):
        self.cache = cache

    def package(self, name: str, version: Optional[str] = None) -> tuple[Optional[dict], dict]:
        # 始终取完整 packument：版本化端点不含 time(发布时间)/deprecated 元数据
        url = f"https://registry.npmjs.org/{quote(name, safe='')}"
        return self.cache.get(url)

    def version_meta(self, name: str, version: str) -> dict[str, MetaValue]:
        src = "npm-registry"
        data, meta = self.package(name)
        if not data:
            return {"_error": self._mv(None, src, missing=f"status={meta['status']}")}
        v = (data.get("versions") or {}).get(version) or {}
        lic = v.get("license") or data.get("license")
        lic = lic.get("type") if isinstance(lic, dict) else lic
        repo = v.get("repository") if isinstance(v.get("repository"), dict) else {}
        dist = v.get("dist") or {}
        # B5 provenance：dist.attestations（npm publish --provenance 生成，
        # 实测新版包有 url 指向 sigstore rekor）；旧包为 None（如实 Unknown）
        att = dist.get("attestations") or {}
        att_url = att.get("url") if isinstance(att, dict) else None
        sigs = dist.get("signatures") or []
        return {
            "summary": self._mv(v.get("description"), src),
            "declared_license": self._mv(lic, src, Confidence.MEDIUM.value),
            "home_page": self._mv(v.get("homepage"), src),
            "repository": self._mv(repo.get("url"), src),
            "publish_time": self._mv(data.get("time", {}).get(version), src),
            "maintainers": self._mv([m.get("name") for m in v.get("maintainers", [])
                                     if isinstance(m, dict)][:5] or None, src),
            "deprecated": self._mv(True if v.get("deprecated") else None, src,
                                   missing="not deprecated"),
            "npm_attestations": self._mv(att_url, src,
                                         missing="该版本未发布 provenance attestations"),
            "npm_signatures": self._mv(len(sigs) if sigs else None, src,
                                       missing="无 registry 签名记录"),
        }

    @staticmethod
    def _mv(v, source, confidence=Confidence.MEDIUM.value, missing="not provided"):
        if v is None or v == "":
            return MetaValue(None, source, confidence=Confidence.UNKNOWN.value, missing_reason=missing)
        return MetaValue(v, source, now_iso(), confidence)
