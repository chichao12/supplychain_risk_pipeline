# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 chichao_12
"""扫描工具统一执行器：Docker 隔离 + 资源/超时限制。

执行安全要求（对应任务书第 8 节）的实现：
- 源码目录一律以只读方式挂载（:ro），工具无法修改目标代码；
- 容器根文件系统 read-only，仅 /tmp(tmpfs,有大小上限) 与输出目录可写；
- --memory / --cpus / pids-limit 限制资源，外部 timeout 强制超时并 kill；
- 部分工具需要联网查询公开漏洞库（OSV/VDB），在文档中逐工具披露其网络访问目的；
  任何工具都不会接收到"上传源码"的配置；OSV 类查询仅发送 包名+版本 元数据；
- 绝不在目标源码内执行安装/构建/测试脚本（工具只读扫描）。

Docker 不可用时允许 native 降级（记录 security_mode=native 到 ToolRun.extra）。
"""
from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any, Optional

from .models import ToolRun, now_iso


class ToolExecutor:
    def __init__(self, memory: str = "1500m", cpus: str = "1.5", pids: int = 256,
                 default_timeout: int = 900):
        self.memory = memory
        self.cpus = cpus
        self.pids = pids
        self.default_timeout = default_timeout

    # ---------- docker ----------
    def docker_run(self, image: str, cmd: list[str],
                   ro_mounts: dict[str, str] | None = None,      # host_dir -> container_path (只读)
                   rw_mounts: dict[str, str] | None = None,      # host_dir -> container_path (可写)
                   env: dict[str, str] | None = None,
                   network: str = "bridge",                      # none=完全断网
                   timeout: int | None = None,
                   workdir: str | None = None,
                   entrypoint: str | None = None,
                   block_paths: list[str] | None = None,         # tmpfs 空 ro 遮蔽（禁用镜像内置工具链）
                   memory: str | None = None,                    # 按调用覆盖资源限制
                   memory_swap: str | None = None,
                   cpus: str | None = None,
                   pids: int | None = None,
                   read_only: bool = True,
                   user: str | None = None) -> ToolRun:
        ro_mounts = ro_mounts or {}
        rw_mounts = rw_mounts or {}
        timeout = timeout or self.default_timeout
        mem = memory or self.memory
        swap = memory_swap or mem
        cpu = cpus or self.cpus
        npid = pids or self.pids
        args = ["docker", "run", "--rm",
                "--read-only"] if read_only else ["docker", "run", "--rm"]
        args += [f"--memory={mem}", f"--memory-swap={swap}",
                 f"--cpus={cpu}",
                 f"--pids-limit={npid}",
                 "--security-opt", "no-new-privileges",
                 "--cap-drop=ALL",
                 f"--network={network}",
                 "--tmpfs", "/tmp:rw,noexec,nosuid,size=268435456",
                 "--stop-timeout", "10"]
        if user:
            args += ["--user", user]
        if entrypoint:
            args += ["--entrypoint", entrypoint]
        if workdir:
            args += ["-w", workdir]
        # 确定性遮蔽：空 tmpfs(ro) 盖住镜像内路径，使其中的可执行文件不存在。
        # 用途：depscan 镜像内置 mvn/gradle，cdxgen maven 模式检测到会执行构建
        # （实测宽松环境 45 组件 vs 遮蔽后 8 组件）——遮蔽是"不执行目标构建"
        # 硬规则的确定性保证，而非依赖资源限制的副作用。
        for p in (block_paths or []):
            args += ["--tmpfs", f"{p}:ro"]
        for host, cont in ro_mounts.items():
            args += ["-v", f"{Path(host).resolve()}:{cont}:ro"]
        for host, cont in rw_mounts.items():
            Path(host).mkdir(parents=True, exist_ok=True)
            args += ["-v", f"{Path(host).resolve()}:{cont}:rw"]
        for k, v in (env or {}).items():
            args += ["-e", f"{k}={v}"]
        args.append(image)
        args += cmd
        return self._run(args, timeout=timeout, tool=f"docker:{image}")

    # ---------- native ----------
    def native_run(self, cmd: list[str], timeout: int | None = None,
                   tool: str = "native", env: dict | None = None,
                   cwd: str | None = None) -> ToolRun:
        return self._run(cmd, timeout=timeout or self.default_timeout, tool=tool,
                         env=env, cwd=cwd)

    # ---------- core ----------
    def _run(self, args: list[str], timeout: int, tool: str,
             env: dict | None = None, cwd: str | None = None) -> ToolRun:
        run = ToolRun(tool=tool, started_at=now_iso())
        full_env = dict(os.environ)
        full_env.update(env or {})
        try:
            proc = subprocess.run(
                args, capture_output=True, text=True, timeout=timeout,
                env=full_env, cwd=cwd, encoding="utf-8", errors="replace",
            )
            run.exit_code = proc.returncode
            run.ended_at = now_iso()
            run.raw_output = ((proc.stdout or "") + "\n--stderr--\n" +
                              (proc.stderr or ""))[-4000:]
            if proc.returncode == 0:
                run.status = "ok"
            elif proc.returncode < 0:
                run.status = "failed"
                run.error = f"killed by signal {-proc.returncode}"
            else:
                run.status = "failed"
                # stderr 有内容时也可能不含真错误（如 ORT/JVM 把警告写满
                # stderr、真实 ERROR 在 stdout）：双通道各取尾部合并
                err_out = (proc.stdout or "").strip()[-1000:]
                err_err = (proc.stderr or "").strip()[-1000:]
                run.error = f"{err_out}\n--stderr--\n{err_err}".strip()[-2000:] or \
                    f"exit code {proc.returncode}"
        except subprocess.TimeoutExpired:
            run.status = "timeout"
            run.error = f"timeout after {timeout}s (killed)"
            run.ended_at = now_iso()
        except FileNotFoundError as e:
            run.status = "failed"
            run.error = f"executable not found: {e}"
            run.ended_at = now_iso()
        return run


def load_json(path: str | Path) -> Optional[Any]:
    p = Path(path)
    if not p.exists():
        return None
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
