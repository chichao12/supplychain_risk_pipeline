# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 chichao_12
"""扫描工具适配器集合。"""
from .base import AdapterContext, AdapterResult, BaseAdapter  # noqa: F401
from .cloc import ClocAdapter  # noqa: F401
from .cdxgen import CdxgenAdapter  # noqa: F401
from .depscan import DepscanAdapter  # noqa: F401
from .gitleaks import GitleaksAdapter  # noqa: F401
from .osv import OsvAdapter  # noqa: F401
from .ort_advise import OrtAdviseAdapter  # noqa: F401
from .ort_analyzer import OrtAnalyzerAdapter  # noqa: F401
