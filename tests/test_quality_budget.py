# -*- coding: utf-8 -*-
"""质量预算棘轮与测试资产守卫。

方法来自本地两个项目：
  * perfara/tests/deep/empty_catch_budget_test.py —— 静默吞异常按文件锁定预算，
    只许减不许增，新增必须显式调高预算（进 review）；
  * weaknet/tools/check_all.py 的「测试资产登记 / 防死测试」—— 防止写了测试文件
    却没进执行链。
"""
from __future__ import annotations

import ast
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
TESTS = ROOT / "tests"

# 2026-12-22 实测基线：16 处 best-effort 静默清理。只许减，不许增。
SILENT_EXCEPT_BUDGET = {
    "sitecheck/cli.py": 2,
    "sitecheck/dns.py": 1,
    "sitecheck/domain.py": 1,
    "sitecheck/hosts.py": 3,
    "sitecheck/orchestrator.py": 1,
    "sitecheck/probe.py": 5,
    "sitecheck_gui/app.py": 3,
}


def _silent_except_counts() -> dict[str, int]:
    counts: dict[str, int] = {}
    for path in sorted(SRC.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        n = 0
        for node in ast.walk(tree):
            if not isinstance(node, ast.ExceptHandler):
                continue
            body = [stmt for stmt in node.body
                    if not (isinstance(stmt, ast.Expr)
                            and isinstance(stmt.value, ast.Constant)
                            and isinstance(stmt.value.value, str))]
            if not body or (len(body) == 1 and isinstance(body[0], ast.Pass)):
                n += 1
        if n:
            counts[path.relative_to(SRC).as_posix()] = n
    return counts


def test_silent_except_budget_ratchet():
    actual = _silent_except_counts()
    assert sum(actual.values()) <= sum(SILENT_EXCEPT_BUDGET.values()), actual
    for name, count in actual.items():
        assert count <= SILENT_EXCEPT_BUDGET.get(name, 0), (name, count)


def test_no_dead_test_files():
    """每个 test_*.py 都必须含真实用例，不能是写了却永不执行的死脚本。"""
    files = sorted(TESTS.glob("test_*.py"))
    assert len(files) >= 30
    for path in files:
        text = path.read_text(encoding="utf-8")
        assert re.search(r"^def test_|^    def test_|^@given\(", text, re.M), path.name


def test_tests_never_write_system_hosts():
    """静态守卫：测试代码不得直写真实系统 hosts，只能操作 tmp_path 里的替身。"""
    forbidden = re.compile(
        r"(HOSTS_PATH\s*\.\s*(write_|unlink|open)|"
        r"open\(\s*HOSTS_PATH\s*,|"
        r"os\.replace\([^)]*HOSTS_PATH)"
    )
    offenders = [p.name for p in sorted(TESTS.glob("*.py"))
                 if forbidden.search(p.read_text(encoding="utf-8"))]
    assert offenders == []
