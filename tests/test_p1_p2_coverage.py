# -*- coding: utf-8 -*-
"""P1/P2 新增代码边界分支覆盖，全部离线打桩。"""
from __future__ import annotations

import builtins
import ctypes
import os
import ssl
import sys
import types

import pytest

from sitecheck import familycheck, hosts, probe
from sitecheck import orchestrator as orch
from sitecheck.family import FamilyDomain
from sitecheck_gui import app as gui


def _patch_windll(monkeypatch, kernel):
    """注入假的 ctypes.windll，Linux 上 ctypes 无 windll 属性能照样打桩。"""
    monkeypatch.setattr(ctypes, "windll",
                        types.SimpleNamespace(kernel32=kernel), raising=False)


# ---------------------------------------------------------------- familycheck

def test_check_domain_deadline_truncation(monkeypatch):
    item = FamilyDomain("a.example", "A", "核心", True)
    monkeypatch.setattr(familycheck, "_sys_ips", lambda _d: ["1.2.3.4"])
    monkeypatch.setattr(familycheck, "_candidates", lambda _d, _s: ["1.2.3.4"])
    clock = iter([0.0, 100.0])
    monkeypatch.setattr(familycheck.time, "monotonic", lambda: next(clock))
    result = familycheck.check_domain(item, timeout=1.0)
    assert result.status == "unusable"


def test_check_domain_ip_error_is_ignored(monkeypatch):
    item = FamilyDomain("a.example", "A", "核心", True)
    monkeypatch.setattr(familycheck, "_sys_ips", lambda _d: ["1.2.3.4"])
    monkeypatch.setattr(familycheck, "_candidates", lambda _d, _s: ["1.2.3.4"])

    class BrokenFuture:
        def result(self, *_a, **_k):
            raise RuntimeError("ip boom")

    class FakePool:
        def __init__(self, *_a, **_k):
            pass

        def submit(self, *_a, **_k):
            return BrokenFuture()

        def shutdown(self, *_a, **_k):
            pass

    monkeypatch.setattr(familycheck, "ThreadPoolExecutor", FakePool)
    monkeypatch.setattr(familycheck, "wait",
                        lambda futures, **_k: (set(futures), set()))
    result = familycheck.check_domain(item, timeout=1.0)
    assert result.status == "unusable"


# ---------------------------------------------------------------- hosts

@pytest.mark.parametrize("reason,expected", [
    ("in-use", "占用"),
    ("need-admin", "NEED_ADMIN"),
])
def test_check_writable_permission(tmp_path, monkeypatch, reason, expected):
    """直接打桩 _blocked_reason 的分类结果，避免 Windows 错误码在 Linux 上语义不同。"""
    path = tmp_path / "hosts"
    path.write_text("", encoding="utf-8")
    monkeypatch.setattr(hosts, "_blocked_reason", lambda _e: reason)
    monkeypatch.setattr(builtins, "open",
                        lambda *_a, **_k: (_ for _ in ()).throw(PermissionError(13, "denied")))
    with pytest.raises(hosts.HostsError, match=expected):
        hosts._check_writable(path)


def test_check_writable_other_oserror(tmp_path, monkeypatch):
    path = tmp_path / "hosts"
    path.write_text("", encoding="utf-8")
    monkeypatch.setattr(builtins, "open",
                        lambda *_a, **_k: (_ for _ in ()).throw(OSError("other")))
    hosts._check_writable(path)          # 其它错误留给后续流程处理


def test_atomic_write_chmod_and_cleanup(tmp_path, monkeypatch):
    path = tmp_path / "hosts"
    path.write_text("old", encoding="utf-8")

    monkeypatch.setattr(hosts.os, "chmod",
                        lambda *_a, **_k: (_ for _ in ()).throw(OSError("no chmod")))
    hosts._atomic_write(path, b"new")
    assert path.read_bytes() == b"new"

    monkeypatch.setattr(hosts.os, "replace",
                        lambda *_a, **_k: (_ for _ in ()).throw(OSError("no replace")))
    monkeypatch.setattr(hosts.Path, "unlink",
                        lambda *_a, **_k: (_ for _ in ()).throw(OSError("no unlink")))
    with pytest.raises(OSError, match="no replace"):
        hosts._atomic_write(path, b"other")


# ---------------------------------------------------------------- orchestrator

def test_control_cancel_on_second_round(monkeypatch):
    monkeypatch.setattr(orch, "CONTROLS", [("a.example", "A"), ("b.example", "B")])
    monkeypatch.setattr(orch, "_control_ips", lambda *_a: ["1.2.3.4"])
    monkeypatch.setattr(orch.probemod, "tls_probe",
                        lambda *_a, **_k: type("T", (), {"handshake_ok": True})())
    state = {"n": 0}

    def should_stop():
        state["n"] += 1
        return state["n"] > 1

    rows = orch._check_control("example.com", 1.0, lambda *_a: None, "控制组",
                               should_stop=should_stop)
    assert isinstance(rows, list)


def test_ipv6_outbound_stop(monkeypatch):
    assert orch._check_ipv6_outbound(1.0, ["2001:4860:4860::8888"],
                                     should_stop=lambda: True) is False


def test_ipv6_refs_loop_stop(monkeypatch):
    monkeypatch.setattr(orch, "dnsmod", orch.dnsmod)
    monkeypatch.setattr(orch.dnsmod, "query_server",
                        lambda *_a: (_ for _ in ()).throw(AssertionError("不应继续解析")))
    monkeypatch.setattr(orch, "_all_resolved_ips", lambda _r: ["2001:4860::1"])
    monkeypatch.setattr(orch, "_resolve_all", lambda *_a: ([], []))
    monkeypatch.setattr(orch, "_check_control", lambda *_a, **_k: [])
    monkeypatch.setattr(orch, "collect_candidates", lambda *_a: [])
    monkeypatch.setattr(orch, "_check_ipv6_outbound", lambda *_a: None)
    # should_stop 在 analyze 开头放行一次，在 IPv6 对照循环内触发 break
    calls = {"n": 0}

    def stop():
        calls["n"] += 1
        return calls["n"] > 1

    rep = orch.analyze("example.com", should_stop=stop, total_timeout=None)
    assert rep.incomplete == "用户取消"


# ---------------------------------------------------------------- probe

def test_http_probe_socket_close_error(monkeypatch):
    class BadSock:
        def close(self):
            raise OSError("close failed")

    class BadCtx:
        def wrap_socket(self, *_a, **_k):
            raise ssl.SSLError("handshake failed")

    monkeypatch.setattr(probe, "_connect", lambda *_a: BadSock())
    monkeypatch.setattr(probe, "_make_context", lambda *_a, **_k: BadCtx())
    got = probe.http_probe("1.2.3.4", "example.com")
    assert "TLS 建立失败" in got.detail


# ---------------------------------------------------------------- GUI 控制台边界

def test_target_encoding_no_fd(monkeypatch):
    monkeypatch.delenv("MSYSTEM", raising=False)
    monkeypatch.delenv("WT_SESSION", raising=False)
    assert gui._target_encoding(None) == "utf-8"


def test_target_encoding_pipe(monkeypatch):
    import stat
    monkeypatch.delenv("MSYSTEM", raising=False)
    monkeypatch.delenv("WT_SESSION", raising=False)
    pipe = os.stat_result((stat.S_IFIFO | 0o600, 0, 0, 0, 0, 0, 0, 0, 0, 0))
    orig = gui.os.fstat
    monkeypatch.setattr(gui.os, "fstat", lambda fd: pipe if fd == 997 else orig(fd))
    assert gui._target_encoding(997) == "utf-8"


def test_target_encoding_fstat_error(monkeypatch):
    monkeypatch.delenv("MSYSTEM", raising=False)
    monkeypatch.delenv("WT_SESSION", raising=False)
    orig_fstat = gui.os.fstat
    monkeypatch.setattr(gui.os, "fstat",
                        lambda fd: (_ for _ in ()).throw(OSError("bad fd"))
                        if fd == 999 else orig_fstat(fd))
    assert gui._target_encoding(999) == "utf-8"


def test_target_encoding_codepage_error(monkeypatch):
    import stat
    monkeypatch.delenv("MSYSTEM", raising=False)
    monkeypatch.delenv("WT_SESSION", raising=False)
    char_dev = os.stat_result((stat.S_IFCHR | 0o600, 0, 0, 0, 0, 0, 0, 0, 0, 0))
    monkeypatch.setattr(gui.os, "fstat", lambda _fd: char_dev)

    class Kernel:
        def GetConsoleOutputCP(self):
            raise RuntimeError("no console")

    _patch_windll(monkeypatch, Kernel())
    assert gui._target_encoding(1) == "mbcs"


def test_attach_console_fdopen_and_import_error(monkeypatch):
    if os.name != "nt":
        return

    class Kernel:
        handles = [-10]

        def AttachConsole(self, _arg):
            return 1

        def GetStdHandle(self, _handle):
            return self.handles.pop(0) if self.handles else 0

    _patch_windll(monkeypatch, Kernel())
    monkeypatch.setitem(sys.modules, "msvcrt",
                        types.SimpleNamespace(open_osfhandle=lambda fd, mode: fd))
    monkeypatch.setattr(gui.os, "fdopen",
                        lambda *_a, **_k: (_ for _ in ()).throw(OSError("bad fd")))
    gui._attach_console()

    monkeypatch.setitem(sys.modules, "msvcrt", None)
    gui._attach_console()
