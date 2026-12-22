# -*- coding: utf-8 -*-
"""hosts 深层分支：平台分派、备份还原异常、占用识别、提权。"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from sitecheck import hosts


class DummyProc:
    def __init__(self, rc=0, out=b"", err=b""):
        self.returncode = rc
        self.stdout = out
        self.stderr = err


def test_platform_and_blocked_reason(monkeypatch):
    monkeypatch.setattr(hosts, "_platform_name", lambda: "linux")
    assert hosts._platform_name() == "linux"

    monkeypatch.setattr(hosts, "is_admin", lambda: True)
    err = PermissionError("busy")
    err.winerror = 5
    assert hosts._blocked_reason(err) == "in-use"
    err.winerror = 1
    assert hosts._blocked_reason(err) == "need-admin"
    err.winerror = 32
    assert hosts._blocked_reason(err) == "in-use"

    monkeypatch.setattr(hosts, "is_admin", lambda: False)
    err2 = PermissionError("no admin")
    err2.winerror = None
    err2.errno = 16
    assert hosts._blocked_reason(err2) == "in-use"
    err2.errno = 13
    assert hosts._blocked_reason(err2) == "need-admin"
    monkeypatch.setattr(hosts, "is_admin", lambda: True)
    assert hosts._blocked_reason(err2) == "in-use"
    err2.errno = 1
    assert hosts._blocked_reason(err2) == "need-admin"


def test_parse_guards(tmp_path, monkeypatch):
    def boom(_path):
        raise OSError("gone")

    monkeypatch.setattr(hosts, "read_text", boom)
    assert hosts.parse_entries(tmp_path / "hosts") == []
    assert hosts.plan("example.com", ["1.2.3.4"], tmp_path / "hosts") == (
        [], ["1.2.3.4    example.com"])

    monkeypatch.undo()
    path = tmp_path / "hosts"
    path.write_text(
        "not an ip here\n"
        "999.999.999.999 bad.example\n"
        "1.2.3.4 good.example\n",
        encoding="utf-8",
    )
    entries = hosts.parse_entries(path)
    assert [e["host"] for e in entries] == ["good.example"]
    assert hosts._is_mapping_for("1.2.3.4 good.example", "good.example") is True
    assert hosts._is_mapping_for("1.2.3.4 other.example", "good.example") is False
    assert hosts._is_mapping_for("   ", "good.example") is False
    assert hosts._is_mapping_for("1.2.3.4", "good.example") is False


def test_backup_collision_and_prune(tmp_path, monkeypatch):
    class Stamp:
        def strftime(self, _fmt):
            return "20260101-000000-000001"

    monkeypatch.setattr(hosts, "datetime", type("D", (), {"now": staticmethod(lambda: Stamp())}))
    (tmp_path / "hosts-20260101-000000-000001.bak").write_text("a", encoding="utf-8")
    (tmp_path / "hosts-20260101-000000-000001-1.bak").write_text("b", encoding="utf-8")
    assert hosts._new_backup_path(tmp_path).name == (
        "hosts-20260101-000000-000001-2.bak")

    monkeypatch.setattr(hosts, "backup_dir", lambda: tmp_path)
    assert hosts.list_backups()  # 目录存在

    old = tmp_path / "hosts-20260101-000000-000001.bak"
    hosts._prune_backups(tmp_path, keep=[old])
    assert old.exists()  # keep 里的文件不被裁剪

    def fail_unlink(self, *a, **k):
        raise OSError("locked")

    monkeypatch.setattr(Path, "unlink", fail_unlink)
    hosts._prune_backups(tmp_path)  # OSError 被吞掉，不外抛

    monkeypatch.setattr(hosts, "backup_dir", lambda: tmp_path / "none")
    assert hosts.list_backups() == []


def test_restore_failures(tmp_path, monkeypatch):
    missing = tmp_path / "missing.bak"
    with pytest.raises(hosts.HostsError):
        hosts.restore(missing, tmp_path / "hosts")

    src = tmp_path / "src.bak"
    src.write_text("old", encoding="utf-8")
    path = tmp_path / "hosts"
    path.write_text("new", encoding="utf-8")

    def bad_backup(*_a, **_k):
        raise OSError("no space")

    monkeypatch.setattr(hosts, "backup", bad_backup)
    with pytest.raises(hosts.HostsError, match="还原前备份失败"):
        hosts.restore(src, path)

    monkeypatch.setattr(hosts, "backup", lambda *_a, **_k: path)
    monkeypatch.setattr(hosts, "_atomic_write", lambda *_a, **_k: (_ for _ in ()).throw(
        PermissionError("denied")))
    with pytest.raises(hosts.HostsError, match="NEED_ADMIN"):
        hosts.restore(src, path)

    monkeypatch.setattr(hosts, "_atomic_write", lambda *_a, **_k: (_ for _ in ()).throw(
        OSError("disk")))
    with pytest.raises(hosts.HostsError, match="还原失败"):
        hosts.restore(src, path)

    monkeypatch.setattr(hosts, "_atomic_write", lambda a, b: a.write_bytes(b))
    msg = hosts.restore(src, path)
    assert "已从" in msg


def test_apply_failures(tmp_path, monkeypatch):
    path = tmp_path / "hosts"

    def bad_read(*_a, **_k):
        raise OSError("cannot read")

    monkeypatch.setattr(hosts, "read_text", bad_read)
    with pytest.raises(hosts.HostsError, match="读取 hosts 失败"):
        hosts.apply("example.com", ["1.2.3.4"], path)

    monkeypatch.undo()
    path.write_text("1.2.3.4 example.com\n\n\n", encoding="utf-8")
    monkeypatch.setattr(hosts, "backup", lambda *_a, **_k: (_ for _ in ()).throw(
        OSError("backup failed")))
    with pytest.raises(hosts.HostsError, match="备份失败"):
        hosts.apply("example.com", ["1.2.3.4"], path)

    monkeypatch.undo()
    monkeypatch.setattr(hosts, "backup", lambda *_a, **_k: tmp_path / "bak")
    monkeypatch.setattr(hosts, "_blocked_reason", lambda _e: "in-use")
    monkeypatch.setattr(hosts, "_atomic_write",
                        lambda *_a, **_k: (_ for _ in ()).throw(PermissionError("locked")))
    with pytest.raises(hosts.HostsError, match="被其他程序占用"):
        hosts.apply("example.com", ["1.2.3.4"], path)

    monkeypatch.setattr(Path, "unlink", lambda self, **_k: (_ for _ in ()).throw(OSError("x")))
    monkeypatch.setattr(hosts, "_blocked_reason", lambda _e: "need-admin")
    with pytest.raises(hosts.HostsError, match="NEED_ADMIN"):
        hosts.apply("example.com", ["1.2.3.4"], path)

    monkeypatch.setattr(hosts, "_atomic_write",
                        lambda *_a, **_k: (_ for _ in ()).throw(OSError("full")))
    with pytest.raises(hosts.HostsError, match="写入失败"):
        hosts.apply("example.com", ["1.2.3.4"], path)

    monkeypatch.undo()
    msg, _bak = hosts.apply("example.com", ["1.2.3.4"], path)
    assert "已写入" in msg
    assert host_lines(path) == ["1.2.3.4    example.com"]


def host_lines(path: Path) -> list[str]:
    return [line for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def test_flush_dns_branches(monkeypatch):
    monkeypatch.setattr(hosts, "_is_windows", lambda: True)
    monkeypatch.setattr(hosts.subprocess, "run", lambda *_a, **_k: DummyProc(
        0, "中文".encode("gbk"), b""))
    assert hosts.flush_dns() == (True, "中文")

    monkeypatch.setattr(hosts.subprocess, "run", lambda *_a, **_k: DummyProc(
        1, b"\xff\xfe", b""))
    ok, detail = hosts.flush_dns()
    assert ok is False and detail

    def boom(*_a, **_k):
        raise subprocess.TimeoutExpired("ipconfig", 25)

    monkeypatch.setattr(hosts.subprocess, "run", boom)
    ok, detail = hosts.flush_dns()
    assert ok is False and "ipconfig" in detail

    monkeypatch.setattr(hosts, "_is_windows", lambda: False)
    monkeypatch.setattr(hosts, "_platform_name", lambda: "darwin")
    seen = []

    def darwin(cmd, **_k):
        seen.append(cmd[0])
        return DummyProc(0 if cmd[0] == "dscacheutil" else 1)

    monkeypatch.setattr(hosts.subprocess, "run", darwin)
    ok, detail = hosts.flush_dns()
    assert ok is True and "dscacheutil" in detail

    monkeypatch.setattr(hosts, "_platform_name", lambda: "linux")
    monkeypatch.setattr(hosts.subprocess, "run", lambda *_a, **_k: DummyProc(1))
    ok, detail = hosts.flush_dns()
    assert ok is True and "无需刷新" in detail

    monkeypatch.setattr(hosts.subprocess, "run", boom)
    ok, detail = hosts.flush_dns()
    assert ok is True and "无需刷新" in detail


def test_admin_and_relaunch(monkeypatch):
    monkeypatch.setattr(hosts, "_is_windows", lambda: False)
    monkeypatch.setattr(os, "geteuid", lambda: 0, raising=False)
    assert hosts.is_admin() is True

    monkeypatch.setattr(hosts, "_is_windows", lambda: True)
    ctypes_mod = type(sys)("ctypes")
    ctypes_mod.windll = type("W", (), {"shell32": type("S", (), {
        "IsUserAnAdmin": staticmethod(lambda: 1),
        "ShellExecuteW": staticmethod(lambda *_a: 33),
    })()})()
    monkeypatch.setitem(sys.modules, "ctypes", ctypes_mod)
    assert hosts.is_admin() is True
    assert hosts.relaunch_as_admin(["hosts", "--write"]) is True

    ctypes_mod.windll = type("W", (), {"shell32": type("S", (), {
        "IsUserAnAdmin": staticmethod(lambda: (_ for _ in ()).throw(RuntimeError("x"))),
        "ShellExecuteW": staticmethod(lambda *_a: (_ for _ in ()).throw(RuntimeError("x"))),
    })()})()
    monkeypatch.setitem(sys.modules, "ctypes", ctypes_mod)
    assert hosts.is_admin() is False
    assert hosts.relaunch_as_admin(["hosts"]) is False

    monkeypatch.setattr(hosts, "_is_windows", lambda: False)
    assert hosts.relaunch_as_admin(["hosts"]) is False
    assert "sudo" in hosts.admin_hint("check example.com")

    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", "/opt/app/sitecheck.exe")
    exe, params = hosts.relaunch_target(["hosts", "--write"])
    assert exe == "/opt/app/sitecheck.exe" and "--write" in params

    monkeypatch.setattr(sys, "frozen", False, raising=False)
    monkeypatch.setattr(sys, "executable", "/opt/app/sitecheck-gui.exe")
    monkeypatch.setattr(hosts, "_is_windows", lambda: True)
    monkeypatch.setattr(Path, "exists", lambda self: self.name == "sitecheck.exe")
    exe, params = hosts.relaunch_target(["hosts"])
    assert exe.endswith("sitecheck.exe") and "--write" not in params

    monkeypatch.setattr(sys, "executable", "/opt/app/python.exe")
    exe, params = hosts.relaunch_target(["hosts"])
    assert exe == "/opt/app/python.exe" and "-m" in params


def test_hosts_small_branches(tmp_path, monkeypatch):
    assert hosts._platform_name() == sys.platform
    monkeypatch.setattr(hosts, "_is_windows", lambda: False)
    assert hosts.default_hosts_path() == Path("/etc/hosts")
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    assert hosts.backup_dir() == tmp_path / "xdg" / "sitecheck" / "backups"

    assert hosts.detect_encoding(b"\xef\xbb\xbfhello") == "utf-8-sig"
    assert hosts.detect_encoding(b"hello") == "utf-8"

    path = tmp_path / "hosts"
    path.write_text("\n# comment\n1.2.3.4 good.example\n", encoding="utf-8")
    assert hosts.parse_entries(path)[0]["host"] == "good.example"
    assert hosts.find_entries("GOOD.example", path) == [(3, "1.2.3.4")]

    assert hosts.validate_ips(["", " 1.2.3.4 "]) == ["1.2.3.4"]
    with pytest.raises(hosts.HostsError, match="非法 IP"):
        hosts.validate_ips(["not-an-ip"])
    with pytest.raises(hosts.HostsError, match="没有可写入"):
        hosts.validate_ips(["", "  "])

    monkeypatch.setattr(hosts, "_is_windows", lambda: True)
    assert "管理员" in hosts.admin_hint("check example.com")
