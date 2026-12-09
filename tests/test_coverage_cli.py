# -*- coding: utf-8 -*-
"""CLI 分支覆盖：全部用假数据和假函数，不发网络、不改真实 hosts。"""
from __future__ import annotations

import sys
from argparse import Namespace
from pathlib import Path

import pytest

from sitecheck import cli
from sitecheck.exitcodes import EXIT_IO
from sitecheck.models import (
    Layer,
    Report,
    Verdict,
)


def parse(*argv: str) -> Namespace:
    return cli.build_parser().parse_args(list(argv))


def make_report(domain: str = "example.com", **kwargs) -> Report:
    defaults = dict(domain=domain, time="2026-01-01 00:00", version="2.0.5")
    defaults.update(kwargs)
    return Report(**defaults)


# ------------------------------------------------------------ 控制台 helper

def test_enable_ansi_no_stream(monkeypatch):
    monkeypatch.setattr(cli, "_stream", lambda _name: None)
    assert cli._enable_ansi() is False


def test_enable_ansi_non_tty(monkeypatch):
    class Stream:
        def isatty(self):
            return False
    monkeypatch.setattr(cli, "_stream", lambda _name: Stream())
    assert cli._enable_ansi() is False


def test_enable_ansi_posix(monkeypatch):
    class Stream:
        def isatty(self):
            return True
    monkeypatch.setattr(cli, "_stream", lambda _name: Stream())
    monkeypatch.setattr(cli.os, "name", "posix")
    assert cli._enable_ansi() is True


def test_enable_ansi_windows_sets_console_mode(monkeypatch):
    class Stream:
        def isatty(self):
            return True

    class Kernel:
        def GetStdHandle(self, _n):
            return 7

        def GetConsoleMode(self, _handle, mode):
            mode.value = 1
            return True

        def SetConsoleMode(self, handle, mode):
            assert handle == 7 and mode == 5
            return True

    class Mode:
        value = 0

    class Ctypes:
        class windll:
            kernel32 = Kernel()

        c_uint32 = Mode
        byref = staticmethod(lambda x: x)

    monkeypatch.setattr(cli, "_stream", lambda _name: Stream())
    monkeypatch.setattr(cli.os, "name", "nt")
    monkeypatch.setitem(sys.modules, "ctypes", Ctypes)
    assert cli._enable_ansi() is True


def test_enable_ansi_windows_failure_and_exception(monkeypatch):
    class Stream:
        def isatty(self):
            return True

    class KernelFail:
        def GetStdHandle(self, _n):
            return 7

        def GetConsoleMode(self, _handle, _mode):
            return False

        def SetConsoleMode(self, *_a):
            raise AssertionError("should not be called")

    class Ctypes:
        class windll:
            kernel32 = KernelFail()

        c_uint32 = int
        byref = staticmethod(lambda x: x)

    monkeypatch.setattr(cli, "_stream", lambda _name: Stream())
    monkeypatch.setattr(cli.os, "name", "nt")
    monkeypatch.setitem(sys.modules, "ctypes", Ctypes)
    assert cli._enable_ansi() is False

    monkeypatch.setitem(sys.modules, "ctypes", None)
    assert cli._enable_ansi() is False


def test_style_wrappers():
    style = cli.Style(True)
    assert style.dim("x") == "\033[2mx\033[0m"
    assert style.bold("x") == "\033[1mx\033[0m"
    assert style.green("x") == "\033[32mx\033[0m"
    assert style.red("x") == "\033[31mx\033[0m"
    assert style.yellow("x") == "\033[33mx\033[0m"
    assert style.blue("x") == "\033[36mx\033[0m"
    assert cli.Style(False).bold("x") == "x"


def test_reconfigure_streams_and_progress(monkeypatch):
    calls = []

    class Stream:
        def reconfigure(self, **kwargs):
            calls.append(kwargs)

        def write(self, text):
            calls.append(text)

        def flush(self):
            calls.append("flush")

    monkeypatch.setattr(cli, "_stream", lambda name: Stream() if name == "stderr" else None)
    cli._reconfigure_streams()
    assert calls == [{"errors": "replace"}]

    calls.clear()
    progress = cli._make_progress(cli.Style(False), quiet=False)
    progress("阶段", "第一条", 1, 2)
    progress("阶段", "第二条", 2, 2)
    progress("阶段", "无总数", 0, 0)
    assert any("阶段" in str(c) for c in calls)
    assert any("第一条" in str(c) for c in calls)
    assert any("无总数" in str(c) for c in calls)

    calls.clear()
    quiet = cli._make_progress(cli.Style(False), quiet=True)
    quiet("阶段", "消息", 1, 1)
    assert calls == []


def test_progress_handles_missing_stream_and_flush_error(monkeypatch):
    class BrokenStream:
        def write(self, _text):
            pass

        def flush(self):
            raise OSError("broken")

    monkeypatch.setattr(cli, "_stream", lambda _name: BrokenStream())
    cli._make_progress(cli.Style(False), False)("阶段", "消息", 1, 1)
    monkeypatch.setattr(cli, "_stream", lambda _name: object())
    cli._make_progress(cli.Style(False), False)("阶段", "消息", 1, 1)


def test_reconfigure_stream_ignores_error(monkeypatch):
    class Stream:
        def reconfigure(self, **_kwargs):
            raise OSError("nope")

    monkeypatch.setattr(cli, "_stream", lambda _name: Stream())
    cli._reconfigure_streams()


def test_confirm_paths(monkeypatch):
    monkeypatch.setattr(sys, "stdin", None)
    assert cli._confirm(cli.Style(False)) is True

    class FakeStdin:
        def readline(self):
            return ""

    monkeypatch.setattr(sys, "stdin", FakeStdin())
    monkeypatch.setattr("builtins.input", lambda _prompt: " YES ")
    assert cli._confirm(cli.Style(False)) is True
    monkeypatch.setattr("builtins.input", lambda _prompt: "n")
    assert cli._confirm(cli.Style(False)) is False
    monkeypatch.setattr("builtins.input", lambda _prompt: (_ for _ in ()).throw(EOFError()))
    assert cli._confirm(cli.Style(False)) is False


# ------------------------------------------------------------ cmd_check

def test_cmd_check_missing_and_invalid_domain(monkeypatch, capsys):
    assert cli.cmd_check(parse("check")) == 2
    assert "缺少域名" in capsys.readouterr().out
    assert cli.cmd_check(parse("check", "bad_domain")) == 2
    assert "格式不正确" in capsys.readouterr().out


def test_cmd_check_success_outputs_and_cli_hint(monkeypatch, tmp_path, capsys):
    rep = make_report(verdict=Verdict(layer=Layer.SUCCESS, headline="OK",
                                      cli_hint="sitecheck example.com"))
    monkeypatch.setattr(cli.orchestrator, "analyze", lambda *a, **k: rep)
    monkeypatch.setattr(cli.rendermod, "render_markdown", lambda _r: "报告正文")
    md, js, html = (tmp_path / f"out.{x}" for x in ("md", "json", "html"))
    args = parse("check", "example.com", "--report", str(md), "--json", str(js),
                 "--html", str(html))
    assert cli.cmd_check(args) == 0
    out = capsys.readouterr().out
    assert "报告正文" in out and "命令行提示" in out
    assert md.read_text(encoding="utf-8") == "报告正文"
    assert js.exists() and html.exists()


def test_cmd_check_quiet_skips_hint(monkeypatch, capsys):
    rep = make_report(verdict=Verdict(layer=Layer.SUCCESS, headline="OK",
                                      cli_hint="运行某命令"))
    monkeypatch.setattr(cli.orchestrator, "analyze", lambda *a, **k: rep)
    monkeypatch.setattr(cli.rendermod, "render_markdown", lambda _r: "正文")
    assert cli.cmd_check(parse("check", "example.com", "--quiet")) == 0
    assert "运行某命令" not in capsys.readouterr().out


def test_cmd_check_output_failure_returns_io(monkeypatch, tmp_path):
    rep = make_report(verdict=Verdict(layer=Layer.SUCCESS, headline="OK"))
    monkeypatch.setattr(cli.orchestrator, "analyze", lambda *a, **k: rep)
    monkeypatch.setattr(cli.rendermod, "render_markdown", lambda _r: "正文")
    monkeypatch.setattr(Path, "write_text", lambda *_a, **_k: (_ for _ in ()).throw(
        OSError("disk full")))
    assert cli.cmd_check(parse("check", "example.com", "--report", str(tmp_path / "x"))) == EXIT_IO


def test_cmd_check_watch_branches(monkeypatch, capsys):
    captured = {}

    def fake_watch(domain, analyze, **kwargs):
        captured.update(domain=domain, kwargs=kwargs)
        return 7

    monkeypatch.setattr(cli.watchmod, "run", fake_watch)
    assert cli.cmd_check(parse("check", "example.com", "--watch", "--apply-hosts")) == 2
    assert "不支持" in capsys.readouterr().out
    assert cli.cmd_check(parse("check", "example.com", "--watch", "--interval", "3",
                               "--count", "2", "--confirm", "3", "--watch-json", "w.json")) == 7
    assert captured["domain"] == "example.com"
    assert captured["kwargs"]["interval"] == 3
    assert captured["kwargs"]["count"] == 2
    assert captured["kwargs"]["confirm"] == 3


def test_cmd_check_apply_hosts_dispatch(monkeypatch):
    rep = make_report()
    monkeypatch.setattr(cli.orchestrator, "analyze", lambda *a, **k: rep)
    monkeypatch.setattr(cli.rendermod, "render_markdown", lambda _r: "正文")
    monkeypatch.setattr(cli, "_apply_hosts_flow", lambda *_a: 11)
    assert cli.cmd_check(parse("check", "example.com", "--apply-hosts", "--quiet")) == 11


def test_cmd_check_profile_dispatch(monkeypatch):
    monkeypatch.setattr(cli, "_profile_flow", lambda *_a: 13)
    assert cli.cmd_check(parse("check", "--profile", "github")) == 13


# ------------------------------------------------------------ profile

def test_profile_flow_unknown_and_apply_hosts(monkeypatch, capsys):
    monkeypatch.setattr(cli.profilemod, "available_profiles", lambda: ["github"])
    assert cli.cmd_check(parse("check", "--profile", "nope")) == 2
    assert "未知画像" in capsys.readouterr().out
    assert cli.cmd_check(parse("check", "--profile", "github", "--apply-hosts")) == 2
    assert "不支持" in capsys.readouterr().out


def test_profile_flow_success_and_value_error(monkeypatch, tmp_path, capsys):
    class Result:
        name = "github"

    monkeypatch.setattr(cli.profilemod, "available_profiles", lambda: ["github"])
    monkeypatch.setattr(cli.profilemod, "run", lambda *_a, **_k: Result())
    monkeypatch.setattr(cli.profilemod, "render_text", lambda _r: "画像正文")
    monkeypatch.setattr(cli.profilemod, "render_json", lambda _r: "{}")
    monkeypatch.setattr(cli.profilemod, "render_html", lambda _r: "<b>画像</b>")
    monkeypatch.setattr(cli.profilemod, "exit_code_for_profile", lambda _r: 0)
    files = [tmp_path / f"p.{x}" for x in ("md", "json", "html")]
    args = parse("check", "--profile", "github", "--report", str(files[0]),
                 "--json", str(files[1]), "--html", str(files[2]))
    assert cli.cmd_check(args) == 0
    assert "画像正文" in capsys.readouterr().out
    assert all(p.exists() for p in files)

    def raise_value(*_a, **_k):
        raise ValueError("画像参数错误")

    monkeypatch.setattr(cli.profilemod, "run", raise_value)
    assert cli.cmd_check(parse("check", "--profile", "github")) == 2
    assert "画像参数错误" in capsys.readouterr().out


def test_profile_flow_output_failure(monkeypatch, tmp_path):
    class Result:
        name = "github"

    monkeypatch.setattr(cli.profilemod, "available_profiles", lambda: ["github"])
    monkeypatch.setattr(cli.profilemod, "run", lambda *_a, **_k: Result())
    monkeypatch.setattr(cli.profilemod, "render_text", lambda _r: "正文")
    monkeypatch.setattr(cli.profilemod, "render_json", lambda _r: "{}")
    monkeypatch.setattr(cli.profilemod, "render_html", lambda _r: "<b>x</b>")
    monkeypatch.setattr(cli.profilemod, "exit_code_for_profile", lambda _r: 0)
    monkeypatch.setattr(Path, "write_text", lambda *_a, **_k: (_ for _ in ()).throw(
        OSError("write failed")))
    assert cli.cmd_check(parse("check", "--profile", "github", "--report",
                               str(tmp_path / "x.md"))) == EXIT_IO


# ------------------------------------------------------------ hosts 流程

def test_apply_hosts_flow_no_verdict_or_ips(capsys):
    assert cli._apply_hosts_flow(make_report(), parse("check", "example.com"),
                                 cli.Style(False)) == 1
    assert "没有可用结论" in capsys.readouterr().out
    rep = make_report(verdict=Verdict(layer=Layer.UNKNOWN, headline="?"))
    assert cli._apply_hosts_flow(rep, parse("check", "example.com"),
                                 cli.Style(False)) == 1
    assert "没有可用于写入" in capsys.readouterr().out


def test_apply_hosts_flow_invalid_ip_and_plan(monkeypatch, capsys):
    from sitecheck.hosts import HostsError

    rep = make_report(verdict=Verdict(layer=Layer.UNKNOWN, headline="?",
                                      hosts_entry_ips=["1.2.3.4"]))
    monkeypatch.setattr(cli.hostsmod, "validate_ips", lambda _ips: (_ for _ in ()).throw(
        HostsError("非法 IP")))
    assert cli._apply_hosts_flow(rep, parse("check", "example.com"), cli.Style(False)) == 1
    assert "非法 IP" in capsys.readouterr().out

    monkeypatch.setattr(cli.hostsmod, "validate_ips", lambda ips: ips)
    monkeypatch.setattr(cli.hostsmod, "plan", lambda *_a: ([(3, "old")], ["new"]))
    monkeypatch.setattr(cli.hostsmod, "apply", lambda *_a: (_ for _ in ()).throw(
        HostsError("NEED_ADMIN")))
    assert cli._apply_hosts_flow(rep, parse("check", "example.com"), cli.Style(False)) == 1
    assert "管理员权限" in capsys.readouterr().out


def test_apply_hosts_flow_apply_error_and_success(monkeypatch, capsys):
    from sitecheck.hosts import HostsError

    rep = make_report(verdict=Verdict(layer=Layer.UNKNOWN, headline="?",
                                      hosts_entry_ips=["1.2.3.4"]))
    monkeypatch.setattr(cli.hostsmod, "validate_ips", lambda ips: ips)
    monkeypatch.setattr(cli.hostsmod, "plan", lambda *_a: ([], []))
    monkeypatch.setattr(cli.hostsmod, "apply", lambda *_a: (_ for _ in ()).throw(
        HostsError("写入失败")))
    assert cli._apply_hosts_flow(rep, parse("check", "example.com"), cli.Style(False)) == 1
    assert "写入失败" in capsys.readouterr().out

    backups = [None]
    monkeypatch.setattr(cli.hostsmod, "apply", lambda *_a: ("已写入", backups[0]))
    monkeypatch.setattr(cli.hostsmod, "flush_dns", lambda: (False, "刷新失败"))
    assert cli._apply_hosts_flow(rep, parse("check", "example.com"), cli.Style(False)) == 0
    out = capsys.readouterr().out
    assert "写入成功" in out and "刷新失败" in out

    backups[0] = (Path("bak-1"),)
    assert cli._apply_hosts_flow(rep, parse("check", "example.com"), cli.Style(False)) == 0
    assert "备份文件" in capsys.readouterr().out


def test_hosts_write_branches(monkeypatch, capsys):
    from sitecheck.hosts import HostsError

    assert cli._hosts_write("", ["1.2.3.4"], cli.Style(False)) == 2
    assert "域名无效" in capsys.readouterr().out

    monkeypatch.setattr(cli.hostsmod, "validate_ips", lambda _ips: (_ for _ in ()).throw(
        HostsError("非法 IP")))
    assert cli._hosts_write("example.com", ["1.2.3.4"], cli.Style(False)) == 1
    assert "非法 IP" in capsys.readouterr().out

    monkeypatch.setattr(cli.hostsmod, "validate_ips", lambda ips: ips)
    monkeypatch.setattr(cli.hostsmod, "plan", lambda *_a: ([(1, "old")], ["new"]))
    monkeypatch.setattr(cli.hostsmod, "apply", lambda *_a: (_ for _ in ()).throw(
        HostsError("NEED_ADMIN")))
    assert cli._hosts_write("example.com", ["1.2.3.4"], cli.Style(False)) == 1
    assert "管理员" in capsys.readouterr().out

    monkeypatch.setattr(cli.hostsmod, "apply", lambda *_a: (_ for _ in ()).throw(
        HostsError("其他错误")))
    assert cli._hosts_write("example.com", ["1.2.3.4"], cli.Style(False)) == 1
    assert "其他错误" in capsys.readouterr().out

    monkeypatch.setattr(cli.hostsmod, "apply", lambda *_a: ("写入成功", Path("bak")))
    monkeypatch.setattr(cli.hostsmod, "flush_dns", lambda: (True, "成功"))
    assert cli._hosts_write("example.com", ["1.2.3.4"], cli.Style(False)) == 0
    out = capsys.readouterr().out
    assert "备份文件" in out and "DNS 缓存刷新" in out


# ------------------------------------------------------------ cmd_hosts

def test_cmd_hosts_restore_branches(monkeypatch, capsys):
    from sitecheck.hosts import HostsError

    monkeypatch.setattr(cli.hostsmod, "list_backups", lambda: [])
    assert cli.cmd_hosts(parse("hosts", "--restore", "0")) == 1
    assert "没有可用的备份" in capsys.readouterr().out

    monkeypatch.setattr(cli.hostsmod, "list_backups", lambda: [Path("b0")])
    assert cli.cmd_hosts(parse("hosts", "--restore", "3")) == 2
    assert "超出范围" in capsys.readouterr().out

    monkeypatch.setattr(cli.hostsmod, "restore", lambda *_a: (_ for _ in ()).throw(
        HostsError("NEED_ADMIN")))
    assert cli.cmd_hosts(parse("hosts", "--restore")) == 1
    assert "管理员权限" in capsys.readouterr().out

    monkeypatch.setattr(cli.hostsmod, "restore", lambda *_a: (_ for _ in ()).throw(
        HostsError("还原失败")))
    assert cli.cmd_hosts(parse("hosts", "--restore")) == 1
    assert "还原失败" in capsys.readouterr().out

    monkeypatch.setattr(cli.hostsmod, "restore", lambda *_a: "已还原")
    assert cli.cmd_hosts(parse("hosts", "--restore")) == 0
    assert "已还原" in capsys.readouterr().out


def test_cmd_hosts_backups_audit_and_list(monkeypatch, capsys):
    monkeypatch.setattr(cli.hostsmod, "list_backups", lambda: [])
    assert cli.cmd_hosts(parse("hosts", "--backups")) == 0
    assert "没有备份" in capsys.readouterr().out

    monkeypatch.setattr(cli.hostsmod, "list_backups", lambda: [Path("b0"), Path("b1")])
    assert cli.cmd_hosts(parse("hosts", "--backups")) == 0
    out = capsys.readouterr().out
    assert "[0]" in out and "sitecheck hosts --restore 0" in out

    monkeypatch.setattr(cli.auditmod, "run", lambda **_k: [{"host": "x"}])
    monkeypatch.setattr(cli.auditmod, "render", lambda _rows: "体检结果")
    assert cli.cmd_hosts(parse("hosts", "--audit")) == 0
    assert "体检结果" in capsys.readouterr().out

    monkeypatch.setattr(cli.hostsmod, "parse_entries", lambda: [])
    assert cli.cmd_hosts(parse("hosts")) == 0
    assert "没有任何映射" in capsys.readouterr().out

    monkeypatch.setattr(cli.hostsmod, "parse_entries", lambda: [
        {"line": 1, "ip": "1.2.3.4", "host": "a.com"},
        {"line": 2, "ip": "1.2.3.4", "host": "b.com"},
    ])
    assert cli.cmd_hosts(parse("hosts")) == 0
    out = capsys.readouterr().out
    assert "2 条映射 / 2 个域名" in out and "b.com" in out


def test_cmd_hosts_write_dispatch(monkeypatch, capsys):
    monkeypatch.setattr(cli, "_hosts_write", lambda domain, ips, style: (
        print(domain, ips), 5)[1])
    assert cli.cmd_hosts(parse("hosts", "--write", "example.com", "--ip", "1.2.3.4")) == 5
    assert "example.com" in capsys.readouterr().out


def test_cmd_dns_bench_success_and_json_failure(monkeypatch, tmp_path, capsys):
    rows = [{"ip": "1.1.1.1"}]
    monkeypatch.setattr(cli.dnsbench, "run", lambda **_k: rows)
    monkeypatch.setattr(cli.dnsbench, "render", lambda _rows: "DNS 基准")
    monkeypatch.setattr(cli.dnsbench, "to_json", lambda _rows: "[]")
    out = tmp_path / "bench.json"
    assert cli.cmd_dns_bench(parse("dns-bench", "--json", str(out))) == 0
    assert "DNS 基准" in capsys.readouterr().out
    assert out.read_text(encoding="utf-8") == "[]"

    monkeypatch.setattr(Path, "write_text", lambda *_a, **_k: (_ for _ in ()).throw(
        OSError("写失败")))
    assert cli.cmd_dns_bench(parse("dns-bench", "--json", str(out))) == 1
    assert "JSON 写入失败" in capsys.readouterr().out


# ------------------------------------------------------------ family

def _family_report(fixable: list) -> object:
    class FamilyReport:
        name = "github"

    obj = FamilyReport()
    obj.fixable = fixable
    return obj


def test_cmd_family_unknown(monkeypatch, capsys):
    monkeypatch.setattr(cli.familymod, "domains_for", lambda _n: [])
    monkeypatch.setattr(cli.familymod, "available_families", lambda: ["github"])
    assert cli.cmd_family(parse("family", "nope")) == 2
    assert "未知服务" in capsys.readouterr().out


def test_cmd_family_outputs(monkeypatch, tmp_path, capsys):
    rep = _family_report([])
    monkeypatch.setattr(cli.familymod, "domains_for", lambda _n: ["a.example"])
    monkeypatch.setattr(cli.familycheckmod, "run", lambda *_a, **_k: rep)
    monkeypatch.setattr(cli.familycheckmod, "render_text", lambda _r: "家族正文")
    monkeypatch.setattr(cli.familycheckmod, "render_json", lambda _r: "{}")
    monkeypatch.setattr(cli.familycheckmod, "render_html", lambda _r: "<i>x</i>")
    files = [tmp_path / f"f.{x}" for x in ("md", "json", "html")]
    args = parse("family", "github", "--report", str(files[0]), "--json", str(files[1]),
                 "--html", str(files[2]), "--quiet")
    assert cli.cmd_family(args) == 0
    out = capsys.readouterr().out
    assert "家族正文" in out
    assert all(p.exists() for p in files)


def test_family_apply_hosts_no_targets(monkeypatch, capsys):
    rep = _family_report([])
    assert cli._apply_family_hosts(rep, parse("family"), cli.Style(False)) == 0
    assert "没有需要修复" in capsys.readouterr().out


def test_family_apply_hosts_plan_and_confirm(monkeypatch, capsys):
    class Candidate:
        domain = "assets.example.com"
        working_ips = ["bad-ip", "1.2.3.4"]

    rep = _family_report([Candidate()])
    from sitecheck.hosts import HostsError

    monkeypatch.setattr(cli.hostsmod, "validate_ips", lambda _ips: (_ for _ in ()).throw(
        HostsError("IP 校验失败")))
    assert cli._apply_family_hosts(rep, parse("family"), cli.Style(False)) == 1
    assert "IP 校验失败" in capsys.readouterr().out

    monkeypatch.setattr(cli.hostsmod, "validate_ips", lambda ips: [ips[0]])
    monkeypatch.setattr(cli.hostsmod, "plan", lambda *_a: ([(2, "old")], ["new"]))
    monkeypatch.setattr(cli, "_confirm", lambda _style: False)
    assert cli._apply_family_hosts(rep, parse("family"), cli.Style(False)) == 0
    assert "已取消" in capsys.readouterr().out


def test_family_apply_hosts_write_results(monkeypatch, capsys):
    class Candidate:
        domain = "assets.example.com"
        working_ips = ["1.2.3.4"]

    rep = _family_report([Candidate()])
    from sitecheck.hosts import HostsError

    monkeypatch.setattr(cli.hostsmod, "validate_ips", lambda ips: ips)
    monkeypatch.setattr(cli.hostsmod, "plan", lambda *_a: ([], []))
    monkeypatch.setattr(cli, "_confirm", lambda _style: True)
    monkeypatch.setattr(cli.hostsmod, "apply", lambda *_a: (_ for _ in ()).throw(
        HostsError("写入失败")))
    assert cli._apply_family_hosts(rep, parse("family"), cli.Style(False)) == 1
    assert "写入失败" in capsys.readouterr().out

    monkeypatch.setattr(cli.hostsmod, "apply", lambda *_a: (_ for _ in ()).throw(
        HostsError("NEED_ADMIN")))
    assert cli._apply_family_hosts(rep, parse("family"), cli.Style(False)) == 1
    assert "需要管理员权限" in capsys.readouterr().out

    monkeypatch.setattr(cli.hostsmod, "apply", lambda *_a: ("ok", None))
    monkeypatch.setattr(cli.hostsmod, "flush_dns", lambda: (True, "成功"))
    assert cli._apply_family_hosts(rep, parse("family", "--yes"), cli.Style(False)) == 0
    assert "已写入 1 个域名" in capsys.readouterr().out


def test_cmd_family_apply_hosts_dispatch(monkeypatch):
    rep = _family_report([])
    monkeypatch.setattr(cli.familymod, "domains_for", lambda _n: ["a.example"])
    monkeypatch.setattr(cli.familycheckmod, "run", lambda *_a, **_k: rep)
    monkeypatch.setattr(cli.familycheckmod, "render_text", lambda _r: "")
    monkeypatch.setattr(cli, "_apply_family_hosts", lambda *_a: 9)
    assert cli.cmd_family(parse("family", "--apply-hosts", "--quiet")) == 9


# ------------------------------------------------------------ main

def test_main_argument_normalization(monkeypatch, capsys):
    seen = []

    def fake_check(args):
        seen.append(args.domain)
        return 0

    monkeypatch.setattr(cli, "cmd_check", fake_check)
    monkeypatch.setattr(cli, "cmd_family", lambda args: (seen.append(args.family), 0)[1])
    assert cli.main(["example.com"]) == 0
    assert seen[-1] == "example.com"
    assert cli.main([]) == 0
    assert seen[-1] is None
    assert cli.main(["--ip", "1.2.3.4", "example.com"]) == 0
    assert cli.main(["--family", "github"]) == 0
    assert seen[-1] == "github"


def test_main_help_and_version(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["--version"])
    assert exc.value.code == 0
    assert cli.__version__ in capsys.readouterr().out
