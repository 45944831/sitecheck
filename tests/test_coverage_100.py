# -*- coding: utf-8 -*-
"""最后一批未覆盖分支：全部打桩，不打真实网络、不改真实 hosts。"""
from __future__ import annotations

import argparse
import importlib
import importlib.metadata
import runpy
import sys
import types
from pathlib import Path

import pytest

import sitecheck
from sitecheck import (
    altdomains,
    cdn,
    cli,
    diagnostics,
    dns,
    hosts,
    render,
    verdict,
    watch,
)
from sitecheck import (
    orchestrator as orch,
)
from sitecheck import (
    probe as probemod,
)
from sitecheck.models import (
    AltDomain,
    HttpResult,
    HttpStatus,
    PacketLossSample,
    ProxyInfo,
    ProxyKind,
    TcpStatus,
)
from tests.conftest import (
    control,
    dns_nx,
    dns_ok,
    http_ok,
    report,
    tls_ok,
)
from tests.conftest import (
    probe as mkprobe,
)
from tests.test_dns_parse import build_response


def proxy_with(url: str) -> ProxyInfo:
    return ProxyInfo(kind=ProxyKind.ENV, url=url)


# ---------------------------------------------------------------- 入口 / 环境

def test_package_version_fallback(monkeypatch):
    """冻结成 exe、没有 dist-info 时走固定版本兜底。"""

    def missing(_name):
        raise importlib.metadata.PackageNotFoundError("sitecheck")

    with monkeypatch.context() as scoped:
        scoped.setattr(importlib.metadata, "version", missing)
        importlib.reload(sitecheck)
        assert sitecheck.__version__ == "2.0.6"
    importlib.reload(sitecheck)


def test_cli_module_entrypoint(monkeypatch):
    """直接执行模块时，SystemExit(main()) 这一行必须被走到。"""
    monkeypatch.setattr(sys, "argv", ["sitecheck", "--help"])
    saved = sys.modules.pop("sitecheck.cli", None)
    try:
        with pytest.raises(SystemExit) as raised:
            runpy.run_module("sitecheck.cli", run_name="__main__")
    finally:
        if saved is not None:
            sys.modules["sitecheck.cli"] = saved
    assert raised.value.code in (0, None)


def test_cli_main_without_func_prints_help(monkeypatch):
    printed = []

    class Parser:
        def parse_args(self, _argv):
            return argparse.Namespace()

        def print_help(self):
            printed.append(1)

    monkeypatch.setattr(cli, "build_parser", lambda: Parser())
    assert cli.main(["anything"]) == 0
    assert printed


# ---------------------------------------------------------------- 小工具兜底

def test_cdn_and_alt_domain_exceptions(monkeypatch):
    assert cdn.cdn_name("not-an-ip") == ""

    def boom(*_a, **_k):
        raise RuntimeError("alt boom")

    monkeypatch.setattr(altdomains, "probe_alt_domain", boom)
    assert altdomains.probe_alt_domains(
        "www.example.com", ["static.example.com"], budget=0.2) == []


def test_probe_wildcard_without_dot():
    assert probemod.cert_matches("example", ["*.example.com"]) is False


# ---------------------------------------------------------------- CLI 分支

def test_cli_family_progress_output(monkeypatch, capsys):
    args = argparse.Namespace(
        family="github", quiet=False, timeout=1.0, apply_hosts=False,
        json="", report="", html="",
    )
    monkeypatch.setattr(cli.familymod, "domains_for", lambda _n: ["a.example", "b.example"])

    def fake_run(_name, _domains, **kwargs):
        kwargs["progress"]("a.example", 1, 2)
        return types.SimpleNamespace(name="github")

    monkeypatch.setattr(cli.familycheckmod, "run", fake_run)
    monkeypatch.setattr(cli.familycheckmod, "render_text", lambda _r: "family report")
    monkeypatch.setattr(cli, "_write_family_outputs", lambda *_a, **_k: None)

    assert cli.cmd_family(args) == 0
    out = capsys.readouterr().out
    assert "的 2 个关联域名" in out
    assert "[1/2] a.example" in out


def test_cli_profile_inner_analyze(monkeypatch):
    args = argparse.Namespace(
        profile="github", apply_hosts=False, ip=None, timeout=1.0,
        deadline=None, report="", json="", html="",
    )
    monkeypatch.setattr(cli.profilemod, "available_profiles", lambda: ["github"])
    monkeypatch.setattr(cli.orchestrator, "analyze", lambda *_a, **_k: report())
    seen = []

    def fake_run(_name, analyze, version=""):
        seen.append(analyze("example.com"))
        return types.SimpleNamespace(name="github")

    monkeypatch.setattr(cli.profilemod, "run", fake_run)
    monkeypatch.setattr(cli.profilemod, "render_text", lambda _r: "profile report")
    monkeypatch.setattr(cli.profilemod, "exit_code_for_profile", lambda _r: 0)

    assert cli._profile_flow(args, cli.Style(False)) == 0
    assert len(seen) == 1 and seen[0].domain == "example.com"


# ---------------------------------------------------------------- 诊断 / DNS / hosts

def test_diagnostics_absolute_redirect_without_path():
    answers = [HttpResult(code=301, status=HttpStatus.OK, location="https://example.com"),
               HttpResult(code=200, status=HttpStatus.OK)]

    def fake_probe(*_a, **_k):
        return answers.pop(0)

    trace = diagnostics.follow_redirects("1.2.3.4", "example.com", "/", 443,
                                         probe_fn=fake_probe)
    assert trace.hops == 1
    assert "301 → /" in trace.steps


def test_dns_malformed_answer_header_and_empty_hostname():
    """回答区只剩名字指针、缺 10 字节头时必须安全退出。"""
    cut = build_response(answers=[(1, b"")])[:-10]
    assert dns.parse_response(cut)["ips"] == []
    assert dns.parse_hosts_mapping("1.2.3.4 .") == {}


def test_hosts_latin1_fallback_and_protected_prune(tmp_path, monkeypatch):
    assert hosts.detect_encoding(b"\x81\x30") == "latin-1"

    names = ["hosts-20260101-000000-%06d.bak" % i for i in range(12)]
    for name in names:
        (tmp_path / name).write_text("x", encoding="utf-8")
    protected = tmp_path / names[0]  # 最旧的一份，正好落在裁剪区间
    hosts._prune_backups(tmp_path, keep=[protected])
    assert protected.exists()

    def cannot_glob(self, pattern):
        raise OSError("no access")

    monkeypatch.setattr(Path, "glob", cannot_glob)
    hosts._prune_backups(tmp_path)  # OSError 被吞掉


# ---------------------------------------------------------------- 数据模型

def test_model_properties_and_proxy_edges():
    item = mkprobe("1.2.3.4")
    assert item.cert_ok is False
    item.tls = tls_ok()
    assert item.cert_ok is True

    assert PacketLossSample(sent=0).loss_percent == 0.0
    assert proxy_with("http://").host_port is None  # 去掉协议后为空
    assert proxy_with("http://host:abc").host_port is None
    assert proxy_with("http://host").host_port == ("host", 8080)
    assert report(control=[control(False)]).control_ok is False


# ---------------------------------------------------------------- 调度层

def test_check_control_future_exception(monkeypatch):
    """future.result 自己抛错时也要留一条失败控制组记录。"""

    class BrokenFuture:
        def result(self, timeout=None):
            raise RuntimeError("future boom")

    class FakePool:
        def __init__(self, *_a, **_k):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_a):
            return False

        def submit(self, *_a, **_k):
            return BrokenFuture()

        def shutdown(self, *_a, **_k):
            pass

    monkeypatch.setattr(orch, "ThreadPoolExecutor", FakePool)
    monkeypatch.setattr(orch, "wait",
                        lambda futures, **_k: (set(futures), set()))
    rows = orch._check_control("example.com", 1.0, lambda *_a: None, "控制组", ProxyInfo())
    assert rows and all(r.ok is False and r.detail == "future boom" for r in rows)


def test_sni_control_no_blocked_probe():
    clean = report(probes=[mkprobe("1.2.3.4", tls=tls_ok())])
    assert orch._sni_control(clean, 1.0) is None


def test_collect_candidates_skips_failed_entries(monkeypatch):
    monkeypatch.setattr(orch.dnsmod, "fetch_remote_ips", lambda _d: [])
    monkeypatch.setattr(orch.dnsmod, "system_resolve", lambda _d: [])
    failed = report(dns=[dns_nx()], doh=[dns_nx()], hosts=[])
    assert orch.collect_candidates(failed, []) == []


def test_probe_candidates_stop_during_phase_b(monkeypatch):
    calls = []

    def should_stop():
        calls.append(1)
        return len(calls) >= 2

    monkeypatch.setattr(orch.probemod, "tcp_probe", lambda *_a, **_k: (TcpStatus.OK, 5.0))
    monkeypatch.setattr(orch.probemod, "probe_ip",
                        lambda *_a, **_k: {"tls": tls_ok(), "http": http_ok()})
    rows, truncated = orch._probe_candidates(
        "example.com", [("1.2.3.4", "解析")], 1.0, lambda *_a: None, "阶段",
        None, should_stop)
    assert truncated is True and rows[0].tcp is TcpStatus.OK


def test_probe_candidates_tls_future_exception(monkeypatch):
    monkeypatch.setattr(orch.probemod, "tcp_probe", lambda *_a, **_k: (TcpStatus.OK, 5.0))

    def boom(*_a, **_k):
        raise RuntimeError("probe boom")

    monkeypatch.setattr(orch.probemod, "probe_ip", boom)
    rows, truncated = orch._probe_candidates(
        "example.com", [("1.2.3.4", "解析")], 1.0, lambda *_a: None, "阶段")
    assert truncated is False and rows[0].tls is None


def test_analyze_ipv6_reference_exception_is_ignored(monkeypatch):
    monkeypatch.setattr(orch.proxymod, "detect", lambda: ProxyInfo())
    monkeypatch.setattr(orch.hostsmod, "find_entries", lambda _d: [])
    monkeypatch.setattr(orch.dnsmod, "system_resolve", lambda _d: [])
    monkeypatch.setattr(orch.dnsmod, "fetch_remote_ips", lambda _d: [])
    monkeypatch.setattr(orch, "_resolve_all",
                        lambda *_a, **_k: ([dns_ok(["1.2.3.4"], ipv6=["2606::1"])], []))
    monkeypatch.setattr(orch, "_check_control", lambda *_a, **_k: [])
    monkeypatch.setattr(orch, "_check_ipv6_outbound", lambda *_a, **_k: True)
    monkeypatch.setattr(orch, "_probe_candidates", lambda *_a, **_k: ([], False))

    calls = []

    def fake_query(*_a, **_k):
        calls.append(1)
        if len(calls) == 1:
            raise OSError("v6 ref down")
        return dns_ok([], ipv6=["2606::1"])

    monkeypatch.setattr(orch.dnsmod, "query_server", fake_query)
    result = orch.analyze("example.com", total_timeout=30)
    assert len(calls) >= 2 and result.ipv6_outbound is True


def test_flakiness_ignores_non_tls_alt_detail():
    alt = AltDomain(domain="static.example.com", ip="1.2.3.4", usable=False,
                    detail="解析失败")
    r = report(probes=[mkprobe("1.2.3.4", tls=tls_ok())], alt_domains=[alt])
    assert orch._detect_flakiness(r) == []


# ---------------------------------------------------------------- 渲染 / 判定 / 监控

def test_render_http_skipped_and_only_doh():
    skipped = mkprobe("1.2.3.4",
                      http=HttpResult(status=HttpStatus.SKIPPED))
    assert render._http_text(skipped) == "-"
    only_doh = report(dns=[], doh=[dns_ok(["1.2.3.4"])])
    assert "仅远端加密解析返回地址" in render._resolution_consistency(only_doh)


def test_render_html_compact_consistency_truncated(monkeypatch):
    monkeypatch.setattr(render, "_resolution_consistency",
                        lambda _r: "一致性结论：" + "很长" * 30)
    page = render.render_html(report(probes=[], real_ips=[]), compact=True)
    assert "解析一致性" in page and "…" in page


def test_render_html_system_ips_consistent():
    r = report(dns=[dns_ok(["1.2.3.4"])], sys_ips=["1.2.3.4"])
    assert "与下方 DNS 解析结果一致（含 hosts 影响）" in render.render_html(r)


def test_verdict_doh_union_and_ipv6_evidence():
    r = report(doh=[dns_nx(), dns_ok(["1.2.3.4"])])
    assert verdict.doh_union(r) == ["1.2.3.4"]

    ipv6_probe = mkprobe("2606::1", family=6, tls=tls_ok())
    assert "本次经由 IPv6 访问。" in verdict._success_evidence(
        ipv6_probe, [], [], report())


def test_watch_timeline_output(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(watch, "_now", lambda: "2026-01-01 00:00:00")
    target = tmp_path / "timeline.json"
    watch.run("example.com", lambda: report(), count=1, json_path=str(target),
              quiet=False, sleep_fn=lambda _s: None)
    assert target.exists() and "时间线已写入" in capsys.readouterr().out
