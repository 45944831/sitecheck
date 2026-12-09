# -*- coding: utf-8 -*-
"""调度层分支覆盖：DNS/控制组/探测/取消/旁证全部打桩。"""
from __future__ import annotations

import pytest

from sitecheck import orchestrator as orch
from sitecheck.models import (
    AltDomain,
    ControlResult,
    DnsRecheck,
    DnsResult,
    DnsStatus,
    HttpResult,
    HttpStatus,
    Layer,
    PacketLossSample,
    ProbeResult,
    ProxyInfo,
    ProxyKind,
    RedirectTrace,
    Report,
    TcpStatus,
    TlsResult,
    TlsStatus,
    Verdict,
)


def dns_ok(ips=None, ipv6=None, name="阿里", server="223.5.5.5"):
    return DnsResult(server=server, name=name, status=DnsStatus.OK,
                     ips=list(ips or []), ipv6=list(ipv6 or []), rcode=0)


def tls_ok(cn="example.com", match=True):
    return TlsResult(status=TlsStatus.OK, cn=cn, san=[cn], cert_match=match,
                     version="TLSv1.3", alpn="h2")


def http_ok(code=200, location=""):
    return HttpResult(status=HttpStatus.OK, code=code, location=location)


def probe(ip="1.2.3.4", tcp=TcpStatus.OK, tls=None, http=None,
          source="解析", tcp_ms=10.0, family=4):
    return ProbeResult(ip=ip, source=source, family=family, tcp=tcp,
                       tcp_ms=tcp_ms, tls=tls, http=http)


def verdict(layer=Layer.SUCCESS):
    return Verdict(layer=layer, headline="测试结论")


def make_report(**kwargs):
    defaults = dict(domain="example.com", time="2026-01-01 00:00", version="2.0.5",
                    proxy=ProxyInfo())
    defaults.update(kwargs)
    return Report(**defaults)


# ---------------------------------------------------------------- 基础 helper

@pytest.mark.parametrize("raw,expected", [
    ("  https://User:pass@WWW.Example.COM/path?q=1#x  ", "www.example.com"),
    ("http://example.com:8080/x", "example.com"),
    ("[::1]:443", "::1"),
    ("example.com.", "example.com"),
    ("", ""),
])
def test_normalize_domain(raw, expected):
    assert orch.normalize_domain(raw) == expected


def test_stop_reason_and_remaining():
    assert orch._stop_reason(None, lambda: (_ for _ in ()).throw(RuntimeError())) == ""
    assert orch._stop_reason(0.0, None) == "整体超时"
    assert orch._remaining(None, 5.0) == 5.0
    assert orch._remaining(0.0, 5.0) == 0.0


# ---------------------------------------------------------------- DNS 阶段

def test_resolve_all_success_and_failure(monkeypatch):
    monkeypatch.setattr(orch.dnsmod, "UDP_RESOLVERS", [("1.1.1.1", "A"), ("2.2.2.2", "B")])
    monkeypatch.setattr(orch.dnsmod, "DOH_ENDPOINTS", [("https://doh", "DOH")])
    stages = []

    def fake_udp(server, name, domain, timeout):
        return dns_ok(["1.2.3.4"], name=name, server=server)

    def fake_doh(endpoint, name, domain, timeout):
        if endpoint == "https://doh":
            raise RuntimeError("doh failed")
        return dns_ok(["1.2.3.5"], name=name)

    monkeypatch.setattr(orch.dnsmod, "query_server", fake_udp)
    monkeypatch.setattr(orch.dnsmod, "query_doh", fake_doh)
    udp, doh = orch._resolve_all("example.com", 1.0,
                                 lambda *a: stages.append(a), "DNS")
    assert len(udp) == 2 and len(doh) == 1
    assert doh[0].status is DnsStatus.ERROR
    assert "doh failed" in doh[0].error
    assert len(stages) == 3


# ---------------------------------------------------------------- 控制组

def test_control_ips_fallbacks(monkeypatch):
    calls = []

    def udp(server, name, host, timeout):
        calls.append("udp")
        return dns_ok(["1.2.3.4"])

    monkeypatch.setattr(orch.dnsmod, "query_server", udp)
    assert orch._control_ips("a.example", 1.0) == ["1.2.3.4"]
    assert calls == ["udp"]

    monkeypatch.setattr(orch.dnsmod, "query_server",
                        lambda *a: dns_ok())
    monkeypatch.setattr(orch.dnsmod, "system_resolve", lambda h: ["5.6.7.8"])
    assert orch._control_ips("a.example", 1.0) == ["5.6.7.8"]

    monkeypatch.setattr(orch.dnsmod, "system_resolve", lambda h: [])
    monkeypatch.setattr(orch.dnsmod, "query_doh",
                        lambda *a: dns_ok(["9.9.9.9"], name="DoH"))
    assert orch._control_ips("a.example", 1.0) == ["9.9.9.9"]


def test_check_control_paths(monkeypatch):
    monkeypatch.setattr(orch, "CONTROLS", [("a.example", "A"), ("b.example", "B"),
                                           ("c.example", "C")])
    monkeypatch.setattr(orch, "_control_ips",
                        lambda host, timeout: [] if host == "b.example" else ["1.2.3.4"])
    monkeypatch.setattr(orch.probemod, "tls_probe",
                        lambda ip, host, *_a, **_k: tls_ok() if host == "a.example"
                        else TlsResult(status=TlsStatus.BLOCKED, detail="RST"))
    rows = orch._check_control("example.com", 1.0, lambda *a: None, "控制组",
                               ProxyInfo())
    assert [r.host for r in rows] == ["a.example", "b.example", "c.example"]
    assert rows[0].ok is True and rows[1].ok is False
    assert rows[1].detail == "解析失败" and rows[2].detail == "RST"

    proxy = ProxyInfo(kind=ProxyKind.ENV, url="http://127.0.0.1:8080")
    monkeypatch.setattr(orch.proxymod, "can_tunnel", lambda _p: True)
    monkeypatch.setattr(orch.proxymod, "is_bypassed", lambda _p, _h: False)
    monkeypatch.setattr(orch, "_control_ips", lambda *a: ["1.2.3.4"])
    monkeypatch.setattr(orch.probemod, "tls_probe",
                        lambda ip, host, *_a, **_k: tls_ok() if "proxy_info" in _k
                        else TlsResult(status=TlsStatus.BLOCKED, detail="RST"))
    rows = orch._check_control("example.com", 1.0, lambda *a: None, "控制组", proxy)
    assert rows[0].ok and rows[0].detail == "经代理"

    def boom(*_a, **_k):
        raise RuntimeError("control boom")

    monkeypatch.setattr(orch, "_control_ips", boom)
    rows = orch._check_control("example.com", 1.0, lambda *a: None, "控制组")
    assert all(not r.ok for r in rows)
    assert all("control boom" in r.detail for r in rows)


def test_check_ipv6_outbound(monkeypatch):
    statuses = iter([TcpStatus.TIMEOUT, TcpStatus.OK])

    def fake_tcp(ip, port, timeout):
        return next(statuses), 1.0

    monkeypatch.setattr(orch.probemod, "tcp_probe", fake_tcp)
    assert orch._check_ipv6_outbound(1.0, ["bad-ip"]) is True

    monkeypatch.setattr(orch.probemod, "tcp_probe",
                        lambda *_a: (TcpStatus.TIMEOUT, 0.0))
    assert orch._check_ipv6_outbound(1.0) is False

    monkeypatch.setattr(orch.probemod, "tcp_probe",
                        lambda *_a: (_ for _ in ()).throw(OSError("boom")))
    assert orch._check_ipv6_outbound(1.0) is False


def test_sni_control_paths(monkeypatch):
    blocked = probe(tls=TlsResult(status=TlsStatus.BLOCKED, detail="RST"))
    rep = make_report(probes=[blocked], control=[ControlResult("a.example", "1.2.3.4", True)])
    first = orch._sni_control(rep, 2.0)
    assert first.handshake_ok is False and first.sni == "a.example"

    monkeypatch.setattr(orch.probemod, "tls_probe",
                        lambda *_a, **_k: tls_ok(cn="a.example"))
    control = orch._sni_control(rep, 2.0)
    assert control.handshake_ok and control.sni == "a.example"

    monkeypatch.setattr(orch.probemod, "tls_probe",
                        lambda *_a, **_k: (_ for _ in ()).throw(RuntimeError("sni")))
    control = orch._sni_control(rep, 2.0)
    assert control.status is TlsStatus.ERROR and "sni" in control.detail

    rep2 = make_report(probes=[blocked], control=[ControlResult("a.example", "1.2.3.4", True,
                                                                "经代理")])
    assert orch._sni_control(rep2, 2.0) is None
    assert orch._sni_control(make_report(probes=[blocked]), 2.0) is None


# ---------------------------------------------------------------- 候选 IP

def test_collect_candidates_all_sources(monkeypatch):
    rep = make_report(
        dns=[dns_ok(["1.1.1.1", "2.2.2.2"]), dns_ok()],
        doh=[dns_ok(["3.3.3.3"], name="DoH")],
        hosts=[(5, "4.4.4.4")],
    )
    monkeypatch.setattr(orch.dnsmod, "fetch_remote_ips",
                        lambda _d: ["5.5.5.5"])
    monkeypatch.setattr(orch.dnsmod, "system_resolve",
                        lambda _d: ["6.6.6.6", "not-an-ip"])
    got = orch.collect_candidates(rep, ["bad-ip", " 7.7.7.7 ", "1.1.1.1"])
    assert got == [
        ("7.7.7.7", "手动"), ("1.1.1.1", "手动"), ("4.4.4.4", "hosts"),
        ("2.2.2.2", "解析"), ("3.3.3.3", "远端 DoH"), ("5.5.5.5", "远程源"),
        ("6.6.6.6", "候选"),
    ]


def test_all_resolved_ips():
    rep = make_report(dns=[dns_ok(["1.1.1.1", "1.1.1.1"])],
                      doh=[dns_ok(["2.2.2.2"], name="DoH"), dns_ok()])
    assert orch._all_resolved_ips(rep) == ["1.1.1.1", "2.2.2.2"]


# ---------------------------------------------------------------- 探测阶段

def test_probe_candidates_empty_and_flow(monkeypatch):
    stages = []
    monkeypatch.setattr(orch.probemod, "tcp_probe",
                        lambda ip, *_a: (TcpStatus.OK if ip == "1.1.1.1"
                                         else TcpStatus.REFUSED, 5.0))
    monkeypatch.setattr(orch.probemod, "probe_ip",
                        lambda ip, *_a, **_k: {
                            "tls": tls_ok(), "http": http_ok()} if ip == "1.1.1.1"
                        else {})

    def progress(*a):
        stages.append(a)

    rows, truncated = orch._probe_candidates(
        "example.com", [("1.1.1.1", "解析"), ("2.2.2.2", "hosts")],
        1.0, progress, "逐 IP 探测")
    assert not truncated
    assert rows[0].tls.handshake_ok and rows[0].http.status is HttpStatus.OK
    assert rows[1].tcp is TcpStatus.REFUSED and rows[1].tls is None
    assert any("TLS/HTTP" in str(a[0]) for a in stages)

    assert orch._probe_candidates("example.com", [], 1.0, progress, "x") == ([], False)


def test_probe_candidates_exceptions_and_truncation(monkeypatch):
    def boom_tcp(*_a):
        raise RuntimeError("tcp boom")

    monkeypatch.setattr(orch.probemod, "tcp_probe", boom_tcp)
    monkeypatch.setattr(orch.probemod, "probe_ip",
                        lambda *_a, **_k: (_ for _ in ()).throw(RuntimeError("probe boom")))
    rows, truncated = orch._probe_candidates(
        "example.com", [("1.1.1.1", "解析")], 1.0, lambda *a: None, "x")
    assert rows[0].tcp is TcpStatus.UNREACHABLE and not truncated

    calls = {"n": 0}

    def should_stop():
        calls["n"] += 1
        return calls["n"] > 1

    monkeypatch.setattr(orch.probemod, "tcp_probe",
                        lambda *_a: (TcpStatus.OK, 1.0))
    rows, truncated = orch._probe_candidates(
        "example.com", [("1.1.1.1", "解析"), ("2.2.2.2", "hosts")], 1.0,
        lambda *a: None, "x", should_stop=should_stop)
    assert truncated and len(rows) == 1


# ---------------------------------------------------------------- 代理对照

def test_proxy_crosscheck(monkeypatch):
    proxy = ProxyInfo(kind=ProxyKind.ENV, url="http://127.0.0.1:8080")
    monkeypatch.setattr(orch.proxymod, "can_tunnel", lambda _p: True)
    monkeypatch.setattr(orch.proxymod, "is_bypassed", lambda _p, _h: True)
    orch._proxy_crosscheck("example.com", [], proxy, 1.0)

    monkeypatch.setattr(orch.proxymod, "is_bypassed", lambda _p, _h: False)
    calls = []
    monkeypatch.setattr(orch.probemod, "http_probe",
                        lambda *a, **k: calls.append(k) or http_ok(403))
    silent = probe(tls=tls_ok(), http=HttpResult(status=HttpStatus.NO_RESPONSE))
    orch._proxy_crosscheck("example.com", [silent], proxy, 1.0)
    assert len(calls) == 1 and calls[0]["use_proxy"] is True
    assert silent.http_proxy.code == 403

    no_genuine = [probe(ip="1.1.1.1", source="候选", tcp=TcpStatus.TIMEOUT, tls=None),
                  probe(ip="2.2.2.2", source="hosts", tcp=TcpStatus.TIMEOUT, tls=None)]
    calls.clear()
    orch._proxy_crosscheck("example.com", no_genuine, proxy, 1.0)
    assert len(calls) == 2

    calls.clear()
    orch._proxy_crosscheck("example.com",
                           [probe(tls=tls_ok(), http=http_ok())], proxy, 1.0)
    assert calls == []

    monkeypatch.setattr(orch.proxymod, "can_tunnel", lambda _p: False)
    orch._proxy_crosscheck("example.com", [silent], proxy, 1.0)
    assert calls == []


# ---------------------------------------------------------------- flakiness

def test_detect_flakiness_and_reconnect_markers():
    main = probe(tls=tls_ok(), http=http_ok())
    alt = AltDomain(domain="www.example.com", usable=False, ip="1.2.3.4",
                    detail="TLS 握手失败")
    rep = make_report(probes=[main], alt_domains=[alt])
    evidence = orch._detect_flakiness(rep)
    assert any("备用域名" in e for e in evidence)

    main.http = HttpResult(status=HttpStatus.NO_RESPONSE, detail="请求发送失败")
    evidence = orch._detect_flakiness(rep)
    assert not any("重新建连" in e for e in evidence)

    for detail in ("连接失败：timeout", "TLS 建立失败：x", "TLS 握手失败",
                   "TLS handshake timed out", "tls connection reset"):
        assert orch._is_reconnect_failure(detail)
    for detail in ("等待响应超时", "未收到任何字节", "HTTP 500"):
        assert not orch._is_reconnect_failure(detail)

    assert orch._detect_flakiness(make_report(
        probes=[probe(tls=tls_ok(), http=HttpResult(status=HttpStatus.NO_RESPONSE,
                                                   detail="TLS 建立失败：RST"))])) != []


def test_primary_and_analyze_alias(monkeypatch):
    fast = probe(ip="1.1.1.1", tls=tls_ok(), http=http_ok(), tcp_ms=5)
    slow = probe(ip="2.2.2.2", tls=tls_ok(), http=http_ok(), tcp_ms=50)
    rep = make_report(probes=[slow, fast])
    assert orch._primary(rep) is fast
    assert orch._primary(make_report()) is None

    monkeypatch.setattr(orch, "analyze", lambda *a, **k: "report")
    assert orch.analyze_and_judge("example.com") == "report"


# ---------------------------------------------------------------- 诊断旁证

def test_collect_diagnostics_all_branches(monkeypatch):
    rep = make_report(
        dns=[dns_ok(ipv6=["::1"])],
        probes=[probe(tls=tls_ok(), http=http_ok(302, "/next"))],
        verdict=verdict(),
    )
    called = []

    def fake_recheck(domain, ip):
        called.append("recheck")
        return DnsRecheck(ip=ip, resolved=[ip], consistent=True)

    def fake_happy(v4, v6, has_v6):
        called.append("happy")
        return "双栈提示"

    def fake_loss(ip, port, timeout):
        called.append("loss")
        return PacketLossSample(sent=4, received=3)

    def fake_redirect(*a, **k):
        called.append("redirect")
        return RedirectTrace(hops=1, final_code=200)

    monkeypatch.setattr(orch, "_primary", lambda _r: rep.probes[0])
    mod = __import__("sitecheck.diagnostics", fromlist=["x"])
    monkeypatch.setattr(mod, "recheck_resolution", fake_recheck)
    monkeypatch.setattr(mod, "happy_eyeballs_note", fake_happy)
    monkeypatch.setattr(mod, "sample_packet_loss", fake_loss)
    monkeypatch.setattr(mod, "follow_redirects", fake_redirect)
    orch._collect_diagnostics(rep, None, "")

    assert rep.dns_recheck.consistent and rep.happy_eyeballs == "双栈提示"
    assert rep.packet_loss.received == 3 and rep.redirect.hops == 1
    assert set(called) == {"recheck", "happy", "loss", "redirect"}


def test_collect_diagnostics_swallows_errors(monkeypatch):
    rep = make_report(probes=[probe(tls=tls_ok(), http=http_ok(301, "/next"))],
                      verdict=verdict())
    mod = __import__("sitecheck.diagnostics", fromlist=["x"])
    monkeypatch.setattr(orch, "_primary", lambda _r: rep.probes[0])
    monkeypatch.setattr(mod, "follow_redirects",
                        lambda *_a, **_k: (_ for _ in ()).throw(RuntimeError("redirect")))
    monkeypatch.setattr(mod, "sample_packet_loss",
                        lambda *_a, **_k: (_ for _ in ()).throw(RuntimeError("loss")))
    orch._collect_diagnostics(rep, None, "")
    assert rep.dns_recheck is not None and rep.redirect is None and rep.packet_loss is None


def test_collect_diagnostics_aborted_and_ipv6(monkeypatch):
    rep = make_report(probes=[probe(ip="::1", family=6, tls=tls_ok(), http=http_ok(301, "/x"))],
                      verdict=verdict(Layer.INCONCLUSIVE))
    called = []
    mod = __import__("sitecheck.diagnostics", fromlist=["x"])
    monkeypatch.setattr(orch, "_primary", lambda _r: rep.probes[0])
    monkeypatch.setattr(mod, "happy_eyeballs_note", lambda *_a: "v6 提示")
    monkeypatch.setattr(mod, "follow_redirects", lambda *_a, **_k: called.append(1))
    orch._collect_diagnostics(rep, None, "用户取消")
    assert rep.happy_eyeballs == "v6 提示" and called == []


# ---------------------------------------------------------------- analyze

@pytest.fixture
def offline(monkeypatch):
    """把 analyze 的所有外部调用替换掉，并默认给出成功路径。"""
    monkeypatch.setattr(orch.proxymod, "detect", lambda: ProxyInfo())
    monkeypatch.setattr(orch.hostsmod, "find_entries", lambda _d: [])
    monkeypatch.setattr(orch.dnsmod, "system_resolve", lambda _d: [])
    monkeypatch.setattr(orch, "_resolve_all", lambda *a: ([], []))
    monkeypatch.setattr(orch, "_check_control", lambda *a: [])
    monkeypatch.setattr(orch, "collect_candidates", lambda *_a: [("1.1.1.1", "解析")])
    monkeypatch.setattr(orch, "_probe_candidates", lambda *a, **k: ([], False))
    monkeypatch.setattr(orch, "_proxy_crosscheck", lambda *a: None)
    monkeypatch.setattr(orch.probemod, "tcp_probe", lambda *_a: (TcpStatus.OK, 1.0))
    monkeypatch.setattr(orch.verdictmod, "judge", lambda _r: verdict())
    monkeypatch.setattr(orch.verdictmod, "build_tips", lambda *_a: ["提示"])
    monkeypatch.setattr(orch, "_collect_diagnostics", lambda *_a: None)
    monkeypatch.setattr(orch.altmod, "probe_alt_domains", lambda *_a: [])
    monkeypatch.setattr(orch, "_sni_control", lambda *_a: None)


def test_analyze_success_path_with_all_diagnostics(offline, monkeypatch):
    good = probe(ip="1.1.1.1", tls=tls_ok(), http=http_ok())
    monkeypatch.setattr(orch, "_probe_candidates", lambda *a, **k: ([good], False))
    monkeypatch.setattr(orch, "_collect_diagnostics", lambda r, d, a: setattr(
        r, "dns_recheck", DnsRecheck(ip="1.1.1.1", resolved=["1.1.1.1"])))
    rep = orch.analyze("https://example.com", ["1.1.1.1"], version="2.0.5")
    assert rep.domain == "example.com" and rep.version == "2.0.5"
    assert rep.real_ips == ["1.1.1.1"] and rep.tips == ["提示"]
    assert rep.dns_recheck.consistent


def test_analyze_abort_stages(offline, monkeypatch):
    monkeypatch.setattr(orch, "_stop_reason", lambda *_a: "")
    budgets = iter([0.0])
    monkeypatch.setattr(orch, "_remaining", lambda *_a: next(budgets, 8.0))
    rep = orch.analyze("example.com")
    assert rep.incomplete == "整体超时"

    budgets = iter([8.0, 0.0])
    monkeypatch.setattr(orch, "_remaining", lambda *_a: next(budgets, 8.0))
    rep = orch.analyze("example.com")
    assert rep.incomplete == "整体超时"

    budgets = iter([8.0, 8.0, 0.0])
    monkeypatch.setattr(orch, "_remaining", lambda *_a: next(budgets, 8.0))
    rep = orch.analyze("example.com")
    assert rep.incomplete == "整体超时"

    monkeypatch.setattr(orch, "_remaining", lambda *_a: 8.0)
    monkeypatch.setattr(orch, "_probe_candidates", lambda *a, **k: ([], True))
    rep = orch.analyze("example.com")
    assert rep.incomplete == "整体超时"


def test_analyze_ipv6_sni_alt_and_port80(offline, monkeypatch):
    monkeypatch.setattr(orch, "_resolve_all",
                        lambda *a: ([dns_ok(ipv6=["2606::1"])], []))
    monkeypatch.setattr(orch, "_check_control", lambda *a: [])
    monkeypatch.setattr(orch.dnsmod, "query_server",
                        lambda *a: dns_ok(ipv6=["2606::1"]))
    monkeypatch.setattr(orch, "_check_ipv6_outbound", lambda *_a: True)

    blocked = probe(tcp=TcpStatus.OK, tls=TlsResult(status=TlsStatus.BLOCKED))
    monkeypatch.setattr(orch, "_probe_candidates", lambda *a, **k: ([blocked], False))
    monkeypatch.setattr(orch, "_sni_control", lambda *_a: "sni-control")
    rep = orch.analyze("example.com")
    assert rep.ipv6_outbound is True and rep.sni_control == "sni-control"

    good = probe(tls=tls_ok(), http=http_ok())
    monkeypatch.setattr(orch, "_probe_candidates", lambda *a, **k: ([good], False))
    monkeypatch.setattr(orch.altmod, "probe_alt_domains",
                        lambda *_a: [AltDomain(domain="www.example.com", usable=True)])
    rep = orch.analyze("example.com")
    assert rep.alt_domains[0].usable is True

    dead = probe(tcp=TcpStatus.TIMEOUT, tls=None)
    monkeypatch.setattr(orch, "_probe_candidates", lambda *a, **k: ([dead], False))
    monkeypatch.setattr(orch.probemod, "tcp_probe",
                        lambda *_a: (TcpStatus.REFUSED, 1.0))
    rep = orch.analyze("example.com")
    assert rep.probes[0].port80 is TcpStatus.REFUSED

    monkeypatch.setattr(orch.probemod, "tcp_probe",
                        lambda *_a: (_ for _ in ()).throw(OSError("boom")))
    rep = orch.analyze("example.com")
    assert rep.probes[0].port80 is None


def test_analyze_no_budget_branches(offline, monkeypatch):
    monkeypatch.setattr(orch, "_remaining", lambda *_a: 0.0)
    rep = orch.analyze("example.com", total_timeout=0)
    assert rep.incomplete and "超时" in rep.incomplete
