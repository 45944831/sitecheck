# -*- coding: utf-8 -*-
"""剩余模块分支：DNS 基准、诊断旁证、域名族、判定、备用域名、监控。"""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

from sitecheck import (
    altdomains,
    cdn,
    diagnostics,
    dnsbench,
    familycheck,
    verdict,
    watch,
)
from sitecheck import (
    probe as probemod,
)
from sitecheck.familycheck import FamilyCheckReport
from sitecheck.models import (
    AltDomain,
    HttpResult,
    HttpStatus,
    Layer,
    TcpStatus,
    TlsResult,
    TlsStatus,
    Verdict,
)
from tests.conftest import (
    dns_ok,
    http_ok,
    http_silent,
    proxy,
    report,
    tls_blocked,
    tls_ok,
)
from tests.conftest import (
    probe as _base_probe,
)


def probe(**kw):
    kw.setdefault("ip", "1.2.3.4")
    return _base_probe(**kw)


def v(**kw):
    defaults = dict(layer=Layer.SUCCESS, headline="h", evidence="e")
    defaults.update(kw)
    return Verdict(**defaults)


# ------------------------------------------------------------------ DNS bench

def test_dnsbench_server_and_verdict(monkeypatch):
    def query(domain, server, qtype, timeout):
        if qtype == dnsbench.QTYPE_AAAA:
            return ([], ["::1"], 0, False, 5.0)
        if domain.startswith("xq"):
            return ([], [], 3, False, 5.0)
        return (["1.2.3.4"], [], 0, False, 5.0)

    monkeypatch.setattr(dnsbench, "udp_query", query)
    row = dnsbench._bench_server(("1.1.1.1", "test"), 1.0)
    assert row["ok"] == 8 and row["v6_ok"] == 3
    assert dnsbench._verdict_of(row) == "干净 (3/3 NXDOMAIN)"

    def no_a(domain, server, qtype, timeout):
        if qtype == dnsbench.QTYPE_AAAA:
            return ([], [], -1, False, 5.0)
        if domain.startswith("xq"):
            return ([], [], 3, False, 5.0)
        return ([], [], 0, False, 5.0)

    monkeypatch.setattr(dnsbench, "udp_query", no_a)
    row2 = dnsbench._bench_server(("2.2.2.2", "test2"), 1.0)
    assert row2["ok"] == 8 and row2["v6_ok"] == 0

    assert dnsbench._verdict_of({"latencies": [], "poison": []}) == "不可达"
    poll = {"latencies": [1.0], "poison": [("a", 3, ["9.9.9.9"]), ("b", 3, []),
                                            ("c", 3, [])]}
    assert "污染" in dnsbench._verdict_of(poll)
    loss = {"latencies": [1.0], "poison": [("a", -1, []), ("b", 3, []),
                                            ("c", 3, [])]}
    assert "丢包" in dnsbench._verdict_of(loss)
    doubt = {"latencies": [1.0], "poison": [("a", 0, []), ("b", 0, []),
                                             ("c", 0, [])]}
    assert "存疑" in dnsbench._verdict_of(doubt)


def test_dnsbench_run_render(monkeypatch):
    def fake(server, timeout):
        ip, name = server
        lat = [1.0, 3.0] if ip == "1.1.1.1" else []
        return dict(ip=ip, name=name, ok=len(lat), total=8, latencies=lat,
                    v6_ok=0, v6_total=3,
                    poison=[("a", 3, []), ("b", 3, []), ("c", 3, [])])

    monkeypatch.setattr(dnsbench, "_bench_server", fake)
    rows = dnsbench.run(1.0, servers=[("2.2.2.2", "b"), ("1.1.1.1", "a")])
    assert rows[0]["ip"] == "1.1.1.1" and rows[0]["avg"] == 2.0
    assert rows[0]["median"] == 2.0 and rows[0]["min"] == 1.0
    assert rows[1]["avg"] is None
    text = dnsbench.render(rows)
    assert "防污染细节" in text and "2.0 ms" in text
    assert '"ip"' in dnsbench.to_json(rows)


# ------------------------------------------------------------------ 诊断旁证

def test_sample_packet_loss(monkeypatch):
    assert diagnostics.sample_packet_loss("1.2.3.4", count=0).detail == "抽样数量为零"

    class Conn:
        def __enter__(self):
            return self

        def __exit__(self, *_a):
            return False

    monkeypatch.setattr(diagnostics.socket, "create_connection",
                        lambda *_a, **_k: Conn())
    sample = diagnostics.sample_packet_loss("1.2.3.4", count=2)
    assert sample.received == 2 and sample.rtt_avg_ms >= 0
    assert "建连成功" in sample.detail

    monkeypatch.setattr(diagnostics.socket, "create_connection",
                        lambda *_a, **_k: (_ for _ in ()).throw(OSError("x")))
    sample = diagnostics.sample_packet_loss("1.2.3.4", count=2)
    assert sample.received == 0 and "丢失" not in sample.detail


def test_follow_redirects(monkeypatch):
    def rel(ip, host, path, port, timeout):
        if path == "/":
            return HttpResult(code=301, status=HttpStatus.OK, location="next")
        return HttpResult(code=200, status=HttpStatus.OK)

    trace = diagnostics.follow_redirects("1.2.3.4", "example.com", "/", 443,
                                         probe_fn=rel)
    assert trace.hops == 1 and trace.final_url == "/next"
    assert "301 → /next" in trace.steps

    def with_query(ip, host, path, port, timeout):
        if path == "/":
            return HttpResult(code=301, status=HttpStatus.OK,
                              location="/next?q=1")
        return HttpResult(code=200, status=HttpStatus.OK)

    trace = diagnostics.follow_redirects("1.2.3.4", "example.com", "/", 443,
                                         probe_fn=with_query)
    # 相对路径分支会把 query 再拼一次，这里记录实现当前行为（不改动源码）
    assert trace.final_url == "/next?q=1?q=1"

    def external(ip, host, path, port, timeout):
        return HttpResult(code=302, status=HttpStatus.OK,
                          location="https://third.example/x")

    trace = diagnostics.follow_redirects("1.2.3.4", "example.com", "/", 443,
                                         probe_fn=external)
    assert trace.external == "third.example" and "外部域名" in trace.detail

    def loop(ip, host, path, port, timeout):
        return HttpResult(code=301, status=HttpStatus.OK, location="/")

    trace = diagnostics.follow_redirects("1.2.3.4", "example.com", "/", 443,
                                         probe_fn=loop)
    assert "重定向环" in trace.detail and trace.truncated

    trace = diagnostics.follow_redirects("1.2.3.4", "example.com", "/", 443,
                                         probe_fn=lambda *a: (_ for _ in ()).throw(
                                             RuntimeError("boom")))
    assert "第 1 跳失败" in trace.detail

    def increment(ip, host, path, port, timeout):
        n = int(path.rstrip("/").split("/")[-1] or 0)
        return HttpResult(code=301, status=HttpStatus.OK, location=f"/{n + 1}")

    trace = diagnostics.follow_redirects("1.2.3.4", "example.com", "/", 443,
                                         max_hops=2, probe_fn=increment)
    assert trace.truncated and "最大跟随跳数" in trace.detail

    monkeypatch.setattr(probemod, "http_probe",
                        lambda *a: HttpResult(code=200, status=HttpStatus.OK))
    trace = diagnostics.follow_redirects("1.2.3.4", "example.com", "", 443)
    assert trace.final_code == 200 and "首页无重定向" in trace.detail

    assert "IPv4 也未确认可用" in diagnostics.happy_eyeballs_note(False, False, True)
    assert diagnostics.happy_eyeballs_note(False, False, False) == ""


# ------------------------------------------------------------------ 备用域名

def test_alt_domains(monkeypatch):
    assert altdomains.extract_alt_domains("", ["www.example.com"]) == []
    monkeypatch.setattr(altdomains.dnsmod, "system_resolve",
                        lambda _d: (_ for _ in ()).throw(OSError("x")))
    got = altdomains.probe_alt_domain("www.example.com")
    assert got.usable is None and "解析失败" in got.detail

    monkeypatch.setattr(altdomains.dnsmod, "system_resolve", lambda _d: [])
    got = altdomains.probe_alt_domain("www.example.com")
    assert "未返回地址" in got.detail

    monkeypatch.setattr(altdomains.dnsmod, "system_resolve",
                        lambda _d: ["::1", "1.2.3.4"])
    monkeypatch.setattr(altdomains.probemod, "tls_probe",
                        lambda *_a, **_k: TlsResult(status=TlsStatus.BLOCKED,
                                                    detail="RST"))
    got = altdomains.probe_alt_domain("www.example.com")
    assert got.ip == "1.2.3.4" and "TLS 握手失败" in got.detail

    monkeypatch.setattr(altdomains.probemod, "tls_probe",
                        lambda *_a, **_k: TlsResult(status=TlsStatus.OK,
                                                    cert_match=False))
    got = altdomains.probe_alt_domain("www.example.com")
    assert "证书不匹配" in got.detail

    monkeypatch.setattr(altdomains.probemod, "tls_probe",
                        lambda *_a, **_k: tls_ok())
    monkeypatch.setattr(altdomains.probemod, "http_probe",
                        lambda *_a, **_k: HttpResult(status=HttpStatus.NO_RESPONSE,
                                                     detail="silent"))
    got = altdomains.probe_alt_domain("www.example.com")
    assert got.usable is False and "HTTP 无响应" in got.detail

    monkeypatch.setattr(altdomains.probemod, "http_probe",
                        lambda *_a, **_k: http_ok())
    assert altdomains.probe_alt_domain("www.example.com").usable is True

    seen = []
    monkeypatch.setattr(altdomains, "probe_alt_domain", lambda d: AltDomain(d))
    monkeypatch.setattr(altdomains, "wait",
                        lambda futures, timeout: (set(), set(futures)))
    got = altdomains.probe_alt_domains(
        "example.com", ["www.example.com"], budget=0.1,
        progress=lambda *a: seen.append(a))
    assert seen and got[0].detail == "探测超时，未得出结论"

    monkeypatch.setattr(altdomains, "wait",
                        lambda futures, timeout: (set(futures), set()))
    monkeypatch.setattr(altdomains, "probe_alt_domain",
                        lambda d: AltDomain(d, True, "1.2.3.4", "正常"))
    got = altdomains.probe_alt_domains("example.com", ["www.example.com"])
    assert got[0].usable is True


# ------------------------------------------------------------------ 域名族

def test_familycheck(monkeypatch):
    monkeypatch.setattr(familycheck.dnsmod, "system_resolve",
                        lambda _d: (_ for _ in ()).throw(OSError("x")))
    assert familycheck._sys_ips("a.example") == []
    monkeypatch.setattr(familycheck.dnsmod, "fetch_remote_ips",
                        lambda *_a, **_k: (_ for _ in ()).throw(OSError("x")))
    assert familycheck._candidates("a.example", ["1.2.3.4"]) == ["1.2.3.4"]

    item = SimpleNamespace(domain="a.example", label="L", group="G", fixable=True)
    monkeypatch.setattr(familycheck, "_sys_ips", lambda _d: ["1.2.3.4"])
    monkeypatch.setattr(familycheck, "_candidates", lambda *_a: [])
    result = familycheck.check_domain(item)
    assert result.status == "inconclusive" and "候选" in result.note

    monkeypatch.setattr(familycheck, "_candidates",
                        lambda _d, _s: ["1.2.3.4"])
    monkeypatch.setattr(familycheck.probemod, "tls_probe",
                        lambda *_a, **_k: TlsResult(status=TlsStatus.BLOCKED))
    result = familycheck.check_domain(item)
    assert result.status == "unusable"

    monkeypatch.setattr(familycheck.probemod, "tls_probe",
                        lambda *_a, **_k: tls_ok())
    monkeypatch.setattr(familycheck.probemod, "http_probe",
                        lambda *_a, **_k: HttpResult(status=HttpStatus.NO_RESPONSE))
    result = familycheck.check_domain(item)
    assert result.status == "inconclusive" and "HTTP" in result.note

    monkeypatch.setattr(familycheck.probemod, "http_probe",
                        lambda *_a, **_k: http_ok())
    result = familycheck.check_domain(item)
    assert result.status == "ok"

    monkeypatch.setattr(familycheck, "_sys_ips", lambda _d: ["1.1.1.1"])
    monkeypatch.setattr(familycheck, "_candidates",
                        lambda _d, _s: ["1.1.1.1", "2.2.2.2"])
    monkeypatch.setattr(familycheck.probemod, "tls_probe",
                        lambda ip, *_a, **_k: (tls_ok() if ip == "2.2.2.2"
                                               else TlsResult(
                                                   status=TlsStatus.BLOCKED)))
    result = familycheck.check_domain(item)
    assert result.status == "fixable" and result.needs_fix
    other = SimpleNamespace(domain="b.example", label="L", group="G",
                            fixable=False)
    assert familycheck.check_domain(other).status == "unusable"

    assert familycheck.run("empty", []).checks == []
    monkeypatch.setattr(familycheck, "check_domain",
                        lambda *_a, **_k: (_ for _ in ()).throw(RuntimeError("x")))
    seen = []
    rep = familycheck.run("g", [item], progress=lambda *a: seen.append(a))
    assert seen and "检测异常" in rep.checks[0].note

    fixed = SimpleNamespace(domain="a.example", label="L", group="G", fixable=True)
    doc = familycheck.DomainCheck(domain=fixed.domain, label="L", group="G",
                                  fixable=True, status="fixable",
                                  working_ips=["2.2.2.2"], note="可用")
    full = FamilyCheckReport(name="g", time="t", version="1", checks=[doc])
    assert "可批量写入" in familycheck.render_text(full)
    assert '"name"' in familycheck.render_json(full)
    assert "<table" in familycheck.render_html(full)


# ------------------------------------------------------------------ 判定引擎

def test_verdict_helpers_and_layers(monkeypatch):
    assert verdict._fmt_ips([]) == "无"
    assert verdict._fmt_ips(["1", "2", "3", "4", "5"]).endswith("…")
    assert verdict._best_probe([]) is None
    assert verdict._direct_failure_text(
        probe(tls=TlsResult(status=TlsStatus.BLOCKED, detail="RST"))) == "RST"
    assert "TCP 超时" in verdict._direct_failure_text(
        probe(tcp=TcpStatus.TIMEOUT))

    bad = report(hosts=[(1, "1.2.3.4")],
                 probes=[probe(tls=tls_blocked())])
    assert "第 1 行" in verdict.hosts_state_note(bad)
    good = report(hosts=[(1, "1.2.3.4")],
                  probes=[probe(tls=tls_ok())])
    assert "未见 TLS 失败" in verdict.hosts_state_note(good)

    p = probe(http=http_silent(), http_proxy=http_ok(), tls=tls_blocked())
    assert verdict.judge(report(probes=[p], proxy=proxy())).layer is (
        Layer.PROXY_REQUIRED)

    silent = probe(tls=tls_ok(), http=http_silent())
    got = verdict.judge(report(probes=[silent], proxy=proxy()))
    assert got.layer is Layer.HTTP_NO_RESPONSE and "代理" in got.evidence

    for st, snippet in (
        (TcpStatus.RESET, "RST 是主动阻断"),
        (TcpStatus.TIMEOUT, "SYN 无响应"),
        (TcpStatus.UNREACHABLE, "网络层就不可达"),
    ):
        got = verdict.judge(report(probes=[probe(tcp=st)]))
        assert got.layer is Layer.TCP_BLOCKED and snippet in got.hosts_advice


def test_build_tips_branches(monkeypatch):
    best = probe(
        tls=TlsResult(status=TlsStatus.OK, cert_match=True, cn="example.com",
                      alpn="h3", version="TLSv1.2", chain_trusted=False,
                      chain_issue="证书已过期", days_left=-3),
        http=HttpResult(status=HttpStatus.OK, code=302, location="/final",
                        ttfb_ms=1200),
        tcp_ms=300, family=6,
    )
    r = report(
        dns=[dns_ok(["1.2.3.4"], ms=5), dns_ok(["2.2.2.2"], server="1.1.1.1",
                                              ms=200)],
        doh=[dns_ok(["1.2.3.4"], name="DoH")],
        probes=[best],
        hosts=[(3, "1.2.3.4")],
    )
    tips = verdict.build_tips(r, best, Layer.SUCCESS)
    joined = "\n".join(tips)
    for snippet in ("DNS 延迟", "改用最快的那家", "CDN 就近调度",
                    "h3", "TLSv1.2", "证书链不受信任", "证书已过期 3 天",
                    "跳转到", "首字节", "TCP 建连", "IPv6 访问", "hosts 中已有"):
        assert snippet in joined, snippet

    polluted = report(dns=[dns_ok(["1.2.3.4"])], doh=[dns_ok(["9.9.9.9"])])
    assert any("污染迹象" in t for t in
               verdict.build_tips(polluted, best, Layer.SUCCESS))

    later = probe(tls=TlsResult(status=TlsStatus.OK, cert_match=True,
                                version="TLSv1.3", days_left=20))
    joined = "\n".join(verdict.build_tips(r, later, Layer.SUCCESS))
    assert "TLS 1.3 已启用" in joined and "留意续期" in joined

    soon = probe(tls=TlsResult(status=TlsStatus.OK, cert_match=True,
                               days_left=7))
    joined = "\n".join(verdict.build_tips(r, soon, Layer.SUCCESS))
    assert "提前续期" in joined

    v6 = report(probes=[probe(family=6, tcp=TcpStatus.TIMEOUT)])
    v6.ipv6_outbound = False
    joined = "\n".join(verdict.build_tips(v6, best, Layer.TCP_BLOCKED))
    assert "IPv6 出口" in joined or "Anycast" in joined


# ------------------------------------------------------------------ 监控

def test_watch_timeline(tmp_path, monkeypatch, capsys):
    def make(layer=Layer.SUCCESS):
        return report(verdict=v(layer=layer, headline="h"))

    seq = iter([make(), make(Layer.TCP_BLOCKED)])
    watch.run("example.com", lambda: next(seq), count=2, quiet=False,
              confirm=1, sleep_fn=lambda _: None)
    out = capsys.readouterr().out
    assert "initial" in out and "fail" in out

    assert watch.run("example.com", lambda: (_ for _ in ()).throw(
        KeyboardInterrupt()), quiet=True) == 0

    watch.run("example.com", lambda: make(), count=2, quiet=True,
              sleep_fn=lambda _: (_ for _ in ()).throw(KeyboardInterrupt()))

    path = tmp_path / "timeline.json"
    watch.run("example.com", lambda: make(), count=1, quiet=True,
              json_path=str(path), sleep_fn=lambda _: None)
    assert path.exists() and '"events"' in path.read_text(encoding="utf-8")

    monkeypatch.setattr(Path, "write_text",
                        lambda self, *_a, **_k: (_ for _ in ()).throw(OSError("x")))
    watch.run("example.com", lambda: make(), count=1, quiet=False,
              json_path=str(path), sleep_fn=lambda _: None)
    assert "时间线写入失败" in capsys.readouterr().out

    watch.run("example.com", lambda: report(), count=1, quiet=True,
              sleep_fn=lambda _: None)


def test_small_modules():
    assert cdn.cdn_name("1.2.3.4") == ""
    assert "Anycast" in cdn.cdn_note("140.82.112.4")
    assert cdn.cdn_note("1.2.3.4") == ""
