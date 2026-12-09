# -*- coding: utf-8 -*-
"""补齐本轮缺口：HTTP 重定向跟随、DNS TTL、TLS 版本呈现，
以及 audit / dnsbench / proxy 三个低覆盖模块的关键路径。全部不打真实网络。
"""
from __future__ import annotations

import json
import struct

from sitecheck import audit, dns, dnsbench, proxy, render
from sitecheck.diagnostics import follow_redirects
from sitecheck.models import (
    DnsResult,
    HttpResult,
    HttpStatus,
    ProxyInfo,
    ProxyKind,
    RedirectTrace,
    TcpStatus,
    TlsStatus,
)

from .conftest import dns_ok, http_ok, probe, report, tls_ok

# ---------------------------------------------------------------- 重定向跟随

def _http(code: int, location: str = "") -> HttpResult:
    return HttpResult(status=HttpStatus.OK if code < 400 else HttpStatus.REJECT,
                      code=code, location=location)


def test_redirect_follows_same_host_chain():
    """同域 301 → 302 → 200：跟随 2 跳，记录每步与最终码。"""
    responses = [_http(301, "/a"), _http(302, "/b"), _http(200)]

    def fake(ip, host, path, port, timeout):
        return responses.pop(0)

    trace = follow_redirects("1.2.3.4", "example.com", "/", 443, probe_fn=fake)
    assert trace.hops == 2
    assert trace.final_code == 200
    assert trace.final_url == "/b"
    assert len(trace.steps) == 2
    assert "301 → /a" in trace.steps[0]
    assert not trace.truncated
    assert trace.followed


def test_redirect_stops_at_external_domain():
    """跳到外部域名立即停止，绝不探测第三方。"""
    calls: list[str] = []

    def fake(ip, host, path, port, timeout):
        calls.append(path)
        return _http(302, "https://evil.example.org/login")

    trace = follow_redirects("1.2.3.4", "example.com", "/", 443, probe_fn=fake)
    assert trace.external == "evil.example.org"
    assert "外部域名" in trace.detail
    # 只请求了首页这一次，没有跟着去探测第三方
    assert len(calls) == 1


def test_redirect_detects_loop():
    """重定向环：检测到重复路径立即停止，不无限跟随。"""
    def fake(ip, host, path, port, timeout):
        return _http(302, "/loop")

    trace = follow_redirects("1.2.3.4", "example.com", "/", 443, probe_fn=fake)
    assert trace.truncated
    assert "环" in trace.detail


def test_redirect_respects_max_hops():
    """始终 302：达到跳数上限即停，防止无限循环。"""
    def fake(ip, host, path, port, timeout):
        return _http(301, "/next")

    trace = follow_redirects("1.2.3.4", "example.com", "/", 443,
                             max_hops=2, probe_fn=fake)
    assert trace.hops == 2
    assert trace.truncated


def test_redirect_no_location_is_not_followed():
    """3xx 但无 Location：视为终点，不算跟随。"""
    def fake(ip, host, path, port, timeout):
        return _http(304)

    trace = follow_redirects("1.2.3.4", "example.com", "/", 443, probe_fn=fake)
    assert not trace.followed
    assert trace.final_code == 304


def test_redirect_render_in_diagnostic_section():
    """跟随结果出现在报告的诊断旁证段（不参与判定）。"""
    rep = report(probes=[probe("1.2.3.4", tls=tls_ok(), http=http_ok(200))])
    rep.redirect = RedirectTrace(steps=["301 → /home"], final_code=200,
                                 hops=1, detail="跟随 1 跳后落到 200")
    md = render.render_markdown(rep)
    assert "首页重定向" in md
    assert "301 → /home" in md
    assert "不参与" in md or "旁证" in md


# ---------------------------------------------------------------- DNS TTL

def test_parse_response_collects_ttl():
    """parse_response 从 A/AAAA 答案段收集 TTL（此前被丢弃）。"""
    # 手工构造一个含 1 条 A 记录、TTL=60 的 DNS 响应
    question = b"\x04test\x07example\x03com\x00" + struct.pack(">HH", 1, 1)
    answer = (b"\x04test\x07example\x03com\x00"
              + struct.pack(">HHIH", 1, 1, 60, 4)
              + bytes([1, 2, 3, 4]))
    header = struct.pack(">HHHHHH", 1, 0x8180, 1, 1, 0, 0)
    parsed = dns.parse_response(header + question + answer)
    assert parsed["ttls"] == [60]
    assert parsed["ips"] == ["1.2.3.4"]


def test_dns_result_carries_ttls():
    """DnsResult 带 ttls 字段，可进入 JSON 报告。"""
    result = DnsResult(server="223.5.5.5", name="阿里", status=dns.DnsStatus.OK,
                       ips=["1.2.3.4"], ttls=[30, 60], rcode=0)
    rep = report(dns=[result])
    data = json.loads(render.render_json(rep))
    assert data["dns"][0]["ttls"] == [30, 60]


def test_short_ttl_shown_in_report():
    """短 TTL（≤60s）在报告里带"可能近期切换"提示。"""
    result = dns_ok(["1.2.3.4"])
    result.ttls = [30]
    rep = report(dns=[result], doh=[])
    md = render.render_markdown(rep)
    assert "TTL 30" in md
    assert "近期切换" in md


# ---------------------------------------------------------------- TLS 版本 / ALPN

def test_tls_version_alpn_in_probe_table():
    """握手成功后 TLS 版本与 ALPN 出现在逐 IP 表格。"""
    rep = report(probes=[probe("1.2.3.4", tls=tls_ok(version="TLSv1.3", alpn="h2"),
                               http=http_ok(200))])
    md = render.render_markdown(rep)
    assert "TLSv1.3" in md
    assert "h2" in md


def test_tls_version_absent_when_no_handshake():
    """未握手时不显示版本，避免表格塞满占位符。"""
    from sitecheck.models import TlsResult
    tls = TlsResult(status=TlsStatus.BLOCKED, detail="RST")
    rep = report(probes=[probe("1.2.3.4", tls=tls)])
    md = render.render_markdown(rep)
    assert "TLSv1.3" not in md


# ---------------------------------------------------------------- audit 关键路径

def test_audit_classify_ip():
    """classify_ip 对常见异常地址给出明确标注，正常公网地址返回空。"""
    assert audit.classify_ip("0.0.0.0").startswith("屏蔽")
    assert audit.classify_ip("127.0.0.1") == "回环地址"
    assert audit.classify_ip("192.168.1.1") == "私有地址"
    assert audit.classify_ip("not-an-ip") == "非法地址"
    assert audit.classify_ip("8.8.8.8") == ""


def test_audit_summarize_empty():
    assert audit.summarize([]) == {
        "total": 0, "alive": 0, "dead": 0, "mismatch": 0,
        "blocked": 0, "duplicate": 0, "bogus": 0,
    }


def test_audit_summarize_counts():
    rows = [
        {"alive": True, "http": http_ok(200), "cert_match": True,
         "tls": TlsStatus.OK, "duplicate": False, "note": ""},
        {"alive": False, "http": None, "cert_match": None,
         "tls": None, "duplicate": True, "note": "回环地址"},
        {"alive": True, "http": http_ok(200), "cert_match": False,
         "tls": TlsStatus.BLOCKED, "duplicate": False, "note": ""},
    ]
    stats = audit.summarize(rows)
    assert stats["total"] == 3
    # alive 按「探测可达且 HTTP 拿到 2xx」计：第 1、3 行都满足
    assert stats["alive"] == 2
    assert stats["dead"] == 1
    assert stats["mismatch"] == 1
    assert stats["blocked"] == 1
    assert stats["duplicate"] == 1
    assert stats["bogus"] == 1


def test_audit_render_empty():
    assert "没有任何映射" in audit.render([])


def test_audit_render_rows():
    rows = [{
        "host": "example.com", "ip": "1.2.3.4", "dns": ["1.2.3.4"],
        "alive": True, "tcp": TcpStatus.OK, "tls": TlsStatus.OK,
        "cert_match": True, "http": http_ok(200), "note": "",
        "line": 5, "duplicate": False, "in_dns": True, "tls_detail": "",
    }]
    text = audit.render(rows)
    assert "example.com" in text
    assert "可用" in text
    assert "与 DNS 一致" in text
    assert "汇总" in text


# ---------------------------------------------------------------- dnsbench 关键路径

def test_dnsbench_verdict_of():
    """_verdict_of 按 poison 结构判定污染 / 干净 / 丢包。"""
    clean = {"latencies": [10.0], "poison": [("x", 3, []), ("y", 3, []), ("z", 3, [])]}
    assert "干净" in dnsbench._verdict_of(clean)
    poisoned = {"latencies": [10.0], "poison": [("fake.example", 0, ["1.2.3.4"])]}
    assert "污染" in dnsbench._verdict_of(poisoned)
    unreachable = {"latencies": [], "poison": []}
    assert dnsbench._verdict_of(unreachable) == "不可达"


def test_dnsbench_render_and_json():
    row = {"ip": "223.5.5.5", "name": "阿里", "latencies": [10.0, 12.0],
           "ok": 8, "total": 8, "avg": 11.0, "median": 11.0,
           "v6_ok": 2, "v6_total": 2, "verdict": "干净 (3/3 NXDOMAIN)",
           "poison": [("fake.example", 3, [])]}
    text = dnsbench.render([row])
    assert "阿里" in text
    assert "8/8" in text
    assert "干净" in text
    data = json.loads(dnsbench.to_json([row]))
    assert len(data) == 1
    # to_json 把 poison 元组转成可读 dict，便于 JSON 报告消费
    assert data[0]["poison"][0] == {"domain": "fake.example", "rcode": 3, "ips": []}


def test_dnsbench_bench_server_uses_injected_query(monkeypatch):
    """_bench_server 用注入的 udp_query，不打真实网络。"""
    def fake_udp(*a, **k):
        return (["9.9.9.9"], [], 0, False, 5.0)

    monkeypatch.setattr(dnsbench, "udp_query", fake_udp)
    row = dnsbench._bench_server(("223.5.5.5", "阿里"), timeout=1)
    assert row["ip"] == "223.5.5.5"
    assert row["latencies"]                 # 查了常用域名，记下延迟


# ---------------------------------------------------------------- proxy 关键路径

def test_proxy_env_detection(monkeypatch):
    """环境变量代理能被识别（确定性，不依赖系统配置）。"""
    monkeypatch.setenv("https_proxy", "http://127.0.0.1:8080")
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:8080")
    monkeypatch.setattr(proxy, "_read_wininet", lambda: None)
    info = proxy.detect()
    assert info.present
    assert "8080" in info.url


def test_proxy_bypass_loopback():
    info = ProxyInfo(kind=ProxyKind.ENV, url="http://127.0.0.1:8080",
                     source="test", no_proxy="localhost,127.0.0.1")
    assert proxy.is_bypassed(info, "localhost")
    assert proxy.is_bypassed(info, "127.0.0.1")
    assert not proxy.is_bypassed(info, "example.com")


def test_proxy_pattern_match_special_forms():
    assert proxy._match_pattern("foo", "<local>")          # 无点主机名
    assert not proxy._match_pattern("a.example.com", "<local>")
    assert proxy._match_pattern("x.example.com", "*.example.com")
    assert proxy._match_pattern("example.com", ".example.com")


def test_proxy_can_tunnel():
    http = ProxyInfo(kind=ProxyKind.ENV, url="http://127.0.0.1:8080", source="test")
    assert proxy.can_tunnel(http)
    pac = ProxyInfo(kind=ProxyKind.PAC, url="auto", source="test")
    assert not proxy.can_tunnel(pac)


def test_proxy_pattern_match():
    assert proxy._match_pattern("example.com", "example.com")
    assert proxy._match_pattern("sub.example.com", ".example.com")
    assert not proxy._match_pattern("evil.com", "example.com")
