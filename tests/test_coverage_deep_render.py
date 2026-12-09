# -*- coding: utf-8 -*-
"""渲染层深层分支：Markdown/HTML/摘要的各种证据组合。"""
from __future__ import annotations

from dataclasses import replace

from sitecheck import render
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
    ProxyInfo,
    ProxyKind,
    RedirectTrace,
    SniControl,
    TcpStatus,
    TlsResult,
    TlsStatus,
    Verdict,
)
from tests.conftest import (
    dns_ok,
    http_malformed,
    http_ok,
    http_reject,
    probe,
    proxy,
    report,
)

_base_probe = probe


def probe(**kw):
    kw.setdefault("ip", "1.2.3.4")
    return _base_probe(**kw)


def verdict(**kw):
    defaults = dict(layer=Layer.SUCCESS, headline="可直连", evidence="证据",
                    hosts_advice="无需改 hosts")
    defaults.update(kw)
    return Verdict(**defaults)


def test_render_helper_branches():
    assert render._tls_text(probe(tls=TlsResult(status=TlsStatus.CHAIN_UNTRUSTED))) == (
        "成功(链不可信)")
    assert render._tls_text(probe(tls=TlsResult(status=TlsStatus.CERT_MISMATCH))) == (
        "成功(证书不匹配)")
    assert render._tls_text(probe(tls=TlsResult(status=TlsStatus.BLOCKED))) == "被切断"
    assert render._tls_text(probe(tls=TlsResult(status=TlsStatus.ERROR))) == "失败"
    assert render._tls_text(probe()) == "-"

    assert render._http_text(probe(http=HttpResult(status=HttpStatus.REJECT))) == "拒绝"
    assert render._http_text(probe(http=http_malformed())) == "响应异常"
    assert render._http_text(probe()) == "-"
    assert render._match_text(probe(tls=TlsResult(status=TlsStatus.OK,
                                                  cert_match=None))) == "无证书"

    p = report(proxy=ProxyInfo(kind=ProxyKind.PAC, url="auto.pac", source="系统设置"))
    text = render._proxy_text(p)
    assert "PAC 脚本仅展示" in text

    assert render._dns_ms_text(1500) == "1500 ms（响应缓慢）"
    assert render._confidence_text(None) == ""
    assert "强" in render._confidence_text(verdict(confidence="strong"))
    assert "强" in render._confidence_text(verdict(confidence="strong",
                                                 confidence_note="证书确认"))

    assert render._compact_text("。" * 200) == ("。" * 200)[:110] + "…"
    keyword = render._compact_text("甲。这里有对照实验证据。", 200, ("对照实验",))
    assert "对照实验" in keyword
    picked = render._compact_text("很长" * 80 + "。", 120)
    assert "…" in picked
    assert render._compact_hosts_advice(verdict(hosts_advice=""), report()) == ""
    assert "hosts" in render._compact_hosts_advice(
        verdict(hosts_advice="hosts 已有条目，其中失效 IP 需要清理"), report())


def test_resolution_consistency_branches():
    assert "均未返回地址" in render._resolution_consistency(report(dns=[], doh=[]))
    assert "完全一致" in render._resolution_consistency(report())
    disjoint = report(dns=[dns_ok(["1.1.1.1"])], doh=[dns_ok(["2.2.2.2"])])
    assert "完全不同" in render._resolution_consistency(disjoint)
    cdn = report(dns=[dns_ok(["1.1.1.1"]), dns_ok(["2.2.2.2"], server="1.1.1.1")],
                 doh=[])
    assert "CDN 就近调度" in render._resolution_consistency(cdn)
    only_doh = report(dns=[], doh=[dns_ok(["1.1.1.1"])])
    assert "仅远端加密解析返回地址" in render._resolution_consistency(only_doh)


def test_diagnostic_lines():
    r = report(
        dns_recheck=DnsRecheck(ip="1.2.3.4", resolved=["9.9.9.9"], consistent=False,
                               detail="解析链不一致"),
        happy_eyeballs="IPv6 回落提示",
        packet_loss=PacketLossSample(sent=4, received=2, detail="2/4 建连成功"),
        redirect=RedirectTrace(steps=["301 → /next"], hops=1, final_code=200),
        probes=[replace(probe(ip="1.2.3.4", tcp=TcpStatus.REFUSED),
                        port80=TcpStatus.OK)],
    )
    lines = render._diagnostic_lines(r)
    assert any("解析链核对" in x for x in lines)
    assert any("IPv6 回落" in x for x in lines)
    assert any("链路丢包抽样" in x for x in lines)
    assert any("首页重定向" in x for x in lines)
    assert any("端口 80 回退" in x for x in lines)

    empty = render._diagnostic_lines(report(verdict=None))
    assert empty == []


def test_dns_empty_and_summary():
    entry = DnsResult(server="s", name="n", status=DnsStatus.ERROR, rcode=-1,
                      error="connection refused")
    assert "connection refused" in render._dns_empty_text(entry)
    assert render._dns_empty_text(DnsResult(server="s", name="n",
                                            status=DnsStatus.EMPTY)) == "无记录"
    assert render._dns_empty_text(DnsResult(server="s", name="n",
                                            status=DnsStatus.NXDOMAIN)) == "NXDOMAIN"
    assert render._dns_empty_text(DnsResult(server="s", name="n",
                                            status=DnsStatus.TIMEOUT)) == "超时"
    assert render.render_summary(report()) == "未完成检测"
    assert "阻断点" in render.render_summary(report(verdict=verdict()))


def test_markdown_full_report():
    r = report(
        verdict=verdict(proxy_note="代理提示", fix_hint="下一步"),
        proxy=proxy(),
        sys_ips=["1.2.3.4"],
        real_ips=["1.2.3.4"],
        dns=[replace(dns_ok(["1.2.3.4"], ms=1500), ttls=[30])],
        doh=[replace(dns_ok(["1.2.3.4"], ms=1500), ttls=[300])],
        control=[ControlResult(host="a.example", ip="1.2.3.4", ok=False, detail="超时")],
        probes=[probe(http=http_ok(), http_proxy=http_ok(200))],
        sni_control=SniControl(ip="1.2.3.4", sni="a.example", handshake_ok=True,
                               status=TlsStatus.OK),
        hosts=[(7, "1.2.3.4")],
        flaky_evidence=["同 IP 结论冲突"],
        alt_domains=[AltDomain("www.example.com", True, "1.2.3.4", "可用")],
        tips=["补充提示"],
    )
    md = render.render_markdown(r)
    for snippet in ("证书归属：已确认", "链路抖动警告", "证书备用域名",
                    "补充信息", "代理提示", "系统解析结果",
                    "控制组全部不通", "响应缓慢", "TTL 30", "TTL 300",
                    "HTTP 代理", "SNI 对照实验", "第 7 行"):
        assert snippet in md, snippet

    other = report(
        sys_ips=["9.9.9.9"], dns=[dns_ok(["1.2.3.4"])],
        control=[ControlResult(host="a.example", ip="1.2.3.4", ok=False,
                               detail="不通")],
        hosts=[(1, "1.2.3.4")],
    )
    md2 = render.render_markdown(other)
    assert "含 hosts 影响" in md2 and "9.9.9.9" in md2
    assert "9.9.9.9" in md2
    assert "不通" in md2
    assert "第 1 行" in md2


def test_html_full_report():
    r = report(
        verdict=verdict(confidence="weak", confidence_note="证据不全",
                        fix_hint="请复测", hosts_advice="不要改 hosts"),
        proxy=proxy(),
        real_ips=["1.2.3.4"],
        dns=[replace(dns_ok(["1.2.3.4"]), ttls=[20])],
        doh=[dns_ok(["1.2.3.4"])],
        control=[ControlResult(host="a.example", ip="1.2.3.4", ok=False, detail="超时")],
        probes=[probe(http=http_reject(), http_proxy=http_ok(403))],
        sni_control=SniControl(ip="1.2.3.4", sni="a.example", handshake_ok=False,
                               status=TlsStatus.BLOCKED),
        alt_domains=[AltDomain("www.example.com", True, "1.2.3.4", "可用")],
        hosts=[(7, "1.2.3.4")],
        tips=["补充提示"],
        happy_eyeballs="x" * 200,
    )
    html = render.render_html(r)
    for snippet in ("证书归属：已确认", "证据强度", "下一步", "证书备用域名",
                    "可用的备用地址", "补充信息", "诊断旁证", "控制组全部不通",
                    "TTL 20", "HTTP(代理)", "SNI 对照实验", "第 7 行"):
        assert snippet in html, snippet

    compact = render.render_html(r, compact=True)
    assert "阻断点：可直连" in compact
    assert "TLS 握手未完成" not in compact

    other = report(
        dns=[dns_ok(["1.1.1.1"]), dns_ok(["2.2.2.2"], server="1.1.1.1")],
        sys_ips=["1.2.3.4"],
        verdict=None,
    )
    html2 = render.render_html(other, compact=True)
    assert "解析一致性" in html2
    assert "1.2.3.4" in html2
    assert render._layer_color(Layer.INCONCLUSIVE) == "#6b4fa8"
    assert render._layer_color(Layer.UNKNOWN) == "#b26a00"
