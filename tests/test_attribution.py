# -*- coding: utf-8 -*-
"""归因细分与诊断旁证的测试：全部纯函数 / 打桩，不打真实网络。"""
from __future__ import annotations

from sitecheck import dns, render, verdict
from sitecheck.attribution import classify_chain_error, tcp_attribution
from sitecheck.diagnostics import happy_eyeballs_note, recheck_resolution
from sitecheck.models import Layer, TcpStatus

from .conftest import probe, report, tls_ok

# ---------------------------------------------------------------- 证书链根因

def test_chain_error_classification():
    assert classify_chain_error("certificate has expired", -3) == "证书已过期"
    assert classify_chain_error("self-signed certificate") == "自签证书"
    assert classify_chain_error("self signed certificate in certificate chain") == \
        "链中含自签根证书"
    assert classify_chain_error("unable to get local issuer certificate") == \
        "缺少中间证书或私有 CA"
    assert classify_chain_error("certificate is not yet valid") == \
        "证书过期或尚未生效"
    assert classify_chain_error("hostname mismatch") == "证书域名不匹配"
    assert classify_chain_error("some verify failed") == "证书链校验失败"
    assert classify_chain_error("") == ""


def test_chain_issue_surfaced_in_tips():
    tls = tls_ok(chain_trusted=False)
    tls.chain_issue = "证书已过期"
    tls.chain_error = "certificate has expired"
    rep = report(probes=[probe("1.2.3.4", tls=tls)])
    rep.verdict = verdict.judge(rep)
    tips = verdict.build_tips(rep, rep.probes[0], Layer.SUCCESS)
    assert any("证书已过期" in t for t in tips)
    assert any("改 hosts 无法解决" in t for t in tips)


# ---------------------------------------------------------------- TCP 归因

def test_tcp_attribution_distinguishes_status():
    assert "主动阻断" in tcp_attribution(TcpStatus.RESET)
    assert "路由黑洞" in tcp_attribution(TcpStatus.TIMEOUT)
    assert "端口未开放" in tcp_attribution(TcpStatus.REFUSED)
    assert "网络层不可达" in tcp_attribution(TcpStatus.UNREACHABLE)
    assert tcp_attribution(TcpStatus.OK) == ""


def test_tcp_blocked_recommendation_differs_by_status():
    reset = report(probes=[probe("1.2.3.4", tcp=TcpStatus.RESET)])
    timeout = report(probes=[probe("1.2.3.4", tcp=TcpStatus.TIMEOUT)])
    vr = verdict.judge(reset)
    vt = verdict.judge(timeout)
    assert vr.layer is Layer.TCP_BLOCKED
    assert vt.layer is Layer.TCP_BLOCKED
    assert "代理" in vr.hosts_advice
    assert "换网络" in vt.hosts_advice
    assert "RST" in vr.evidence


# ---------------------------------------------------------------- CNAME 链

def test_parse_response_collects_cname():
    # 构造一条 A 记录 + 一条 CNAME 的报文
    import socket
    import struct

    def name(n: str) -> bytes:
        return b"".join(bytes([len(x)]) + x.encode() for x in n.split(".")) + b"\x00"

    q = name("www.example.com") + struct.pack(">HH", 1, 1)
    cname_target = name("example.com")
    ans = (name("www.example.com")
           + struct.pack(">HHIH", 5, 1, 60, len(cname_target))
           + cname_target)
    ans += name("example.com") + struct.pack(">HHIH", 1, 1, 60, 4) \
        + socket.inet_aton("1.2.3.4")
    pkt = struct.pack(">HHHHHH", 1, 0x8180, 1, 2, 0, 0) + q + ans
    parsed = dns.parse_response(pkt)
    assert parsed["cnames"] == ["example.com"]
    assert parsed["ips"] == ["1.2.3.4"]


def test_cname_tip_present():
    rep = report()
    rep.dns[0].cnames = ["canonical.example.net"]
    rep.verdict = verdict.judge(rep)
    tips = verdict.build_tips(rep, None, rep.verdict.layer)
    assert any("canonical.example.net" in t for t in tips)


# ---------------------------------------------------------------- 解析链核对

def test_recheck_resolution_consistent():
    r = recheck_resolution("example.com", "1.2.3.4",
                           resolve_fn=lambda _d: ["1.2.3.4", "5.6.7.8"])
    assert r.consistent is True
    assert "一致" in r.detail


def test_recheck_resolution_inconsistent():
    r = recheck_resolution("example.com", "1.2.3.4",
                           resolve_fn=lambda _d: ["9.9.9.9"])
    assert r.consistent is False
    assert "浏览器" in r.detail


def test_recheck_resolution_handles_failure():
    def boom(_d):
        raise RuntimeError("resolver down")
    r = recheck_resolution("example.com", "1.2.3.4", resolve_fn=boom)
    assert r.consistent is True
    assert "未能完成" in r.detail


# ---------------------------------------------------------------- IPv6 回落

def test_happy_eyeballs_note():
    assert happy_eyeballs_note(True, False, True) != ""
    assert happy_eyeballs_note(True, True, True) == ""
    assert happy_eyeballs_note(False, False, False) == ""


# ---------------------------------------------------------------- 渲染

def test_diagnostics_render_in_markdown_and_html():
    from sitecheck.models import DnsRecheck, PacketLossSample

    rep = report()
    rep.dns_recheck = DnsRecheck(ip="1.2.3.4", resolved=["9.9.9.9"],
                                 consistent=False, detail="解析链不一致")
    rep.happy_eyeballs = "浏览器会先试 IPv6"
    rep.packet_loss = PacketLossSample(sent=4, received=3, rtt_avg_ms=50.0,
                                       detail="4 次中 3 次成功")
    md = render.render_markdown(rep)
    html = render.render_html(rep, compact=True)
    assert "诊断旁证" in md
    assert "解析链不一致" in md
    assert "诊断旁证" in html
    assert "浏览器会先试 IPv6" in html


def test_port80_fallback_render():
    from sitecheck.models import TcpStatus

    p = probe("1.2.3.4", tcp=TcpStatus.TIMEOUT)
    p.port80 = TcpStatus.OK
    rep = report(probes=[p])
    md = render.render_markdown(rep)
    assert "端口 80 回退" in md
