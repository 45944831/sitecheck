# -*- coding: utf-8 -*-
"""P0 回归测试：IDN 归一化、取消贯穿全阶段、hosts 写入证书校验门禁。"""
from __future__ import annotations

from argparse import Namespace

from sitecheck import cli
from sitecheck import orchestrator as orch
from sitecheck.domain import to_ascii
from sitecheck.models import Layer, Report, Verdict
from sitecheck.probe import cert_matches


def test_idn_normalize_and_cert_match():
    puny = "xn--fsqu00a.xn--0zwm56d"
    assert to_ascii("例子.测试") == puny
    assert orch.normalize_domain("https://例子.测试/path") == puny
    assert cert_matches("例子.测试", [puny]) is True
    assert cert_matches(puny, ["例子.测试"]) is True
    assert cert_matches("www.例子.测试", ["*.%s" % puny]) is True


def test_to_ascii_fallback_for_invalid_labels():
    # IDNA 拒绝下划线 / 超长标签，逐标签回退不能抛异常
    assert to_ascii("a_b.例子.测试") == "a_b.xn--fsqu00a.xn--0zwm56d"
    assert to_ascii("*.例子.测试") == "*.xn--fsqu00a.xn--0zwm56d"
    long_bad = "例" * 70 + ".com"
    # 超长标签 IDNA 拒绝后逐标签剥离非 ASCII，输出必须是纯 ASCII 且幂等，
    # 绝不能把非 ASCII 原样透出（否则 socket/ssl 会拿到非法主机名）。
    fallback = to_ascii(long_bad)
    assert fallback.isascii() and fallback == to_ascii(fallback)
    assert to_ascii("") == ""


def test_cancel_stops_before_candidates(monkeypatch):
    """用户取消后不再收集远程情报、不发起后续阶段。"""
    calls = {"dns": 0, "control": 0, "candidates": 0}

    def slow_query(*_a, **_k):
        calls["dns"] += 1
        raise AssertionError("取消后不应发起 DNS 查询")

    monkeypatch.setattr(orch.dnsmod, "query_server", slow_query)
    monkeypatch.setattr(orch.dnsmod, "query_doh", slow_query)
    monkeypatch.setattr(orch, "_check_control",
                        lambda *_a, **_k: calls.__setitem__("control", 1) or [])
    monkeypatch.setattr(orch, "collect_candidates",
                        lambda *_a, **_k: calls.__setitem__("candidates", 1) or [])

    rep = orch.analyze("example.com", should_stop=lambda: True,
                       total_timeout=None)
    assert rep.incomplete == "用户取消"
    assert calls == {"dns": 0, "control": 0, "candidates": 0}


def test_cancel_during_dns_stops_submitting(monkeypatch):
    """DNS 阶段取消时，剩余服务器不再提交。"""
    submitted = []

    def fake_query(server, name, domain, timeout):
        submitted.append(name)
        return orch.dnsmod.DnsResult(server=server, name=name)

    monkeypatch.setattr(orch.dnsmod, "UDP_RESOLVERS",
                        [("1.1.1.1", "A"), ("2.2.2.2", "B"), ("3.3.3.3", "C")])
    monkeypatch.setattr(orch.dnsmod, "DOH_ENDPOINTS", [])
    monkeypatch.setattr(orch.dnsmod, "query_server", fake_query)
    state = {"cancelled": False}

    def stop():
        state["cancelled"] = True
        return True

    # 第一次检查就取消：一个查询都不该提交
    udp, doh = orch._resolve_all("example.com", 1.0, lambda *_a: None,
                                 "DNS", should_stop=stop)
    assert udp == [] and doh == [] and submitted == []


def test_cancel_during_altdomains(monkeypatch):
    from sitecheck import altdomains as altmod
    from sitecheck.models import AltDomain

    monkeypatch.setattr(altmod, "probe_alt_domain", lambda d: AltDomain(d))
    got = altmod.probe_alt_domains("example.com", ["www.example.com"],
                                   should_stop=lambda: True)
    assert got[0].usable is None and "检测中断" in got[0].detail


def test_apply_hosts_rejects_unverified_manual_ip(monkeypatch, capsys):
    args = Namespace(ip=["9.9.9.9"], apply_hosts=True)
    style = cli.Style(False)
    monkeypatch.setattr(cli.hostsmod, "apply",
                        lambda *_a: (_ for _ in ()).throw(AssertionError("不应写入")))

    # 未通过证书校验：即使 --ip 手填也拒绝写入
    rep = Report(domain="example.com", time="t", version="v",
                 verdict=Verdict(layer=Layer.DNS_POISONED, headline="?",
                                 hosts_entry_ips=["9.9.9.9"]))
    assert cli._apply_hosts_flow(rep, args, style) == 1
    assert "证书校验" in capsys.readouterr().out

    # 真实 IP 与未验证 IP 并存：只写真 IP，并明确提示忽略未验证项
    rep = Report(domain="example.com", time="t", version="v",
                 real_ips=["1.2.3.4"],
                 verdict=Verdict(layer=Layer.SUCCESS, headline="?"))
    written = []
    monkeypatch.setattr(cli.hostsmod, "validate_ips", lambda ips: ips)
    monkeypatch.setattr(cli.hostsmod, "plan", lambda *_a: ([], []))
    monkeypatch.setattr(cli.hostsmod, "apply",
                        lambda domain, ips: written.append(ips) or ("ok", None))
    monkeypatch.setattr(cli.hostsmod, "flush_dns", lambda: (True, ""))
    assert cli._apply_hosts_flow(rep, args, style) == 0
    assert written == [["1.2.3.4"]]
    assert "9.9.9.9" in capsys.readouterr().out
