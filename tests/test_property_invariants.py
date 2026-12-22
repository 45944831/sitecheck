# -*- coding: utf-8 -*-
"""属性测试：断言「任意输入下都必须成立」的不变量。

方法来自本地 weaknet 项目的 tests/test_prop_invariants.py：
手写用例只能覆盖想得到的情况；属性测试由 Hypothesis 生成随机输入并自动
缩小反例，专门抓「某个没被想到的字符串」触发的缺陷。
"""
from __future__ import annotations

import dataclasses
import html
import ipaddress
import struct

import pytest
from hypothesis import HealthCheck, example, given, settings
from hypothesis import strategies as st

from sitecheck import config, dns, hosts, probe, render
from sitecheck.domain import to_ascii
from sitecheck.exitcodes import EXIT_INCONCLUSIVE, EXIT_UNKNOWN, LAYER_EXIT, exit_code_for_report
from sitecheck.models import DnsResult, DnsStatus, Layer, Report
from sitecheck.orchestrator import normalize_domain
from sitecheck.verdict import _judge_impl

PROP = settings(
    max_examples=80,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.function_scoped_fixture],
)

TEXT = st.text(alphabet=st.characters(blacklist_categories=("Cs",)), max_size=100)
LABEL = st.from_regex(r"[a-z0-9]([a-z0-9-]{0,24}[a-z0-9])?", fullmatch=True)
DOMAIN = st.lists(LABEL, min_size=1, max_size=4).map(".".join)
IDN = st.sampled_from(["例子", "测试", "中国", "münchen", "bücher", "xn--fsqu00a"])


@example(":\x800")   # CI 上 Hypothesis 找到的反例：IDNA 剥离后新产生端口形式
@example("[:0]")     # IPv6 剥离后暴露端口形式，需迭代到固定点
@given(TEXT)
@PROP
def test_normalize_domain_never_raises_and_idempotent(raw):
    """任意文本都不许把检测入口打崩，且归一化必须幂等、输出 IDNA ASCII。"""
    got = normalize_domain(raw)
    assert got.isascii()
    assert got == got.lower()
    assert not got.startswith(".") and not got.endswith(".")
    assert normalize_domain(got) == got
    assert to_ascii(got) == got


@given(IDN, st.lists(TEXT, max_size=6))
@PROP
def test_idn_and_punycode_cert_match_agree(label, san):
    """Unicode 域名与其 punycode 形式面对同一组 SAN 必须得出相同结论。"""
    unicode_host = label + ".example.com"
    ascii_host = to_ascii(unicode_host)
    assert probe.cert_matches(unicode_host, san) == probe.cert_matches(ascii_host, san)


@given(TEXT, st.lists(TEXT, max_size=6))
@PROP
def test_cert_matches_total_and_boolean(host, san):
    assert isinstance(probe.cert_matches(host, san), bool)


@given(st.lists(IDN, min_size=1, max_size=3), st.integers(1, 28))
@PROP
def test_wildcard_never_matches_multi_level(labels, qtype):
    """通配符只匹配最左一级；任意 IDN 组合都不许跨级命中。"""
    san = ["*.example.com"]
    host = ".".join(labels) + ".example.com"
    expected = len(labels) == 1 and to_ascii(labels[0]) != ""
    assert probe.cert_matches(host, san) is expected
    assert probe.cert_matches("a." + host, san) is False


@given(DOMAIN, st.sampled_from([1, 28]), st.integers(0, 65535))
@PROP
def test_build_query_wire_format(domain, qtype, tid):
    """DNS 查询报文长度与头部字段必须与 qname 严格自洽。"""
    pkt = dns.build_query(domain, qtype=qtype, tid=tid)
    assert len(pkt) == 12 + len(domain) + 6
    assert struct.unpack(">H", pkt[0:2])[0] == tid
    assert struct.unpack(">H", pkt[2:4])[0] == 0x0100
    assert struct.unpack(">H", pkt[4:6])[0] == 1
    assert struct.unpack(">HH", pkt[-4:]) == (qtype, 1)
    assert isinstance(dns.parse_response(pkt), dict)


@given(st.binary(max_size=300))
@PROP
def test_parse_response_contract(data):
    """<12 字节显式拒绝，其余尽力解析（与既有解析契约一致）。"""
    if len(data) < 12:
        with pytest.raises(ValueError):
            dns.parse_response(data)
    else:
        assert isinstance(dns.parse_response(data), dict)


@given(TEXT, st.integers(0, 65535))
@PROP
def test_build_query_total_on_dirty_hosts(host, tid):
    """任意脏主机名都不许让 DNS 报文构造抛异常。"""
    pkt = dns.build_query(host, tid=tid)
    assert pkt[:2] == struct.pack(">H", tid)
    assert pkt[-4:] == struct.pack(">HH", 1, 1)


@given(TEXT)
@PROP
def test_parse_hosts_mapping_only_emits_valid_ips(text):
    mapping = dns.parse_hosts_mapping(text)
    assert isinstance(mapping, dict)
    for names, ips in mapping.items():
        assert isinstance(names, str)
        assert isinstance(ips, list)
        for ip in ips:
            assert str(ipaddress.ip_address(ip)) == ip


@given(st.lists(TEXT, max_size=8))
@PROP
def test_validate_ips_never_leaks_injection(items):
    """hosts 写入的唯一合法 IP 白名单：任意脏字符串要么被规范化，要么整体拒绝。"""
    try:
        out = hosts.validate_ips(items)
    except hosts.HostsError:
        return
    assert out
    for item in out:
        assert str(ipaddress.ip_address(item)) == item


@given(TEXT, TEXT)
@PROP
def test_html_shell_escapes_title(title, body):
    """任意标题里的尖括号都必须被转义，不能破坏 <title> 结构。"""
    page = render.html_shell(title, body)
    start = page.index("<title>") + len("<title>")
    end = page.index("</title>")
    assert page[start:end] == html.escape(str(title))


@given(DOMAIN, st.lists(TEXT, max_size=5), st.booleans())
@PROP
def test_judge_impl_pure_and_exit_code_bounded(domain, ips, partial):
    """判定核心不得修改 Report；退出码必须落在约定集合内。"""
    rep = Report(
        domain=domain,
        dns=[DnsResult(server="223.5.5.5", name="阿里", status=DnsStatus.OK, ips=ips)],
        control=[],
        incomplete="timeout" if partial else "",
    )
    before = dataclasses.asdict(rep)
    result = _judge_impl(rep)
    assert dataclasses.asdict(rep) == before
    assert isinstance(result.layer, Layer)
    rep.verdict = result
    assert exit_code_for_report(rep) in set(LAYER_EXIT.values()) | {EXIT_INCONCLUSIVE, EXIT_UNKNOWN}


@given(st.lists(st.sampled_from(["a", "mycorp", "", "<script>", "x" * 300]), max_size=4),
       st.lists(st.integers(), max_size=4))
@PROP
def test_config_parsers_total(labels, numbers):
    payload = [[x, y] for x, y in zip(labels, numbers, strict=False)]
    pairs = config.pairs(payload, [("223.5.5.5", "阿里")])
    assert pairs and all(isinstance(a, str) and isinstance(b, str) for a, b in pairs)
    assert isinstance(config.domains(payload), list)
