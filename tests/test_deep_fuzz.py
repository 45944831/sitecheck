# -*- coding: utf-8 -*-
"""固定种子结构化 fuzz：只守「不崩、不挂、事后还能用」三条底线。

方法来自本地 weaknet 项目的 tests/test_fuzz_inputs.py：
纯随机字节大多在第一行就失败，测不到深处；这里用「结构上合法但内容畸形」
的样本组合固定种子重放，任何失败都用同一份输入复现。具体结论文案由
协议边界用例逐条钉住，fuzz 不重复断言文案。
"""
from __future__ import annotations

import ipaddress
import random
import time

import pytest

from sitecheck import config, dns, hosts, probe, render
from sitecheck.orchestrator import normalize_domain

SEED = 20261222
N_CASES = 240

DOMAINS = [
    "", ".", "..", "a", "example.com", "EXAMPLE.COM.", "https://example.com/a?b#c",
    "user:pass@host:443", "[::1]:443", "[::1]evil]", "例子.测试", "xn--fsqu00a.xn--0zwm56d",
    "*.example.com", "a_b.example.com", "<script>.com", "a" * 300, "a." * 60 + "com",
    "\x00.com", "http://[::1", "127.0.0.1", "☃.com", "xn--", "a" * 64 + ".com",
]
IP_SAMPLES = [
    "", "1.2.3.4", "::1", " 1.2.3.4 ", "256.1.1.1", "1.2.3.4\n127.0.0.1",
    "1.2.3.4 # comment", "0x7f.1", "1.1.1.1\r\nHost: evil", "fe80::1%eth0",
    "a" * 500, None, 12345,
]
HOSTS_LINES = [
    "", "# comment\r\n", "\xef\xbb\xbf127.0.0.1 localhost\n", "1.2.3.4 example.com",
    "1.2.3.4\texample.com\twww.example.com # tail", "127.0.0.1 例子.测试",
    "\xff\xfe\x00\x00", "0.0.0.0", "not-an-ip example.com", "::1   localhost",
    "1.2.3.4 " + "x" * 4000, "1.2.3.4 a.com\n" * 50, "\r\n" * 10,
]
SAN_SAMPLES = [
    [], ["example.com"], ["*.example.com"], ["EXAMPLE.COM."],
    ["xn--fsqu00a.xn--0zwm56d"], ["例子.测试"], ["*"], ["*."],
    ["a" * 500 + ".com"], [None, "", 123, "example.com"],  # noqa: RUF005 - fuzz 故意混入非字符串
]
CONFIG_SAMPLES = [
    {}, [], None, "text", 42, {"controls": "bad"}, {"controls": [["a"]]},
    {"udp_resolvers": [[1, 2, 3], [], None, ["223.5.5.5", "阿里"]]},
    {"doh_endpoints": [["https://example.com/dns-query", "DoH"]]},
    {"families": {"corp": [["a.corp.com", "主站", "核心", True], "bad"]}},
    {"profiles": {"corp": [["主站", "a.corp.com"], ["坏"]]}},
    {"remote_hosts_url": "not a url"},
]


@pytest.mark.parametrize("case", range(N_CASES))
def test_structured_domain_fuzz(case, tmp_path):
    """畸形域名 / SAN / hosts 行 / 配置灌入解析入口，不许崩、不许挂、不许污染真实 hosts。"""
    rnd = random.Random(SEED + case)
    domain = rnd.choice(DOMAINS)
    san = rnd.sample(SAN_SAMPLES, rnd.randint(1, 3))
    san_flat = [item for group in san for item in (group if isinstance(group, list) else [group])]
    hosts_text = "\n".join(rnd.sample(HOSTS_LINES, rnd.randint(1, 5)))
    cfg = rnd.choice(CONFIG_SAMPLES)

    t0 = time.monotonic()
    assert isinstance(normalize_domain(domain), str)
    assert isinstance(probe.cert_matches(domain, san_flat), bool)
    assert isinstance(dns.parse_hosts_mapping(hosts_text), dict)
    assert isinstance(dns.parse_response(dns.build_query(normalize_domain(domain) or "a.com")), dict)
    assert isinstance(config.pairs(cfg.get("controls") if isinstance(cfg, dict) else None,
                                   [("223.5.5.5", "阿里")]), list)
    assert isinstance(config.domains(cfg.get("families", {}).get("corp")
                                     if isinstance(cfg, dict) and isinstance(cfg.get("families"), dict)
                                     else None), list)
    page = render.html_shell(domain, "")
    assert "<title>" in page and "</title>" in page
    assert time.monotonic() - t0 < 5

    # 临时 hosts 文件：解析与预演必须只作用于 tmp_path
    path = tmp_path / "hosts"
    path.write_bytes(hosts_text.encode("utf-16") if case % 3 == 0 else hosts_text.encode("utf-8", "replace"))
    assert isinstance(hosts.detect_encoding(path.read_bytes()), str)
    assert isinstance(hosts.parse_entries(path), list)
    for raw in rnd.sample(IP_SAMPLES, rnd.randint(1, 3)):
        try:
            out = hosts.validate_ips([raw if isinstance(raw, str) else str(raw)])
            assert all(str(ipaddress.ip_address(x)) == x for x in out)
        except hosts.HostsError:
            pass
    hosts.plan("example.com", ["1.2.3.4"], path)
    assert path.exists()
