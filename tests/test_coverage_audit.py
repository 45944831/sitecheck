# -*- coding: utf-8 -*-
"""hosts 体检模块覆盖：DNS 对照 / 逐条探测 / 汇总渲染全部打桩。"""
from __future__ import annotations

import pytest

from sitecheck import audit
from sitecheck.models import (
    DnsResult,
    DnsStatus,
    HttpResult,
    HttpStatus,
    TcpStatus,
    TlsResult,
    TlsStatus,
)


def entry(line, ip, host):
    return {"line": line, "ip": ip, "host": host}


def dns_result(ips=None):
    return DnsResult(server="114", name="114", status=DnsStatus.OK,
                     ips=list(ips or []), rcode=0)


def tls(status=TlsStatus.OK, cert_match=True, detail=""):
    return TlsResult(status=status, cert_match=cert_match, detail=detail)


@pytest.mark.parametrize("ip,expected", [
    ("not-an-ip", "非法地址"),
    ("0.0.0.0", "屏蔽条目（0.0.0.0）"),
    ("127.0.0.1", "回环地址"),
    ("169.254.1.1", "链路本地地址"),
    ("224.0.0.1", "组播地址"),
    ("192.168.1.1", "私有地址"),
    ("64:ff9b::1", "保留地址"),
    ("1.2.3.4", ""),
])
def test_classify_ip(ip, expected):
    assert audit.classify_ip(ip) == expected


def test_run_empty_entries(monkeypatch):
    monkeypatch.setattr(audit.hostsmod, "parse_entries", lambda: [])
    assert audit.run() == []


def test_run_all_probe_paths(monkeypatch):
    entries = [
        entry(1, "0.0.0.0", "blocked.example"),
        entry(2, "1.2.3.4", "dead.example"),
        entry(3, "5.6.7.8", "tlsbad.example"),
        entry(4, "9.10.11.12", "good.example"),
        entry(5, "9.10.11.12", "good.example"),   # 重复
        entry(6, "13.14.15.16", "boom.example"),
        entry(7, "17.18.19.20", "dnsbad.example"),
    ]
    stages = []
    monkeypatch.setattr(audit.hostsmod, "parse_entries", lambda: entries)

    def fake_query(server, name, host, timeout):
        stages.append(f"dns:{host}")
        if host == "dnsbad.example":
            raise RuntimeError("dns failed")
        return dns_result(["5.6.7.8"])

    monkeypatch.setattr(audit.dnsmod, "query_server", fake_query)

    def fake_tcp(ip, port, timeout):
        stages.append(f"tcp:{ip}")
        if ip == "1.2.3.4":
            return TcpStatus.TIMEOUT, 0.0
        return TcpStatus.OK, 5.0

    monkeypatch.setattr(audit.probemod, "tcp_probe", fake_tcp)

    def fake_tls(ip, host, port, timeout):
        stages.append(f"tls:{host}")
        if host == "tlsbad.example":
            return tls(TlsStatus.BLOCKED, detail="RST")
        return tls()

    monkeypatch.setattr(audit.probemod, "tls_probe", fake_tls)

    def fake_http(ip, host, timeout):
        stages.append(f"http:{host}")
        if host == "boom.example":
            raise RuntimeError("http failed")
        return HttpResult(status=HttpStatus.OK, code=200)

    monkeypatch.setattr(audit.probemod, "http_probe", fake_http)
    rows = audit.run(timeout=1.0, progress=lambda *a: stages.append("progress"))

    assert len(rows) == 7
    assert {r["host"] for r in rows} == {
        "blocked.example", "dead.example", "tlsbad.example", "good.example",
        "boom.example", "dnsbad.example"}
    blocked = next(r for r in rows if r["host"] == "blocked.example")
    assert blocked["alive"] is False and "屏蔽" in blocked["note"]
    dead = next(r for r in rows if r["host"] == "dead.example")
    assert dead["tcp"] is TcpStatus.TIMEOUT and dead["tls"] is None
    tlsbad = next(r for r in rows if r["host"] == "tlsbad.example")
    assert tlsbad["tls"] is TlsStatus.BLOCKED and tlsbad["http"] is None
    good = [r for r in rows if r["host"] == "good.example"]
    assert sum(1 for r in good if r["duplicate"]) == 1
    assert all(r["in_dns"] is False for r in good)
    assert any(r["http"] is None and "探测异常" in r["note"] for r in rows)
    assert any(stage.startswith("dns:") for stage in stages)
    assert any(stage == "progress" for stage in stages)


def test_run_dns_exception_and_in_dns(monkeypatch):
    monkeypatch.setattr(audit.hostsmod, "parse_entries",
                        lambda: [entry(1, "5.6.7.8", "a.example")])
    monkeypatch.setattr(audit.dnsmod, "query_server",
                        lambda *_a, **_k: dns_result(["5.6.7.8"]))
    monkeypatch.setattr(audit.probemod, "tcp_probe", lambda *_a: (TcpStatus.OK, 1.0))
    monkeypatch.setattr(audit.probemod, "tls_probe",
                        lambda *_a: tls(TlsStatus.OK))
    monkeypatch.setattr(audit.probemod, "http_probe",
                        lambda *_a, **_k: HttpResult(status=HttpStatus.OK, code=200))
    rows = audit.run()
    assert rows[0]["in_dns"] is True and rows[0]["dns"] == ["5.6.7.8"]


def test_summarize_empty_and_stats():
    assert audit.summarize([])["total"] == 0
    rows = [
        {"alive": True, "http": HttpResult(status=HttpStatus.OK),
         "cert_match": True, "tls": TlsStatus.OK, "duplicate": False, "note": ""},
        {"alive": False, "http": None, "cert_match": False,
         "tls": TlsStatus.BLOCKED, "duplicate": True, "note": "异常"},
    ]
    stats = audit.summarize(rows)
    assert stats == {"total": 2, "alive": 1, "dead": 1, "mismatch": 1,
                     "blocked": 1, "duplicate": 1, "bogus": 1}


def test_render_empty():
    assert audit.render([]) == "hosts 文件里没有任何映射条目。"


def test_render_all_row_states():
    rows = [
        {"line": 1, "host": "bad.example", "ip": "0.0.0.0", "dns": [],
         "in_dns": False, "alive": False, "tcp": TcpStatus.UNREACHABLE,
         "tls": None, "cert_match": None, "http": None, "note": "屏蔽条目",
         "duplicate": False},
        {"line": 2, "host": "dead.example", "ip": "1.2.3.4", "dns": [],
         "in_dns": False, "alive": False, "tcp": TcpStatus.TIMEOUT,
         "tls": None, "cert_match": None, "http": None, "note": "",
         "duplicate": False},
        {"line": 3, "host": "ok.example", "ip": "5.6.7.8", "dns": ["5.6.7.8"],
         "in_dns": True, "alive": True, "tcp": TcpStatus.OK,
         "tls": TlsStatus.OK, "cert_match": True,
         "http": HttpResult(status=HttpStatus.OK, code=200), "note": "",
         "duplicate": False},
        {"line": 4, "host": "chain.example", "ip": "9.9.9.9", "dns": ["1.1.1.1"],
         "in_dns": False, "alive": True, "tcp": TcpStatus.OK,
         "tls": TlsStatus.CHAIN_UNTRUSTED, "cert_match": False,
         "http": HttpResult(status=HttpStatus.NO_RESPONSE), "note": "",
         "duplicate": True},
        {"line": 5, "host": "mismatch.example", "ip": "9.9.9.8", "dns": [],
         "in_dns": False, "alive": True, "tcp": TcpStatus.OK,
         "tls": TlsStatus.CERT_MISMATCH, "cert_match": False,
         "http": HttpResult(status=HttpStatus.MALFORMED), "note": "",
         "duplicate": False},
        {"line": 6, "host": "blocked.example", "ip": "9.9.9.7", "dns": [],
         "in_dns": False, "alive": True, "tcp": TcpStatus.OK,
         "tls": TlsStatus.BLOCKED, "cert_match": None,
         "http": HttpResult(status=HttpStatus.REJECT, code=403), "note": "",
         "duplicate": False},
    ]
    text = audit.render(rows)
    for expected in ("跳过", "不可达", "可用", "链不可信", "证书不匹配", "被切断",
                     "无响应", "响应异常", "不在 DNS 结果中", "与 DNS 一致",
                     "重复", "证书不属于该域名", "汇总："):
        assert expected in text
