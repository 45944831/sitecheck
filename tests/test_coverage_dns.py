# -*- coding: utf-8 -*-
"""DNS 传输层与远端源覆盖：socket / DoH / 缓存全部打桩。"""
from __future__ import annotations

import socket
import struct
import urllib.error

import pytest

from sitecheck import dns
from sitecheck.models import DnsStatus
from tests.test_dns_parse import build_response


def name(text: str) -> bytes:
    out = b""
    for label in text.split("."):
        if label:
            out += bytes([len(label)]) + label.encode()
    return out + b"\x00"


class FakeUdpSocket:
    def __init__(self, response=b"", error=None):
        self.response = response
        self.error = error
        self.sent = None
        self.timeout = None
        self.closed = False

    def settimeout(self, value):
        self.timeout = value

    def sendto(self, packet, addr):
        self.sent = (packet, addr)

    def recvfrom(self, _size):
        if self.error:
            raise self.error
        return self.response, ("1.2.3.4", 53)

    def close(self):
        self.closed = True


class FakeTcpSocket:
    def __init__(self, chunks: list[bytes]):
        self.chunks = list(chunks)
        self.sent = b""

    def __enter__(self):
        return self

    def __exit__(self, *_a):
        return False

    def sendall(self, data):
        self.sent = data

    def recv(self, _n):
        return self.chunks.pop(0) if self.chunks else b""


class FakeResponse:
    def __init__(self, payload: bytes):
        self.payload = payload

    def __enter__(self):
        return self

    def __exit__(self, *_a):
        return False

    def read(self):
        return self.payload


# ---------------------------------------------------------------- wire

def test_build_query_skips_empty_labels():
    query = dns.build_query("example.com.", tid=7)
    assert query[:2] == struct.pack(">H", 7)
    assert query.endswith(struct.pack(">HH", dns.QTYPE_A, 1))


def test_read_name_edge_cases():
    assert dns._read_name(b"\x41", 0) == ("", 0)          # 保留位非法
    assert dns._read_name(b"\x05ab", 0) == ("", 1)        # 标签越界
    assert dns._read_name(b"\xc0", 0) == ("", 0)          # 指针缺第二字节
    assert dns._read_name(b"\x03www\xc0\x0c", 0)[0] == "www"  # 目标偏移不可读


def test_parse_response_malformed_answers():
    pkt = struct.pack(">HHHHHH", 1, 0x8180, 1, 2, 0, 0) + name("x.test") + struct.pack(">HH", 1, 1)
    parsed = dns.parse_response(pkt)                       # 答案段越界
    assert parsed["ips"] == []

    pkt = struct.pack(">HHHHHH", 1, 0x8180, 1, 1, 0, 0) + name("x.test") + struct.pack(">HH", 1, 1)
    pkt += b"\xc0\x0c" + struct.pack(">HHIH", 28, 1, 60, 4) + b"\x00" * 4
    parsed = dns.parse_response(pkt)                       # AAAA 长度不对
    assert parsed["ipv6"] == []


def test_parse_response_bad_aaaa_ntop(monkeypatch):
    monkeypatch.setattr(dns.socket, "inet_ntop", lambda *_a: (_ for _ in ()).throw(OSError()))
    data = build_response(answers=[(28, b"\x00" * 16)])
    assert dns.parse_response(data)["ipv6"] == []


@pytest.mark.parametrize("rcode,ips,expected", [
    (3, [], DnsStatus.NXDOMAIN),
    (2, [], DnsStatus.ERROR),
    (0, ["1.2.3.4"], DnsStatus.OK),
    (0, [], DnsStatus.EMPTY),
])
def test_status_from(rcode, ips, expected):
    assert dns._status_from(rcode, ips, []) is expected


# ---------------------------------------------------------------- UDP

def test_udp_query_success_and_out_params(monkeypatch):
    response = build_response(answers=[
        (1, socket.inet_aton("1.2.3.4")),
        (5, name("cdn.example.net")),
    ])
    sock = FakeUdpSocket(response)
    monkeypatch.setattr(dns.socket, "socket", lambda *_a, **_k: sock)
    cnames, ttls = [], []
    ips, ipv6, rcode, truncated, ms = dns.udp_query(
        "example.com", "223.5.5.5", cnames_out=cnames, ttls_out=ttls)
    assert ips == ["1.2.3.4"] and rcode == 0 and truncated is False
    assert cnames == ["cdn.example.net"] and ttls == [300]
    assert sock.closed and sock.timeout == 4.0
    assert ms >= 0


@pytest.mark.parametrize("error,rcode", [
    (TimeoutError(), -1),
    (OSError("no route"), -1),
    (None, -2),  # 响应太短 -> parse_response 抛 ValueError
])
def test_udp_query_errors(monkeypatch, error, rcode):
    sock = FakeUdpSocket(b"\x00" if error is None else b"", error=error)
    monkeypatch.setattr(dns.socket, "socket", lambda *_a, **_k: sock)
    result = dns.udp_query("example.com", "223.5.5.5")
    assert result[2] == rcode and sock.closed


# ---------------------------------------------------------------- TCP

def test_tcp_query_success_and_out_params(monkeypatch):
    response = build_response(answers=[
        (1, socket.inet_aton("1.2.3.4")),
        (5, name("cdn.example.net")),
    ])
    framed = struct.pack(">H", len(response)) + response
    fake = FakeTcpSocket([framed[:2], framed[2:6], framed[6:]])
    monkeypatch.setattr(dns.socket, "create_connection", lambda *_a, **_k: fake)
    cnames, ttls = [], []
    ips, ipv6, rcode = dns.tcp_query("example.com", "223.5.5.5",
                                     cnames_out=cnames, ttls_out=ttls)
    assert ips == ["1.2.3.4"] and rcode == 0
    assert cnames == ["cdn.example.net"] and ttls == [300]
    assert struct.unpack(">H", fake.sent[:2])[0] == len(fake.sent) - 2


@pytest.mark.parametrize("chunks,expected", [
    ([b""], (-1)),
    ([b"\x00\x10", b""], (-1)),
])
def test_tcp_query_incomplete(monkeypatch, chunks, expected):
    monkeypatch.setattr(dns.socket, "create_connection",
                        lambda *_a, **_k: FakeTcpSocket(chunks))
    assert dns.tcp_query("example.com", "223.5.5.5")[2] == expected


def test_tcp_query_exception(monkeypatch):
    def boom(*_a, **_k):
        raise OSError("tcp down")

    monkeypatch.setattr(dns.socket, "create_connection", boom)
    assert dns.tcp_query("example.com", "223.5.5.5") == ([], [], -1)


def test_recv_exact_partial():
    sock = FakeTcpSocket([b"ab", b"cd", b"e"])
    assert dns._recv_exact(sock, 5) == b"abcde"


# ---------------------------------------------------------------- query_server / DoH

def test_query_server_truncated_and_aaaa(monkeypatch):
    calls = []

    def udp(host, server, qtype, timeout, **kwargs):
        calls.append(qtype)
        if qtype == dns.QTYPE_A:
            kwargs.get("cnames_out", []).append("cdn.example.net")
            return ["1.2.3.4"], [], 0, True, 10.0
        return [], ["2606::1"], 0, False, 20.0

    def tcp(host, server, qtype, timeout, **kwargs):
        return ["1.2.3.5"], [], 0

    monkeypatch.setattr(dns, "udp_query", udp)
    monkeypatch.setattr(dns, "tcp_query", tcp)
    result = dns.query_server("223.5.5.5", "阿里", "example.com", 1.0)
    assert result.ips == ["1.2.3.5"] and result.ipv6 == ["2606::1"]
    assert result.cnames == ["cdn.example.net"] and result.ms == 20.0
    assert calls == [dns.QTYPE_A, dns.QTYPE_AAAA]


@pytest.mark.parametrize("rcode,status", [
    (-1, DnsStatus.TIMEOUT), (-2, DnsStatus.ERROR), (3, DnsStatus.NXDOMAIN),
])
def test_query_server_statuses(monkeypatch, rcode, status):
    monkeypatch.setattr(dns, "udp_query", lambda *a, **k: ([], [], rcode, False, 1.0))
    assert dns.query_server("x", "n", "example.com").status is status


def test_doh_query_success_and_out_params(monkeypatch):
    response = build_response(answers=[
        (1, socket.inet_aton("1.2.3.4")),
        (5, name("cdn.example.net")),
    ])

    class Opener:
        def open(self, req, timeout=None):
            assert req.headers["Accept"] == "application/dns-message"
            assert "dns=" in req.full_url
            return FakeResponse(response)

    monkeypatch.setattr(dns, "_DOH_OPENER", Opener())
    cnames, ttls = [], []
    ips, ipv6, rcode, ms, err = dns.doh_query(
        "https://doh", "DoH", "example.com", cnames_out=cnames, ttls_out=ttls)
    assert ips == ["1.2.3.4"] and rcode == 0 and err == ""
    assert cnames == ["cdn.example.net"] and ttls == [300]


def test_doh_query_error(monkeypatch):
    class Opener:
        def open(self, *_a, **_k):
            raise urllib.error.URLError("doh down")

    monkeypatch.setattr(dns, "_DOH_OPENER", Opener())
    ips, ipv6, rcode, _ms, err = dns.doh_query("https://doh", "DoH", "example.com")
    assert (ips, ipv6, rcode) == ([], [], -1) and "doh down" in err


def test_query_doh_success_and_statuses(monkeypatch):
    def fake(endpoint, name, host, qtype, timeout, **kwargs):
        if qtype == dns.QTYPE_A:
            kwargs.get("cnames_out", []).append("cdn.example.net")
            return ["1.2.3.4"], [], 0, 10.0, ""
        return [], ["2606::1"], 0, 5.0, ""

    monkeypatch.setattr(dns, "doh_query", fake)
    result = dns.query_doh("https://doh", "DoH", "example.com")
    assert result.ips == ["1.2.3.4"] and result.ipv6 == ["2606::1"]
    assert result.cnames == ["cdn.example.net"] and result.ms == 10.0

    monkeypatch.setattr(dns, "doh_query",
                        lambda *a, **k: ([], [], -1, 1.0, "timed out"))
    assert dns.query_doh("https://doh", "DoH", "x").status is DnsStatus.TIMEOUT

    monkeypatch.setattr(dns, "doh_query",
                        lambda *a, **k: ([], [], -2, 1.0, "bad"))
    assert dns.query_doh("https://doh", "DoH", "x").status is DnsStatus.ERROR


def test_system_resolve(monkeypatch):
    monkeypatch.setattr(dns.socket, "getaddrinfo",
                        lambda *_a: [(2, 1, 6, "", ("1.2.3.4", 0)),
                                     (2, 1, 6, "", ("1.2.3.4", 0)),
                                     (10, 1, 6, "", ("::1", 0, 0, 0))])
    assert dns.system_resolve("example.com") == ["1.2.3.4", "::1"]

    def boom(*_a):
        raise socket.gaierror("no dns")

    monkeypatch.setattr(dns.socket, "getaddrinfo", boom)
    assert dns.system_resolve("example.com") == []


# ---------------------------------------------------------------- 远程源

def test_parse_hosts_mapping_edge_cases():
    text = """
    # comment
    1.2.3.4  Example.COM.  # trailing
    bad-ip ignored.example
    999.1.1.1 bad.example
    5.6.7.8
    1.2.3.4 dup.example other.example
    """
    mapping = dns.parse_hosts_mapping(text)
    assert mapping == {
        "example.com": ["1.2.3.4"],
        "dup.example": ["1.2.3.4"],
        "other.example": ["1.2.3.4"],
    }


def test_fetch_remote_ips_cache_and_errors(monkeypatch):
    dns._remote_cache.clear()
    # 空 URL 分支必须靠空默认源触发，不能再退回真实 REMOTE_HOSTS_URL
    monkeypatch.setattr(dns, "REMOTE_HOSTS_URL", "")

    def forbidden(*_a, **_k):
        raise AssertionError("空 URL 分支不应发起网络请求")

    monkeypatch.setattr(dns.urllib.request, "urlopen", forbidden)
    assert dns.fetch_remote_ips("example.com", url="") == []
    monkeypatch.undo()

    class Resp:
        def __enter__(self):
            return self

        def __exit__(self, *_a):
            return False

        def read(self, _n):
            return b"1.2.3.4 example.com\n"

    monkeypatch.setattr(dns.urllib.request, "urlopen", lambda *_a, **_k: Resp())
    assert dns.fetch_remote_ips("Example.com.", url="https://source") == ["1.2.3.4"]
    assert dns.fetch_remote_ips("example.com", url="https://source") == ["1.2.3.4"]
    assert dns._remote_cache["https://source"][2] is False

    monkeypatch.setattr(dns.urllib.request, "urlopen",
                        lambda *_a, **_k: (_ for _ in ()).throw(OSError("offline")))
    dns._remote_cache.clear()
    assert dns.fetch_remote_ips("example.com", url="https://source") == []
    assert dns._remote_cache["https://source"][2] is True
    assert dns.fetch_remote_ips("example.com", url="https://source") == []
    dns._remote_cache.clear()
