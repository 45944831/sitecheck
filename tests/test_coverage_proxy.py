# -*- coding: utf-8 -*-
"""系统代理探测覆盖：注册表 / 环境变量 / CONNECT 隧道全部打桩。"""
from __future__ import annotations

import sys
import types

import pytest

from sitecheck import proxy
from sitecheck.models import ProxyInfo, ProxyKind


@pytest.mark.parametrize("raw,expected", [
    ("", ""),
    ("127.0.0.1:8080", "127.0.0.1:8080"),
    ("http=1.2.3.4:80;https=5.6.7.8:443", "5.6.7.8:443"),
    ("http=1.2.3.4:80", "1.2.3.4:80"),
    ("ftp=1.2.3.4:21;gopher=5.6.7.8:70", "1.2.3.4:21"),
])
def test_parse_proxy_server(raw, expected):
    assert proxy._parse_proxy_server(raw) == expected


def install_winreg(monkeypatch, values=None, open_error=False):
    values = values or {}

    class FakeKey:
        def __enter__(self):
            return self

        def __exit__(self, *_a):
            return False

        def QueryValueEx(self, name):
            if name not in values:
                raise OSError("missing")
            return values[name], 1

    def fake_open(*_a):
        if open_error:
            raise OSError("no registry")
        return FakeKey()

    module = types.ModuleType("winreg")
    module.HKEY_CURRENT_USER = "HKCU"
    module.OpenKey = fake_open
    module.QueryValueEx = lambda key, name: key.QueryValueEx(name)
    monkeypatch.setitem(sys.modules, "winreg", module)


def test_read_wininet_not_windows_or_no_module(monkeypatch):
    monkeypatch.setattr(proxy.os, "name", "posix")
    assert proxy._read_wininet() is None

    monkeypatch.setattr(proxy.os, "name", "nt")
    monkeypatch.setitem(sys.modules, "winreg", None)
    assert proxy._read_wininet() is None


def test_read_wininet_registry_paths(monkeypatch):
    monkeypatch.setattr(proxy.os, "name", "nt")

    install_winreg(monkeypatch, open_error=True)
    assert proxy._read_wininet() is None

    install_winreg(monkeypatch, {
        "ProxyEnable": 1,
        "ProxyServer": "http=1.2.3.4:80;https=5.6.7.8:443",
        "ProxyOverride": "*.local",
        "AutoConfigURL": "http://proxy/w.pac",
    })
    info = proxy._read_wininet()
    assert info.kind is ProxyKind.WININET
    assert info.url == "http://5.6.7.8:443" and info.no_proxy == "*.local"

    install_winreg(monkeypatch, {"ProxyEnable": 1, "ProxyServer": "127.0.0.1:8080"})
    info = proxy._read_wininet()
    assert info.url == "http://127.0.0.1:8080" and info.no_proxy == ""

    install_winreg(monkeypatch, {"AutoConfigURL": "http://proxy/w.pac"})
    info = proxy._read_wininet()
    assert info.kind is ProxyKind.PAC and info.url == "http://proxy/w.pac"

    install_winreg(monkeypatch, {"ProxyEnable": 0, "ProxyServer": "127.0.0.1:8080"})
    assert proxy._read_wininet() is None

    install_winreg(monkeypatch, {})
    assert proxy._read_wininet() is None


def test_read_env(monkeypatch):
    for key in proxy._ENV_KEYS + ("no_proxy", "NO_PROXY"):
        monkeypatch.delenv(key, raising=False)
    assert proxy._read_env() is None

    monkeypatch.setenv("https_proxy", "127.0.0.1:7890")
    monkeypatch.setenv("no_proxy", "localhost,*.local")
    info = proxy._read_env()
    assert info.kind is ProxyKind.ENV
    assert info.url == "http://127.0.0.1:7890"
    assert info.no_proxy == "localhost,*.local"
    assert "https_proxy" in info.source

    monkeypatch.delenv("https_proxy")
    monkeypatch.delenv("no_proxy")
    monkeypatch.setenv("ALL_PROXY", "http://127.0.0.1:1080")
    monkeypatch.setenv("NO_PROXY", "internal")
    info = proxy._read_env()
    assert info.url == "http://127.0.0.1:1080" and info.no_proxy == "internal"
    assert "all_proxy" in info.source.lower()


def test_detect_fallback_and_exceptions(monkeypatch):
    info = ProxyInfo(kind=ProxyKind.ENV, url="http://x")

    def boom():
        raise RuntimeError("probe failed")

    monkeypatch.setattr(proxy, "_read_wininet", boom)
    monkeypatch.setattr(proxy, "_read_env", lambda: info)
    assert proxy.detect() is info

    monkeypatch.setattr(proxy, "_read_wininet", lambda: info)
    assert proxy.detect() is info

    monkeypatch.setattr(proxy, "_read_wininet", lambda: None)
    monkeypatch.setattr(proxy, "_read_env", lambda: None)
    assert proxy.detect().kind is ProxyKind.NONE

    monkeypatch.setattr(proxy, "_read_env", boom)
    assert proxy.detect().kind is ProxyKind.NONE


@pytest.mark.parametrize("host,pattern,expected", [
    ("localhost", "<local>", True),
    ("a.b.example", "*.example", True),
    ("example", ".example", True),
    ("example", "example", True),
    ("a.example", "example", True),
    ("notexample", "example", False),
    ("a.b.example", "a.example", False),
    ("x", "", False),
])
def test_match_pattern(host, pattern, expected):
    assert proxy._match_pattern(host, pattern) is expected


def test_is_bypassed_and_can_tunnel():
    env = ProxyInfo(kind=ProxyKind.ENV, url="http://x", no_proxy="localhost;*.internal,<local>")
    assert proxy.is_bypassed(env, "LOCALHOST")
    assert proxy.is_bypassed(env, "api.internal")
    assert proxy.is_bypassed(env, "intranet")  # <local>
    assert not proxy.is_bypassed(env, "example.com")
    assert not proxy.is_bypassed(ProxyInfo(kind=ProxyKind.ENV, url="http://x"), "localhost")

    assert proxy.can_tunnel(env)
    assert proxy.can_tunnel(ProxyInfo(kind=ProxyKind.WININET, url="http://x"))
    assert not proxy.can_tunnel(ProxyInfo(kind=ProxyKind.PAC, url="http://x.pac"))
    assert not proxy.can_tunnel(ProxyInfo(kind=ProxyKind.ENV))


class FakeProxySocket:
    def __init__(self, chunks: list[bytes], error=None):
        self.chunks = list(chunks)
        self.error = error
        self.sent = b""
        self.closed = False

    def sendall(self, data):
        self.sent = data

    def recv(self, _n):
        if self.error:
            raise self.error
        return self.chunks.pop(0) if self.chunks else b""

    def close(self):
        self.closed = True


def patch_connect(monkeypatch, sock):
    monkeypatch.setattr(proxy.socket, "create_connection",
                        lambda *_a, **_k: sock)
    return sock


def test_open_tunnel_requires_host_port():
    with pytest.raises(OSError, match="代理地址无法解析"):
        proxy.open_tunnel(ProxyInfo(kind=ProxyKind.ENV), "example.com")


def test_open_tunnel_success(monkeypatch):
    sock = patch_connect(monkeypatch, FakeProxySocket([
        b"HTTP/1.1 200 Connection established\r\n",
        b"Proxy-Agent: test\r\n\r\n",
    ]))
    env = ProxyInfo(kind=ProxyKind.ENV, url="http://127.0.0.1:8080")
    assert proxy.open_tunnel(env, "example.com", 443, 1.0) is sock
    assert b"CONNECT example.com:443 HTTP/1.1" in sock.sent
    assert b"Host: example.com:443" in sock.sent


@pytest.mark.parametrize("chunks,message", [
    ([b""], "关闭了连接"),
    ([b"x" * (32 * 1024 + 1)], "响应头过大"),
    ([b"NOT HTTP\r\n\r\n"], "非 HTTP 响应"),
    ([b"HTTP/1.1 407 Proxy Auth\r\n\r\n"], "代理拒绝 CONNECT"),
])
def test_open_tunnel_errors(monkeypatch, chunks, message):
    sock = patch_connect(monkeypatch, FakeProxySocket(chunks))
    env = ProxyInfo(kind=ProxyKind.ENV, url="http://127.0.0.1:8080")
    with pytest.raises(OSError, match=message):
        proxy.open_tunnel(env, "example.com")
    assert sock.closed


def test_open_tunnel_recv_exception_closes(monkeypatch):
    sock = patch_connect(monkeypatch, FakeProxySocket([], error=OSError("recv failed")))
    env = ProxyInfo(kind=ProxyKind.ENV, url="http://127.0.0.1:8080")
    with pytest.raises(OSError, match="recv failed"):
        proxy.open_tunnel(env, "example.com")
    assert sock.closed
