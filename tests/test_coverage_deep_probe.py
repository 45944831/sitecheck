# -*- coding: utf-8 -*-
"""探测层深层分支：证书降级、异常归类、HTTP 边界、socket 打桩。"""
from __future__ import annotations

import ssl

from sitecheck import probe
from sitecheck.models import (
    HttpResult,
    HttpStatus,
    ProxyInfo,
    ProxyKind,
    TcpStatus,
    TlsResult,
    TlsStatus,
)


class FakeSock:
    def __init__(self, recv_data=(b"",), recv_error=None, send_error=None,
                 close_error=False):
        self.chunks = list(recv_data)
        self.recv_error = recv_error
        self.send_error = send_error
        self.close_error = close_error
        self.timeouts = []
        self.closed = False

    def settimeout(self, value):
        self.timeouts.append(value)

    def sendall(self, data):
        if self.send_error:
            raise self.send_error

    def recv(self, _n):
        if self.recv_error:
            raise self.recv_error
        return self.chunks.pop(0) if self.chunks else b""

    def close(self):
        if self.close_error:
            raise OSError("close failed")
        self.closed = True


class FakeTLS(FakeSock):
    def __init__(self, cert=None, der=b"", alpn="h2", version="TLSv1.3",
                 alpn_error=False, close_error=False, **kw):
        super().__init__(**kw)
        self.cert = cert or {}
        self.der = der
        self.alpn = alpn
        self.version_text = version
        self.alpn_error = alpn_error
        self.close_error = close_error

    def __enter__(self):
        return self

    def __exit__(self, *_a):
        return False

    def getpeercert(self, binary_form=False):
        return self.der if binary_form else self.cert

    def cipher(self):
        return ("TLS_AES_128_GCM_SHA256", "TLSv1.3", 128)

    def selected_alpn_protocol(self):
        if self.alpn_error:
            raise ValueError("no alpn")
        return self.alpn

    def version(self):
        return self.version_text

    def close(self):
        if self.close_error:
            raise OSError("close failed")
        self.closed = True


class FakeCtx:
    def __init__(self, tls, wrap_error=None):
        self.tls = tls
        self.wrap_error = wrap_error

    def wrap_socket(self, *_a, **_k):
        if self.wrap_error:
            raise self.wrap_error
        return self.tls


def tls_result(**kw):
    defaults = dict(status=TlsStatus.OK, cn="example.com", san=["example.com"],
                    cert_match=True, version="TLSv1.3", alpn="h2", days_left=90)
    defaults.update(kw)
    return TlsResult(**defaults)


def test_cert_and_context_branches(monkeypatch):
    assert probe.cert_matches("a.b.example.com", ["*.example.com"]) is False
    assert probe.cert_matches("example.com", ["*.example.com"]) is False
    assert probe.cert_matches("www.example.com", ["*.example.com", ""]) is True
    assert probe.cert_matches("", ["example.com"]) is False
    assert probe.cert_matches("example.com", [""]) is False

    ctx = probe._make_context(verify=False)
    assert ctx.check_hostname is False and ctx.verify_mode == ssl.CERT_NONE

    class NoAlpn:
        def set_alpn_protocols(self, _protocols):
            raise NotImplementedError

    monkeypatch.setattr(ssl, "create_default_context", lambda: NoAlpn())
    assert probe._make_context(alpn=["h2"]) is not None


def test_days_left_and_peercert(monkeypatch):
    assert probe._days_left("") is None
    assert probe._days_left("Wed, 01 Jan 2020 00:00:00 GMT") < 0
    assert probe._days_left("not a date") is None

    class NoDer:
        def getpeercert(self, binary_form=False):
            return {} if not binary_form else b""

    assert probe._peercert_dict(NoDer()) == {}

    class BadDer:
        def getpeercert(self, binary_form=False):
            if binary_form:
                raise ssl.SSLError("bad der")
            return {}

    assert probe._peercert_dict(BadDer()) == {}

    real_der = probe.ssl.DER_cert_to_PEM_cert
    monkeypatch.setattr(probe.ssl, "DER_cert_to_PEM_cert", lambda _d: "pem")

    class Der:
        def getpeercert(self, binary_form=False):
            return b"der" if binary_form else {}

    monkeypatch.setattr(probe.ssl._ssl, "_test_decode_cert",
                        lambda _p: {"subject": (("commonName", "x"),)}, raising=False)
    assert probe._peercert_dict(Der())["subject"][0][1] == "x"
    monkeypatch.setattr(probe.ssl, "DER_cert_to_PEM_cert", real_der)


def test_handshake_and_classify(monkeypatch):
    monkeypatch.setattr(probe, "_connect", lambda *_a: FakeSock(close_error=True))
    monkeypatch.setattr(probe, "_make_context",
                        lambda **_k: FakeCtx(FakeTLS(
                            cert={"subject": ((("commonName", "example.com"),),),
                                  "subjectAltName": (("DNS", "example.com"),),
                                  "notAfter": "Wed, 01 Jan 2030 00:00:00 GMT"},
                            alpn_error=True, close_error=True)))
    result = probe._handshake("1.2.3.4", "example.com", 443, 1.0, True, None)
    assert result.status is TlsStatus.OK and result.alpn == "" and result.cert_match is True

    cases = [
        (TimeoutError(), TlsStatus.BLOCKED),
        (TimeoutError(), TlsStatus.BLOCKED),
        (ConnectionResetError(), TlsStatus.BLOCKED),
        (ssl.SSLEOFError(), TlsStatus.BLOCKED),
        (ssl.SSLZeroReturnError(), TlsStatus.BLOCKED),
        (ssl.SSLError("EOF occurred in violation"), TlsStatus.BLOCKED),
        (ssl.SSLError("bad certificate"), TlsStatus.ERROR),
        (ConnectionRefusedError(), TlsStatus.ERROR),
        (OSError("unreachable"), TlsStatus.ERROR),
    ]
    for exc, status in cases:
        got = probe._classify_tls_error(exc, 1.0)
        assert got.status is status and got.detail


def test_tls_probe_fallback(monkeypatch):
    calls = []

    def handshake(*_args, **kw):
        calls.append(kw)
        if len(calls) == 1:
            raise ssl.SSLCertVerificationError("certificate has expired")
        return tls_result(chain_trusted=False, days_left=90)

    monkeypatch.setattr(probe, "_handshake", handshake)
    result = probe.tls_probe("1.2.3.4", "example.com")
    assert result.status is TlsStatus.OK and result.chain_trusted is False
    assert result.chain_error and calls[1]["verify"] is False

    def fail_again(*_args, **kw):
        if kw["verify"]:
            raise ssl.SSLCertVerificationError("expired")
        raise TimeoutError()

    monkeypatch.setattr(probe, "_handshake", fail_again)
    result = probe.tls_probe("1.2.3.4", "example.com")
    assert result.status is TlsStatus.BLOCKED

    monkeypatch.setattr(probe, "_handshake", lambda *_a, **_k: (_ for _ in ()).throw(
        ConnectionResetError()))
    assert probe.tls_probe("1.2.3.4", "example.com").status is TlsStatus.BLOCKED


def test_tcp_probe_and_proxy(monkeypatch):
    calls = []
    real_connect = probe._connect

    def connect(ip, port, timeout, proxy_info=None):
        calls.append((ip, port, proxy_info))
        raise {
            0: ConnectionRefusedError,
            1: ConnectionResetError,
            2: TimeoutError,
            3: OSError,
        }[(len(calls) - 1) % 4]()

    monkeypatch.setattr(probe, "_connect", connect)
    assert probe.tcp_probe("1.2.3.4")[0] is TcpStatus.REFUSED
    assert probe.tcp_probe("1.2.3.4")[0] is TcpStatus.RESET
    assert probe.tcp_probe("1.2.3.4")[0] is TcpStatus.TIMEOUT
    assert probe.tcp_probe("1.2.3.4")[0] is TcpStatus.UNREACHABLE

    monkeypatch.setattr(probe, "_connect", real_connect)
    monkeypatch.setattr(probe.proxymod, "can_tunnel", lambda _p: True)
    monkeypatch.setattr(probe.proxymod, "open_tunnel",
                        lambda *_a: FakeSock())
    sock = probe._connect("1.2.3.4", 443, 1.0,
                          ProxyInfo(kind=ProxyKind.ENV, url="http://p:8080"))
    assert isinstance(sock, FakeSock)


def test_read_helpers(monkeypatch):
    assert probe._read_until_header_end(FakeSock(recv_data=())) == (b"", False)
    assert probe._read_until_header_end(FakeSock(recv_data=(b"x" * 20,)), limit=10) == (
        b"x" * 20, False)

    assert probe._read_body_sample(FakeSock(recv_data=()), b"head") == b"head"
    assert probe._read_body_sample(
        FakeSock(recv_error=OSError("gone")), b"head") == b"head"
    assert probe._read_body_sample(
        FakeSock(recv_data=(b"<title>Hi</title>",)), b"") == b"<title>Hi</title>"


def http_ctx(tls, wrap_error=None):
    return FakeCtx(tls, wrap_error)


def test_http_probe_branches(monkeypatch):
    def bad_connect(*_a):
        raise OSError("refused")

    monkeypatch.setattr(probe, "_connect", bad_connect)
    assert probe.http_probe("1.2.3.4", "example.com").status is HttpStatus.NO_RESPONSE

    monkeypatch.setattr(probe, "_connect", lambda *_a: FakeSock())
    monkeypatch.setattr(probe, "_make_context",
                        lambda **_k: http_ctx(None, ssl.SSLError("no tls")))
    assert probe.http_probe("1.2.3.4", "example.com").status is HttpStatus.NO_RESPONSE

    tls = FakeTLS(recv_data=())
    tls.send_error = OSError("send failed")
    monkeypatch.setattr(probe, "_make_context", lambda **_k: http_ctx(tls))
    assert "发送失败" in probe.http_probe("1.2.3.4", "example.com").detail

    tls = FakeTLS(recv_error=TimeoutError())
    monkeypatch.setattr(probe, "_make_context", lambda **_k: http_ctx(tls))
    assert "超时" in probe.http_probe("1.2.3.4", "example.com").detail

    tls = FakeTLS(recv_data=())
    monkeypatch.setattr(probe, "_make_context", lambda **_k: http_ctx(tls))
    assert "未收到任何字节" in probe.http_probe("1.2.3.4", "example.com").detail

    tls = FakeTLS(recv_data=(b"GARBAGE\r\n\r\n",))
    monkeypatch.setattr(probe, "_make_context", lambda **_k: http_ctx(tls))
    assert probe.http_probe("1.2.3.4", "example.com").status is HttpStatus.MALFORMED

    tls = FakeTLS(recv_data=(
        b"HTTP/1.1 302 Found\r\nLocation: /next\r\n\r\n<title>Next</title>",))
    monkeypatch.setattr(probe, "_make_context", lambda **_k: http_ctx(tls))
    got = probe.http_probe("1.2.3.4", "example.com")
    assert got.status is HttpStatus.OK and got.location == "/next" and got.title == "Next"

    tls = FakeTLS(recv_data=(b"HTTP/1.1 200 OK\r\nX: 1\r\n",))
    monkeypatch.setattr(probe, "_make_context", lambda **_k: http_ctx(tls))
    got = probe.http_probe("1.2.3.4", "example.com")
    assert got.status is HttpStatus.OK and "提前关闭" in got.detail

    real_re = probe._STATUS_RE

    class BadRe:
        def match(self, *_a):
            raise RuntimeError("unexpected")

    tls = FakeTLS(recv_data=(b"HTTP/1.1 200 OK\r\n\r\n",))
    monkeypatch.setattr(probe, "_make_context", lambda **_k: http_ctx(tls))
    monkeypatch.setattr(probe, "_STATUS_RE", BadRe())
    got = probe.http_probe("1.2.3.4", "example.com")
    assert "未预期错误" in got.detail
    monkeypatch.setattr(probe, "_STATUS_RE", real_re)


def test_probe_ip_paths(monkeypatch):
    monkeypatch.setattr(probe, "tcp_probe", lambda *_a: (TcpStatus.OK, 5.0))
    monkeypatch.setattr(probe, "tls_probe", lambda *_a, **_k: tls_result())
    monkeypatch.setattr(probe, "http_probe", lambda *_a, **_k: HttpResult(
        status=HttpStatus.OK, code=200))

    got = probe.probe_ip("1.2.3.4", "example.com", skip_tcp=True)
    assert got["tcp"] is TcpStatus.OK and got["tcp_ms"] == 0.0
    assert got["http"] is not None
    assert probe.probe_ip("::1", "example.com")["family"] == 6

    monkeypatch.setattr(probe, "tcp_probe", lambda *_a: (TcpStatus.TIMEOUT, 5.0))
    got = probe.probe_ip("1.2.3.4", "example.com")
    assert got["tls"] is None and got["http"] is None

    monkeypatch.setattr(probe, "tcp_probe", lambda *_a: (TcpStatus.OK, 5.0))
    monkeypatch.setattr(probe, "tls_probe", lambda *_a, **_k: tls_result(cert_match=False))
    got = probe.probe_ip("1.2.3.4", "example.com")
    assert got["http"] is None


def test_probe_success_paths(monkeypatch):
    assert probe._days_left("Wed, 01 Jan 2030 00:00:00") >= 0  # 无时区回退 UTC

    class Der:
        def getpeercert(self, binary_form=False):
            return b"der" if binary_form else {}

    monkeypatch.setattr(probe.os, "unlink", lambda _p: (_ for _ in ()).throw(
        OSError("busy")))
    monkeypatch.setattr(probe.ssl, "DER_cert_to_PEM_cert", lambda _d: "pem")
    monkeypatch.setattr(probe.ssl._ssl, "_test_decode_cert", lambda _p: {"a": 1},
                        raising=False)
    assert probe._peercert_dict(Der()) == {"a": 1}

    monkeypatch.undo()
    monkeypatch.setattr(probe, "_handshake", lambda *_a, **_k: tls_result())
    assert probe.tls_probe("1.2.3.4", "example.com").status is TlsStatus.OK

    monkeypatch.setattr(probe, "_connect", lambda *_a, **_k: FakeSock())
    assert probe.tcp_probe("1.2.3.4")[0] is TcpStatus.OK
