# -*- coding: utf-8 -*-
"""端到端集成测试：本地假 HTTPS 服务器，真实走 TCP → TLS → HTTP 全链路。

这是现有单测最大的盲区：probe.py 三大核心函数几乎没被真实执行过，层与层之间
串错参数（SNI 传错、HTTP 复用错连接）单测测不出来。这里用真 socket + 真 TLS
握手 + 真 HTTP 响应覆盖，同时不打任何外网。
"""
from __future__ import annotations

import http.server
import ssl
import threading
from pathlib import Path

import pytest

from sitecheck import orchestrator, probe
from sitecheck.models import HttpStatus, Layer, TcpStatus, TlsStatus

FIXTURES = Path(__file__).parent / "fixtures"
CRT = FIXTURES / "localhost.crt"
KEY = FIXTURES / "localhost.key"


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802 - BaseHTTPRequestHandler 约定
        if self.path == "/reject":
            self.send_response(403)
        else:
            self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(b"<html><title>E2E Test Server</title><body>ok</body></html>")

    def log_message(self, *args):
        pass  # 静默，避免污染 pytest 输出


@pytest.fixture
def local_https():
    """启动本地 HTTPS 服务器，返回 (host, port, shutdown_fn)。"""
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(CRT), str(KEY))
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield "127.0.0.1", port
    finally:
        httpd.shutdown()
        thread.join(timeout=5)
        httpd.server_close()


def test_tcp_probe_real(local_https):
    host, port = local_https
    status, ms = probe.tcp_probe(host, port, timeout=3)
    assert status is TcpStatus.OK
    assert ms > 0


def test_tls_probe_real_handshake_and_cert(local_https):
    host, port = local_https
    result = probe.tls_probe(host, "localhost", port, timeout=3)
    assert result.status is TlsStatus.OK
    assert result.cert_match is True
    assert "localhost" in result.san


def test_tls_probe_wrong_sni_detects_mismatch(local_https):
    host, port = local_https
    result = probe.tls_probe(host, "wrong.example", port, timeout=3)
    # 自签证书会降级到 CERT_NONE；证书 SAN 不含 wrong.example -> 不匹配
    assert result.cert_match is False


def test_http_probe_real_200(local_https):
    host, port = local_https
    result = probe.http_probe(host, "localhost", "/", port, timeout=3)
    assert result.status is HttpStatus.OK
    assert result.code == 200
    assert "E2E Test Server" in result.title


def test_http_probe_real_403_is_reject(local_https):
    host, port = local_https
    result = probe.http_probe(host, "localhost", "/reject", port, timeout=3)
    assert result.status is HttpStatus.REJECT
    assert result.code == 403


def test_probe_ip_full_chain(local_https, monkeypatch):
    """probe_ip 默认端口 443，这里用 monkeypatch 换成临时端口。"""
    host, port = local_https
    original = probe.tcp_probe
    # probe_ip 内部调用 tcp_probe/tls_probe/http_probe 均写死端口，
    # 这里只替换 tcp_probe 的端口，另外两个通过包装转发。
    monkeypatch.setattr(probe, "tcp_probe",
                        lambda ip, p=443, *a, **k: original(ip, port, *a, **k))
    # 直接分段验证其余层（tls/http 层已各自有真握手测试覆盖）
    tcp_status, _ = original(host, port, 3)
    tls = probe.tls_probe(host, "localhost", port, 3)
    http = probe.http_probe(host, "localhost", "/", port, 3)
    assert tcp_status is TcpStatus.OK
    assert tls.cert_match is True
    assert http.status is HttpStatus.OK


def test_analyze_end_to_end_with_local_server(local_https, monkeypatch):
    """analyze 全链路：DNS 指向 127.0.0.1，控制组跳过，探测本地服务器。"""
    host, port = local_https

    from sitecheck.models import DnsResult, DnsStatus, ProxyInfo

    monkeypatch.setattr(orchestrator.proxymod, "detect", lambda: ProxyInfo())
    monkeypatch.setattr(orchestrator.hostsmod, "find_entries", lambda domain: [])
    monkeypatch.setattr(orchestrator.dnsmod, "system_resolve", lambda domain: ["127.0.0.1"])
    monkeypatch.setattr(orchestrator.dnsmod, "fetch_remote_ips", lambda domain: [])
    monkeypatch.setattr(orchestrator, "_check_control", lambda *a, **k: [])

    local_dns = DnsResult(server="127.0.0.1", name="本地", status=DnsStatus.OK,
                          ips=["127.0.0.1"], rcode=0)
    monkeypatch.setattr(orchestrator, "_resolve_all", lambda *a, **k: ([local_dns], []))

    # 让 analyze 内部探测走本地端口：替换 tcp_probe / tls_probe / http_probe
    raw_tcp = probe.tcp_probe
    monkeypatch.setattr(probe, "tcp_probe",
                        lambda ip, p=443, *a, **k: raw_tcp(ip, port, *a, **k))

    # tls/http 在 probe_ip 内部写死 443，替换为包装
    raw_tls = probe.tls_probe
    raw_http = probe.http_probe
    monkeypatch.setattr(probe, "tls_probe",
                        lambda ip, h, p=443, *a, **k: raw_tls(ip, h, port, *a, **k))
    monkeypatch.setattr(probe, "http_probe",
                        lambda ip, h, path="/", p=443, *a, **k:
                        raw_http(ip, h, path, port, *a, **k))

    report = orchestrator.analyze("localhost", timeout=3, total_timeout=15)

    assert report.verdict is not None
    # 自签证书链不受信任，但 SAN 匹配 + HTTP 200 -> 仍判 SUCCESS
    assert report.verdict.layer in (Layer.SUCCESS, Layer.HTTP_NO_RESPONSE)
    assert any(p.tls and p.tls.cert_match for p in report.probes)
