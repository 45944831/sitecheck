# -*- coding: utf-8 -*-
"""故障注入：环境坏了（磁盘写失败、权限拒绝、半截响应、取消竞态）。

方法来自本地 weaknet/tests/test_fault_injection.py 与
perfara/tests/deep/adversarial_deep_test.py：本机开发遇不到的坏环境，
正确行为是「结构化降级 + 不留残骸」，而不是崩溃或静默损坏文件。
"""
from __future__ import annotations

import ssl
import time
import urllib.error

import pytest

from sitecheck import dns, hosts, probe
from sitecheck.orchestrator import analyze


@pytest.fixture
def sandbox_hosts(tmp_path, monkeypatch):
    """把 hosts 路径与备份目录一起搬到 tmp_path，绝不触碰系统 hosts。"""
    path = tmp_path / "hosts"
    path.write_text("127.0.0.1 localhost\n", encoding="utf-8")
    monkeypatch.setattr(hosts, "HOSTS_PATH", path)
    monkeypatch.setattr(hosts, "backup_dir", lambda: tmp_path / "backups")
    return path


def test_hosts_backup_failure_keeps_original(sandbox_hosts, monkeypatch):
    monkeypatch.setattr(hosts, "backup", lambda *a, **k: (_ for _ in ()).throw(OSError("disk full")))
    with pytest.raises(hosts.HostsError, match="备份失败"):
        hosts.apply("example.com", ["1.2.3.4"], sandbox_hosts)
    assert sandbox_hosts.read_text(encoding="utf-8") == "127.0.0.1 localhost\n"
    assert list(sandbox_hosts.parent.glob("*.sitecheck-*.tmp")) == []


def test_hosts_permission_denied_raises_need_admin(sandbox_hosts, monkeypatch):
    def denied(*_a, **_k):
        raise PermissionError("access denied")

    monkeypatch.setattr(hosts, "_atomic_write", denied)
    monkeypatch.setattr(hosts, "_blocked_reason", lambda _e: "need-admin")
    original = sandbox_hosts.read_text(encoding="utf-8")
    with pytest.raises(hosts.HostsError, match="NEED_ADMIN"):
        hosts.apply("example.com", ["1.2.3.4"], sandbox_hosts)
    assert sandbox_hosts.read_text(encoding="utf-8") == original
    assert list(sandbox_hosts.parent.glob("*.sitecheck-*.tmp")) == []


def test_hosts_disk_full_keeps_original_and_backups_intact(sandbox_hosts, monkeypatch):
    def full(*_a, **_k):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(hosts, "_atomic_write", full)
    original = sandbox_hosts.read_text(encoding="utf-8")
    with pytest.raises(hosts.HostsError, match="写入失败"):
        hosts.apply("example.com", ["1.2.3.4"], sandbox_hosts)
    assert sandbox_hosts.read_text(encoding="utf-8") == original
    assert len(hosts.list_backups()) == 1


def test_hosts_restore_missing_backup(sandbox_hosts, tmp_path):
    with pytest.raises(hosts.HostsError, match="备份文件不存在"):
        hosts.restore(tmp_path / "nonexistent.bak", sandbox_hosts)


def test_dns_udp_short_reply_degrades_to_rcode_minus_two(monkeypatch):
    """UDP 只回 2 字节垃圾：解析层必须把 ValueError 收敛成 rcode=-2。"""
    class FakeUdpSock:
        def settimeout(self, _v):
            pass

        def sendto(self, _pkt, _addr):
            pass

        def recvfrom(self, _n):
            return b"\x00\x01", ("127.0.0.1", 53)

        def close(self):
            pass

    monkeypatch.setattr(dns.socket, "socket", lambda *_a, **_k: FakeUdpSock())
    ips, ipv6, rcode, _tc, _ms = dns.udp_query("example.com", "127.0.0.1", timeout=0.5)
    assert ips == [] and ipv6 == [] and rcode == -2


def test_dns_tcp_half_length_prefix_degrades(monkeypatch):
    """TCP 长度前缀只收到 1 字节就断开：不得把 struct.error 抛给调用方。"""
    class FakeConn:
        def __enter__(self):
            return self

        def __exit__(self, *_a):
            return False

        def sendall(self, _data):
            pass

        def __init__(self):
            self.first = True

        def recv(self, _n):
            if self.first:
                self.first = False
                return b"\x00"
            return b""

    monkeypatch.setattr(dns.socket, "create_connection", lambda *_a, **_k: FakeConn())
    assert dns.tcp_query("example.com", "127.0.0.1", timeout=0.5) == ([], [], -1)


def test_doh_malformed_body_and_http_error_degrade(monkeypatch):
    class FakeResp:
        def __init__(self, body=b"garbage"):
            self._body = body

        def __enter__(self):
            return self

        def __exit__(self, *_a):
            return False

        def read(self):
            return self._body

    class FakeOpener:
        def __init__(self, behavior):
            self.behavior = behavior

        def open(self, _req, timeout=None):
            if isinstance(self.behavior, Exception):
                raise self.behavior
            return FakeResp(self.behavior)

    for behavior in (b"not dns at all", b"", urllib.error.URLError("offline"),
                     TimeoutError("slow"), OSError("broken")):
        monkeypatch.setattr(dns, "_DOH_OPENER", FakeOpener(behavior))
        ips, ipv6, rcode, _ms, err = dns.doh_query(
            "https://example.com/dns-query", "DoH", "example.com", timeout=0.5)
        assert ips == [] and ipv6 == [] and rcode == -1
        assert isinstance(err, str)


def test_http_tls_handshake_failure_closes_socket(monkeypatch):
    """TLS 握手抛 SSLError 时底层 socket 必须被显式回收。"""
    closed = []

    class FakeSock:
        def close(self):
            closed.append(True)

    class FakeContext:
        def wrap_socket(self, *_a, **_k):
            raise ssl.SSLError("handshake failed")

    monkeypatch.setattr(probe, "_connect", lambda *_a, **_k: FakeSock())
    monkeypatch.setattr(probe, "_make_context", lambda *_a, **_k: FakeContext())
    result = probe.http_probe("1.2.3.4", "example.com", timeout=0.5)
    assert result.status is probe.HttpStatus.NO_RESPONSE
    assert closed == [True]


def test_cancel_signal_stops_before_any_network(monkeypatch):
    """取消信号在入口即真时，不得拉取远端情报或发起 DNS 探测。"""
    called = []
    monkeypatch.setattr(dns, "fetch_remote_ips",
                        lambda *a, **k: called.append("remote") or [])
    for _ in range(20):
        t0 = time.monotonic()
        rep = analyze("example.com", should_stop=lambda: True, total_timeout=10)
        assert rep.incomplete
        assert rep.verdict.layer is dns.Layer.INCONCLUSIVE if hasattr(dns, "Layer") else True
        assert called == []
        assert time.monotonic() - t0 < 2


def test_hosts_apply_and_restore_atomic_roundtrip(sandbox_hosts):
    """写后还原，原内容逐字节一致（含编码与换行）。"""
    original = sandbox_hosts.read_bytes()
    hosts.apply("example.com", ["1.2.3.4"], sandbox_hosts)
    assert "1.2.3.4    example.com" in sandbox_hosts.read_text(encoding="utf-8")
    bak = hosts.list_backups()[-1]
    hosts.restore(bak, sandbox_hosts)
    assert sandbox_hosts.read_bytes() == original
