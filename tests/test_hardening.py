# -*- coding: utf-8 -*-
"""测试套件硬化：版本一致性、hosts 原子性故障注入、渲染快照、并发取消、属性测试。"""
from __future__ import annotations

import json
import random
import re
from pathlib import Path

import pytest

from sitecheck import dns, hosts, render
from sitecheck.attribution import classify_chain_error
from sitecheck.models import Layer, TcpStatus

from .conftest import dns_ok, probe, report, tls_ok

ROOT = Path(__file__).parent.parent


# ---------------------------------------------------------------- 版本一致性

def test_version_pyproject_matches_init_fallback():
    """打包历史 bug：pyproject 升了版本、__init__ fallback 没升，CI 自校验失败。"""
    version = ""
    for line in (ROOT / "pyproject.toml").read_text(encoding="utf-8").splitlines():
        if line.strip().startswith("version"):
            version = line.split("=", 1)[1].strip().strip('"').strip("'")
            break
    assert version, "pyproject 里找不到 version"
    init_text = (ROOT / "src/sitecheck/__init__.py").read_text(encoding="utf-8")
    fallbacks = re.findall(r'__version__\s*=\s*"([^"]+)"', init_text)
    assert fallbacks, "__init__ 里找不到版本 fallback"
    assert all(v == version for v in fallbacks), (
        "版本不一致：pyproject=%s, __init__ fallback=%s" % (version, fallbacks))


# ---------------------------------------------------------------- hosts 原子写入

def test_hosts_apply_atomic_on_replace_failure(monkeypatch, tmp_path):
    """os.replace 失败时原文件必须完好，临时文件必须清理。"""
    target = tmp_path / "hosts"
    original = "127.0.0.1 localhost\n"
    target.write_text(original, encoding="utf-8")

    monkeypatch.setattr(hosts, "backup", lambda path, keep=(): tmp_path / "bak")
    monkeypatch.setattr(hosts.os, "replace", lambda a, b: (_ for _ in ()).throw(
        OSError("disk full")))

    with pytest.raises(hosts.HostsError):
        hosts.apply("example.com", ["1.2.3.4"], path=target)

    assert target.read_text(encoding="utf-8") == original
    assert not (tmp_path / "hosts.sitecheck.tmp").exists()


def test_hosts_apply_atomic_on_permission_error(monkeypatch, tmp_path):
    target = tmp_path / "hosts"
    original = "127.0.0.1 localhost\n"
    target.write_text(original, encoding="utf-8")

    monkeypatch.setattr(hosts, "backup", lambda path, keep=(): tmp_path / "bak")
    monkeypatch.setattr(hosts, "_blocked_reason", lambda exc: "need-admin")

    def deny(a, b):
        err = PermissionError("denied")
        err.errno = 13
        raise err

    monkeypatch.setattr(hosts.os, "replace", deny)

    with pytest.raises(hosts.HostsError):
        hosts.apply("example.com", ["1.2.3.4"], path=target)

    assert target.read_text(encoding="utf-8") == original
    assert not (tmp_path / "hosts.sitecheck.tmp").exists()


# ---------------------------------------------------------------- 渲染快照

def test_markdown_report_structure_snapshot():
    """golden 快照：关键段落顺序与标题不能被文案改动悄悄破坏。"""
    rep = report(
        dns=[dns_ok(["1.2.3.4"])],
        doh=[dns_ok(["1.2.3.4"], name="DoH 阿里")],
        probes=[probe("1.2.3.4", tls=tls_ok(), http=None)],
        control=[], tips=["提示一"],
    )
    from sitecheck.models import Verdict
    rep.verdict = Verdict(
        layer=Layer.SUCCESS, headline="可以直连", evidence="证据", hosts_advice="无需改动")
    md = render.render_markdown(rep)
    headings = [line for line in md.splitlines() if line.startswith("#")]
    assert headings == [
        "# 网站直连检测：example.com",
        "## 结论",
        "## 补充信息",
        "## 本机环境",
        "## 控制组（探测可信度）",
        "## DNS 解析",
        "### 本机解析（UDP，走本机网络）",
        "### 远端解析（DoH，加密查询，不受 UDP 53 干扰）",
        "## 逐 IP 探测",
        "## 本机 hosts 现状",
    ]


# ---------------------------------------------------------------- 并发取消

def test_probe_candidates_cancel_stops_promptly(monkeypatch):
    """并发探测中途取消：不泄漏线程，只返回真正探测过的 IP。

    回归：此前候选一次性全部提交到线程池，取消信号要等到收割第一个结果
    才被看到，那时剩下的候选早就跑完了 —— 用户点了取消，探测仍在继续。
    现在改成「边收割边补充」，取消后新增的探测调用应止于一个并发窗口内。
    """
    from sitecheck import orchestrator

    calls = []
    monkeypatch.setattr(orchestrator.probemod, "tcp_probe",
                        lambda ip, p=443, t=8: (calls.append(ip),
                                                (TcpStatus.UNREACHABLE, 0.0))[1])

    candidates = [("1.2.%d.%d" % (i // 256, i % 256), "解析") for i in range(20)]
    # 第 3 次调用后触发取消
    def should_stop():
        return len(calls) >= 3

    results, truncated = orchestrator._probe_candidates(
        "example.com", candidates, 2.0, lambda *a: None, "test",
        should_stop=should_stop)
    assert truncated is True
    assert len(results) < len(candidates)
    # 取消后不应把候选全探完。取消瞬间线程池里已在执行的任务会跑完，
    # 所以上界是「一个并发窗口 + 已启动的那批」，而不是精确值。
    assert len(calls) < len(candidates)
    assert len(calls) <= orchestrator.MAX_WORKERS * 2


def test_probe_candidates_cancel_during_phase_b(monkeypatch):
    """阶段 B（TLS/HTTP）中途取消同样要立刻停，不把活着的 IP 全探完。"""
    from sitecheck import orchestrator

    tcp_calls = []
    monkeypatch.setattr(orchestrator.probemod, "tcp_probe",
                        lambda ip, p=443, t=8: (tcp_calls.append(ip),
                                                (TcpStatus.OK, 1.0))[1])
    probe_calls = []
    monkeypatch.setattr(orchestrator.probemod, "probe_ip",
                        lambda ip, *a, **k: (probe_calls.append(ip), {})[1])

    candidates = [("1.2.%d.%d" % (i // 256, i % 256), "解析") for i in range(20)]
    state = {"stop": False}

    def should_stop():
        return state["stop"]

    def progress(stage, msg, done, total):
        # 阶段 B 开始探测后触发取消
        if stage.endswith("TLS/HTTP）") and done >= 2:
            state["stop"] = True

    results, truncated = orchestrator._probe_candidates(
        "example.com", candidates, 2.0, progress, "test", should_stop=should_stop)
    assert truncated is True
    assert probe_calls
    assert len(probe_calls) < len(candidates)


# ---------------------------------------------------------------- 属性测试

def test_parse_response_never_crashes_on_random_bytes():
    """畸形 DNS 报文不能抛异常或死循环（属性测试，固定种子可复现）。"""
    rng = random.Random(20261207)
    for _ in range(400):
        n = rng.randint(0, 200)
        payload = bytes(rng.getrandbits(8) for _ in range(n))
        try:
            parsed = dns.parse_response(payload)
        except ValueError:
            # 只有"过短"这一种合法拒绝
            assert len(payload) < 12
            continue
        assert isinstance(parsed["ips"], list)
        assert isinstance(parsed["ipv6"], list)
        assert isinstance(parsed["cnames"], list)


def test_cert_matches_properties():
    """RFC 6125 匹配的不变量：精确名必中、通配符不跨级、大小写不敏感。"""
    from sitecheck.probe import cert_matches

    assert cert_matches("EXAMPLE.com", ["example.com"])
    assert cert_matches("www.example.com", ["*.example.com"])
    assert not cert_matches("a.b.example.com", ["*.example.com"])
    assert not cert_matches("example.com", ["*.example.com"])
    assert not cert_matches("evilexample.com", ["example.com"])
    assert not cert_matches("", ["example.com"])
    assert not cert_matches("example.com", [])


def test_chain_classifier_total():
    """分类器对任意输入都返回字符串，不抛异常。"""
    rng = random.Random(42)
    alphabet = "abcdefghijklmnopqrstuvwxyz -_."
    for _ in range(100):
        s = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 60)))
        result = classify_chain_error(s, rng.randint(-10, 10))
        assert isinstance(result, str)


# ---------------------------------------------------------------- Schema 兼容

def test_old_schema_json_without_new_fields_renders():
    """v5 的旧 JSON（缺 cnames / dns_recheck / packet_loss）仍能被新代码读取呈现。

    渲染函数吃的是 Report dataclass；这里模拟"旧报告只填老字段"，新增字段
    全部走默认值，确保渲染不因字段缺失崩溃。
    """
    from sitecheck.models import Verdict

    old = report(schema_version=5)
    old.verdict = Verdict(layer=Layer.SUCCESS, headline="可以直连", hosts_advice="无需改动")
    # 老报告的 DNS 条目没有 cnames 字段（dataclass 默认空）
    assert all(e.cnames == [] for e in old.dns)
    md = render.render_markdown(old)
    data = json.loads(render.render_json(old))
    assert "诊断旁证" not in md  # 无新旁证时不渲染空段
    assert data["schema_version"] == 5  # 保留旧报告的原始版本标记


def test_new_schema_roundtrip():
    """新报告 JSON 往返：所有新字段都能序列化且结构稳定。"""
    from sitecheck.models import SCHEMA_VERSION, DnsRecheck, PacketLossSample

    rep = report()
    rep.dns_recheck = DnsRecheck(ip="1.2.3.4", resolved=["1.2.3.4"],
                                 consistent=True, detail="一致")
    rep.packet_loss = PacketLossSample(sent=4, received=4, rtt_avg_ms=12.5)
    rep.happy_eyeballs = "提示"
    data = json.loads(render.render_json(rep))
    assert data["schema_version"] == SCHEMA_VERSION
    assert data["dns_recheck"]["consistent"] is True
    assert data["packet_loss"]["sent"] == 4
    assert data["packet_loss"]["received"] == 4  # loss_percent 是运行时属性，不入 JSON
    assert data["happy_eyeballs"] == "提示"


# ---------------------------------------------------------------- CLI 退出码矩阵

def test_cli_exit_code_matrix_through_main(monkeypatch, capsys):
    """main() 真实返回码：各判定层经 CLI 主函数传出，不是只测内部函数。"""
    from sitecheck import cli
    from sitecheck.models import Verdict

    layers_and_codes = [
        (Layer.SUCCESS, 0),
        (Layer.TLS_BLOCKED, 14),
        (Layer.TCP_BLOCKED, 15),
        (Layer.DNS_FAIL, 16),
        (Layer.INCONCLUSIVE, 3),
    ]
    for layer, expected in layers_and_codes:
        rep = report(verdict=Verdict(layer=layer, headline=layer.value,
                                     hosts_advice="test"))
        monkeypatch.setattr(cli.orchestrator, "analyze",
                            lambda *a, _r=rep, **k: _r)
        code = cli.main(["check", "example.com", "--quiet"])
        assert code == expected, "layer=%s 期望退出码 %d，实际 %d" % (
            layer, expected, code)
    capsys.readouterr()  # 消费输出，避免干扰
