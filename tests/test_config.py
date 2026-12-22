# -*- coding: utf-8 -*-
"""SITECHECK_CONFIG 可选清单覆盖测试（全部离线）。"""
from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest

from sitecheck import config as configmod

SAMPLE = {
    "controls": [["a.example", "A"], ["b.example", "B"]],
    "udp_resolvers": [["9.9.9.9", "自定义"]],
    "doh_endpoints": [["https://doh.example/dns-query", "自定义 DoH"]],
    "remote_hosts_url": "https://hosts.example/list",
    "families": {
        "mycorp": [["a.mycorp.com", "主站", "核心", True], "bad-entry"],
    },
    "family_names": {"mycorp": "内部服务"},
    "profiles": {"mycorp": [["主站", "a.mycorp.com"], "bad-entry"]},
}


@pytest.fixture
def config_file(tmp_path, monkeypatch):
    path = tmp_path / "sitecheck-config.json"
    path.write_text(json.dumps(SAMPLE), encoding="utf-8")
    monkeypatch.setenv(configmod.CONFIG_ENV, str(path))
    return path


def test_load_missing_and_invalid(tmp_path, monkeypatch):
    monkeypatch.delenv(configmod.CONFIG_ENV, raising=False)
    assert configmod.load() == {}
    assert configmod.load(str(tmp_path / "nope.json")) == {}
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    assert configmod.load(str(bad)) == {}
    bad.write_text("[]", encoding="utf-8")
    assert configmod.load(str(bad)) == {}


def test_pairs_and_domains():
    default = [("1.1.1.1", "默认")]
    assert configmod.pairs(None, default) == default
    assert configmod.pairs([], default) == default
    assert configmod.pairs([["2.2.2.2", "新"], "bad"], default) == [("2.2.2.2", "新")]
    assert configmod.domains(None) == []
    assert configmod.domains([["a.com", "A", "核心", 1], "bad"]) == [
        ("a.com", "A", "核心", True)]


def test_config_accessors(config_file):
    assert configmod.pairs(configmod.load().get("controls"), []) == [
        ("a.example", "A"), ("b.example", "B")]
    assert configmod.families() == {
        "mycorp": [("a.mycorp.com", "主站", "核心", True)]}
    assert configmod.family_names() == {"mycorp": "内部服务"}
    assert configmod.family_labels({"mycorp": []}) == {"mycorp": "内部服务"}
    assert configmod.family_labels({}) == {}
    assert configmod.profiles() == {"mycorp": [("主站", "a.mycorp.com")]}


def test_accessors_fallback_without_config(monkeypatch):
    monkeypatch.delenv(configmod.CONFIG_ENV, raising=False)
    assert configmod.families() == {}
    assert configmod.family_names() == {}
    assert configmod.profiles() == {}
    monkeypatch.setenv(configmod.CONFIG_ENV, "")
    assert configmod.load() == {}


def test_custom_config_loaded_by_modules(tmp_path):
    """在独立解释器里验证配置真正影响 DNS / 控制组 / 域名族 / 画像清单。"""
    cfg = tmp_path / "cfg.json"
    cfg.write_text(json.dumps(SAMPLE), encoding="utf-8")
    env = dict(os.environ, SITECHECK_CONFIG=str(cfg))
    code = (
        "import sitecheck.dns as d, sitecheck.orchestrator as o,"
        " sitecheck.family as f, sitecheck.profile as p;"
        "assert d.UDP_RESOLVERS == [('9.9.9.9','自定义')];"
        "assert d.DOH_ENDPOINTS == [('https://doh.example/dns-query','自定义 DoH')];"
        "assert d.REMOTE_HOSTS_URL.endswith('hosts.example/list');"
        "assert o.CONTROLS == [('a.example','A'),('b.example','B')];"
        "assert 'mycorp' in f.available_families();"
        "assert f.domains_for('mycorp')[0].domain == 'a.mycorp.com';"
        "assert 'mycorp' in p.available_profiles()"
    )
    proc = subprocess.run([sys.executable, "-c", code], env=env,
                          capture_output=True, timeout=30)
    assert proc.returncode == 0, proc.stderr.decode("utf-8", "replace")


def test_custom_family_domains(monkeypatch):
    from sitecheck import family

    monkeypatch.setattr(family, "CUSTOM_FAMILIES", {
        "mycorp": [("a.mycorp.com", "主站", "核心", True)]})
    got = family.domains_for("MYCORP")
    assert len(got) == 1 and got[0].domain == "a.mycorp.com"
    assert family.groups_of("mycorp") == ["核心"]
    assert family.domains_for("unknown") == []
