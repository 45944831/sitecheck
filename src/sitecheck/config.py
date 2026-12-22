# -*- coding: utf-8 -*-
"""可选清单配置：让用户在不改源码的情况下覆盖内置 DNS / 控制组 / 服务清单。

用法：设置环境变量 `SITECHECK_CONFIG` 指向一个 JSON 文件，例如：

    {
      "controls": [["www.baidu.com", "百度"], ["www.qq.com", "腾讯"]],
      "udp_resolvers": [["223.5.5.5", "阿里"]],
      "doh_endpoints": [["https://223.5.5.5/dns-query", "DoH 阿里"]],
      "remote_hosts_url": "https://example.com/hosts",
      "families": {
        "mycorp": [["a.mycorp.com", "主站", "核心", true]]
      },
      "family_names": {"mycorp": "内部服务"},
      "profiles": {
        "mycorp": [["主站", "a.mycorp.com"]]
      }
    }

缺失 / 损坏 / 非法结构的配置一律静默回退内置默认，避免配置文件出错导致
工具完全不可用。环境变量 `SITECHECK_REMOTE_HOSTS_URL` 优先级高于配置文件。
"""
from __future__ import annotations

import json
import os

CONFIG_ENV = "SITECHECK_CONFIG"


def load(path: str = "") -> dict:
    """读取配置文件，失败返回空字典。"""
    src = path or os.environ.get(CONFIG_ENV, "")
    if not src:
        return {}
    try:
        with open(src, encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def pairs(value: object, default: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """解析 [[addr, name], ...] 形式的清单。"""
    if not isinstance(value, list):
        return list(default)
    out = [(str(item[0]), str(item[1]))
           for item in value
           if isinstance(item, (list, tuple)) and len(item) >= 2]
    return out or list(default)


def domains(value: object) -> list[tuple[str, str, str, bool]]:
    """解析 [domain, label, group, fixable] 形式的域名族清单。"""
    if not isinstance(value, list):
        return []
    out: list[tuple[str, str, str, bool]] = []
    for item in value:
        if not isinstance(item, (list, tuple)) or len(item) < 4:
            continue
        out.append((str(item[0]), str(item[1]), str(item[2]), bool(item[3])))
    return out


def families() -> dict[str, list[tuple[str, str, str, bool]]]:
    """自定义域名族：{名称: [(域名, 标签, 分组, 是否可写 hosts)]}。"""
    raw = load().get("families")
    if not isinstance(raw, dict):
        return {}
    return {str(name): domains(items) for name, items in raw.items()}


def family_names() -> dict[str, str]:
    """自定义域名族的显示名。"""
    raw = load().get("family_names")
    if not isinstance(raw, dict):
        return {}
    return {str(name): str(label) for name, label in raw.items()}


def family_labels(custom_families: dict) -> dict[str, str]:
    """只为已定义的自定义域名族采纳显示名，避免产生空族条目。"""
    return {key: label for key, label in family_names().items()
            if key in custom_families}


def profiles() -> dict[str, list[tuple[str, str]]]:
    """自定义服务画像：{名称: [(显示名, 域名)]}。"""
    raw = load().get("profiles")
    if not isinstance(raw, dict):
        return {}
    out: dict[str, list[tuple[str, str]]] = {}
    for name, items in raw.items():
        parsed = pairs(items, [])
        if parsed:
            out[str(name)] = parsed
    return out
