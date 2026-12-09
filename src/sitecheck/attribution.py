# -*- coding: utf-8 -*-
"""纯文本归因：把原始错误码/错误文本翻译成用户能据以行动的原因。

本模块不 import 任何 IO 模块（socket / ssl / urllib），只依赖 models 的枚举，
因此 verdict.py（纯函数判定层）和 probe.py（探测层）都能安全引用。
所有分类只基于已经在手的数据，零额外网络请求。
"""
from __future__ import annotations

from typing import Optional

from .models import TcpStatus

# ---------------------------------------------------------------- 证书链

def classify_chain_error(error: str, days_left: Optional[int] = None) -> str:
    """把证书链校验错误归类成用户能据以行动的根因。

    顺序要紧：过期同时也会报 verify failed，必须先判过期/自签这些
    有明确对策的，再落到通用错误。
    """
    text = (error or "").lower()
    if days_left is not None and days_left < 0:
        return "证书已过期"
    if "self signed certificate in certificate chain" in text:
        return "链中含自签根证书"
    if "self-signed" in text or "self signed" in text:
        return "自签证书"
    if "unable to get local issuer" in text or "unable to get issuer" in text:
        # 最常见：服务端没下发中间证书，或用了本机不信任的私有 CA
        return "缺少中间证书或私有 CA"
    if "expired" in text or "not yet valid" in text:
        return "证书过期或尚未生效"
    if "hostname mismatch" in text:
        return "证书域名不匹配"
    if "certificate verify failed" in text or text:
        return "证书链校验失败"
    return ""


# ---------------------------------------------------------------- TCP 失败态

TCP_ATTRIBUTION: dict[TcpStatus, str] = {
    TcpStatus.REFUSED: "端口明确拒绝（RST）——服务端或中间设备主动回绝，"
                       "换 IP/ hosts 通常无效，更像端口未开放或策略拒绝",
    TcpStatus.RESET: "连接被重置（RST）——常见于防火墙/GFW 的主动阻断特征，"
                     "改 DNS 无效，需代理或隧道",
    TcpStatus.TIMEOUT: "SYN 发出后无响应（超时）——多为路由黑洞或链路丢包，"
                       "换网络或换 IP 有可能改善",
    TcpStatus.UNREACHABLE: "网络层不可达——本机路由 / 网卡 / 防火墙层面问题，"
                           "与目标站点无关，改 hosts 无效",
}


def tcp_attribution(status: TcpStatus) -> str:
    """返回单个 TCP 失败态的归因文本；OK 返回空串。"""
    return "" if status is TcpStatus.OK else TCP_ATTRIBUTION.get(status, "")
