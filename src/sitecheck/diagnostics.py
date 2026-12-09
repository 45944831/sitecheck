# -*- coding: utf-8 -*-
"""诊断旁证：解析链核对、丢包抽样、IPv6 回落模拟、80 端口回退。

设计约束（与判定树隔离）：
    - 这里的一切结果都是"旁证"，绝不参与 verdict.judge 的判定，也不改退出码。
    - 全部 best-effort：任何异常都吞掉并返回"未测到"，绝不因旁证失败让主检测崩掉。
    - 只吃已经在手的连接/解析器，超时受主流程预算约束，不新增长等待。
"""
from __future__ import annotations

import socket
import time

from .models import DnsRecheck, PacketLossSample, RedirectTrace

# 丢包抽样默认参数：只发很少的包，作为「链路是否抖动」的旁证，不做统计推断。
LOSS_SAMPLES = 4
LOSS_TIMEOUT = 1.0

# 重定向跟随：最多 3 跳，单跳超时短，跳到外部域名即停止。
MAX_REDIRECT_HOPS = 3
REDIRECT_TIMEOUT = 2.0


def recheck_resolution(domain: str, success_ip: str,
                       resolve_fn=None) -> DnsRecheck:
    """HTTP 阶段解析链核对。

    HTTP 探针是「连候选 IP + Host 头」，绕过了浏览器实际走的解析链。这里用
    系统解析器（读 hosts + 缓存）再解一次，确认浏览器此刻是否会连到同一个 IP。

    resolve_fn 可注入，便于测试；默认用 dns.system_resolve。
    """
    if resolve_fn is None:
        from . import dns as dnsmod
        resolve_fn = dnsmod.system_resolve
    try:
        resolved = list(resolve_fn(domain) or [])
    except Exception:                                   # noqa: BLE001 - 旁证，绝不外抛
        return DnsRecheck(ip=success_ip, resolved=[], consistent=True,
                          detail="解析链核对未能完成（系统解析器不可用）")
    consistent = success_ip in resolved
    detail = ("系统解析仍指向本次成功的 IP，浏览器解析链一致"
              if consistent else
              "系统此刻解析到的地址不含本次成功的 IP；浏览器可能走到不同地址，"
              "建议以浏览器实测为准")
    return DnsRecheck(ip=success_ip, resolved=resolved,
                      consistent=consistent, detail=detail)


def sample_packet_loss(ip: str, port: int = 443, count: int = LOSS_SAMPLES,
                       timeout: float = LOSS_TIMEOUT) -> PacketLossSample:
    """对目标做少量 TCP 建连抽样，统计丢包率与 RTT 均值（诊断旁证）。

    用 TCP 而非 ICMP：多数平台禁 ICMP，且 TCP 443 才与本次检测同路径。
    不调用征战判定：即使 0 收到也不改变结论。任何异常返回已收到的部分。
    """
    sample = PacketLossSample(sent=max(0, min(count, 16)))
    if sample.sent == 0:
        sample.detail = "抽样数量为零"
        return sample
    rtts: list[float] = []
    for _ in range(sample.sent):
        t0 = time.perf_counter()
        try:
            with socket.create_connection((ip, port), timeout=timeout):
                rtts.append((time.perf_counter() - t0) * 1000)
                sample.received += 1
        except (OSError, TimeoutError):
            continue
    if rtts:
        sample.rtt_avg_ms = round(sum(rtts) / len(rtts), 1)
    sample.detail = ("%d/%d 次建连成功，丢包 %.1f%%，平均 RTT %.0f ms"
                     % (sample.received, sample.sent, sample.loss_percent,
                        sample.rtt_avg_ms))
    return sample


def follow_redirects(ip: str, host: str, initial_path: str, port: int,
                     timeout: float = REDIRECT_TIMEOUT,
                     max_hops: int = MAX_REDIRECT_HOPS,
                     probe_fn=None) -> RedirectTrace:
    """在同一 IP 上按 Location 有限跳跟随首页重定向（诊断旁证）。

    关键点：始终连**同一个 IP**，只换请求路径 —— 这样跟随结果仍是对"这个候选 IP"
    的探测，不会把跳转后的第三方域名误当成目标站点的真身。跳到外部域名时停止并
    记录，绝不跟着去探测第三方（避免把检测工具变成爬虫，也免得报出无关的真身）。

    probe_fn 可注入（签名同 probe.http_probe），便于测试；默认用真实 http_probe。
    任何异常都返回已收集的部分，绝不外抛。
    """
    from urllib.parse import urlsplit

    trace = RedirectTrace()
    if probe_fn is None:
        from . import probe as probemod
        probe_fn = probemod.http_probe

    path = initial_path or "/"
    seen: set[str] = set()
    for _ in range(max_hops + 1):                 # +1：最后一跳拿到非 3xx 就停
        if path in seen:                          # 重定向环：立即停止
            trace.truncated = True
            trace.detail = "检测到重定向环（%s），停止跟随" % path
            break
        seen.add(path)
        try:
            result = probe_fn(ip, host, path, port, timeout)
        except Exception:                          # noqa: BLE001 - 旁证，静默
            trace.detail = "重定向跟随在第 %d 跳失败，已停止" % (trace.hops + 1)
            break
        code = result.code or 0
        # 3xx 且带 Location 才继续；其它状态（含 200 / 4xx / 无响应）即终点
        if not (300 <= code < 400) or not result.location:
            trace.final_code = code
            trace.final_url = path
            if not trace.hops:
                trace.detail = "首页无重定向"
            else:
                trace.detail = "跟随 %d 跳后落到 %s（%s）" % (
                    trace.hops, code, path)
            break

        location = result.location
        parts = urlsplit(location)
        # 外部域名：记录并停止，不探测第三方
        if parts.netloc and parts.netloc.lower() not in (host.lower(), ip.lower()):
            trace.external = parts.netloc
            trace.final_code = code
            trace.steps.append("%d → 外部域名 %s（已停止）" % (code, parts.netloc))
            trace.detail = "跳转到外部域名 %s，未在本次检测中跟随" % parts.netloc
            break
        # 同域绝对 URL 取 path；相对 Location 以 / 开头直接用，否则相对当前目录
        if parts.scheme or parts.netloc:
            next_path = parts.path or "/"
        elif location.startswith("/"):
            next_path = location
        else:
            base = path.rsplit("/", 1)[0] if "/" in path else ""
            next_path = base + "/" + location
        if parts.query:
            next_path += "?" + parts.query
        trace.steps.append("%d → %s" % (code, next_path))
        trace.hops += 1
        trace.final_code = code
        trace.final_url = next_path
        path = next_path
    else:
        trace.truncated = True
        trace.detail = "达到最大跟随跳数（%d），停止" % max_hops
    return trace


def happy_eyeballs_note(v4_ok: bool, v6_ok: bool,
                        has_v6: bool) -> str:
    """IPv6 happy-eyeballs 路径的提示文本（纯函数，零网络）。

    浏览器对双栈站点优先尝试 IPv6，失败后才回落 IPv4。工具默认按候选 IP
    逐个探测，可能掩盖「浏览器先卡在 IPv6」这一步。
    """
    if not has_v6:
        return ""
    if v6_ok:
        return ""
    if v4_ok:
        return ("站点同时有 AAAA 记录，但 IPv6 路径不通、IPv4 可直连。"
                "浏览器会先尝试 IPv6、超时后回落到 IPv4，因此通常仍能打开，"
                "但首连可能多等几秒；若浏览器卡住，可在本机禁用 IPv6 验证。")
    return ("站点有 AAAA 记录但 IPv6 路径不通，且 IPv4 也未确认可用；"
            "双栈环境下浏览器会先试 IPv6，可能加剧首连延迟。")
