# -*- coding: utf-8 -*-
"""sitecheck 的数据模型。

设计约束：
    本模块不 import 任何 IO 模块（socket / ssl / urllib / pathlib），
    只定义纯数据结构。这样 verdict.py 可以完全脱离网络做单元测试。
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

# ---------------------------------------------------------------- 状态枚举

class DnsStatus(str, Enum):
    OK = "ok"
    NXDOMAIN = "nxdomain"      # 域名不存在（干净 DNS 的正常回答）
    EMPTY = "empty"            # NOERROR 但无 A/AAAA 记录
    TIMEOUT = "timeout"
    ERROR = "error"


class TcpStatus(str, Enum):
    OK = "ok"
    REFUSED = "refused"
    TIMEOUT = "timeout"
    RESET = "reset"
    UNREACHABLE = "unreachable"


class TlsStatus(str, Enum):
    OK = "ok"                          # 握手成功 + 证书链可信
    CHAIN_UNTRUSTED = "chain_untrusted"  # 握手成功，但证书链不受信任（自签/私有 CA）
    CERT_MISMATCH = "cert_mismatch"    # 握手成功，证书 SAN 不匹配目标域名
    BLOCKED = "blocked"                # TCP 通但握手超时 / RST —— SNI 层特征
    ERROR = "error"


class HttpStatus(str, Enum):
    OK = "ok"                   # 2xx / 3xx
    REJECT = "reject"           # 4xx / 5xx，且拿到了合法状态行
    NO_RESPONSE = "no_response"  # 一个字节都没收到
    MALFORMED = "malformed"     # 收到数据但不是合法 HTTP 响应
    SKIPPED = "skipped"         # 前置条件不满足，未发起请求


SCHEMA_VERSION = 7


class Layer(str, Enum):
    """阻断点。值沿用 v1.0 的命名，保证报告和历史记录可对照。"""
    SUCCESS = "SUCCESS"
    HTTP_REJECT = "HTTP_REJECT"
    PROXY_REQUIRED = "PROXY_REQUIRED"    # 直连不通，但经代理可访问
    HTTP_NO_RESPONSE = "HTTP_NO_RESPONSE"
    DNS_POISONED = "DNS 污染"
    TLS_BLOCKED = "TLS/SNI"
    TCP_BLOCKED = "TCP"
    DNS_FAIL = "DNS"
    INCONCLUSIVE = "INCONCLUSIVE"
    UNKNOWN = "未知"


class ProxyKind(str, Enum):
    NONE = "none"
    ENV = "env"
    WININET = "wininet"
    PAC = "pac"


# ---------------------------------------------------------------- 探测结果

@dataclass
class DnsResult:
    """单个 DNS 服务器（或 DoH 端点）的一次查询结果。"""
    server: str                      # "223.5.5.5" 或 "https://dns.alidns.com/dns-query"
    name: str                        # 人类可读名："阿里" / "DoH 阿里"
    status: DnsStatus
    ips: list[str] = field(default_factory=list)
    ipv6: list[str] = field(default_factory=list)
    # CNAME 链：从答案段顺带读出，不再丢掉。用于看 www 站点被导向哪个 canonical 名，
    # 是诊断「解析被导向怪 IP」的直接证据（零额外请求）。
    cnames: list[str] = field(default_factory=list)
    # TTL（秒）：答案段里 A/AAAA 记录的 TTL，同一个答案可能有多条不同 TTL。
    # 用于判断「解析是不是刚切换过」——TTL 很小说明近期变更或用了短 TTL 调度。
    ttls: list[int] = field(default_factory=list)
    ms: float = 0.0
    rcode: int = -1
    transport: str = "udp"           # udp / doh
    error: str = ""

    @property
    def all_ips(self) -> list[str]:
        return list(self.ips) + list(self.ipv6)

    @property
    def ok(self) -> bool:
        return self.status is DnsStatus.OK


@dataclass
class TlsResult:
    status: TlsStatus
    cn: str = ""
    san: list[str] = field(default_factory=list)
    cert_match: Optional[bool] = None
    version: str = ""
    alpn: str = ""
    cipher: str = ""
    not_after: str = ""
    days_left: Optional[int] = None
    chain_trusted: bool = True
    chain_error: str = ""
    # 链不受信任的根因分类（自签 / 私有 CA / 过期 / 中间证书缺失 / 未知）。
    # 空串表示链可信或未分类；分类只基于已在手的 chain_error，不发新请求。
    chain_issue: str = ""
    ms: float = 0.0
    detail: str = ""

    @property
    def handshake_ok(self) -> bool:
        """握手是否完成（无论证书链是否可信）。"""
        return self.status in (TlsStatus.OK, TlsStatus.CHAIN_UNTRUSTED,
                               TlsStatus.CERT_MISMATCH)


@dataclass
class HttpResult:
    status: HttpStatus
    code: Optional[int] = None
    location: str = ""
    title: str = ""
    bytes_read: int = 0
    ttfb_ms: float = 0.0
    total_ms: float = 0.0
    via: str = "direct"              # direct / proxy
    detail: str = ""

    @property
    def code_str(self) -> str:
        return str(self.code) if self.code else "-"

    @property
    def usable(self) -> bool:
        """是否说明 HTTP 层真的通了（拿到合法状态行）。"""
        return self.status in (HttpStatus.OK, HttpStatus.REJECT)


@dataclass
class ProbeResult:
    """单个 IP 的完整探测结果。"""
    ip: str
    source: str = "候选"             # 手动 / hosts / 解析 / 远端 DoH / 远程源 / 候选
    family: int = 4                  # 4 或 6
    tcp: TcpStatus = TcpStatus.UNREACHABLE
    tcp_ms: float = 0.0
    tls: Optional[TlsResult] = None
    http: Optional[HttpResult] = None
    http_proxy: Optional[HttpResult] = None   # 经代理的对照结果
    # 443 全不通时对同一 IP 补测的 80 端口 TCP 结果（诊断旁证，不参与判定树）。
    port80: Optional[TcpStatus] = None

    @property
    def cert_ok(self) -> bool:
        """证书确认了这个 IP 确实属于目标站。"""
        return bool(self.tls and self.tls.cert_match)

    @property
    def genuine(self) -> bool:
        """TLS 握手完成且证书匹配 —— 判定"真实 IP"的唯一依据。"""
        return bool(self.tls and self.tls.handshake_ok and self.tls.cert_match)

    @property
    def serves_http(self) -> bool:
        return bool(self.http and self.http.usable)


@dataclass
class ControlResult:
    """控制组：验证本机出网是否可信。"""
    host: str
    ip: str
    ok: bool
    detail: str = ""


@dataclass
class SniControl:
    """SNI 对照实验：同一 IP 换一个无关域名握手，判断阻断是域名级还是 IP 级。

    TLS/SNI 阻断的默认判定只有「TCP 通 + TLS RST」这一条证据，属于推断。
    对照实验把 SNI 换成与目标无关的正常域名再握手：
      - 换 SNI 后握手成功 -> 阻断与目标域名绑定，域名级 SNI 阻断（已证实）
      - 换 SNI 后仍被切断 -> IP / 路径层的 TLS 阻断（与域名无关）
    """
    ip: str
    sni: str                       # 对照用的域名（控制组里能连通的那个）
    handshake_ok: bool
    status: TlsStatus
    detail: str = ""

    @property
    def proves_domain_block(self) -> bool:
        return self.handshake_ok

    @property
    def text(self) -> str:
        if self.handshake_ok:
            return ("对同一 IP 换用无关域名「%s」作 SNI 后握手成功，"
                    "证明阻断与目标域名绑定（域名级 SNI 阻断，已证实）" % self.sni)
        return ("对同一 IP 换用无关域名「%s」作 SNI 后握手仍失败（%s），"
                "说明阻断针对该 IP / 路径，与具体域名无关"
                % (self.sni, self.detail or self.status.value))


@dataclass
class AltDomain:
    """证书 SAN 里筛出的同站备用域名，以及逐个探测的可用性。

    usable: True 可用 / False 不可用 / None 无法判定（如解析不到、探测超时）。
    只列证书覆盖且与目标同站的域名；共享证书上的无关品牌域名必须滤掉。
    """
    domain: str
    usable: Optional[bool] = None
    ip: str = ""
    detail: str = ""

    @property
    def status_text(self) -> str:
        if self.usable is True:
            return "可用"
        if self.usable is False:
            return "不可用"
        return "无法判定"


@dataclass
class DnsRecheck:
    """HTTP 阶段的解析链核对：浏览器真正会连的那个 IP，和工具测的 IP 是否一致。

    HTTP 探针是「连候选 IP + Host 头」，绕过了浏览器实际走的解析链。这里在拿到
    成功结果后，用系统解析器（读 hosts + 缓存）再解一次，确认用户浏览器是否会
    走到同一个 IP；不一致时给出提示，避免「工具说通、浏览器打不开」的盲区。
    """
    ip: str                          # 本次成功的 IP
    resolved: list[str] = field(default_factory=list)  # 系统解析此刻返回的地址
    consistent: bool = True          # ip 是否仍在系统解析结果里
    detail: str = ""


@dataclass
class PacketLossSample:
    """UDP/ICMP 丢包抽样（诊断旁证，不参与判定）。

    只记录成功路径上的往返统计：样本数、丢包比例、RTT 均值。
    任何平台不允许发探测包时 whole 字段留空，绝不因它失败而改变结论。
    """
    sent: int = 0
    received: int = 0
    rtt_avg_ms: float = 0.0
    detail: str = ""

    @property
    def loss_percent(self) -> float:
        if not self.sent:
            return 0.0
        return round((self.sent - self.received) / self.sent * 100, 1)


@dataclass
class RedirectTrace:
    """HTTP 重定向跟随结果（诊断旁证，不参与判定树）。

    HTTP 探针只测初始 URL，站点 301 跳到别处时结论可能针对错误落点。这里在
    成功路径上按 Location 有限跳跟随，记录每一步的状态码与目标，让报告呈现
    「首页最终落到哪里、最终是否还通」。只跟随同一目标域名的相对/绝对跳转，
    跳到外部域名时停止并记录（不再探测第三方，避免把工具变成爬虫）。
    """
    steps: list[str] = field(default_factory=list)      # 每步 "301 → /path" 文本
    final_code: Optional[int] = None                    # 最终状态码
    final_url: str = ""                                 # 最终落点（path 或绝对 URL）
    hops: int = 0                                       # 实际跟随跳数
    truncated: bool = False                             # 达到最大跳数上限
    external: str = ""                                  # 遇到外部域名时记录并停止
    detail: str = ""

    @property
    def followed(self) -> bool:
        return self.hops > 0 or bool(self.external)


@dataclass
class ProxyInfo:
    kind: ProxyKind = ProxyKind.NONE
    url: str = ""
    source: str = ""
    no_proxy: str = ""

    @property
    def present(self) -> bool:
        return self.kind is not ProxyKind.NONE and bool(self.url)

    @property
    def host_port(self) -> Optional[tuple[str, int]]:
        """把 http://127.0.0.1:9754 拆成 (host, port)，供 CONNECT 隧道使用。"""
        if not self.present:
            return None
        url = self.url
        for prefix in ("http://", "https://"):
            if url.lower().startswith(prefix):
                url = url[len(prefix):]
                break
        url = url.split("/")[0]
        if not url:
            return None
        if ":" in url:
            h, _, p = url.rpartition(":")
            try:
                return h, int(p)
            except ValueError:
                return None
        return url, 8080


@dataclass
class Verdict:
    """最终结论。每条结论必须带 evidence，渲染时展示"为什么这么判"。"""
    layer: Layer
    headline: str
    evidence: str = ""
    hosts_advice: str = ""
    hosts_write_needed: bool = False
    hosts_entry_ips: list[str] = field(default_factory=list)
    proxy_note: str = ""
    # 下一步可操作动作，与「依据」「hosts 建议」分开：
    # 依据解释为什么，fix_hint 说明现在该做什么。
    fix_hint: str = ""
    # 命令行专用提示：含 sitecheck 命令，只在 CLI 终端输出，绝不在报告 / GUI 里显示
    # （GUI 用户无法输入命令，显示出来只会误导）。
    cli_hint: str = ""
    # 证据强度：strong / moderate / weak —— 判定所依据的证据有多硬。
    # 渲染层据此标注，避免把「推断」当成「已证实」呈现给用户。
    confidence: str = "moderate"
    confidence_note: str = ""


@dataclass
class Report:
    """一次完整检测的全部结果。"""
    domain: str
    time: str = ""
    version: str = ""
    dns: list[DnsResult] = field(default_factory=list)
    doh: list[DnsResult] = field(default_factory=list)
    hosts: list[tuple[int, str]] = field(default_factory=list)   # [(行号, IP)]
    control: list[ControlResult] = field(default_factory=list)
    # 控制组是否测过 IPv6：None 未测 / True 本机有 IPv6 出口 / False 无出口。
    # 用于给「AAAA 不可达」归因，避免把本机环境限制误报成目标站点问题。
    ipv6_outbound: Optional[bool] = None
    sni_control: Optional[SniControl] = None   # TLS/SNI 阻断的对照实验结果
    alt_domains: list[AltDomain] = field(default_factory=list)  # 证书 SAN 同站备用域名
    # 诊断旁证（不参与判定树，不影响退出码）：
    dns_recheck: Optional[DnsRecheck] = None   # HTTP 阶段解析链一致性核对
    packet_loss: Optional[PacketLossSample] = None  # UDP/ICMP 丢包抽样
    happy_eyeballs: str = ""                   # IPv6 优先回落模拟的提示
    redirect: Optional[RedirectTrace] = None   # HTTP 重定向跟随（诊断旁证）
    # 抖动证据：同一 IP 在不同阶段得出相反结论时记录，用于把结论降级为
    # 「链路不稳定」，避免把间歇性丢包当成稳定的应用层阻断。
    flaky_evidence: list[str] = field(default_factory=list)
    probes: list[ProbeResult] = field(default_factory=list)
    proxy: ProxyInfo = field(default_factory=ProxyInfo)
    sys_ips: list[str] = field(default_factory=list)
    real_ips: list[str] = field(default_factory=list)
    tips: list[str] = field(default_factory=list)
    verdict: Optional[Verdict] = None
    extra_ips: list[str] = field(default_factory=list)
    # 非空表示探测被取消或整体超时（值即原因），结论只能是不完整
    incomplete: str = ""
    # JSON 结构版本：字段含义变化时才递增，普通发版不动。
    schema_version: int = SCHEMA_VERSION

    @property
    def genuine_probes(self) -> list[ProbeResult]:
        return [p for p in self.probes if p.genuine]

    @property
    def hosts_ips(self) -> list[str]:
        return [ip for _, ip in self.hosts]

    @property
    def control_ok(self) -> bool:
        return any(c.ok for c in self.control)

    @property
    def control_all_failed(self) -> bool:
        """控制组全部不通 —— 只有在真的探测过的情况下才算。"""
        return bool(self.control) and not any(c.ok for c in self.control)
