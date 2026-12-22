# -*- coding: utf-8 -*-
"""DNS 解析层：UDP / TCP 回退 / DoH。

相对 v1.0 的改动：
    1. 同时查询 A 和 AAAA（v1.0 只查 A，IPv6-only 站点完全漏判）
    2. 正确处理压缩指针（v1.0 遇到"标签+指针"混合的名字会错位）
    3. 处理 TC 截断位，回退到 TCP
    4. 区分 NXDOMAIN / EMPTY / TIMEOUT / ERROR（v1.0 一律当"无记录"）
    5. DoH 强制禁用代理 —— v1.0 的 urllib 会读 HTTPS_PROXY 走代理，
       而 UDP DNS 走裸网，两者不可比，导致"是否污染"的判断失真
"""
from __future__ import annotations

import base64
import ipaddress
import os
import random
import socket
import struct
import time
import urllib.error
import urllib.request
from typing import Optional

from . import __version__
from . import config as configmod
from .domain import to_ascii
from .models import DnsResult, DnsStatus

QTYPE_A = 1
QTYPE_CNAME = 5
QTYPE_AAAA = 28

_CFG = configmod.load()

DEFAULT_UDP_RESOLVERS: list[tuple[str, str]] = [
    ("223.5.5.5", "阿里"),
    ("119.29.29.29", "腾讯"),
    ("114.114.114.114", "114"),
    ("180.76.76.76", "百度"),
    ("1.1.1.1", "Cloudflare"),
    ("8.8.8.8", "Google"),
]
UDP_RESOLVERS: list[tuple[str, str]] = configmod.pairs(
    _CFG.get("udp_resolvers"), DEFAULT_UDP_RESOLVERS)

# IP 形式的端点排在最前：系统 DNS 被污染时，域名形式的 DoH 连不上，
# 但 IP 形式不需要先解析，是唯一能自救的通道。
DEFAULT_DOH_ENDPOINTS: list[tuple[str, str]] = [
    ("https://223.5.5.5/dns-query", "DoH 阿里 IP"),
    ("https://dns.alidns.com/dns-query", "DoH 阿里"),
    ("https://doh.pub/dns-query", "DoH 腾讯"),
]
DOH_ENDPOINTS: list[tuple[str, str]] = configmod.pairs(
    _CFG.get("doh_endpoints"), DEFAULT_DOH_ENDPOINTS)

# 远程 hosts 情报源。它跟 DNS 查询是两回事：这里只是拿一份别人维护的
# 域名->IP 清单当候选，不参与"UDP 与 DoH 是否一致"的污染推论，
# 所以不受 DoH 强制不走代理那条约束限制。
DEFAULT_REMOTE_HOSTS_URL = "https://raw.hellogithub.com/hosts"
REMOTE_HOSTS_URL = (os.environ.get("SITECHECK_REMOTE_HOSTS_URL")
                    or str(_CFG.get("remote_hosts_url") or DEFAULT_REMOTE_HOSTS_URL))
REMOTE_CACHE_TTL = 600.0       # 成功结果缓存 10 分钟
REMOTE_FAIL_TTL = 60.0         # 失败后 1 分钟内不再重试，避免 watch 每轮都等超时


# ---------------------------------------------------------------- wire 编解码

def build_query(host: str, qtype: int = QTYPE_A, tid: int | None = None) -> bytes:
    """构造 DNS 查询报文。"""
    tid = random.randint(0, 65535) if tid is None else tid
    pkt = struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    # 统一走 to_ascii 逐标签回退：下划线、通配符、超长标签会让 encode("idna")
    # 抛 UnicodeError，直接崩掉整次检测；这里收敛成合法线格式标签。
    name = to_ascii(host).lstrip("*.")
    for label in name.split("."):
        if not label or len(label) > 63 or not label.isascii():
            continue
        pkt += bytes([len(label)]) + label.encode("ascii")
    return pkt + b"\x00" + struct.pack(">HH", qtype, 1)


def _read_name(data: bytes, off: int) -> tuple[str, int]:
    """读取一个 DNS 名字，返回 (name, 下一个位置的偏移)。

    必须处理压缩指针：报文里同名的后缀只存一次，其余位置用 2 字节指针回指。
    v1.0 的实现假设"要么全是标签、要么全是指针"，遇到混合形态会错位。
    """
    labels: list[str] = []
    jumped = False
    resume = off
    seen: set[int] = set()

    while 0 <= off < len(data):
        length = data[off]
        if length == 0:
            off += 1
            break
        if length & 0xC0 == 0xC0:                 # 压缩指针
            if off + 1 >= len(data):
                break
            ptr = ((length & 0x3F) << 8) | data[off + 1]
            if not jumped:
                resume = off + 2
                jumped = True
            if ptr in seen or ptr >= len(data):   # 防环
                break
            seen.add(ptr)
            off = ptr
            continue
        if length & 0xC0:                         # 保留位，非法
            break
        off += 1
        if off + length > len(data):
            break
        labels.append(data[off:off + length].decode("latin-1"))
        off += length

    return ".".join(labels), (resume if jumped else off)


def parse_response(data: bytes) -> dict:
    """解析 DNS 响应，返回 rcode / truncated / ips / ipv6。"""
    if len(data) < 12:
        raise ValueError("响应过短（%d 字节）" % len(data))

    _tid, flags, qdcount, ancount, _ns, _ar = struct.unpack(">HHHHHH", data[:12])
    rcode = flags & 0x000F
    truncated = bool(flags & 0x0200)

    off = 12
    for _ in range(qdcount):
        _name, off = _read_name(data, off)
        off += 4                                   # QTYPE + QCLASS

    ips: list[str] = []
    ipv6: list[str] = []
    cnames: list[str] = []
    ttls: list[int] = []
    for _ in range(ancount):
        if off >= len(data):
            break
        _name, off = _read_name(data, off)
        if off + 10 > len(data):
            break
        rtype, _rclass, _ttl, rdlen = struct.unpack(">HHIH", data[off:off + 10])
        off += 10
        if off + rdlen > len(data):               # 报文被截断，rdata 不完整
            break
        rdata = data[off:off + rdlen]
        off += rdlen

        if rtype == QTYPE_A and rdlen == 4:
            ips.append(socket.inet_ntoa(rdata))
            ttls.append(_ttl)
        elif rtype == QTYPE_AAAA and rdlen == 16:
            try:
                ipv6.append(socket.inet_ntop(socket.AF_INET6, rdata))
                ttls.append(_ttl)
            except OSError:
                pass
        elif rtype == QTYPE_CNAME:
            # CNAME 的 rdata 是一个域名（同样可能是压缩指针）。顺带读出，
            # 用于看 www 站点被导向哪个 canonical 名 —— 零额外请求。
            target, _end = _read_name(rdata, 0)
            if target:
                cnames.append(target)

    return {
        "rcode": rcode,
        "truncated": truncated,
        "ips": sorted(set(ips)),
        "ipv6": sorted(set(ipv6)),
        "cnames": sorted(set(cnames)),
        "ttls": sorted(set(ttls)),
    }


def _status_from(rcode: int, ips: list[str], ipv6: list[str]) -> DnsStatus:
    if rcode == 3:
        return DnsStatus.NXDOMAIN
    if rcode != 0:
        return DnsStatus.ERROR
    if ips or ipv6:
        return DnsStatus.OK
    return DnsStatus.EMPTY


# ---------------------------------------------------------------- UDP / TCP

def udp_query(host: str, server: str, qtype: int = QTYPE_A,
              timeout: float = 4.0,
              cnames_out: Optional[list[str]] = None,
              ttls_out: Optional[list[int]] = None
              ) -> tuple[list[str], list[str], int, bool, float]:
    """返回 (ips, ipv6, rcode, truncated, ms)。失败时 rcode=-1。

    cnames_out / ttls_out 是可选出参：传入列表时把答案段里的 CNAME 目标与 TTL
    追加进去，不改变返回签名（dnsbench 等既有调用方无需改动）。
    """
    packet = build_query(host, qtype)
    t0 = time.perf_counter()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(packet, (server, 53))
        data, _ = sock.recvfrom(4096)
        parsed = parse_response(data)
        ms = (time.perf_counter() - t0) * 1000
        if cnames_out is not None:
            cnames_out.extend(parsed.get("cnames", []))
        if ttls_out is not None:
            ttls_out.extend(parsed.get("ttls", []))
        return (parsed["ips"], parsed["ipv6"], parsed["rcode"],
                parsed["truncated"], ms)
    except TimeoutError:
        return [], [], -1, False, (time.perf_counter() - t0) * 1000
    except OSError:
        return [], [], -1, False, (time.perf_counter() - t0) * 1000
    except ValueError:
        return [], [], -2, False, (time.perf_counter() - t0) * 1000
    finally:
        sock.close()


def tcp_query(host: str, server: str, qtype: int = QTYPE_A,
              timeout: float = 4.0,
              cnames_out: Optional[list[str]] = None,
              ttls_out: Optional[list[int]] = None
              ) -> tuple[list[str], list[str], int]:
    """TCP 回退：UDP 被截断（TC 位）时用。DNS over TCP 有 2 字节长度前缀。"""
    packet = build_query(host, qtype)
    try:
        with socket.create_connection((server, 53), timeout=timeout) as sock:
            sock.sendall(struct.pack(">H", len(packet)) + packet)
            head = _recv_exact(sock, 2)
            if not head:
                return [], [], -1
            length = struct.unpack(">H", head)[0]
            data = _recv_exact(sock, length)
            if not data:
                return [], [], -1
            parsed = parse_response(data)
            if cnames_out is not None:
                cnames_out.extend(parsed.get("cnames", []))
            if ttls_out is not None:
                ttls_out.extend(parsed.get("ttls", []))
            return parsed["ips"], parsed["ipv6"], parsed["rcode"]
    except (OSError, ValueError, struct.error):
        return [], [], -1


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            break
        buf += chunk
    return buf


def query_server(server: str, name: str, host: str,
                 timeout: float = 4.0) -> DnsResult:
    """向单个 DNS 服务器查 A（必要时查 AAAA），返回结构化结果。"""
    cnames: list[str] = []
    ttls: list[int] = []
    ips, ipv6, rcode, truncated, ms = udp_query(host, server, QTYPE_A, timeout,
                                                cnames_out=cnames,
                                                ttls_out=ttls)

    if truncated:                                  # UDP 装不下，走 TCP
        t_ips, t_ipv6, t_rcode = tcp_query(host, server, QTYPE_A, timeout,
                                          cnames_out=cnames, ttls_out=ttls)
        if t_ips or t_ipv6:
            ips, ipv6, rcode = t_ips, t_ipv6, t_rcode

    # A 拿到了才查 AAAA：A 都不通说明这台服务器整体不可用，再查是浪费时间
    if rcode == 0:
        a6, v6, rc6, _tc6, ms6 = udp_query(host, server, QTYPE_AAAA, timeout,
                                          ttls_out=ttls)
        if rc6 == 0:
            ipv6 = sorted(set(ipv6 + v6))
            ms = max(ms, ms6)

    if rcode == -1:
        status = DnsStatus.TIMEOUT
    elif rcode < 0:
        status = DnsStatus.ERROR
    else:
        status = _status_from(rcode, ips, ipv6)

    return DnsResult(server=server, name=name, status=status, ips=ips,
                     ipv6=ipv6, cnames=sorted(set(cnames)),
                     ttls=sorted(set(ttls)), ms=ms, rcode=rcode,
                     transport="udp")


# ---------------------------------------------------------------- DoH

def _no_proxy_opener() -> urllib.request.OpenerDirector:
    """强制不走代理的 opener。

    v1.0 直接 urlopen，会读 HTTPS_PROXY 环境变量 —— 于是 DoH 走代理、
    UDP DNS 走裸网，两者网络路径不同，却被拿来互相校验"是否污染"。
    """
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


_DOH_OPENER = _no_proxy_opener()


def doh_query(endpoint: str, name: str, host: str,
              qtype: int = QTYPE_A, timeout: float = 8.0,
              cnames_out: Optional[list[str]] = None,
              ttls_out: Optional[list[int]] = None
              ) -> tuple[list[str], list[str], int, float, str]:
    """RFC 8484 DoH（GET + base64url，无填充）。返回 (ips, ipv6, rcode, ms, error)。"""
    query = build_query(host, qtype)
    encoded = base64.urlsafe_b64encode(query).decode().rstrip("=")
    url = endpoint + "?dns=" + encoded
    req = urllib.request.Request(url, headers={
        "accept": "application/dns-message",
        "user-agent": "sitecheck/%s" % __version__,
    })
    t0 = time.perf_counter()
    try:
        with _DOH_OPENER.open(req, timeout=timeout) as resp:
            data = resp.read()
        ms = (time.perf_counter() - t0) * 1000
        # DoH 端点也可能返回 HTML 错误页或代理拦截页：只要 >=12 字节且 flags
        # 低 4 位为 0，parse_response 就会误判成合法 NOERROR 空答案。
        # 真实 DNS 响应的 QR 位（0x8000）必为 1，先验这道门。
        if len(data) < 12 or not (data[2] & 0x80):
            return [], [], -1, ms, "DoH 响应不是合法 DNS 报文（QR=0）"
        parsed = parse_response(data)
        if cnames_out is not None:
            cnames_out.extend(parsed.get("cnames", []))
        if ttls_out is not None:
            ttls_out.extend(parsed.get("ttls", []))
        return parsed["ips"], parsed["ipv6"], parsed["rcode"], ms, ""
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return [], [], -1, (time.perf_counter() - t0) * 1000, str(exc)[:80]


def query_doh(endpoint: str, name: str, host: str,
              timeout: float = 8.0) -> DnsResult:
    cnames: list[str] = []
    ttls: list[int] = []
    ips, ipv6, rcode, ms, err = doh_query(endpoint, name, host, QTYPE_A, timeout,
                                          cnames_out=cnames, ttls_out=ttls)
    if rcode == 0:
        a6, v6, rc6, ms6, _err6 = doh_query(endpoint, name, host, QTYPE_AAAA, timeout,
                                            cnames_out=cnames, ttls_out=ttls)
        if rc6 == 0:
            ipv6 = sorted(set(ipv6 + v6))
            ms = max(ms, ms6)

    if rcode == -1:
        status = DnsStatus.TIMEOUT if "timed out" in err.lower() else DnsStatus.ERROR
    elif rcode < 0:
        status = DnsStatus.ERROR
    else:
        status = _status_from(rcode, ips, ipv6)

    return DnsResult(server=endpoint, name=name, status=status, ips=ips,
                     ipv6=ipv6, cnames=sorted(set(cnames)),
                     ttls=sorted(set(ttls)), ms=ms, rcode=rcode,
                     transport="doh", error=err)


# ---------------------------------------------------------------- 系统解析

def system_resolve(host: str) -> list[str]:
    """走本机解析栈（会读 hosts）。

    仅用于给报告提供"系统实际返回什么"的参照 —— 判定真身不依赖它。
    """
    try:
        infos = socket.getaddrinfo(host, None)
    except (socket.gaierror, OSError):
        return []
    out: list[str] = []
    for info in infos:
        addr = str(info[4][0])
        if addr not in out:
            out.append(addr)
    return out


# ---------------------------------------------------------------- 远程 hosts 情报源

def parse_hosts_mapping(text: str) -> dict[str, list[str]]:
    """把 hosts 文本解析成 {域名: [IP]}。纯函数，可离线测试。

    只认合法 IP 开头的行；注释、裸 IP、非法地址一律跳过 —— 这些正是
    之前在真实 hosts 里发现过的垃圾行，不能让它们流进候选池。
    """
    mapping: dict[str, list[str]] = {}
    for raw_line in text.splitlines():
        code = raw_line.split("#", 1)[0].strip()
        if not code:
            continue
        parts = code.split()
        if len(parts) < 2:
            continue
        ip = parts[0]
        try:
            ip = str(ipaddress.ip_address(ip))
        except ValueError:
            continue
        for name in parts[1:]:
            host = name.lower().strip(".")
            if not host:
                continue
            ips = mapping.setdefault(host, [])
            if ip not in ips:
                ips.append(ip)
    return mapping


_remote_cache: dict[str, tuple[float, dict[str, list[str]], bool]] = {}


def fetch_remote_ips(domain: str, timeout: float = 3.0,
                     url: str = "") -> list[str]:
    """从远程 hosts 源取该域名的候选 IP。任何失败都静默返回空列表。

    DNS 被污染时本机所有解析结果都可能是假 IP，这个源是唯一不依赖
    本机解析路径的补充渠道。它是"情报"不是"证据"——候选项仍必须
    过证书校验才会被当成真实 IP。
    """
    url = url or REMOTE_HOSTS_URL
    if not url:
        return []
    host = to_ascii(domain)

    cached = _remote_cache.get(url)
    if cached:
        stamp, mapping, failed = cached
        ttl = REMOTE_FAIL_TTL if failed else REMOTE_CACHE_TTL
        if time.monotonic() - stamp < ttl:
            return list(mapping.get(host, []))

    try:
        req = urllib.request.Request(url, headers={
            "user-agent": "sitecheck/%s" % __version__,
            "accept": "text/plain, */*",
        })
        with urllib.request.urlopen(req, timeout=max(0.5, timeout)) as resp:
            text = resp.read(512 * 1024).decode("utf-8", errors="replace")
        mapping = parse_hosts_mapping(text)
        _remote_cache[url] = (time.monotonic(), mapping, False)
    except (urllib.error.URLError, OSError, ValueError):
        _remote_cache[url] = (time.monotonic(), {}, True)
        return []
    return list(mapping.get(host, []))
