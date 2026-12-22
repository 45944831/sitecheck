# -*- coding: utf-8 -*-
"""域名归一化：统一到 IDNA ASCII（punycode），消除中文域名的匹配偏差。

DNS 线格式、TLS SNI、hosts 文件和证书 SAN 用的是 ASCII/punycode；
如果用户输入 `例子.测试` 而直接拿 Unicode 去比对 SAN 里的
`xn--fsqu00a.xn--0zwm56d`，证书匹配必然失败，会把正常站点误判成
「DNS 污染」。所有涉及主机名的入口都先经过这里。
"""
from __future__ import annotations


def to_ascii(domain: str) -> str:
    """把域名转成 IDNA ASCII（punycode）。

    保留 `*.` 通配符前缀供证书匹配使用；遇到 IDNA 无法编码的标签
    （如下划线、超长标签、非法字符）逐标签回退，保证不会因为单个
    异常标签让整次检测崩掉。
    """
    value = (domain or "").strip().lower().strip(".")
    if not value or value.isascii():
        return value

    prefix = ""
    if value.startswith("*."):
        prefix, value = "*.", value[2:]
    try:
        return prefix + value.encode("idna").decode("ascii")
    except UnicodeError:
        pass

    labels: list[str] = []
    for label in value.split("."):
        if label.isascii():
            labels.append(label.strip())
            continue
        try:
            labels.append(label.encode("idna").decode("ascii"))
        except UnicodeError:
            # IDNA 拒绝的标签（下划线、超长、控制字符等）绝不能原样透出非 ASCII，
            # 否则后续 socket / ssl / hosts 会拿到非法主机名甚至 UnicodeEncodeError。
            # 去掉非 ASCII 后再 strip，保证输出幂等（否则 "0 \x80" 会先成 "0 " 再成 "0"）。
            labels.append(label.encode("ascii", "ignore").decode("ascii").strip())
    return prefix + ".".join(x for x in labels if x)
