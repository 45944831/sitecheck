# -*- coding: utf-8 -*-
"""hosts 文件读写。

相对 v1.0 的改动：
    1. 编码检测：v1.0 用 utf-8-sig 读、utf-8 写，原文件里的 GBK 注释会被
       替换成乱码再写回，属于不可逆损坏。现在按原编码写回。
    2. 原子替换：先写临时文件再 os.replace，中途失败不会留下半截 hosts。
    3. 备份移出 etc 目录，改到 %LOCALAPPDATA%\\sitecheck\\backups，并支持还原。
    4. 保留原换行风格（v1.0 一律改成 CRLF，git 管理时整文件 diff）。
    5. IP 参数强校验，拒绝把任意字符串写进 hosts。
    6. 跨平台：路径 / 备份目录 / 占用判定 / DNS 刷新按平台分派，
       Windows 行为与 v2.0.x 完全一致。
"""
from __future__ import annotations

import ipaddress
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from collections.abc import Iterable
from datetime import datetime
from pathlib import Path
from typing import Optional

from .domain import to_ascii


def _is_windows() -> bool:
    """平台判定单独抽出，便于测试注入而不污染全局 os.name。"""
    return os.name == "nt"


def _platform_name() -> str:
    return sys.platform


def default_hosts_path() -> Path:
    """系统 hosts 路径。Windows 保持原路径，其余平台走 /etc/hosts。"""
    if _is_windows():
        return Path(r"C:\Windows\System32\drivers\etc\hosts")
    return Path("/etc/hosts")


DEFAULT_HOSTS = default_hosts_path()

# 允许测试与特殊部署覆盖路径
HOSTS_PATH = Path(os.environ.get("SITECHECK_HOSTS") or DEFAULT_HOSTS)

_IP_LINE = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]+)\s+(.*)$")
_ENCODINGS = ("utf-8-sig", "utf-8", "gbk", "latin-1")
MAX_BACKUPS = 10


class HostsError(Exception):
    """hosts 操作失败。message 为 NEED_ADMIN 时表示需要提权。"""


# WinError 32 = ERROR_SHARING_VIOLATION；POSIX errno 16 = EBUSY
_SHARING_VIOLATION = 32
_ACCESS_DENIED = 5
_EBUSY = 16
_EACCES = 13


def _blocked_reason(exc: PermissionError) -> str:
    """判断 PermissionError 到底是"没权限"还是"文件被占用"。

    Windows 上 hosts 被杀软或第三方 hosts 工具占用时同样抛 WinError 5，
    直接当成"需要管理员权限"会把人引到反复提权的死路上。
    POSIX 侧对应 EBUSY / EACCES(已提权) 的语义相同。
    """
    winerror = getattr(exc, "winerror", None)
    if winerror is not None:
        if winerror == _SHARING_VIOLATION:
            return "in-use"
        if winerror == _ACCESS_DENIED and is_admin():
            return "in-use"
        return "need-admin"
    errno = getattr(exc, "errno", None)
    if errno == _EBUSY:
        return "in-use"
    if errno == _EACCES and is_admin():
        return "in-use"
    return "need-admin"


# ---------------------------------------------------------------- 路径

def backup_dir() -> Path:
    """备份放独立数据目录，绝不放 etc 目录（避免被系统工具扫描/污染）。"""
    if _is_windows():
        base = os.environ.get("LOCALAPPDATA") or os.environ.get("APPDATA")
        root = Path(base) if base else Path.home() / ".sitecheck"
    else:
        base = os.environ.get("XDG_DATA_HOME")
        root = Path(base) if base else Path.home() / ".local" / "share"
    return root / "sitecheck" / "backups"


# ---------------------------------------------------------------- 编码

def detect_encoding(raw: bytes) -> str:
    """识别原文件编码，保证写回时不变形。

    必须先单独判 BOM：utf-8-sig 解码器对"无 BOM 的 UTF-8"也能成功，
    如果直接按 _ENCODINGS 顺序试，普通 UTF-8 文件会被误判成 utf-8-sig，
    写回时平白多出一个 BOM。
    """
    if raw.startswith(b"\xef\xbb\xbf"):
        return "utf-8-sig"
    # latin-1 能解码任意字节，放在循环里永远不会走到兜底；直接作为最终回退。
    for enc in ("utf-8", "gbk"):
        try:
            raw.decode(enc)
            return enc
        except UnicodeDecodeError:
            continue
    return "latin-1"


def read_text(path: Path = HOSTS_PATH) -> tuple[str, str]:
    """返回 (文本, 编码)。"""
    raw = path.read_bytes()
    enc = detect_encoding(raw)
    return raw.decode(enc), enc


def detect_newline(text: str) -> str:
    return "\r\n" if "\r\n" in text else "\n"


# ---------------------------------------------------------------- 解析

def parse_entries(path: Path = HOSTS_PATH) -> list[dict]:
    """解析全部映射条目。忽略注释与非法行。"""
    try:
        text, _enc = read_text(path)
    except OSError:
        return []

    entries: list[dict] = []
    for line_no, raw_line in enumerate(text.splitlines(), 1):
        code = raw_line.split("#", 1)[0].strip()
        if not code:
            continue
        match = _IP_LINE.match(code)
        if not match:
            continue
        ip, names = match.group(1), match.group(2)
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            continue
        for name in names.split():
            entries.append({"line": line_no, "ip": ip, "host": name.lower()})
    return entries


def find_entries(domain: str, path: Path = HOSTS_PATH) -> list[tuple[int, str]]:
    """该域名在 hosts 里的条目 [(行号, IP)]。"""
    target = to_ascii(domain)
    return [(e["line"], e["ip"]) for e in parse_entries(path)
            if to_ascii(e["host"]) == target]


def _is_mapping_for(line: str, domain: str) -> bool:
    code = line.split("#", 1)[0].strip()
    if not code:
        return False
    parts = code.split()
    if len(parts) < 2:
        return False
    target = to_ascii(domain)
    return any(to_ascii(name) == target for name in parts[1:])


# ---------------------------------------------------------------- 校验

def validate_ips(ips: list[str]) -> list[str]:
    """强校验：只接受合法 IP，拒绝任何可注入 hosts 的字符串。"""
    out: list[str] = []
    for raw in ips:
        value = str(raw).strip()
        if not value:
            continue
        try:
            out.append(str(ipaddress.ip_address(value)))
        except ValueError:
            raise HostsError("非法 IP 地址：%r（已中止，hosts 未改动）" % value) from None
    if not out:
        raise HostsError("没有可写入的 IP（已中止，hosts 未改动）")
    return out


# ---------------------------------------------------------------- 备份

def _new_backup_path(target_dir: Path) -> Path:
    """生成不冲突的备份文件名。

    v2.0.0 只用毫秒时间戳命名，连续备份会撞名并互相覆盖；CI 上的
    备份/还原测试就是因为这个时序问题偶发失败。
    """
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    candidate = target_dir / ("hosts-%s.bak" % stamp)
    seq = 1
    while candidate.exists():
        candidate = target_dir / ("hosts-%s-%d.bak" % (stamp, seq))
        seq += 1
    return candidate


def backup(path: Path = HOSTS_PATH, keep: Iterable[Path] = ()) -> Path:
    """备份到独立目录，并清理过旧的备份。

    keep 里的文件不会被裁剪 —— 还原流程用它在清理时保住目标备份。
    用 copyfile 而不是 copy2：备份的 mtime 应当反映备份创建时间，
    否则按时间排序时多份备份会因源文件未变而拿到相同 mtime。
    """
    target_dir = backup_dir()
    target_dir.mkdir(parents=True, exist_ok=True)
    dst = _new_backup_path(target_dir)
    shutil.copyfile(path, dst)
    _prune_backups(target_dir, keep)
    return dst


def _prune_backups(target_dir: Path, keep: Iterable[Path] = ()) -> None:
    try:
        # 文件名里的时间戳定宽，按名字倒序即"新 → 旧"
        files = sorted(target_dir.glob("hosts-*.bak"),
                       key=lambda p: p.name, reverse=True)
        protected = {p.resolve() for p in keep}
        for old in files[MAX_BACKUPS:]:
            if old.resolve() in protected:
                continue
            old.unlink(missing_ok=True)
    except OSError:
        pass


def list_backups() -> list[Path]:
    target_dir = backup_dir()
    if not target_dir.exists():
        return []
    return sorted(target_dir.glob("hosts-*.bak"),
                  key=lambda p: p.name, reverse=True)


def _check_writable(path: Path) -> None:
    """备份前预检写权限/占用，避免无权限时白生成并裁剪一份备份。

    用 rb+ 打开而不改动内容：Windows 上缺少管理员权限会抛 WinError 5，
    被杀软/其他 hosts 工具占用会抛 WinError 32，两者都能提前区分。
    """
    try:
        with open(path, "rb+"):
            return
    except PermissionError as exc:
        if _blocked_reason(exc) == "in-use":
            code = getattr(exc, "winerror", None) or getattr(exc, "errno", "?")
            raise HostsError(
                "hosts 文件被其他程序占用（错误码 %s），请关闭后重试，hosts 未改动"
                % code) from exc
        raise HostsError("NEED_ADMIN") from None
    except OSError:
        return                         # 其它异常交给后续读取/写入流程处理


def _atomic_write(path: Path, data: bytes) -> None:
    """同目录唯一临时文件 + os.replace，避免并发互相踩踏与半截写入。"""
    fd, tmp_name = tempfile.mkstemp(prefix=path.name + ".sitecheck-",
                                    suffix=".tmp", dir=str(path.parent))
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        try:
            os.chmod(tmp, stat.S_IMODE(path.stat().st_mode))
        except OSError:
            pass
        os.replace(tmp, path)
    except BaseException:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def restore(backup_path: Path, path: Path = HOSTS_PATH) -> str:
    """从备份还原。还原前会先把当前状态再备份一次，防止还原错了没退路。"""
    if not backup_path.exists():
        raise HostsError("备份文件不存在：%s" % backup_path)
    _check_writable(path)
    try:
        safety = backup(path, keep=[backup_path])
    except OSError as exc:
        raise HostsError("还原前备份失败，已中止：%s" % exc) from exc
    try:
        _atomic_write(path, backup_path.read_bytes())
    except PermissionError:
        raise HostsError("NEED_ADMIN") from None
    except OSError as exc:
        raise HostsError("还原失败：%s" % exc) from exc
    return "已从 %s 还原（还原前的状态备份在 %s）" % (backup_path.name, safety.name)


# ---------------------------------------------------------------- 预演与写入

def plan(domain: str, ips: list[str], path: Path = HOSTS_PATH) -> tuple[list[tuple[int, str]], list[str]]:
    """预演改动：返回 (将被替换的旧行 [(行号, 原文)], 将新增的行)。"""
    domain = to_ascii(domain)
    try:
        text, _enc = read_text(path)
    except OSError:
        text = ""
    removed = [(no, line.strip())
               for no, line in enumerate(text.splitlines(), 1)
               if _is_mapping_for(line, domain)]
    added = ["%s    %s" % (ip, domain) for ip in ips]
    return removed, added


def apply(domain: str, ips: list[str], path: Path = HOSTS_PATH) -> tuple[str, Optional[Path]]:
    """写入 hosts。返回 (消息, 备份路径)。

    流程：校验 IP -> 读原文件 -> 备份 -> 原子替换 -> 返回
    """
    domain = to_ascii(domain)
    ips = validate_ips(ips)

    try:
        text, encoding = read_text(path)
    except OSError as exc:
        raise HostsError("读取 hosts 失败：%s" % exc) from exc

    newline = detect_newline(text)
    lines = text.splitlines()
    _check_writable(path)

    try:
        bak = backup(path)
    except OSError as exc:
        raise HostsError("备份失败，已中止（hosts 未改动）：%s" % exc) from exc

    kept = [line for line in lines if not _is_mapping_for(line, domain)]
    added = ["%s    %s" % (ip, domain) for ip in ips]
    while kept and not kept[-1].strip():          # 去掉末尾空行，避免越积越多
        kept.pop()
    out = newline.join(kept + added) + newline

    try:
        _atomic_write(path, out.encode(encoding))
    except PermissionError as exc:
        if _blocked_reason(exc) == "in-use":
            code = getattr(exc, "winerror", None) or getattr(exc, "errno", "?")
            raise HostsError(
                "hosts 文件被其他程序占用（错误码 %s），常见于杀毒软件或其他 "
                "hosts 工具正打开该文件。请关闭后重试，hosts 未改动（备份在 %s）"
                % (code, bak)) from exc
        raise HostsError("NEED_ADMIN") from None
    except OSError as exc:
        raise HostsError("写入失败：%s（备份在 %s）" % (exc, bak)) from exc

    return "已写入 %d 条映射（编码 %s）" % (len(added), encoding), bak


def flush_dns() -> tuple[bool, str]:
    """刷新 DNS 缓存。

    说明：hosts 的改动本身会立即生效，不受 DNS 缓存影响。
    这里刷新是为了让浏览器 / 系统里可能缓存的旧解析结果尽快失效。

    ipconfig 的输出是 GBK 编码，不能依赖 locale 推断（在 UTF-8 终端下会乱码），
    所以按字节取回再逐个编码尝试。
    """
    if _is_windows():
        try:
            proc = subprocess.run(["ipconfig", "/flushdns"], capture_output=True,
                                  timeout=25)
            ok = proc.returncode == 0
            raw = (proc.stdout or b"") + (proc.stderr or b"")
            detail = ""
            for encoding in ("gbk", "utf-8", "latin-1"):
                try:
                    detail = raw.decode(encoding).strip()
                    break
                except UnicodeDecodeError:
                    continue
            return ok, detail[:200] or ("成功" if ok else "无输出")
        except (OSError, subprocess.SubprocessError) as exc:
            return False, str(exc)[:120]

    # POSIX：hosts 的改动本身立即生效。刷新只是为了清掉浏览器 / 解析器
    # 可能缓存的旧结果；这些命令在精简发行版里可能不存在，那不算失败。
    if _platform_name() == "darwin":
        commands = [["dscacheutil", "-flushcache"],
                    ["killall", "-HUP", "mDNSResponder"]]
    else:
        commands = [["resolvectl", "flush-caches"]]
    done: list[str] = []
    for cmd in commands:
        try:
            proc = subprocess.run(cmd, capture_output=True, timeout=15)
            if proc.returncode == 0:
                done.append(cmd[0])
        except (OSError, subprocess.SubprocessError):
            continue
    return True, ("%s 已刷新" % "、".join(done) if done
                  else "该平台无需刷新（hosts 改动即时生效）")


# ---------------------------------------------------------------- 提权

def is_admin() -> bool:
    if not _is_windows():
        return os.geteuid() == 0                  # type: ignore[attr-defined]
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def admin_hint(example: str = "") -> str:
    """平台相关的提权提示，避免把 sudo 用户引去"右键管理员"。"""
    if _is_windows():
        base = "请以管理员身份运行终端后重试"
    else:
        base = "请用 sudo 提权后重试"
    return base + ("：sitecheck %s" % example if example else "")


def relaunch_target(args: list[str]) -> tuple[str, str]:
    """构造提权重启的 (可执行文件, 命令行参数)。

    打包成 exe 后 sys.executable 就是程序自身，参数原样传即可（app.py 见到
    argv 会转交 CLI）。但开发模式下 sys.executable 是 python.exe 或 pip 生成的
    启动器，直接把 args 拼上去会变成 `python.exe hosts --write ...`，
    被解释器当成脚本路径，报 "can't open file 'hosts'"。
    """
    import sys

    if getattr(sys, "frozen", False):
        return sys.executable, subprocess.list2cmdline(args)

    exe = Path(sys.executable)
    if not exe.name.lower().startswith("python"):
        # pip 的控制台启动器（如 sitecheck-gui.exe）：同目录的 sitecheck.exe 才是 CLI
        cli = exe.with_name("sitecheck.exe" if _is_windows() else "sitecheck")
        if cli.exists():
            return str(cli), subprocess.list2cmdline(args)
    return sys.executable, subprocess.list2cmdline(["-m", "sitecheck.cli", *args])


def relaunch_as_admin(args: list[str]) -> bool:
    """以管理员身份重启自身。参数用 list2cmdline 拼接，避免引号注入。"""
    if not _is_windows():
        return False
    try:
        import ctypes

        exe, params = relaunch_target(args)
        rc = ctypes.windll.shell32.ShellExecuteW(
            None, "runas", exe, params, None, 1)
        return rc > 32
    except Exception:
        return False
