# -*- coding: utf-8 -*-
"""GUI 全路径测试（QT_QPA_PLATFORM=offscreen，不发真实网络、不写真实 hosts）。"""
from __future__ import annotations

import csv
import ctypes
import os
import sys
import types

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest
from PyQt5.QtCore import QObject, pyqtSignal
from PyQt5.QtWidgets import QApplication, QMessageBox

from sitecheck import hosts as hostsmod
from sitecheck.models import Layer, Report, Verdict
from sitecheck_gui import app as gui

from .conftest import http_ok, probe, tls_ok
from .conftest import report as make_report


def _patch_windll(monkeypatch, kernel):
    """注入假的 ctypes.windll，Linux 上 ctypes 无 windll 属性能照样打桩。"""
    monkeypatch.setattr(ctypes, "windll",
                        types.SimpleNamespace(kernel32=kernel), raising=False)


@pytest.fixture(scope="module")
def qapp():
    instance = QApplication.instance() or QApplication([])
    yield instance


@pytest.fixture
def window(qapp, monkeypatch):
    # 所有弹窗默认静默确认，避免 offscreen 下阻塞
    monkeypatch.setattr(QMessageBox, "warning", lambda *_a, **_k: QMessageBox.Ok)
    monkeypatch.setattr(QMessageBox, "critical", lambda *_a, **_k: QMessageBox.Ok)
    monkeypatch.setattr(QMessageBox, "information", lambda *_a, **_k: QMessageBox.Ok)
    monkeypatch.setattr(QMessageBox, "question",
                        lambda *_a, **_k: QMessageBox.Yes)
    win = gui.MainWindow()
    yield win
    win.close()


def _success_report(domain: str = "example.com") -> Report:
    return make_report(
        domain=domain,
        real_ips=["1.2.3.4"],
        probes=[probe("1.2.3.4", tls=tls_ok(), http=http_ok())],
        verdict=Verdict(layer=Layer.SUCCESS, headline="可以直连（HTTP 200）",
                        hosts_write_needed=True, hosts_entry_ips=["1.2.3.4"]),
    )


# ---------------------------------------------------------------- 构造与进度

def test_main_window_initial_state(window):
    assert "sitecheck" in window.windowTitle()
    assert window.b_cancel.isEnabled() is False
    assert window.b_export.isEnabled() is False
    assert window.b_hosts.isEnabled() is False
    assert window.pbar.value() == 0
    assert "输入域名" in window.result_view.toPlainText()
    assert window.tabs.count() == 2


def test_progress_never_goes_backwards(window):
    window.on_progress("DNS 解析", "查询", 4, 4)
    assert window.pbar.value() == 100
    # 阶段 B 用自己的计数从 0 重报，进度条不能倒退
    window.on_progress("逐 IP 探测（TLS/HTTP）", "探测", 0, 3)
    assert window.pbar.value() == 100
    window.on_progress("备用域名", "无总数的阶段", 0, 0)
    assert window.pbar.value() == 100
    assert "无总数的阶段" in window.log.toPlainText()


def test_on_done_success_and_incomplete(window):
    window.on_done(_success_report())
    assert window.b_export.isEnabled()
    assert window.b_hosts.isEnabled()
    assert window.b_add.isEnabled()
    assert window.pbar.value() == 100
    assert "1.2.3.4" in window.ip_label.text()
    assert "可直连" in window.banner.text()

    window.fill_ip()
    assert window.e_ip.text() == "1.2.3.4"

    inc = make_report(real_ips=[], incomplete="用户取消")
    window.on_done(inc)
    assert window.b_add.isEnabled() is False
    assert "未能确认" in window.ip_label.text()
    assert "已中断" in window.status.text()

    empty_verdict = make_report(real_ips=[])
    window.on_done(empty_verdict)
    assert "未完成" in window.banner.text()
    assert "检测完成" in window.status.text()

    window.clear()
    assert window.e_ip.text() == ""
    assert window.pbar.value() == 0
    assert window.report is None


def test_on_error(window):
    window.on_error("boom\ntrace")
    assert window.b_run.isEnabled()
    assert window.pbar.value() == 0
    assert "检测出错" in window.banner.text()
    assert "boom" in window.log.toPlainText()


# ---------------------------------------------------------------- 导出

def test_export_report_all_formats(window, tmp_path, monkeypatch):
    rep = _success_report("a<b>&.com")
    window.on_done(rep)

    for ext, expected in ((".md", "可直连"), (".json", '"domain"'),
                          (".html", "<title>sitecheck - a&lt;b&gt;&amp;.com</title>")):
        target = tmp_path / ("out" + ext)
        monkeypatch.setattr(gui.QFileDialog, "getSaveFileName",
                            lambda *_a, _p=target, **_k: (str(_p), ""))
        window.export_report()
        content = target.read_text(encoding="utf-8")
        assert expected in content
        if ext == ".html":
            assert "<title>sitecheck - a<b>&.com</title>" not in content

    # 无结果 / 取消选择
    window.clear()
    window.export_report()
    window.on_done(rep)
    monkeypatch.setattr(gui.QFileDialog, "getSaveFileName",
                        lambda *_a, **_k: ("", ""))
    window.export_report()

    # 写失败
    monkeypatch.setattr(gui.QFileDialog, "getSaveFileName",
                        lambda *_a, **_k: (str(tmp_path / "no-such-dir" / "x.md"), ""))
    window.export_report()


def test_export_batch_csv_escaping(window, tmp_path, monkeypatch):
    rep = _success_report("x,y.com")
    rep.verdict.headline = '含"引号",逗号\n换行'
    window.batch_reports = [rep]
    target = tmp_path / "batch.csv"
    monkeypatch.setattr(gui.QFileDialog, "getSaveFileName",
                        lambda *_a, **_k: (str(target), ""))
    window.export_batch()
    with open(target, encoding="utf-8-sig", newline="") as fh:
        rows = list(csv.reader(fh))
    assert rows[0] == ["域名", "结论", "阻断点", "真实IP", "HTTP状态"]
    assert rows[1] == ["x,y.com", '含"引号",逗号\n换行', "SUCCESS", "1.2.3.4", "200"]

    # 无内容 / 取消 / 写失败
    window.batch_reports = []
    window.export_batch()
    window.batch_reports = [rep]
    monkeypatch.setattr(gui.QFileDialog, "getSaveFileName",
                        lambda *_a, **_k: ("", ""))
    window.export_batch()
    monkeypatch.setattr(gui.QFileDialog, "getSaveFileName",
                        lambda *_a, **_k: (str(tmp_path / "missing" / "a.csv"), ""))
    window.export_batch()


# ---------------------------------------------------------------- hosts

def test_write_hosts_guard_and_paths(window, monkeypatch):
    # 无真实 IP 时拒绝写入
    window.on_done(make_report(real_ips=[],
                               verdict=Verdict(layer=Layer.DNS_POISONED,
                                               headline="?",
                                               hosts_write_needed=True,
                                               hosts_entry_ips=["9.9.9.9"])))
    called = []
    monkeypatch.setattr(hostsmod, "apply", lambda *a: called.append(a))
    window.write_hosts()
    assert called == []

    # 成功路径
    window.on_done(_success_report())
    monkeypatch.setattr(hostsmod, "plan", lambda *_a: ([(3, "old")], ["new"]))
    monkeypatch.setattr(hostsmod, "apply", lambda *a: called.append(a) or ("ok", "bak"))
    monkeypatch.setattr(hostsmod, "flush_dns", lambda: (True, ""))
    window.write_hosts()
    assert len(called) == 1 and called[0][1] == ["1.2.3.4"]

    # 非法 IP
    monkeypatch.setattr(hostsmod, "validate_ips",
                        lambda _ips: (_ for _ in ()).throw(hostsmod.HostsError("非法")))
    window.write_hosts()

    # 写入失败（非提权）
    monkeypatch.setattr(hostsmod, "validate_ips", lambda ips: ips)
    monkeypatch.setattr(hostsmod, "apply",
                        lambda *a: (_ for _ in ()).throw(hostsmod.HostsError("占用")))
    window.write_hosts()

    # 需要管理员 -> 触发提权
    monkeypatch.setattr(hostsmod, "apply",
                        lambda *a: (_ for _ in ()).throw(hostsmod.HostsError("NEED_ADMIN")))
    window.write_hosts()


def test_request_admin_branches(window, monkeypatch):
    monkeypatch.setattr(hostsmod, "relaunch_as_admin", lambda _args: True)
    window._request_admin("example.com", ["1.2.3.4"])
    monkeypatch.setattr(hostsmod, "relaunch_as_admin", lambda _args: False)
    window._request_admin("example.com", ["1.2.3.4"])
    monkeypatch.setattr(QMessageBox, "question",
                        lambda *_a, **_k: QMessageBox.No)
    window._request_admin("example.com", ["1.2.3.4"])


# ---------------------------------------------------------------- Worker

class _FakeSignal:
    def __init__(self):
        self.values = []

    def emit(self, *args):
        self.values.append(args[0] if len(args) == 1 else args)


def test_analyze_worker_success_and_failure(monkeypatch):
    rep = _success_report()
    worker = gui.AnalyzeWorker("example.com", ["1.2.3.4"], 4.0)
    worker.progress = _FakeSignal()
    worker.done = _FakeSignal()
    worker.failed = _FakeSignal()
    monkeypatch.setattr(gui.sitecheck, "analyze",
                        lambda *_a, **_k: (worker.progress.emit("DNS", "q", 1, 1), rep)[1])
    worker.run()
    assert worker.done.values == [rep]
    assert worker.progress.values == [("DNS", "q", 1, 1)]

    def boom(*_a, **_k):
        raise RuntimeError("worker boom")

    monkeypatch.setattr(gui.sitecheck, "analyze", boom)
    worker.run()
    assert "worker boom" in worker.failed.values[-1]


def test_batch_worker_paths(monkeypatch):
    rep = _success_report()
    worker = gui.BatchWorker(["a.com", "b.com"], 4.0)
    worker.progress = _FakeSignal()
    worker.item_done = _FakeSignal()
    worker.finished_all = _FakeSignal()
    monkeypatch.setattr(gui.sitecheck, "analyze", lambda *_a, **_k: rep)
    worker.run()
    assert len(worker.item_done.values) == 2
    assert worker.item_done.values[0][0] == "ok"
    assert len(worker.finished_all.values) == 1

    monkeypatch.setattr(gui.sitecheck, "analyze",
                        lambda *_a, **_k: (_ for _ in ()).throw(RuntimeError("bad")))
    worker.run()
    assert worker.item_done.values[-2][0] == "error"

    worker2 = gui.BatchWorker(["a.com"], 4.0)
    worker2.progress = _FakeSignal()
    worker2.item_done = _FakeSignal()
    worker2.finished_all = _FakeSignal()
    worker2.stop()
    worker2.run()
    assert worker2.item_done.values == []


# ---------------------------------------------------------------- 批量 UI

class _FakeWorker(QObject):
    progress = pyqtSignal(str, int, int)
    item_done = pyqtSignal(object)
    finished_all = pyqtSignal()
    progress = pyqtSignal(str, str, int, int)
    done = pyqtSignal(object)
    failed = pyqtSignal(str)

    def __init__(self):
        super().__init__()
        self.started = False
        self.stopped = False

    def start(self):
        self.started = True

    def isRunning(self):
        return self.started and not self.stopped

    def stop(self):
        self.stopped = True


def test_single_start_cancel_flow(window, monkeypatch):
    fake = _FakeWorker()
    monkeypatch.setattr(gui, "AnalyzeWorker", lambda *_a, **_k: fake)
    window.e_domain.setText("example.com")
    window.e_ip.setText("1.2.3.4，5.6.7.8")
    window.start()
    assert fake.started and window.worker is fake
    assert window.b_cancel.isEnabled()
    assert "1.2.3.4" in window.log.toPlainText()

    # 运行中重复点击无效
    window.start()
    window.cancel()
    assert fake.stopped and not window.b_cancel.isEnabled()

    # 空域名 / 非法域名
    window.worker = None
    window.e_domain.setText("")
    window.start()
    window.e_domain.setText("bad")
    window.start()


def test_batch_ui_flow(window, monkeypatch):
    fake = _FakeWorker()
    monkeypatch.setattr(gui, "BatchWorker", lambda *_a, **_k: fake)
    window.batch_input.setPlainText("a.com, b.com, a.com, bad")
    window.start_batch()
    assert fake.started and window.b_batch_stop.isEnabled()
    window.start_batch()  # 运行中重复点击无效
    window.on_batch_progress("a.com", 1, 2)
    assert window.batch_bar.value() == 0
    window.on_batch_item(("ok", "a.com", _success_report("a.com"), 0.3))
    window.on_batch_item(("error", "b.com", "boom", 0.1))
    window.on_batch_done()
    assert window.table.rowCount() == 2
    assert window.b_batch_export.isEnabled()
    window.stop_batch()
    assert fake.stopped

    window.batch_worker = None
    window.batch_input.setPlainText("!!")
    window.start_batch()


# ---------------------------------------------------------------- 控制台与入口

def test_console_encoding_and_prepare(monkeypatch, tmp_path):
    assert gui._target_encoding(None) == "utf-8"
    monkeypatch.setenv("MSYSTEM", "MINGW64")
    assert gui._target_encoding(0) == "utf-8"
    monkeypatch.delenv("MSYSTEM")
    monkeypatch.setenv("WT_SESSION", "1")
    assert gui._target_encoding(0) == "utf-8"
    monkeypatch.delenv("WT_SESSION")

    class PipeStream:
        encoding = "cp936"

        def fileno(self):
            return 1

        def reconfigure(self, **kwargs):
            self.encoding = kwargs["encoding"]

    stream = PipeStream()
    monkeypatch.setattr(sys, "stdout", stream, raising=False)
    gui._prepare_console()
    assert stream.encoding == "utf-8"


def test_attach_console_when_no_streams(monkeypatch):
    called = []
    monkeypatch.setattr(sys, "stdout", None, raising=False)
    monkeypatch.setattr(sys, "stderr", None, raising=False)
    monkeypatch.setattr(gui, "_attach_console", lambda: called.append("attached"))
    gui._prepare_console()
    assert called == ["attached"]


def test_load_icon_and_run(monkeypatch, qapp):
    assert isinstance(gui._load_icon(), gui.QIcon)
    monkeypatch.setattr(gui.sys, "_MEIPASS", "/fake/meipass", raising=False)
    monkeypatch.setattr(gui.Path, "exists", lambda _self: False)
    assert gui._load_icon().isNull()

    # 带参数 -> CLI 转发，不创建窗口
    calls = []
    monkeypatch.setattr(gui.sys, "argv", ["sitecheck-gui", "example.com"])
    monkeypatch.setattr(gui, "_prepare_console", lambda: calls.append("console"))
    monkeypatch.setattr("sitecheck.cli.main", lambda argv: calls.append(argv) or 0)
    assert gui.run() == 0
    assert calls == ["console", ["example.com"]]

    # 无参数 -> GUI 模式（假 QApplication 避免重复创建）
    class FakeApp:
        @staticmethod
        def setAttribute(*_a):
            pass

        def __init__(self, *_a):
            pass

        def setStyle(self, *_a):
            pass

        def setApplicationName(self, *_a):
            pass

        def setApplicationVersion(self, *_a):
            pass

        def setWindowIcon(self, *_a):
            pass

        def exec_(self):
            return 7

    monkeypatch.setattr(gui.sys, "argv", ["sitecheck-gui"])
    monkeypatch.setattr(gui, "QApplication", FakeApp)
    shown = []
    monkeypatch.setattr(gui, "MainWindow",
                        lambda: type("W", (), {"show": lambda self: shown.append(1)})())
    monkeypatch.setattr(gui, "_load_icon", lambda: gui.QIcon())
    assert gui.main() == 7
    assert shown == [1]


# ---------------------------------------------------------------- 边界分支

def test_package_main_delegates(monkeypatch):
    import sitecheck_gui
    monkeypatch.setattr("sitecheck_gui.app.run", lambda: 42)
    assert sitecheck_gui.main() == 42


def test_worker_stop_flags():
    a = gui.AnalyzeWorker("example.com", [], 1.0)
    a.stop()
    assert a._stop is True
    b = gui.BatchWorker(["example.com"], 1.0)
    b.stop()
    assert b._stop is True


def test_window_early_returns(window):
    window.cancel()                      # 无运行中 worker
    window.fill_ip()                     # 无报告
    window.write_hosts()                 # 无报告
    window.on_done(make_report())        # 无结论
    window.write_hosts()
    window.on_done(_success_report())
    window.on_done(make_report(real_ips=["1.2.3.4"],
                               verdict=Verdict(layer=Layer.SUCCESS, headline="?",
                                               hosts_write_needed=False)))
    window.write_hosts()


def test_write_hosts_user_declines(window, monkeypatch):
    window.on_done(_success_report())
    monkeypatch.setattr(hostsmod, "plan", lambda *_a: ([], ["new"]))
    monkeypatch.setattr(hostsmod, "apply",
                        lambda *_a: (_ for _ in ()).throw(AssertionError("不应写入")))
    monkeypatch.setattr(QMessageBox, "question",
                        lambda *_a, **_k: QMessageBox.No)
    window.write_hosts()


def test_target_encoding_console_codepage(monkeypatch):
    import stat
    monkeypatch.delenv("MSYSTEM", raising=False)
    monkeypatch.delenv("WT_SESSION", raising=False)
    char_dev = os.stat_result((stat.S_IFCHR | 0o600, 0, 0, 0, 0, 0, 0, 0, 0, 0))
    monkeypatch.setattr(gui.os, "fstat", lambda _fd: char_dev)

    class Kernel:
        cp = 936

        def GetConsoleOutputCP(self):
            return self.cp

    kernel = Kernel()
    _patch_windll(monkeypatch, kernel)
    assert gui._target_encoding(1) == "gbk"
    kernel.cp = 65001
    assert gui._target_encoding(1) == "utf-8"
    kernel.cp = 950
    assert gui._target_encoding(1) == "big5"
    kernel.cp = 437
    assert gui._target_encoding(1) == "cp437"
    kernel.cp = 0
    assert gui._target_encoding(1) == "mbcs"


def test_prepare_console_bad_streams(monkeypatch):
    class BrokenStream:
        encoding = "cp936"

        def fileno(self):
            raise OSError("no fd")

        def reconfigure(self, **_k):
            raise RuntimeError("cannot reconfigure")

    monkeypatch.setattr(sys, "stdout", BrokenStream(), raising=False)
    monkeypatch.setattr(sys, "stderr", object(), raising=False)
    gui._prepare_console()


def test_attach_console_win32_branches(monkeypatch):
    if os.name != "nt":
        return

    class Kernel:
        def __init__(self, attached=True):
            self.attached = attached
            self.handles = [-10, -11, 0]

        def AttachConsole(self, _arg):
            return 1 if self.attached else 0

        def GetStdHandle(self, _handle):
            return self.handles.pop(0) if self.handles else 0

    import types
    fake_msvcrt = types.SimpleNamespace(open_osfhandle=lambda fd, mode: fd)
    monkeypatch.setitem(sys.modules, "msvcrt", fake_msvcrt)
    _patch_windll(monkeypatch, Kernel(False))
    gui._attach_console()                # AttachConsole 失败

    kernel = Kernel(True)
    _patch_windll(monkeypatch, kernel)
    streams = []
    monkeypatch.setattr(gui.os, "fdopen",
                        lambda fd, mode, **_k: streams.append((fd, mode)) or object())
    saved = {name: getattr(sys, name, None) for name in ("stdin", "stdout", "stderr")}
    monkeypatch.setattr(gui.os, "fdopen",
                        lambda fd, mode, **_k: streams.append((fd, mode)) or object())
    # 第三个 GetStdHandle 返回 0 -> continue 分支
    monkeypatch.setattr(gui, "_target_encoding", lambda _fd: "utf-8")
    gui._attach_console()
    assert len(streams) == 2
    for name, value in saved.items():
        monkeypatch.setattr(sys, name, value, raising=False)

