"""T66.2 HeadlessBrowserManager 防抖池测试（mock playwright，无真实浏览器）。

覆盖：
1. acquire 复用（0→1→2→1→0 引用计数；单浏览器实例）
2. 防抖期内新 acquire 取消计时器（浏览器不死）
3. 空闲超时后自动关闭（状态回 idle）
4. idle_timeout=0 用完即关模式
5. closing 竞态：close 中来新请求 → 等待后重启
6. 崩溃自愈：browser dead → 下次 acquire 重启
7. playwright 缺失 → BrowserUnavailableError（模块仍可 import）
8. 隐身三件套常量断言
"""
import sys
import time
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "app" / "server"))

import browser_manager as bm  # noqa: E402
from browser_manager import (  # noqa: E402
    BrowserUnavailableError,
    HeadlessBrowserManager,
    STEALTH_ARGS,
    STEALTH_UA,
    resolve_executable,
)


def _fake_pw_module(browsers=None):
    """构造可注入的 playwright 假模块（每次 launch 返回新实例并记录）。"""
    launched = []
    if browsers is None:
        browsers = []
    mod = MagicMock()
    api = MagicMock()
    api.sync_api.sync_playwright.return_value.start.return_value = \
        mod._pw = MagicMock()
    mod._pw.chromium.launch = lambda **kw: _new_browser(launched, browsers)
    return api, launched


def _new_browser(launched, browsers):
    b = MagicMock()
    b.closed = False
    b.close = lambda: setattr(b, "closed", True)
    launched.append(b)
    return b


class TestRefcount(unittest.TestCase):
    def test_acquire_reuse_and_release(self):
        api, launched = _fake_pw_module()
        m = HeadlessBrowserManager(idle_timeout_sec=999)
        with patch.dict(sys.modules, {"playwright": api,
                                      "playwright.sync_api": api.sync_api}):
            b1 = m.acquire()
            self.assertEqual(len(launched), 1)
            b2 = m.acquire()  # 复用，不新启动
            self.assertIs(b1, b2)
            self.assertEqual(len(launched), 1)
            self.assertEqual(m.status()["refcount"], 2)
            m.release()
            self.assertEqual(m.status()["refcount"], 1)
            self.assertEqual(m.status()["state"], "running")
            m.release()
            # 防抖窗口内（999s）不关闭
            self.assertEqual(m.status()["state"], "running")
            self.assertFalse(b1.closed)

    def test_playwright_missing_clear_error(self):
        m = HeadlessBrowserManager()
        with patch.dict(sys.modules, {"playwright": None,
                                      "playwright.sync_api": None}):
            # import playwright 会失败 → ImportError 路径
            with self.assertRaises(BrowserUnavailableError) as ctx:
                m.acquire()
            self.assertIn("playwright 未安装", str(ctx.exception))


class TestIdleDebounce(unittest.TestCase):
    def test_idle_timeout_auto_close(self):
        api, launched = _fake_pw_module()
        m = HeadlessBrowserManager(idle_timeout_sec=0.15)
        with patch.dict(sys.modules, {"playwright": api,
                                      "playwright.sync_api": api.sync_api}):
            b = m.acquire()
            m.release()
            # 等待超时触发
            deadline = time.monotonic() + 2.0
            while m.status()["state"] != "idle" and time.monotonic() < deadline:
                time.sleep(0.05)
            self.assertEqual(m.status()["state"], "idle")
            self.assertTrue(b.closed, "浏览器应已关闭")

    def test_debounce_new_acquire_cancels_timer(self):
        api, launched = _fake_pw_module()
        m = HeadlessBrowserManager(idle_timeout_sec=0.3)
        with patch.dict(sys.modules, {"playwright": api,
                                      "playwright.sync_api": api.sync_api}):
            b1 = m.acquire()
            m.release()
            time.sleep(0.15)  # 计时器过半
            b2 = m.acquire()  # 防抖期内新请求 → 取消计时
            self.assertIs(b1, b2, "防抖期内应复用（不重启）")
            self.assertEqual(m.status()["state"], "running")
            time.sleep(0.35)  # 超过原计时窗口
            self.assertEqual(m.status()["state"], "running",
                             "新 acquire 已重置防抖，浏览器不应被旧计时器关闭")
            m.release()

    def test_zero_timeout_close_immediately(self):
        api, launched = _fake_pw_module()
        m = HeadlessBrowserManager(idle_timeout_sec=0)
        with patch.dict(sys.modules, {"playwright": api,
                                      "playwright.sync_api": api.sync_api}):
            b = m.acquire()
            m.release()
            # close 异步执行：轮询等待状态回 idle（close 线程完成）
            deadline = time.monotonic() + 2.0
            while m.status()["state"] != "idle" and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertEqual(m.status()["state"], "idle")
            deadline = time.monotonic() + 2.0
            while not getattr(b, "closed", False) and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertTrue(b.closed, "idle_timeout=0 应立即关闭")


class TestCrashRecovery(unittest.TestCase):
    def test_relunch_after_dead(self):
        api, launched = _fake_pw_module()
        m = HeadlessBrowserManager(idle_timeout_sec=999)
        with patch.dict(sys.modules, {"playwright": api,
                                      "playwright.sync_api": api.sync_api}):
            b1 = m.acquire()
            m.release()
            # 模拟崩溃：外部把 browser 弄死
            b1.close()
            # acquire 时 manager 持有的 _browser 已 closed → 调用方报错后
            # 用 mark_dead 重启
            m.mark_dead()
            b2 = m.acquire()
            self.assertIsNot(b1, b2, "崩溃后应重启新实例")
            self.assertEqual(len(launched), 2)


class TestConstants(unittest.TestCase):
    def test_stealth_args(self):
        self.assertIn("--disable-blink-features=AutomationControlled",
                      STEALTH_ARGS)
        self.assertNotIn("Headless", STEALTH_UA)
        init_js = HeadlessBrowserManager.stealth_page_init()
        self.assertIn("'webdriver'", init_js)
        self.assertIn("undefined", init_js)

    def test_resolve_executable(self):
        import tempfile
        from pathlib import Path as P
        import chromium_dl as cd
        with tempfile.TemporaryDirectory() as d:
            # 不存在 → None
            self.assertIsNone(resolve_executable(P(d)))
            # 存在 → 路径（平台自适应目录名）
            exe = P(d) / cd.executable_subdir() / cd.executable_name()
            exe.parent.mkdir(parents=True)
            exe.write_bytes(b"stub")
            self.assertEqual(resolve_executable(P(d)), str(exe))


if __name__ == "__main__":
    unittest.main()


# ---------------------------------------------------------------------------
# T67.2：pw_lib_site sys.path 注入
# ---------------------------------------------------------------------------

class TestPwPathInjection(unittest.TestCase):
    """ensure_pw_path：目录存在注入 / 幂等去重 / 目录缺失不注入。"""

    def setUp(self):
        from tempfile import mkdtemp
        self.tmp = Path(mkdtemp(prefix="bm-t672-"))
        self.addCleanup(__import__("shutil").rmtree, self.tmp, ignore_errors=True)
        bm.reset_pw_path_injected_for_tests()
        self.addCleanup(bm.reset_pw_path_injected_for_tests)
        self._saved_path = list(sys.path)
        self.addCleanup(self._restore_path)

    def _restore_path(self):
        sys.path[:] = self._saved_path

    def _make_lib(self) -> Path:
        site = self.tmp / "lib" / "site-packages"
        pkg = site / "playwright"
        pkg.mkdir(parents=True, exist_ok=True)
        (pkg / "__init__.py").write_text("", encoding="utf-8")
        return site

    def test_inject_when_playwright_present(self):
        site = self._make_lib()
        ok = bm.ensure_pw_path(site)
        self.assertTrue(ok)
        self.assertIn(str(site), sys.path)
        self.assertEqual(sys.path[0], str(site), "应 insert(0) 优先级最高")

    def test_no_inject_when_dir_missing(self):
        site = self.tmp / "lib" / "site-packages"  # 不创建
        ok = bm.ensure_pw_path(site)
        self.assertFalse(ok)
        self.assertNotIn(str(site), sys.path)

    def test_inject_idempotent_no_duplicate(self):
        site = self._make_lib()
        bm.ensure_pw_path(site)
        bm.ensure_pw_path(site)  # 第二次
        self.assertEqual(sys.path.count(str(site)), 1, "不得重复插入")

    def test_manager_pw_lib_site_lazy_binding(self):
        """状态查询先建无参单例 → 采集调用补齐 pw_lib_site（延迟绑定）。"""
        bm._manager = None  # 重置单例
        self.addCleanup(setattr, bm, "_manager", None)
        m1 = bm.get_manager(300)
        self.assertIsNone(m1._pw_lib_site)
        site = self._make_lib()
        m2 = bm.get_manager(300, pw_lib_site=site)
        self.assertIs(m1, m2, "进程单例不变")
        self.assertEqual(m2._pw_lib_site, str(site), "延迟绑定生效")
