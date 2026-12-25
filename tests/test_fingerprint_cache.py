"""T66.3 DeviceFingerprintCache 测试（mock 浏览器；crypto_box 真实加密）。

覆盖：
1. 采集→存储→读取 round-trip（含重启重载：新实例读盘）
2. invalidate 后 miss
3. 加密落盘（文件无 hwmeta 明文可 grep）
4. 并发单飞：同平台两个线程 collect 只执行一次采集
5. 双平台独立互不污染
6. 浏览器不可用 → FingerprintUnavailableError（不写缓存）
"""
import shutil
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import MagicMock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "app" / "server"))

from fingerprint_cache import (  # noqa: E402
    DeviceFingerprintCache,
    FingerprintUnavailableError,
    PLATFORM_LOGIN_PAGES,
)


class _FakePage:
    """模拟 playwright page：goto/add_init_script/evaluate/locator。"""

    def __init__(self, hwmeta_value: str, *, slow_first: bool = False):
        self._value = hwmeta_value
        self._calls = 0
        self._slow = slow_first

    def goto(self, *a, **k):
        return None

    def add_init_script(self, *a, **k):
        return None

    def wait_for_selector(self, *a, **k):
        return None

    def evaluate(self, script, *a):
        self._calls += 1
        if self._slow and self._calls < 3:
            return ""  # 前两次为空（模拟采集器异步产出）
        return self._value

    def locator(self, *a, **k):
        loc = MagicMock()
        btn = MagicMock()
        btn.first.click.return_value = None
        loc.return_value = btn
        return loc

    def wait_for_timeout(self, ms):
        return None


class _FakeContext:
    def __init__(self, page):
        self._page = page

    def new_page(self):
        return self._page

    def close(self):
        pass


class _FakeManager:
    """模拟 HeadlessBrowserManager：返回带 FakePage 的 context。"""

    def __init__(self, page_factory):
        self._factory = page_factory
        self.acquire_count = 0
        self.release_count = 0

    def acquire(self):
        self.acquire_count += 1
        return MagicMock()

    def release(self):
        self.release_count += 1

    def new_stealth_context(self, browser):
        return _FakeContext(self._factory())

    def stealth_page_init(self):
        return ""


class TestRoundTrip(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="t663-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def test_collect_get_reload(self):
        page = _FakePage("HW_META_XYZ_123")
        mgr = _FakeManager(lambda: page)
        cache = DeviceFingerprintCache(self.tmp)
        # 采集 → 命中
        val = cache.collect("honor", mgr)
        self.assertEqual(val, "HW_META_XYZ_123")
        self.assertEqual(cache.get_hwmeta("honor"), "HW_META_XYZ_123")
        # manager 配对 acquire/release
        self.assertEqual(mgr.acquire_count, 1)
        self.assertEqual(mgr.release_count, 1)
        # 重启重载：新实例从加密盘读回
        cache2 = DeviceFingerprintCache(self.tmp)
        self.assertEqual(cache2.get_hwmeta("honor"), "HW_META_XYZ_123")

    def test_encrypted_at_rest(self):
        page = _FakePage("SENSITIVE_HWMETA_PLAINTEXT")
        mgr = _FakeManager(lambda: page)
        cache = DeviceFingerprintCache(self.tmp)
        cache.collect("honor", mgr)
        raw = (self.tmp / "device_fingerprint.json").read_text("utf-8")
        self.assertNotIn("SENSITIVE_HWMETA_PLAINTEXT", raw,
                         "hwmeta 明文不得出现在缓存文件")

    def test_invalidate_then_miss(self):
        page = _FakePage("V1")
        mgr = _FakeManager(lambda: page)
        cache = DeviceFingerprintCache(self.tmp)
        cache.collect("honor", mgr)
        cache.invalidate("honor")
        self.assertIsNone(cache.get_hwmeta("honor"))
        # 重载后仍失效（invalidate 持久化）
        cache2 = DeviceFingerprintCache(self.tmp)
        self.assertIsNone(cache2.get_hwmeta("honor"))

    def test_two_platforms_independent(self):
        pages = {"honor": _FakePage("H_META"), "huawei": _FakePage("W_META")}
        mgr = _FakeManager(lambda: pages["honor"])  # 简化：每次同页
        cache = DeviceFingerprintCache(self.tmp)
        cache._collect_now = lambda p, u, m: self._collect_direct(
            cache, p, pages[p]["_value"])
        # 直接测存取隔离
        with cache._lock:
            cache._mem["honor"] = {"hwmeta": "H_META", "collected_at": 1}
            cache._mem["huawei"] = {"hwmeta": "W_META", "collected_at": 1}
            cache._save()
        self.assertEqual(cache.get_hwmeta("honor"), "H_META")
        self.assertEqual(cache.get_hwmeta("huawei"), "W_META")
        cache.invalidate("honor")
        self.assertIsNone(cache.get_hwmeta("honor"))
        self.assertEqual(cache.get_hwmeta("huawei"), "W_META")

    def _collect_direct(self, cache, platform, value):
        with cache._lock:
            cache._mem[platform] = {"hwmeta": value, "collected_at": 1}
            cache._save()
        return value

    def test_concurrent_singleflight(self):
        """同平台两个线程同时 collect → 只执行一次采集。"""
        collect_runs = []

        def slow_page():
            return _FakePage("SINGLE_VALUE")

        mgr = _FakeManager(slow_page)
        cache = DeviceFingerprintCache(self.tmp)
        orig = cache._collect_now

        def counted(*a, **k):
            collect_runs.append(1)
            import time
            time.sleep(0.2)  # 模拟慢采集
            return orig(*a, **k)

        cache._collect_now = counted
        results = []
        threads = [threading.Thread(
            target=lambda: results.append(cache.collect("honor", mgr)))
            for _ in range(2)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)
        self.assertEqual(len(collect_runs), 1, "并发采集应单飞（只跑一次）")
        self.assertEqual(results, ["SINGLE_VALUE"] * 2,
                          "两个线程都应拿到结果")

    def test_browser_unavailable_no_cache_write(self):
        class _BrokenManager:
            def acquire(self):
                from browser_manager import BrowserUnavailableError
                raise BrowserUnavailableError("playwright 未安装")

            def release(self):
                pass

        cache = DeviceFingerprintCache(self.tmp)
        with self.assertRaises(FingerprintUnavailableError):
            cache.collect("honor", _BrokenManager())
        self.assertIsNone(cache.get_hwmeta("honor"))

    def test_unregistered_platform(self):
        cache = DeviceFingerprintCache(self.tmp)
        with self.assertRaises(FingerprintUnavailableError):
            cache.collect("webdav", _FakeManager(lambda: _FakePage("x")))
        self.assertIn("honor", PLATFORM_LOGIN_PAGES)
        self.assertIn("huawei", PLATFORM_LOGIN_PAGES)


if __name__ == "__main__":
    unittest.main()
