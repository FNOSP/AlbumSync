#!/usr/bin/env python3
"""T73.5 华为指纹注入测试（T66.6 欠账补完）。

验证 HuaweiAuthStrategy 指纹接线：
1. 注入 getter + 缓存命中 → build_authenticator 返回 hwmeta=缓存值
2. 缓存 miss（daemon 链）→ hwmeta="" 且 collect 零调用（不启浏览器）
3. web_login 手动链 miss 时显式 collect 一次并传值（对齐荣耀首登模式）
4. scheduler 白名单：huawei 生效；honor 既有注入零回归；其他平台不注入
"""
from __future__ import annotations

import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "app" / "server"))

from hwcloudpd.auth import AuthManager  # noqa: E402
from providers.huawei import HuaweiAuthStrategy  # noqa: E402


class _FakeGetter:
    """可编程指纹 getter（对齐 scheduler 注入协议）。"""

    def __init__(self, cached: str = "", collect_result: str = ""):
        self._cached = cached
        self._collect_result = collect_result
        self.collect_calls: list[str] = []
        self.get_calls: list[str] = []

    def __call__(self, platform: str) -> str:
        self.get_calls.append(platform)
        return self._cached

    def invalidate(self, platform: str) -> None:
        self._cached = ""

    def collect(self, platform: str) -> str:
        self.collect_calls.append(platform)
        return self._collect_result


def _mk_strategy(**account) -> HuaweiAuthStrategy:
    tmp = Path(tempfile.mkdtemp(prefix="t735-"))
    am = AuthManager(tmp)
    acct = {"id": "acc-huawei-test", "username": "13800005678",
            "password": "pw"}
    acct.update(account)
    return HuaweiAuthStrategy(am, acct)


class TestHuaweiHwmetaInjection(unittest.TestCase):

    def test_cache_hit_passes_hwmeta(self):
        """①注入 getter + 缓存命中 → authenticator.hwmeta 为缓存值。"""
        strat = _mk_strategy()
        strat._fingerprint_getter = _FakeGetter(cached="HW-META-ABC")
        auth = strat.build_authenticator()
        self.assertEqual(auth.hwmeta, "HW-META-ABC")
        self.assertEqual(strat._fingerprint_getter.get_calls, ["huawei"])

    def test_cache_miss_daemon_chain_no_collect(self):
        """②缓存 miss（daemon 链只读缓存）→ hwmeta=""，collect 零调用。"""
        strat = _mk_strategy()
        getter = _FakeGetter(cached="", collect_result="SHOULD-NOT-USE")
        strat._fingerprint_getter = getter
        # daemon 链 = 直接 build_authenticator（不走 web_login）
        auth = strat.build_authenticator()
        self.assertEqual(auth.hwmeta, "",
                         "daemon 链缓存 miss 应走空 hwmeta（老行为）")
        self.assertEqual(getter.collect_calls, [],
                         "daemon 链不得触发浏览器采集")

    def test_no_getter_old_behavior(self):
        """未注入 getter（老形态）→ hwmeta=""，登录链零变化。"""
        strat = _mk_strategy()
        auth = strat.build_authenticator()
        self.assertEqual(auth.hwmeta, "")

    def test_web_login_collects_on_miss(self):
        """③web_login 手动链 miss → 显式 collect 一次（对齐荣耀首登）。"""
        strat = _mk_strategy()
        getter = _FakeGetter(cached="", collect_result="FRESH-HW-META")
        strat._fingerprint_getter = getter
        # 凭据缺失会先抛错——采集发生在登录调用之前，此处直接驱动内部方法
        strat._collect_hwmeta_if_miss()
        self.assertEqual(getter.collect_calls, ["huawei"],
                         "手动链缓存 miss 应采集一次")
        # 采集后缓存已写入 → build_authenticator 拿到新值
        getter._cached = "FRESH-HW-META"
        auth = strat.build_authenticator()
        self.assertEqual(auth.hwmeta, "FRESH-HW-META")

    def test_web_login_cache_hit_skips_collect(self):
        """缓存命中 → web_login 不重复采集。"""
        strat = _mk_strategy()
        getter = _FakeGetter(cached="CACHED-XYZ")
        strat._fingerprint_getter = getter
        strat._collect_hwmeta_if_miss()
        self.assertEqual(getter.collect_calls, [],
                         "缓存命中无需采集（幂等跳过）")

    def test_web_login_collect_failure_tolerated(self):
        """采集抛异常 → 静默 fallback 空 hwmeta，不阻断登录。"""
        strat = _mk_strategy()

        class _BrokenGetter(_FakeGetter):
            def collect(self, platform: str) -> str:
                raise RuntimeError("browser not ready")

        getter = _BrokenGetter(cached="")
        strat._fingerprint_getter = getter
        strat._collect_hwmeta_if_miss()  # 不得抛异常
        auth = strat.build_authenticator()
        self.assertEqual(auth.hwmeta, "")

    def test_getter_read_failure_tolerated(self):
        """getter() 读抛异常 → hwmeta="" 不阻断。"""

        class _BrokenRead:
            def __call__(self, platform: str) -> str:
                raise RuntimeError("cache read failed")

        strat = _mk_strategy()
        strat._fingerprint_getter = _BrokenRead()
        auth = strat.build_authenticator()
        self.assertEqual(auth.hwmeta, "")


class TestSchedulerInjectionWhitelist(unittest.TestCase):
    """④scheduler 白名单：honor+huawei 注入，其他平台不注入。"""

    def _mk_sched(self):
        """真实 SchedulerManager（空配置目录 → 零账号初始化）。"""
        import scheduler as sched_mod
        tmp = Path(tempfile.mkdtemp(prefix="t735s-"))
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        self.addCleanup(setattr, sched_mod, "_finger_cache_instance",
                        getattr(sched_mod, "_finger_cache_instance", None))
        sched_mod._finger_cache_instance = None  # 单例隔离（tmp 目录各自独立）
        mgr = sched_mod.SchedulerManager(tmp)
        self.addCleanup(shutil.rmtree, mgr.pkgvar, ignore_errors=True)
        return mgr, tmp

    def test_huawei_strategy_gets_injected(self):
        mgr, tmp = self._mk_sched()
        strat = _mk_strategy()
        rt = MagicMock()
        rt.strategy = strat
        rt.platform = "huawei"
        mgr._inject_fingerprint_getter(rt)
        self.assertIsNotNone(strat._fingerprint_getter,
                              "huawei 平台必须被注入（T73.5 欠账补完）")

    def test_honor_injection_unchanged(self):
        """honor 既有注入零回归（白名单含 honor）。"""
        mgr, tmp = self._mk_sched()
        strat = _mk_strategy()
        rt = MagicMock()
        rt.strategy = strat
        rt.platform = "honor"
        mgr._inject_fingerprint_getter(rt)
        self.assertIsNotNone(strat._fingerprint_getter)

    def test_other_platforms_not_injected(self):
        mgr, tmp = self._mk_sched()
        for platform in ("xiaomi", "icloud", "google"):
            strat = _mk_strategy()
            rt = MagicMock()
            rt.strategy = strat
            rt.platform = platform
            mgr._inject_fingerprint_getter(rt)
            self.assertIsNone(
                getattr(strat, "_fingerprint_getter", None),
                f"{platform} 不应被注入（白名单外）")

    def test_inject_idempotent(self):
        """重复注入幂等（已有 getter 不覆盖）。"""
        mgr, tmp = self._mk_sched()
        strat = _mk_strategy()
        existing = _FakeGetter(cached="KEEP-ME")
        strat._fingerprint_getter = existing
        rt = MagicMock()
        rt.strategy = strat
        rt.platform = "huawei"
        mgr._inject_fingerprint_getter(rt)
        self.assertIs(strat._fingerprint_getter, existing,
                      "已有 getter 不得被覆盖（幂等）")


if __name__ == "__main__":
    unittest.main()
