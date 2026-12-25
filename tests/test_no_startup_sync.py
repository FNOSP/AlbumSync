#!/usr/bin/env python3
"""T71 移除「启动即同步」行为测试。

验证（用户定案 2026-12-25）：
- daemon 启动（scheduler_loop 起跑）后不执行任何同步（等 cron/手动）
- 手动 request_immediate_sync() 路径仍工作（唯一立即同步入口）
- cron 调度解析不受影响
- 引擎层 run_on_startup 字段已不存在

运行：PYTHONPATH=app/server python3 -m unittest tests.test_no_startup_sync -v
"""
from __future__ import annotations

import asyncio
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

SERVER_DIR = Path(__file__).resolve().parent.parent / "app" / "server"
sys.path.insert(0, str(SERVER_DIR))

from hwcloudpd.daemon import SyncDaemon  # noqa: E402
from hwcloudpd.models import SyncConfig, SyncReport  # noqa: E402
from hwcloudpd.auth import AuthManager  # noqa: E402
from hwcloudpd.store import StateStore  # noqa: E402

from hwcloudpd import daemon as daemon_mod  # noqa: E402
from hwcloudpd import models as models_mod  # noqa: E402
from hwcloudpd import cli as cli_mod  # noqa: E402


class _StubNotifier:
    def notify(self, *a, **k):  # noqa: ANN002, ANN003
        return None

    def reset_auth_cooldown(self):
        return None


class _CountingEngine:
    """计数引擎：记录 run_once 调用次数。"""

    def __init__(self):
        self.calls = 0

    def run_once(self, force_full_scan: bool = False, progress_cb=None) -> SyncReport:  # noqa: ANN001
        self.calls += 1
        return SyncReport(downloaded=0)


def _make_daemon(tmp: Path, engine: _CountingEngine, *,
                 cron: str | None = None) -> SyncDaemon:
    return SyncDaemon(
        SyncConfig(config_dir=tmp, directory=tmp,
                   full_scan_interval_hours=None, cron=cron,
                   watch_interval=3600 if cron is None else None),
        AuthManager(tmp),
        type("StubClient", (), {"heartbeat_check": staticmethod(lambda: True)})(),
        StateStore(tmp / "state.db"),
        _StubNotifier(),
        engine_factory=lambda: engine,
    )


class TestNoStartupSync(unittest.TestCase):
    """T71.1/71.2：引擎与应用层语义。"""

    def test_engine_field_removed(self):
        import dataclasses
        fields = {f.name for f in dataclasses.fields(SyncConfig)}
        self.assertNotIn("run_on_startup", fields, "SyncConfig 不应再有 run_on_startup")

    def test_engine_no_startup_mode(self):
        src = (SERVER_DIR / "hwcloudpd" / "daemon.py").read_text(encoding="utf-8")
        self.assertNotIn("mode=\"startup\"", src)
        self.assertNotIn("mode='startup'", src)

    def test_manual_trigger_api_kept(self):
        src = (SERVER_DIR / "hwcloudpd" / "daemon.py").read_text(encoding="utf-8")
        self.assertIn("def request_immediate_sync", src)

    def test_cli_flag_removed(self):
        src = (SERVER_DIR / "hwcloudpd" / "cli.py").read_text(encoding="utf-8")
        self.assertNotIn("--no-run-on-startup", src)

    def test_auto_triggers_removed(self):
        """静默重登/凭据恢复不再自动 set immediate_sync。"""
        src = (SERVER_DIR / "hwcloudpd" / "daemon.py").read_text(encoding="utf-8")
        self.assertNotIn(
            "Silent auto-relogin succeeded", src[:src.index("async def")], "")  # 无意义占位
        # 精确断言：静默重登成功分支后没有 set
        i = src.find("Silent auto-relogin succeeded")
        seg = src[i:i + 200]
        self.assertNotIn("_immediate_sync_event.set()", seg)
        # 凭据恢复注释块删除
        self.assertNotIn("kick off a sync promptly", src)

    def test_app_runtime_no_key(self):
        src = (SERVER_DIR / "app_runtime.py").read_text(encoding="utf-8")
        self.assertNotIn("run_on_startup", src)


class TestSchedulerLoopBehavior(unittest.TestCase):
    """T71.4：scheduler_loop 行为——启动零同步、手动触发有效。"""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="t71-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def _run_loop_for(self, daemon: SyncDaemon, seconds: float) -> None:
        """在事件循环里跑 scheduler_loop + keepalive 一小段时间。"""

        async def _drive() -> None:
            daemon._auth_ready_event.set()  # 授权就绪（模拟已登录）
            daemon._auth_valid = True
            loop = asyncio.get_running_loop()
            daemon._loop = loop
            task = asyncio.create_task(daemon.scheduler_loop())
            await asyncio.sleep(seconds)
            daemon.request_stop()
            await asyncio.sleep(0.2)
            task.cancel()
            try:
                await task
            except (asyncio.CancelledError, Exception):  # noqa: BLE001
                pass

        asyncio.run(_drive())

    def test_no_sync_after_startup(self):
        """启动后 1.5 秒：无 cron 到点 → 引擎零调用。"""
        engine = _CountingEngine()
        d = _make_daemon(self.tmp, engine, cron="0 3 * * *")  # 每天 3 点（远期）
        self._run_loop_for(d, 1.5)
        self.assertEqual(engine.calls, 0, "启动后不得自动同步（等 cron）")

    def test_manual_trigger_still_works(self):
        """request_immediate_sync（手动按钮路径）→ 引擎被调。"""
        engine = _CountingEngine()
        d = _make_daemon(self.tmp, engine, cron="0 3 * * *")

        async def _drive() -> None:
            d._auth_ready_event.set()
            d._auth_valid = True
            d._loop = asyncio.get_running_loop()
            task = asyncio.create_task(d.scheduler_loop())
            await asyncio.sleep(0.3)
            d.request_immediate_sync()
            await asyncio.sleep(0.8)
            d.request_stop()
            await asyncio.sleep(0.2)
            task.cancel()
            try:
                await task
            except (asyncio.CancelledError, Exception):  # noqa: BLE001
                pass

        asyncio.run(_drive())
        self.assertGreaterEqual(engine.calls, 1, "手动触发必须执行同步")

    def test_cron_schedule_parsed(self):
        """cron 解析正常（下一次调度时间可计算且在未来）。"""
        engine = _CountingEngine()
        d = _make_daemon(self.tmp, engine, cron="0 3 * * *")
        self.assertIsNotNone(d._cron_schedule)
        from datetime import datetime
        from zoneinfo import ZoneInfo
        now = datetime.now(tz=ZoneInfo(d.config.timezone))
        nxt = d._cron_schedule.next_after(now, d.config.timezone)
        self.assertGreater(nxt, now)


if __name__ == "__main__":
    unittest.main()
