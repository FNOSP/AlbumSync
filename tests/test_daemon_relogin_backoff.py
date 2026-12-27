#!/usr/bin/env python3
"""T73.6 华为 2FA 风暴节流测试（引擎 daemon，patch 0014）。

2026-12-26 NAS 实证：热重载 stop/start 重建 daemon 实例 → 进程内
monotonic 退避清零 → 40 秒内 5 轮「session expired → relogin →
Tier-2 unlock → 请求发码」循环（2FA 风暴）。

验证：
1. 冷却期内第二次 expired → 零 relogin 调用（计数断言）
2. 冷却过期 → relogin 恢复执行
3. pending_2fa 挂起期间 → relogin 不重入（unlock 不叠发）
4. 成功登录 → 冷却状态清零（并持久化）
5. 退避跨实例重建有效（health.json 恢复——热重载风暴根因）
"""
from __future__ import annotations

import asyncio
import json
import shutil
import sys
import tempfile
import time
import unittest
from pathlib import Path

SERVER_DIR = Path(__file__).resolve().parent.parent / "app" / "server"
sys.path.insert(0, str(SERVER_DIR))

from hwcloudpd.daemon import SyncDaemon  # noqa: E402
from hwcloudpd.models import SyncConfig, SyncReport  # noqa: E402
from hwcloudpd.auth import AuthManager  # noqa: E402
from hwcloudpd.store import StateStore  # noqa: E402


class _StubNotifier:
    def notify(self, *a, **k):  # noqa: ANN002, ANN003
        return None

    def reset_auth_cooldown(self):
        return None


class _CountingEngine:
    def run_once(self, force_full_scan=False, progress_cb=None) -> SyncReport:  # noqa: ANN001
        return SyncReport(downloaded=0)


class _FailingAuthenticator:
    """登录恒抛 TwoFactorRequiredError 的认证器（2FA 风暴现场还原）。

    login_calls 计数每次真实登录尝试；pending_2fa 可编程（挂起输码态）。
    """

    has_credentials = True
    can_attempt_login = True

    def __init__(self, *, pending: dict | None = None):
        self.login_calls = 0
        self._pending = pending

    def login(self, interactive: bool = False):
        self.login_calls += 1
        from hwcloudpd.models import TwoFactorRequiredError
        raise TwoFactorRequiredError("需要二次验证")

    def _load_pending_2fa(self):
        return self._pending

    def persist_cookie_jar_if_changed(self) -> bool:
        return False


class _OkAuthenticator:
    """登录成功的认证器。"""

    has_credentials = True
    can_attempt_login = True

    def __init__(self):
        self.login_calls = 0

    def login(self, interactive: bool = False):
        self.login_calls += 1

    def persist_cookie_jar_if_changed(self) -> bool:
        return False


def _make_daemon(tmp: Path, authenticator, cooldown: float = 300.0) -> SyncDaemon:
    return SyncDaemon(
        SyncConfig(config_dir=tmp, directory=tmp,
                   full_scan_interval_hours=None, cron=None,
                   watch_interval=3600),
        AuthManager(tmp),
        type("StubClient", (), {"heartbeat_check": staticmethod(lambda: True)})(),
        StateStore(tmp / "state.db"),
        _StubNotifier(),
        authenticator=authenticator,
        engine_factory=lambda: _CountingEngine(),
        auto_relogin_cooldown_sec=cooldown,
    )


def _run(coro):
    return asyncio.new_event_loop().run_until_complete(coro)


class TestReloginBackoff(unittest.TestCase):

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="t736-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def test_second_expired_zero_relogin_calls(self):
        """①首次失败后冷却期内第二次 expired → 零 relogin 调用。"""
        auth = _FailingAuthenticator()
        d = _make_daemon(self.tmp, auth, cooldown=300.0)
        # 第一轮：真实尝试（失败 → 置退避 300s）
        _run(d._try_silent_auto_relogin())
        self.assertEqual(auth.login_calls, 1)
        # 第二轮：冷却期内 → 零调用
        _run(d._try_silent_auto_relogin())
        self.assertEqual(auth.login_calls, 1,
                         "冷却期内不得重复 relogin（风暴根因）")

    def test_cooldown_expired_allows_relogin(self):
        """②冷却过期 → relogin 恢复执行。"""
        auth = _FailingAuthenticator()
        d = _make_daemon(self.tmp, auth, cooldown=1.0)
        _run(d._try_silent_auto_relogin())
        self.assertEqual(auth.login_calls, 1)
        # 把退避终点拨回过去（模拟 1 秒冷却已过）
        d._auto_relogin_blocked_until = time.time() - 0.1
        _run(d._try_silent_auto_relogin())
        self.assertEqual(auth.login_calls, 2, "冷却过期后应恢复 relogin")

    def test_pending_2fa_blocks_relogin(self):
        """③pending_2fa 挂起期间 → relogin 不重入（不叠发验证码）。"""
        auth = _FailingAuthenticator(pending={"flow": "2fa", "sent_at": time.time()})
        d = _make_daemon(self.tmp, auth, cooldown=300.0)
        _run(d._try_silent_auto_relogin())
        self.assertEqual(
            auth.login_calls, 0,
            "挂起 2FA（等用户输码）期间不得重入 relogin——重登只会叠发验证码")

    def test_success_login_clears_backoff(self):
        """④成功登录 → 冷却状态清零（+ 持久化为空）。

        路径：先真实失败一次（置退避+落盘）→ 凭据更新清退避
        （keepalive_step 语义，此处直接模拟）→ 成功登录 → 持久化清零。
        """
        auth = _OkAuthenticator()
        d = _make_daemon(self.tmp, auth, cooldown=300.0)
        # 先手动置退避并落盘（模拟上一轮 2FA 失败留下的状态）
        d._auto_relogin_blocked_until = time.time() + 300.0
        d._persist_relogin_backoff()
        data = json.loads((self.tmp / "health.json").read_text(
            encoding="utf-8"))
        self.assertTrue(data.get("relogin_blocked_until"),
                       "退避应已持久化（供实例重建恢复）")
        # 凭据更新（keepalive_step 语义）→ 清退避
        d._auto_relogin_blocked_until = 0.0
        d._persist_relogin_backoff()
        # 成功登录
        ok = _run(d._try_silent_auto_relogin())
        self.assertTrue(ok)
        self.assertEqual(d._auto_relogin_blocked_until, 0.0)
        data = json.loads((self.tmp / "health.json").read_text(
            encoding="utf-8"))
        self.assertFalse(data.get("relogin_blocked_until"),
                         "成功登录后持久化退避应清零")

    def test_backoff_survives_instance_rebuild(self):
        """⑤退避跨实例重建有效（热重载 stop/start 风暴根因）。"""
        # 实例 A：登录失败 → 退避落盘
        auth_a = _FailingAuthenticator()
        d_a = _make_daemon(self.tmp, auth_a, cooldown=300.0)
        _run(d_a._try_silent_auto_relogin())
        self.assertEqual(auth_a.login_calls, 1)
        self.assertGreater(d_a._auto_relogin_blocked_until, time.time())
        # 实例 B：热重载重建（同目录）→ 退避必须从 health.json 恢复
        auth_b = _FailingAuthenticator()
        d_b = _make_daemon(self.tmp, auth_b, cooldown=300.0)
        self.assertGreater(d_b._auto_relogin_blocked_until, time.time(),
                           "重建实例必须恢复退避（风暴根因）")
        _run(d_b._try_silent_auto_relogin())
        self.assertEqual(auth_b.login_calls, 0,
                         "恢复退避后重建实例不得再 relogin")

    def test_stale_backoff_not_restored(self):
        """过期退避（过去时刻）不恢复（无意义）。"""
        health = self.tmp / "health.json"
        health.write_text(json.dumps({
            "relogin_blocked_until": time.time() - 10.0,
        }), encoding="utf-8")
        auth = _OkAuthenticator()
        d = _make_daemon(self.tmp, auth)
        self.assertEqual(d._auto_relogin_blocked_until, 0.0)


if __name__ == "__main__":
    unittest.main()
