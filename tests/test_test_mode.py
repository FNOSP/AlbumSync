#!/usr/bin/env python3
"""test_mode 测试模式开关测试（T72.5）。

运行：PYTHONPATH=app/server python -m unittest tests.test_test_mode -v
"""
from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path

SERVER_DIR = Path(__file__).resolve().parent.parent / "app" / "server"
sys.path.insert(0, str(SERVER_DIR))

import test_mode as tm  # noqa: E402


class TestModeStates(unittest.TestCase):

    def setUp(self):
        tm.reset_for_tests()
        self._saved = os.environ.get("ALBUMSYNC_TEST_MODE")
        self.addCleanup(self._restore)

    def _restore(self):
        os.environ.pop("ALBUMSYNC_TEST_MODE", None)
        if self._saved:
            os.environ["ALBUMSYNC_TEST_MODE"] = self._saved
        tm.reset_for_tests()

    def test_unset_is_normal_mode(self):
        os.environ.pop("ALBUMSYNC_TEST_MODE", None)
        self.assertIsNone(tm.current_mode())
        self.assertFalse(tm.should_skip_verify_action())

    def test_no_login_mode(self):
        os.environ["ALBUMSYNC_TEST_MODE"] = "no-login"
        self.assertEqual(tm.current_mode(), tm.MODE_NO_LOGIN)
        self.assertTrue(tm.should_skip_verify_action())

    def test_login_once_mode_skips_outside_window(self):
        os.environ["ALBUMSYNC_TEST_MODE"] = "login-once"
        self.assertTrue(tm.should_skip_verify_action(),
                        "窗口外处于禁验证状态")

    def test_login_window_allows_once(self):
        """login-once：窗口内放行（通过 login_window.is_open 判定），
        窗口关闭后恢复禁验证，且窗口只能开一次。"""
        os.environ["ALBUMSYNC_TEST_MODE"] = "login-once"
        with tm.login_window():
            self.assertTrue(tm.login_window.is_open())
        self.assertFalse(tm.login_window.is_open())
        # 二次开窗口 → 拒绝（测试开始时登录一次的严格语义）
        with self.assertRaises(RuntimeError):
            with tm.login_window():
                pass

    def test_login_window_rejects_other_modes(self):
        os.environ["ALBUMSYNC_TEST_MODE"] = "no-login"
        with self.assertRaises(RuntimeError):
            with tm.login_window():
                pass
        os.environ.pop("ALBUMSYNC_TEST_MODE", None)
        with self.assertRaises(RuntimeError):
            with tm.login_window():
                pass


class TestVerifyEndpointMatch(unittest.TestCase):

    def test_matches_all_seven_types(self):
        for path in (
            "auth/login",
            "api/accounts/acc-honor-x/auth/login",
            "accounts/acc-x/auth/2fa",
            "api/auth/qr/start",
            "api/accounts/x/auth/import-curl",
            "accounts/x/auth/gallery/resend",
            "api/accounts/x/auth/sms/force-resend",
            "api/accounts/x/auth/password-login/start",
            "accounts/x/auth/password-login/captcha",
            "auth/password-login/verify",
        ):
            self.assertTrue(tm.is_verify_endpoint(path), path)

    def test_non_verify_paths_pass(self):
        for path in (
            "api/accounts", "api/status", "api/browser/status",
            "api/accounts/x/status", "api/accounts/x/albums",
            "api/accounts/x/logs", "api/settings",
        ):
            self.assertFalse(tm.is_verify_endpoint(path), path)


if __name__ == "__main__":
    unittest.main()
