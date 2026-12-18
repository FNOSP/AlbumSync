#!/usr/bin/env python3
"""T57.6 单测：honor 平台注册 + app_runtime 适配（mock honor client 集成）。

验证：
- PLATFORMS 含 honor，能力声明正确（数据面 False）
- known_platforms() 输出 honor
- web_login 返回 captcha_required + image（data URI）
- submit_2fa 正确码 → ok
- 错码 → captcha_retry + 新图
- 极验 → error + 引导文案
"""
from __future__ import annotations

import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "app" / "server"))

from providers import PLATFORMS, get_platform_spec, known_platforms  # noqa: E402
from providers.honor import (  # noqa: E402
    HONOR_CAPABILITIES,
    HonorAuthStrategy,
    HonorCaptchaChallengeError,
)
from providers.honor.cas_client import (  # noqa: E402
    CaptchaRetryError,
    GeeTestRequiredError,
)
from providers.honor.portal_session import HonorPortalSession  # noqa: E402


class TestPlatformRegistration(unittest.TestCase):
    def test_platforms_contains_honor(self):
        spec = PLATFORMS.get("honor")
        self.assertIsNotNone(spec)
        self.assertEqual(spec.platform, "honor")
        self.assertEqual(spec.display_name, "荣耀云相册")
        self.assertIs(spec.capabilities, HONOR_CAPABILITIES)

    def test_get_platform_spec_resolves(self):
        spec = get_platform_spec("honor")
        self.assertEqual(spec.platform, "honor")
        with self.assertRaises(ValueError):
            get_platform_spec("nonexistent-platform-x")

    def test_capabilities_data_plane_off(self):
        caps = HONOR_CAPABILITIES.to_dict()
        self.assertTrue(caps["supports_web_login_2fa"])
        self.assertFalse(caps["supports_curl_import"])
        for key in ("supports_delete", "supports_qr_login", "supports_burst_expansion",
                    "supports_metadata_enrich", "supports_favorites_filter",
                    "supports_live_photo_mov", "supports_gallery_stats"):
            self.assertFalse(caps[key], f"{key} 应为 False（Phase 1 仅认证）")

    def test_known_platforms_lists_honor(self):
        platforms = {p["platform"] for p in known_platforms()}
        self.assertIn("honor", platforms)

    def test_strategy_factory(self):
        spec = PLATFORMS["honor"]
        strategy = spec.create_auth_strategy(None, {"id": "a1", "username": "u"})
        self.assertIsInstance(strategy, HonorAuthStrategy)

    def test_session_files_declared(self):
        spec = PLATFORMS["honor"]
        files = spec.session_files("acc-1") if spec.session_files else ()
        self.assertIn("honor_acc-1_portal.json", files)
        self.assertIn("honor_pending_captcha.json", files)


class TestRuntimeCaptchaFlow(unittest.TestCase):
    """app_runtime 的 captcha_required/captcha_retry 适配（直接测 AccountRuntime 级方法太重，
    这里测 web_login/submit_2fa 对 honor 异常的映射逻辑（通过 strategy stub）。"""

    def _make_gate_stub(self, platform: str, strategy):
        """构造最小 app_runtime 门面（只挂 web_login/submit_2fa/refresh_captcha 相关属性）。"""
        from app_runtime import AccountRuntime  # noqa: F401

        class _Gate:
            pass

        g = _Gate()
        g.platform = platform
        g.account_id = "acc-test"
        g.strategy = strategy
        g.credentials_hint = "请先在「同步设置」中填写账号与密码"
        g.login_success_hint = "登录成功"
        # 复用真实方法（绑定到 stub 上）
        import app_runtime
        g._log_ctx = lambda: _null_ctx()
        g.web_login = _M(app_runtime.AccountRuntime.web_login, g)
        g.submit_2fa = _M(app_runtime.AccountRuntime.submit_2fa, g)
        g.refresh_captcha = _M(app_runtime.AccountRuntime.refresh_captcha, g)
        g._post_login_success = lambda session, lines: {
            "status": "ok", "message": g.login_success_hint,
            "user_id": getattr(session, "user_id", ""),
            "output": lines}
        # login lock（真实属性）
        import threading
        g._login_lock = threading.Lock()
        return g

    def test_web_login_captcha_required_mapping(self):
        class _Strat:
            def has_credentials(self): return True
            def web_login(self, **kw):
                raise HonorCaptchaChallengeError(
                    "请输入图片验证码", image_b64="QUJD", session_id="a1")
            def pending_challenge(self): return None
        g = self._make_gate_stub("honor", _Strat())
        r = g.web_login()
        self.assertEqual(r["status"], "captcha_required")
        self.assertEqual(r["image"], "data:image/png;base64,QUJD")

    def test_submit_captcha_retry_mapping(self):
        class _Strat:
            def pending_challenge(self): return None
            def refresh_pending_captcha(self):
                return {"image_b64": "WFla"}
            def submit_challenge(self, code, **kw):
                raise CaptchaRetryError("验证码未通过 (errorCode=10000004)",
                                        error_code="10000004")
        g = self._make_gate_stub("honor", _Strat())
        r = g.submit_2fa("8821")
        self.assertEqual(r["status"], "captcha_retry")
        self.assertIn("可重试", r["message"])
        self.assertEqual(r["image"], "data:image/png;base64,WFla")

    def test_submit_success_mapping(self):
        class _Strat:
            def pending_challenge(self): return None
            def submit_challenge(self, code, **kw):
                return HonorPortalSession(
                    cookies={"hc_CSRF_Token": "t"}, csrf_token="t", user_id="u1")
        g = self._make_gate_stub("honor", _Strat())
        r = g.submit_2fa("8821")
        self.assertEqual(r["status"], "ok")
        self.assertEqual(r["user_id"], "u1")

    def test_submit_geetest_error_mapping(self):
        class _Strat:
            def pending_challenge(self): return None
            def submit_challenge(self, code, **kw):
                raise GeeTestRequiredError()
        g = self._make_gate_stub("honor", _Strat())
        r = g.submit_2fa("8821")
        self.assertEqual(r["status"], "error")
        self.assertIn("cURL", r["message"])

    def test_honor_code_format_4to6_chars(self):
        class _Strat:
            def pending_challenge(self): return None
            def submit_challenge(self, code, **kw): return None
        g = self._make_gate_stub("honor", _Strat())
        r = g.submit_2fa("12")
        self.assertEqual(r["status"], "error")
        self.assertIn("4-6", r["message"])
        # 合法 4 位字符不再走格式错误
        class _Strat2(_Strat):
            def submit_challenge(self, code, **kw):
                return HonorPortalSession({}, "t")
        g2 = self._make_gate_stub("honor", _Strat2())
        r2 = g2.submit_2fa("aB3d")
        self.assertEqual(r2["status"], "ok")

    def test_huawei_code_still_6_digits(self):
        class _Strat:
            def pending_challenge(self): return None
            def submit_challenge(self, code, **kw): return None
        g = self._make_gate_stub("huawei", _Strat())
        r = g.submit_2fa("8821")  # 4 位 → 拒绝（华为语义不变）
        self.assertEqual(r["status"], "error")
        self.assertIn("6 位数字", r["message"])


class _null_ctx:
    def __enter__(self): return self
    def __exit__(self, *a): return False


class _M:
    def __init__(self, fn, instance):
        self._fn = fn
        self._inst = instance

    def __call__(self, *args, **kwargs):
        return self._fn(self._inst, *args, **kwargs)


if __name__ == "__main__":
    unittest.main()
