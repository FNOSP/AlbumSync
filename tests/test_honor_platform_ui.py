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
        # T62.2：cURL 导入保底通道启用（极验环境的稳定路线，对齐华为）
        self.assertTrue(caps["supports_curl_import"])
        # T58.3：收藏过滤开（isHwFavorite 实测存在，增补九）
        self.assertTrue(caps["supports_favorites_filter"])
        for key in ("supports_delete", "supports_qr_login", "supports_burst_expansion",
                    "supports_metadata_enrich",
                    "supports_live_photo_mov", "supports_gallery_stats"):
            self.assertFalse(caps[key], f"{key} 应为 False（未实现）")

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


from pathlib import Path as _P
_UI_DIR = _P(__file__).resolve().parent.parent / "app" / "ui"


class TestHonorGalleryFrontend(unittest.TestCase):
    """T58.5 前端图库授权交互（静态断言 + 渲染契约）。"""

    def setUp(self):
        self.src = (_UI_DIR / "js" / "platform-honor.js").read_text(encoding="utf-8")

    def test_gallery_third_step_ui_present(self):
        # 登录第三步 UI：短信输入框 + 完成授权 + 重发按钮
        self.assertIn("honor-gallery-area", self.src)
        self.assertIn("honor-gallery-code", self.src)
        self.assertIn("完成授权", self.src)
        self.assertIn("重发短信", self.src)

    def test_gallery_step_handler_wired(self):
        # 登录成功响应衔接第三步（gallery_step 字段消费）
        self.assertIn("honorHandleGalleryStep", self.src)
        self.assertIn("gallery_step", self.src)

    def test_gallery_submit_api_path(self):
        # 提交走 auth/gallery/sms 端点
        self.assertIn("auth/gallery/sms", self.src)
        self.assertIn("auth/gallery/resend", self.src)
        self.assertIn("auth/gallery/status", self.src)

    def test_gallery_badge_three_states(self):
        # 徽章三态渲染
        self.assertIn("honorRenderGalleryBadge", self.src)
        for state in ("authorized", "pending", "expired", "none"):
            self.assertTrue(f"{state}" in self.src, f"徽章态 {state} 缺失")
        self.assertIn("图库已授权", self.src)
        self.assertIn("图库待授权", self.src)
        self.assertIn("图库授权已失效", self.src)

    def test_six_digit_validation(self):
        # 6 位数字校验在前端
        self.assertIn("/^\\d{6}$/", self.src)

    def test_backend_routes_present(self):
        # 后端路由三件套（server.py 静态断言）
        server_src = (_UI_DIR.parent / "server" / "server.py").read_text(encoding="utf-8")
        self.assertIn("auth/gallery/sms", server_src)
        self.assertIn("auth/gallery/resend", server_src)
        self.assertIn("auth/gallery/status", server_src)

    def test_resend_feedback_three_states(self):
        """T63.4 → T64.6：三态语义迁移到共享 SmsResendUI（platform.js）。

        荣耀文件断言接线；toast 文案/倒计时由共享层实现（见 test_sms_resend_ui）。
        """
        self.assertIn('id="btn-honor-resend"', self.src)
        # 共享层接线（handleResendResponse 消费三态 + normalText 恢复文案）
        self.assertIn("SmsResendUI.handleResendResponse", self.src)
        self.assertIn('normalText: "重发短信"', self.src)
        self.assertIn("SmsResendUI.startCountdown", self.src)
        # 失败兜底仍在平台文件
        self.assertIn('toast(msg, "err")', self.src)

    def test_wizard_cred_fields_use_field_wrapper(self):
        """T61.1：凭据两字段各用 div.field 包裹，避免 label inline 导致「密码」错位。"""
        # 两个 field 包裹 + 独立 label/input
        self.assertIn('<div class="field"><label>荣耀账号（手机号）</label>', self.src)
        self.assertIn('<div class="field"><label>密码</label>', self.src)
        self.assertIn('id="w-honor-user"', self.src)
        self.assertIn('id="w-honor-pass"', self.src)
        # 旧的错位写法（label 内嵌 input）不应再出现
        self.assertNotIn('placeholder="手机号" autocomplete="off"></label>', self.src)
        # label 与 input 之间不再直接连排（field 包裹后 label 独立成行）
        import re
        inline_label = re.search(r'<label>[^<]*(手机号|密码)\s*\n\s*<input', self.src)
        self.assertIsNone(inline_label, "凭据字段不应为 label 内嵌 input 的 inline 结构")
