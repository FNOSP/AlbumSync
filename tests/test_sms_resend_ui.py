#!/usr/bin/env python3
"""T64.6 前端统一重发/强制交互静态断言（R-008 方案 A）。

四平台 2FA/验证码面板必须有：
1. 重发按钮（各自 id）
2. 调用共享 SmsResendUI.handleResendResponse（三态语义统一）
3. 冷却提示 + 「仍要强制重发」链接由共享层注入（platform.js 断言）
4. 后端 route auth/sms/force-resend 存在
"""
import unittest
from pathlib import Path

_UI_DIR = Path(__file__).resolve().parent.parent / "app" / "ui"
_SRV_DIR = Path(__file__).resolve().parent.parent / "app" / "server"


class TestSharedSmsResendUI(unittest.TestCase):
    def setUp(self):
        self.src = (_UI_DIR / "js" / "platform.js").read_text(encoding="utf-8")

    def test_shared_layer_exists(self):
        self.assertIn("SmsResendUI", self.src)
        self.assertIn("handleResendResponse", self.src)
        self.assertIn("startCountdown", self.src)
        self.assertIn("stopCountdown", self.src)

    def test_force_link_and_confirm(self):
        self.assertIn("仍要强制重发", self.src)
        self.assertIn("confirm(", self.src)
        self.assertIn("force-resend", self.src)
        self.assertIn("风控", self.src)

    def test_three_state_toasts(self):
        self.assertIn("短信已重新发送", self.src)
        self.assertIn("已强制重新发送", self.src)


class TestPlatformResendButtons(unittest.TestCase):
    CASES = [
        ("platform-honor.js", ["btn-honor-resend", "SmsResendUI.handleResendResponse",
                                "auth/gallery/resend"]),
        ("platform-huawei.js", ["btn-2fa-resend", "huaweiResend2fa",
                                "SmsResendUI.handleResendResponse"]),
        ("platform-icloud.js", ["icloud-btn-2fa-resend", "iCloudResend2fa",
                                "SmsResendUI.handleResendResponse"]),
        ("platform-xiaomi.js", ["btn-pwd-2fa-resend", "xiaomiResend2fa",
                                "SmsResendUI.handleResendResponse"]),
    ]

    def test_all_platforms_have_resend(self):
        for fname, markers in self.CASES:
            with self.subTest(platform=fname):
                src = (_UI_DIR / "js" / fname).read_text(encoding="utf-8")
                for m in markers:
                    self.assertIn(m, src, f"{fname} 缺 {m}")
                # 重发按钮文案：荣耀用「重发短信」（既有文案），其余平台「重发验证码」
                btn_text = "重发短信" if "honor" in fname else "重发验证码"
                self.assertIn(btn_text, src, f"{fname} 重发按钮文案缺失")


class TestBackendRoute(unittest.TestCase):
    def test_force_resend_route(self):
        src = (_SRV_DIR / "server.py").read_text(encoding="utf-8")
        self.assertIn("auth/sms/force-resend", src)
        self.assertIn("force_sms_resend", src)


if __name__ == "__main__":
    unittest.main()
