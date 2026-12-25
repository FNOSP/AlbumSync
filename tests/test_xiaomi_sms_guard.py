#!/usr/bin/env python3
"""小米密码登录发码统一冷却测试（T64.4b，R-008 方案 A）。

验证：
1. guard_dir=None（默认）：不拦（向后兼容既有单测）
2. 2fa_wait 阶段冷却中重发 → status=cooldown 且不再调 send{key}Ticket
3. 发码成功 → guard 记录落盘（channel=phone→sms）
4. email 通道（flag=8）→ channel=email
"""
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "app" / "server"))

from providers import sms_guard  # noqa: E402
from providers.xiaomi.password_login import PasswordLoginSession  # noqa: E402
from tests.test_xiaomi_password_login import _patch_http  # noqa: E402

PASSWORD_REAL = "s3cret!"  # 与既有测试一致（仅用于 mock 流程）


def _sign_body() -> bytes:
    from tests.test_xiaomi_password_login import _jp
    return _jp({"code": 70016, "_sign": "S1", "qs": "Q", "callback": "CB",
                "sid": "i.mi.com", "location": "", "desc": "未登录"})


def _2fa_responses(flag: int = 4, masked_key: str = "Phone",
                   masked: str = "138****1234"):
    from tests.test_xiaomi_password_login import _jp
    return [
        (200, _sign_body(), {}),
        (200, _jp({"code": 70016,
                   "notificationUrl": "https://account.xiaomi.com/fe/service"
                                      "/identity/authStart?context=ABC",
                   "securityStatus": 16}), {}),
        (200, _jp({"code": 2, "flag": flag}),
         {"Set-Cookie": "identity_session=IS1; Path=/"}),
        (200, _jp({"code": 0, f"masked{masked_key}": masked}), {}),
        (200, _jp({"code": 0, "desc": "发送成功"}), {}),
    ]


class XiaomiGuardTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="t644b-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def test_guard_dir_none_backward_compatible(self):
        """guard_dir=None：不构造 guard 文件、不拦截（既有单测形态）。"""
        p, _ = _patch_http(_2fa_responses())
        s = PasswordLoginSession("u", PASSWORD_REAL)
        with p:
            res = s.start()
        self.assertEqual(res["status"], "2fa")
        self.assertFalse((self.tmp / sms_guard.SMS_GUARD_FILE).exists())

    def test_cooldown_blocks_second_ticket_send(self):
        """2fa_wait 后再次进入发码（重走 identity）→ 冷却拦截。"""
        # 第一轮：发码成功 + 记录
        p, calls = _patch_http(_2fa_responses())
        s = PasswordLoginSession("u", PASSWORD_REAL, guard_dir=self.tmp)
        with p:
            res = s.start()
        self.assertEqual(res["status"], "2fa")
        self.assertTrue((self.tmp / sms_guard.SMS_GUARD_FILE).exists())

        # 第二轮：同目录新会话（模拟重走登录到发码）→ 拦截
        sends_before = sum(1 for c in calls if "sendPhoneTicket" in c["url"])
        p2, calls2 = _patch_http(_2fa_responses())
        s2 = PasswordLoginSession("u", PASSWORD_REAL, guard_dir=self.tmp)
        with p2:
            res2 = s2.start()
        self.assertEqual(res2["status"], "cooldown", res2)
        self.assertGreater(res2["cooldown_remaining_sec"], 0)
        sends_after = sum(1 for c in calls2 if "sendPhoneTicket" in c["url"])
        self.assertEqual(sends_after, 0, "冷却期内不得调 sendPhoneTicket")

    def test_record_channel_sms_for_phone(self):
        p, _ = _patch_http(_2fa_responses(flag=4, masked_key="Phone"))
        s = PasswordLoginSession("u", PASSWORD_REAL, guard_dir=self.tmp)
        with p:
            s.start()
        import json
        data = json.loads((self.tmp / sms_guard.SMS_GUARD_FILE).read_text(encoding="utf-8"))
        self.assertEqual(data["xiaomi"]["channel"], "sms")

    def test_record_channel_email_for_email_flag(self):
        p, _ = _patch_http(_2fa_responses(flag=8, masked_key="Email",
                                          masked="a***@x.com"))
        s = PasswordLoginSession("u", PASSWORD_REAL, guard_dir=self.tmp)
        with p:
            res = s.start()
        self.assertEqual(res["status"], "2fa")
        self.assertEqual(res["channel"], "email")
        import json
        data = json.loads((self.tmp / sms_guard.SMS_GUARD_FILE).read_text(encoding="utf-8"))
        self.assertEqual(data["xiaomi"]["channel"], "email")


if __name__ == "__main__":
    unittest.main()
