#!/usr/bin/env python3
"""华为 CAS 发码统一冷却测试（T64.3，R-008 方案 A）。

验证 `_select_2fa_channel_and_send` 的 guard 拦截：
1. 连续两次发码：第二次 getSMSCodeV3 未被调用
2. 冷却过期（>300s）后放行
3. 发码成功后 guard 记录落盘（时间戳+channel）
4. 冷却命中时提示剩余秒数（output_fn 收到）
"""
import shutil
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "app" / "server"))

from hwcloudpd.auth import AuthManager  # noqa: E402
from hwcloudpd.cas_auth import HuaweiCasAuthenticator  # noqa: E402
from providers import sms_guard  # noqa: E402


class _StubChannel(dict):
    """构造 2FA 通道（sms：accountType=2）。"""

    def __init__(self, atype: int = 2, sent: int = 0, name: str = "138****0000"):
        super().__init__({"accountType": atype, "sent": sent, "name": name})


class TestHuaweiSmsGuard(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="t643-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.am = AuthManager(self.tmp)
        self.auth = HuaweiCasAuthenticator(self.am)

    def _send(self, atype: int = 2, outputs: list | None = None):
        out = [] if outputs is None else outputs
        return self.auth._select_2fa_channel_and_send(
            "https://id1.cloud.huawei.com/CAS/IDM_W/ajaxHandler/",
            [_StubChannel(atype=atype)],
            {},
            user_account="13800000000",
            site_id=1,
            req_client_type="1",
            lang="zh-cn",
            login_channel="1000002",
            sms_oper_type="22",
            email_oper_type="22",
            interactive=False,
            prompt_fn=None,
            output_fn=out.append,
        )

    def test_second_send_blocked_within_cooldown(self):
        posts = []
        with patch.object(self.auth, "_cas_post", side_effect=lambda *a, **k: posts.append(a) or {}):
            outputs: list = []
            ch1 = self._send(outputs=outputs)
            # 第一发：真实调用 getSMSCodeV3
            self.assertTrue(any("getSMSCodeV3" in str(p) for p in posts))
            # 第二发：冷却命中 → 不再调用
            posts.clear()
            ch2 = self._send(outputs=[])
            self.assertEqual(posts, [], "冷却期内第二次不得再发 getSMSCodeV3")
            self.assertEqual(ch2["name"], ch1["name"])  # 仍返回所选通道

    def test_cooldown_expired_allows_resend(self):
        # 直接把记录时间点拨回 301 秒前
        sms_guard.record_sms_sent("huawei", self.tmp)
        path = self.tmp / sms_guard.SMS_GUARD_FILE
        import json
        data = json.loads(path.read_text(encoding="utf-8"))
        data["huawei"]["sent_at"] = time.time() - 301
        path.write_text(json.dumps(data), encoding="utf-8")

        posts = []
        with patch.object(self.auth, "_cas_post", side_effect=lambda *a, **k: posts.append(a) or {}):
            self._send()
            self.assertTrue(any("getSMSCodeV3" in str(p) for p in posts))

    def test_cooldown_message_in_output(self):
        sms_guard.record_sms_sent("huawei", self.tmp)  # 现在刚发过 → 冷却中
        outputs: list = []
        with patch.object(self.auth, "_cas_post", side_effect=lambda *a, **k: {}):
            self._send(outputs=outputs)
        self.assertTrue(any("冷却" in str(o) for o in outputs), outputs)

    def test_record_written_after_send(self):
        with patch.object(self.auth, "_cas_post", side_effect=lambda *a, **k: {}):
            self._send()
        data = (self.tmp / sms_guard.SMS_GUARD_FILE).read_text(encoding="utf-8")
        self.assertIn("huawei", data)
        import json as _j
        entry = _j.loads(data)["huawei"]
        self.assertEqual(entry["channel"], "sms")
        self.assertAlmostEqual(entry["sent_at"], time.time(), delta=30)

    def test_email_channel_recorded(self):
        """atype=1（邮箱）→ getEMailAuthCode 路径 + channel=email 记录。"""
        with patch.object(self.auth, "_cas_post", side_effect=lambda *a, **k: {}):
            self._send(atype=1)
        import json as _j
        data = _j.loads((self.tmp / sms_guard.SMS_GUARD_FILE).read_text(encoding="utf-8"))
        self.assertEqual(data["huawei"]["channel"], "email")

    def test_hwmeta_constructor_and_form_injection(self):
        """T66.6：hwmeta 构造注入 + 两处表单透传（老行为=空串）。

        1. 构造函数注入（字段断言）；
        2. 引擎源码级断言：cas_auth.py 中 remoteLogin 与 cloudAuthLogin
           两处表单的 hwmeta 均引用 self.hwmeta（不再写死空串——
           patch 0012 落点验证）。
        """
        from pathlib import Path as _P
        auth = HuaweiCasAuthenticator(self.am, username="13800000000",
                                      password="pw", hwmeta="HW_META_HUAWEI")
        self.assertEqual(auth.hwmeta, "HW_META_HUAWEI")
        auth_default = HuaweiCasAuthenticator(self.am)
        self.assertEqual(auth_default.hwmeta, "")

        src = (_P(__file__).resolve().parents[1]
               / "app" / "server" / "hwcloudpd" / "cas_auth.py"
               ).read_text(encoding="utf-8")
        # 两处表单（login_form + verify_payload）都改为 self.hwmeta
        self.assertEqual(src.count('"hwmeta": self.hwmeta,'), 2,
                         "remoteLogin/cloudAuthLogin 两处表单均须引用注入指纹")
        self.assertNotIn('"hwmeta": "",', src, "不得残留写死的空指纹")


if __name__ == "__main__":
    unittest.main()
