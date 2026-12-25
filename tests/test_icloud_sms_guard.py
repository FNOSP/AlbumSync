#!/usr/bin/env python3
"""iCloud 2FA/2SA 发码统一冷却测试（T64.4，R-008 方案 A）。

验证：
1. push 触发不受冷却约束（豁免），但发送时间被记录
2. 短信退路：冷却中不发（sms_sent 空），错误信息含剩余秒数
3. 2SA 设备码：冷却中不发（sent_devices 空）
4. 发码成功后 guard 记录落盘
"""
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "app" / "server"))

from providers import sms_guard  # noqa: E402
from providers.icloud import ICloudSessionStore  # noqa: E402
from providers.icloud.icloud_client import ICloudClient  # noqa: E402
from tests.test_icloud_session import _FakeService  # noqa: E402
from hwcloudpd.models import TwoFactorRequiredError  # noqa: E402


class ICloudGuardTestBase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="t644-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.auth_file = self.tmp / "icloud_t644_session.json"
        self.cookie_file = self.tmp / "icloud_t644_cookies.lwp"
        self.store = ICloudSessionStore(self.auth_file, self.cookie_file)

    def make_client(self, *, flow, push_result=True):
        services = []

        def service_factory(domain, apple_id, password_provider, **kwargs):
            service = _FakeService(kwargs["session_path"], flow=flow,
                                   push_result=push_result)
            services.append(service)
            return service

        client = ICloudClient(
            apple_id="user@example.com",
            password="pass",
            domain="com",
            session_path=self.auth_file,
            cookiejar_path=self.cookie_file,
            store=self.store,
            service_factory=service_factory,
        )
        return client, services


class Test2faPushExemptButRecorded(ICloudGuardTestBase):
    def test_push_not_blocked_by_cooldown(self):
        """冷却刚记录（sms 通道）也不拦 push；push 成功后记录 channel=push。"""
        # 先制造一条冷却记录（任意通道）
        sms_guard.record_sms_sent("icloud", self.tmp, channel="sms")
        client, services = self.make_client(flow="2fa", push_result=True)
        with self.assertRaises(TwoFactorRequiredError) as ctx:
            client.login(interactive=True)
        self.assertIn("推送", str(ctx.exception))
        svc = services[0]
        self.assertEqual(svc.push_calls, 1, "push 不得被冷却拦截")
        # push 发送已记录
        data = (self.tmp / sms_guard.SMS_GUARD_FILE)
        self.assertTrue(data.exists())
        self.assertIn("push", data.read_text(encoding="utf-8"))


class Test2faSmsFallbackGuarded(ICloudGuardTestBase):
    def test_sms_fallback_blocked_within_cooldown(self):
        """push 失败 + sms 冷却中 → 不发短信，错误含冷却提示。"""
        sms_guard.record_sms_sent("icloud", self.tmp, channel="sms")
        client, services = self.make_client(flow="2fa", push_result=False)
        with self.assertRaises(TwoFactorRequiredError) as ctx:
            client.login(interactive=True)
        self.assertIn("冷却", str(ctx.exception))
        svc = services[0]
        self.assertEqual(svc.sms_sent, [], "冷却期内不得发送 SMS")

    def test_sms_fallback_sent_when_no_cooldown(self):
        """无冷却记录 → 短信退路正常发送并记录。"""
        client, services = self.make_client(flow="2fa", push_result=False)
        with self.assertRaises(TwoFactorRequiredError) as ctx:
            client.login(interactive=True)
        self.assertIn("短信", str(ctx.exception))
        svc = services[0]
        self.assertEqual(len(svc.sms_sent), 1)
        raw = (self.tmp / sms_guard.SMS_GUARD_FILE).read_text(encoding="utf-8")
        self.assertIn("icloud", raw)


class Test2saDeviceCodeGuarded(ICloudGuardTestBase):
    def test_2sa_blocked_within_cooldown(self):
        sms_guard.record_sms_sent("icloud", self.tmp, channel="sms")
        client, services = self.make_client(flow="2sa")
        with self.assertRaises(TwoFactorRequiredError) as ctx:
            client.login(interactive=True)
        self.assertIn("冷却", str(ctx.exception))
        svc = services[0]
        self.assertEqual(svc.sent_devices, [], "冷却期内 2SA 不得发码")

    def test_2sa_sent_and_recorded_when_no_cooldown(self):
        client, services = self.make_client(flow="2sa")
        with self.assertRaises(TwoFactorRequiredError):
            client.login(interactive=True)
        svc = services[0]
        self.assertEqual(len(svc.sent_devices), 1)
        self.assertTrue((self.tmp / sms_guard.SMS_GUARD_FILE).exists())


if __name__ == "__main__":
    unittest.main()
