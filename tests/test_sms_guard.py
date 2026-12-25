"""T64.1 统一短信冷却管理器测试（R-008 方案 A）。

边界用例：
1. 299s 拦 / 301s 放（ceil 边界对齐荣耀 T63.3）
2. 重启后冷却仍有效（guard 记录落盘，重新加载即生效）
3. force=True 放行
4. 无记录放行
5. push 通道豁免冷却，但 sms 仍拦
6. 多平台键隔离（同账号目录 honor/huawei 互不干扰）
7. 落盘文件零敏感值（仅 platform/sent_at/channel）
"""

from __future__ import annotations

import json
import time
import unittest
from pathlib import Path
from tempfile import mkdtemp

from providers import sms_guard as sg


class TestSmsGuardBasics(unittest.TestCase):
    def setUp(self):
        self.dir = Path(mkdtemp(prefix="t641-"))

    def test_no_record_allows(self):
        res = sg.check_sms_guard("honor", self.dir)
        self.assertTrue(res["allowed"])
        self.assertEqual(res["cooldown_remaining_sec"], 0)

    def test_force_allows_even_in_cooldown(self):
        sg.record_sms_sent("honor", self.dir, channel="sms")
        res = sg.check_sms_guard("honor", self.dir, force=True)
        self.assertTrue(res["allowed"])

    def test_push_channel_exempt(self):
        sg.record_sms_sent("icloud", self.dir, channel="push")
        res = sg.check_sms_guard("icloud", self.dir, channel="push")
        self.assertTrue(res["allowed"])
        # 同平台换成 sms 通道（推送退路短信）→ 仍拦
        res2 = sg.check_sms_guard("icloud", self.dir, channel="sms")
        self.assertFalse(res2["allowed"])

    def test_platform_key_isolation(self):
        sg.record_sms_sent("honor", self.dir)
        res = sg.check_sms_guard("huawei", self.dir)
        self.assertTrue(res["allowed"])
        res2 = sg.check_sms_guard("honor", self.dir)
        self.assertFalse(res2["allowed"])


class TestSmsGuardBoundaries(unittest.TestCase):
    def setUp(self):
        self.dir = Path(mkdtemp(prefix="t641b-"))

    def _record_at(self, platform: str, sent_at: float) -> None:
        # 直接操纵记录时间点（绕过 record_sms_sent 的 time.time()）
        path = self.dir / sg.SMS_GUARD_FILE
        path.parent.mkdir(parents=True, exist_ok=True)
        data: dict = {}
        if path.exists():
            data = json.loads(path.read_text(encoding="utf-8"))
        data[platform] = {"sent_at": sent_at, "channel": "sms"}
        path.write_text(json.dumps(data), encoding="utf-8")

    def test_299s_blocked(self):
        self._record_at("huawei", time.time() - 299)
        res = sg.check_sms_guard("huawei", self.dir)
        self.assertFalse(res["allowed"])
        self.assertGreater(res["cooldown_remaining_sec"], 0)
        self.assertLessEqual(res["cooldown_remaining_sec"], 1)

    def test_301s_allowed(self):
        self._record_at("huawei", time.time() - 301)
        res = sg.check_sms_guard("huawei", self.dir)
        self.assertTrue(res["allowed"])
        self.assertEqual(res["cooldown_remaining_sec"], 0)

    def test_cooldown_survives_reload(self):
        """「重启」语义：guard 无内存态，重新调用=重新读盘。"""
        sg.record_sms_sent("honor", self.dir)
        # 重新从盘上加载（模拟进程重启后另一实例调用）
        path = self.dir / sg.SMS_GUARD_FILE
        self.assertTrue(path.exists())
        res = sg.check_sms_guard("honor", self.dir)
        self.assertFalse(res["allowed"])

    def test_corrupted_file_treated_as_no_record(self):
        (self.dir / sg.SMS_GUARD_FILE).write_text("not-json{", encoding="utf-8")
        res = sg.check_sms_guard("honor", self.dir)
        self.assertTrue(res["allowed"])

    def test_non_dict_file_treated_as_no_record(self):
        (self.dir / sg.SMS_GUARD_FILE).write_text("[1,2,3]", encoding="utf-8")
        res = sg.check_sms_guard("honor", self.dir)
        self.assertTrue(res["allowed"])


class TestSmsGuardPersistence(unittest.TestCase):
    def setUp(self):
        self.dir = Path(mkdtemp(prefix="t641p-"))

    def test_record_writes_timestamp_and_channel_only(self):
        ts = sg.record_sms_sent("xiaomi", self.dir, channel="email")
        data = json.loads((self.dir / sg.SMS_GUARD_FILE).read_text(encoding="utf-8"))
        self.assertEqual(set(data.keys()), {"xiaomi"})
        entry = data["xiaomi"]
        self.assertEqual(set(entry.keys()), {"sent_at", "channel"})
        self.assertAlmostEqual(entry["sent_at"], ts, places=3)
        self.assertEqual(entry["channel"], "email")

    def test_no_sensitive_values_in_file(self):
        """文件绝不含验证码/手机号明文（仅 platform/sent_at/channel）。"""
        sg.record_sms_sent("honor", self.dir, channel="sms")
        sg.record_sms_sent("huawei", self.dir, channel="email")
        raw = (self.dir / sg.SMS_GUARD_FILE).read_text(encoding="utf-8")
        for secret in ("551557", "13458694456", "password", "cookie", "csrf"):
            self.assertNotIn(secret, raw)

    def test_cooldown_remaining_readonly(self):
        sg.record_sms_sent("honor", self.dir)
        before = (self.dir / sg.SMS_GUARD_FILE).read_text(encoding="utf-8")
        remaining = sg.cooldown_remaining("honor", self.dir)
        self.assertGreater(remaining, 0)
        after = (self.dir / sg.SMS_GUARD_FILE).read_text(encoding="utf-8")
        self.assertEqual(before, after)  # 只读查询不改变记录

    def test_record_overwrite_keeps_other_platforms(self):
        sg.record_sms_sent("honor", self.dir)
        sg.record_sms_sent("huawei", self.dir)
        sg.record_sms_sent("honor", self.dir)  # honor 二次发送覆盖自己的时间
        data = json.loads((self.dir / sg.SMS_GUARD_FILE).read_text(encoding="utf-8"))
        self.assertEqual(set(data.keys()), {"honor", "huawei"})


if __name__ == "__main__":
    unittest.main()
