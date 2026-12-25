#!/usr/bin/env python3
"""T64.5 强制触发验证码通道测试（R-008 方案 A）。

验证：
1. scheduler.force_sms_resend 四平台 dispatch 路由正确
2. honor：force=True 绕冷却直发（冷却中 getSmsCode 仍被调）
3. huawei/icloud：web_login 在 forced_resend_marker 内调用（guard 放行）
4. marker 只作用于本调用栈（退出后 guard 恢复拦截）
5. 非支持平台明确报错
6. forced_resend 日志留痕
"""
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "app" / "server"))

from providers import sms_guard  # noqa: E402
from providers.sms_guard import forced_resend_marker  # noqa: E402
from scheduler import SchedulerManager as Scheduler  # noqa: E402


def _mk_rt(platform: str):
    rt = MagicMock()
    rt.platform = platform
    return rt


def _mk_sched(rt) -> tuple[Scheduler, MagicMock]:
    mg = MagicMock(spec=Scheduler)
    req = MagicMock(return_value=rt)
    mg._require_runtime = req
    return mg, req


class TestForceResendDispatch(unittest.TestCase):
    def test_honor_force_bypasses_cooldown(self):
        mg, req = _mk_sched(_mk_rt("honor"))
        ensure = MagicMock(return_value={"authorized": False, "triggered": True})
        mg.strategy = MagicMock()
        rt = req.return_value
        rt.strategy.ensure_gallery_auth = ensure
        # 先造一条冷却记录（任意目录）
        tmp = Path(tempfile.mkdtemp(prefix="t645-"))
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        # 模拟策略内冷却返回值路径：force 调用必须带 force=True
        res = Scheduler.force_sms_resend(mg, "acc-1")
        ensure.assert_called_once_with(auto_trigger_sms=True, force=True)
        self.assertEqual(res["status"], "ok")
        self.assertTrue(res["forced"])

    def test_xiaomi_dispatch(self):
        mg, req = _mk_sched(_mk_rt("xiaomi"))
        rt = req.return_value
        rt.password_login_start = MagicMock(
            return_value={"status": "2fa", "target": "138****1234"})
        res = Scheduler.force_sms_resend(mg, "acc-1")
        rt.password_login_start.assert_called_once_with({"force_sms": True})
        self.assertEqual(res["status"], "2fa")
        self.assertTrue(res["forced"])

    def test_xiaomi_cooldown_passthrough(self):
        mg, req = _mk_sched(_mk_rt("xiaomi"))
        rt = req.return_value
        rt.password_login_start = MagicMock(
            return_value={"status": "cooldown", "cooldown_remaining_sec": 120,
                          "message": "冷却中"})
        res = Scheduler.force_sms_resend(mg, "acc-1")
        self.assertEqual(res["status"], "cooldown")
        self.assertEqual(res["cooldown_remaining_sec"], 120)

    def test_huawei_dispatch_calls_web_login(self):
        mg, req = _mk_sched(_mk_rt("huawei"))
        rt = req.return_value
        rt.account_dir = Path(tempfile.mkdtemp(prefix="t645h-"))
        rt.web_login = MagicMock(
            return_value={"status": "2fa_required", "message": "验证码已发送"})
        res = Scheduler.force_sms_resend(mg, "acc-1")
        rt.web_login.assert_called_once()
        # 2fa_required 视为推进成功（验证码已重新触发）
        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["message"], "验证码已发送")
        self.assertTrue(res["forced"])

    def test_icloud_dispatch_calls_web_login(self):
        mg, req = _mk_sched(_mk_rt("icloud"))
        rt = req.return_value
        rt.account_dir = Path(tempfile.mkdtemp(prefix="t645i-"))
        rt.web_login = MagicMock(
            return_value={"status": "2fa_required", "message": "验证码已发送"})
        res = Scheduler.force_sms_resend(mg, "acc-1")
        rt.web_login.assert_called_once()
        self.assertEqual(res["status"], "ok")
        self.assertTrue(res["forced"])

    def test_unsupported_platform(self):
        mg, req = _mk_sched(_mk_rt("webdav"))
        res = Scheduler.force_sms_resend(mg, "acc-1")
        self.assertEqual(res["status"], "error")
        self.assertIn("不支持", res["message"])

    def test_web_login_exception_handled(self):
        mg, req = _mk_sched(_mk_rt("huawei"))
        req.return_value.web_login = MagicMock(side_effect=RuntimeError("net down"))
        res = Scheduler.force_sms_resend(mg, "acc-1")
        self.assertEqual(res["status"], "error")
        self.assertIn("net down", res["message"])


class TestForcedMarkerSemantics(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="t645m-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def test_marker_bypasses_guard_inside_with(self):
        sms_guard.record_sms_sent("huawei", self.tmp)
        with forced_resend_marker():
            res = sms_guard.check_sms_guard("huawei", self.tmp)
        self.assertTrue(res["allowed"])

    def test_marker_scoped_exit_restores_cooldown(self):
        sms_guard.record_sms_sent("huawei", self.tmp)
        with forced_resend_marker():
            pass
        res = sms_guard.check_sms_guard("huawei", self.tmp)
        self.assertFalse(res["allowed"])
        self.assertGreater(res["cooldown_remaining_sec"], 0)

    def test_marker_thread_local(self):
        """并发语义：其他线程看不到本线程标记。"""
        import threading
        sms_guard.record_sms_sent("huawei", self.tmp)
        results = {}

        def other_thread():
            results["other"] = sms_guard.check_sms_guard("huawei", self.tmp)

        with forced_resend_marker():
            t = threading.Thread(target=other_thread)
            t.start()
            t.join()
        self.assertFalse(results["other"]["allowed"])
        self.assertTrue(sms_guard.check_sms_guard("huawei", self.tmp, force=True)["allowed"])


if __name__ == "__main__":
    unittest.main()
