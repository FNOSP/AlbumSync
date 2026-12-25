"""T66.5 LoginQueue 统一登录编排测试。

覆盖：
1. 手动优先于自动（优先级排序）
2. 串行执行（handler 无并发重叠）
3. 失败退避：error 后 30 分钟内同账号入队被拒
4. yield（awaiting_input）→ 重入队尾且不阻塞后续
5. 批间隔生效（第二任务前有 sleep——时间断言放宽）
6. 平台无关性（不同 label 的 handler 同队列处理）
7. web_login via_queue 接线（SchedulerManager 薄包装——以 mock 验证）
"""
import sys
import time
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "app" / "server"))

import scheduler as sched  # noqa: E402
from scheduler import (  # noqa: E402
    LOGIN_FAILURE_BACKOFF_SEC,
    LoginQueue,
    get_login_queue,
)


class _Slow:
    """串行检测器：handler 执行区间互斥。"""

    def __init__(self):
        self.active = 0
        self.max_active = 0

    def handler(self, status="ok"):
        def _h():
            self.active += 1
            self.max_active = max(self.max_active, self.active)
            time.sleep(0.15)
            self.active -= 1
            return {"status": status}
        return _h


class TestPriorityAndSerial(unittest.TestCase):
    def test_manual_priority_first(self):
        q = LoginQueue()
        order = []
        q._worker = lambda: None  # 禁自动消费（手工排序断言）
        q.submit("acc-auto", lambda: {"status": "ok"} or order.append("auto"),
                 manual=False, label="auto")
        q.submit("acc-manual", lambda: {"status": "ok"} or order.append("man"),
                 manual=True, label="manual")
        with q._lock:
            names = [t.label for t in q._tasks]
        self.assertEqual(names[0], "manual", "手动任务应排前")

    def test_serial_execution_no_overlap(self):
        q = LoginQueue()
        slow = _Slow()
        for i in range(3):
            q.submit(f"acc-{i}", slow.handler(), manual=True,
                     label=f"t{i}")
        # 等队列消化完
        deadline = time.monotonic() + 10
        while q.status()["pending"] > 0 and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertEqual(slow.max_active, 1, "handler 必须串行（无重叠）")

    def test_batch_interval_applied(self):
        """批间隔：>1 任务连续执行时第二任务前有间隔（缩短常量测）。"""
        with patch.object(sched, "LOGIN_BATCH_INTERVAL_MIN", 0.3), \
                patch.object(sched, "LOGIN_BATCH_INTERVAL_MAX", 0.35):
            q = LoginQueue()
            starts = []
            lock = __import__("threading").Lock()

            def mk(i):
                def _h():
                    with lock:
                        starts.append((i, time.monotonic()))
                    return {"status": "ok"}
                return _h
            q.submit("a", mk(0), manual=False, label="t0")
            q.submit("b", mk(1), manual=False, label="t1")
            # 等 handler 全部执行（不是等 pending——sleep 中的任务不在队列）
            deadline = time.monotonic() + 10
            while len(starts) < 2 and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertEqual(len(starts), 2, "两个任务都应执行")
            gap = starts[1][1] - starts[0][1]
            self.assertGreaterEqual(gap, 0.25, "批间隔应生效（≥0.25s）")


class TestBackoffAndYield(unittest.TestCase):
    def test_failure_backoff_blocks_resubmit(self):
        q = LoginQueue()
        q.submit("acc-x", lambda: {"status": "error"}, manual=True,
                 label="fail")
        deadline = time.monotonic() + 8
        while q.status()["pending"] > 0 and time.monotonic() < deadline:
            time.sleep(0.05)
        res = q.submit("acc-x", lambda: {"status": "ok"}, manual=True,
                       label="retry")
        self.assertFalse(res["queued"], "退避期内应拒绝入队")
        self.assertGreater(res["backoff_remaining_sec"],
                           LOGIN_FAILURE_BACKOFF_SEC - 120)
        # 其他账号不受影响
        res2 = q.submit("acc-y", lambda: {"status": "ok"}, manual=True,
                        label="other")
        self.assertTrue(res2["queued"])
        deadline = time.monotonic() + 8
        while q.status()["pending"] > 0 and time.monotonic() < deadline:
            time.sleep(0.05)

    def test_awaiting_input_yields_queue(self):
        """yield：等用户输码任务让位，后续任务先执行。"""
        q = LoginQueue()
        ran = []
        done_b = __import__("threading").Event()
        q.submit("a", lambda: (ran.append("a-await"),
                               {"status": "awaiting_input"})["res"],
                 manual=True, label="a")
        q.submit("b", lambda: (ran.append("b-ok"), done_b.set(),
                               {"status": "ok"})["res"],
                 manual=True, label="b")
        ok = done_b.wait(timeout=8)
        self.assertTrue(ok, "后续任务不应被等码任务阻塞")
        self.assertIn("b-ok", ran)

    def test_status_shape(self):
        st = get_login_queue().status()
        self.assertIn("pending", st)
        self.assertIn("running", st)
        self.assertIn("backoff", st)


class TestWebLoginWiring(unittest.TestCase):
    def test_via_queue_false_direct_call(self):
        mg = MagicMock()
        mg.web_login.return_value = {"status": "ok"}
        sched.SchedulerManager.web_login(mg, "acc-1")
        mg._require_runtime.assert_called_once()
        mg._inject_fingerprint_getter.assert_called_once()
        mg._require_runtime.return_value.web_login.assert_called_once()

    def test_via_queue_true_submits(self):
        mg = MagicMock()
        mg._require_runtime.return_value.web_login.return_value = {"status": "ok"}
        with patch.object(sched, "get_login_queue") as gq:
            gq.return_value.submit.return_value = {"queued": True}
            res = sched.SchedulerManager.web_login(mg, "acc-1", via_queue=True)
        self.assertEqual(res["status"], "queued")
        gq.return_value.submit.assert_called_once()

    def test_backoff_refusal_message(self):
        mg = MagicMock()
        with patch.object(sched, "get_login_queue") as gq:
            gq.return_value.submit.return_value = {
                "queued": False, "backoff_remaining_sec": 1790}
            res = sched.SchedulerManager.web_login(mg, "acc-1", via_queue=True)
        self.assertEqual(res["status"], "error")
        self.assertIn("退避", res["message"])


if __name__ == "__main__":
    unittest.main()
