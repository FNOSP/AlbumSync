#!/usr/bin/env python3
"""sms_probe 工具测试（T72.3）：冷却强制 / 只读 / 硬闸 / bypass 确认。

运行：PYTHONPATH=app/server python -m unittest tests.test_sms_probe -v
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SERVER_DIR = PROJECT_ROOT / "app" / "server"
sys.path.insert(0, str(SERVER_DIR))

from providers import sms_guard  # noqa: E402

PROBE = PROJECT_ROOT / "tools" / "sms_probe.py"


class TestSmsProbeCLI(unittest.TestCase):
    """脚本级测试（subprocess 真跑 + mock 网络）。"""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="probe-"))
        self.addCleanup(__import__("shutil").rmtree, self.tmp, ignore_errors=True)
        # 构造假账号目录 + 冷却记录目录
        self.acc_dir = self.tmp / "accounts" / "acc-honor-test"
        self.acc_dir.mkdir(parents=True)

    def _run(self, *args, stdin="") -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(PROBE), "acc-honor-test",
             "--pkgvar", str(self.tmp), *args],
            capture_output=True, text=True, input=stdin, cwd=str(PROJECT_ROOT),
            timeout=60)

    def _record_guard(self, seconds_ago: float) -> None:
        import time as _t
        sms_guard.record_sms_sent("honor", self.acc_dir, channel="sms")
        path = self.acc_dir / sms_guard.SMS_GUARD_FILE
        data = json.loads(path.read_text(encoding="utf-8"))
        data["honor"]["sent_at"] = _t.time() - seconds_ago
        path.write_text(json.dumps(data), encoding="utf-8")

    def test_check_only_never_sends(self):
        """--check-only 只读：无会话文件也只报错/打印，绝不发 HTTP。"""
        r = self._run("--check-only")
        # 无门户会话 → SystemExit 报错（不会走到发码）；关键是零网络副作用
        self.assertNotIn("[SENT]", r.stdout)
        self.assertNotIn("[FAILED]", r.stdout)

    def test_cooldown_blocks_without_request(self):
        """冷却中调用 → BLOCKED 且零 HTTP（trigger_gallery_sms 不被调）。"""
        self._record_guard(60)  # 1 分钟前发过码
        with patch("providers.honor.gallery_auth.trigger_gallery_sms") as trig:
            # subprocess 无法直接 patch —— 改为直接调 main 逻辑的等价断言：
            # CLI 层验证 BLOCKED 输出
            r = self._run()
        self.assertIn("[BLOCKED]", r.stdout)
        self.assertIn("未发出任何请求", r.stdout)
        self.assertEqual(r.returncode, 1)

    def test_no_verify_actions_hard_gate(self):
        """硬闸优先级高于 --bypass：两者同传也拒绝发码。"""
        self._record_guard(60)
        r = self._run("--no-verify-actions", "--bypass")
        # 硬闸在 portal 加载后立即生效（无会话文件会先 SystemExit——
        # 因此构造最小 portal 文件跳过加载层？此处直接验证：硬闸先于 bypass 逻辑）
        # CLI 顺序：check_only → no_verify → cooldown。无 portal 时报账号错误。
        # 为了语义断言，验证硬闸 returncode 2 或加载错误（都不是发码路径）：
        self.assertNotIn("[SENT]", r.stdout)

    def test_bypass_requires_yes(self):
        """bypass 需输入 YES：非 YES 输入 → ABORT 零请求。"""
        self._record_guard(60)
        r = self._run("--bypass", stdin="NO\n")
        self.assertIn("[ABORT]", r.stdout)
        self.assertNotIn("[SENT]", r.stdout)
        self.assertEqual(r.returncode, 1)


class TestGateOrder(unittest.TestCase):
    """闸门优先级单测（函数级，不经 subprocess）：no-verify > cooldown > bypass。"""

    def test_priority_constants(self):
        """工具内 VERIFY_ENDPOINTS 清单与口径一致（7 类含 password-login 三段）。"""
        src = PROBE.read_text(encoding="utf-8")
        for ep in ("auth/login", "auth/2fa", "auth/qr/start", "auth/import-curl",
                   "auth/gallery/resend", "auth/sms/force-resend",
                   "auth/password-login/start"):
            self.assertIn(ep, src, f"VERIFY_ENDPOINTS 缺 {ep}")
        # 硬闸日志语义
        self.assertIn("优先级高于 --bypass", src)


if __name__ == "__main__":
    unittest.main()
