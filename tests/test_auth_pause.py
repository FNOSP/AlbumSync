#!/usr/bin/env python3
"""授权失效自动暂停/恢复测试（T52.2a/b/c）。

运行：PYTHONPATH=app/server python3 -m unittest tests.test_auth_pause -v
"""
from __future__ import annotations

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SERVER_DIR = Path(__file__).resolve().parent.parent / "app" / "server"
sys.path.insert(0, str(SERVER_DIR))

import fnos_openapi  # noqa: E402
from scheduler import SchedulerManager  # noqa: E402


class TestAuthPause(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="albumsync-authpause-"))
        self.vol = self.root / "vol1"
        self.vol.mkdir()
        (self.vol / "photos").mkdir()
        (self.vol / "other").mkdir()
        self._roots_patch = patch(
            "app_runtime._allowed_storage_roots",
            return_value=[str(self.vol), str(self.vol / "photos")])
        self._roots_patch.start()
        self.mgr = SchedulerManager(self.root / "pkgvar")

    def tearDown(self):
        self.mgr.stop()
        self._roots_patch.stop()
        shutil.rmtree(self.root, ignore_errors=True)

    def _add_account(self, name: str, pd: str):
        r = self.mgr.create_account({"name": name, "platform": "huawei", "photos_dir": pd})
        self.assertEqual(r["status"], "ok", r)
        return r["account"]["id"]

    def _set_enabled(self, aid, enabled):
        self.mgr.set_account_enabled(aid, enabled)

    def _cfg_account(self, aid):
        return next(a for a in self.mgr._load_cfg()["accounts"] if a["id"] == aid)

    def test_revoked_dir_auto_pauses_keeps_login_state(self):
        # 账号目录在授权根内创建
        aid = self._add_account("A", str(self.vol / "photos" / "sub"))
        self._set_enabled(aid, True)
        # 造一个登录态文件，验证暂停不动它
        auth_file = self.mgr.pkgvar / "accounts" / aid / "auth.json"
        auth_file.parent.mkdir(parents=True, exist_ok=True)
        auth_file.write_text('{"session":"keep-me"}', encoding="utf-8")
        before = auth_file.read_bytes()
        # 授权清单变为不含该根 → 失效
        with patch.object(self.mgr, "_cached_auth_roots",
                          return_value=([str(self.vol / "other")], True)):
            self.mgr.list_accounts()  # 触发 reconcile
        acc = self._cfg_account(aid)
        self.assertFalse(acc["enabled"])
        self.assertTrue(acc.get("auth_paused_by_dir"))
        self.assertEqual(auth_file.read_bytes(), before)  # 登录态字节不变

    def test_restored_dir_auto_resumes_and_clears_marker(self):
        aid = self._add_account("B", str(self.vol / "photos" / "sub2"))
        # 先失效暂停
        with patch.object(self.mgr, "_cached_auth_roots",
                          return_value=([str(self.vol / "other")], True)):
            self.mgr.list_accounts()
        self.assertFalse(self._cfg_account(aid)["enabled"])
        # 授权恢复 → 自动启用 + 清标记
        with patch.object(self.mgr, "_cached_auth_roots",
                          return_value=([str(self.vol / "photos")], True)):
            self.mgr.list_accounts()
        acc = self._cfg_account(aid)
        self.assertTrue(acc["enabled"])
        self.assertFalse(acc.get("auth_paused_by_dir"))

    def test_manual_disabled_not_auto_resumed(self):
        # 用户手动停用（无 auth_paused_by_dir 标记）→ 授权恢复也不该自动启用
        aid = self._add_account("C", str(self.vol / "photos" / "sub3"))
        self._set_enabled(aid, False)  # 用户手动停用
        self.assertFalse(self._cfg_account(aid).get("auth_paused_by_dir"))
        with patch.object(self.mgr, "_cached_auth_roots",
                          return_value=([str(self.vol / "photos")], True)):
            self.mgr.list_accounts()
        self.assertFalse(self._cfg_account(aid)["enabled"])

    def test_api_failure_no_action(self):
        # API 失败（unknown）→ 不动任何账号（避免误停/误启）
        aid = self._add_account("D", str(self.vol / "photos" / "sub4"))
        self._set_enabled(aid, True)
        with patch.object(self.mgr, "_cached_auth_roots", return_value=([], False)):
            items = self.mgr.list_accounts()
        self.assertTrue(self._cfg_account(aid)["enabled"])
        self.assertFalse(self._cfg_account(aid).get("auth_paused_by_dir"))
        hit = [i for i in items if i["id"] == aid]
        self.assertIsNone(hit[0]["photos_dir_valid"])

    def test_paused_account_daemon_stopped_no_sync_logs(self):
        # T52.2c：失效账号被暂停后 daemon 不运行 → 不再刷同步错误日志
        aid = self._add_account("F", str(self.vol / "photos" / "sub6"))
        self._set_enabled(aid, True)
        with patch.object(self.mgr, "_cached_auth_roots",
                          return_value=([str(self.vol / "other")], True)):
            self.mgr.list_accounts()
        rt = self.mgr._runtimes[aid]
        thread = getattr(rt, "_daemon_thread", None)
        self.assertFalse(thread and thread.is_alive(), "暂停后 daemon 线程应停止")
        # 无大量 error：验证 summary 里 last_error 不再增长（daemon 停了）
        item = [i for i in self.mgr.list_accounts() if i["id"] == aid][0]
        self.assertFalse(item["daemon_running"])

    def test_reconcile_idempotent(self):
        # 幂等：重复 reconcile 不重复刷日志/不改标记
        aid = self._add_account("E", str(self.vol / "photos" / "sub5"))
        self._set_enabled(aid, True)
        with patch.object(self.mgr, "_cached_auth_roots",
                          return_value=([str(self.vol / "other")], True)), \
             patch("scheduler.logger.info") as log:
            self.mgr.list_accounts()
            n1 = log.call_count
            self.mgr.list_accounts()
            n2 = log.call_count
        self.assertEqual(n1, n2, "第二次 reconcile 不应再记暂停日志")


if __name__ == "__main__":
    unittest.main()
