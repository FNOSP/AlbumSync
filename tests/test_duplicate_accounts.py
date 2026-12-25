#!/usr/bin/env python3
"""T70.1 重复账号判定 + 启用互斥 + 删除护栏测试。

运行：PYTHONPATH=app/server python3 -m unittest tests.test_duplicate_accounts -v
"""
from __future__ import annotations

import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SERVER_DIR = Path(__file__).resolve().parent.parent / "app" / "server"
sys.path.insert(0, str(SERVER_DIR))

from scheduler import SchedulerManager  # noqa: E402


class TestDuplicateAccounts(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="albumsync-t70-"))
        self.vol = self.root / "vol1"
        self.vol.mkdir()
        (self.vol / "photos").mkdir()
        self._roots_patch = patch(
            "app_runtime._allowed_storage_roots",
            return_value=[str(self.vol), str(self.vol / "photos")])
        self._roots_patch.start()
        self.mgr = SchedulerManager(self.root / "pkgvar")

    def tearDown(self):
        self.mgr.stop()
        self._roots_patch.stop()
        shutil.rmtree(self.root, ignore_errors=True)

    def _add(self, name: str, username: str = "13400000000",
             platform: str = "honor") -> str:
        r = self.mgr.create_account({
            "name": name, "platform": platform,
            "username": username, "photos_dir": str(self.vol / "photos" / name)})
        self.assertEqual(r["status"], "ok", r)
        return r["account"]["id"]

    def _cfg(self, aid: str) -> dict:
        return next(a for a in self.mgr._load_cfg()["accounts"] if a["id"] == aid)

    # ---------- 分组判定 ----------

    def test_same_key_grouped(self):
        a1 = self._add("A1")
        a2 = self._add("A2")
        a3 = self._add("A3")
        group = self.mgr.duplicate_group(a1)
        self.assertEqual({g["id"] for g in group}, {a1, a2, a3})
        for g in group:
            self.assertIn("name", g)
            self.assertIn("enabled", g)
            self.assertIn("photos_dir", g)
            self.assertIn("last_sync_at", g)

    def test_cross_platform_not_duplicate(self):
        h1 = self._add("荣耀号", platform="honor")
        w1 = self._add("华为号", username="13400000000", platform="huawei")
        self.assertEqual(len(self.mgr.duplicate_group(h1)), 1)
        self.assertEqual(len(self.mgr.duplicate_group(w1)), 1)

    def test_empty_username_not_judged(self):
        c1 = self._add("cURL1", username="")
        c2 = self._add("cURL2", username="")
        self.assertEqual(len(self.mgr.duplicate_group(c1)), 1)
        self.assertEqual(len(self.mgr.duplicate_group(c2)), 1)

    def test_list_accounts_carries_duplicate_count(self):
        self._add("A1")
        self._add("A2")
        solo = self._add("单例", username="13900000000")
        counts = {i["id"]: i.get("duplicate_count") for i in self.mgr.list_accounts()}
        a_ids = [aid for aid, c in counts.items() if c == 2]
        self.assertEqual(len(a_ids), 2, "同键两账号都应带 count=2")
        self.assertNotIn(solo, a_ids)
        self.assertIsNone(counts[solo], "单例账号不带 duplicate_count 字段")

    # ---------- 启用互斥 ----------

    def test_enable_b_disables_enabled_a(self):
        a1 = self._add("A1")
        a2 = self._add("A2")
        r1 = self.mgr.set_account_enabled(a1, True)
        self.assertEqual(r1["status"], "ok")
        self.assertEqual(r1["auto_disabled"], [])
        r2 = self.mgr.set_account_enabled(a2, True)
        self.assertEqual(r2["status"], "ok")
        self.assertEqual(r2["auto_disabled"], [a1], "启用 A2 应自动停用 A1")
        self.assertTrue(self._cfg(a2)["enabled"])
        self.assertFalse(self._cfg(a1)["enabled"])
        self.assertIn("A1", r2["message"])

    def test_three_members_only_enabled_one_stopped(self):
        a1 = self._add("A1")
        a2 = self._add("A2")
        a3 = self._add("A3")
        self.mgr.set_account_enabled(a1, True)  # 唯一启用
        # a2 保持停用，a3 停用
        r = self.mgr.set_account_enabled(a3, True)
        self.assertEqual(r["auto_disabled"], [a1], "只停已启用的 A1，不动停用的 A2")
        self.assertFalse(self._cfg(a1)["enabled"])
        self.assertFalse(self._cfg(a2)["enabled"])
        self.assertTrue(self._cfg(a3)["enabled"])

    def test_enable_unrelated_account_no_side_effect(self):
        a1 = self._add("A1")
        b1 = self._add("B1", username="13700000000")
        self.mgr.set_account_enabled(a1, True)
        r = self.mgr.set_account_enabled(b1, True)
        self.assertEqual(r["auto_disabled"], [])
        self.assertTrue(self._cfg(a1)["enabled"], "不同键不受影响")
        self.assertTrue(self._cfg(b1)["enabled"])

    def test_disable_keeps_others(self):
        a1 = self._add("A1")
        a2 = self._add("A2")
        self.mgr.set_account_enabled(a1, True)
        self.mgr.set_account_enabled(a2, True)  # 互斥后 A1 停
        r = self.mgr.set_account_enabled(a2, False)
        self.assertEqual(r["status"], "ok")
        self.assertFalse(self._cfg(a2)["enabled"])
        self.assertFalse(self._cfg(a1)["enabled"], "停用操作不影响兄弟状态")

    # ---------- 删除护栏 ----------

    def test_delete_enabled_returns_busy_and_account_remains(self):
        a1 = self._add("A1")
        self.mgr.set_account_enabled(a1, True)
        r = self.mgr.delete_account(a1)
        self.assertEqual(r["status"], "busy")
        self.assertIn("停用", r["message"])
        self.assertTrue(any(a["id"] == a1 for a in self.mgr._load_cfg()["accounts"]),
                        "启用项被拒删后账号仍在")

    def test_delete_disabled_succeeds(self):
        a1 = self._add("A1")
        r = self.mgr.delete_account(a1)
        self.assertEqual(r["status"], "ok")
        self.assertFalse(any(a["id"] == a1 for a in self.mgr._load_cfg()["accounts"]))
        self.assertFalse((self.mgr.pkgvar / "accounts" / a1).exists())

    def test_delete_after_disable_succeeds(self):
        a1 = self._add("A1")
        self.mgr.set_account_enabled(a1, True)
        busy = self.mgr.delete_account(a1)
        self.assertEqual(busy["status"], "busy")
        self.mgr.set_account_enabled(a1, False)
        r = self.mgr.delete_account(a1)
        self.assertEqual(r["status"], "ok", "先停用后删除应成功")

    # ---------- 并发（锁串行化语义） ----------

    def test_sequential_enable_last_wins(self):
        a1 = self._add("A1")
        a2 = self._add("A2")
        # 模拟并发：两个 enable 请求先后到达（锁内串行）
        self.mgr.set_account_enabled(a1, True)
        self.mgr.set_account_enabled(a2, True)
        enabled = [a["id"] for a in self.mgr._load_cfg()["accounts"] if a.get("enabled")]
        self.assertEqual(enabled, [a2], "最后启用者胜出，组内恒 enabled<=1")


if __name__ == "__main__":
    unittest.main()
