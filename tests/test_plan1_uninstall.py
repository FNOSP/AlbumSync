#!/usr/bin/env python3
"""方案1测试：删 wizard/uninstall 恢复 CLI 部署 + 应用内卸载提示 + deploy.py 失败中止。

运行：PYTHONPATH=app/server python3 -m unittest tests.test_plan1_uninstall -v
背景（2026-12-13 实测）：wizard/uninstall 会阻断 CLI 卸载（fnOS 强制 Web UI），
与 deploy.py 的 CLI 自动部署互斥；用户拍板方案 1——删向导、提示挪应用内。
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
INDEX = ROOT / "app" / "ui" / "index.html"
DEPLOY = ROOT / "tools" / "deploy.py"


class TestWizardRemoved(unittest.TestCase):
    def test_wizard_uninstall_deleted(self):
        # wizard/uninstall 必须删除（保留即阻断 CLI 部署）
        self.assertFalse((ROOT / "wizard" / "uninstall").exists(),
                          "wizard/uninstall 仍存在，会阻断 CLI 卸载")

    def test_wizard_dir_still_valid_for_packaging(self):
        # wizard 目录本身保留（打包结构要求，空目录 + .gitkeep）
        self.assertTrue((ROOT / "wizard").is_dir())

    def test_wizard_test_file_removed(self):
        self.assertFalse((ROOT / "tests" / "test_uninstall_wizard.py").exists())


class TestInAppHint(unittest.TestCase):
    def setUp(self):
        self.src = INDEX.read_text(encoding="utf-8")

    def test_overview_has_uninstall_hint(self):
        # 状态总览页常驻"卸载须知"提示
        self.assertIn("卸载须知", self.src)
        self.assertIn("重置应用身份", self.src)

    def test_hint_explains_reauth_path(self):
        # 提示含重新授权路径与数据保留安抚
        self.assertIn("访问权限", self.src)
        self.assertIn("重新授权", self.src)
        self.assertIn("登录态与照片均保留", self.src)


class TestDeployFailFast(unittest.TestCase):
    def setUp(self):
        self.src = DEPLOY.read_text(encoding="utf-8")

    def test_uninstall_failure_aborts(self):
        # uninstall 失败必须中止部署（不再 check=False 吞掉静默继续）
        self.assertIn("uninstall success", self.src)
        self.assertRegex(self.src, r"if \"uninstall success\" not in")

    def test_10030_guidance_present(self):
        # 识别 10030/Web UI 场景并给出 wizard/uninstall 指引
        self.assertIn("10030", self.src)
        self.assertIn("wizard/uninstall", self.src)


if __name__ == "__main__":
    unittest.main()
