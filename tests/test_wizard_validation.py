#!/usr/bin/env python3
"""T70.2 向导校验 + 重复创建提醒弹窗测试（静态断言）。

运行：PYTHONPATH=app/server python3 -m unittest tests.test_wizard_validation -v
"""
from __future__ import annotations

import unittest
from pathlib import Path

_UI = Path(__file__).resolve().parent.parent / "app" / "ui"
_HTML = (_UI / "index.html").read_text(encoding="utf-8")


class TestWizardValidation(unittest.TestCase):

    def test_busy_guard_against_double_click(self):
        """防连点：wiz.busy 期间直接忽略。"""
        self.assertIn("if (wiz.busy) return;", _HTML)
        self.assertIn("wiz.busy = true;", _HTML)
        self.assertIn("wiz.busy = false;", _HTML)

    def test_name_required_inline_error(self):
        self.assertIn('id="w-name-err"', _HTML)
        self.assertIn('"账号名称必填"', _HTML)
        self.assertIn('nameErr.style.display = "block"', _HTML)

    def test_username_required_for_cred_platforms(self):
        self.assertIn("needCred", _HTML)
        self.assertIn("账号（手机号/用户名）必填", _HTML)

    def test_dup_check_before_create(self):
        self.assertIn("_wizCheckDuplicate", _HTML)
        self.assertIn("await _wizCheckDuplicate(platform, username)", _HTML)
        # 查重失败不阻断
        self.assertIn("catch (e) { return []; }", _HTML)

    def test_dup_confirm_modal_second_layer(self):
        """重复提醒走 overlay2 第二层弹窗（不销毁向导表单）。"""
        self.assertIn("_wizDupConfirm", _HTML)
        self.assertIn('$("modal2-body")', _HTML)
        self.assertIn("检测到重复账号", _HTML)
        self.assertIn("同一时刻只能启用一个", _HTML)
        self.assertIn("仍要创建", _HTML)
        self.assertIn("返回修改", _HTML)

    def test_dup_modal_lists_accounts(self):
        self.assertIn("启用中", _HTML)
        self.assertIn("已停用", _HTML)
        self.assertIn("photos_dir", _HTML)

    def test_create_still_allowed_after_confirm(self):
        # _wizDupConfirm 返回 true 才继续创建；false 直接 return（不创建）
        self.assertIn("if (dup.length && !(await _wizDupConfirm(dup))) return;", _HTML)


if __name__ == "__main__":
    unittest.main()
