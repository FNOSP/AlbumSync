#!/usr/bin/env python3
"""目录选择交互结构测试：T52.5-7 应用内纯选择、无删除、取消授权引导。

运行：PYTHONPATH=app/server python3 -m unittest tests.test_ui_dir_remove -v
前端无 JS 单测框架，用源码结构断言 + 内联脚本 node --check（部署时）保障。
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

INDEX = Path(__file__).resolve().parent.parent / "app" / "ui" / "index.html"


class TestNoDeleteEntrance(unittest.TestCase):
    """T52.5：应用内不提供删除入口。"""

    def setUp(self):
        self.src = INDEX.read_text(encoding="utf-8")

    def test_no_remove_button_in_picker(self):
        # 弹窗不再渲染移除按钮
        self.assertNotIn('data-act="remove"', self.src)
        self.assertNotIn("const removeBtn = d.custom", self.src)

    def test_no_remove_custom_dir_function(self):
        # 删除函数已清理（无前端 filter+PUT 整体覆盖）
        self.assertNotIn("async function removeCustomDir", self.src)
        self.assertNotIn("filter(x => x !== d)", self.src)

    def test_no_btn_mini_style(self):
        self.assertNotIn(".btn-mini", self.src)

    def test_picker_delegate_only_selects(self):
        # 事件委托只剩选中逻辑，无 remove 分支
        self.assertIn("pickPhotosDir(row.dataset.path", self.src)
        self.assertNotIn("removeCustomDir(removeBtn.dataset.path)", self.src)


class TestCancelAuthGuidance(unittest.TestCase):
    """T52.6：取消授权引导去应用中心。"""

    def setUp(self):
        self.src = INDEX.read_text(encoding="utf-8")

    def test_picker_hint_has_cancel_guidance(self):
        # 弹窗 hint 含"取消授权 + 应用中心 + 访问权限"引导
        self.assertIn("取消授权", self.src)
        self.assertIn("应用中心 → 相册同步 → 应用设置 → 访问权限", self.src)

    def test_global_page_readonly_with_guidance(self):
        # 全局设置页目录清单只读 + 引导
        self.assertIn("以上为已登记的可选目录（只读）", self.src)
        self.assertIn("如需取消目录授权", self.src)


class TestDropdownOnly(unittest.TestCase):
    """T52.4：目录纯下拉选择，禁手写。"""

    def setUp(self):
        self.src = INDEX.read_text(encoding="utf-8")

    def test_both_inputs_are_selects(self):
        self.assertIn('<select id="f-photos_dir"', self.src)
        self.assertIn('<select id="w-photos_dir"', self.src)
        self.assertNotIn('id="f-photos_dir" placeholder', self.src)
        self.assertNotIn('id="w-photos_dir" placeholder', self.src)

    def test_fill_select_keeps_current_value(self):
        self.assertIn("async function fillPhotosDirSelect", self.src)
        self.assertIn("当前目录（不可用）", self.src)


if __name__ == "__main__":
    unittest.main()
