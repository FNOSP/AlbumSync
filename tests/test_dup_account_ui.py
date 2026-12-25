#!/usr/bin/env python3
"""T70.3/T70.4 关联账号卡 + 角标 + 确认弹窗测试（静态断言）。

运行：PYTHONPATH=app/server python3 -m unittest tests.test_dup_account_ui -v
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

_UI = Path(__file__).resolve().parent.parent / "app" / "ui"
_HTML = (_UI / "index.html").read_text(encoding="utf-8")


class TestListBadge(unittest.TestCase):

    def test_list_card_duplicate_badge(self):
        self.assertIn("duplicate_count", _HTML)
        self.assertIn("重复 ×", _HTML)

    def test_enabled_account_no_delete_button(self):
        """列表启用项不渲染删除按钮（前端护栏）。"""
        m = re.search(
            r'\$\{a\.enabled \? "" : `<button class="btn danger" onclick="deleteAccount', _HTML)
        self.assertIsNotNone(m, "启用项应隐藏删除按钮")

    def test_dup_card_mount_exists(self):
        self.assertIn('id="dup-card-mount"', _HTML)

    def test_status_tab_loads_dup_card(self):
        self.assertIn("loadDupCard();", _HTML)


class TestDupCard(unittest.TestCase):

    def test_dup_card_header_and_hint(self):
        self.assertIn("关联账号（同一账号共", _HTML)
        self.assertIn("同一时刻只能启用一个", _HTML)
        self.assertIn("删除仅对停用项开放", _HTML)

    def test_current_account_marked_no_delete(self):
        self.assertIn('<span class="badge ok">当前</span>', _HTML)
        # isCur 为真时不渲染删除/启用替换按钮
        self.assertIn("${(!isCur && !a.enabled) ?", _HTML)

    def test_enter_manage_button_for_siblings(self):
        self.assertIn("进入管理", _HTML)

    def test_collapse_when_over_three(self):
        self.assertIn("展开全部", _HTML)
        self.assertIn("slice(0, 3)", _HTML)
        self.assertIn("收起", _HTML)

    def test_cleanup_disabled_batch_button(self):
        self.assertIn("清理停用项", _HTML)

    def test_dup_api_endpoint(self):
        self.assertIn("accounts/${id}/duplicates", _HTML)
        self.assertIn("loadDupCard", _HTML)


class TestConfirmModals(unittest.TestCase):

    def test_force_enable_confirm(self):
        self.assertIn("dupForceEnable", _HTML)
        self.assertIn("强制启用并停用", _HTML)
        self.assertIn("自动停用以下已启用的关联账号", _HTML)

    def test_delete_one_confirm(self):
        self.assertIn("dupDeleteOne", _HTML)
        self.assertIn("确认删除", _HTML)
        self.assertIn("照片与共享目录内容不受影响", _HTML)

    def test_cleanup_confirm(self):
        self.assertIn("dupCleanupDisabled", _HTML)
        self.assertIn("确认清理", _HTML)
        self.assertIn("启用中的账号不会被删除", _HTML)

    def test_only_disabled_items_in_cleanup(self):
        """批量清理只收集停用项（enabled 过滤）。"""
        self.assertIn('items.filter(a => a.id !== curId() && !a.enabled)', _HTML)

    def test_no_js_fail_undefined(self):
        self.assertNotIn("fail++", _HTML, "未定义变量 fail++ 残留")


class TestJsSyntax(unittest.TestCase):

    def test_embedded_js_syntax(self):
        import subprocess, tempfile, os
        scripts = re.findall(r"<script>(.*?)</script>", _HTML, re.S)
        for i, s in enumerate(scripts):
            with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False,
                                             encoding="utf-8") as f:
                f.write(s)
                p = f.name
            try:
                r = subprocess.run(["node", "--check", p], capture_output=True,
                                   text=True)
                self.assertEqual(r.returncode, 0,
                                 f"script block {i} 语法错误: {r.stderr[:300]}")
            finally:
                os.unlink(p)


if __name__ == "__main__":
    unittest.main()


# ---------------------------------------------------------------------------
# T70.5/70.6/70.7：样式修复静态断言
# ---------------------------------------------------------------------------

_PLAT = (_UI / "js" / "platform.js").read_text(encoding="utf-8")


class TestStyleFixes(unittest.TestCase):

    def test_form_grid_min_320_safe(self):
        """A-01：minmax(min(280px,100%),1fr) 防 320 溢出。"""
        self.assertIn("minmax(min(280px,100%),1fr)", _HTML)

    def test_field_min_width_zero(self):
        self.assertIn(".field{display:flex;flex-direction:column;gap:5px;min-width:0}", _HTML)

    def test_cron_row_wrap(self):
        self.assertIn(".cron-row{display:flex;gap:8px;flex-wrap:wrap}", _HTML)

    def test_wrap_820_limit_at_900(self):
        """A-05：≥900 档限宽 820px 居中。"""
        self.assertIn("@media(min-width:900px){.wrap{max-width:820px}}", _HTML)

    def test_radio_18px_and_hotzone_44(self):
        """A-02：radio ≥18px + label 热区 ≥44px。"""
        self.assertIn("width:18px;height:18px", _PLAT)
        self.assertIn("min-height:44px", _PLAT)
        self.assertIn("flex:1 1 150px", _PLAT)
