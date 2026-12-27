#!/usr/bin/env python3
"""T73.3/T73.4 荣耀前端静态回归：密码编辑入口 + cURL 导入卡挂载。

后端 update_account 平台无关（三语义 __clear__/掩码/新值），华为/小米/
iCloud 面板均有 f-password；T73.3 对齐荣耀。cURL 导入卡文案 T73.4 补齐
（后端 import_session 已就绪）。静态断言不需要浏览器。
"""
from __future__ import annotations

import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HONOR_UI = (ROOT / "app" / "ui" / "js" / "platform-honor.js").read_text(
    encoding="utf-8")


class TestHonorPasswordField(unittest.TestCase):
    """T73.3：账号面板密码编辑字段（三语义对齐其他三平台）。"""

    def test_password_field_exists(self):
        self.assertIn('id="f-password"', HONOR_UI)
        self.assertIn("留空保持不变", HONOR_UI)
        self.assertIn('autocomplete="current-password"', HONOR_UI)

    def test_password_clear_checkbox_exists(self):
        self.assertIn('id="f-password-clear"', HONOR_UI)
        self.assertIn("清除已保存的密码", HONOR_UI)

    def test_username_field_exists(self):
        self.assertIn('id="f-username"', HONOR_UI)

    def test_credential_payload_three_semantics(self):
        """三语义：__clear__ / 留空不含键 / 新值直传。"""
        # 勾选清除 → __clear__
        self.assertIn('payload.password = "__clear__";', HONOR_UI)
        # 留空 → 不含 password 键（else if (pw) 守卫）
        self.assertIn("else if (pw) payload.password = pw;", HONOR_UI)
        # T73.3 注释锚（防回退到 return null）
        self.assertNotIn("credentialPayload() { return null; }", HONOR_UI)

    def test_onconfig_loaded_resets_password_form(self):
        """配置载入时清空密码输入与勾选（防上轮输入残留）。"""
        self.assertIn('$("f-password").value = "";', HONOR_UI)
        self.assertIn('$("f-password-clear").checked = false;', HONOR_UI)


class TestHonorCurlCard(unittest.TestCase):
    """T73.4：cURL 导入卡文案（applyCurlCopy 真实现）。"""

    def test_curl_copy_is_real_implementation(self):
        # 不再是空实现（空实现导致 curl-card 被 index.html 隐藏）
        self.assertNotIn("applyCurlCopy() { /* cURL 导入 Phase 1 未启用",
                         HONOR_UI)

    def test_curl_hint_and_tip_copy(self):
        self.assertIn("从已登录荣耀云的浏览器复制登录请求 cURL", HONOR_UI)
        self.assertIn("cloud.honor.com", HONOR_UI)
        self.assertIn("hc_CSRF_Token cookie", HONOR_UI)
        self.assertIn("Copy as cURL", HONOR_UI)

    def test_badge_invalid_state_render(self):
        """T73.2 前端配套：invalid 徽章态文案存在。"""
        self.assertIn("invalid:", HONOR_UI)
        self.assertIn("图库授权已失效，请重新触发短信", HONOR_UI)


if __name__ == "__main__":
    unittest.main()
