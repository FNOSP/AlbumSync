#!/usr/bin/env python3
"""T65 荣耀登录反馈缺失 + 徽章陈旧缓存修复静态断言。

覆盖 5 项修复：
1. honorStartLogin catch 分支补 toast（点击失败必须有可见反馈）
2. honorSubmitCaptcha catch 分支补 toast
3. 极验终态文案给出下一步（浏览器登录 + cURL 导入）
4. 前端静态断言（本文件）
5. 顶部徽章 authBadgeOverride：会话 401 覆盖绿徽章为「登录已过期」
"""
import unittest
from pathlib import Path

_UI_DIR = Path(__file__).resolve().parent.parent / "app" / "ui"
_HONOR = (_UI_DIR / "js" / "platform-honor.js").read_text(encoding="utf-8")
_PLATFORM = (_UI_DIR / "js" / "platform.js").read_text(encoding="utf-8")
_INDEX = (_UI_DIR / "index.html").read_text(encoding="utf-8")


class TestLoginFeedback(unittest.TestCase):
    """修复 1/2/3：所有登录失败路径都有 toast + 极验文案指路。"""

    def test_start_login_catch_has_toast(self):
        # 定位 honorStartLogin 的 catch：必须含 toast
        start = _HONOR.find("async function honorStartLogin")
        end = _HONOR.find("async function honorRefreshCaptcha", start)
        block = _HONOR[start:end]
        self.assertIn("catch (e)", block)
        self.assertIn("toast(", block, "honorStartLogin catch 缺 toast（点了没提示的根因）")

    def test_submit_captcha_catch_has_toast(self):
        # T66.9：图片验证码通道已随设备指纹直登下线（空实现防旧引用）。
        # 失败反馈职责移至 honorStartLogin/honorHandleLoginResult（均有 toast）。
        start = _HONOR.find("async function honorSubmitCaptcha")
        end = _HONOR.find("function honorHandleLoginResult", start)
        block = _HONOR[start:end]
        self.assertIn("T66.9", block, "应标注图片码通道下线说明")
        self.assertNotIn("api(", block, "下线后不应再调用验证码接口")

    def test_geetest_hint_points_to_next_step(self):
        # 极验文案必须告诉用户下一步：浏览器登录 + cURL 导入
        start = _HONOR.find("function honorGeeTestHint")
        end = _HONOR.find("async function honorStartLogin", start)
        block = _HONOR[start:end]
        self.assertIn("极验", block)
        self.assertIn("cloud.honor.com", block)
        self.assertIn("cURL", block)
        # 三条失败路径都过了极验文案处理
        self.assertGreaterEqual(_HONOR.count("honorGeeTestHint("), 3,
                                "极验提示应覆盖 catch×2 + status=error 分支")


class TestAuthBadgeOverride(unittest.TestCase):
    """修复 5：顶部徽章不再被 health.json 陈旧缓存误导。"""

    def test_platform_contract_declared(self):
        self.assertIn("authBadgeOverride", _PLATFORM, "平台协议未声明徽章覆盖钩子")

    def test_honor_implements_override(self):
        start = _HONOR.find("authBadgeOverride()")
        self.assertGreater(start, 0, "荣耀模块未实现 authBadgeOverride")
        block = _HONOR[start:start + 700]
        self.assertIn("session_expired", block)
        self.assertIn("登录已过期", block)

    def test_set_auth_badge_applies_override(self):
        start = _INDEX.find("function setAuthBadge")
        end = _INDEX.find("function buildNav", start)
        block = _INDEX[start:end]
        self.assertIn("authBadgeOverride", block, "setAuthBadge 未应用覆盖钩子")
        self.assertIn("PlatformUI.current()", block)

    def test_gallery_probe_caches_session_state(self):
        self.assertIn("honorSessionState", _HONOR)
        self.assertIn("honorSessionState = st", _HONOR,
                      "图库探活结果未缓存供徽章覆盖使用")


if __name__ == "__main__":
    unittest.main()
