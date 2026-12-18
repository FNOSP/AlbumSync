#!/usr/bin/env python3
"""捐赠按钮与弹窗结构测试（T53.2）。

运行：PYTHONPATH=app/server python3 -m unittest tests.test_donate_ui -v
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

INDEX = Path(__file__).resolve().parent.parent / "app" / "ui" / "index.html"


class TestDonateButton(unittest.TestCase):
    def setUp(self):
        self.src = INDEX.read_text(encoding="utf-8")

    def test_button_named_dont_click(self):
        # 按钮名字必须叫「不要点」（用户指定文案）
        self.assertIn('id="btn-donate"', self.src)
        self.assertRegex(self.src, r'>不要点</button>')

    def test_button_in_header(self):
        # 按钮在 header 右侧按钮区（auth-badge 同排）
        self.assertRegex(self.src, r'<span id="auth-badge"[^>]*>.*?</span>\s*'
                                   r'<button[^>]*id="btn-donate"', re.S)

    def test_donate_modal_function(self):
        self.assertIn("function openDonateModal()", self.src)
        # 兜底先关次级弹窗，避免叠加
        self.assertRegex(self.src, r"function openDonateModal\(\)\s*\{\s*closeModal2\(\)")

    def test_images_referenced(self):
        self.assertIn("./images/donate-wechat.png", self.src)
        self.assertIn("./images/donate-alipay.jpg", self.src)
        self.assertIn('alt="微信收款码"', self.src)
        self.assertIn('alt="支付宝收款码"', self.src)

    def test_group_qrcode_referenced(self):
        # 微信群二维码（T59）：弹窗内需引用资源并带 alt 文案
        self.assertIn("./images/group-wechat.jpg", self.src)
        self.assertIn('alt="微信群二维码"', self.src)
        self.assertIn("微信群二维码</figcaption>", self.src)

    def test_nickname_hint_present(self):
        # 文案必须提示：捐赠备注飞牛论坛昵称
        self.assertIn("备注您的飞牛论坛昵称", self.src)

    def test_ranking_rule_present(self):
        # 文案必须说明：按金额排名但不展示金额
        self.assertIn("按捐赠金额", self.src)
        self.assertIn("不展示具体金额", self.src)

    def test_ranking_array_no_amount_fields(self):
        # 捐赠榜数组仅昵称（结构上不可能出现金额字段）
        m = re.search(r"const DONATE_RANKING = \[(.*?)\];", self.src, re.S)
        self.assertIsNotNone(m, "DONATE_RANKING 数组缺失")
        body = m.group(1)
        # 空数组或纯字符串数组；断言无数字金额型元素
        self.assertNotRegex(body, r"\d+(\.\d+)?\s*[,}]")

    def test_empty_ranking_placeholder(self):
        # 空榜显示占位文案
        self.assertIn("虚位以待", self.src)

    def test_ranking_renders_names_only(self):
        # 渲染逻辑只输出名次+昵称
        self.assertRegex(self.src, r"第 \$\{i \+ 1\} 名 · \$\{esc\(nick\)\}")


if __name__ == "__main__":
    unittest.main()
