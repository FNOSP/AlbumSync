#!/usr/bin/env python3
"""捐赠按钮与弹窗结构测试（T53.2）。

运行：PYTHONPATH=app/server python3 -m unittest tests.test_donate_ui -v
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

UI_DIR = Path(__file__).resolve().parent.parent / "app" / "ui"

INDEX = Path(__file__).resolve().parent.parent / "app" / "ui" / "index.html"


class TestDonateButton(unittest.TestCase):
    def setUp(self):
        self.src = INDEX.read_text(encoding="utf-8")

    def test_button_named_dont_click(self):
        # 按钮名字必须叫「别点」（用户指定文案，2026-12-18 由「不要点」改名）
        self.assertIn('id="btn-donate"', self.src)
        self.assertRegex(self.src, r'>别点</button>')

    def test_button_in_header(self):
        # 按钮在 header .hdr-actions 内（DOM 末位=视觉最右；.hdr-status 在其前）
        i_status = self.src.find('class="hdr-status"')
        i_actions = self.src.find('class="hdr-actions"')
        i_btn = self.src.find('id="btn-donate"')
        self.assertGreater(i_status, -1)
        self.assertGreater(i_actions, i_status, ".hdr-actions 应位于 .hdr-status 之后（DOM 末位）")
        self.assertGreater(i_btn, i_actions, "btn-donate 应位于 .hdr-actions 内部")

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

    def test_donors_json_externalized(self):
        # T59+：贡献榜外置 ui/data/donors.json（数据维护不改代码）
        self.assertIn("data/donors.json", self.src)
        self.assertIn("loadDonors", self.src)
        donors_path = UI_DIR / "data" / "donors.json"
        self.assertTrue(donors_path.exists(), "donors.json 缺失")
        import json as _json
        donors = _json.loads(donors_path.read_text(encoding="utf-8"))
        # 结构契约：special（特别贡献）+ ranked（排行榜）
        self.assertIn("special", donors)
        self.assertIn("ranked", donors)
        for key in ("special", "ranked"):
            self.assertIsInstance(donors[key], list)
            for entry in donors[key]:
                self.assertIn("nickname", entry)
                self.assertIsInstance(entry["nickname"], str)
                # 仅昵称/头像路径/标题——不写金额字段
                self.assertNotIn("amount", entry)
                self.assertNotIn("金额", str(entry))

    def test_donors_json_no_amount_fields(self):
        # 数据文件结构上无金额数字（防手滑写入）
        donors_path = UI_DIR / "data" / "donors.json"
        raw = donors_path.read_text(encoding="utf-8")
        self.assertNotRegex(raw, r'"amount"\s*:')

    def test_special_contributor_card(self):
        # 特别贡献栏：KIKI（第一位捐赠者）头像 + 标题
        donors_path = UI_DIR / "data" / "donors.json"
        import json as _json
        donors = _json.loads(donors_path.read_text(encoding="utf-8"))
        special = donors.get("special") or []
        self.assertTrue(any(e.get("nickname") == "KIKI" for e in special),
                        "KIKI 应在特别贡献栏")
        kiki = next(e for e in special if e.get("nickname") == "KIKI")
        self.assertEqual(kiki.get("title"), "第一位捐赠者")
        self.assertIn("donor-kiki.png", kiki.get("avatar", ""))
        # 头像资源真实存在
        self.assertTrue((UI_DIR / "images" / "donor-kiki.png").exists())
        # 前端渲染函数存在
        self.assertIn("donateSpecialHtml", self.src)
        self.assertIn("donorAvatarHtml", self.src)

    def test_empty_ranking_placeholder(self):
        # 空榜显示占位文案
        self.assertIn("虚位以待", self.src)

    def test_ranking_renders_names_only(self):
        # 渲染逻辑只输出名次+昵称（entry.nickname 形态）
        self.assertRegex(self.src, r"第 \$\{i \+ 1\} 名 · \$\{esc\(entry\.nickname\)\}")


if __name__ == "__main__":
    unittest.main()
