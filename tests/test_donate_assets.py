#!/usr/bin/env python3
"""捐赠收款码资源测试（T53.1）。

运行：PYTHONPATH=app/server python3 -m unittest tests.test_donate_assets -v
图片识别结论（2026-12-13 色彩分析）：PNG=微信（绿 43.3%）、JPG=支付宝（蓝 45.8%）。
2026-12-18 T59：新增微信群二维码 group-wechat.jpg（JPEG，673x655，约 49KB）。
"""
from __future__ import annotations

import unittest
from pathlib import Path

UI_IMAGES = Path(__file__).resolve().parent.parent / "app" / "ui" / "images"


class TestDonateAssets(unittest.TestCase):
    def test_wechat_qrcode_exists(self):
        p = UI_IMAGES / "donate-wechat.png"
        self.assertTrue(p.exists(), "donate-wechat.png 缺失")

    def test_alipay_qrcode_exists(self):
        p = UI_IMAGES / "donate-alipay.jpg"
        self.assertTrue(p.exists(), "donate-alipay.jpg 缺失")

    def test_group_qrcode_exists(self):
        # 微信群二维码（T59）
        p = UI_IMAGES / "group-wechat.jpg"
        self.assertTrue(p.exists(), "group-wechat.jpg 缺失")

    def test_size_within_limit(self):
        # 各 <300KB（包体积控制；当前 145KB + 88KB + 49KB = 282KB）
        for name in ("donate-wechat.png", "donate-alipay.jpg", "group-wechat.jpg"):
            sz = (UI_IMAGES / name).stat().st_size
            self.assertLess(sz, 300 * 1024, f"{name} 超过 300KB: {sz}")

    def test_magic_bytes_match_extension(self):
        # 文件头校验：PNG 必须是 \x89PNG，JPG 必须是 FFD8
        with open(UI_IMAGES / "donate-wechat.png", "rb") as f:
            self.assertEqual(f.read(4), b"\x89PNG", "donate-wechat.png 文件头不是 PNG")
        with open(UI_IMAGES / "donate-alipay.jpg", "rb") as f:
            self.assertEqual(f.read(2), b"\xff\xd8", "donate-alipay.jpg 文件头不是 JPEG")
        with open(UI_IMAGES / "group-wechat.jpg", "rb") as f:
            self.assertEqual(f.read(2), b"\xff\xd8", "group-wechat.jpg 文件头不是 JPEG")

    def test_packaged_in_build(self):
        # 打包产物 app.tgz 必须含三个二维码（ui 目录整体入包）。
        # 陈旧守卫：产物比任一图片资源旧（如改了图还没重新打包）→ skip，
        # 由部署阶段的真实验证兜底；产物较新才断言包内容。
        root = Path(__file__).resolve().parent.parent
        fpks = sorted(root.glob("AlbumSync*.fpk"))
        if not fpks:
            self.skipTest("无打包产物，部署阶段验证")
        newest_res = max(
            (root / "app" / "ui" / "images" / n).stat().st_mtime
            for n in ("donate-wechat.png", "donate-alipay.jpg", "group-wechat.jpg")
        )
        if fpks[-1].stat().st_mtime < newest_res:
            self.skipTest("打包产物早于最新图片资源，待重新打包（部署阶段验证）")
        import tarfile
        with tarfile.open(fpks[-1], "r:gz") as tf:
            inner = tf.extractfile("app.tgz")
            with tarfile.open(fileobj=inner, mode="r:gz") as i:
                names = i.getnames()
        self.assertIn("ui/images/donate-wechat.png", names, "包内缺 donate-wechat.png")
        self.assertIn("ui/images/donate-alipay.jpg", names, "包内缺 donate-alipay.jpg")
        self.assertIn("ui/images/group-wechat.jpg", names, "包内缺 group-wechat.jpg")


if __name__ == "__main__":
    unittest.main()
