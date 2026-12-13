#!/usr/bin/env python3
"""捐赠收款码资源测试（T53.1）。

运行：PYTHONPATH=app/server python3 -m unittest tests.test_donate_assets -v
图片识别结论（2026-12-13 色彩分析）：PNG=微信（绿 43.3%）、JPG=支付宝（蓝 45.8%）。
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

    def test_size_within_limit(self):
        # 各 <300KB（包体积控制；当前 145KB + 88KB = 233KB）
        for name in ("donate-wechat.png", "donate-alipay.jpg"):
            sz = (UI_IMAGES / name).stat().st_size
            self.assertLess(sz, 300 * 1024, f"{name} 超过 300KB: {sz}")

    def test_magic_bytes_match_extension(self):
        # 文件头校验：PNG 必须是 \x89PNG，JPG 必须是 FFD8
        with open(UI_IMAGES / "donate-wechat.png", "rb") as f:
            self.assertEqual(f.read(4), b"\x89PNG", "donate-wechat.png 文件头不是 PNG")
        with open(UI_IMAGES / "donate-alipay.jpg", "rb") as f:
            self.assertEqual(f.read(2), b"\xff\xd8", "donate-alipay.jpg 文件头不是 JPEG")

    def test_packaged_in_build(self):
        # 打包产物 app.tgz 必须含两个收款码（ui 目录整体入包）
        fpks = sorted((Path(__file__).resolve().parent.parent).glob("AlbumSync*.fpk"))
        if not fpks:
            self.skipTest("无打包产物，部署阶段验证")
        import tarfile
        with tarfile.open(fpks[-1], "r:gz") as tf:
            inner = tf.extractfile("app.tgz")
            with tarfile.open(fileobj=inner, mode="r:gz") as i:
                names = i.getnames()
        self.assertIn("ui/images/donate-wechat.png", names, "包内缺 donate-wechat.png")
        self.assertIn("ui/images/donate-alipay.jpg", names, "包内缺 donate-alipay.jpg")


if __name__ == "__main__":
    unittest.main()
