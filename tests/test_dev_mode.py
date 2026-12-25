#!/usr/bin/env python3
"""T61.2 单测：本地 dev 模式手输同步目录开关（ALBUM_SYNC_DEV）。

验证：
- is_dev_mode 仅 ALBUM_SYNC_DEV=1 时为 True（默认/其他值均 False = 生产严格）
- resolve_storage_dir 在 dev 模式放行本机绝对路径（Windows/开发机）
- 生产模式仍拒绝越界目录（白名单约束不变）
- 前端 dev-mode 探测 + 手输框逻辑静态断言（生产零 UI 痕迹）
- server.py /api/dev-mode 路由存在
"""
from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "app" / "server"))

from app_runtime import is_dev_mode, resolve_storage_dir  # noqa: E402


class TestDevModeFlag(unittest.TestCase):
    def test_default_is_production(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertFalse(is_dev_mode(), "未设 ALBUM_SYNC_DEV 时必须是生产模式")

    def test_only_exact_1_enables(self):
        for val in ("", "0", "true", "yes", " 1 ", "2"):
            with patch.dict(os.environ, {"ALBUM_SYNC_DEV": val}):
                self.assertFalse(is_dev_mode(), f"ALBUM_SYNC_DEV={val!r} 不应开启 dev")

    def test_exact_1_enables(self):
        with patch.dict(os.environ, {"ALBUM_SYNC_DEV": "1"}):
            self.assertTrue(is_dev_mode())


class TestStorageDirBoundary(unittest.TestCase):
    def setUp(self):
        # 跨平台绝对基准目录（Windows=盘符路径 / POSIX=/tmp），避免 os.path.isabs 平台差异
        import tempfile
        self.base = os.path.realpath(tempfile.gettempdir())

    def test_dev_allows_absolute_path(self):
        # 开发机任意绝对路径在 dev 模式放行（realpath 归一）
        target = os.path.join(self.base, "album-sync-dev-photos")
        with patch.dict(os.environ, {"ALBUM_SYNC_DEV": "1"}):
            p, err = resolve_storage_dir(target)
            self.assertEqual(err, "")
            self.assertTrue(os.path.isabs(p))
            self.assertEqual(p, os.path.realpath(target))

    def test_dev_still_rejects_relative_path(self):
        with patch.dict(os.environ, {"ALBUM_SYNC_DEV": "1"}):
            _, err = resolve_storage_dir("relative/photos")
            self.assertIn("绝对路径", err)

    def test_production_rejects_out_of_bounds(self):
        # 生产模式：目标不在白名单根内 → 拒绝（白名单约束不因 dev 开关放宽）
        root = os.path.join(self.base, "authorized-root")
        outside = os.path.join(self.base, "outside-dir")
        with patch.dict(os.environ, {}, clear=True):
            with patch("app_runtime._allowed_storage_roots", return_value=[root]):
                _, err = resolve_storage_dir(outside)
                self.assertIn("越界", err)

    def test_production_allows_within_root(self):
        root = os.path.join(self.base, "authorized-root")
        target = os.path.join(root, "photos")
        with patch.dict(os.environ, {}, clear=True):
            with patch("app_runtime._allowed_storage_roots", return_value=[root]):
                p, err = resolve_storage_dir(target)
                self.assertEqual(err, "")
                self.assertEqual(p, os.path.realpath(target))


class TestDevModeFrontendContract(unittest.TestCase):
    """前端 dev-mode 探测 + 手输框静态断言（不改代码行为，仅契约）。"""

    def setUp(self):
        self.html = (Path(__file__).resolve().parents[1] / "app" / "ui" / "index.html").read_text(encoding="utf-8")

    def test_dev_mode_api_probed(self):
        self.assertIn('api("dev-mode")', self.html)
        self.assertIn("ensureDevDirInput", self.html)

    def test_dev_input_guarded_by_flag(self):
        # 生产零 UI 痕迹：手输框在函数内、dev 为 false 时 return
        self.assertIn("if (!dev) return", self.html)
        self.assertIn("本地开发模式 · 手输同步目录", self.html)

    def test_dev_input_reuses_probe_and_apply(self):
        self.assertIn("applyDevDir", self.html)
        self.assertIn("photos_dirs/check", self.html)

    def test_server_route_present(self):
        server = (Path(__file__).resolve().parents[1] / "app" / "server" / "server.py").read_text(encoding="utf-8")
        self.assertIn('path == "/api/dev-mode"', server)


if __name__ == "__main__":
    unittest.main()
