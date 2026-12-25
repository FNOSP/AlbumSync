#!/usr/bin/env python3
"""fs_perms 平台感知权限助手测试（Windows 开发 / Linux 生产分流断言）。

运行：PYTHONPATH=app/server python3 -m unittest tests.test_fs_perms -v
"""
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

SERVER_DIR = Path(__file__).resolve().parent.parent / "app" / "server"
sys.path.insert(0, str(SERVER_DIR))

import fs_perms  # noqa: E402


class TestSecureFile(unittest.TestCase):

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="fsperm-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(self.tmp, ignore_errors=True))
        self.f = self.tmp / "secret.dat"
        self.f.write_bytes(b"x" * 16)

    def test_secure_file_returns_true_and_semantics(self):
        ok = fs_perms.secure_file(self.f)
        self.assertTrue(ok, "secure_file 必须成功（双平台）")
        if sys.platform == "win32":
            # Windows 降级语义：可读写（而非 POSIX 位）
            self.assertTrue(os.access(self.f, os.R_OK | os.W_OK))
            self.assertIsNone(fs_perms.perms_of(self.f))
        else:
            # Linux 生产语义：0600
            self.assertEqual(fs_perms.perms_of(self.f) & 0o777, 0o600)

    def test_assert_secure_file_platform_normalized(self):
        fs_perms.secure_file(self.f)
        self.assertTrue(fs_perms.assert_secure_file(self.f))

    def test_secure_dir(self):
        d = self.tmp / "sub"
        d.mkdir()
        self.assertTrue(fs_perms.secure_dir(d))
        if sys.platform != "win32":
            self.assertEqual(fs_perms.perms_of(d) & 0o777, 0o700)

    def test_missing_file_no_raise(self):
        # 不存在的文件：False 不抛错（业务盘写权限失败不阻断）
        self.assertFalse(fs_perms.secure_file(self.tmp / "nope.dat"))


if __name__ == "__main__":
    unittest.main()
