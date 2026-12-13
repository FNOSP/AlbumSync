#!/usr/bin/env python3
"""照片存储目录边界校验单测（T48.1 / T48.2）。

运行：PYTHONPATH=app/server python3 -m unittest tests.test_storage_dir_boundary -v
用 extra_roots 注入临时目录模拟 fnOS 授权卷（跨平台，不依赖真实 /vol*）。
"""
from __future__ import annotations

import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SERVER_DIR = Path(__file__).resolve().parent.parent / "app" / "server"
sys.path.insert(0, str(SERVER_DIR))

import fnos_openapi  # noqa: E402
import scheduler  # noqa: E402
from app_runtime import resolve_storage_dir  # noqa: E402


class TestResolveStorageDir(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        # 模拟 fnOS 授权根：roots/vol1（真实存在的临时目录）
        self.vol1 = self.root / "vol1"
        self.vol1.mkdir()
        (self.vol1 / "1000").mkdir()
        self.roots = [str(self.vol1)]

    def tearDown(self):
        self._tmp.cleanup()

    def _resolve(self, raw):
        # 注入模拟卷根，并清空 TRIM_DATA_SHARE_PATHS 以免环境干扰
        with patch.dict(os.environ, {"TRIM_DATA_SHARE_PATHS": ""}):
            return resolve_storage_dir(raw, extra_roots=self.roots)

    # ---- T48.1 接受矩阵 ----
    def test_accept_authorized_root_and_subdir(self):
        p, err = self._resolve(str(self.vol1 / "1000" / "photos"))
        self.assertEqual(err, "")
        self.assertEqual(p, os.path.realpath(str(self.vol1 / "1000" / "photos")))

    def test_accept_root_itself(self):
        p, err = self._resolve(str(self.vol1))
        self.assertEqual(err, "")
        self.assertEqual(p, os.path.realpath(str(self.vol1)))

    def test_accept_trailing_slash(self):
        p, err = self._resolve(str(self.vol1) + os.sep)
        self.assertEqual(err, "")
        self.assertEqual(p, os.path.realpath(str(self.vol1)))

    def test_accept_leading_space(self):
        p, err = self._resolve("  " + str(self.vol1 / "1000") + "  ")
        self.assertEqual(err, "")
        self.assertEqual(p, os.path.realpath(str(self.vol1 / "1000")))

    def test_accept_dotdot_still_inside_root(self):
        p, err = self._resolve(str(self.vol1 / "1000" / ".." / "1000"))
        self.assertEqual(err, "")
        self.assertEqual(p, os.path.realpath(str(self.vol1 / "1000")))

    # ---- T48.1 拒绝矩阵 ----
    def test_reject_tmp_like_outside_root(self):
        outside = self.root / "tmp"
        outside.mkdir()
        _, err = self._resolve(str(outside))
        self.assertIn("越界", err)

    def test_reject_prefix_lookalike_root(self):
        # /vol1abc 前缀相似但不是 /vol1（证明未用 startswith）
        lookalike = self.root / "vol1abc"
        lookalike.mkdir()
        _, err = self._resolve(str(lookalike))
        self.assertIn("越界", err)

    def test_reject_relative_path(self):
        _, err = self._resolve("photos/relative")
        self.assertIn("绝对路径", err)

    def test_reject_empty_string(self):
        _, err = self._resolve("")
        self.assertIn("绝对路径", err)

    def test_reject_none(self):
        _, err = self._resolve(None)
        self.assertIn("绝对路径", err)

    # ---- T48.1 data-share 注入根 ----
    def test_data_share_path_injected_via_env(self):
        share = self.root / "share"
        share.mkdir()
        with patch.dict(os.environ, {"TRIM_DATA_SHARE_PATHS": str(share)}):
            p, err = resolve_storage_dir(str(share / "photos"), extra_roots=[])
        self.assertEqual(err, "")
        self.assertEqual(p, os.path.realpath(str(share / "photos")))

    def test_authorized_dir_passes_boundary(self):
        # T49.6：官方 API 返回的授权目录（即使不在 /vol* 卷内）应通过边界校验
        auth_dir = self.root / "authorized"
        auth_dir.mkdir()
        with patch.object(fnos_openapi, "query_authorized_dirs", return_value=[
                {"path": str(auth_dir), "perm": 3, "source": "fnos"}]):
            p, err = resolve_storage_dir(str(auth_dir / "sub"))
        self.assertEqual(err, "")
        self.assertEqual(p, os.path.realpath(str(auth_dir / "sub")))

    def test_api_failure_does_not_break_boundary(self):
        # T49.6：授权 API 失败时，既有 /vol* 白名单仍正常工作
        with patch.object(fnos_openapi, "query_authorized_dirs",
                          side_effect=RuntimeError("API down")):
            p, err = resolve_storage_dir(str(self.vol1 / "1000"), extra_roots=self.roots)
        self.assertEqual(err, "")

    def test_no_roots_returns_error(self):
        # 用系统原生绝对路径（Windows 用 C:\ 形式，Linux 用 /tmp 形式），
        # 确保通过 isabs 检查后落到"无可用根"分支
        native_abs = os.path.realpath(str(self.root / "somewhere"))
        with patch.dict(os.environ, {"TRIM_DATA_SHARE_PATHS": ""}):
            _, err = resolve_storage_dir(native_abs, extra_roots=[])
        self.assertIn("未检测到", err)

    # ---- T48.2 逃逸测试 ----
    @unittest.skipUnless(hasattr(os, "symlink"), "no symlink support")
    def test_symlink_escape_rejected(self):
        # vol1/link → <root>/tmp（授权根外的目录）
        outside = self.root / "tmp"
        outside.mkdir()
        link = self.vol1 / "link"
        try:
            link.symlink_to(outside, target_is_directory=True)
        except OSError as exc:
            self.skipTest(f"symlink 创建失败: {exc}")
        _, err = self._resolve(str(link))
        self.assertIn("越界", err)

    def test_dotdot_escape_rejected(self):
        # vol1/1000/../../tmp → 越出授权根
        target = str(self.vol1 / "1000" / ".." / ".." / "tmp")
        _, err = self._resolve(target)
        self.assertIn("越界", err)


class TestProbeAndAddIntegration(unittest.TestCase):
    """T48.6：probe_single_dir / add_custom_photos_dir 探测入库同源。"""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="albumsync-boundary-"))
        self.vol1 = self.root / "vol1"
        self.vol1.mkdir()
        (self.vol1 / "photos").mkdir()
        self.outside = self.root / "tmp"
        self.outside.mkdir()
        self._roots_patch = patch(
            "app_runtime._allowed_storage_roots", return_value=[str(self.vol1)])
        self._roots_patch.start()
        from scheduler import SchedulerManager
        self.mgr = SchedulerManager(self.root / "pkgvar")

    def tearDown(self):
        self.mgr.stop()
        self._roots_patch.stop()
        # Windows 日志 handler 释放滞后，用容错清理（同 test_app_runtime.ManagerTest）
        shutil.rmtree(self.root, ignore_errors=True)

    def test_probe_out_of_bounds(self):
        r = self.mgr.probe_single_dir(str(self.outside))
        self.assertTrue(r.get("out_of_bounds"))
        self.assertFalse(r["writable"])

    def test_add_out_of_bounds_rejected_no_config_write(self):
        r = self.mgr.add_custom_photos_dir(str(self.outside))
        self.assertEqual(r["status"], "error")
        customs = self.mgr.get_settings().get("custom_photos_dirs") or []
        self.assertNotIn(str(self.outside), customs)

    def test_add_legal_path_normalized_no_leading_space(self):
        raw = "  " + str(self.vol1 / "photos") + "  "
        r = self.mgr.add_custom_photos_dir(raw)
        self.assertEqual(r["status"], "ok")
        customs = self.mgr.get_settings().get("custom_photos_dirs") or []
        self.assertIn(os.path.realpath(str(self.vol1 / "photos")), customs)
        self.assertFalse(any(v != v.strip() for v in customs), "入库值不应含前导/尾随空格")

    def test_normal_gateway_user_cannot_modify_global_list(self):
        # T48.7：普通网关用户（sees_all=False）不得改全局目录清单
        import identity as _ident
        normal = _ident.Requestor("1001", "normal", False, True)  # 非 admin、经网关
        token = _ident.bind_requestor(normal)
        try:
            r = self.mgr.add_custom_photos_dir(str(self.vol1 / "photos"))
            self.assertEqual(r["status"], "error")
            self.assertIn("权限", r["message"])
        finally:
            _ident._current.reset(token)  # 恢复 ContextVar，避免污染其他测试
        customs = self.mgr.get_settings().get("custom_photos_dirs") or []
        self.assertNotIn(str(self.vol1 / "photos"), customs)

    def test_admin_can_modify_global_list(self):
        # T48.7：admin 身份放行（回归保护）
        import identity as _ident
        admin = _ident.Requestor("1000", "admin", True, True)
        token = _ident.bind_requestor(admin)
        try:
            r = self.mgr.add_custom_photos_dir(str(self.vol1 / "photos"))
            self.assertEqual(r["status"], "ok")
        finally:
            _ident._current.reset(token)

    def test_dropdown_includes_authorized_dir_not_in_custom(self):
        # T49.5：应用中心授权但没手动登记的目录也要出现在下拉（问题1核心）
        new_auth = self.root / "newauth"   # 授权根外的子目录模拟新授权
        new_auth.mkdir()
        with patch.object(scheduler, "query_authorized_dirs", return_value=[
                {"path": str(new_auth), "perm": 3, "source": "fnos"}]):
            dirs = self.mgr.probe_photos_dirs()
        matched = [d for d in dirs if d["path"] == str(new_auth)]
        self.assertEqual(len(matched), 1)
        self.assertTrue(matched[0]["authorized"])
        self.assertFalse(matched[0]["custom"])  # 不是手动登记

    def test_dropdown_survives_api_failure(self):
        # T49.5：API 失败时下拉退化为现有行为（回归保护）
        with patch.object(scheduler, "query_authorized_dirs",
                          side_effect=RuntimeError("API down")):
            dirs = self.mgr.probe_photos_dirs()  # 不应抛异常
        self.assertIsInstance(dirs, list)

    def test_dropdown_does_not_use_whitelist(self):
        # T48.9：下拉枚举链路未被白名单污染——核心断言是 probe_photos_dirs
        # 不调用 resolve_storage_dir（下拉是只读展示，不做边界拦截）
        with patch.object(scheduler, "resolve_storage_dir",
                          side_effect=AssertionError("下拉链路不应调用白名单校验")):
            dirs = self.mgr.probe_photos_dirs()  # 不应抛异常
        # 每项都带前端渲染依赖的字段；可写项排前
        flags = [d["writable"] for d in dirs]
        self.assertEqual(flags, sorted(flags, reverse=True))
        for d in dirs:
            self.assertIn("path", d)
            self.assertIn("readable", d)
            self.assertIn("writable", d)
            self.assertIn("custom", d)

    def test_dropdown_includes_registered_custom_dir(self):
        # T48.9：已登记目录仍出现在下拉（custom 标记），即使它是手输登记的
        self.mgr.add_custom_photos_dir(str(self.vol1 / "photos"))  # 入库正常（走白名单）
        with patch.object(scheduler, "resolve_storage_dir",
                          side_effect=AssertionError("下拉链路不应调用白名单校验")):
            dirs = self.mgr.probe_photos_dirs()  # 下拉不应调用白名单
        customs = [d for d in dirs if d.get("custom")]
        self.assertTrue(any(d["path"] == os.path.realpath(str(self.vol1 / "photos"))
                            for d in customs))

    def test_account_list_injects_photos_dir_valid(self):
        # T52.2：账号列表附带 photos_dir_valid（账号目录落在授权根内→True）
        acc = self.mgr.create_account({
            "name": "A", "platform": "huawei",
            "photos_dir": str(self.vol1 / "photos" / "sub")})
        self.assertEqual(acc["status"], "ok")
        aid = acc["account"]["id"]
        with patch.object(self.mgr, "_cached_auth_roots",
                          return_value=([str(self.vol1 / "photos")], True)):
            items = self.mgr.list_accounts()
        hit = [i for i in items if i["id"] == aid]
        self.assertEqual(len(hit), 1)
        self.assertIn("photos_dir_valid", hit[0])
        self.assertTrue(hit[0]["photos_dir_valid"])

    def test_account_list_invalid_and_unknown(self):
        # 授权根不含账号目录→False；API 失败→None（未知，不误报）
        acc = self.mgr.create_account({
            "name": "B", "platform": "huawei",
            "photos_dir": str(self.vol1 / "photos" / "sub")})
        self.assertEqual(acc["status"], "ok")
        aid = acc["account"]["id"]
        with patch.object(self.mgr, "_cached_auth_roots",
                          return_value=([str(self.vol1 / "elsewhere")], True)):
            bad = [i for i in self.mgr.list_accounts() if i["id"] == aid]
        self.assertFalse(bad[0]["photos_dir_valid"])
        with patch.object(self.mgr, "_cached_auth_roots", return_value=([], False)):
            unk = [i for i in self.mgr.list_accounts() if i["id"] == aid]
        self.assertIsNone(unk[0]["photos_dir_valid"])


if __name__ == "__main__":
    unittest.main()
