#!/usr/bin/env python3
"""fnOS 开放 API 客户端单测（T49.1 / T49.3）。

运行：PYTHONPATH=app/server python3 -m unittest tests.test_fnos_openapi -v
不触网、不依赖真机 socket；用 mock 验证调用格式与失败降级。
"""
from __future__ import annotations

import json
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

SERVER_DIR = Path(__file__).resolve().parent.parent / "app" / "server"
sys.path.insert(0, str(SERVER_DIR))

import fnos_openapi as api  # noqa: E402


class TestReqConstants(unittest.TestCase):
    """T49.1：req 名称常量（二进制提取 + socket 试探确认）。"""

    def test_req_names_confirmed(self):
        self.assertEqual(api.REQ_GET_USER_DIRS, "trim.file.getUserAccessibleFolders")
        self.assertEqual(api.REQ_GET_SHARED_DIRS, "trim.file.getSharedAccessibleFolders")

    def test_socket_and_endpoint_constants(self):
        self.assertEqual(api.APISCOPE_SOCKET, "/var/run/trim_open_gateway_apiscope.socket")
        self.assertEqual(api.APISCOPE_PATH, "/api/v1/trimapp")


class TestApiScopeDeclaration(unittest.TestCase):
    """T49.2：config/resource 声明 api-scope（最小权限：只声明查询 scope）。"""

    def test_resource_declares_query_scopes(self):
        cfg_path = Path(__file__).resolve().parent.parent / "config" / "resource"
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
        scopes = cfg.get("api-scope") or []
        self.assertIn("trim.file.userAccess", scopes)
        self.assertIn("trim.file.sharedAccess", scopes)

    def test_no_delete_scope_or_del_req_in_client(self):
        # 用户拍板：绝不删除应用中心授权——客户端不得含 del 接口
        src = (SERVER_DIR / "fnos_openapi.py").read_text(encoding="utf-8")
        self.assertNotIn("delUserAccessibleFolder", src)
        self.assertNotIn("delSharedAccessibleFolder", src)


class TestTokenHandling(unittest.TestCase):
    """token 每次从 environ 读，不缓存。"""

    def test_missing_token_degrades(self):
        with patch.dict(os.environ, {}, clear=True):
            r = api.call(api.REQ_GET_USER_DIRS)
        self.assertNotEqual(r["code"], api.CODE_OK)
        self.assertIsNone(r["data"])
        self.assertIn("TRIM_API_TOKEN", r["msg"])

    def test_token_read_each_call(self):
        # 显式注入 token 参数（生产从 environ），验证不会残留上次的值
        r1 = api.call(api.REQ_GET_USER_DIRS, token="tok-A")
        r2 = api.call(api.REQ_GET_USER_DIRS, token="tok-B")
        # socket 不存在时都降级，但不应抛异常且各自返回结构
        self.assertIsInstance(r1, dict)
        self.assertIsInstance(r2, dict)
        self.assertIn("code", r1)


class TestSuccessPath(unittest.TestCase):
    """T49.3：成功路径——HTTP 请求格式 + 响应解析。"""

    def test_success_parses_response_and_builds_request(self):
        captured = {}

        class FakeSock:
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def settimeout(self, t): captured["timeout"] = t
            def connect(self, path): captured["path"] = path
            def sendall(self, data): captured["sent"] = data
            def recv(self, n):
                if captured.get("_sent_resp"):
                    return b""
                captured["_sent_resp"] = True
                body = b'{"reqId":"1","code":0,"msg":"","data":{"folders":["/vol1/1000/photo"]}}'
                return b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n" + body

        with patch.object(api.os.path, "exists", return_value=True), \
             patch.object(api.socket, "AF_UNIX", 1, create=True), \
             patch.object(api.socket, "socket", return_value=FakeSock()):
            r = api.call(api.REQ_GET_USER_DIRS, {"k": "v"}, token="tok-xyz", timeout=2.5)

        self.assertEqual(r["code"], 0)
        self.assertEqual(r["data"]["folders"], ["/vol1/1000/photo"])
        sent = captured["sent"].decode("utf-8")
        self.assertIn("Authorization: Bearer tok-xyz", sent)
        self.assertIn("POST /api/v1/trimapp HTTP/1.1", sent)
        self.assertIn(api.REQ_GET_USER_DIRS, sent)
        self.assertIn('"k": "v"', sent)
        self.assertEqual(captured["timeout"], 2.5)
        self.assertEqual(captured["path"], api.APISCOPE_SOCKET)

    def test_business_error_code_passthrough(self):
        class FakeSock:
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def settimeout(self, *a): pass
            def connect(self, *a): pass
            def sendall(self, *a): pass
            def recv(self, n):
                if getattr(self, "_done", False):
                    return b""
                self._done = True
                return b'HTTP/1.1 200 OK\r\n\r\n{"code":200004,"msg":"Unauthorized","data":null}'

        with patch.object(api.os.path, "exists", return_value=True), \
             patch.object(api.socket, "AF_UNIX", 1, create=True), \
             patch.object(api.socket, "socket", return_value=FakeSock()):
            r = api.call(api.REQ_GET_USER_DIRS, token="bad")
        self.assertEqual(r["code"], 200004)
        self.assertEqual(r["msg"], "Unauthorized")


class TestFailureDegradation(unittest.TestCase):
    """失败降级：任何异常都返回非0 code，不抛。"""

    def test_missing_socket_degrades(self):
        with patch.object(api.os.path, "exists", return_value=False):
            r = api.call(api.REQ_GET_USER_DIRS, token="tok")
        self.assertEqual(r["code"], -2)
        self.assertIsNone(r["data"])

    def test_bad_json_response_degrades(self):
        # 模拟 socket 返回非 JSON（Windows 无 AF_UNIX，需注入常量）
        class FakeSock:
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def settimeout(self, *a): pass
            def connect(self, *a): pass
            def sendall(self, *a): pass
            def recv(self, *a): return b""
        with patch.object(api.os.path, "exists", return_value=True), \
             patch.object(api.socket, "AF_UNIX", 1, create=True), \
             patch.object(api.socket, "socket", return_value=FakeSock()):
            r = api.call(api.REQ_GET_USER_DIRS, token="tok")
        self.assertNotEqual(r["code"], api.CODE_OK)
        self.assertIsNone(r["data"])

    def test_no_af_unix_degrades_on_windows(self):
        # Windows 本地开发无 AF_UNIX，应降级不崩
        with patch.object(api.os.path, "exists", return_value=True), \
             patch.object(api.socket, "AF_UNIX", None, create=True):
            r = api.call(api.REQ_GET_USER_DIRS, token="tok")
        self.assertNotEqual(r["code"], api.CODE_OK)
        self.assertIn("AF_UNIX", r["msg"])


class TestQueryAuthorizedDirs(unittest.TestCase):
    """T49.4：query_authorized_dirs 解析授权目录 + 合并去重 + 失败降级。"""

    def test_parse_folders_key(self):
        data = {"folders": ["/vol1/1000/photo", "/vol1/1000/asdfasdf"]}
        got = api._extract_paths(data)
        self.assertEqual([g["path"] for g in got],
                         ["/vol1/1000/photo", "/vol1/1000/asdfasdf"])
        self.assertTrue(all(g["source"] == "fnos" for g in got))

    def test_parse_dict_items_with_perm(self):
        data = {"paths": [{"path": "/vol1/1000/photo", "perm": 3},
                          {"folder": "/vol1/@appshare/AlbumSync", "perm": 1}]}
        got = api._extract_paths(data)
        self.assertEqual(len(got), 2)
        self.assertEqual(got[0]["perm"], 3)

    def test_parse_plain_list(self):
        got = api._extract_paths(["/vol1/1000/a", "/vol1/1000/b"])
        self.assertEqual(len(got), 2)

    def test_ignores_relative_and_duplicates(self):
        data = {"folders": ["/vol1/1000/a", "relative/path", "/vol1/1000/a", ""]}
        got = api._extract_paths(data)
        self.assertEqual([g["path"] for g in got], ["/vol1/1000/a"])

    def test_query_merges_user_and_shared_dedup(self):
        responses = {
            api.REQ_GET_USER_DIRS: {"code": 0, "data": {"folders": ["/vol1/1000/photo"]}},
            api.REQ_GET_SHARED_DIRS: {"code": 0, "data": {"folders": [
                "/vol1/1000/photo", "/vol1/@appshare/AlbumSync"]}},  # photo 重复
        }
        with patch.object(api, "call", side_effect=lambda req, *a, **kw: responses[req]):
            got = api.query_authorized_dirs()
        self.assertEqual([g["path"] for g in got],
                         ["/vol1/1000/photo", "/vol1/@appshare/AlbumSync"])

    def test_query_one_req_fails_still_returns_other(self):
        responses = {
            api.REQ_GET_USER_DIRS: {"code": 200004, "data": None},  # 失败
            api.REQ_GET_SHARED_DIRS: {"code": 0, "data": {"folders": ["/vol1/@appshare/AlbumSync"]}},
        }
        with patch.object(api, "call", side_effect=lambda req, *a, **kw: responses[req]):
            got = api.query_authorized_dirs()
        self.assertEqual([g["path"] for g in got], ["/vol1/@appshare/AlbumSync"])

    def test_query_all_fail_returns_empty(self):
        with patch.object(api, "call", return_value={"code": -1, "data": None}):
            got = api.query_authorized_dirs()
        self.assertEqual(got, [])


class TestCheckDirAuthorized(unittest.TestCase):
    """T52.1：授权失效判定（realpath+commonpath + 失败降级未知态）。"""

    def test_child_of_authorized_root_ok(self):
        # 账号目录是授权根的子目录 → 有效
        with patch.object(api, "_query_authorized_with_status",
                          return_value=(["/vol1/1000/photo"], True)):
            r = api.check_dir_authorized("/vol1/1000/photo/主号")
        self.assertEqual(r["state"], "ok")
        self.assertTrue(r["authorized"])
        self.assertEqual(r["matched_root"], "/vol1/1000/photo")

    def test_exact_authorized_root_ok(self):
        with patch.object(api, "_query_authorized_with_status",
                          return_value=(["/vol1/1000/photo"], True)):
            r = api.check_dir_authorized("/vol1/1000/photo")
        self.assertTrue(r["authorized"])

    def test_revoked_dir_invalid(self):
        # 授权清单里已无该根 → 真失效
        with patch.object(api, "_query_authorized_with_status",
                          return_value=(["/vol1/1000/other"], True)):
            r = api.check_dir_authorized("/vol1/1000/photo/主号")
        self.assertEqual(r["state"], "invalid")
        self.assertFalse(r["authorized"])

    def test_prefix_lookalike_not_matched(self):
        # /vol1/1000/photo2 不应命中 /vol1/1000/photo（commonpath 非 startswith）
        with patch.object(api, "_query_authorized_with_status",
                          return_value=(["/vol1/1000/photo"], True)):
            r = api.check_dir_authorized("/vol1/1000/photo2/主号")
        self.assertEqual(r["state"], "invalid")

    def test_api_failure_unknown_not_invalid(self):
        # API 失败 → 未知态，绝不误报失效（否则会误停一堆账号）
        with patch.object(api, "_query_authorized_with_status",
                          return_value=([], False)):
            r = api.check_dir_authorized("/vol1/1000/photo/主号")
        self.assertEqual(r["state"], "unknown")
        self.assertIsNone(r["authorized"])

    def test_default_dir_no_auth_needed(self):
        # 默认目录（应用数据目录内）不依赖应用中心授权
        r = api.check_dir_authorized("/vol1/@appdata/AlbumSync/photos/acc-1",
                                     default_pkgvar="/vol1/@appdata/AlbumSync")
        self.assertEqual(r["state"], "ok")
        self.assertTrue(r["authorized"])

    def test_empty_dir_default_ok(self):
        r = api.check_dir_authorized("")
        self.assertTrue(r["authorized"])


if __name__ == "__main__":
    unittest.main()
