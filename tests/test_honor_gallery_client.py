"""T58.2 gallery_client 模块测试（数据面 API 客户端）。

四场景（mock HTTP 服务）：
1. 四 API 字段映射（AlbumInfo/MediaStub/date_groups/file_detail）
2. 40014 统一上抛挑战错误
3. 分页 hasNext=false 终止
4. statInfo 空数组 body / fileproxy URL 域名
"""

from __future__ import annotations

import io
import json
import unittest
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import MagicMock

from providers.honor import cas_client as hc
from providers.honor import gallery_client as gc
from providers.honor.gallery_auth import HonorGalleryAuthChallengeError


class _Resp:
    def __init__(self, body: bytes):
        self._buf = io.BytesIO(body)

    def read(self, n: int = -1) -> bytes:
        return self._buf.read(n)

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def _mock_route(path: str) -> tuple[int, bytes]:
    """模块级 mock 路由（handler 与 session 桩共用）。"""
    if _MOCK_STATE.get("challenge"):
        return (403, json.dumps(
            {"code": 40014, "desc": "User Need two factor authentication"}
        ).encode())
    if "queryAlbum" in path:
        return (200, json.dumps({"code": 0, "desc": "success", "data": [
            {"albumId": "default-album-200--1646566052-1797263310486",
             "albumName": "测试1", "lpath": "/Pictures/测试1"},
            {"albumId": "default-album-1", "albumName": "所有照片", "lpath": ""},
        ]}).encode())
    if "dateInfo" in path:
        return (200, json.dumps({"code": 0, "data": [
            {"date": "2026-12-14", "photoNum": 2, "videoNum": 0},
            {"date": "2026-12-13", "photoNum": 1, "videoNum": 0},
        ]}).encode())
    if "queryFileInfo" in path:
        if "currentNum=0" in path:
            return (200, json.dumps({"code": 0, "data": {
                "itemList": [
                    {"localMediaId": "lid-1", "uniqueId": "uid-1",
                     "albumId": "default-album-200--x", "datetaken": "1797263439000",
                     "fileType": 1, "isHwFavorite": 1, "cloudPath": "/2_aaa"},
                    {"localMediaId": "lid-2", "uniqueId": "uid-2",
                     "albumId": "default-album-1", "datetaken": "1797263397000",
                     "fileType": 1, "isHwFavorite": 0, "cloudPath": "/2_bbb"},
                ], "hasNext": True, "currentNum": 0,
            }}).encode())
        return (200, json.dumps({"code": 0, "data": {
            "itemList": [], "hasNext": False, "currentNum": 20,
        }}).encode())
    return (200, b'{"code":0,"data":[]}')


_MOCK_STATE: dict = {"challenge": False}


def _mock_post_route(url: str, body: bytes) -> tuple[int, bytes]:
    """POST 路由（session 桩用）：statInfo / queryFileDetail。"""
    if _MOCK_STATE.get("challenge"):
        return (403, json.dumps(
            {"code": 40014, "desc": "User Need two factor authentication"}
        ).encode())
    if "statInfo" in url:
        assert body == b"[]", f"statInfo body 应为空数组，实际: {body!r}"
        return (200, json.dumps({"code": 0, "data": {
            "photoNum": 2, "videoNum": 0, "photoFavNum": 1,
            "videoFavNum": 0, "currentTime": 1797610025590,
        }}).encode())
    if "queryFileDetail" in url:
        payload = json.loads(body)
        assert payload.get("localMediaIdList") == ["lid-1"]
        return (200, json.dumps({"code": 0, "data": [{
            "displayName": "IMG_20261214_235040.jpg", "size": "1982585",
            "resolution": "3072x4096", "hash": "0e19ad06e1d9",
            "cloudPath": "/sync/gallery/xxx/1_0e19ad06",
        }]}).encode())
    return (404, b"{}")


class _GalleryHandler(BaseHTTPRequestHandler):
    """mock 荣耀图库服务（HTTP 服务形态备用）。"""

    def _send(self, code: int, body: bytes):
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        code, body = _mock_route(self.path)
        self._send(code, body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(length) if length else b""
        if "statInfo" in self.path:
            # 断言空数组 body 形态（增补九定案）
            assert raw == b"[]", f"statInfo body 应为空数组，实际: {raw!r}"
            return self._send(200, json.dumps({"code": 0, "data": {
                "photoNum": 2, "videoNum": 0, "photoFavNum": 1,
                "videoFavNum": 0, "currentTime": 1797610025590,
            }}).encode())
        if "queryFileDetail" in self.path:
            payload = json.loads(raw)
            assert payload.get("localMediaIdList") == ["lid-1"]
            return self._send(200, json.dumps({"code": 0, "data": [{
                "displayName": "IMG_20261214_235040.jpg", "size": "1982585",
                "resolution": "3072x4096", "hash": "0e19ad06e1d9",
                "cloudPath": "/sync/gallery/xxx/1_0e19ad06",
            }]}).encode())
        return self._send(404, b"{}")

    def log_message(self, *args):
        pass


class _Session:
    def __init__(self):
        self.csrf_token = "csrf-t582"
        opener = MagicMock()
        opener.open.side_effect = self._open
        self._opener = opener

    def _open(self, req, timeout=30):
        url = req.full_url
        if req.get_method() == "POST":
            code, body = _mock_post_route(url, req.data or b"")
        else:
            code, body = _mock_route(url)
        if code >= 400:
            raise urllib.error.HTTPError(url, code, "err", {},
                                         io.BytesIO(body))
        return _Resp(body)


class TestGalleryClient(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.base = "http://127.0.0.1:1"
        cls._old_portal = hc.PORTAL_BASE
        hc.PORTAL_BASE = cls.base
        hc.FILEPROXY_BASE = "https://fileproxy-drcn.cloud.honor.com"

    @classmethod
    def tearDownClass(cls):
        hc.PORTAL_BASE = cls._old_portal

    def setUp(self):
        _MOCK_STATE["challenge"] = False
        self.sess = _Session()

    def test_list_albums_mapping(self):
        albums = gc.list_albums(self.sess)
        self.assertEqual(len(albums), 2)
        a1 = albums[0]
        self.assertEqual(a1.album_id, "default-album-200--1646566052-1797263310486")
        self.assertEqual(a1.name, "测试1")
        self.assertFalse(a1.is_virtual)
        # default-album-1 = 所有照片虚拟相册
        a2 = albums[1]
        self.assertEqual(a2.album_id, "default-album-1")
        self.assertTrue(a2.is_virtual)

    def test_date_groups(self):
        groups = gc.date_groups(self.sess)
        self.assertEqual(len(groups), 2)
        self.assertEqual(groups[0]["date"], "2026-12-14")
        self.assertEqual(groups[0]["photoNum"], 2)

    def test_list_files_by_date_mapping(self):
        res = gc.list_files_by_date(self.sess, "2026-12-14", current_num=0, count=20)
        self.assertTrue(res["has_next"])
        items = res["items"]
        self.assertEqual(len(items), 2)
        it1 = items[0]
        self.assertEqual(it1.unique_id, "uid-1")
        self.assertEqual(it1.album_id, "default-album-200--x")
        self.assertEqual(it1.file_type, "1")
        self.assertEqual(it1.create_time_ms, 1797263439000)
        self.assertEqual(it1.is_fav, 1)
        # 相册外照片（default-album-1）
        self.assertEqual(items[1].album_id, "default-album-1")
        self.assertEqual(items[1].is_fav, 0)

    def test_pagination_terminates(self):
        """分页：currentNum=0 hasNext=true → 翻到 currentNum=20 空列表 hasNext=false。"""
        res = gc.list_files_by_date(self.sess, "2026-12-14", current_num=20, count=20)
        self.assertEqual(res["items"], [])
        self.assertFalse(res["has_next"])

    def test_file_detail(self):
        d = gc.file_detail(self.sess, "lid-1", "uid-1")
        self.assertEqual(d["name"], "IMG_20261214_235040.jpg")
        self.assertEqual(d["size"], 1982585)
        self.assertIn("1_", d["cloud_path"])  # 原图前缀
        self.assertEqual(d["hash"], "0e19ad06e1d9")

    def test_gallery_stats(self):
        stats = gc.gallery_stats(self.sess)
        self.assertEqual(stats["photo_num"], 2)
        self.assertEqual(stats["photo_fav_num"], 1)
        self.assertEqual(stats["current_time_ms"], 1797610025590)

    def test_challenge_403_raises(self):
        """40014 统一转挑战错误上抛。"""
        _MOCK_STATE["challenge"] = True
        with self.assertRaises(HonorGalleryAuthChallengeError):
            gc.list_albums(self.sess)
        with self.assertRaises(HonorGalleryAuthChallengeError):
            gc.list_files_by_date(self.sess, "2026-12-14")
        with self.assertRaises(HonorGalleryAuthChallengeError):
            gc.file_detail(self.sess, "lid-1", "uid-1")

    def test_fileproxy_url_domain(self):
        """下载域名 = fileproxy-drcn.cloud.honor.com（增补九修正）。"""
        url = gc.fileproxy_download_url("/sync/gallery/x/1_abc", "IMG.jpg")
        self.assertTrue(url.startswith("https://fileproxy-drcn.cloud.honor.com/"))
        self.assertIn("cloudPath=%2Fsync%2Fgallery%2Fx%2F1_abc", url)
        self.assertIn("fileName=IMG.jpg", url)


if __name__ == "__main__":
    unittest.main()
