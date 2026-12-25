"""T58.3 Provider 数据面测试（HonorProvider 实装）。

场景：
1. list_albums 返回引擎 AlbumInfo 合规
2. download_to_part 落盘文件与 mock 内容一致
3. ProviderCapabilities 收藏过滤开
4. list_files date 维度（含相册外照片）+ album_id 兼容路径
5. 无会话 → 引导先登录
"""

from __future__ import annotations

import io
import json
import unittest
import urllib.error
from pathlib import Path
from tempfile import mkdtemp
from unittest.mock import MagicMock

from providers.honor import HONOR_CAPABILITIES, make_honor_provider
from providers.honor import cas_client as hc
from providers.honor import gallery_client as gc


class _Resp:
    def __init__(self, body: bytes):
        self._buf = io.BytesIO(body)

    def read(self, n: int = -1) -> bytes:
        return self._buf.read(n)

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


_MOCK_STATE: dict = {"challenge": False}


def _mock_route(path: str) -> tuple[int, bytes]:
    if _MOCK_STATE.get("challenge"):
        return (403, json.dumps(
            {"code": 40014, "desc": "User Need two factor authentication"}).encode())
    if "queryAlbum" in path:
        return (200, json.dumps({"code": 0, "data": [
            {"albumId": "default-album-200--abc", "albumName": "测试1"},
            {"albumId": "default-album-1", "albumName": "所有照片"},
        ]}).encode())
    if "queryFileInfo" in path:
        return (200, json.dumps({"code": 0, "data": {
            "itemList": [
                {"localMediaId": "lid-1", "uniqueId": "uid-1",
                 "albumId": "default-album-200--abc", "datetaken": "1797263439000",
                 "fileType": 1, "isHwFavorite": 1},
            ], "hasNext": False, "currentNum": 0,
        }}).encode())
    if "fileproxy" in path:
        # 原图字节流（JPEG 魔数 + 载荷）
        return (200, b"\xff\xd8\xff\xe0" + b"PHOTO-BYTES" * 100)
    return (200, b'{"code":0,"data":[]}')


class _Session:
    def __init__(self):
        self.csrf_token = "csrf-t583"
        opener = MagicMock()
        opener.open.side_effect = self._open
        self._opener = opener

    def _open(self, req, timeout=30):
        code, body = _mock_route(req.full_url)
        if code >= 400:
            raise urllib.error.HTTPError(req.full_url, code, "err", {},
                                         io.BytesIO(body))
        return _Resp(body)


class TestHonorProvider(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls._old = hc.PORTAL_BASE
        hc.PORTAL_BASE = "http://127.0.0.1:1"
        hc.FILEPROXY_BASE = "http://127.0.0.1:1/fileproxy"  # 走同 mock 路由

    @classmethod
    def tearDownClass(cls):
        hc.PORTAL_BASE = cls._old

    def setUp(self):
        _MOCK_STATE["challenge"] = False
        self.sess = _Session()
        self.auth_manager = MagicMock()
        self.auth_manager.active_honor_session = MagicMock(return_value=self.sess)
        self.provider = make_honor_provider(self.auth_manager, {"id": "acc-honor-t"})

    def test_list_albums_engine_compliant(self):
        albums = self.provider.list_albums()
        self.assertEqual(len(albums), 2)
        from hwcloudpd.models import AlbumInfo
        self.assertIsInstance(albums[0], AlbumInfo)
        self.assertEqual(albums[0].album_id, "default-album-200--abc")
        self.assertFalse(albums[0].is_virtual)
        self.assertTrue(albums[1].is_virtual)  # default-album-1

    def test_list_files_by_date(self):
        res = self.provider.list_files(date="2026-12-14")
        self.assertEqual(len(res["items"]), 1)
        it = res["items"][0]
        self.assertEqual(it.unique_id, "uid-1")
        self.assertEqual(it.file_type, "1")
        self.assertEqual(it.create_time_ms, 1797263439000)
        self.assertEqual(it.is_fav, 1)
        self.assertFalse(res["has_next"])

    def test_list_files_by_album_id(self):
        res = self.provider.list_files(album_id="default-album-200--abc")
        self.assertEqual(len(res["items"]), 1)

    def test_list_files_requires_param(self):
        with self.assertRaises(ValueError):
            self.provider.list_files()

    def test_download_to_part_writes_bytes(self):
        url = self.provider.get_download_url("/sync/gallery/x/1_abc", "IMG.jpg")
        part = Path(mkdtemp(prefix="t583-")) / "photo.aspart"
        res = self.provider.download_to_part(url, part)
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["size"], 4 + len(b"PHOTO-BYTES") * 100)
        data = part.read_bytes()
        self.assertEqual(data[:4], b"\xff\xd8\xff\xe0")  # JPEG 魔数
        self.assertIn(b"PHOTO-BYTES", data)

    def test_download_url_form(self):
        url = self.provider.get_download_url("/sync/gallery/x/1_abc", "IMG.jpg")
        self.assertIn("/fileproxy/files/content?cloudPath=", url)
        self.assertIn("fileName=IMG.jpg", url)

    def test_capabilities_favorites_on(self):
        caps = HONOR_CAPABILITIES.to_dict()
        self.assertTrue(caps["supports_favorites_filter"])

    def test_no_session_guides_login(self):
        am = MagicMock()
        am.active_honor_session = MagicMock(return_value=None)
        provider = make_honor_provider(am, {"id": "acc-x"})
        with self.assertRaises(Exception) as ctx:
            provider.list_albums()
        self.assertIn("登录", str(ctx.exception))

    def test_heartbeat_check(self):
        # 门户会话在 → heartbeat（mock 路由 200）
        self.assertTrue(self.provider.heartbeat_check())


if __name__ == "__main__":
    unittest.main()
