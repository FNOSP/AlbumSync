#!/usr/bin/env python3
"""T62.2 荣耀 cURL 导入测试（华为同款保底通道）。

覆盖：cURL cookie 解析 / hc_CSRF_Token 校验 / 心跳探活 / 策略层落盘 /
能力声明。心跳用本地 HTTP server（不触网）。
"""
from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import crypto_box

_HERE = Path(__file__).resolve().parent
_APP_SERVER = _HERE.parent / "app" / "server"
sys.path.insert(0, str(_APP_SERVER))

from hwcloudpd.models import AuthExpiredError  # noqa: E402
from providers.honor import cas_client as hc  # noqa: E402
from providers.honor import portal_session as ps  # noqa: E402
from providers.honor import HonorAuthStrategy  # noqa: E402
from providers.honor import HONOR_CAPABILITIES  # noqa: E402

TEST_HOST = "127.0.0.1"
ACCOUNT = "13458694456"


def _make_handler(payload: dict, *, code: int = 200):
    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            body = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            pass
    return H


_SAMPLE_CURL = (
    "curl 'https://cloud.honor.com/home?langCode=zh-cn' \\\n"
    "  -H 'cookie: hc_CSRF_Token=CSRF123; cloudHonor-agw-cookie=GW; "
    "CASTGC=TGT-X; hc_loginID=U1' \\\n"
    "  -H 'user-agent: Mozilla/5.0 Chrome/131.0.0.0' \\\n"
    "  --compressed"
)


class TestImportCurlParsing(unittest.TestCase):
    def _patch_portal(self, base: str):
        orig = ps.PORTAL_BASE
        original_hc = hc.PORTAL_BASE
        ps.PORTAL_BASE = base
        hc.PORTAL_BASE = base
        self.addCleanup(setattr, ps, "PORTAL_BASE", orig)
        self.addCleanup(setattr, hc, "PORTAL_BASE", original_hc)

    def test_parse_extracts_cookies(self):
        portal = ps.import_curl_session(_SAMPLE_CURL, probe=False)
        self.assertEqual(portal.csrf_token, "CSRF123")
        self.assertIn("cloudHonor-agw-cookie", portal.cookies)
        self.assertIn("CASTGC", portal.cookies)
        self.assertTrue(portal.has_tgt)

    def test_missing_csrf_rejected(self):
        curl = "curl 'https://cloud.honor.com/home' -H 'cookie: a=1; b=2'"
        with self.assertRaises(ps.HonorPortalSessionError) as ctx:
            ps.import_curl_session(curl, probe=False)
        self.assertIn("hc_CSRF_Token", str(ctx.exception))

    def test_empty_curl_rejected(self):
        with self.assertRaises(ps.HonorPortalSessionError):
            ps.import_curl_session("", probe=False)

    def test_b_cookie_form_supported(self):
        curl = "curl 'https://cloud.honor.com/home' -b 'hc_CSRF_Token=ABC; k=v'"
        portal = ps.import_curl_session(curl, probe=False)
        self.assertEqual(portal.csrf_token, "ABC")

    def test_probe_success_sets_user_id(self):
        srv = ThreadingHTTPServer(
            (TEST_HOST, 0),
            _make_handler({"code": 0, "data": {"userId": "HONOR-UID-9"}}),
        )
        self.addCleanup(srv.server_close)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        self.addCleanup(srv.shutdown)
        self._patch_portal(f"http://{TEST_HOST}:{srv.server_port}")
        portal = ps.import_curl_session(_SAMPLE_CURL, probe=True)
        self.assertEqual(portal.user_id, "HONOR-UID-9")

    def test_probe_bool_data_payload(self):
        # 实测荣耀心跳返回 {"code":0,"data":true}——data 非 dict，不应崩
        srv = ThreadingHTTPServer(
            (TEST_HOST, 0),
            _make_handler({"code": 0, "desc": "success", "data": True}),
        )
        self.addCleanup(srv.server_close)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        self.addCleanup(srv.shutdown)
        self._patch_portal(f"http://{TEST_HOST}:{srv.server_port}")
        portal = ps.import_curl_session(_SAMPLE_CURL, probe=True, user_id=ACCOUNT)
        self.assertEqual(portal.user_id, ACCOUNT)  # bool 时由账号兜底

    def test_probe_failure_raises(self):
        srv = ThreadingHTTPServer(
            (TEST_HOST, 0),
            _make_handler({"code": 401, "desc": "expired"}),
        )
        self.addCleanup(srv.server_close)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        self.addCleanup(srv.shutdown)
        self._patch_portal(f"http://{TEST_HOST}:{srv.server_port}")
        with self.assertRaises(ps.HonorPortalSessionError) as ctx:
            ps.import_curl_session(_SAMPLE_CURL, probe=True)
        self.assertIn("401", str(ctx.exception))


class TestStrategyImportSession(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="honor-curl-import-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.key = crypto_box.load_or_create_key(self.tmp / "secret.key")

    def _strategy(self):
        class FakeMgr:
            config_dir = self.tmp
        return HonorAuthStrategy(
            FakeMgr(),
            {"id": ACCOUNT, "username": ACCOUNT},
            config_dir=self.tmp,
            secret_key_fn=lambda: self.key,
        )

    def test_import_persists_and_loads(self):
        strat = self._strategy()
        # probe=False 路径：直接 patch import_curl_session 避免网络
        import unittest.mock as mock
        fake_portal = ps.HonorPortalSession(
            {"hc_CSRF_Token": "c", "CASTGC": "t"}, "c", user_id=ACCOUNT,
        )
        with mock.patch("providers.honor.import_curl_session", return_value=fake_portal):
            portal = strat.import_session("curl -b 'hc_CSRF_Token=c' url")
        self.assertEqual(portal.user_id, ACCOUNT)
        # 落盘文件存在且可加载
        loaded = strat.get_session_if_present()
        self.assertIsNotNone(loaded)
        self.assertEqual(loaded.csrf_token, "c")
        self.assertTrue(loaded.has_tgt)

    def test_import_failure_wraps_as_auth_expired(self):
        strat = self._strategy()
        import unittest.mock as mock
        with mock.patch(
            "providers.honor.import_curl_session",
            side_effect=ps.HonorPortalSessionError("bad curl"),
        ):
            with self.assertRaises(AuthExpiredError) as ctx:
                strat.import_session("garbage")
        self.assertIn("bad curl", str(ctx.exception))

    def test_capability_enabled(self):
        self.assertTrue(HONOR_CAPABILITIES.supports_curl_import)


if __name__ == "__main__":
    unittest.main()
