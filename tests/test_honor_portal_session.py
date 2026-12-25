#!/usr/bin/env python3
"""T57.4 单测：回调闭环 + 门户会话落地（mock 回调链 + crypto_box 加密落盘）。

场景：
- 成功链：callbackURL 302 → home → 心跳 200 code=0 → portal.json 落盘可解密
- 心跳 401 → 不落盘 + HonorPortalSessionError
- updateTrustBrowser 500 → 流程仍成功（容错）
- load：文件不存在 → None；正常 round-trip
"""
from __future__ import annotations

import json
import shutil
import sys
import tempfile
import threading
import unittest
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "app" / "server"))

from providers.honor import cas_client as hc  # noqa: E402
from providers.honor import portal_session as ps  # noqa: E402
from providers.honor.cas_client import HonorCasSession  # noqa: E402
from providers.honor.portal_session import HonorPortalSessionError  # noqa: E402
import crypto_box  # noqa: E402

TEST_HOST = "127.0.0.1"
ACCOUNT = "13800000000"
CSRF = "test-csrf-token-abc"


def _seed_portal_cookies(sess: HonorCasSession) -> None:
    """直接往会话 jar 里塞门户 cookie（模拟回调链已种）。"""
    import http.cookiejar
    for name, value, domain, path in [
        (ps.PORTAL_CSRF_COOKIE, CSRF, "cloud.honor.com", "/"),
        ("honor-agw-cookie", "agw1", ".cloud.hihonor.com", "/"),
    ]:
        sess.cookies.set_cookie(
            http.cookiejar.Cookie(
                version=0, name=name, value=value,
                port=None, port_specified=False,
                domain=domain, domain_specified=True,
                domain_initial_dot=domain.startswith("."),
                path=path, path_specified=True,
                secure=True, expires=None, discard=True,
                comment=None, comment_url=None, rest={}, rfc2109=False,
            )
        )


def _make_handler(mode: str):
    """mode: ok / hb_401 / trust_500 / no_csrf（回调不种 cookie 用 no_csrf，由测试侧不 seed）。

    路由：
    /callback            → 302 → /home（ok 模式）
    /home                → 200 空页
    /portal/authorization/heartBeatCheck → 200 {code:0} 或 401 {code:40025}
    /CAS/IDM_W/ajaxHandler/updateTrustBrowser → 200 ok 或 500（trust_500）
    """

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            path = urllib.parse.urlparse(self.path).path
            if path == "/callback":
                loc = f"http://{TEST_HOST}:{self.server.server_port}/home"
                self.send_response(302)
                self.send_header("Location", loc)
                self.send_header("Set-Cookie", f"{ps.PORTAL_CSRF_COOKIE}={CSRF}; Path=/")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if path == "/home":
                self._send(200, b"<html>home</html>", "text/html")
                return
            if path == ps.PORTAL_HEARTBEAT_PATH:
                if mode == "hb_401":
                    self._send(401, json.dumps({"code": 40025, "desc": "Wrong csrfToken"}).encode(), "application/json")
                else:
                    self._send(200, json.dumps(
                        {"code": 0, "desc": "success", "data": {"userId": "300012345"}}
                    ).encode(), "application/json")
                return
            self._send(404, b"not found", "text/plain")

        def do_POST(self):
            path = urllib.parse.urlparse(self.path).path
            if path.endswith("/updateTrustBrowser"):
                if mode == "trust_500":
                    self._send(500, b"boom", "text/plain")
                    return
                self._send(200, json.dumps({"isSuccess": 1}).encode(), "application/json")
                return
            self._send(404, b"not found", "text/plain")

        def _send(self, code: int, body: bytes, ctype: str):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if body:
                self.wfile.write(body)

        def log_message(self, *args):
            pass

    return _Handler


class TestPortalSession(unittest.TestCase):
    def _start_server(self, mode: str = "ok") -> str:
        srv = ThreadingHTTPServer((TEST_HOST, 0), _make_handler(mode))
        self.addCleanup(srv.server_close)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        self.addCleanup(srv.shutdown)
        return f"http://{TEST_HOST}:{srv.server_port}"

    def _patch(self, base: str) -> None:
        orig_portal = ps.PORTAL_BASE
        ps.PORTAL_BASE = base
        self.addCleanup(setattr, ps, "PORTAL_BASE", orig_portal)
        orig_ajax = hc.CAS_AJAX_BASE
        hc.CAS_AJAX_BASE = base + "/CAS/IDM_W/ajaxHandler/"
        self.addCleanup(setattr, hc, "CAS_AJAX_BASE", orig_ajax)

    def _session(self) -> HonorCasSession:
        sess = HonorCasSession()
        sess.page_token = "tok123"
        sess.page_token_key = "key456"
        sess.service = "https://hnoauth-login-drcn.cloud.hihonor.com/oauth2/v3/login?x=1"
        return sess

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="honor-t574-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.key = crypto_box.load_or_create_key(self.tmp / "secret.key")

    def test_success_chain_lands_portal_session(self):
        base = self._start_server("ok")
        self._patch(base)
        sess = self._session()
        portal = ps.complete_login(sess, base + "/callback")
        self.assertEqual(portal.csrf_token, CSRF)
        self.assertEqual(portal.user_id, "300012345")
        self.assertIn(ps.PORTAL_CSRF_COOKIE, portal.cookies)

        # 落盘 + 读回 round-trip
        fname = ps.portal_session_filename(ACCOUNT)
        path = self.tmp / fname
        ps.save_portal_session(portal, path, key=self.key, account_id=ACCOUNT)
        self.assertTrue(path.exists())
        restored = ps.load_portal_session(path, key=self.key, account_id=ACCOUNT)
        self.assertIsNotNone(restored)
        self.assertEqual(restored.csrf_token, CSRF)
        self.assertEqual(restored.user_id, "300012345")
        self.assertEqual(restored.cookies, portal.cookies)
        # 密文不包含明文 csrf（加密有效）
        raw = path.read_text(encoding="utf-8")
        self.assertNotIn(CSRF, raw)

    def test_heartbeat_401_rejects(self):
        base = self._start_server("hb_401")
        self._patch(base)
        sess = self._session()
        with self.assertRaises(HonorPortalSessionError) as ctx:
            ps.complete_login(sess, base + "/callback")
        self.assertIn("心跳", str(ctx.exception))

    def test_trust_browser_failure_tolerated(self):
        base = self._start_server("trust_500")
        self._patch(base)
        sess = self._session()
        portal = ps.complete_login(sess, base + "/callback")  # 不应抛
        self.assertEqual(portal.csrf_token, CSRF)

    def test_callback_off_portal_domain_rejected(self):
        base = self._start_server("ok")
        self._patch(base)
        sess = self._session()
        # 把 PORTAL_BASE 指向一个不相干的域，回调落本地 → final_url 不含该域
        orig_portal = ps.PORTAL_BASE
        ps.PORTAL_BASE = "https://elsewhere.example.com"
        self.addCleanup(setattr, ps, "PORTAL_BASE", orig_portal)
        with self.assertRaises(HonorPortalSessionError) as ctx:
            ps.complete_login(sess, base + "/callback")
        self.assertIn("门户域", str(ctx.exception))

    def test_load_missing_file_returns_none(self):
        self.assertIsNone(
            ps.load_portal_session(self.tmp / "nope.json", key=self.key, account_id=ACCOUNT)
        )

    def test_filename_convention(self):
        self.assertEqual(ps.portal_session_filename(ACCOUNT), f"honor_{ACCOUNT}_portal.json")
        self.assertEqual(ps.portal_session_filename(""), "honor_default_portal.json")


# ---------------------------------------------------------------------------
# T57.8a：TGT 感知 + 会话 schema v2
# ---------------------------------------------------------------------------

class TestTgtAwareness(unittest.TestCase):
    """TGT 检测、has_tgt 语义、落盘字段与 v1 兼容。"""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="honor-t578a-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.key = crypto_box.load_or_create_key(self.tmp / "secret.key")

    def test_scan_tgt_detects_castgc(self):
        cookies = {"hc_CSRF_Token": "x", "CASTGC": "tgt-value", "JSESSIONID": "j"}
        names = ps._scan_tgt_cookie_names(cookies)
        self.assertEqual(names, ["CASTGC"])

    def test_scan_tgt_empty_without_castgc(self):
        cookies = {"hc_CSRF_Token": "x", "JSESSIONID": "j"}
        self.assertEqual(ps._scan_tgt_cookie_names(cookies), [])

    def test_scan_tgt_ignores_empty_value(self):
        cookies = {"CASTGC": ""}
        self.assertEqual(ps._scan_tgt_cookie_names(cookies), [])

    def test_session_has_tgt_property(self):
        with_tgt = ps.HonorPortalSession({"CASTGC": "v"}, "csrf")
        without = ps.HonorPortalSession({"hc_CSRF_Token": "v"}, "csrf")
        self.assertTrue(with_tgt.has_tgt)
        self.assertFalse(without.has_tgt)

    def test_roundtrip_preserves_tgt_names(self):
        portal = ps.HonorPortalSession(
            {"CASTGC": "tgt", "hc_CSRF_Token": "c"}, "c", user_id="u",
            tgt_cookie_names=["CASTGC"],
        )
        path = self.tmp / ps.portal_session_filename(ACCOUNT)
        ps.save_portal_session(portal, path, key=self.key, account_id=ACCOUNT)
        restored = ps.load_portal_session(path, key=self.key, account_id=ACCOUNT)
        self.assertEqual(restored.tgt_cookie_names, ["CASTGC"])
        self.assertTrue(restored.has_tgt)

    def test_v1_file_loads_without_tgt_field(self):
        # 手工构造 v1 payload（无 tgt_cookie_names）→ 读入自检 cookies
        portal = ps.HonorPortalSession(
            {"CASTGC": "tgt", "hc_CSRF_Token": "c"}, "c", user_id="u",
        )
        payload = {
            "v": 1,
            "cookies": portal.cookies,
            "csrf_token": portal.csrf_token,
            "user_id": portal.user_id,
            "created_at": portal.created_at,
        }
        import crypto_box as _cb
        envelope = _cb.seal_text(
            self.key, json.dumps(payload, ensure_ascii=False),
            aad=ps.PORTAL_AAD_PREFIX + ACCOUNT,
        )
        path = self.tmp / "v1_session.json"
        path.write_text(json.dumps(envelope), encoding="utf-8")
        restored = ps.load_portal_session(path, key=self.key, account_id=ACCOUNT)
        # v1 无字段 → 回落自检 cookies，发现 CASTGC
        self.assertEqual(restored.tgt_cookie_names, ["CASTGC"])
        self.assertTrue(restored.has_tgt)

    def test_v1_file_without_tgt_cookie_no_tgt(self):
        payload = {
            "v": 1, "cookies": {"hc_CSRF_Token": "c"},
            "csrf_token": "c", "user_id": "", "created_at": 1.0,
        }
        import crypto_box as _cb
        envelope = _cb.seal_text(
            self.key, json.dumps(payload, ensure_ascii=False),
            aad=ps.PORTAL_AAD_PREFIX + ACCOUNT,
        )
        path = self.tmp / "v1_no_tgt.json"
        path.write_text(json.dumps(envelope), encoding="utf-8")
        restored = ps.load_portal_session(path, key=self.key, account_id=ACCOUNT)
        self.assertFalse(restored.has_tgt)


class TestPortalSessionOpener(unittest.TestCase):
    """T62.1：真实落盘会话必须自带 opener（图库 API 依赖，非 Fake 才能发现）。"""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="honor-opener-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.key = crypto_box.load_or_create_key(self.tmp / "secret.key")

    def test_fresh_session_has_opener(self):
        portal = ps.HonorPortalSession(
            {"hc_CSRF_Token": "c", "cloudHonor-agw-cookie": "gw"}, "c",
        )
        self.assertIsNotNone(portal._opener)
        self.assertTrue(hasattr(portal._opener, "open"))

    def test_loaded_session_has_opener(self):
        # 落盘 → 加载（真实路径，无 Fake）→ opener 仍可用
        portal = ps.HonorPortalSession(
            {"hc_CSRF_Token": "c", "cloudHonor-agw-cookie": "gw"}, "c",
            user_id="u",
        )
        path = self.tmp / ps.portal_session_filename(ACCOUNT)
        ps.save_portal_session(portal, path, key=self.key, account_id=ACCOUNT)
        restored = ps.load_portal_session(path, key=self.key, account_id=ACCOUNT)
        self.assertIsNotNone(restored._opener)
        self.assertTrue(hasattr(restored._opener, "open"))

    def test_opener_jar_has_portal_cookies_except_tgt(self):
        portal = ps.HonorPortalSession(
            {"hc_CSRF_Token": "c", "cloudHonor-agw-cookie": "gw",
             "CASTGC": "tgt-secret"}, "c",
        )
        # 从 opener 的 CookieProcessor 取出 jar 验证 cookie 注入
        jar = next(
            h for h in portal._opener.handlers
            if isinstance(h, urllib.request.HTTPCookieProcessor)
        ).cookiejar
        names = {c.name for c in jar}
        self.assertIn("hc_CSRF_Token", names)
        self.assertIn("cloudHonor-agw-cookie", names)
        self.assertNotIn("CASTGC", names)  # TGT 不留门户域

    def test_opener_setter_allows_injection(self):
        portal = ps.HonorPortalSession({}, "c")
        sentinel = object()
        portal._opener = sentinel
        self.assertIs(portal._opener, sentinel)


class TestCompleteLoginTgtDetection(unittest.TestCase):
    """complete_login 后 TGT 扫描（服务端种 CASTGC 的场景）。"""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="honor-t578a-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.key = crypto_box.load_or_create_key(self.tmp / "secret.key")

    def _start_server(self) -> str:
        srv = ThreadingHTTPServer((TEST_HOST, 0), _make_handler("ok"))
        self.addCleanup(srv.server_close)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        self.addCleanup(srv.shutdown)
        return f"http://{TEST_HOST}:{srv.server_port}"

    def _patch(self, base: str) -> None:
        orig_portal = ps.PORTAL_BASE
        ps.PORTAL_BASE = base
        self.addCleanup(setattr, ps, "PORTAL_BASE", orig_portal)
        orig_ajax = hc.CAS_AJAX_BASE
        hc.CAS_AJAX_BASE = base + "/CAS/IDM_W/ajaxHandler/"
        self.addCleanup(setattr, hc, "CAS_AJAX_BASE", orig_ajax)

    def _session_with_tgt(self) -> HonorCasSession:
        """带 CASTGC cookie 的 CAS 会话（模拟信任浏览器后服务端种 TGT）。"""
        sess = HonorCasSession()
        sess.page_token = "tok578"
        sess.page_token_key = "key578"
        import http.cookiejar
        for name, value, domain, path in [
            ("CASTGC", "TGT-SAMPLE", "hnid-drcn.cloud.hihonor.com", "/CAS"),
            (ps.PORTAL_CSRF_COOKIE, CSRF, "cloud.honor.com", "/"),
        ]:
            sess.cookies.set_cookie(
                http.cookiejar.Cookie(
                    version=0, name=name, value=value,
                    port=None, port_specified=False,
                    domain=domain, domain_specified=True,
                    domain_initial_dot=domain.startswith("."),
                    path=path, path_specified=True,
                    secure=True, expires=None, discard=True,
                    comment=None, comment_url=None, rest={}, rfc2109=False,
                )
            )
        return sess

    def test_complete_login_reports_tgt(self):
        base = self._start_server()
        self._patch(base)
        sess = self._session_with_tgt()
        portal = ps.complete_login(sess, base + "/callback")
        self.assertTrue(portal.has_tgt)
        self.assertEqual(portal.tgt_cookie_names, ["CASTGC"])
        self.assertIn("CASTGC", portal.cookies)


if __name__ == "__main__":
    unittest.main()
