#!/usr/bin/env python3
"""T57.1 单测：荣耀 CAS 客户端骨架（三步链 + 令牌提取 + 会话序列化）。

本地起 ThreadingHTTPServer 模拟 CAS 链三步响应，验证：
- authorize → signin 提取
- remoteLogin 302 → loginAuth 跟随
- pageToken/pageTokenKey/casPageFlowID/service/displayCaptchaType 提取
- HonorCasSession 序列化 round-trip（cookies + 令牌一致）
- 异常路径：302 缺 Location / 页面缺 pageToken → 带域名错误
"""
from __future__ import annotations

import json
import shutil
import sys
import tempfile
import threading
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "app" / "server"))

from providers.honor import cas_client as hc  # noqa: E402
from providers.honor.cas_client import (  # noqa: E402
    CaptchaRetryError,
    GeeTestRequiredError,
    HonorCaptchaError,
    HonorCasError,
    HonorCasSession,
)
from hwcloudpd.models import InvalidCredentialsError  # noqa: E402

TEST_HOST = "127.0.0.1"

PAGE_TOKEN = "e2cf8f2d643a88703fba1a2b3c4d5e6f"
PAGE_TOKEN_KEY = "86ac7c1d80e81d80e81c396a0484ff187c0e981ff671f69a4e2ad64ae235779a"
CAS_FLOW = "41f5940b-e1b6-4756-9e49-c09b3548a24b"
SERVICE_URL = "https://hnoauth-login-drcn.cloud.hihonor.com/oauth2/v3/login?access_type=offline&client_id=221000284"


def _authorize_page(signin_url: str) -> str:
    return f"""<!DOCTYPE html><html><head><title>Authorization</title></head><body>
<form id="formid" action="login" method="POST">
<input type="hidden" name="client_id" value="221000284"/>
<input type="hidden" name="flowID" value="588a7c16-76ed-4d59-9785-b3b3aa7a13bd"/>
</form>
<script language="javascript">
    var signin = '{signin_url}';
    var show = 'yes';
</script>
</body></html>"""


def _login_auth_page() -> str:
    # hnidConfigString 含 HTML 转义 JSON（pageTokenKey/displayCaptchaType/service）
    cfg = {
        "pageTokenKey": PAGE_TOKEN_KEY,
        "displayCaptchaType": "1",
        "currentSiteID": "1",
        "clientID": "221000284",
        "queryString": "?service=" + urllib.parse.quote(SERVICE_URL, safe=""),
    }
    import html as _h
    cfg_str = _h.escape(json.dumps(cfg, ensure_ascii=False))
    return f"""<!DOCTYPE html><html><head><title>login</title></head><body>
<script>var pageToken = "{PAGE_TOKEN}";</script>
<script>var casPageFlowID = "{CAS_FLOW}";</script>
<script>var hnidConfigString = "{cfg_str}";</script>
<div id="root"></div>
</body></html>"""


def _make_handler(mode: str):
    """mode: ok（完整链）/ no_signin（authorize 无 signin）/ no_page_token（loginAuth 缺令牌）。"""

    class _Handler(BaseHTTPRequestHandler):
        def _redirect(self, location: str) -> None:
            self.send_response(302)
            self.send_header("Location", location)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_GET(self):
            path = urllib.parse.urlparse(self.path).path
            if path.startswith("/oauth2/v3/authorize"):
                if mode == "no_signin":
                    body = "<html><body>no signin here</body></html>".encode()
                    self._send(200, body, "text/html")
                    return
                signin = (
                    "http://127.0.0.1:" + str(self.server.server_port)
                    + "/CAS/remoteLogin?service=" + urllib.parse.quote(SERVICE_URL, safe="")
                )
                self._send(200, _authorize_page(signin).encode(), "text/html")
                return
            if path.startswith("/CAS/remoteLogin"):
                if mode == "no_location":
                    self._send(302, b"", "text/html")  # 302 无 Location
                    return
                location = (
                    "http://127.0.0.1:" + str(self.server.server_port)
                    + "/CAS/portal/loginAuth.html?validated=true&sL=0&service="
                    + urllib.parse.quote(SERVICE_URL, safe="")
                )
                self._redirect(location)
                return
            if path.startswith("/CAS/portal/loginAuth"):
                if mode == "no_page_token":
                    body = "<html><body>tokenless page</body></html>".encode()
                    self._send(200, body, "text/html")
                    return
                body = _login_auth_page().encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Set-Cookie", f"JSESSIONID=SESS{mode}; Path=/CAS; HttpOnly")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self._send(404, b"not found", "text/plain")

        def _send(self, code: int, body: bytes, ctype: str):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if body:
                self.wfile.write(body)

        def log_message(self, *args):  # 静默
            pass

    return _Handler


class HonorCasClientTestBase(unittest.TestCase):
    def _start_server(self, mode: str = "ok") -> str:
        srv = ThreadingHTTPServer((TEST_HOST, 0), _make_handler(mode))
        self.addCleanup(srv.server_close)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        self.addCleanup(srv.shutdown)
        return f"http://{TEST_HOST}:{srv.server_port}"

    def _patch_urls(self, base: str) -> None:
        """把模块常量指向本地 mock 服务器。"""
        self._orig = {
            "OAUTH_AUTHORIZE_URL": hc.OAUTH_AUTHORIZE_URL,
        }
        hc.OAUTH_AUTHORIZE_URL = base + "/oauth2/v3/authorize"

        # remoteLogin/loginAuth URL 从 signin/Location 动态生成，无需 patch
        self.addCleanup(self._restore_urls)

    def _restore_urls(self) -> None:
        hc.OAUTH_AUTHORIZE_URL = self._orig["OAUTH_AUTHORIZE_URL"]


class TestStepChain(HonorCasClientTestBase):
    def test_full_chain_extracts_tokens(self):
        base = self._start_server("ok")
        self._patch_urls(base)
        sess = HonorCasSession()
        signin = hc.step1_authorize(sess)
        self.assertIn("/CAS/remoteLogin", signin)
        self.assertIn("service=", signin)

        login_auth_url = hc.step2_remote_login(sess, signin)
        self.assertIn("/CAS/portal/loginAuth", login_auth_url)

        hc.step3_parse_login_auth(sess, login_auth_url)
        self.assertEqual(sess.page_token, PAGE_TOKEN)
        self.assertEqual(sess.page_token_key, PAGE_TOKEN_KEY)
        self.assertEqual(sess.cas_page_flow_id, CAS_FLOW)
        self.assertEqual(sess.display_captcha_type, "1")
        self.assertTrue(sess.service.startswith("https://hnoauth"))
        self.assertIn("oauth2/v3/login", sess.service)
        # 登录页 URL 记录为全 URL（含查询串）
        self.assertIn("validated=true", sess.login_url)

    def test_start_cas_session_convenience(self):
        base = self._start_server("ok")
        self._patch_urls(base)
        sess = hc.start_cas_session()
        self.assertEqual(sess.page_token, PAGE_TOKEN)
        # cookie jar 捕获了 JSESSIONID（302/loginAuth 步 Set-Cookie）
        names = {c.name for c in sess.cookies}
        self.assertIn("JSESSIONID", names)


class TestSessionSerialization(unittest.TestCase):
    def test_round_trip_tokens_and_cookies(self):
        sess = HonorCasSession()
        sess.page_token = PAGE_TOKEN
        sess.page_token_key = PAGE_TOKEN_KEY
        sess.service = SERVICE_URL
        sess.display_captcha_type = "0"
        sess.cas_page_flow_id = CAS_FLOW
        raw = sess.to_json()
        restored = HonorCasSession.from_json(raw)
        self.assertEqual(restored.page_token, PAGE_TOKEN)
        self.assertEqual(restored.page_token_key, PAGE_TOKEN_KEY)
        self.assertEqual(restored.service, SERVICE_URL)
        self.assertEqual(restored.display_captcha_type, "0")
        self.assertEqual(restored.cas_page_flow_id, CAS_FLOW)
        # JSON 可二次编码（落盘安全）
        json.loads(raw)

    def test_round_trip_with_cookies(self):
        import http.cookiejar
        sess = HonorCasSession()
        sess.cookies.set_cookie(
            http.cookiejar.Cookie(
                version=0, name="JSESSIONID", value="ABC123",
                port=None, port_specified=False,
                domain="hnid-drcn.cloud.hihonor.com", domain_specified=True,
                domain_initial_dot=False,
                path="/CAS", path_specified=True,
                secure=True, expires=None, discard=True,
                comment=None, comment_url=None, rest={}, rfc2109=False,
            )
        )
        restored = HonorCasSession.from_json(sess.to_json())
        got = {c.name: c.value for c in restored.cookies}
        self.assertEqual(got.get("JSESSIONID"), "ABC123")

    def test_ttl_expiry(self):
        sess = HonorCasSession()
        self.assertFalse(sess.is_expired())
        sess.created_at -= 301
        self.assertTrue(sess.is_expired())


class TestErrorPaths(HonorCasClientTestBase):
    def test_missing_signin_raises_with_host(self):
        base = self._start_server("no_signin")
        self._patch_urls(base)
        sess = HonorCasSession()
        with self.assertRaises(HonorCasError) as ctx:
            hc.step1_authorize(sess)
        self.assertIn("signin", str(ctx.exception))
        self.assertIn("127.0.0.1", str(ctx.exception))

    def test_missing_page_token_raises(self):
        base = self._start_server("no_page_token")
        self._patch_urls(base)
        sess = HonorCasSession()
        with self.assertRaises(HonorCasError) as ctx:
            hc.step3_parse_login_auth(sess, base + "/CAS/portal/loginAuth.html")
        self.assertIn("pageToken", str(ctx.exception))


# ---------------------------------------------------------------------------
# T57.2：验证码获取与刷新
# ---------------------------------------------------------------------------

# 1x1 透明 PNG（合法魔数，模拟验证码图片样张）
_PNG_1PX = bytes.fromhex(
    "89504e470d0a1a0a0000000d4948445200000001000000010806000000"
    "1f15c4890000000d49444154789c626001000000050001fa"
    "b5b5e60000000049454e44ae426082"
)


class _CaptchaHandler(BaseHTTPRequestHandler):
    """验证码 mock：/CAS/authCodeImage 返回 PNG 或 HTML 错误页（由 mode 控制）。"""

    mode = "png"

    def do_GET(self):
        path = urllib.parse.urlparse(self.path).path
        if path == "/CAS/authCodeImage":
            if self.mode == "html_error":
                body = b"<html><body>error page</body></html>"
                self._send(200, body, "text/html")
                return
            # 返回真 PNG（1x1）
            self._send(200, _PNG_1PX, "image/png")
            return
        self._send(404, b"not found", "text/plain")

    def _send(self, code: int, body: bytes, ctype: str):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def log_message(self, *args):  # 静默
        pass


class TestCaptchaFetch(unittest.TestCase):
    def _start_server(self, mode: str) -> tuple[str, _CaptchaHandler]:
        handler = type("H", (_CaptchaHandler,), {"mode": mode})
        srv = ThreadingHTTPServer((TEST_HOST, 0), handler)
        self.addCleanup(srv.server_close)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        self.addCleanup(srv.shutdown)
        return f"http://{TEST_HOST}:{srv.server_port}", handler

    def _patch_captcha_url(self, base: str) -> None:
        orig = hc.CAPTCHA_IMAGE_URL
        hc.CAPTCHA_IMAGE_URL = base + "/CAS/authCodeImage"
        self.addCleanup(setattr, hc, "CAPTCHA_IMAGE_URL", orig)

    def _session_with_token(self) -> HonorCasSession:
        sess = HonorCasSession()
        sess.page_token = PAGE_TOKEN
        return sess

    def test_fetch_returns_png_bytes_and_mime(self):
        base, _ = self._start_server("png")
        self._patch_captcha_url(base)
        data, mime = hc.fetch_captcha_image(self._session_with_token())
        self.assertTrue(data.startswith(b"\x89PNG"))
        self.assertIn("image/png", mime)

    def test_html_response_raises_captcha_error(self):
        base, _ = self._start_server("html_error")
        self._patch_captcha_url(base)
        with self.assertRaises(HonorCaptchaError) as ctx:
            hc.fetch_captcha_image(self._session_with_token())
        self.assertIn("非 PNG", str(ctx.exception))

    def test_fetch_without_session_token_rejected(self):
        base, _ = self._start_server("png")
        self._patch_captcha_url(base)
        with self.assertRaises(HonorCaptchaError) as ctx:
            hc.fetch_captcha_image(HonorCasSession())
        self.assertIn("未初始化", str(ctx.exception))

    def test_refresh_changes_timestamp_param(self):
        base, handler = self._start_server("png")
        self._patch_captcha_url(base)
        seen_ts: list[str] = []

        class _Recording(handler):  # 记录请求里的 _t 参数
            def do_GET(self):
                q = urllib.parse.urlparse(self.path).query
                params = dict(urllib.parse.parse_qsl(q))
                if "_t" in params:
                    seen_ts.append(params["_t"])
                super().do_GET()

        srv = ThreadingHTTPServer((TEST_HOST, 0), _Recording)
        self.addCleanup(srv.server_close)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        self.addCleanup(srv.shutdown)
        local_base = f"http://{TEST_HOST}:{srv.server_port}"
        orig = hc.CAPTCHA_IMAGE_URL
        hc.CAPTCHA_IMAGE_URL = local_base + "/CAS/authCodeImage"
        self.addCleanup(setattr, hc, "CAPTCHA_IMAGE_URL", orig)

        import time as _t
        sess = self._session_with_token()
        d1, _ = hc.fetch_captcha_image(sess)
        _t.sleep(0.002)
        d2, _ = hc.refresh_captcha(sess)
        self.assertEqual(len(seen_ts), 2)
        self.assertNotEqual(seen_ts[0], seen_ts[1], "刷新必须更换 _t 时间戳")
        self.assertTrue(d1.startswith(b"\x89PNG") and d2.startswith(b"\x89PNG"))


# ---------------------------------------------------------------------------
# T57.3：登录提交（chkRisk + jsRemoteLogin + 错误分类）
# ---------------------------------------------------------------------------

_CALLBACK = "https://hnoauth-login-drcn.cloud.hihonor.com/oauth2/v3/login?code=TESTCODE"


class _LoginAjaxHandler(BaseHTTPRequestHandler):
    """登录 mock：POST /CAS/IDM_W/ajaxHandler/{chkPreprocessV2,chkRisk,remoteLogin} 按 mode 返回。

    mode:
      success   → 预检/chkRisk 成功 + remoteLogin isSuccess=1 + callbackURL
      cred_err  → remoteLogin errorCode=10002083（凭据错）
      captcha   → remoteLogin errorCode=10000004（旧语义：验证码错可重试）
      geetest   → remoteLogin errorCode=70002086（极验路由，终态）
      ratelimit → remoteLogin errorCode=70002057（账号限流，T66.4）
      other     → remoteLogin errorCode=99999999（未分类风控）
      chk_fail  → chkRisk 抛 500（容错语义：登录仍应继续提交）
      pre_fail  → chkPreprocessV2 404（容错：预检失败不阻断）
    """

    mode = "success"

    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        params = dict(urllib.parse.parse_qsl(body, keep_blank_values=True))
        if path.endswith("/chkPreprocessV2"):
            self.server.last_pre_form = params
            if self.mode == "pre_fail":
                self._send(404, b"not found", "text/plain")
                return
            resp = {"captchaTransNo": "tn-0001", "captchaType": -1,
                    "isSuccess": 1}
            self._send(200, json.dumps(resp).encode(), "application/json")
            return
        if path.endswith("/chkRisk"):
            if self.mode == "chk_fail":
                self._send(500, b"server error", "text/plain")
                return
            resp = {"isSuccess": 1, "siteID": 1, "isNeedImageCode": 1,
                    "extInfo": "ABCD:EF01"}
            self._send(200, json.dumps(resp).encode(), "application/json")
            return
        if path.endswith("/remoteLogin"):
            # 记录收到的表单（供字段完整性断言）
            self.server.last_login_form = params
            if self.mode in ("success", "chk_fail", "pre_fail"):
                resp = {"isSuccess": 1, "callbackURL": _CALLBACK}
            elif self.mode == "cred_err":
                resp = {"isSuccess": 0, "errorCode": "10002083",
                        "errorDesc": "wrong password"}
            elif self.mode == "captcha":
                # T66.4 语义修正：10000004 = 极验/指纹失效（不再当验证码可重试）
                resp = {"isSuccess": 0, "errorCode": "10000004",
                        "errorDesc": "Illegal Operation"}
            elif self.mode == "geetest":
                resp = {"isSuccess": 0, "errorCode": "70002086",
                        "errorDesc": "geetest required"}
            elif self.mode == "ratelimit":
                resp = {"isSuccess": 0, "errorCode": "70002057",
                        "errorDesc": "Warning: try login too many times"}
            else:
                resp = {"isSuccess": 0, "errorCode": "99999999",
                        "errorDesc": "mystery risk"}
            self._send(200, json.dumps(resp).encode(), "application/json")
            return
        self._send(404, b"not found", "text/plain")

    def _send(self, code: int, body: bytes, ctype: str):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def log_message(self, *args):  # 静默
        pass


class TestSubmitLogin(unittest.TestCase):
    def _start_server(self, mode: str):
        handler = type("H", (_LoginAjaxHandler,), {"mode": mode})
        srv = ThreadingHTTPServer((TEST_HOST, 0), handler)
        srv.last_login_form = {}
        self.addCleanup(srv.server_close)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        self.addCleanup(srv.shutdown)
        return srv, f"http://{TEST_HOST}:{srv.server_port}"

    def _patch_ajax(self, base: str) -> None:
        orig = hc.CAS_AJAX_BASE
        hc.CAS_AJAX_BASE = base + "/CAS/IDM_W/ajaxHandler/"
        self.addCleanup(setattr, hc, "CAS_AJAX_BASE", orig)

    def _session(self) -> HonorCasSession:
        sess = HonorCasSession()
        sess.page_token = PAGE_TOKEN
        sess.page_token_key = PAGE_TOKEN_KEY
        sess.service = SERVICE_URL
        sess.login_url = hc.CAS_LOGIN_AUTH_URL
        return sess

    def test_success_returns_callback(self):
        srv, base = self._start_server("success")
        self._patch_ajax(base)
        cb = hc.submit_login(self._session(), "13800000000", "SECRET-PW", "8821")
        self.assertEqual(cb, _CALLBACK)
        # 表单字段完整性（T66.4 实测字段集）
        form = srv.last_login_form
        for key in ("loginUrl", "service", "userAccount", "password",
                    "captchaTransNo", "loginChannel", "reqClientType",
                    "isThirdBind", "hwmeta", "sL", "lang", "languageCode"):
            self.assertIn(key, form, f"登录表单缺字段 {key}")
        self.assertEqual(form["userAccount"], "13800000000")
        # V2 预检 transNo 透传
        self.assertEqual(form["captchaTransNo"], "tn-0001")
        self.assertEqual(form["hwmeta"], "")  # 未传指纹 = 空串（老形态兼容）

    def test_hwmeta_injection_passed_through(self):
        """T66.4：hwmeta 形参透传到 remoteLogin 表单。"""
        srv, base = self._start_server("success")
        self._patch_ajax(base)
        hc.submit_login(self._session(), "13800000000", "SECRET-PW", "8821",
                        hwmeta="HW_META_TOKEN_X")
        self.assertEqual(srv.last_login_form["hwmeta"], "HW_META_TOKEN_X")

    def test_preprocess_failure_tolerated(self):
        """chkPreprocessV2 404 → 容错继续（captchaTransNo 空）。"""
        srv, base = self._start_server("pre_fail")
        self._patch_ajax(base)
        cb = hc.submit_login(self._session(), "13800000000", "SECRET-PW", "8821")
        self.assertEqual(cb, _CALLBACK)
        self.assertEqual(srv.last_login_form.get("captchaTransNo"), "")

    def test_nested_error_code_extracted(self):
        """T66.8a：remoteLogin 真实错误码嵌在 errorDesc JSON 内（顶层 10000400）。"""
        import json as _j
        from unittest.mock import patch as _p
        with _p.object(hc, "_post_cas_ajax", side_effect=[
            {},  # chkRisk
            {"isSuccess": 0, "errorCode": "10000400",
             "errorDesc": _j.dumps({"errorCode": "70002003", "errorDesc": "x"})},
        ]), _p.object(hc.HonorCasSession, "post_form",
                      return_value=(200, "", _j.dumps(
                          {"isSuccess": 1, "captchaTransNo": "tn"}))):
            with self.assertRaises(InvalidCredentialsError):
                hc.submit_login(self._session(), "13800000000", "pw", "8821",
                                hwmeta="HWMETA")

    def test_page_token_header_defaults_to_session(self):
        """T66.8a：_post_cas_ajax 的 Page-Token 缺省取 sess.page_token。"""
        captured = {}
        sess = self._session()
        orig_post = sess.post_form
        def spy(url, form, headers=None, **kw):
            captured.update(headers or {})
            return 200, "", "{}"
        sess.post_form = spy
        hc._post_cas_ajax(sess, "remoteLogin", {"userAccount": "x"})
        self.assertEqual(captured.get("Page-Token"), PAGE_TOKEN)

    def test_credentials_error_raises(self):
        _srv, base = self._start_server("cred_err")
        self._patch_ajax(base)
        with self.assertRaises(InvalidCredentialsError) as ctx:
            hc.submit_login(self._session(), "13800000000", "SECRET-PW", "8821")
        self.assertIn("10002083", str(ctx.exception))

    def test_rate_limited_raises_backoff_hint(self):
        """T66.4：70002057 → LoginRateLimitedError（退避提示）。"""
        _srv, base = self._start_server("ratelimit")
        self._patch_ajax(base)
        with self.assertRaises(hc.LoginRateLimitedError) as ctx:
            hc.submit_login(self._session(), "13800000000", "SECRET-PW", "8821")
        self.assertIn("30 分钟", str(ctx.exception))

    def test_10000004_is_geetest_semantics(self):
        """T66.4 语义修正：10000004 = 极验（指纹缺失/失效），非验证码可重试。"""
        _srv, base = self._start_server("captcha")
        self._patch_ajax(base)
        with self.assertRaises(GeeTestRequiredError):
            hc.submit_login(self._session(), "13800000000", "SECRET-PW", "0000")

    def test_geetest_routes_to_terminal_guide(self):
        _srv, base = self._start_server("geetest")
        self._patch_ajax(base)
        with self.assertRaises(GeeTestRequiredError) as ctx:
            hc.submit_login(self._session(), "13800000000", "SECRET-PW", "8821")
        self.assertIn("cURL", str(ctx.exception))

    def test_unknown_error_maps_to_cas_error(self):
        _srv, base = self._start_server("other")
        self._patch_ajax(base)
        with self.assertRaises(HonorCasError) as ctx:
            hc.submit_login(self._session(), "13800000000", "SECRET-PW", "8821")
        self.assertIn("99999999", str(ctx.exception))

    def test_chkrisk_failure_is_tolerated(self):
        srv, base = self._start_server("chk_fail")
        self._patch_ajax(base)
        # chkRisk 500，但 remoteLogin 仍应被提交（mode=chk_fail 走 success）
        cb = hc.submit_login(self._session(), "13800000000", "SECRET-PW", "8821")
        self.assertEqual(cb, _CALLBACK)
        self.assertIn("userAccount", srv.last_login_form)

    def test_password_never_logged(self):
        _srv, base = self._start_server("cred_err")
        self._patch_ajax(base)
        import logging
        records: list[str] = []

        class _Cap(logging.Handler):
            def emit(self, record):
                records.append(record.getMessage())

        cap = _Cap(level=logging.DEBUG)
        root = logging.getLogger()
        root.addHandler(cap)
        try:
            with self.assertRaises(InvalidCredentialsError):
                hc.submit_login(self._session(), "13800000000", "SECRET-PW-XYZ", "8821")
        finally:
            root.removeHandler(cap)
        joined = "\n".join(records)
        self.assertNotIn("SECRET-PW-XYZ", joined, "密码绝不能出现在日志")


if __name__ == "__main__":
    unittest.main()
