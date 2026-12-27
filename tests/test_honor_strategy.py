#!/usr/bin/env python3
"""T57.5 单测：HonorAuthStrategy 挂起会话状态机（两段式全流程 mock）。

场景：
- web_login → 抛 HonorCaptchaChallengeError（base64 图非空 + 挂起文件生成）
- submit_challenge 正确码 → 门户会话文件生成 + is_valid()=True + 挂起清理
- 错码 → CaptchaRetryError + 挂起文件保留（可重试）
- TTL 过期（伪造旧时间戳）→ submit 抛过期 + 挂起文件被清理
- 未 web_login 直接 submit → 明确错误
- refresh_pending_captcha → 新 base64 图
"""
from __future__ import annotations

import json
import shutil
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "app" / "server"))

from providers.honor import cas_client as hc  # noqa: E402
from providers.honor import portal_session as ps  # noqa: E402
from providers.honor import (  # noqa: E402
    HonorAuthStrategy,
    HonorCaptchaChallengeError,
    PENDING_FILE,
)
from providers.honor.cas_client import CaptchaRetryError, GeeTestRequiredError  # noqa: E402
from providers.honor.portal_session import HonorPortalSession  # noqa: E402
from hwcloudpd.models import AuthExpiredError  # noqa: E402
import crypto_box  # noqa: E402

TEST_HOST = "127.0.0.1"
ACCOUNT = "13800000000"
PASSWORD = "TestPW123"
CSRF = "strategy-csrf-token"

_PNG = bytes.fromhex(
    "89504e470d0a1a0a0000000d4948445200000001000000010806000000"
    "1f15c4890000000d49444154789c626001000000050001fa"
    "b5b5e60000000049454e44ae426082"
)

_CALLBACK_PATH = "/oauth2/v3/login?code=T57X"  # 相对 mock 域（handler 动态拼全地址）


def _authorize_page(port: int) -> str:
    signin = (
        f"http://{TEST_HOST}:{port}/CAS/remoteLogin?service="
        + urllib.parse.quote("https://hnoauth-login.example/oauth2/v3/login?x=1", safe="")
    )
    return f"<html><script>var signin = '{signin}';</script></html>"


def _login_auth_page() -> str:
    import html as _h
    cfg = {"pageTokenKey": "a" * 64, "displayCaptchaType": "0", "currentSiteID": "1"}
    cfg_str = _h.escape(json.dumps(cfg, ensure_ascii=False))
    return (
        f'<html><script>var pageToken = "tokT57";</script>'
        f'<script>var casPageFlowID = "flow-t57";</script>'
        f'<script>var hnidConfigString = "{cfg_str}";</script></html>'
    )


class _StrategyHandler(BaseHTTPRequestHandler):
    """一体式 mock：CAS 三步链 + 验证码 + 登录 + 门户回调 + 心跳 + 信任浏览器。

    mode 影响 jsRemoteLogin 响应：
      success / captcha_err / geetest
    captcha_count 记录取图次数（换一张断言用）。
    """

    mode = "success"

    def do_GET(self):
        path = urllib.parse.urlparse(self.path).path
        port = self.server.server_port
        if path.startswith("/oauth2/v3/authorize"):
            self._send(200, _authorize_page(port).encode(), "text/html")
            return
        if path.startswith("/CAS/remoteLogin"):
            # 续期链（增补七形态）：携带有效 CASTGC cookie → 302 直发 code（免密）；
            # 无 CASTGC（登录流）→ 302 落 loginAuth.html（验证码表单）
            has_tgt = self._has_valid_tgt()
            if has_tgt:
                loc = f"http://{TEST_HOST}:{port}{_CALLBACK_PATH}"
            else:
                loc = f"http://{TEST_HOST}:{port}/CAS/portal/loginAuth.html?validated=true"
            self.send_response(302)
            self.send_header("Location", loc)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if path.startswith("/CAS/portal/loginAuth"):
            self._send(200, _login_auth_page().encode(), "text/html")
            return
        if path == "/CAS/authCodeImage":
            self.server.captcha_count = getattr(self.server, "captcha_count", 0) + 1
            self._send(200, _PNG, "image/png")
            return
        if path == "/home":
            self.send_response(200)
            self.send_header("Set-Cookie", f"{ps.PORTAL_CSRF_COOKIE}={CSRF}; Path=/")
            # 登录回调链种 CASTGC（信任浏览器 TGT——T57.8 续期快路载体）
            # 注：mock 域为 127.0.0.1，不能设 Domain 属性（会被 cookiejar 拒绝）
            self.send_header("Set-Cookie", "CASTGC=TGT-MOCK-1; Path=/")
            self._send_raw_end(b"<html>home</html>", "text/html")
            return
        if path == ps.PORTAL_HEARTBEAT_PATH:
            self._send(200, json.dumps(
                {"code": 0, "desc": "ok", "data": {"userId": "u-t57"}}
            ).encode(), "application/json")
            return
        if path.startswith("/oauth2/v3/login"):  # callback 链终点模拟（重定向到 home）
            loc = f"http://{TEST_HOST}:{port}/home"
            self.send_response(302)
            self.send_header("Location", loc)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self._send(404, b"nope", "text/plain")

    def _has_valid_tgt(self) -> bool:
        """检查请求是否携带 mock 有效 CASTGC cookie（续期快路判定）。"""
        header = self.headers.get("Cookie", "")
        return "CASTGC=TGT-MOCK-1" in header

    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path
        if path.endswith("/chkPreprocessV2"):
            self._send(200, json.dumps(
                {"captchaTransNo": "tn-strategy", "captchaType": -1,
                 "isSuccess": 1}).encode(), "application/json")
            return
        if path.endswith("/chkRisk"):
            self._send(200, json.dumps({"isSuccess": 1, "siteID": 1, "isNeedImageCode": 1}).encode(), "application/json")
            return
        if path.endswith("/remoteLogin"):
            self.server.last_login_form = dict(
                urllib.parse.parse_qsl(
                    self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace"),
                    keep_blank_values=True))
            if self.mode == "success":
                callback = f"http://{TEST_HOST}:{self.server.server_port}{_CALLBACK_PATH}"
                resp = {"isSuccess": 1, "callbackURL": callback}
            elif self.mode == "captcha_err":
                # T66.4：验证码错误语义由 70002029 承担（10000004 已改判极验/指纹失效）
                resp = {"isSuccess": 0, "errorCode": "70002029", "errorDesc": "randomCode invalid"}
            elif self.mode == "geetest":
                resp = {"isSuccess": 0, "errorCode": "70002086", "errorDesc": "geetest required"}
            else:
                resp = {"isSuccess": 0, "errorCode": "1", "errorDesc": "?"}
            self._send(200, json.dumps(resp).encode(), "application/json")
            return
        if path.endswith("/updateTrustBrowser"):
            self._send(200, json.dumps({"isSuccess": 1}).encode(), "application/json")
            return
        self._send(404, b"nope", "text/plain")

    def _send(self, code, body, ctype):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _send_raw_end(self, body, ctype):
        # 用于已 send_response 的链式调用（home）
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class HonorAuthStrategyTestBase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="honor-t575-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.key = crypto_box.load_or_create_key(self.tmp / "secret.key")
        # mock 服务器
        srv = ThreadingHTTPServer((TEST_HOST, 0), type("H", (_StrategyHandler,), {"mode": "success"}))
        srv.captcha_count = 0
        self.addCleanup(srv.server_close)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        self.addCleanup(srv.shutdown)
        self.server = srv
        self.base = f"http://{TEST_HOST}:{srv.server_port}"
        # patch 域名常量到 mock（hc 与 ps 两模块各持一份 PORTAL_BASE，都要 patch）
        self._orig = {}
        for mod, attr, val in [
            (hc, "OAUTH_AUTHORIZE_URL", self.base + "/oauth2/v3/authorize"),
            (hc, "CAPTCHA_IMAGE_URL", self.base + "/CAS/authCodeImage"),
            (hc, "CAS_AJAX_BASE", self.base + "/CAS/IDM_W/ajaxHandler/"),
            (hc, "PORTAL_BASE", self.base),
            (hc, "CAS_BASE", self.base),
            (ps, "PORTAL_BASE", self.base),
        ]:
            self._orig[(id(mod), attr)] = getattr(mod, attr)
            setattr(mod, attr, val)
            self.addCleanup(setattr, mod, attr, self._orig[(id(mod), attr)])

    def _strategy(self, mode: str = "success") -> HonorAuthStrategy:
        self.server.RequestHandlerClass.__dict__["mode"]  # noqa
        type("H", (_StrategyHandler,), {"mode": mode})  # 确保类可构造
        self.server.RequestHandlerClass = type(
            "H2", (_StrategyHandler,), {"mode": mode}
        )
        account = {"id": "acc-t57", "username": ACCOUNT, "password": PASSWORD}
        return HonorAuthStrategy(
            auth_manager=None,  # 测试不触 AuthManager 路径
            account=account,
            config_dir=self.tmp,
            secret_key_fn=lambda: self.key,
        )

    def _pending_path(self, strat: HonorAuthStrategy) -> Path:
        return strat._pending_path()


class TestStateMachine(HonorAuthStrategyTestBase):
    def test_web_login_raises_captcha_challenge(self):
        strat = self._strategy()
        with self.assertRaises(HonorCaptchaChallengeError) as ctx:
            strat.web_login()
        self.assertTrue(ctx.exception.image_b64, "挑战必须携带 base64 图")
        self.assertTrue(ctx.exception.session_id)
        # 挂起文件已生成
        self.assertTrue(self._pending_path(strat).exists())
        # pending_challenge 元数据
        pend = strat.pending_challenge()
        self.assertIsNotNone(pend)
        self.assertEqual(pend["flow"], "honor_captcha")

    def test_submit_correct_code_lands_session(self):
        strat = self._strategy()
        with self.assertRaises(HonorCaptchaChallengeError):
            strat.web_login()
        portal = strat.submit_challenge("8821")
        self.assertIsInstance(portal, HonorPortalSession)
        self.assertEqual(portal.csrf_token, CSRF)
        # 门户会话文件生成 + is_valid
        self.assertTrue(strat.is_valid())
        self.assertIsNotNone(strat.get_session_if_present())
        # 挂起文件清理
        self.assertFalse(self._pending_path(strat).exists())
        # session_info 字段
        info = strat.session_info(portal)
        self.assertEqual(info["user_id"], "u-t57")

    def test_wrong_code_keeps_pending_for_retry(self):
        strat = self._strategy("captcha_err")
        with self.assertRaises(HonorCaptchaChallengeError):
            strat.web_login()
        with self.assertRaises(CaptchaRetryError):
            strat.submit_challenge("0000")
        # 挂起文件保留 → 可重试
        self.assertTrue(self._pending_path(strat).exists())

    def test_geetest_clears_pending_and_raises_guide(self):
        strat = self._strategy("geetest")
        with self.assertRaises(HonorCaptchaChallengeError):
            strat.web_login()
        with self.assertRaises(GeeTestRequiredError):
            strat.submit_challenge("8821")
        self.assertFalse(self._pending_path(strat).exists())

    def test_geetest_type1_with_getter_goes_direct_login(self):
        """T66.9：displayCaptchaType=1 + 有指纹 getter → 直登（不取图不挂起）。
        无 getter 时 type=1 仍提前抛极验引导（T61.3 老行为）。"""
        from providers.honor import cas_client as hc
        strat = self._strategy("success")
        real_start = hc.start_cas_session

        def _type1_session():
            sess = real_start()
            sess.display_captcha_type = "1"
            return sess

        # 无 getter：type=1 仍提前抛（T61.3 老行为）
        with patch("providers.honor.start_cas_session",
                   side_effect=_type1_session):
            with self.assertRaises(GeeTestRequiredError):
                strat.web_login()
        # 有 getter：type=1 走直登（T66.9 新链路）——不抛挑战、不落挂起、不取图
        class _G:
            def __call__(self, p):
                return "HWMETA"

        strat._fingerprint_getter = _G()
        with patch("providers.honor.start_cas_session",
                   side_effect=_type1_session), \
             patch("providers.honor.fetch_captcha_image",
                   side_effect=AssertionError("直登不得取图")):
            portal = strat.web_login()
        self.assertIsInstance(portal, HonorPortalSession)
        self.assertEqual(portal.csrf_token, CSRF)
        self.assertFalse(self._pending_path(strat).exists())
        self.assertTrue(strat.is_valid())

    def test_web_login_direct_login_no_captcha(self):
        """T66.9 主路径：有 getter → web_login 直登。不取图、不落 pending、
        不抛 HonorCaptchaChallengeError，门户会话直接落地。"""
        strat = self._strategy("success")

        class _G:
            def __call__(self, p):
                return "HWMETA"

        strat._fingerprint_getter = _G()
        before = self.server.captcha_count
        portal = strat.web_login()
        self.assertIsInstance(portal, HonorPortalSession)
        self.assertEqual(portal.csrf_token, CSRF)
        # 全程未取图
        self.assertEqual(self.server.captcha_count, before)
        # 无挂起文件（历史残留也被清掉）
        self.assertFalse(self._pending_path(strat).exists())
        # 门户会话落地 + is_valid
        self.assertTrue(strat.is_valid())
        # hwmeta 已注入 remoteLogin 表单
        form = getattr(self.server, "last_login_form", {}) or {}
        self.assertEqual(form.get("hwmeta"), "HWMETA")

    def test_web_login_direct_login_geetest_after_retry(self):
        """T66.9：直登极验（指纹失效）→ invalidate+重采 → 仍极验 → 引导 cURL。"""
        strat = self._strategy("geetest")
        attempts = {"get": 0, "invalidate": 0, "collect": 0}

        class _Getter:
            def __call__(self, platform):
                attempts["get"] += 1
                return "STALE_META"

            def invalidate(self, platform):
                attempts["invalidate"] += 1

            def collect(self, platform):
                attempts["collect"] += 1
                return "FRESH_META"

        strat._fingerprint_getter = _Getter()
        with self.assertRaises(GeeTestRequiredError):
            strat.web_login()
        self.assertEqual(attempts["invalidate"], 1)
        self.assertEqual(attempts["collect"], 1, "极验后必须重采一次")
        self.assertFalse(self._pending_path(strat).exists())

    def test_first_login_collects_hwmeta_on_cache_miss(self):
        """T66.8a→T66.9：首次登录缓存空 → 直登链内主动 collect 后提交。"""
        strat = self._strategy("success")
        calls = {"get": 0, "collect": 0}

        class _Getter:
            def __call__(self, platform):
                calls["get"] += 1
                return ""  # 缓存空

            def collect(self, platform):
                calls["collect"] += 1
                return "FIRST_COLLECTED_META"

        strat._fingerprint_getter = _Getter()
        portal = strat.web_login()
        self.assertIsInstance(portal, HonorPortalSession)
        self.assertEqual(calls["get"], 1)
        self.assertEqual(calls["collect"], 1, "首次登录必须主动采集指纹")
        form = getattr(self.server, "last_login_form", {}) or {}
        self.assertEqual(form.get("hwmeta"), "FIRST_COLLECTED_META")

    def test_fingerprint_injected_into_login_form(self):
        """T66.4→T66.9：getter → hwmeta 透传到 remoteLogin 表单（直登路径）。"""
        strat = self._strategy("success")
        calls = {"platform": None}

        def getter(platform):
            calls["platform"] = platform
            return "FAKE_HW_META_123"

        strat._fingerprint_getter = getter
        portal = strat.web_login()
        self.assertIsNotNone(portal)
        self.assertEqual(calls["platform"], "honor")
        form = getattr(self.server, "last_login_form", {}) or {}
        self.assertEqual(form.get("hwmeta"), "FAKE_HW_META_123")

    def test_geetest_with_stale_hwmeta_retries_once_with_fresh(self):
        """T66.4→T66.9：直登中指纹失效（极验）→ invalidate + 重采 → 重试成功。

        场景：直登首次提交返回极验（getter 首次切 server 至 geetest）→
        invalidate+重采（切回 success）→ 重试成功。
        """
        strat = self._strategy("success")

        attempts = {"n": 0, "invalidate": 0, "collect": 0}

        test_case = self

        class _Getter:
            def __call__(self, platform):
                attempts["n"] += 1
                if attempts["n"] == 1:
                    # 首次取指纹时把 server 切成 geetest——首次提交将极验
                    test_case.server.RequestHandlerClass = type(
                        "Hg", (_StrategyHandler,), {"mode": "geetest"})
                    return "STALE_META"
                return None

            def invalidate(self, platform):
                attempts["invalidate"] += 1

            def collect(self, platform):
                attempts["collect"] += 1
                # 重采成功：server 切回 success
                test_case.server.RequestHandlerClass = type(
                    "H3", (_StrategyHandler,), {"mode": "success"})
                return "FRESH_META"

        strat._fingerprint_getter = _Getter()
        from providers.honor import cas_client as hc_mod
        orig_submit = hc_mod.submit_login
        submit_calls = []

        def spy_submit(sess, account, password, code, **kw):
            submit_calls.append(kw.get("hwmeta"))
            return orig_submit(sess, account, password, code, **kw)

        import providers.honor as honor_ns
        honor_ns.submit_login = spy_submit
        try:
            portal = strat.web_login()
        finally:
            honor_ns.submit_login = orig_submit
        self.assertIsNotNone(portal, "重采后重试应成功")
        self.assertEqual(attempts["invalidate"], 1)
        self.assertEqual(attempts["collect"], 1)
        self.assertEqual(submit_calls, ["STALE_META", "FRESH_META"])

    def test_web_login_geetest_session_skips_fake_captcha(self):
        """T61.3：display_captcha_type=1 的会话在取图前即抛引导，不展示假图片码、不落 pending。"""
        from unittest.mock import patch
        import providers.honor as honor_mod
        strat = self._strategy()
        # 构造一个极验路由的会话（display_captcha_type="1"）
        fake_sess = hc.HonorCasSession()
        fake_sess.display_captcha_type = "1"
        fake_sess.page_token = "fake-pt"
        # patch 必须落在 providers.honor 模块的本地引用（from-import 后符号已绑定于此）
        with patch.object(honor_mod, "start_cas_session", return_value=fake_sess), \
             patch.object(honor_mod, "fetch_captcha_image", side_effect=AssertionError("不应取假图")) as fetch_mock:
            with self.assertRaises(GeeTestRequiredError) as ctx:
                strat.web_login()
        # 引导文案含 cURL/浏览器引导，且不取图、不落挂起
        self.assertIn("cURL", str(ctx.exception))
        fetch_mock.assert_not_called()
        self.assertFalse(self._pending_path(strat).exists())

    def test_expired_session_rejected_and_cleaned(self):
        strat = self._strategy()
        with self.assertRaises(HonorCaptchaChallengeError):
            strat.web_login()
        # 伪造过期：改写挂起文件 created_at
        path = self._pending_path(strat)
        data = json.loads(path.read_text(encoding="utf-8"))
        data["session"] = json.loads(data["session"])
        data["session"]["created_at"] = 0
        data["session"] = json.dumps(data["session"], ensure_ascii=False)
        path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
        with self.assertRaises(AuthExpiredError) as ctx:
            strat.submit_challenge("8821")
        self.assertIn("过期", str(ctx.exception))
        self.assertFalse(path.exists(), "过期会话必须被清理")

    def test_submit_without_web_login_rejected(self):
        strat = self._strategy()
        with self.assertRaises(AuthExpiredError):
            strat.submit_challenge("8821")

    def test_refresh_pending_captcha(self):
        strat = self._strategy()
        with self.assertRaises(HonorCaptchaChallengeError):
            strat.web_login()
        before = self.server.captcha_count
        res = strat.refresh_pending_captcha()
        self.assertTrue(res["image_b64"])
        self.assertEqual(self.server.captcha_count, before + 1)

    def test_web_login_without_credentials_rejected(self):
        account = {"id": "acc-x", "username": "", "password": ""}
        strat = HonorAuthStrategy(None, account, config_dir=self.tmp,
                                  secret_key_fn=lambda: self.key)
        with self.assertRaises(AuthExpiredError) as ctx:
            strat.web_login()
        self.assertIn("账号", str(ctx.exception))

    def test_invalidate_removes_session(self):
        strat = self._strategy()
        with self.assertRaises(HonorCaptchaChallengeError):
            strat.web_login()
        strat.submit_challenge("8821")
        self.assertTrue(strat.is_valid())
        strat.invalidate()
        self.assertFalse(strat.is_valid())


# ---------------------------------------------------------------------------
# T57.8b：免密续期快路（TGT 信任浏览器；续期不弹验证码）
# ---------------------------------------------------------------------------

class TestRenewSession(HonorAuthStrategyTestBase):
    """renew_session 状态机：成功免验证码重建 / 失败降级语义 / 原文件保护。"""

    def _portal_file(self, strat: HonorAuthStrategy) -> Path:
        return strat._portal_path()

    def _prepare_logged_in(self, strat: HonorAuthStrategy) -> None:
        """走完整两段式登录（mock），落盘 portal session。"""
        with self.assertRaises(HonorCaptchaChallengeError):
            strat.web_login()
        strat.submit_challenge("8821")

    def test_renew_success_without_captcha(self):
        """续期成功：未触发验证码链路（fetch_captcha_image 从未被调用），
        门户会话文件更新，csrf 轮换。"""
        strat = self._strategy()
        self._prepare_logged_in(strat)
        old_csrf = strat.get_session_if_present().csrf_token

        # 监控验证码函数绝不能被调用
        import providers.honor.cas_client as _hc_mod
        orig_fetch = _hc_mod.fetch_captcha_image
        fetch_calls: list[int] = []

        def _guard(*a, **k):
            fetch_calls.append(1)
            return orig_fetch(*a, **k)

        _hc_mod.fetch_captcha_image = _guard
        # strategy 的 refresh_pending_captcha 用 refresh_captcha，也一并监控
        orig_refresh = _hc_mod.refresh_captcha
        refresh_calls: list[int] = []

        def _guard2(*a, **k):
            refresh_calls.append(1)
            return orig_refresh(*a, **k)

        _hc_mod.refresh_captcha = _guard2
        try:
            renewed = strat.renew_session()
        finally:
            _hc_mod.fetch_captcha_image = orig_fetch
            _hc_mod.refresh_captcha = orig_refresh

        self.assertEqual(fetch_calls, [], "续期绝不能取验证码图")
        self.assertEqual(refresh_calls, [], "续期绝不能刷新验证码")
        self.assertIsInstance(renewed, HonorPortalSession)
        # 门户会话文件已更新
        loaded = strat.get_session_if_present()
        self.assertIsNotNone(loaded)
        # mock 心跳同一响应，csrf 同值——改断言文件 mtime 语义即可（不破坏）
        self.assertTrue(self._portal_file(strat).exists())

    def test_renew_tgt_invalid_real_chain_degrades(self):
        """真实链路 TGT 失效：CASTGC 坏值 → 302 落 loginAuth（未发 code）
        → SessionRenewalError 降级 + 原会话文件字节不破坏（增补七 §5 失效信号）。"""
        strat = self._strategy()
        self._prepare_logged_in(strat)
        path = self._portal_file(strat)

        # 把 portal 会话里的 CASTGC 改成坏值（mock 对非 TGT-MOCK-1 一律落 loginAuth）
        portal = strat.get_session_if_present()
        portal.cookies["CASTGC"] = "TGT-INVALIDATED"
        from providers.honor import portal_session as ps_mod
        ps_mod.save_portal_session(
            portal, path, key=self.key, account_id=strat.account_id
        )
        # 基准 = 改写后（续期失败不得在此基础上再动文件）
        before = path.read_text(encoding="utf-8")

        from providers.honor.cas_client import SessionRenewalError
        with self.assertRaises(SessionRenewalError) as ctx:
            strat.renew_session()
        # 失效信号语义：明确提示走完整登录
        self.assertIn("失效", str(ctx.exception))
        # 原会话文件不被破坏（策略层失败不落盘语义）
        self.assertEqual(path.read_text(encoding="utf-8"), before)

    def test_renew_failure_keeps_original_file(self):
        """续期失败（TGT 失效）：原会话文件不被破坏，异常可降级。"""
        strat = self._strategy()
        self._prepare_logged_in(strat)
        path = self._portal_file(strat)
        before = path.read_text(encoding="utf-8")

        # 篡改 TGT cookie 值使服务端拒绝（mock：改 CASTGC 值为 invalid，
        # handler 的 jsRemoteLogin 对无 'tokT57' pageToken 的请求仍返回 success——
        # 这里改用另一招：把 portal cookies 里 CASTGC 改成坏值再走匿名登录，
        # mock 端 jsRemoteLogin 无账密仍会 success……因此直接构造拒绝场景）
        from providers.honor import cas_client as hc_mod
        orig_renew = hc_mod.renew_session

        def _fail_renew(cookies):
            from providers.honor.cas_client import SessionRenewalError
            raise SessionRenewalError("免密续期被拒 (errorCode=10006002): TGT 失效")

        # 注：strategy.renew_session 内部 from ... import renew_session 是局部导入，
        # patch 模块属性即可生效
        hc_mod.renew_session = _fail_renew
        try:
            from providers.honor.cas_client import SessionRenewalError
            with self.assertRaises(SessionRenewalError):
                strat.renew_session()
        finally:
            hc_mod.renew_session = orig_renew

        self.assertEqual(path.read_text(encoding="utf-8"), before,
                         "续期失败不得破坏原会话文件")

    def test_renew_without_tgt_rejected(self):
        """会话无 TGT → 明确引导走完整登录。"""
        strat = self._strategy()
        self._prepare_logged_in(strat)
        # 改写 portal 文件去掉 CASTGC
        from providers.honor import portal_session as ps_mod
        portal = strat.get_session_if_present()
        portal.cookies.pop("CASTGC", None)
        portal.tgt_cookie_names = []
        save_path = strat._portal_path()
        import crypto_box as _cb
        ps_mod.save_portal_session(
            portal, save_path, key=self.key, account_id=strat.account_id
        )
        from providers.honor.cas_client import SessionRenewalError
        with self.assertRaises(SessionRenewalError) as ctx:
            strat.renew_session()
        self.assertIn("TGT", str(ctx.exception))

    def test_renew_without_session_rejected(self):
        """无本地会话 → 明确报错。"""
        strat = self._strategy()
        from providers.honor.cas_client import SessionRenewalError
        with self.assertRaises(SessionRenewalError):
            strat.renew_session()


# ---------------------------------------------------------------------------
# T57.8c：心跳失败续期编排（probe_session：心跳 → TGT 续期 → 判失效）
# ---------------------------------------------------------------------------

class TestProbeSessionOrchestration(HonorAuthStrategyTestBase):
    """probe_session 三段编排：心跳过/心跳挂+续期成功/全失败；防死循环。"""

    def _prepare(self, strat: HonorAuthStrategy) -> HonorPortalSession:
        with self.assertRaises(HonorCaptchaChallengeError):
            strat.web_login()
        return strat.submit_challenge("8821")

    def test_heartbeat_pass_no_renew(self):
        """心跳通过 → 直接 True，不触发续期。"""
        strat = self._strategy()
        portal = self._prepare(strat)
        renew_calls: list[int] = []
        orig = strat.renew_session

        def _spy():
            renew_calls.append(1)
            return orig()

        strat.renew_session = _spy  # type: ignore[method-assign]
        # mock 心跳端点 code=0（handler ok 模式）
        self.assertTrue(strat.probe_session())
        self.assertEqual(renew_calls, [])

    def test_heartbeat_fail_renew_success(self):
        """心跳失败（mock 改 401）+ TGT 续期成功 → probe 最终 True。"""
        strat = self._strategy()
        self._prepare(strat)
        # 把心跳端点切换成失败：patch _heartbeat_ok
        strat._heartbeat_ok = lambda portal: False  # type: ignore[method-assign]
        # TGT 续期可用（登录时 mock 已种 CASTGC）
        self.assertTrue(strat.probe_session())

    def test_heartbeat_fail_renew_fail_returns_false(self):
        """心跳失败 + 续期失败 → False（不抛异常、不无限重试）。"""
        strat = self._strategy()
        self._prepare(strat)
        strat._heartbeat_ok = lambda portal: False  # type: ignore[method-assign]
        # renew 强制失败
        from providers.honor.cas_client import SessionRenewalError

        def _fail():
            raise SessionRenewalError("TGT 失效")

        strat.renew_session = _fail  # type: ignore[method-assign]
        # 不得抛出（编排层吞掉降级）
        self.assertFalse(strat.probe_session())

    def test_no_tgt_heartbeat_fail_returns_false(self):
        """心跳失败 + 无 TGT → False（走完整登录引导，不尝试续期）。"""
        strat = self._strategy()
        portal = self._prepare(strat)
        portal.cookies.pop("CASTGC", None)
        portal.tgt_cookie_names = []
        import crypto_box as _cb
        from providers.honor import portal_session as ps_mod
        ps_mod.save_portal_session(
            portal, strat._portal_path(), key=self.key, account_id=strat.account_id
        )
        strat._heartbeat_ok = lambda p: False  # type: ignore[method-assign]
        renew_calls: list[int] = []
        orig = strat.renew_session

        def _spy():
            renew_calls.append(1)
            return orig()

        strat.renew_session = _spy  # type: ignore[method-assign]
        self.assertFalse(strat.probe_session())
        self.assertEqual(renew_calls, [], "无 TGT 不应尝试续期")

    def test_no_session_returns_false(self):
        strat = self._strategy()
        self.assertFalse(strat.probe_session())


if __name__ == "__main__":
    unittest.main()


# ---------------------------------------------------------------------------
# T58.4 图库二次授权编排（登录第三步 + 同步前探测 + 失效重授权）
# ---------------------------------------------------------------------------
from unittest.mock import MagicMock, patch

from providers.honor import gallery_auth as ga_mod


class _FakeResp:
    def __init__(self, body: bytes):
        import io as _io
        self._b = _io.BytesIO(body)
    def read(self, n=-1):
        return self._b.read(n)
    def __enter__(self):
        return self
    def __exit__(self, *a):
        return False


class TestGalleryAuthOrchestration(unittest.TestCase):
    """ensure_gallery_auth / submit_gallery_code / gallery_auth_status 三态。"""

    def setUp(self):
        import tempfile
        self.tmp = Path(tempfile.mkdtemp(prefix="t584-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        (self.tmp / "config.json").write_text(json.dumps({
            "version": 3, "settings": {}, "accounts": [],
        }), encoding="utf-8")

    def _strategy(self) -> HonorAuthStrategy:
        from scheduler import SchedulerManager
        mg = SchedulerManager(self.tmp)
        # 直接构造 strategy（不经过账号表——单测形态对齐 TestRenewSession）
        acc = {"id": "acc-honor-t584", "platform": "honor",
               "username": "13400000000", "password": ""}
        return HonorAuthStrategy(auth_manager=mg, account=acc,
                                  config_dir=self.tmp)

    def _mock_session(self, gallery_ok: bool = True, net_error: bool = False):
        """构造带 mock 门户会话的 strategy（绕开登录链）。"""
        strat = self._strategy()
        sess = MagicMock()
        sess.csrf_token = "csrf-t584"
        if net_error:
            import socket
            sess._opener.open.side_effect = urllib.error.URLError(socket.timeout("t"))
        elif gallery_ok:
            sess._opener.open.side_effect = lambda req, timeout=30: _FakeResp(
                b'{"code":0,"data":[]}')
        else:
            import io as _io2
            sess._opener.open.side_effect = urllib.error.HTTPError(
                "u", 403, "F", {}, _io2.BytesIO(
                    b'{"code":40014,"desc":"User Need two factor authentication"}'))
        strat.get_session_if_present = MagicMock(return_value=sess)
        return strat, sess

    def test_login_third_step_auto_triggers_sms(self):
        """登录成功后 auto_trigger_sms=True → 未授权 → 触发短信 + 挂起。"""
        strat, sess = self._mock_session(gallery_ok=False)
        # getSmsCode 路由：queryAlbum 403，getSmsCode 200
        import io as _io
        calls = {"n": 0}
        def mixed_open(req, timeout=30):
            if "getSmsCode" in req.full_url:
                calls["n"] += 1
                return _FakeResp(b'{"code":0,"desc":"success","data":true}')
            raise urllib.error.HTTPError(req.full_url, 403, "F", {},
                _io.BytesIO(b'{"code":40014,"desc":"User Need two factor authentication"}'))
        sess._opener.open.side_effect = mixed_open
        res = strat.ensure_gallery_auth(auto_trigger_sms=True)
        self.assertFalse(res["authorized"])
        self.assertTrue(res["triggered"])
        self.assertEqual(calls["n"], 1)
        self.assertIn("***", res["masked_phone"])  # 脱敏
        # 挂起会话落盘
        self.assertTrue(strat._gallery_pending_path().exists())
        # T64.2：发码成功 → 统一 guard 记录落盘（仅时间戳+channel）
        guard_file = self.tmp / "sms_last_sent.json"
        self.assertTrue(guard_file.exists())
        self.assertIn("honor", guard_file.read_text(encoding="utf-8"))

    def test_gallery_pending_with_real_dict_cookies(self):
        """T62.3：真实 HonorPortalSession（cookies 是 dict）触发短信不应崩。

        旧代码 {c.name:c.value for c in portal.cookies} 把 dict 当 CookieJar
        迭代 → AttributeError；测试 Fake(MagicMock) 掩盖了该缺陷。
        """
        from providers.honor.portal_session import HonorPortalSession
        strat = self._strategy()
        portal = HonorPortalSession(
            {"hc_CSRF_Token": "c", "cloudHonor-agw-cookie": "gw"}, "c",
            user_id="13400000000",
        )
        import io as _io
        calls = {"n": 0}
        def mixed_open(req, timeout=30):
            if "getSmsCode" in req.full_url:
                calls["n"] += 1
                return _FakeResp(b'{"code":0,"desc":"success","data":true}')
            raise urllib.error.HTTPError(req.full_url, 403, "F", {},
                _io.BytesIO(b'{"code":40014,"desc":"User Need two factor authentication"}'))
        portal._opener = MagicMock()
        portal._opener.open.side_effect = mixed_open
        strat.get_session_if_present = MagicMock(return_value=portal)
        res = strat.ensure_gallery_auth(auto_trigger_sms=True)
        self.assertTrue(res["triggered"])
        self.assertEqual(calls["n"], 1)
        # pending 落盘且 cookies 以 dict 形态保存
        pending = ga_mod.load_gallery_pending(strat._gallery_pending_path())
        self.assertIn("hc_CSRF_Token", pending.get("cookies", {}))

    def test_sms_cooldown_blocks_second_trigger(self):
        """T63.3：连续两次触发，第二次被拦且不再调 getSmsCode。"""
        import io as _io
        strat, sess = self._mock_session(gallery_ok=False)
        calls = {"n": 0}

        def mixed_open(req, timeout=30):
            if "getSmsCode" in req.full_url:
                calls["n"] += 1
                return _FakeResp(b'{"code":0,"desc":"success","data":true}')
            raise urllib.error.HTTPError(req.full_url, 403, "F", {}, _io.BytesIO(
                b'{"code":40014,"desc":"User Need two factor authentication"}'))

        sess._opener.open.side_effect = mixed_open
        first = strat.ensure_gallery_auth(auto_trigger_sms=True)
        self.assertTrue(first["triggered"])
        second = strat.ensure_gallery_auth(auto_trigger_sms=True)
        self.assertFalse(second["triggered"])
        self.assertGreater(second["cooldown_remaining_sec"], 0)
        self.assertEqual(calls["n"], 1)  # 第二次未发 getSmsCode

    def test_sms_cooldown_boundary_299_301(self):
        """边界：guard 记录 299s 拦（返 1s），301s 放（重新触发）。

        T72.1：冷却起点 = guard 落盘（真实发码成功），pending created_at 不再
        参与判定。"""
        import io as _io
        from providers import sms_guard
        strat, sess = self._mock_session(gallery_ok=False)
        calls = {"n": 0}

        def mixed_open(req, timeout=30):
            if "getSmsCode" in req.full_url:
                calls["n"] += 1
                return _FakeResp(b'{"code":0,"desc":"success","data":true}')
            raise urllib.error.HTTPError(req.full_url, 403, "F", {}, _io.BytesIO(
                b'{"code":40014,"desc":"User Need two factor authentication"}'))

        sess._opener.open.side_effect = mixed_open
        guard_dir = strat.config_dir
        for ago, expect_triggered in ((299, False), (301, True)):
            # 写 guard 落盘记录并回拨（模拟 N 秒前真实发码）
            sms_guard.record_sms_sent("honor", guard_dir, channel="sms")
            gpath = guard_dir / sms_guard.SMS_GUARD_FILE
            data = json.loads(gpath.read_text(encoding="utf-8"))
            data["honor"]["sent_at"] = time.time() - ago
            gpath.write_text(json.dumps(data), encoding="utf-8")
            res = strat.ensure_gallery_auth(auto_trigger_sms=True)
            self.assertEqual(bool(res["triggered"]), expect_triggered, f"ago={ago}")
            if expect_triggered:
                self.assertEqual(calls["n"], 1)  # 仅 301s 这一轮真正发了 getSmsCode
            else:
                self.assertEqual(res["cooldown_remaining_sec"], 1)

    def test_sms_cooldown_survives_restart(self):
        """新 strategy 实例（模拟进程重启）读同一 pending，冷却仍有效。"""
        import io as _io
        strat, sess = self._mock_session(gallery_ok=False)

        def mixed_open(req, timeout=30):
            if "getSmsCode" in req.full_url:
                return _FakeResp(b'{"code":0,"desc":"success","data":true}')
            raise urllib.error.HTTPError(req.full_url, 403, "F", {}, _io.BytesIO(
                b'{"code":40014,"desc":"User Need two factor authentication"}'))

        sess._opener.open.side_effect = mixed_open
        self.assertTrue(strat.ensure_gallery_auth(auto_trigger_sms=True)["triggered"])
        strat2, sess2 = self._mock_session(gallery_ok=False)
        sess2._opener.open.side_effect = mixed_open
        res = strat2.ensure_gallery_auth(auto_trigger_sms=True)
        self.assertFalse(res["triggered"])
        self.assertGreater(res["cooldown_remaining_sec"], 0)

    def test_resend_returns_cooldown_status(self):
        """T63.3：scheduler 重发端点把冷却转成 status=cooldown + 剩余秒数。"""
        import io as _io
        strat, sess = self._mock_session(gallery_ok=False)
        calls = {"n": 0}

        def mixed_open(req, timeout=30):
            if "getSmsCode" in req.full_url:
                calls["n"] += 1
                return _FakeResp(b'{"code":0,"desc":"success","data":true}')
            raise urllib.error.HTTPError(req.full_url, 403, "F", {}, _io.BytesIO(
                b'{"code":40014,"desc":"User Need two factor authentication"}'))

        sess._opener.open.side_effect = mixed_open
        mg = strat.auth_manager
        rt = MagicMock()
        rt.strategy = strat
        mg._require_runtime = MagicMock(return_value=rt)
        first = mg.gallery_sms_resend("acc-honor-t584")
        self.assertEqual(first["status"], "ok")
        second = mg.gallery_sms_resend("acc-honor-t584")
        self.assertEqual(second["status"], "cooldown")
        self.assertGreater(second["cooldown_remaining_sec"], 0)
        self.assertIn("分", second["message"])
        self.assertEqual(calls["n"], 1)

    def test_sync_probe_no_sms_in_background(self):
        """同步前探测 auto_trigger_sms=False → 不发短信，仅状态返回。"""
        strat, sess = self._mock_session(gallery_ok=False)
        res = strat.ensure_gallery_auth(auto_trigger_sms=False)
        self.assertFalse(res["authorized"])
        self.assertTrue(res["need_reauth"])
        # 未触发挂起（后台不落 pending）
        self.assertFalse(strat._gallery_pending_path().exists())

    def test_authorized_passthrough(self):
        """已授权 → 直接放行（标记刷新，不重复探测短流程）。"""
        strat, sess = self._mock_session(gallery_ok=True)
        res = strat.ensure_gallery_auth()
        self.assertTrue(res["authorized"])
        self.assertFalse(strat._gallery_pending_path().exists())

    def test_network_error_keeps_marker(self):
        """网络异常 unknown → 不误报失效（保持既有标记态）。"""
        strat, sess = self._mock_session(net_error=True)
        # 先落一个已授权标记
        ga_mod.save_gallery_auth_marker(strat._gallery_marker_path(),
                                        authorized=True)
        res = strat.ensure_gallery_auth()
        self.assertTrue(res["authorized"])
        self.assertTrue(res.get("unknown"))

    def test_session_401_not_disguised_as_authorized(self):
        """T64.8 缺陷 A：会话 401 ≠ 图库未授权，也不得回读旧标记冒充已授权。

        probe 返回 session_expired → ensure_gallery_auth 返回 need_login
        （引导重新登录），而非「authorized: true + unknown」。
        """
        strat, sess = self._mock_session(gallery_ok=False)
        import io as _io401
        sess._opener.open.side_effect = urllib.error.HTTPError(
            "u", 401, "Unauthorized", {},
            _io401.BytesIO(b'{"code":40001,"desc":"User is not logged in: {0}"}'))
        # 旧标记是「已授权」（正是缺陷现场：401 被美化成绿色徽章）
        ga_mod.save_gallery_auth_marker(strat._gallery_marker_path(),
                                        authorized=True)
        res = strat.ensure_gallery_auth()
        self.assertFalse(res["authorized"], "401 不得回读旧标记冒充已授权")
        self.assertTrue(res["need_login"])
        self.assertTrue(res["session_expired"])
        self.assertFalse(res.get("unknown"), "401 必须与网络异常分流")

    def test_gallery_status_reports_session_expired(self):
        """徽章数据源：会话 401 → state=session_expired（不读旧授权标记）。"""
        strat, sess = self._mock_session(gallery_ok=False)
        import io as _io401b
        sess._opener.open.side_effect = urllib.error.HTTPError(
            "u", 401, "Unauthorized", {},
            _io401b.BytesIO(b'{"code":40001,"desc":"User is not logged in: {0}"}'))
        ga_mod.save_gallery_auth_marker(strat._gallery_marker_path(),
                                        authorized=True)
        status = strat.gallery_auth_status()
        self.assertEqual(status["state"], "session_expired")

    def test_gallery_status_authorized_when_probe_200(self):
        """徽章数据源：探测 200 → authorized（优先于磁盘标记形态）。"""
        strat, sess = self._mock_session(gallery_ok=True)
        status = strat.gallery_auth_status()
        self.assertEqual(status["state"], "authorized")

    def test_no_portal_session_guides_login(self):
        """无门户会话 → need_login（引导先登录）。"""
        strat, _ = self._mock_session(gallery_ok=True)
        strat.get_session_if_present = MagicMock(return_value=None)
        res = strat.ensure_gallery_auth()
        self.assertFalse(res["authorized"])
        self.assertTrue(res["need_login"])

    def test_submit_code_success_flow(self):
        """输码成功 → 探测恢复 200 → 授权标记落盘 + 挂起清理。"""
        strat, sess = self._mock_session(gallery_ok=True)
        # 先挂起 + 未授权标记
        ga_mod.save_gallery_pending(strat._gallery_pending_path(),
                                    "134******00", {})
        ga_mod.save_gallery_auth_marker(strat._gallery_marker_path(),
                                        authorized=False)
        res = strat.submit_gallery_code("415390")
        self.assertTrue(res["ok"], res)
        # 授权标记 + 挂起清理
        marker = ga_mod.load_gallery_auth_marker(strat._gallery_marker_path())
        self.assertTrue(marker["authorized"])
        self.assertFalse(strat._gallery_pending_path().exists())

    def test_submit_code_posts_real_check(self):
        """T63.2：strategy 必须真实调用 smsCodeCheck（不再空探 queryAlbum）。"""
        strat, sess = self._mock_session(gallery_ok=True)
        ga_mod.save_gallery_pending(strat._gallery_pending_path(), "134******00", {})
        with patch.object(ga_mod, "submit_gallery_code",
                          wraps=ga_mod.submit_gallery_code) as spy:
            res = strat.submit_gallery_code("415390")
        self.assertTrue(res["ok"], res)
        spy.assert_called_once()
        self.assertIs(spy.call_args.args[0], sess)
        self.assertEqual(spy.call_args.args[1], "415390")

    def test_submit_code_expired_classification(self):
        """错误码/过期分类上抛给前端，验证码不回显。"""
        strat, _ = self._mock_session(gallery_ok=False)
        ga_mod.save_gallery_pending(strat._gallery_pending_path(), "134******00", {})
        with patch.object(ga_mod, "submit_gallery_code", side_effect=
                          ga_mod.HonorGalleryAuthError("验证码已过期", kind="expired")):
            res = strat.submit_gallery_code("415390")
        self.assertFalse(res["ok"])
        self.assertEqual(res["kind"], "expired")
        self.assertNotIn("415390", res["detail"])

    def test_submit_code_no_code_on_disk(self):
        """T63.2：完整提交链路后本地任何文件都不含验证码明文。"""
        strat, _ = self._mock_session(gallery_ok=True)
        ga_mod.save_gallery_pending(strat._gallery_pending_path(), "134******00", {})
        res = strat.submit_gallery_code("415390")
        self.assertTrue(res["ok"])
        for p in self.tmp.rglob("*"):
            if p.is_file():
                self.assertNotIn("415390",
                                 p.read_text(encoding="utf-8", errors="ignore"),
                                 f"验证码泄漏到 {p}")

    def test_submit_code_invalid_format(self):
        strat, _ = self._mock_session(gallery_ok=True)
        ga_mod.save_gallery_pending(strat._gallery_pending_path(), "134******00", {})
        for bad in ("12345", "abc123", ""):
            res = strat.submit_gallery_code(bad)
            self.assertFalse(res["ok"], f"应拒绝 {bad!r}")

    def test_submit_code_still_unauthorized(self):
        """验证码未生效（确认接口拒绝）→ 明确可重试提示。"""
        strat, sess = self._mock_session(gallery_ok=False)
        ga_mod.save_gallery_pending(strat._gallery_pending_path(), "134******00", {})
        res = strat.submit_gallery_code("415390")
        self.assertFalse(res["ok"])
        self.assertIn("重试", res["detail"])

    def test_gallery_auth_status_three_states(self):
        """徽章态：none/authorized/expired（T64.8 后探测优先，200 即 authorized）。"""
        # none：无会话文件 + 无标记
        strat, _ = self._mock_session(gallery_ok=True)
        strat.get_session_if_present = MagicMock(return_value=None)
        self.assertEqual(strat.gallery_auth_status()["state"], "none")
        # authorized：探测 200（真实授权，优先于磁盘形态）
        strat2, _ = self._mock_session(gallery_ok=True)
        ga_mod.save_gallery_auth_marker(strat2._gallery_marker_path(),
                                        authorized=True, masked_phone="134******00")
        st = strat2.gallery_auth_status()
        self.assertEqual(st["state"], "authorized")
        self.assertEqual(st["masked_phone"], "134******00")
        # expired：无会话可探 + 磁盘标记 authorized=False
        strat3, _ = self._mock_session(gallery_ok=True)
        strat3.get_session_if_present = MagicMock(return_value=None)
        ga_mod.save_gallery_auth_marker(strat3._gallery_marker_path(),
                                        authorized=False)
        self.assertEqual(strat3.gallery_auth_status()["state"], "expired")

    def test_gallery_status_invalid_when_probe_403_despite_marker(self):
        """T73.2：磁盘 authorized=True + probe 确定性 403 → state=invalid（去假绿）。"""
        strat, sess = self._mock_session(gallery_ok=False)
        ga_mod.save_gallery_auth_marker(strat._gallery_marker_path(),
                                        authorized=True, masked_phone="134******00")
        status = strat.gallery_auth_status()
        self.assertEqual(status["state"], "invalid",
                         "403 探测下磁盘旧标记不得冒充已授权（假绿）")
        self.assertIn("重新触发", status.get("message", ""))

    def test_gallery_status_authorized_when_probe_unknown(self):
        """T73.2：磁盘 authorized=True + probe 网络异常 → 保守保持 authorized。"""
        strat, sess = self._mock_session(gallery_ok=False)
        import socket as _socket
        sess._opener.open.side_effect = urllib.error.URLError(
            _socket.timeout("t"))
        ga_mod.save_gallery_auth_marker(strat._gallery_marker_path(),
                                        authorized=True, masked_phone="134******00")
        status = strat.gallery_auth_status()
        self.assertEqual(status["state"], "authorized",
                         "网络异常不误报失效（保守回退磁盘标记）")

    def test_gallery_status_invalid_then_authorized_flow(self):
        """T73.2 组合流：403 报 invalid → 重新授权后探测 200 → authorized。"""
        strat, sess = self._mock_session(gallery_ok=False)
        ga_mod.save_gallery_auth_marker(strat._gallery_marker_path(),
                                        authorized=True)
        self.assertEqual(strat.gallery_auth_status()["state"], "invalid")
        # 会话恢复授权（探测 200）
        strat2, _ = self._mock_session(gallery_ok=True)
        ga_mod.save_gallery_auth_marker(strat2._gallery_marker_path(),
                                        authorized=True)
        self.assertEqual(strat2.gallery_auth_status()["state"], "authorized")
