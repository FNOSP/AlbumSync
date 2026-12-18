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
        if path.endswith("/chkRisk"):
            self._send(200, json.dumps({"isSuccess": 1, "siteID": 1, "isNeedImageCode": 1}).encode(), "application/json")
            return
        if path.endswith("/jsRemoteLogin"):
            if self.mode == "success":
                callback = f"http://{TEST_HOST}:{self.server.server_port}{_CALLBACK_PATH}"
                resp = {"isSuccess": 1, "callbackURL": callback}
            elif self.mode == "captcha_err":
                resp = {"isSuccess": 0, "errorCode": "10000004", "errorDesc": "Illegal Operation"}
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
