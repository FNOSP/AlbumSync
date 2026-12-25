"""T58.1 gallery_auth 模块测试（图库二次授权两段式状态机）。

四场景：
1. 挑战判定：403/40014 → HonorGalleryAuthChallengeError 语义
2. 授权成功：触发短信 → 授权标记落盘 → queryAlbum 恢复 200
3. TTL 过期提交 → 明确错误
4. 无门户会话 → 引导先登录
"""

from __future__ import annotations

import json
import time
import unittest
import urllib.error
from pathlib import Path
from tempfile import mkdtemp
from unittest.mock import MagicMock

from providers.honor import cas_client as hc
from providers.honor import gallery_auth as ga


class _FakeResponse:
    def __init__(self, status: int, body: bytes):
        self.status = status
        self._body = body

    def read(self, n: int = -1) -> bytes:
        return self._body if n < 0 else self._body[:n]

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class _PortalSessionStub:
    """最小门户会话桩：csrf + 可编程 opener。"""

    def __init__(self, routes: dict[str, tuple[int, bytes]] | None = None,
                 http_error: urllib.error.HTTPError | None = None):
        self.csrf_token = "csrf-test-token"
        self._routes = routes or {}
        self._http_error = http_error
        opener = MagicMock()
        if http_error is not None:
            opener.open.side_effect = http_error
        else:
            opener.open.side_effect = lambda req, timeout=30: _FakeResponse(
                *self._route(req.full_url if hasattr(req, "full_url") else req.selector)
            )
        self._opener = opener

    def _route(self, url: str) -> tuple[int, bytes]:
        for prefix, val in self._routes.items():
            if prefix in url:
                return val
        return (200, b'{"code":0,"desc":"ok"}')


class TestChallengeDetection(unittest.TestCase):
    """场景 1：403/40014 挑战判定。"""

    def test_403_status_is_challenge(self):
        self.assertTrue(ga.is_gallery_challenge(403))

    def test_40014_body_is_challenge(self):
        body = json.dumps({"code": 40014, "desc": "User Need two factor authentication"})
        self.assertTrue(ga.is_gallery_challenge(200, body))
        # 403 优先
        self.assertTrue(ga.is_gallery_challenge(403, body))

    def test_desc_match_without_code(self):
        body = json.dumps({"code": 1, "desc": "User Need two factor authentication"})
        self.assertTrue(ga.is_gallery_challenge(200, body))

    def test_normal_response_not_challenge(self):
        self.assertFalse(ga.is_gallery_challenge(200, '{"code":0,"desc":"success"}'))
        self.assertFalse(ga.is_gallery_challenge(404, ""))
        self.assertFalse(ga.is_gallery_challenge(500, "server error"))
        self.assertFalse(ga.is_gallery_challenge(200, "not json"))


class TestSmsTriggerAndMarker(unittest.TestCase):
    """场景 2：触发短信 → 授权标记落盘。"""

    def setUp(self):
        self.tmp = Path(mkdtemp(prefix="t581-"))

    def test_trigger_sms_success(self):
        sess = _PortalSessionStub(routes={
            "/home": (200, b"<html>home</html>"),
            "getSmsCode": (200, b'{"code":0,"desc":"success","data":true}'),
        })
        res = ga.trigger_gallery_sms(sess)
        self.assertTrue(res["ok"])
        # 增补十一实证：Device-Type=1 + X-Push-Uuid + langCode referer
        # （"portal" → 40035 wrong phoneNumber）
        # 2026-12-25 增补：先 GET /home 激活网关会话绑定（跳过 → 40035）
        calls = [c.args[0] for c in sess._opener.open.call_args_list]
        urls = [getattr(r, "full_url", "") for r in calls]
        self.assertTrue(any(u.endswith("/home?langCode=zh-cn") for u in urls),
                        "触发前必须重放 home 激活门户会话")
        # 增补十三：getSmsCode 必须带 ?langCode=zh-cn（裸 URL → 40035）
        self.assertIn("getSmsCode?langCode=zh-cn", urls[-1],
                      "getSmsCode URL 必须携带 langCode query")
        sms_req = calls[-1]
        self.assertEqual(sms_req.get_method(), "GET")
        headers = {k.lower(): v for k, v in sms_req.header_items()}
        self.assertEqual(headers["device-type"], "1")
        self.assertIn("-", headers["x-push-uuid"])  # UUID 形态
        self.assertTrue(headers["x-push-uuid"])
        self.assertTrue(headers["referer"].endswith("/home?langCode=zh-cn"))

    def test_trigger_sms_home_activation_failure_tolerated(self):
        """home 激活失败（网络错）不阻断——老服务端形态 getSmsCode 仍可成功。"""
        calls = {"n": 0}

        class _SeqOpener:
            def open(self, req, timeout=30):  # noqa: ANN001
                calls["n"] += 1
                if calls["n"] == 1:  # 首个请求 = home 激活
                    raise urllib.error.URLError("conn refused")
                return _FakeResponse(200, b'{"code":0,"desc":"success","data":true}')

        class _S:
            csrf_token = "tk"
            _opener = _SeqOpener()

        res = ga.trigger_gallery_sms(_S())
        self.assertTrue(res["ok"])

    def test_trigger_sms_rejected(self):
        sess = _PortalSessionStub(routes={
            "getSmsCode": (200, b'{"code":40001,"desc":"too frequent"}'),
        })
        with self.assertRaises(ga.HonorGalleryAuthError) as ctx:
            ga.trigger_gallery_sms(sess)
        self.assertIn("40001", str(ctx.exception))

    def test_trigger_sms_http_error(self):
        err = urllib.error.HTTPError(
            "url", 500, "err", {},  # type: ignore[arg-type]
            __import__("io").BytesIO(b"server boom"))
        sess = _PortalSessionStub(http_error=err)
        with self.assertRaises(ga.HonorGalleryAuthError):
            ga.trigger_gallery_sms(sess)

    def test_marker_roundtrip(self):
        marker = self.tmp / "honor_gallery_auth.json"
        ga.save_gallery_auth_marker(marker, authorized=True, masked_phone="134******56")
        loaded = ga.load_gallery_auth_marker(marker)
        self.assertIsNotNone(loaded)
        self.assertTrue(loaded["authorized"])  # type: ignore[index]
        self.assertEqual(loaded["masked_phone"], "134******56")  # type: ignore[index]
        self.assertGreater(loaded["authorized_at"], 0)  # type: ignore[index]

    def test_marker_missing_returns_none(self):
        self.assertIsNone(ga.load_gallery_auth_marker(self.tmp / "nope.json"))

    def test_marker_corrupt_returns_none(self):
        marker = self.tmp / "bad.json"
        marker.write_text("{broken", encoding="utf-8")
        self.assertIsNone(ga.load_gallery_auth_marker(marker))

    def test_marker_no_secrets(self):
        """授权标记文件不含 cookie/验证码等敏感内容。"""
        marker = self.tmp / "honor_gallery_auth.json"
        ga.save_gallery_auth_marker(marker, authorized=True, masked_phone="134******56")
        raw = marker.read_text(encoding="utf-8")
        self.assertNotIn("csrf", raw.lower())
        self.assertNotIn("cookie", raw.lower())


class TestProbeGalleryAuth(unittest.TestCase):
    """探测三态：200 已授权 / 403 未授权 / 网络异常 unknown。"""

    def test_probe_authorized(self):
        sess = _PortalSessionStub(routes={
            "queryAlbum": (200, b'{"code":0,"data":[]}'),
        })
        res = ga.probe_gallery_auth(sess)
        self.assertTrue(res["authorized"])
        self.assertNotIn("unknown", res)

    def test_probe_challenge_403(self):
        err = urllib.error.HTTPError(
            "url", 403, "Forbidden", {},  # type: ignore[arg-type]
            __import__("io").BytesIO(b'{"code":40014,"desc":"User Need two factor authentication"}'))
        sess = _PortalSessionStub(http_error=err)
        res = ga.probe_gallery_auth(sess)
        self.assertFalse(res["authorized"])
        self.assertNotIn("unknown", res)  # 403 是确定性判定，不是 unknown

    def test_probe_network_unknown(self):
        import socket
        sess = _PortalSessionStub()
        sess._opener.open.side_effect = urllib.error.URLError(socket.timeout("timeout"))
        res = ga.probe_gallery_auth(sess)
        self.assertFalse(res["authorized"])
        self.assertTrue(res.get("unknown"))  # 网络失败不误报失效


class TestSubmitCode(unittest.TestCase):
    """T63.2 真实提交：POST smsCodeCheck + headers/body + 错误分类 + 零落盘。"""

    def test_valid_code_posts_real_endpoint(self):
        sess = _PortalSessionStub(routes={
            "smsCodeCheck": (200, b'{"code":0,"desc":"success","data":true}'),
        })
        res = ga.submit_gallery_code(sess, "415390")
        self.assertTrue(res["ok"], res)
        req = sess._opener.open.call_args.args[0]
        self.assertTrue(req.full_url.endswith("/portal/authorization/smsCodeCheck"))
        self.assertEqual(req.get_method(), "POST")
        self.assertEqual(json.loads(req.data.decode("utf-8")), {"smsCode": "415390"})
        headers = {k.lower(): v for k, v in req.header_items()}
        self.assertEqual(headers["csrftoken"], "csrf-test-token")
        self.assertEqual(headers["device-type"], "1")
        self.assertEqual(headers["content-type"], "application/json")
        self.assertTrue(headers["x-push-uuid"])
        self.assertTrue(headers["referer"].endswith("/home?langCode=zh-cn"))

    def test_invalid_codes_rejected(self):
        sess = _PortalSessionStub()
        for bad in ("", "abc123", "12345", "1234567", "  ", "12a456"):
            res = ga.submit_gallery_code(sess, bad)
            self.assertFalse(res["ok"], f"应拒绝: {bad!r}")
            self.assertEqual(res["kind"], "invalid_format")
        sess._opener.open.assert_not_called()

    def test_expired_and_wrong_code_classified(self):
        for desc, kind in (
            ("验证码不存在或已过期", "expired"),
            ("验证码错误", "invalid"),
            ("too frequent", "rejected"),
        ):
            sess = _PortalSessionStub(routes={
                "smsCodeCheck": (200, json.dumps(
                    {"code": 40001, "desc": desc}, ensure_ascii=False
                ).encode("utf-8")),
            })
            with self.assertRaises(ga.HonorGalleryAuthError) as ctx:
                ga.submit_gallery_code(sess, "415390")
            self.assertEqual(ctx.exception.kind, kind)
            self.assertIn("请", str(ctx.exception))
            self.assertNotIn("415390", str(ctx.exception))  # 验证码不进错误文案/日志

    def test_network_error_classified(self):
        import socket
        sess = _PortalSessionStub()
        sess._opener.open.side_effect = urllib.error.URLError(socket.timeout("t"))
        with self.assertRaises(ga.HonorGalleryAuthError) as ctx:
            ga.submit_gallery_code(sess, "415390")
        self.assertEqual(ctx.exception.kind, "network")

    def test_http_error_body_classified(self):
        err = urllib.error.HTTPError(
            "url", 400, "bad", {}, __import__("io").BytesIO(
                json.dumps({"code": 1, "desc": "验证码已过期"},
                           ensure_ascii=False).encode("utf-8")))
        sess = _PortalSessionStub(http_error=err)
        with self.assertRaises(ga.HonorGalleryAuthError) as ctx:
            ga.submit_gallery_code(sess, "415390")
        self.assertEqual(ctx.exception.kind, "expired")

    def test_code_not_persisted(self):
        """验证码只走请求体：不挂会话属性、不写任何本地文件。"""
        sess = _PortalSessionStub(routes={
            "smsCodeCheck": (200, b'{"code":0,"desc":"success","data":true}'),
        })
        ga.submit_gallery_code(sess, "415390")
        self.assertFalse(hasattr(sess, "gallery_sms_code"))
        self.assertFalse(hasattr(sess, "_saved_code"))


class TestPendingSession(unittest.TestCase):
    """场景 3/4：挂起会话 TTL 与恢复。"""

    def setUp(self):
        self.tmp = Path(mkdtemp(prefix="t581p-"))
        self.pending = self.tmp / ga.GALLERY_PENDING_FILE

    def test_pending_roundtrip(self):
        ga.save_gallery_pending(self.pending, "134******56",
                                 {"hc_CSRF_Token": "x"})
        loaded = ga.load_gallery_pending(self.pending)
        self.assertEqual(loaded["masked_phone"], "134******56")
        self.assertEqual(loaded["cookies"], {"hc_CSRF_Token": "x"})

    def test_pending_ttl_expired(self):
        ga.save_gallery_pending(self.pending, "134******56", {})
        # 回拨 created_at 模拟过期
        payload = json.loads(self.pending.read_text(encoding="utf-8"))
        payload["created_at"] = time.time() - ga.GALLERY_PENDING_TTL - 1
        self.pending.write_text(json.dumps(payload), encoding="utf-8")
        with self.assertRaises(ga.HonorGalleryAuthError) as ctx:
            ga.load_gallery_pending(self.pending)
        self.assertIn("过期", str(ctx.exception))

    def test_pending_missing_raises(self):
        with self.assertRaises(ga.HonorGalleryAuthError) as ctx:
            ga.load_gallery_pending(self.pending)
        self.assertIn("没有挂起", str(ctx.exception))

    def test_pending_corrupt_raises(self):
        self.pending.write_text("{broken", encoding="utf-8")
        with self.assertRaises(ga.HonorGalleryAuthError):
            ga.load_gallery_pending(self.pending)

    def test_pending_stores_no_sms_code(self):
        """挂起会话不落验证码（敏感信息纪律）。"""
        ga.save_gallery_pending(self.pending, "134******56", {"a": "b"})
        raw = self.pending.read_text(encoding="utf-8")
        self.assertNotIn("code", raw.lower())


class TestSmsCooldown(unittest.TestCase):
    """T63.3：5 分钟短信冷却（复用 pending created_at）。"""

    def setUp(self):
        self.tmp = Path(mkdtemp(prefix="t581cd-"))
        self.pending = self.tmp / ga.GALLERY_PENDING_FILE

    def test_no_pending_allows_immediately(self):
        self.assertEqual(ga.gallery_sms_cooldown_remaining(self.pending), 0)

    def test_boundary_299_blocked_301_allowed(self):
        now = time.time()
        ga.save_gallery_pending(self.pending, "134******56", {})
        self.assertEqual(ga.gallery_sms_cooldown_remaining(self.pending, now=now), 300)
        self.assertEqual(
            ga.gallery_sms_cooldown_remaining(self.pending, now=now + 299), 1)
        self.assertEqual(
            ga.gallery_sms_cooldown_remaining(self.pending, now=now + 301), 0)

    def test_corrupt_pending_does_not_block(self):
        self.pending.write_text("{broken", encoding="utf-8")
        self.assertEqual(ga.gallery_sms_cooldown_remaining(self.pending), 0)

    def test_cooldown_reads_created_at_without_ttl(self):
        """check_ttl=False：冷却只读 created_at，不因 pending 业务校验被跳过。"""
        ga.save_gallery_pending(self.pending, "134******56", {})
        payload = json.loads(self.pending.read_text(encoding="utf-8"))
        payload["created_at"] = time.time() - 240
        self.pending.write_text(json.dumps(payload), encoding="utf-8")
        self.assertEqual(ga.gallery_sms_cooldown_remaining(self.pending), 60)


if __name__ == "__main__":
    unittest.main()
