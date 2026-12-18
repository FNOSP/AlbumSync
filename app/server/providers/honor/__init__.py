#!/usr/bin/env python3
"""providers/honor 包：荣耀云相册平台实现（T57 起）。

Phase 1（T57 最小化图片验证码登录）：仅认证闭环。
- cas_client.py: CAS 三步链 + 验证码 + 登录提交（纯标准库）
- portal_session.py: 回调闭环 + 门户会话加密落盘
- HonorAuthStrategy: 两段式状态机（web_login 抛验证码图 → submit_challenge 恢复）

设计约束（对齐 base.py 模块约定）：
- 不反向依赖 app_runtime/scheduler；
- 异常体系复用 hwcloudpd.models；
- 会话/凭据落盘走 crypto_box。
"""
from __future__ import annotations

import base64
import http.cookiejar
import json
import logging
import time
from pathlib import Path
from typing import Any

from hwcloudpd.auth import AuthManager
from hwcloudpd.models import AuthExpiredError
from providers.honor.cas_client import _host_of
from providers.base import BaseAuthStrategy, ProviderCapabilities
from providers.honor.cas_client import (
    PORTAL_BASE,
    SESSION_TTL_SECONDS,
    GeeTestRequiredError,
    HonorCasError,
    HonorCasSession,
    fetch_captcha_image,
    refresh_captcha,
    start_cas_session,
    submit_login,
)
from providers.honor.portal_session import (
    HonorPortalSession,
    HonorPortalSessionError,
    complete_login,
    load_portal_session,
    portal_session_filename,
    save_portal_session,
)

import crypto_box

logger = logging.getLogger("albumsync.providers.honor")

# 挂起挑战文件名（会话 JSON，落账号目录；对齐华为 cas_pending_2fa.json 惯例）
PENDING_FILE = "honor_pending_captcha.json"


class HonorCaptchaChallengeError(AuthExpiredError):
    """web_login 抛出的验证码挑战：携带 base64 图片 + session_id 供 UI 渲染。

    UI 流程：捕获此异常 → 展示 image（data:image/png;base64,<image_b64>）+
    输入框 → 用户提交后调 submit_challenge(code)。
    """

    def __init__(self, message: str, *, image_b64: str = "", session_id: str = "") -> None:
        super().__init__(message)
        self.image_b64 = image_b64
        self.session_id = session_id


class HonorAuthStrategy(BaseAuthStrategy):
    """荣耀云两段式登录策略（图片验证码）。

    状态机：
    1. web_login(account, password)：走 CAS 三步链 → 取验证码图 → 会话序列化落
       pending 文件 → 抛 HonorCaptchaChallengeError(base64 图)
    2. UI 展示图 + 输入框（换一张 = refresh_pending_captcha）
    3. submit_challenge(code)：恢复会话（TTL 校验）→ submit_login → complete_login
       → 门户会话加密落盘 → 返回 HonorPortalSession
    密码用后即弃：仅在 submit_challenge 时从 account 解密注入，不落 pending 文件。
    """

    PLATFORM = "honor"
    # 平台元数据（BaseAuthStrategy 约定）
    platform_label = "荣耀云相册"
    credentials_hint = "请先在「同步设置」中填写荣耀账号与密码"
    login_success_hint = "登录成功（图片验证码通过，门户会话已加密保存）"
    auth_recovery_hint = (
        "若验证码多次失败或触发极验滑块，请在浏览器完成一次登录后，"
        "通过「认证与安全」导入 cloud.honor.com 域下请求的 cURL 登录态。"
    )
    qr_login_hint = ""

    def __init__(
        self,
        auth_manager: AuthManager,
        account: dict[str, Any] | None = None,
        *,
        config_dir: Path | None = None,
        secret_key_fn: Any = None,
    ) -> None:
        account = account or {}
        self.auth_manager = auth_manager
        self.account_id = str(account.get("id") or "")
        self._account = account
        # 账号目录（挂起文件/门户会话落盘处）：优先显式传入（app_runtime 注入），
        # 否则回落 auth_manager.config_dir（对齐华为策略的目录约定）
        self.config_dir = Path(config_dir or getattr(auth_manager, "config_dir", "."))
        # 密钥获取函数：签名 () -> bytes（app_runtime.secret_key）；缺省自建
        self._secret_key_fn = secret_key_fn

    # ------------------------------------------------------------------
    # 密钥
    # ------------------------------------------------------------------

    def _key(self) -> bytes:
        if self._secret_key_fn is not None:
            return self._secret_key_fn()
        return crypto_box.load_or_create_key(self.config_dir / "secret.key")

    # ------------------------------------------------------------------
    # 两段式状态机
    # ------------------------------------------------------------------

    def web_login(self, *, prompt_fn: Any = None, output_fn: Any = None,
                  interactive: bool = False) -> Any:
        """第一段：CAS 链 + 取验证码图，抛 HonorCaptchaChallengeError。

        凭据缺失抛 AuthExpiredError。密码不落盘（submit_challenge 时再注入）。
        """
        if not (str(self._account.get("username") or "").strip()):
            raise AuthExpiredError(self.credentials_hint)
        try:
            sess = start_cas_session()
        except (HonorCasError, HonorPortalSessionError) as exc:
            raise AuthExpiredError(f"荣耀登录链路失败: {exc}") from exc
        try:
            png, mime = fetch_captcha_image(sess)
        except HonorCasError as exc:
            raise AuthExpiredError(f"获取验证码图片失败: {exc}") from exc
        # 极验路由提示（会话配置指示极验时仍尝试取图，失败则引导）
        if sess.display_captcha_type == "1":
            logger.info(
                "honor session routed to geetest (displayCaptchaType=1); "
                "image captcha endpoint still attempted"
            )
        self._save_pending(sess)
        raise HonorCaptchaChallengeError(
            "请输入图片验证码",
            image_b64=base64.b64encode(png).decode("ascii"),
            session_id=self.account_id or "default",
        )

    def refresh_pending_captcha(self) -> dict[str, Any]:
        """换一张：恢复挂起会话重取验证码图。返回 {image_b64}。"""
        sess = self._load_pending()
        if sess is None:
            raise AuthExpiredError("没有待输入的验证码会话（过期或未发起登录）")
        try:
            png, _mime = refresh_captcha(sess)
        except HonorCasError as exc:
            raise AuthExpiredError(f"刷新验证码失败: {exc}") from exc
        self._save_pending(sess)  # 刷新后更新会话（cookies 可能有轮换）
        return {"image_b64": base64.b64encode(png).decode("ascii")}

    def pending_challenge(self) -> dict[str, Any] | None:
        """待验证挑战信息（auth_status/UI 轮询用）。"""
        sess = self._load_pending(check_ttl=True)
        if sess is None:
            return None
        return {
            "flow": "honor_captcha",
            "session_id": self.account_id or "default",
            "created_at": sess.created_at,
            "display_captcha_type": sess.display_captcha_type or "0",
        }

    def submit_challenge(self, code: str, *, prompt_fn: Any = None,
                         output_fn: Any = None) -> Any:
        """第二段：恢复会话 + 提交登录。成功返回 HonorPortalSession。

        验证码错抛 CaptchaRetryError（可重试，会话保留）；极验抛
        GeeTestRequiredError（终态引导 cURL）；过期抛 AuthExpiredError 并清理。
        """
        code = str(code or "").strip()
        if not code:
            raise AuthExpiredError("验证码不能为空")
        sess = self._load_pending(check_ttl=True)
        if sess is None:
            raise AuthExpiredError(
                "验证码会话已过期（5 分钟），请重新发起登录"
            )
        account = self._account.get("username") or ""
        password = self._resolve_password()
        from providers.honor.cas_client import CaptchaRetryError

        try:
            callback = submit_login(sess, str(account), password, code)
        except CaptchaRetryError:
            # 验证码错：保留挂起会话（可重试，UI 提示重取图片）
            raise
        except GeeTestRequiredError:
            self._clear_pending()
            raise
        except HonorCasError as exc:
            self._clear_pending()
            raise AuthExpiredError(f"登录提交失败: {exc}") from exc
        try:
            portal = complete_login(sess, callback)
        except HonorPortalSessionError as exc:
            self._clear_pending()
            raise AuthExpiredError(f"门户会话落地失败: {exc}") from exc
        # 落盘门户会话 + 清理挂起
        path = self.config_dir / portal_session_filename(self.account_id or str(account))
        save_portal_session(portal, path, key=self._key(), account_id=self.account_id)
        self._clear_pending()
        return portal

    def is_valid(self) -> bool:
        """门户会话文件存在且可解密（不触发网络探活）。"""
        portal = self.get_session_if_present()
        return portal is not None

    def probe_session(self) -> bool:
        """在线探活：心跳 + 失败先免密续期再判失效（T57.8c 编排）。

        优先级（对齐华为 can_attempt_login：TGT > 凭据）：
        1. 心跳探活通过 → True
        2. 心跳失败但持有 TGT → renew_session 免密续期 → 成功即 True（无验证码）
        3. 续期失败/无 TGT → False（上层引导完整登录）

        防死循环：renew 失败不再重入（单次尝试）；本方法不做退避重试。
        """
        portal = self.get_session_if_present()
        if portal is None:
            return False
        # 1. 心跳探活
        if self._heartbeat_ok(portal):
            return True
        # 2. TGT 快路续期（一次）
        if portal.has_tgt:
            try:
                self.renew_session()
                logger.info("honor session auto-renewed via TGT after heartbeat failure")
                return True
            except AuthExpiredError as exc:
                logger.info("honor TGT renewal failed (fallback to full login): %s", exc)
                return False
        return False

    def _heartbeat_ok(self, portal: HonorPortalSession) -> bool:
        """门户心跳探活（Csrftoken + Device-Type 头；code=0 即活）。

        portal 会话 cookie（hc_CSRF_Token/cloudHonor-agw-cookie 等门户域键值）
        显式塞入 CookieJar 再发请求——会话保存形态是扁平 dict（丢 domain 属性），
        按 cookie 名匹配门户域注入（T57.8d 真机验证发现：空 jar 导致心跳必 401）。
        PORTAL_BASE 经 cas_client 模块动态读取（测试 patch 生效）。
        """
        try:
            from providers.honor import cas_client as _hc
            import urllib.request
            req = urllib.request.Request(
                _hc.PORTAL_BASE + "/portal/authorization/heartBeatCheck",
                headers={
                    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                                  "AppleWebKit/537.36 (KHTML, like Gecko) "
                                  "Chrome/131.0.0.0 Safari/537.36",
                    "Csrftoken": portal.csrf_token,
                    "Device-Type": "1",
                    "Referer": _hc.PORTAL_BASE + "/home",
                    "Accept": "application/json",
                },
            )
            cj = http.cookiejar.CookieJar()
            # 门户域 cookie 注入（扁平 dict → jar；domain 绑门户 host，path=/）
            portal_host = _host_of(_hc.PORTAL_BASE)
            cookie_secure = _hc.PORTAL_BASE.startswith("https")
            for name, value in portal.cookies.items():
                if not value or name in ("CASTGC",):
                    continue  # TGT 留给 CAS 域（续期链专用），不发门户心跳
                cj.set_cookie(http.cookiejar.Cookie(
                    version=0, name=name, value=value,
                    port=None, port_specified=False,
                    domain=portal_host, domain_specified=False,
                    domain_initial_dot=False,
                    path="/", path_specified=True,
                    secure=cookie_secure, expires=None, discard=True,
                    comment=None, comment_url=None, rest={}, rfc2109=False,
                ))
            opener = urllib.request.build_opener(
                urllib.request.HTTPCookieProcessor(cj)
            )
            with opener.open(req, timeout=30) as resp:
                data = json.loads(resp.read().decode("utf-8", "replace"))
            return int(data.get("code", -1)) == 0
        except Exception as exc:  # noqa: BLE001 - 探活失败统一走续期链
            logger.debug("honor heartbeat probe failed: %s", exc)
            return False

    def invalidate(self) -> None:
        """清除门户会话文件（保留可重导凭据）。"""
        path = self.config_dir / portal_session_filename(self.account_id or "default")
        try:
            path.unlink(missing_ok=True)
        except Exception as exc:  # noqa: BLE001
            logger.warning("invalidate honor portal session failed: %s", exc)
        self._clear_pending()

    # ------------------------------------------------------------------
    # AuthStrategy 协议其余成员（Phase 1 保守默认）
    # ------------------------------------------------------------------

    def has_credentials(self) -> bool:
        return bool(str(self._account.get("username") or "").strip())

    def get_session_if_present(self) -> Any:
        path = self.config_dir / portal_session_filename(self.account_id or "default")
        try:
            return load_portal_session(
                path, key=self._key(), account_id=self.account_id
            )
        except HonorPortalSessionError:
            return None

    def auth_probe(self) -> dict[str, Any]:
        return {
            "pending_2fa": self.pending_challenge(),
            "has_cas_tgt": self.is_valid(),
            "credentials_configured": self.has_credentials(),
        }

    # ------------------------------------------------------------------
    # 免密续期（T57.8b：TGT 信任浏览器快路，续期不弹验证码）
    # ------------------------------------------------------------------

    def renew_session(self) -> HonorPortalSession:
        """免密续期：加载既有会话（含 TGT）→ authorize 302 链拿 code → 重建门户会话。

        链路（增补七 §4 / 增补八 6h 长效实证）：CASTGC cookie → GET authorize
        → 302 秒发 OAuth code → POST authorization/login 换门户会话 → 心跳闭环。

        成功：更新 portal.json（新 csrf/cookies），返回新会话——全程无验证码。
        失败：抛 SessionRenewalError（TGT 失效/缺失）；**原会话文件保持不动**
        （调用方降级 web_login 完整流程），上层语义 = AuthExpiredError 子类。

        注意：续期期间**绝不触碰验证码链路**（fetch_captcha_image 不会被调用）。
        """
        from providers.honor.cas_client import renew_session as _renew_cas
        from providers.honor.cas_client import SessionRenewalError

        portal = self.get_session_if_present()
        if portal is None:
            raise SessionRenewalError("本地无门户会话，无法续期；请走完整登录")
        if not portal.has_tgt:
            raise SessionRenewalError(
                "门户会话不含信任 TGT，无法免密续期；请走完整登录（账密+验证码）"
            )
        logger.info(
            "honor renewing portal session via TGT fast-path (cookies: %s)",
            portal.tgt_cookie_names,
        )
        sess, callback = _renew_cas(portal.cookies)
        # 复用 T57.4 回调闭环（心跳探活 + 信任续约 + TGT 重扫）
        portal_new = complete_login(sess, callback)
        path = self._portal_path()
        save_portal_session(
            portal_new, path, key=self._key(), account_id=self.account_id
        )
        logger.info("honor portal session renewed (no captcha involved)")
        return portal_new

    def _portal_path(self) -> Path:
        return self.config_dir / portal_session_filename(
            self.account_id or str(self._account.get("username") or "default")
        )

    def session_info(self, session: Any) -> dict[str, Any]:
        if isinstance(session, HonorPortalSession):
            return {
                "user_id": session.user_id,
                "login_sec_level": None,
                "session_updated_at": session.created_at or None,
            }
        return {
            "user_id": str(getattr(session, "user_id", "") or ""),
            "login_sec_level": None,
            "session_updated_at": getattr(session, "updated_at", None),
        }

    # ------------------------------------------------------------------
    # 挂起会话文件管理
    # ------------------------------------------------------------------

    def _pending_path(self) -> Path:
        return self.config_dir / PENDING_FILE

    def _save_pending(self, sess: HonorCasSession) -> None:
        payload = {
            "v": 1,
            "account_id": self.account_id,
            "created_at": time.time(),
            "session": sess.to_json(),
        }
        tmp = self._pending_path().with_suffix(".json.tmp")
        tmp.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
        tmp.replace(self._pending_path())

    def _load_pending(self, *, check_ttl: bool = False) -> HonorCasSession | None:
        path = self._pending_path()
        if not path.exists():
            return None
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            sess = HonorCasSession.from_json(data["session"])
        except (json.JSONDecodeError, KeyError, ValueError) as exc:
            logger.warning("honor pending session corrupt: %s", exc)
            self._clear_pending()
            return None
        if check_ttl and sess.is_expired(SESSION_TTL_SECONDS):
            self._clear_pending()
            return None
        return sess

    def _clear_pending(self) -> None:
        try:
            self._pending_path().unlink(missing_ok=True)
        except Exception as exc:  # noqa: BLE001
            logger.warning("clear honor pending failed: %s", exc)

    def _resolve_password(self) -> str:
        """从 account 解密密码（运行时注入解密函数；Phase 1 直读明文字段兜底）。"""
        pw = self._account.get("password") or ""
        if isinstance(pw, dict):
            try:
                return crypto_box.open_text(self._key(), pw)
            except Exception as exc:  # noqa: BLE001
                logger.warning("honor password decrypt failed: %s", exc)
                return ""
        return str(pw)


# 能力声明：Phase 1 仅认证（数据面全 False，引擎自动钳制）
HONOR_CAPABILITIES = ProviderCapabilities(
    platform="honor",
    display_name="荣耀云相册",
    supports_web_login_2fa=True,      # 两段式（图片验证码）
    supports_curl_import=False,       # Phase 1 先聚焦验证码登录；cURL 导入后置
    supports_qr_login=False,
    supports_delete=False,
    supports_burst_expansion=False,
    supports_metadata_enrich=False,
    supports_favorites_filter=False,
    supports_live_photo_mov=False,
    supports_gallery_stats=False,
)


def make_honor_provider(auth_manager: AuthManager, account: dict[str, Any] | None = None) -> Any:
    """Provider 工厂（Phase 1 无数据面；返回占位供注册表兼容）。"""
    account = account or {}

    class _HonorProviderStub:
        """数据面占位：T58 实现图库接口前的临时形态。"""

        platform = "honor"
        account_id = str(account.get("id") or "")

        def heartbeat_check(self) -> bool:  # pragma: no cover - stub
            return False

    return _HonorProviderStub()


def make_honor_auth_strategy(auth_manager: AuthManager, account: dict[str, Any] | None = None) -> HonorAuthStrategy:
    return HonorAuthStrategy(auth_manager, account)


__all__ = [
    "HONOR_CAPABILITIES",
    "HonorAuthStrategy",
    "HonorCaptchaChallengeError",
    "make_honor_auth_strategy",
    "make_honor_provider",
    "PENDING_FILE",
]

