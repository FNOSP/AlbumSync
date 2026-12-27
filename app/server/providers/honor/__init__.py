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
import urllib.error
import urllib.request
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
from providers.honor import gallery_auth as ga
from providers.honor.portal_session import (
    HonorPortalSession,
    HonorPortalSessionError,
    complete_login,
    import_curl_session,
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
        """账密登录入口。

        T66.9 设备指纹直登：有 _fingerprint_getter 时一键直登——CAS 会话 →
        hwmeta 提交 remoteLogin → complete_login → 落盘门户会话，全程不取
        图片验证码、不落 pending、不抛挑战（12-22 实证：带合法 hwmeta 时
        remoteLogin 直达密码校验层，图片码/极验均不再出现）。
        无 getter 保留老两段式（取图挂起 → submit_challenge）；凭据缺失抛
        AuthExpiredError；极验（指纹失效重采后仍失败）抛 GeeTestRequiredError
        引导 cURL。密码不落盘（提交时注入）。
        """
        account = str(self._account.get("username") or "").strip()
        if not account:
            raise AuthExpiredError(self.credentials_hint)
        try:
            sess = start_cas_session()
        except (HonorCasError, HonorPortalSessionError) as exc:
            raise AuthExpiredError(f"荣耀登录链路失败: {exc}") from exc

        if self._fingerprint_getter is not None:
            # ---- T66.9 指纹直登链（主路径）----
            password = self._resolve_password()
            if not password:
                raise AuthExpiredError(
                    "账号密码缺失或解密失败，请到账号设置重新保存密码")
            hwmeta_len_holder = {"len": 0}

            class _LenGetter:
                """透传 getter，同时记录实际提交的 hwmeta 长度（日志用）。"""

                def __init__(self, inner: Any) -> None:
                    self._inner = inner

                def __call__(self, platform: str) -> str:
                    v = str(self._inner(platform) or "")
                    hwmeta_len_holder["len"] = max(hwmeta_len_holder["len"], len(v))
                    return v

                def __getattr__(self, name: str) -> Any:
                    return getattr(self._inner, name)

            inner_getter = self._fingerprint_getter
            self._fingerprint_getter = _LenGetter(inner_getter)
            try:
                callback = self._submit_login_with_fingerprint(
                    sess, account, password, code="")
            finally:
                self._fingerprint_getter = inner_getter
            portal = complete_login(sess, callback)
            path = self.config_dir / portal_session_filename(
                self.account_id or account)
            save_portal_session(
                portal, path, key=self._key(), account_id=self.account_id)
            self._clear_pending()  # 清掉历史两段式残留，防 UI 恢复旧图码
            logger.info(
                "honor fingerprint direct login ok (user_id=%s, hwmeta len=%d)",
                portal.user_id or "(unknown)", hwmeta_len_holder["len"])
            return portal

        # ---- 无指纹 getter：老两段式（图片码挂起；含 T61.3 极验预判）----
        # T61.3：极验会话（type=1）不再展示「假图片码」死循环——直接引导
        # cURL 导入（浏览器登录后复制请求），不取图、不挂起。
        if sess.display_captcha_type == "1":
            logger.info(
                "honor session routed to geetest (displayCaptchaType=1); "
                "skip fake image captcha, guide to browser login / cURL import"
            )
            raise GeeTestRequiredError()
        try:
            png, mime = fetch_captcha_image(sess)
        except HonorCasError as exc:
            raise AuthExpiredError(f"获取验证码图片失败: {exc}") from exc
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
            callback = self._submit_login_with_fingerprint(
                sess, str(account), password, code)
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

    # ------------------------------------------------------------------
    # T66.4：hwmeta 指纹注入 + 极验自动重采（一次）
    # ------------------------------------------------------------------

    _fingerprint_getter: Any = None  # scheduler 注入（设备级缓存访问器）

    def _resolve_hwmeta(self) -> str:
        """取荣耀 hwmeta（注入的 getter → 缓存命中值；miss 时主动采集）。

        T66.8a 修复：原设计只在「旧指纹失效」时重采，首次登录缓存空 →
        hwmeta="" → 直接极验，采集器永远不被调用（组件就绪但登录仍失败）。
        现在 cache miss 时调 getter.collect() 主动采集一次（浏览器已就绪时
        成本约 9 秒首启 + 采集；未就绪时 collect 抛异常 → fallback 空串）。
        """
        getter = self._fingerprint_getter
        if getter is None:
            return ""
        try:
            cached = str(getter("honor") or "")
        except Exception as exc:  # noqa: BLE001 - 指纹读取失败不阻断登录
            logger.info("honor hwmeta resolve failed (fallback): %s", exc)
            cached = ""
        if cached:
            return cached
        # 首次登录：缓存空 → 主动采集（幂等；浏览器组件未就绪时抛异常 fallback）
        _collect = getattr(getter, "collect", None)
        if _collect is None:
            return ""
        try:
            fresh = str(_collect("honor") or "")
        except Exception as exc:  # noqa: BLE001 - 采失败走老语义（引导 cURL）
            logger.info("honor hwmeta collect unavailable (fallback): %s", exc)
            return ""
        if fresh:
            logger.info("honor hwmeta collected on first login (len=%d)",
                        len(fresh))
        return fresh

    def _submit_login_with_fingerprint(self, sess: Any, account: str,
                                       password: str, code: str) -> str:
        """提交登录（带 hwmeta；10000004 → invalidate + 重采重试一次）。"""
        hwmeta = self._resolve_hwmeta()
        try:
            return submit_login(sess, account, password, code,
                                hwmeta=hwmeta)
        except GeeTestRequiredError:
            # 极验 = 指纹缺失/失效（T66.4 实证）。缓存里有旧指纹 → 失效重采重试一次
            if not hwmeta:
                raise  # 本来就没指纹 → 老语义（引导 cURL）
            logger.info(
                "honor login: geetest with stale hwmeta, invalidate & retry once")
            getter = self._fingerprint_getter
            if getter is None:
                raise
            try:
                from fingerprint_cache import FingerprintUnavailableError
                _invalidate = getattr(getter, "invalidate", None)
                _collect = getattr(getter, "collect", None)
                if _invalidate:
                    _invalidate("honor")
                fresh = _collect("honor") if _collect else None
            except (FingerprintUnavailableError, Exception):  # noqa: BLE001
                fresh = None
            if not fresh:
                raise
            return submit_login(sess, account, password, code,
                                hwmeta=str(fresh))

    # ---------- T58.4 图库二次授权编排（登录流程第三步） ----------

    def _gallery_marker_path(self) -> Path:
        return self.config_dir / ga.GALLERY_AUTH_FILE

    def _gallery_pending_path(self) -> Path:
        return self.config_dir / ga.GALLERY_PENDING_FILE

    def ensure_gallery_auth(self, *, auto_trigger_sms: bool = True,
                            force: bool = False) -> dict[str, Any]:
        """登录第三步/同步前编排：探测图库授权态，未授权触发短信挑战。

        场景（T58.4 任务定案）：
        - 登录流程第三步：complete_login 成功后 strategy 调本方法（auto_trigger_sms=True）
          → 探测未授权 → 触发短信 + 挂起会话 → UI 展示输码（连续第三步体验）
        - 同步前探测：daemon 每轮调（auto_trigger_sms=False，不在后台发短信）
          → 失效 → 返回状态由调度层停 daemon + 标记（对齐 T52 auth_paused 模式）
        - T64.5：force=True 显式强制触发（用户确认后绕过 5 分钟冷却，日志留痕）

        Returns: {authorized, masked_phone?, triggered?}
        """
        portal = self.get_session_if_present()
        if portal is None:
            return {"authorized": False, "need_login": True}

        probe = ga.probe_gallery_auth(portal)
        if probe.get("authorized"):
            ga.save_gallery_auth_marker(self._gallery_marker_path(),
                                        authorized=True)
            logger.info("honor gallery auth: probe ok (already authorized)")
            return {"authorized": True}
        if probe.get("session_expired"):
            # 会话 401（User is not logged in）≠ 图库未授权——底层登录态已失效，
            # 旧授权标记不可信：明确引导重新登录（T64.8 缺陷 A 修复）。
            logger.info("honor gallery auth: portal session expired (401)")
            return {"authorized": False, "need_login": True,
                    "session_expired": True}
        if probe.get("unknown"):
            # 网络异常不误报失效——保持现状
            marker = ga.load_gallery_auth_marker(self._gallery_marker_path())
            return {"authorized": bool(marker and marker.get("authorized")),
                    "unknown": True}

        # 确定性未授权（403/40014）
        logger.info(
            "honor gallery auth: challenge detected (auto=%s)", auto_trigger_sms,
        )
        if not auto_trigger_sms:
            ga.save_gallery_auth_marker(self._gallery_marker_path(),
                                        authorized=False)
            return {"authorized": False, "need_reauth": True}

        # T63.3：防风控——两次短信触发间隔须 > 5 分钟。冷却时间点落 pending
        # created_at，进程重启后依然有效；冷却中不再发 getSmsCode。
        # T64.5：force=True（用户显式强制重发）时绕过冷却。
        if not force:
            remaining = ga.gallery_sms_cooldown_remaining(self._gallery_pending_path())
            if remaining > 0:
                logger.info(
                    "honor gallery auth: sms cooldown active (remaining=%ss)", remaining
                )
                return {"authorized": False, "triggered": False,
                        "cooldown_remaining_sec": remaining,
                        "masked_phone": self._masked_phone()}
        if force:
            logger.info("honor gallery auth: forced_resend (bypassing cooldown)")

        # 登录第三步：触发短信 + 挂起
        sms = ga.trigger_gallery_sms(portal)
        masked = self._masked_phone()
        logger.info(
            "honor gallery auth: sms triggered (auto=%s masked=%s ok=%s)",
            auto_trigger_sms, masked, sms.get("ok"),
        )
        if sms.get("ok"):
            # T64.2：真实发码成功 → 统一 guard 记录（供跨平台冷却读取）
            from providers import sms_guard
            sms_guard.record_sms_sent(
                "honor", self.config_dir, channel="sms")
        ga.save_gallery_pending(
            self._gallery_pending_path(), masked,
            dict(portal.cookies),  # cookies 是扁平 dict（非 CookieJar），不可按 c.name 迭代
        )
        return {"authorized": False, "triggered": sms.get("ok", False),
                "masked_phone": masked}

    def _masked_phone(self) -> str:
        """脱敏手机号（登录账号是手机号时；否则返回账号前缀）。"""
        acc = str(self._account.get("username") or "")
        if len(acc) >= 11 and acc.isdigit():
            return f"{acc[:3]}******{acc[-2:]}"
        return acc[:6] + "***" if acc else ""

    def submit_gallery_code(self, code: str) -> dict[str, Any]:
        """图库授权第三步：真实 POST smsCodeCheck → queryAlbum 轻探验收闭环（T63.2）。

        流程：6 位码校验 → 挂起 TTL 校验 → 真实提交 → 轻探验收 → 授权标记落盘。
        失败按 kind 分类（invalid_format/expired/invalid/network/rejected/
        no_session/not_effective），验证码只走请求体——不落盘、不进日志。
        """
        code = str(code or "").strip()
        if not (code.isdigit() and len(code) == 6):
            return {"ok": False, "kind": "invalid_format",
                    "detail": "验证码格式应为 6 位数字"}

        try:
            pending = ga.load_gallery_pending(self._gallery_pending_path())
        except ga.HonorGalleryAuthError as exc:
            return {"ok": False, "kind": getattr(exc, "kind", "expired"),
                    "detail": str(exc)}
        portal = self.get_session_if_present()
        if portal is None:
            return {"ok": False, "kind": "no_session",
                    "detail": "门户会话不可用，请重新登录"}

        try:
            submitted = ga.submit_gallery_code(portal, code)
        except ga.HonorGalleryAuthError as exc:
            kind = getattr(exc, "kind", "protocol")
            # 日志只记分类，绝不记验证码明文
            logger.info("honor gallery auth: smsCodeCheck rejected (kind=%s)", kind)
            return {"ok": False, "kind": kind,
                    "detail": f"{exc}；请重试或重新触发短信"}
        if not submitted.get("ok"):
            return {"ok": False,
                    "kind": submitted.get("kind", "invalid_format"),
                    "detail": str(submitted.get("detail") or "验证码格式错误")}

        # 确认接口已接受 → 轻探 queryAlbum 验收授权态是否真的激活
        probe = ga.probe_gallery_auth(portal)
        if probe.get("authorized"):
            ga.save_gallery_auth_marker(
                self._gallery_marker_path(), authorized=True,
                masked_phone=pending.get("masked_phone", ""),
            )
            self._gallery_pending_path().unlink(missing_ok=True)
            logger.info("honor gallery auth: smsCodeCheck accepted, queryAlbum ok")
            return {"ok": True, "detail": "图库授权成功"}
        if probe.get("unknown"):
            return {"ok": False, "kind": "network",
                    "detail": "验证码已提交，但网络异常无法确认授权，请稍后重试"}
        logger.info("honor gallery auth: smsCodeCheck ok but queryAlbum still 403")
        return {"ok": False, "kind": "not_effective",
                "detail": "验证码已提交，但图库授权尚未生效，请稍后重试或重新触发短信"}

    def gallery_auth_status(self) -> dict[str, Any]:
        """授权态快照（前端徽章态：已授权/待授权/已失效/登录过期）。

        徽章必须反映真实状态：会话 401 时旧标记不可信（缺陷 A）——
        有会话文件时先轻探，session_expired 单列 session_expired 态；
        无会话文件/探测网络异常时回退磁盘标记（不误报）。
        T73.2（2026-12-26）：探测**确定性未授权**（403/40014，非网络异常）
        时，磁盘旧 authorized 标记同样不可信——徽章不得假绿，改报
        invalid 态（引导重新触发短信）；unknown（网络异常）分支保持
        保守回退（不误报失效）。
        """
        marker = ga.load_gallery_auth_marker(self._gallery_marker_path())
        pending_exists = self._gallery_pending_path().exists()
        portal = self.get_session_if_present()
        if portal is not None:
            probe = ga.probe_gallery_auth(portal)
            if probe.get("session_expired"):
                return {"state": "session_expired",
                        "masked_phone": (marker or {}).get("masked_phone", "")}
            if probe.get("authorized"):
                return {"state": "authorized",
                        "authorized_at": (marker or {}).get("authorized_at"),
                        "masked_phone": (marker or {}).get("masked_phone", "")}
            # T73.2：确定性未授权（403/40014）→ 徽章去假绿，报 invalid
            if not probe.get("unknown"):
                return {"state": "invalid",
                        "masked_phone": (marker or {}).get("masked_phone", ""),
                        "message": "图库授权已失效，请重新触发短信授权"}
        # 网络异常（unknown）或无会话文件：回退磁盘标记形态（保守）
        if marker is None:
            return {"state": "pending" if pending_exists else "none"}
        if marker.get("authorized"):
            return {"state": "authorized",
                    "authorized_at": marker.get("authorized_at"),
                    "masked_phone": marker.get("masked_phone", "")}
        return {"state": "expired", "masked_phone": marker.get("masked_phone", "")}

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

    def import_session(self, curl_text: str) -> Any:
        """T62.2：从浏览器 cURL 导入门户会话（对齐华为保底通道）。

        解析 cURL → 校验 hc_CSRF_Token → 心跳探活 → 加密落盘。
        登录态来自真实浏览器（极验由人过），应用侧只承接会话，不碰验证码。
        """
        account = str(self._account.get("username") or "")
        try:
            portal = import_curl_session(curl_text, user_id=account)
        except HonorPortalSessionError as exc:
            raise AuthExpiredError(f"荣耀 cURL 导入失败: {exc}") from exc
        path = self._portal_path()
        save_portal_session(portal, path, key=self._key(), account_id=self.account_id)
        logger.info(
            "honor cURL session imported (user_id=%s, cookies=%d, tgt=%s)",
            portal.user_id or "(unknown)", len(portal.cookies), portal.tgt_cookie_names,
        )
        return portal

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
    supports_curl_import=True,        # T62.2：浏览器 cURL 导入（华为同款保底通道，极验环境的稳定路线）
    supports_qr_login=False,
    supports_delete=False,
    supports_burst_expansion=False,
    supports_metadata_enrich=False,
    supports_favorites_filter=True,   # T58.3：isHwFavorite 实测存在（增补九）
    supports_live_photo_mov=False,
    supports_gallery_stats=False,
)


def make_honor_provider(auth_manager: AuthManager, account: dict[str, Any] | None = None) -> Any:
    """Provider 工厂（T58.3 数据面：HonorProvider 实装）。

    引擎侧经 strategy 的门户会话（cookie opener）调 gallery_client 四 API；
    下载走 fileproxy（cloud.honor.com 域，fileName + cookie 直传，.aspart 分片
    由引擎 sync 层管理——provider 只提供字节流写 part）。
    """
    account = account or {}

    class HonorProvider:
        """荣耀云数据面 Provider（对齐 XiaomiProvider 形态）。"""

        platform = "honor"
        account_id = str(account.get("id") or "")

        def _session(self) -> Any:
            """取当前门户会话（engine 挂在 auth_manager 上的活跃会话）。"""
            sess = auth_manager.active_honor_session(self.account_id) \
                if hasattr(auth_manager, "active_honor_session") else None
            if sess is None:
                from providers.honor.portal_session import HonorPortalSessionError
                raise HonorPortalSessionError(
                    "荣耀门户会话不可用——请先完成登录（含图库授权第三步）"
                )
            return sess

        def heartbeat_check(self) -> bool:
            """探活：门户心跳（复用 portal_session 心跳链）。"""
            try:
                from providers.honor import portal_session as ps
                sess = self._session()
                return ps._heartbeat_ok(sess) if hasattr(ps, "_heartbeat_ok") else True
            except Exception:  # noqa: BLE001 - 探活失败统一 False
                return False

        def list_albums(self, *, include_stats: bool = False) -> list:
            """相册列表（queryAlbum → AlbumInfo；default-album-1 虚拟相册含）。"""
            from providers.honor import gallery_client as gc
            return gc.list_albums(self._session())

        def list_files(self, album_id: str = "", *, date: str = "",
                       current_num: int = 0, count: int = 20) -> dict:
            """文件列表：优先按日（含相册外照片——增补九 §6 定案遍历策略），
            album_id 直查作为兼容路径。"""
            from providers.honor import gallery_client as gc
            if date:
                return gc.list_files_by_date(self._session(), date,
                                              current_num=current_num, count=count)
            if album_id:
                # albumId 维度：借 queryFileInfo albumId 参数（实测同 date 形态）
                import urllib.parse
                from providers.honor import cas_client as hc
                url = (hc.PORTAL_BASE + "/portal/gallery/queryFileInfo"
                       f"?currentNum={current_num}&count={count}"
                       f"&albumId={urllib.parse.quote(album_id)}"
                       f"&timestamp={int(__import__('time').time() * 1000)}&langCode=zh-cn")
                data = gc._get_json(self._session(), url)
                d = data.get("data") or {}
                from hwcloudpd.models import MediaStub
                items = [MediaStub(
                    unique_id=str(it.get("uniqueId") or ""),
                    album_id=str(it.get("albumId") or ""),
                    album_name="",
                    file_type=str(it.get("fileType") or "1"),
                    create_time_ms=int(it.get("datetaken") or 0),
                    is_fav=int(it.get("isHwFavorite") or 0),
                ) for it in (d.get("itemList") or []) if it.get("uniqueId")]
                return {"items": items, "has_next": bool(d.get("hasNext")),
                        "current_num": int(d.get("currentNum") or current_num)}
            raise ValueError("list_files 需要 date 或 album_id 参数")

        def download_to_part(self, url: str, part_path: Path) -> dict:
            """下载原图字节流写 part（url = fileproxy 下载 URL）。

            带 cookie 直传（hc_CSRF_Token + 网关 cookie 经门户会话 opener）；
            Range 续传/416 重下/校验由引擎 sync 层管理。
            Returns: {ok, size}
            """
            from providers.honor import cas_client as hc
            from providers.honor import gallery_client as gc
            sess = self._session()
            part_path.parent.mkdir(parents=True, exist_ok=True)
            req = urllib.request.Request(url, method="GET", headers={
                "User-Agent": hc.USER_AGENT,
                "Csrftoken": sess.csrf_token,
                "Referer": hc.PORTAL_BASE + "/album/timePhoto",
            })
            try:
                with sess._opener.open(req, timeout=120) as resp:
                    total = 0
                    with open(part_path, "wb") as f:
                        while True:
                            chunk = resp.read(64 * 1024)
                            if not chunk:
                                break
                            f.write(chunk)
                            total += len(chunk)
                return {"ok": True, "size": total}
            except urllib.error.HTTPError as exc:
                return {"ok": False, "size": 0,
                        "detail": f"下载 HTTP {exc.code}"}
            except (urllib.error.URLError, OSError) as exc:
                return {"ok": False, "size": 0, "detail": str(exc)[:120]}

        def get_download_url(self, cloud_path: str, file_name: str) -> str:
            """构造 fileproxy 下载 URL（引擎 sync 拿到后回传 download_to_part）。"""
            from providers.honor import gallery_client as gc
            return gc.fileproxy_download_url(cloud_path, file_name)

    return HonorProvider()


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

