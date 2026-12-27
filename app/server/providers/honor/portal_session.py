#!/usr/bin/env python3
"""荣耀云门户会话落地与保活（T57.4）。

登录成功（jsRemoteLogin 返回 callbackURL）后的闭环：
1. GET callbackURL → 跟随 302 至 cloud.honor.com/home（门户种 hc_CSRF_Token cookie）
2. GET /portal/authorization/heartBeatCheck（头 Csrftoken + Device-Type:1）验证会话活性
3. 门户会话（cookies + csrf_token + user_id）经 crypto_box 机器密钥加密落
   honor_<account_id>_portal.json
4. updateTrustBrowser(trustBrowser=1) 容错调用（降低后续登录验证码频率；失败仅告警）

协议实证：docs/spike-honor/SPIKE-RESULT.md（hc_CSRF_Token/Csrftoken 头/heartBeatCheck）。
"""
from __future__ import annotations

import http.cookiejar
import json
import logging
import re
import shlex
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

import crypto_box
from providers.honor.cas_client import (
    CAS_AJAX_BASE,
    PORTAL_BASE,
    USER_AGENT,
    HonorCasError,
    HonorCasSession,
    _host_of,
    _post_cas_ajax,
    _normalize_account,
)
from hwcloudpd.models import AuthExpiredError

logger = logging.getLogger("albumsync.providers.honor")

PORTAL_HEARTBEAT_PATH = "/portal/authorization/heartBeatCheck"
PORTAL_USER_INFO_PATH = "/portal/user/info"
PORTAL_CSRF_COOKIE = "hc_CSRF_Token"
PORTAL_AAD_PREFIX = "honor-portal-session:"

# code 换门户会话的端点（增补七实证：POST + 查询参数与 JSON body 双份传参，
# 响应 code=0 后网关种全套门户 cookie；仅 GET callbackURL 时 SPA 壳不种 cookie）
PORTAL_AUTH_LOGIN_PATH = "/portal/authorization/login"

# 会话文件 schema 版本
PORTAL_SCHEMA_VERSION = 2

# CAS TGT cookie 前缀（信任浏览器长效票据，华为系同名 CASTGC；
# 服务端在 updateTrustBrowser 后种下，续期快路靠它免密重登——T57.8）
TGT_COOKIE_PREFIXES = ("CASTGC",)


class HonorPortalSessionError(AuthExpiredError):
    """门户会话落地/探活失败。"""


def _scan_tgt_cookie_names(cookies: dict[str, str]) -> list[str]:
    """扫描 cookie dict 中的 TGT cookie 名（CASTGC* 前缀，对齐华为 _has_cas_tgt 语义）。"""
    return sorted(
        name for name in cookies
        if name.upper().startswith(TGT_COOKIE_PREFIXES) and cookies.get(name)
    )


class HonorPortalSession:
    """已落地的荣耀云门户会话（解密后的内存形态）。

    Attributes:
        cookies: 全域 cookie dict（门户 hc_CSRF_Token + CAS TGT 等）
        csrf_token: hc_CSRF_Token 值（请求头 Csrftoken 用）
        user_id: /user/info 返回的用户标识（可空）
        created_at: 落地时间戳
        tgt_cookie_names: 会话中检测到的 TGT cookie 名列表（空=未信任/无 TGT）
    """

    def __init__(self, cookies: dict[str, str], csrf_token: str,
                 user_id: str = "", created_at: float = 0.0,
                 tgt_cookie_names: list[str] | None = None) -> None:
        self.cookies = dict(cookies)
        self.csrf_token = csrf_token
        self.user_id = user_id
        self.created_at = created_at
        # TGT 感知（T57.8a）：显式扫描；构造方未传则自检
        self.tgt_cookie_names = (
            list(tgt_cookie_names) if tgt_cookie_names is not None
            else _scan_tgt_cookie_names(self.cookies)
        )

    @property
    def has_tgt(self) -> bool:
        """是否持有信任浏览器 TGT（续期快路可用信号）。"""
        return bool(self.tgt_cookie_names)

    @property
    def _opener(self) -> "urllib.request.OpenerDirector":
        """图库/门户 API 共用的 opener（cookie jar 由扁平 cookies 构造）。

        T62.1：真实落盘加载的 HonorPortalSession 此前无 _opener，图库 API
        （gallery_client/gallery_auth）调用 portal_session._opener.open() 会
        AttributeError；测试用自带 opener 的 Fake 掩盖了该缺陷。

        cookies 是落盘形态（扁平 dict，丢 domain 属性），按门户 host 注入 jar
        （与 _heartbeat_ok 同策略）：跳过 CASTGC（TGT 留给 CAS 域续期链），
        path=/，懒构造并缓存。setter 允许测试注入 mock opener。
        """
        cached = getattr(self, "_opener_cache", None)
        if cached is not None:
            return cached
        cached = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.cookie_jar)
        )
        self._opener_cache = cached
        return cached

    @_opener.setter
    def _opener(self, value: Any) -> None:
        self._opener_cache = value
        self._jar_cache = None  # mock opener 注入后 jar 源失效，防两源分叉

    @property
    def cookie_jar(self) -> http.cookiejar.CookieJar:
        """T73.1：门户域 cookie jar 访问器（懒构造并缓存，与 _opener 同源）。

        用途：图库发码前清 JSESSIONID（重建网关手机号绑定，40035 修复）；
        测试注入 mock opener 后仍可经本属性读 jar（_opener setter 清 jar
        缓存，防两源分叉）。
        """
        jar = getattr(self, "_jar_cache", None)
        if jar is not None:
            return jar
        from providers.honor import cas_client as _hc
        jar = http.cookiejar.CookieJar()
        portal_host = _host_of(_hc.PORTAL_BASE)
        cookie_secure = _hc.PORTAL_BASE.startswith("https")
        for name, value in self.cookies.items():
            if not value or name in ("CASTGC",):
                continue
            jar.set_cookie(http.cookiejar.Cookie(
                version=0, name=name, value=value,
                port=None, port_specified=False,
                domain=portal_host, domain_specified=False,
                domain_initial_dot=False,
                path="/", path_specified=True,
                secure=cookie_secure, expires=None, discard=True,
                comment=None, comment_url=None, rest={}, rfc2109=False,
            ))
        self._jar_cache = jar
        return jar

    @cookie_jar.setter
    def cookie_jar(self, value: Any) -> None:
        """jar 注入（测试用）：同步清 opener 缓存，保持两源一致。"""
        self._jar_cache = value
        self._opener_cache = None


def _exchange_code_for_session(sess: HonorCasSession, callback_url: str) -> None:
    """增补七闭环：OAuth code → POST /portal/authorization/login 换门户会话。

    302 落 home?code=... 返回的是 SPA 静态壳（网关不直接种 cookie）；
    必须显式 POST authorization/login（query + JSON body 双份 code/redirectUrl），
    响应 code=0 后 Set-Cookie 种下 hc_CSRF_Token 等门户 cookie。

    容错：若 callback 链路上网关已直接种了 csrf cookie（mock/旧形态），
    则跳过本步骤（无 code 参数也跳过）。
    """
    parsed = urllib.parse.urlparse(callback_url)
    qs = urllib.parse.parse_qs(parsed.query)
    code = (qs.get("code") or [""])[0]
    if not code or _find_cookie(sess.cookies, PORTAL_CSRF_COOKIE):
        return

    redirect_url = PORTAL_BASE + "/home?langCode=zh-cn"
    login_url = (
        PORTAL_BASE + PORTAL_AUTH_LOGIN_PATH
        + "?code=" + urllib.parse.quote(code)
        + "&redirectUrl=" + urllib.parse.quote(redirect_url)
    )
    payload = json.dumps({"code": code, "redirectUrl": redirect_url}).encode("utf-8")
    req = urllib.request.Request(
        login_url,
        data=payload,
        method="POST",
        headers={
            "User-Agent": USER_AGENT,
            "Device-Type": "portal",
            "Content-Type": "application/json",
            "Origin": PORTAL_BASE,
            "Referer": redirect_url,
            "Accept": "application/json, text/plain, */*",
        },
    )
    try:
        with sess._opener.open(req, timeout=30) as resp:
            body = resp.read(400).decode("utf-8", "replace")
            _status = resp.status
    except urllib.error.HTTPError as exc:
        raise HonorPortalSessionError(
            f"code 换门户会话失败: HTTP {exc.code}", host=_host_of(login_url)
        ) from exc
    except Exception as exc:
        raise HonorPortalSessionError(
            f"code 换门户会话请求失败: {exc}", host=_host_of(login_url)
        ) from exc
    try:
        data = json.loads(body)
    except json.JSONDecodeError:
        # 非 JSON 响应但 200：部分网关形态直接 302/HTML——只要有 csrf cookie 即成功
        if _find_cookie(sess.cookies, PORTAL_CSRF_COOKIE):
            return
        raise HonorPortalSessionError(
            "code 换门户会话响应异常（非 JSON）", host=_host_of(login_url)
        )
    if data.get("code") != 0:
        raise HonorPortalSessionError(
            f"code 换门户会话被拒（code={data.get('code')}）",
            host=_host_of(login_url),
        )


def complete_login(
    sess: HonorCasSession,
    callback_url: str,
    *,
    trust_browser: bool = True,
) -> HonorPortalSession:
    """回调闭环：callbackURL → home → 心跳探活 → 门户会话（未落盘）。

    Raises:
        HonorPortalSessionError: 回调链断 / 门户未种 csrf cookie / 心跳不通。
    """
    # 1. 回调链：GET callbackURL（跟随 302 至门户 home）
    status, final_url, _body = sess.get(callback_url, allow_redirect=True)
    if PORTAL_BASE not in final_url:
        raise HonorPortalSessionError(
            f"回调未落到门户域（最终 URL: {final_url[:120]}）"
        )
    # 1b. 增补七闭环：code 换门户会话（POST authorization/login 种 cookie；
    #     网关已直接种 cookie 的旧形态自动跳过）
    _exchange_code_for_session(sess, final_url)
    # 2. 收集门户 cookie
    csrf = _find_cookie(sess.cookies, PORTAL_CSRF_COOKIE)
    if not csrf:
        raise HonorPortalSessionError(
            "门户会话缺 hc_CSRF_Token cookie（登录回调未完成）"
        )
    # 3. 心跳探活（头 Csrftoken + Device-Type:1）
    code, _desc, user_id = _portal_heartbeat(sess, csrf)
    if code != 0:
        raise HonorPortalSessionError(
            f"门户心跳探活失败（code={code}），会话未生效"
        )
    # 4. updateTrustBrowser 容错（失败仅告警）；调用后重新扫描 TGT（信任动作可能当场种 cookie）
    if trust_browser:
        _update_trust_browser(sess)

    cookies = {c.name: c.value for c in sess.cookies}
    tgt_names = _scan_tgt_cookie_names(cookies)
    if tgt_names:
        logger.info(
            "honor trust TGT detected after login (cookie names only): %s",
            tgt_names,
        )
    return HonorPortalSession(
        cookies=cookies,
        csrf_token=csrf,
        user_id=user_id,
        tgt_cookie_names=tgt_names,
    )


def save_portal_session(
    portal: HonorPortalSession,
    path: Path,
    *,
    key: bytes,
    account_id: str,
) -> None:
    """门户会话加密落盘（原子写：tmp + replace）。"""
    payload = {
        "v": PORTAL_SCHEMA_VERSION,
        "cookies": portal.cookies,
        "csrf_token": portal.csrf_token,
        "user_id": portal.user_id,
        "created_at": portal.created_at,
        "tgt_cookie_names": portal.tgt_cookie_names,
    }
    envelope = crypto_box.seal_text(
        key, json.dumps(payload, ensure_ascii=False),
        aad=PORTAL_AAD_PREFIX + account_id,
    )
    envelope["schema"] = "honor-portal-session"
    envelope["account_id"] = account_id
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(
        json.dumps(envelope, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    tmp.replace(path)


def load_portal_session(
    path: Path,
    *,
    key: bytes,
    account_id: str,
) -> HonorPortalSession | None:
    """读取并解密门户会话；文件不存在返回 None，损坏/密钥不符抛错。

    v1 兼容：缺 tgt_cookie_names 字段时默认自检 cookies（空即无 TGT）。
    """
    if not path.exists():
        return None
    try:
        envelope = json.loads(path.read_text(encoding="utf-8"))
        raw = crypto_box.open_text(key, envelope)
        data = json.loads(raw)
        tgt_names = data.get("tgt_cookie_names")
        return HonorPortalSession(
            cookies=data.get("cookies", {}),
            csrf_token=data.get("csrf_token", ""),
            user_id=data.get("user_id", ""),
            created_at=float(data.get("created_at", 0)),
            tgt_cookie_names=(
                list(tgt_names) if isinstance(tgt_names, list) else None
            ),
        )
    except (json.JSONDecodeError, ValueError) as exc:
        raise HonorPortalSessionError(
            f"门户会话文件损坏或密钥不符: {path.name}"
        ) from exc


def portal_session_filename(account_id: str) -> str:
    """会话文件名（对齐 xiaomi/icloud 命名惯例：honor_<id>_portal.json）。"""
    safe = _normalize_account(account_id) or "default"
    return f"honor_{safe}_portal.json"


def import_curl_session(
    curl_text: str,
    *,
    user_id: str = "",
    probe: bool = True,
) -> HonorPortalSession:
    """T62.2：从浏览器 Copy as cURL 导入荣耀门户会话（华为同款保底通道）。

    与华为 parse_curl_command 的差异：荣耀 cURL 无 Csrftoken 头/userid 头，
    凭据全在 cookie 里（hc_CSRF_Token）；故这里只提取 cookie header，
    不强制华为专有头。解析 → 校验 csrf → 心跳探活（probe=True）→ 返回未落盘会话。

    Raises:
        HonorPortalSessionError: cURL 无 cookie / 缺 hc_CSRF_Token / 心跳不通。
    """
    text = str(curl_text or "").strip()
    if not text:
        raise HonorPortalSessionError("cURL 内容为空")
    # 合并 bash/cmd 续行；Windows PowerShell 反引号续行
    text = re.sub(r"\\\r?\n", " ", text)
    text = re.sub(r"\^\r?\n", " ", text)
    try:
        tokens = shlex.split(text)
    except ValueError as exc:
        raise HonorPortalSessionError(f"cURL 解析失败: {exc}") from exc

    cookies: dict[str, str] = {}
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok in ("-H", "--header") and i + 1 < len(tokens):
            hdr = tokens[i + 1]
            i += 2
            if ":" in hdr:
                key, val = hdr.split(":", 1)
                if key.strip().lower() == "cookie":
                    cookies.update(_parse_cookie_kv(val.strip()))
            continue
        if tok in ("-b", "--cookie") and i + 1 < len(tokens):
            cookies.update(_parse_cookie_kv(tokens[i + 1]))
            i += 2
            continue
        if tok.startswith("--cookie="):
            cookies.update(_parse_cookie_kv(tok.split("=", 1)[1]))
            i += 1
            continue
        i += 1

    if not cookies:
        raise HonorPortalSessionError(
            "cURL 中未找到 cookie（请复制 cloud.honor.com 域下已登录请求）"
        )
    csrf = cookies.get(PORTAL_CSRF_COOKIE, "")
    if not csrf:
        raise HonorPortalSessionError(
            f"cURL 缺 {PORTAL_CSRF_COOKIE} cookie（请复制门户域已登录请求）"
        )

    portal = HonorPortalSession(
        cookies=cookies, csrf_token=csrf, user_id=user_id,
    )
    if probe:
        code, desc, uid = _portal_heartbeat(portal, csrf)
        if code != 0:
            raise HonorPortalSessionError(
                f"导入会话心跳探活失败（code={code} desc={desc}），请重新复制 cURL"
            )
        portal.user_id = uid or user_id
    return portal


def _parse_cookie_kv(cookie_str: str) -> dict[str, str]:
    """解析 'name=v; name2=v2' cookie header 为 dict（轻量，无华为语义）。"""
    out: dict[str, str] = {}
    for pair in str(cookie_str).split(";"):
        part = pair.strip()
        if not part or "=" not in part:
            continue
        name, value = part.split("=", 1)
        name = name.strip()
        if name:
            out[name] = value.strip()
    return out


# ---------------------------------------------------------------------------
# 内部
# ---------------------------------------------------------------------------

def _find_cookie(jar: http.cookiejar.CookieJar, name: str) -> str:
    for c in jar:
        if c.name == name:
            return c.value or ""
    return ""


def _portal_headers(csrf: str) -> dict[str, str]:
    return {
        "User-Agent": USER_AGENT,
        "Csrftoken": csrf,
        "Device-Type": "1",
        "Referer": PORTAL_BASE + "/home",
        "Accept": "application/json",
    }


def _portal_heartbeat(sess: HonorCasSession, csrf: str) -> tuple[int, str, str]:
    """GET /portal/authorization/heartBeatCheck；返回 (code, desc, user_id)。

    心跳挂在 CAS 会话的 cookie jar 上（门户 cookie 与 CAS cookie 共存于同一 jar；
    urllib 按 domain/path 自动分发）。user_id 顺手从 /user/info 提取（容错）。
    """
    url = PORTAL_BASE + PORTAL_HEARTBEAT_PATH
    req = urllib.request.Request(url, headers=_portal_headers(csrf))
    try:
        with sess._opener.open(req, timeout=30) as resp:
            body = resp.read().decode("utf-8", "replace")
            _status = resp.status
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", "replace")
    except Exception as exc:  # 网络层失败
        raise HonorPortalSessionError(
            f"门户心跳请求失败: {exc}", host=_host_of(url)
        ) from exc
    try:
        data = json.loads(body)
    except json.JSONDecodeError:
        return -1, "non-json", ""
    code = int(data.get("code", -1))
    desc = str(data.get("desc", ""))
    user_id = ""
    if code == 0:
        # 实测心跳 data 可能是 bool true（非 dict）或 {"userId": ...}；
        # 非 dict 时 user_id 留空（导入场景由账号用户名兜底），不可盲调用 .get
        payload = data.get("data")
        if isinstance(payload, dict):
            user_id = str(payload.get("userId", "") or "")
    return code, desc, user_id


def _update_trust_browser(sess: HonorCasSession) -> None:
    """登录成功后信任本浏览器（降低后续验证码频率）；失败仅告警不中断。"""
    try:
        _post_cas_ajax(sess, "updateTrustBrowser", {
            "pageToken": sess.page_token,
            "pageTokenKey": sess.page_token_key,
            "trustBrowser": "1",
            "operType": "1",
        })
    except Exception as exc:  # noqa: BLE001 - 容错语义
        logger.warning("updateTrustBrowser 调用失败（不影响登录）: %s", exc)
