#!/usr/bin/env python3
"""荣耀云相册 CAS 登录 HTTP 客户端（T57.1）。

纯标准库 urllib 实现，协议实证来源：docs/spike-honor/SPIKE-RESULT.md。

CAS 三步链（全部 GET，共用一个 CookieJar 会话）：
1. GET {OAUTH_AUTHORIZE_URL}      → 返回自动提交表单 HTML（含 flowID/h/v/service 等隐藏域）
                                   与 JS 跳转地址 signin（/CAS/remoteLogin?service=...）
2. GET {signin}                    → 302 → /CAS/portal/loginAuth.html（种 JSESSIONID）
3. GET loginAuth.html             → 提取 pageToken / pageTokenKey / casPageFlowID /
                                   service / displayCaptchaType

会话模型：HonorCasSession 持有 CookieJar + 各步令牌 + 时间戳，可 JSON 序列化/反序列化
（T57.5 两段式挂起用：web_login 抛挑战后把会话序列化落盘，submit_challenge 恢复）。

错误体系复用 hwcloudpd.models（AuthExpiredError/CaptchaRequiredError 等），
荣耀特有语义（验证码可重试/极验终态）在 T57.3 引入。
"""
from __future__ import annotations

import html as _html
import http.cookiejar
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from hwcloudpd.models import (
    AuthExpiredError,
    CaptchaRequiredError,
    InvalidCredentialsError,
)

# ---------------------------------------------------------------------------
# 域名常量（集中一处，spike 实证）
# ---------------------------------------------------------------------------

OAUTH_BASE_DRCN = "https://hnoauth-login-drcn.cloud.hihonor.com"
CAS_BASE = "https://hnid-drcn.cloud.hihonor.com"
PORTAL_BASE = "https://cloud.honor.com"
# 原图下载域（增补九定案：cloud.honor.com 子域；hihonor 域为笔误已修正）
FILEPROXY_BASE = "https://fileproxy-drcn.cloud.honor.com"

OAUTH_AUTHORIZE_URL = OAUTH_BASE_DRCN + "/oauth2/v3/authorize"
CAS_REMOTE_LOGIN_URL = CAS_BASE + ":443/CAS/remoteLogin"
CAS_LOGIN_AUTH_URL = CAS_BASE + "/CAS/portal/loginAuth.html"
CAS_LOGIN_URL = CAS_BASE + "/CAS/portal/login.html"  # T66.4 remoteLogin 表单 loginUrl 字段（实测值）
CAPTCHA_IMAGE_URL = CAS_BASE + "/CAS/authCodeImage"
CAS_AJAX_BASE = CAS_BASE + "/CAS/IDM_W/ajaxHandler/"
CAS_COMMON_AJAX_BASE = CAS_BASE + "/CAS/ajaxHandler"

# 门户 OAuth 参数（/config/web 实测；client_id 即荣耀云门户）
PORTAL_CLIENT_ID = "221000284"
PORTAL_LOGIN_CHANNEL = "10000009"
PORTAL_REQ_CLIENT_TYPE = "10"
PORTAL_REDIRECT_URI = PORTAL_BASE + "/home?langCode=zh-cn"
PORTAL_SCOPE = (
    "openid profile https://www.hihonor.com/auth/account/mobile.number"
)

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

# 会话挂起有效期（两段式：web_login → 用户看图输码 → submit_challenge）
SESSION_TTL_SECONDS = 300


class HonorCasError(AuthExpiredError):
    """荣耀 CAS 链路错误（带域名上下文，便于排障定位）。"""

    def __init__(self, message: str, *, host: str = "") -> None:
        super().__init__(f"[honor{('/' + host) if host else ''}] {message}")


class HonorCasSession:
    """一次 CAS 登录尝试的完整会话状态（可序列化）。

    Attributes:
        cookies:      CookieJar（含 JSESSIONID / VERSION_NO 等）
        page_token / page_token_key: loginAuth.html 注入的一次性令牌
        cas_page_flow_id: 登录页流程 ID
        service:      OAuth service 参数（jsRemoteLogin 必填，指向 hnoauth oauth2/v3/login）
        display_captcha_type: "0"=图形验证码 / "1"=极验
        created_at:   会话创建时间（TTL 校验用）
        login_url:    提交表单的 loginUrl 字段（loginAuth.html 全 URL）
    """

    def __init__(self) -> None:
        self.cookies = http.cookiejar.CookieJar()
        self.page_token = ""
        self.page_token_key = ""
        self.cas_page_flow_id = ""
        self.service = ""
        self.display_captcha_type = ""
        self.created_at = time.time()
        self.login_url = CAS_LOGIN_AUTH_URL
        self._opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.cookies)
        )

    # ------------------------------------------------------------------
    # 序列化（T57.5 两段式挂起：web_login 抛挑战后落盘，submit_challenge 恢复）
    # ------------------------------------------------------------------

    def to_json(self) -> str:
        """序列化为 JSON 字符串（cookies 展平为 [name, value, domain, path] 四元组）。"""
        flat = [
            [c.name, c.value, c.domain, c.path] for c in self.cookies
        ]
        return json.dumps(
            {
                "cookies": flat,
                "page_token": self.page_token,
                "page_token_key": self.page_token_key,
                "cas_page_flow_id": self.cas_page_flow_id,
                "service": self.service,
                "display_captcha_type": self.display_captcha_type,
                "created_at": self.created_at,
                "login_url": self.login_url,
            },
            ensure_ascii=False,
        )

    @classmethod
    def from_json(cls, raw: str) -> "HonorCasSession":
        """从 JSON 恢复会话（重建 opener；不校验 TTL，由调用方负责）。"""
        data = json.loads(raw)
        sess = cls.__new__(cls)
        sess.cookies = http.cookiejar.CookieJar()
        for name, value, domain, path in data.get("cookies", []):
            sess.cookies.set_cookie(
                http.cookiejar.Cookie(
                    version=0, name=name, value=value,
                    port=None, port_specified=False,
                    domain=domain, domain_specified=True, domain_initial_dot=domain.startswith("."),
                    path=path, path_specified=True,
                    secure=True, expires=None, discard=True,
                    comment=None, comment_url=None, rest={}, rfc2109=False,
                )
            )
        sess.page_token = data.get("page_token", "")
        sess.page_token_key = data.get("page_token_key", "")
        sess.cas_page_flow_id = data.get("cas_page_flow_id", "")
        sess.service = data.get("service", "")
        sess.display_captcha_type = data.get("display_captcha_type", "")
        sess.created_at = float(data.get("created_at", 0))
        sess.login_url = data.get("login_url", CAS_LOGIN_AUTH_URL)
        sess._opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(sess.cookies)
        )
        return sess

    def is_expired(self, ttl: int = SESSION_TTL_SECONDS) -> bool:
        return (time.time() - self.created_at) > ttl

    # ------------------------------------------------------------------
    # HTTP 基础设施（供 T57.2/T57.3 复用）
    # ------------------------------------------------------------------

    def _redirect_location(self, url: str, timeout: int = 30) -> str:
        """重发一次 GET（不跟随重定向），仅取 Location 头（续期链逐跳跟随时用）。

        必须经带 cookiejar 的 opener 发送（CASTGC 等续期凭据在 jar 中）。
        """
        opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.cookies),
            _NoRedirectHandler(),
        )
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        try:
            with opener.open(req, timeout=timeout) as resp:
                return resp.headers.get("Location", "")
        except urllib.error.HTTPError as exc:
            return exc.headers.get("Location", "") if exc.headers else ""
        except urllib.error.URLError:
            return ""

    def get(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        allow_redirect: bool = True,
        timeout: int = 30,
    ) -> tuple[int, str, str]:
        """GET 请求；返回 (status, final_url, body)。重定向手动跟随以便调用方检查链路。

        allow_redirect=False 时返回首个 3xx（body 为空，final_url 为原 URL）。
        """
        merged = {"User-Agent": USER_AGENT}
        if headers:
            merged.update(headers)
        opener = self._opener
        if not allow_redirect:
            opener = urllib.request.build_opener(
                urllib.request.HTTPCookieProcessor(self.cookies),
                _NoRedirectHandler(),
            )
        req = urllib.request.Request(url, headers=merged)
        try:
            with opener.open(req, timeout=timeout) as resp:
                return resp.status, resp.geturl(), resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            if 300 <= exc.code < 400:
                # 手动模式：把 Location 透传给调用方（body 空）
                return exc.code, url, ""
            raise HonorCasError(
                f"GET {url} 失败: HTTP {exc.code} {exc.reason}", host=_host_of(url)
            ) from exc

    def post_form(
        self,
        url: str,
        form: dict[str, Any],
        *,
        headers: dict[str, str] | None = None,
        timeout: int = 30,
    ) -> tuple[int, str, str]:
        """POST application/x-www-form-urlencoded；返回 (status, final_url, body)。

        空字符串值（如 hwmeta=""）显式编码为空参数（对齐浏览器表单行为）。
        """
        merged = {
            "User-Agent": USER_AGENT,
            "Content-Type": "application/x-www-form-urlencoded",
        }
        if headers:
            merged.update(headers)
        data = urllib.parse.urlencode(form).encode()
        req = urllib.request.Request(url, data=data, headers=merged)
        try:
            with self._opener.open(req, timeout=timeout) as resp:
                return resp.status, resp.geturl(), resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            raise HonorCasError(
                f"POST {url} 失败: HTTP {exc.code} {exc.reason}", host=_host_of(url)
            ) from exc


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None


def _host_of(url: str) -> str:
    try:
        return urllib.parse.urlparse(url).hostname or ""
    except Exception:  # pragma: no cover - 防御
        return ""


def urlparse_secure(url: str) -> bool:
    """url 协议是否 https（cookie secure 标志跟随注入域协议）。"""
    try:
        return urllib.parse.urlparse(url).scheme == "https"
    except Exception:  # pragma: no cover - 防御
        return True


# ---------------------------------------------------------------------------
# CAS 三步链
# ---------------------------------------------------------------------------

_AUTHORIZE_PARAMS = {
    "response_type": "code",
    "client_id": PORTAL_CLIENT_ID,
    "scope": PORTAL_SCOPE,
    "access_type": "offline",
    "loginChannel": PORTAL_LOGIN_CHANNEL,
    "reqClientType": PORTAL_REQ_CLIENT_TYPE,
    "display": "page",
    "lowLogin": "true",
    "lang": "zh-cn",
}


def build_authorize_url() -> str:
    """构造门户 OAuth authorize 入口 URL（redirect_uri 指向 cloud.honor.com/home）。"""
    params = dict(_AUTHORIZE_PARAMS)
    params["redirect_uri"] = PORTAL_REDIRECT_URI
    return OAUTH_AUTHORIZE_URL + "?" + urllib.parse.urlencode(params)


def step1_authorize(sess: HonorCasSession) -> str:
    """步骤 1：GET authorize，解析自动提交页 JS 中的 signin 跳转地址。

    Returns:
        signin URL（/CAS/remoteLogin?service=... 全参）。
    Raises:
        HonorCasError: 页面无 signin 变量（页面改版/风控页）。
    """
    url = build_authorize_url()
    status, final_url, body = sess.get(url)
    if status != 200:
        raise HonorCasError(f"authorize 返回 HTTP {status}", host=_host_of(url))
    m = re.search(r"var\s+signin\s*=\s*'([^']+)'", body)
    if not m:
        raise HonorCasError(
            "authorize 页面未找到 signin 跳转地址（页面结构可能已变更）",
            host=_host_of(url),
        )
    return m.group(1)


def step2_remote_login(sess: HonorCasSession, signin_url: str) -> str:
    """步骤 2：GET signin（/CAS/remoteLogin），跟随 302 至 loginAuth.html。

    Returns:
        loginAuth.html 的最终 URL（含 service 等查询参数）。
    Raises:
        HonorCasError: 302 无 Location 或链路中断。
    """
    status, final_url, body = sess.get(signin_url, allow_redirect=True)
    if "loginAuth" in final_url:
        return final_url
    # 兜底：手动跟随单跳 302（某些路径不自动重定向）
    status2, _u, _b = sess.get(signin_url, allow_redirect=False)
    if 300 <= status2 < 400:
        # urllib HTTPError 分支已把 3xx 转成返回值；此处从 opener 重新取 Location
        raise HonorCasError(
            f"remoteLogin 返回 HTTP {status2}，重定向处理异常", host=_host_of(signin_url)
        )
    raise HonorCasError(
        f"remoteLogin 未跳转到登录页（最终 URL: {final_url[:120]}）",
        host=_host_of(signin_url),
    )


def step3_parse_login_auth(sess: HonorCasSession, login_auth_url: str) -> None:
    """步骤 3：GET loginAuth.html，提取令牌写入 sess。

    提取项：pageToken / pageTokenKey / casPageFlowID / service / displayCaptchaType /
    login_url（页面全 URL，含查询串）。
    Raises:
        HonorCasError: 缺 pageToken（会话令牌缺失，无法继续两段式）。
    """
    status, final_url, body = sess.get(login_auth_url)
    if status != 200:
        raise HonorCasError(
            f"loginAuth 返回 HTTP {status}", host=_host_of(login_auth_url)
        )
    sess.login_url = final_url
    m = re.search(r'var\s+pageToken\s*=\s*"([^"]+)"', body)
    if not m:
        raise HonorCasError(
            "loginAuth 页面缺 pageToken（会话令牌缺失）", host=_host_of(final_url)
        )
    sess.page_token = m.group(1)

    # pageTokenKey / currentSiteID / displayCaptchaType 在 hnidConfigString（HTML 转义 JSON）
    cfg_seg = _html.unescape(
        body[body.find("hnidConfigString"):body.find("hnidConfigString") + 6000]
    )
    m = re.search(r'pageTokenKey["\']?\s*:\s*["\']([a-f0-9]+)', cfg_seg)
    sess.page_token_key = m.group(1) if m else ""
    m = re.search(r'displayCaptchaType["\']?\s*:\s*["\']?(\d)', cfg_seg)
    sess.display_captcha_type = m.group(1) if m else ""

    # casPageFlowID（独立变量）
    m = re.search(r'var\s+casPageFlowID\s*=\s*"([^"]+)"', body)
    sess.cas_page_flow_id = m.group(1) if m else ""

    # service：登录页查询串里的 OAuth 回调（双重编码，需 unquote）
    m = re.search(r"service=(https[^&\"' ]+)", _html.unescape(body))
    if m:
        sess.service = urllib.parse.unquote(m.group(1))


def start_cas_session() -> HonorCasSession:
    """便捷入口：新建会话并走完三步链（authorize → remoteLogin → loginAuth 提令牌）。"""
    sess = HonorCasSession()
    signin = step1_authorize(sess)
    login_auth_url = step2_remote_login(sess, signin)
    step3_parse_login_auth(sess, login_auth_url)
    return sess


# ---------------------------------------------------------------------------
# 图片验证码（T57.2；协议实证：SPIKE-RESULT.md 增补章节）
# ---------------------------------------------------------------------------

# 验证码图片绑定 JSESSIONID + session_code_key（账密登录固定 key）
CAPTCHA_SESSION_CODE_KEY = "login_session_ramdom_code_key"

_PNG_MAGIC = b"\x89PNG\r\n\x1a\n"


class HonorCaptchaError(AuthExpiredError):
    """验证码获取失败（可携带提示语义；验证码错误可重试场景由 T57.3 引入 CaptchaRetryError）。"""

    def __init__(self, message: str, *, host: str = "") -> None:
        super().__init__(f"[honor{('/' + host) if host else ''}] {message}")


def fetch_captcha_image(
    sess: HonorCasSession,
    *,
    session_code_key: str = CAPTCHA_SESSION_CODE_KEY,
    referer: str = CAS_LOGIN_AUTH_URL,
) -> tuple[bytes, str]:
    """取验证码图片（同会话内有效；「换一张」= 再次调用，_t 自动变化）。

    Returns:
        (png_bytes, mime)。
    Raises:
        HonorCaptchaError: 无 pageToken 会话（未走完三步链）/ 响应非 PNG /
            HTTP 失败。
    """
    if not sess.page_token:
        raise HonorCaptchaError(
            "会话未初始化（缺 pageToken）：请先走完 CAS 三步链再取验证码"
        )
    url = (
        CAPTCHA_IMAGE_URL
        + "?session_code_key=" + urllib.parse.quote(session_code_key)
        + "&_t=" + str(int(time.time() * 1000))
    )
    merged = {"User-Agent": USER_AGENT, "Referer": referer}
    req = urllib.request.Request(url, headers=merged)
    try:
        with sess._opener.open(req, timeout=30) as resp:
            data = resp.read()
            mime = resp.headers.get("Content-Type", "")
    except urllib.error.HTTPError as exc:
        raise HonorCaptchaError(
            f"取验证码图片失败: HTTP {exc.code} {exc.reason}", host=_host_of(url)
        ) from exc
    if not data.startswith(_PNG_MAGIC):
        preview = data[:120].decode("utf-8", "replace")
        raise HonorCaptchaError(
            f"验证码响应非 PNG 图片（Content-Type={mime or '未知'}，body 前缀: {preview}）",
            host=_host_of(url),
        )
    return data, mime or "image/png"


def refresh_captcha(
    sess: HonorCasSession,
    *,
    session_code_key: str = CAPTCHA_SESSION_CODE_KEY,
) -> tuple[bytes, str]:
    """刷新验证码：同会话重取（_t 时间戳必然变化）；语义别名，便于上层表达。"""
    return fetch_captcha_image(sess, session_code_key=session_code_key)


# ---------------------------------------------------------------------------
# 登录提交（T57.3 两段式核心；协议实证：SPIKE-RESULT.md §2/§4）
# ---------------------------------------------------------------------------

class CaptchaRetryError(HonorCaptchaError):
    """验证码答案被拒（可重试）：提示用户重新取图输入，非终止态。"""

    def __init__(self, message: str, *, error_code: str = "") -> None:
        super().__init__(message)
        self.error_code = error_code


class GeeTestRequiredError(HonorCaptchaError):
    """会话被路由到极验滑块/点选（终态）：按合规边界不自实现，引导 cURL 导入。

    T66.4 语义扩展：合法 hwmeta 下 10000004 消失——本错误现在表示
    「指纹缺失/失效」，上层应先触发指纹重采重试一次，再落 cURL 引导。
    """

    def __init__(self, message: str = "") -> None:
        super().__init__(
            message
            or "荣耀侧本次登录触发极验/指纹校验未通过；若反复出现，"
            "请在浏览器完成一次登录后，通过「认证与安全」导入 cURL 登录态"
        )


class LoginRateLimitedError(HonorCasError):
    """账号级登录限流（70002057 try login too many times）：退避后重试。"""


# 错误码分类（实测 + bundle 语义映射；CAS 错误码空间 1000xxxx/7000xxxx）
_CRED_ERROR_CODES = {"10002083", "10000001", "70002101", "70002102", "70002103"}
_CAPTCHA_RETRY_CODES = {"10006003", "10000000", "70002029", "10001036"}
_GEETEST_CODES = {"70002086", "70002087"}  # 极验路由/预处理失败（保守集合）
_RATE_LIMIT_CODES = {"70002057"}           # 账号级限流（T66.4 实证）


def submit_login(
    sess: HonorCasSession,
    account: str,
    password: str,
    random_code: str,
    *,
    hwmeta: str = "",
) -> str:
    """提交账密登录（T66.4：remoteLogin 新链 + hwmeta 设备指纹）。

    流程：chkPreprocessV2 预检（拿 captchaTransNo）→ chkRisk（容错）→
    POST remoteLogin（新端点，字段对齐 2026-12-22 实测抓包）→ callbackURL。

    hwmeta 由 strategy 层从 DeviceFingerprintCache 注入（本模块不感知缓存）；
    空串 = 无指纹（老形态，会被路由极验 → 上层 fallback）。

    Raises:
        InvalidCredentialsError: 账号/密码被拒（70002003）。
        GeeTestRequiredError: 会话被路由到极验（10000004——指纹缺失/失效）。
        LoginRateLimitedError: 账号级限流（70002057，退避后重试）。
        CaptchaRetryError: 验证码错误（可重试）。
        HonorCasError: 网络/HTTP 层失败或其他错误。
    """
    # 1. chkPreprocessV2 预检（拿 captchaTransNo；T66.4 实证新端点）
    # 早间 SPIKE 实证：chkPreprocessV2 在 /CAS/ajaxHandler/（无 IDM_W），
    # 而 remoteLogin 在 /CAS/IDM_W/ajaxHandler/。用错前缀 → 10000002 →
    # captchaTransNo 空 → remoteLogin 10000004（假极验）。
    trans_no = ""
    try:
        pre_url = CAS_AJAX_BASE.replace("/IDM_W/", "/") + "chkPreprocessV2"
        status, _final, body = sess.post_form(
            pre_url + f"?reflushCode={time.time():.6f}",
            {
                "reqClientType": "cas", "operation": "1", "operType": "1",
                "languageCode": "zh-cn",
            },
            headers={
                "Referer": CAS_LOGIN_AUTH_URL,
                "X-Requested-With": "XMLHttpRequest",
                "Accept": "application/json, text/plain, */*",
                "Origin": CAS_BASE,
                "page-token": sess.page_token,
            },
        )
        pre = json.loads(body)
        trans_no = str(pre.get("captchaTransNo") or "")
    except (HonorCasError, json.JSONDecodeError, ValueError):
        pass  # 容错：预检失败不阻断（老服务端兼容）

    # 2. chkRisk（容错：siteID/extInfo 提取失败不阻断——实测登录不依赖其返回值）
    try:
        _post_cas_ajax(sess, "chkRisk", {
            "userAccount": _normalize_account(account),
            "reqClientType": PORTAL_REQ_CLIENT_TYPE,
            "operType": "0",
            "lowLogin": "true",
            "service": sess.service,
            "loginChannel": PORTAL_LOGIN_CHANNEL,
            "pageToken": sess.page_token,
            "pageTokenKey": sess.page_token_key,
        })
    except HonorCasError:
        pass  # 容错：继续提交

    # 3. remoteLogin 完整表单（T66.4：IDM_W 新端点 + 实测字段集）
    form: dict[str, Any] = {
        "loginUrl": CAS_LOGIN_URL,
        "service": sess.service,
        "loginChannel": PORTAL_LOGIN_CHANNEL,
        "reqClientType": PORTAL_REQ_CLIENT_TYPE,
        "lang": "zh-cn",
        "isThirdBind": "0",
        "hwmeta": str(hwmeta or ""),
        "userAccount": _normalize_account(account),
        "password": password,
        "sL": "0",
        "captchaTransNo": trans_no,
        "languageCode": "zh-cn",
    }
    resp = _post_cas_ajax(sess, "remoteLogin", form)
    code = str(resp.get("errorCode") or "0")
    desc = str(resp.get("errorDesc") or "")
    # T66.8a：remoteLogin 真实错误码可能嵌在 errorDesc 的 JSON 字符串里
    # （顶层 errorCode=10000400 通用失败，内层 70002003 密码错 / 70002057 限流）。
    # 先解嵌套取真实码，避免误判为极验/未知。
    nested_code = ""
    try:
        inner = json.loads(desc)
        if isinstance(inner, dict):
            nested_code = str(inner.get("errorCode") or "")
    except (json.JSONDecodeError, ValueError):
        pass
    ext_code = ""
    try:
        ext = json.loads(str(resp.get("extErrorDesc") or ""))
        if isinstance(ext, dict):
            ext_code = str(ext.get("errorCode") or "")
    except (json.JSONDecodeError, ValueError):
        pass
    effective_code = nested_code or ext_code or code

    if str(resp.get("isSuccess")) == "1":
        callback = str(resp.get("callbackURL") or "")
        if not callback:
            raise HonorCasError("登录成功但未返回 callbackURL（协议异常）")
        return callback

    if effective_code in _CRED_ERROR_CODES or effective_code == "70002003":
        raise InvalidCredentialsError(
            f"荣耀账号或密码被拒绝 (errorCode={effective_code}): {desc}"
        )
    if effective_code == "70002057":
        raise LoginRateLimitedError(
            f"登录尝试过于频繁（账号级限流，请 30 分钟后重试）: {desc}"
        )
    if effective_code in _GEETEST_CODES or effective_code == "10000004" or "geetest" in desc.lower():
        # 极验路由 = 指纹缺失/失效（T66.4 实证：合法 hwmeta 下 10000004 消失）
        raise GeeTestRequiredError()
    if effective_code in _CAPTCHA_RETRY_CODES or "siteID" in desc:
        # 实测：错误验证码/会话令牌未通过均落此区间，语义=可重试
        raise CaptchaRetryError(
            f"验证码未通过，请刷新图片后重试 (errorCode={effective_code})", error_code=effective_code
        )
    raise HonorCasError(
        f"登录失败 (errorCode={effective_code}): {desc}"
    )


def _normalize_account(account: str) -> str:
    """手机号规整：+86 前缀转 0086 形态之外的常规空格清理（对齐 convPlusOfPhoneAccount 语义）。"""
    return str(account or "").strip().replace(" ", "")


def _post_cas_ajax(
    sess: HonorCasSession,
    service_name: str,
    form: dict[str, Any],
) -> dict[str, Any]:
    """POST /CAS/IDM_W/ajaxHandler/<service>（form-urlencoded + Page-Token 头 + reflushCode）。"""
    url = (
        CAS_AJAX_BASE + service_name
        + "?reflushCode=" + f"{time.time():.6f}"
    )
    status, _final, body = sess.post_form(
        url,
        form,
        headers={
            "Referer": CAS_LOGIN_AUTH_URL,
            "X-Requested-With": "XMLHttpRequest",
            "Accept": "application/json, text/plain, */*",
            "Origin": CAS_BASE,
            # T66.8a：Page-Token 缺省取会话令牌（原实现仅读 form["pageToken"]，
            # remoteLogin 表单无该字段 → 头为空 → 10000004 假极验）。
            "Page-Token": str(form.get("pageToken") or sess.page_token or ""),
        },
    )
    try:
        return json.loads(body)
    except json.JSONDecodeError as exc:
        raise HonorCasError(
            f"{service_name} 响应非 JSON: HTTP {status}, body 前缀 {body[:80]}",
            host=_host_of(url),
        ) from exc


# ---------------------------------------------------------------------------
# 免密续期快路 v2（T57.8b 重写；SPIKE-RESULT.md 增补七 §4 实证链路）
# ---------------------------------------------------------------------------

class SessionRenewalError(AuthExpiredError):
    """免密续期失败（TGT 缺失/失效）；上层应降级走完整登录（账密+验证码）。"""


# 续期链重定向跟随上限（防环；实证链路 2-3 跳）
_RENEWAL_MAX_HOPS = 6


def renew_session(cas_cookies: dict[str, str]) -> tuple[HonorCasSession, str]:
    """TGT 免密续期（增补七实证链路），返回 (新会话, callbackURL)。

    链路（SPIKE-RESULT.md 增补七 §4，urllib + 6h 长效双实证）：
    1. 重建 HonorCasSession 并注入 CAS 域 cookies（含 CASTGC）
    2. GET authorize → 解析 signin 跳转地址
    3. GET signin → 手动跟随 302 链（CAS → hnoauth oauth2/v3/login）→
       秒发 OAuth code，落 ``cloud.honor.com/home?code=...``
    4. code 转成 callbackURL 返回给调用方（strategy 层复用
       complete_login 闭环完成 POST authorization/login + 心跳 + 落盘）

    TGT 失效判定（降级触发点）：authorize 200 落 loginAuth.html 而非
    302 链 —— CASTGC 已被服务端拒绝，抛 SessionRenewalError。

    Args:
        cas_cookies: 门户会话里保存的 CAS 域 cookies（含 CASTGC）。
    Raises:
        SessionRenewalError: 无 TGT / TGT 失效 / 链路异常 → 调用方降级完整登录。
    """
    import http.cookiejar as _cj

    # TGT 前置检查：无 TGT 直接失败（明确语义，不发无意义请求）
    tgt_names = [n for n, v in cas_cookies.items()
                 if n.upper().startswith(("CASTGC",)) and v]
    if not tgt_names:
        raise SessionRenewalError(
            "会话不含信任浏览器 TGT（CASTGC），无法免密续期；请走完整登录"
        )

    sess = HonorCasSession()
    # secure 标志跟随 CAS_BASE 协议：真实 https→True；测试 mock http→False
    # （http 会话携带 secure cookie 会被 CookiePolicy 拦截不发送）
    cookie_secure = urlparse_secure(CAS_BASE)
    for name, value in cas_cookies.items():
        if not value:
            continue
        domain = _host_of(CAS_BASE)
        sess.cookies.set_cookie(
            _cj.Cookie(
                version=0, name=name, value=value,
                port=None, port_specified=False,
                domain=domain, domain_specified=False,
                domain_initial_dot=False,
                path="/", path_specified=True,
                secure=cookie_secure, expires=None, discard=True,
                comment=None, comment_url=None, rest={}, rfc2109=False,
            )
        )

    # ① GET authorize —— CASTGC 在 cookie jar 中
    try:
        signin = step1_authorize(sess)
    except HonorCasError as exc:
        raise SessionRenewalError(f"authorize 阶段失败（TGT 可能已失效）: {exc}") from exc

    # ② GET signin，手动逐跳跟随 302，直到拿到带 code 的落点
    if signin.startswith("/"):
        signin = CAS_BASE + signin
    try:
        status, current_url, _body = sess.get(signin, allow_redirect=False)
        hop = 0
        callback_url = ""
        while hop < _RENEWAL_MAX_HOPS:
            hop += 1
            if 300 <= status < 400:
                # 从 opener 拿不到 Location（get 已吞掉）——重发一次取头
                loc = sess._redirect_location(signin if hop == 1 else current_url)
                if not loc:
                    raise HonorCasError(
                        f"续期链 {hop} 跳 302 缺 Location", host=_host_of(current_url)
                    )
                next_url = loc if loc.startswith("http") else urllib.parse.urljoin(
                    current_url, loc
                )
                # 落点带 code 且在门户域 → 续期成功
                if "code=" in next_url and PORTAL_BASE in next_url:
                    callback_url = next_url
                    break
                status, current_url, _b = sess.get(next_url, allow_redirect=False)
                continue
            # 非 3xx：authorize 未被 TGT 通过（落 loginAuth = 失效信号）
            if "loginAuth" in current_url:
                raise SessionRenewalError(
                    "TGT 已失效（authorize 落 loginAuth 登录页），请走完整登录"
                )
            # 200 直接带 code（单跳形态，防御分支）
            if "code=" in current_url and PORTAL_BASE in current_url:
                callback_url = current_url
                break
            raise HonorCasError(
                f"续期链意外终止（hop={hop}, HTTP {status}, url={current_url[:100]}）",
                host=_host_of(current_url),
            )
    except HonorCasError as exc:
        raise SessionRenewalError(f"续期重定向链失败: {exc}") from exc

    if not callback_url:
        raise SessionRenewalError(
            f"续期链 {_RENEWAL_MAX_HOPS} 跳内未取得 OAuth code（TGT 可能失效）"
        )
    return sess, callback_url
