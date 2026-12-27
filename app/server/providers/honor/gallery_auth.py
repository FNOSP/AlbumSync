"""荣耀云图库二次授权（T58.1）。

图库授权与门户会话是**独立会话域**（SPIKE 增补九实测：新门户会话下
/portal/gallery/* 返回 403/40014「User Need two factor authentication」）。
本模块实现与登录验证码同款的两段式状态机：

1. 探测/触发：数据面 API 收到 403/40014 → 抛 HonorGalleryAuthChallengeError
   （登录流程第三步编排：complete_login 成功后自动调 trigger_gallery_sms）
2. 触发短信：GET /portal/authorization/getSmsCode（Csrftoken 头）→ 短信下发
3. 提交验证码：submit_gallery_code(code) → 确认接口 → 授权态标记落账号目录
4. 挂起会话 TTL 5 分钟（对齐登录 pending 形态）
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from hwcloudpd.models import AuthExpiredError

GALLERY_PENDING_FILE = "honor_pending_gallery.json"
GALLERY_AUTH_FILE = "honor_gallery_auth.json"
GALLERY_PENDING_TTL = 300  # 挂起会话 5 分钟（对齐登录 pending）
# T72.1：冷却常量收敛至 sms_guard.SMS_COOLDOWN（300s，统一口径）；
# 本模块不再自带冷却常量（语义：真实发码成功起算，guard 落盘为准）。
GALLERY_CHALLENGE_CODE = 40014  # "User Need two factor authentication"
GALLERY_AUTH_DOMAIN = "User Need two factor authentication"


class HonorGalleryAuthError(AuthExpiredError):
    """图库授权模块基础错误（网络/协议/参数类）。

    kind 用于前端/编排层分类提示：expired / invalid / network / protocol /
    rejected / no_session / not_effective。
    """

    def __init__(self, message: str, *, kind: str = "protocol") -> None:
        super().__init__(message)
        self.kind = kind


class HonorGalleryAuthChallengeError(AuthExpiredError):
    """图库需要短信二次授权：携带 masked_phone 供 UI 提示输码。

    UI 流程：捕获此异常 → 展示「身份验证：短信已发至 {masked_phone}」+ 输入框
    → 用户提交后调 submit_gallery_code(code)。
    """

    def __init__(self, message: str, *, masked_phone: str = "",
                 session_id: str = "") -> None:
        super().__init__(message)
        self.masked_phone = masked_phone
        self.session_id = session_id


def is_gallery_challenge(status_or_code: Any, body_text: str = "") -> bool:
    """判定响应是否为图库二次授权挑战（403 + code 40014 或 desc 匹配）。

    供 gallery_client 统一调用：收到挑战 → 上抛 ChallengeError，而不是返回错误数据。
    """
    if status_or_code == 403:
        return True
    try:
        payload = json.loads(body_text) if body_text else {}
        code = int(payload.get("code") or 0)
        desc = str(payload.get("desc") or "")
        if code == GALLERY_CHALLENGE_CODE:
            return True
        if GALLERY_AUTH_DOMAIN in desc:
            return True
    except (ValueError, TypeError):
        pass
    return False


def trigger_gallery_sms(portal_session: Any) -> dict[str, Any]:
    """触发图库授权短信：GET /portal/authorization/getSmsCode。

    需要已建立的门户会话（hc_CSRF_Token + 网关 cookie）。
    Returns: {ok, detail}
    Raises: HonorGalleryAuthError — 网络失败/门户会话无效。

    Headers 对齐真实浏览器实测（2026-12-22 同会话 A/B 实证，SPIKE 增补十一）：
    Device-Type 必须为 "1"（"portal" → 服务端拒绝 code=40035 wrong phoneNumber）；
    X-Push-Uuid 必须携带（JS 运行时生成的推送设备标识，随机 UUID 即可通过）。

    2026-12-25 增补：发码前先 GET /home 激活门户网关会话绑定（服务端需
    该访问把 JSESSIONID 与账号手机号关联）；跳过此步 → 40035 wrong
    phoneNumber（新会话首触发必现）。真实浏览器路径天然含此步（登录后
    落 home 页），urllib 链路需显式补齐。
    2026-12-27 真根因定案（T73.1 修正，NAS 五组 A/B 实证）：40035 的主因
    是 getSmsCode 缺**浏览器 sec 头组**——服务端以 sec-ch-ua 系列判定
    「真实浏览器环境」，缺失即无法关联手机号（{0} 占位符不填充）。
    实证：同会话同 cookie，仅加 sec-ch-ua/sec-ch-ua-platform/sec-fetch-*
    → code:0 success；不带 → 恒 40035（清不清 JSESSIONID 均如此，此前
    的 JSESSIONID 假设证伪——home 重放无论何时都不发 Set-Cookie）。
    """
    import uuid
    from providers.honor import cas_client as hc  # 延迟导入避免环

    # 0. 清旧 JSESSIONID（辅助动作，非根因——实证无害，保留以贴近浏览器形态）
    try:
        jar = getattr(portal_session, "cookie_jar", None)
        if jar is not None:
            for c in list(jar):
                if c.name.upper() == "JSESSIONID":
                    jar.clear(c.domain, c.path, c.name)
    except Exception:  # noqa: BLE001 - 清 cookie 失败不阻断（老形态可能无 jar）
        pass

    # 1. 激活门户网关会话（重放 home；失败容错——个别网关形态无需激活）
    try:
        home_req = urllib.request.Request(
            hc.PORTAL_BASE + "/home?langCode=zh-cn", method="GET",
            headers={"User-Agent": hc.USER_AGENT, "Accept": "text/html"})
        with portal_session._opener.open(home_req, timeout=30) as resp:
            resp.read(64)
    except (urllib.error.URLError, OSError):
        pass  # 激活失败不阻断：老服务端形态 getSmsCode 仍可能成功

    # 2. 触发短信
    # 2026-12-25 增补十三：URL 必须带 ?langCode=zh-cn——服务端以 query 里的
    # langCode 定位会话区域上下文，裸 URL 无法关联手机号 → 40035 wrong
    # phoneNumber: {0}（NAS 三组 A/B 实测：裸 URL 100% 40035，带 query 100%
    # code:0 success；POST 405 排除方法因素）
    url = hc.PORTAL_BASE + "/portal/authorization/getSmsCode?langCode=zh-cn"
    req = urllib.request.Request(url, method="GET", headers={
        "User-Agent": hc.USER_AGENT,
        "Csrftoken": portal_session.csrf_token,
        "Device-Type": "1",
        "Accept": "application/json, text/plain, */*",
        "Referer": hc.PORTAL_BASE + "/home?langCode=zh-cn",
        "X-Push-Uuid": str(uuid.uuid4()),
        # 2026-12-27 真根因修复：浏览器 sec 头组——服务端以这些头判定
        # 真实浏览器环境并关联手机号；缺失 → 40035 wrong phoneNumber（NAS
        # 五组 A/B 实证：加此头组 code:0，不加恒 40035）。
        "sec-ch-ua": '"Chromium";v="130"',
        "sec-ch-ua-mobile": "?0",
        "sec-ch-ua-platform": '"Windows"',
        "Sec-Fetch-Dest": "empty",
        "Sec-Fetch-Mode": "cors",
        "Sec-Fetch-Site": "same-origin",
    })
    try:
        with portal_session._opener.open(req, timeout=30) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as exc:
        body = ""
        try:
            body = exc.read(200).decode("utf-8", "ignore")
        except Exception:  # noqa: BLE001
            pass
        raise HonorGalleryAuthError(
            f"触发图库授权短信失败 (HTTP {exc.code}): {body[:120]}"
        ) from exc
    except (urllib.error.URLError, OSError) as exc:
        raise HonorGalleryAuthError(f"触发图库授权短信网络失败: {exc}") from exc

    # 实测响应形态：{"code":0,"desc":"success","data":true}；部分错误态 code 为字符串
    raw_code = data.get("code")
    try:
        code_val = int(raw_code)
    except (TypeError, ValueError):
        code_val = -1
    if code_val != 0:
        raise HonorGalleryAuthError(
            f"触发图库授权短信被拒 (code={raw_code}): {data.get('desc', '')}"
        )
    return {"ok": True, "detail": str(data.get("data"))}


def _classify_sms_check_error(payload_text: str, hint: str = "") -> tuple[str, str]:
    """按荣耀错误响应分类 smsCodeCheck 失败（不暴露验证码明文）。"""
    desc = ""
    code = ""
    try:
        obj = json.loads(payload_text)
        if isinstance(obj, dict):
            desc = str(obj.get("desc") or "")
            code = str(obj.get("code") or "")
    except (ValueError, TypeError):
        desc = payload_text[:120]
    low = desc.lower()
    if "过期" in desc or "expired" in low:
        return "expired", f"验证码已过期或不存在（{hint}），请重新触发短信"
    if ("不存在" in desc or "错误" in desc or "不正确" in desc
            or "invalid" in low or "mismatch" in low):
        return "invalid", f"验证码错误（{hint}），请核对后重试"
    if "频繁" in desc or "frequent" in low or "限流" in desc:
        return "rejected", f"操作过于频繁（{hint}），请稍后重试"
    return "rejected", f"验证码未被接受（{hint}）：{desc[:80] or '无错误描述'}，请重试"


def submit_gallery_code(portal_session: Any, code: str) -> dict[str, Any]:
    """提交图库授权短信验证码：POST /portal/authorization/smsCodeCheck（T63.2 实证）。

    SPIKE-RESULT 增补十抓包原文：
      POST {PORTAL_BASE}/portal/authorization/smsCodeCheck
      Body  {"smsCode":"<6位码>"}
      headers: csrftoken / device-type:1 / x-push-uuid:<UUID> /
               referer:/home?langCode=zh-cn / content-type:application/json
      成功  {"code":0,"desc":"success","data":true}

    成功仅表示验证码被荣耀接受（授权态在门户会话激活）；调用方仍需 queryAlbum
    轻探验收闭环。验证码只走请求体——不写日志、不挂会话属性、不落盘。
    Raises: HonorGalleryAuthError — 网络/协议/验证码错误/过期（带 kind 分类）。
    """
    code = (code or "").strip()
    if not code or not code.isdigit() or len(code) != 6:
        return {"ok": False, "kind": "invalid_format",
                "detail": "验证码格式应为 6 位数字"}

    import uuid
    from providers.honor import cas_client as hc  # 延迟导入避免环

    url = hc.PORTAL_BASE + "/portal/authorization/smsCodeCheck"
    body = json.dumps({"smsCode": code}, separators=(",", ":")).encode("utf-8")
    req = urllib.request.Request(url, data=body, method="POST", headers={
        "User-Agent": hc.USER_AGENT,
        "Csrftoken": portal_session.csrf_token,
        "Device-Type": "1",
        "Referer": hc.PORTAL_BASE + "/home?langCode=zh-cn",
        "Accept": "application/json, text/plain, */*",
        "Content-Type": "application/json",
        # 实测浏览器带 x-push-uuid（JS 运行时生成的推送设备标识）；服务端
        # 是否校验未实证，先带随机 UUID 贴合浏览器形态，失败按响应再调整。
        "X-Push-Uuid": str(uuid.uuid4()),
    })
    try:
        with portal_session._opener.open(req, timeout=30) as resp:
            raw = resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        err_body = ""
        try:
            err_body = exc.read(500).decode("utf-8", "ignore")
        except Exception:  # noqa: BLE001
            pass
        kind, detail = _classify_sms_check_error(err_body, f"HTTP {exc.code}")
        raise HonorGalleryAuthError(detail, kind=kind) from exc
    except (urllib.error.URLError, OSError) as exc:
        raise HonorGalleryAuthError(f"提交验证码网络失败: {exc}", kind="network") from exc

    try:
        data = json.loads(raw)
    except (ValueError, TypeError) as exc:
        raise HonorGalleryAuthError("提交验证码响应解析失败", kind="protocol") from exc
    raw_code = data.get("code") if isinstance(data, dict) else None
    try:
        code_val = int(raw_code)
    except (TypeError, ValueError):
        code_val = -1
    if code_val != 0:
        kind, detail = _classify_sms_check_error(
            json.dumps(data, ensure_ascii=False), f"code={raw_code}"
        )
        raise HonorGalleryAuthError(detail, kind=kind)
    return {"ok": True, "detail": "验证码已提交"}


def save_gallery_auth_marker(path: Path, *, authorized: bool,
                             masked_phone: str = "") -> None:
    """落盘图库授权态标记（明文 JSON，无敏感凭据——仅状态与时间戳）。

    内容：{authorized, masked_phone, authorized_at}
    """
    payload: dict[str, Any] = {
        "authorized": authorized,
        "masked_phone": masked_phone,
        "authorized_at": time.time() if authorized else 0.0,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=1),
                   encoding="utf-8")
    tmp.replace(path)


def load_gallery_auth_marker(path: Path) -> dict[str, Any] | None:
    """读取图库授权态标记；文件缺失/损坏返回 None（不炸——同步前探测走 API 实测）。"""
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return None


def probe_gallery_auth(portal_session: Any) -> dict[str, Any]:
    """轻探图库授权态：queryAlbum 一页最小请求。

    Returns: {authorized: bool} — 200 = 已授权；403/40014 = 未授权（不抛异常，
    编排层决定是否触发挑战流程）。
    """
    from providers.honor import cas_client as hc

    url = (hc.PORTAL_BASE + "/portal/gallery/queryAlbum"
           "?pageNo=1&pageSize=1&langCode=zh-cn")
    req = urllib.request.Request(url, method="GET", headers={
        "User-Agent": hc.USER_AGENT,
        "Csrftoken": portal_session.csrf_token,
        "Device-Type": "portal",
        "Accept": "application/json",
        "Referer": hc.PORTAL_BASE + "/album/timePhoto",
    })
    try:
        with portal_session._opener.open(req, timeout=30) as resp:
            resp.read(64)  # 只消费状态码
            return {"authorized": True}
    except urllib.error.HTTPError as exc:
        if exc.code == 401:
            # 会话过期（User is not logged in, code 40001）≠ 图库未授权（403/40014）：
            # 单独分类，让编排层引导重新登录，而不是误报图库授权态。
            return {"authorized": False, "session_expired": True}
        if is_gallery_challenge(exc.code):
            return {"authorized": False}
        # 其他错误（网络/网关）→ unknown，不误报失效
        return {"authorized": False, "unknown": True}
    except (urllib.error.URLError, OSError):
        return {"authorized": False, "unknown": True}


def save_gallery_pending(path: Path, masked_phone: str,
                         cookies: dict[str, str]) -> None:
    """保存图库授权挂起会话（TTL 5 分钟，对齐登录 pending 形态）。

    只存 masked_phone + 门户 cookie 副本（不含验证码）。
    """
    payload = {
        "masked_phone": masked_phone,
        "cookies": cookies,
        "created_at": time.time(),
        "ttl": GALLERY_PENDING_TTL,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    tmp.replace(path)


def gallery_sms_cooldown_remaining(path: Path, *, now: float | None = None) -> int:
    """距上次**真实发码成功**的剩余冷却秒数（0 = 可触发）。

    T72.1（2026-12-26 语义修正）：冷却起点收敛为统一 guard 落盘记录
    （sms_last_sent.json，真实发码成功时间，应用全生命周期）——删除旧版
    pending created_at（挑战创建时间）分支：后者把「检测到挑战并挂起但
    未发码」也误占冷却，与「触发成功才计时」的定案语义不符。
    落盘记录跨进程/重启有效（进程外工具读同一文件，冷却互通）。
    """
    from providers import sms_guard

    _ = path  # 保留签名兼容（pending 文件不再参与冷却判定）
    return sms_guard.cooldown_remaining("honor", path.parent)


def load_gallery_pending(path: Path, *, check_ttl: bool = True) -> dict[str, Any]:
    """恢复挂起的图库授权会话。

    Raises: HonorGalleryAuthError — 文件缺失 / TTL 过期 / 损坏。
    """
    if not path.exists():
        raise HonorGalleryAuthError("没有挂起的图库授权会话，请先触发短信")
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        raise HonorGalleryAuthError("挂起会话文件损坏，请重新触发") from exc
    if check_ttl and time.time() - float(payload.get("created_at") or 0) > GALLERY_PENDING_TTL:
        raise HonorGalleryAuthError("图库授权会话已过期（5 分钟），请重新触发短信")
    return payload
