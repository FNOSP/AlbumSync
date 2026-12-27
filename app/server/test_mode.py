"""测试模式开关（T72.5，2026-12-26 用户定案：分「登录测试/不登录测试」）。

三态（环境变量 ALBUMSYNC_TEST_MODE）：
- no-login   不登录测试：全程零登录零验证（7 类验证端点全零调用）
- login-once 登录测试：测试开始时登录一次（唯一豁免窗口，真实验证码放行
              一次），窗口关闭后进入与 no-login 相同的禁验证状态
- （未设）    正常模式：现有行为，零回归

使用者：Playwright UI 测试驱动脚本（导航前读取模式 → 装拦截规则）；
诊断脚本 sms_probe 的 --no-verify-actions 是独立硬闸（进程外发码永远需
显式绕，不受本模式影响）。

纪律（2026-12-26 短信超发事件沉淀）：用户说「禁止/排除二次验证」时，
测试全程跳过所有可能触发该动作的操作——含 2FA 与登录链中任何会引发
验证码/挑战的环节（用户 16:17/16:31 定案口径）。
"""
from __future__ import annotations

import os

# 二次验证类端点（T72.5 口径：短信 + 2FA + 登录链挑战环节）
VERIFY_ENDPOINTS: tuple[str, ...] = (
    "auth/login", "auth/2fa", "auth/qr/start", "auth/import-curl",
    "auth/gallery/resend", "auth/sms/force-resend",
    "auth/password-login/start", "auth/password-login/captcha",
    "auth/password-login/verify",
)

MODE_NO_LOGIN = "no-login"
MODE_LOGIN_ONCE = "login-once"


def current_mode() -> str | None:
    """读取测试模式（None = 正常模式，不施加任何拦截）。"""
    return os.environ.get("ALBUMSYNC_TEST_MODE") or None


def should_skip_verify_action() -> bool:
    """当前是否处于「跳过验证类操作」状态（两种模式均生效——
    login-once 的登录窗口由调用方（UI 驱动脚本）管理，本函数只回答
    「窗口外」语义；窗口内的放行由 login_window 上下文控制）。"""
    return current_mode() in (MODE_NO_LOGIN, MODE_LOGIN_ONCE)


class login_window:
    """login-once 模式的「登录窗口」上下文（UI 驱动脚本用）。

    用法：
        with login_window():          # 窗口内：auth/login 放行（恰一次）
            await page.click("#btn-honor-login")
        # 窗口外：should_skip_verify_action() 恢复 True

    窗口只允许放行一次（二次进入直接失效），确保「测试开始时登录一次」
    的严格语义。
    """

    _used = False

    def __init__(self) -> None:
        if login_window._used:
            raise RuntimeError("login-once 模式只允许一个登录窗口（已用）")
        if current_mode() != MODE_LOGIN_ONCE:
            raise RuntimeError("login_window 仅在 login-once 模式下可用")

    def __enter__(self) -> "login_window":
        os.environ["ALBUMSYNC_LOGIN_WINDOW_OPEN"] = "1"
        return self

    def __exit__(self, *exc) -> None:
        os.environ.pop("ALBUMSYNC_LOGIN_WINDOW_OPEN", None)
        login_window._used = True

    @classmethod
    def is_open(cls) -> bool:
        """窗口内（auth/login 放行态）。"""
        return os.environ.get("ALBUMSYNC_LOGIN_WINDOW_OPEN") == "1"

    @classmethod
    def reset_for_tests(cls) -> None:
        """测试隔离用：复位窗口状态。"""
        cls._used = False
        os.environ.pop("ALBUMSYNC_LOGIN_WINDOW_OPEN", None)


def is_verify_endpoint(path: str) -> bool:
    """请求路径是否属于二次验证类端点（供请求监听断言用）。

    兼容多种形态：`auth/login`、`api/auth/login`、`accounts/<id>/auth/login`、
    `api/accounts/<id>/auth/gallery/resend` 等。
    """
    p = path.strip("/")
    for ep in VERIFY_ENDPOINTS:
        # 精确段匹配：路径按 / 切段，端点按 / 切段，端点段序列是路径段的
        # 连续子序列（尾部对齐）
        segs = p.split("/")
        ep_segs = ep.split("/")
        n = len(ep_segs)
        if len(segs) >= n and segs[-n:] == ep_segs:
            return True
    return False


def reset_for_tests() -> None:
    """测试隔离：清窗口状态。"""
    login_window.reset_for_tests()
