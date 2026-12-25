"""HeadlessBrowserManager 无头浏览器防抖池（T66.2，方案文档 §3.1）。

引用计数 + 空闲延迟关闭（防抖）：多账号连续登录复用同一浏览器实例，
空闲 idle_timeout_sec 后自动关闭归还内存。状态机 idle/running/closing
竞态安全；崩溃自愈（下次 acquire 自动重启）。

Playwright 懒导入：未安装 playwright 时本模块可正常 import（状态 API 可用），
仅 acquire() 报明确错误。隐身三件套：AutomationControlled 禁用 / UA 去
Headless 标记 / navigator.webdriver→undefined。

浏览器可执行文件解析顺序：PKGVAR/chromium/ 就绪 zip 解压目录 → 环境变量
ALBUMSYNC_CHROMIUM_PATH → 系统默认（Windows 开发模式由 playwright 自解析）。
"""

from __future__ import annotations

import logging
import os
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable

logger = logging.getLogger("albumsync.browser_manager")

DEFAULT_IDLE_TIMEOUT_SEC = 300  # 防抖窗口：5 分钟

STEALTH_ARGS = ["--no-sandbox", "--disable-gpu",
                "--disable-blink-features=AutomationControlled"]
STEALTH_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")


class BrowserUnavailableError(Exception):
    """浏览器不可用（playwright 未安装 / 可执行文件缺失 / 启动失败）。"""


# ---------------------------------------------------------------------------
# T67.2：playwright 库路径注入（PKGVAR/lib/site-packages，进程级一次）
# ---------------------------------------------------------------------------

_PW_PATH_INJECTED = False


def ensure_pw_path(pkgvar_lib_site: Path) -> bool:
    """将 PKGVAR/lib/site-packages 注入 sys.path（幂等去重）。

    T67.1 pip --target 安装目录生效入口：目录存在且含 playwright 包时
    insert(0)。返回是否注入成功（目录缺 playwright → False 不注入不报错）。
    """
    global _PW_PATH_INJECTED
    if _PW_PATH_INJECTED:
        return True
    site = Path(pkgvar_lib_site)
    if not (site / "playwright" / "__init__.py").exists():
        return False
    s = str(site)
    if s not in sys.path:
        sys.path.insert(0, s)
        logger.info("pw lib path injected: %s", s)
    _PW_PATH_INJECTED = True
    return True


def reset_pw_path_injected_for_tests() -> None:
    """测试隔离：重置注入标记（不回退 sys.path——测试自行清理）。"""
    global _PW_PATH_INJECTED
    _PW_PATH_INJECTED = False


class HeadlessBrowserManager:
    """单浏览器实例的防抖生命周期管理器（进程内单例使用）。"""

    def __init__(self, *, idle_timeout_sec: float = DEFAULT_IDLE_TIMEOUT_SEC,
                 executable_path: str | Path | None = None,
                 pw_lib_site: str | Path | None = None) -> None:
        self._idle_timeout = max(0.0, float(idle_timeout_sec))
        self._executable = str(executable_path) if executable_path else None
        # T67.2：pip --target 安装目录（playwright 懒导入前注入 sys.path）
        self._pw_lib_site = str(pw_lib_site) if pw_lib_site else None
        self._lock = threading.RLock()
        self._state = "idle"            # idle / running / closing
        self._refcount = 0
        self._browser: Any = None       # playwright Browser 对象（懒加载）
        self._pw: Any = None            # playwright 实例
        self._idle_timer: threading.Timer | None = None

    # ------------------------------------------------------------------
    # 状态查询（browser/status API 用，无副作用）
    # ------------------------------------------------------------------

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "state": self._state,
                "refcount": self._refcount,
                "idle_timeout_sec": self._idle_timeout,
                "playwright_available": self._playwright_available(),
            }

    def _playwright_available(self) -> bool:
        # T67.2：探测前先注入 PKGVAR pip --target 目录（已装则生效）
        if self._pw_lib_site is not None:
            ensure_pw_path(self._pw_lib_site)
        try:
            import playwright.sync_api  # noqa: F401
            return True
        except ImportError:
            return False

    # ------------------------------------------------------------------
    # acquire / release（同步阻塞版；异步任务在 worker 线程调用）
    # ------------------------------------------------------------------

    def acquire(self) -> Any:
        """取浏览器实例（引用计数 +1）。必要时启动（~9 秒）。

        Returns: playwright Browser 对象。
        Raises: BrowserUnavailableError —— playwright 缺失/启动失败。
        """
        with self._lock:
            self._cancel_idle_timer_locked()
            if self._state == "closing":
                # 竞态：正在关闭 → 等待关闭完成再重启
                self._wait_closing_locked()
            self._refcount += 1
            if self._browser is not None and self._state == "running":
                return self._browser
        # 锁外启动（耗时长，不阻塞状态查询）
        try:
            browser = self._launch()
        except Exception:
            with self._lock:
                self._refcount = max(0, self._refcount - 1)
            raise
        with self._lock:
            self._browser = browser
            self._state = "running"
            return browser

    def release(self) -> None:
        """归还引用（计数 -1）。归零后启动空闲计时（防抖）。"""
        with self._lock:
            self._refcount = max(0, self._refcount - 1)
            if self._refcount == 0 and self._state == "running":
                self._schedule_close_locked()

    def _schedule_close_locked(self) -> None:
        self._cancel_idle_timer_locked()
        if self._idle_timeout <= 0:
            # 用完即关模式（低内存设备）
            self._close_locked()
            return
        self._idle_timer = threading.Timer(
            self._idle_timeout, self._idle_expired)
        self._idle_timer.daemon = True
        self._idle_timer.start()
        logger.info("browser idle timer armed (%ss)", self._idle_timeout)

    def _idle_expired(self) -> None:
        with self._lock:
            if self._refcount == 0 and self._state == "running":
                logger.info("browser idle timeout, closing")
                self._close_locked()

    def _cancel_idle_timer_locked(self) -> None:
        if self._idle_timer is not None:
            self._idle_timer.cancel()
            self._idle_timer = None

    def _close_locked(self) -> None:
        if self._browser is None:
            self._state = "idle"
            return
        self._state = "closing"
        browser, self._browser = self._browser, None
        # 锁外执行 close（可能耗时），状态已置 closing
        try:
            threading.Thread(
                target=self._close_async, args=(browser,), daemon=True).start()
        except Exception:  # noqa: BLE001 - close 失败不阻塞状态机
            pass

    def _close_async(self, browser: Any) -> None:
        try:
            browser.close()
        except Exception as exc:  # noqa: BLE001
            logger.warning("browser close failed (ignored): %s", exc)
        finally:
            with self._lock:
                if self._state == "closing":
                    self._state = "idle"

    def _wait_closing_locked(self) -> None:
        """closing 竞态：释放锁等关闭完成（上限 10 秒防御）。"""
        deadline = time.monotonic() + 10.0
        while self._state == "closing" and time.monotonic() < deadline:
            self._lock.release()
            time.sleep(0.05)
            self._lock.acquire()

    # ------------------------------------------------------------------
    # 启动（崩溃自愈：_browser dead → acquire 重启）
    # ------------------------------------------------------------------

    def _launch(self) -> Any:
        # T67.2：启动前确保 pip --target 目录已注入（首次或采集链直达此处）
        if self._pw_lib_site is not None:
            ensure_pw_path(self._pw_lib_site)
        try:
            from playwright.sync_api import sync_playwright
        except ImportError as exc:
            raise BrowserUnavailableError(
                "playwright 未安装（应用内自动安装失败或未开始；"
                "可在「认证与安全」重试，或用 cURL 导入）") from exc
        if self._pw is None:
            self._pw = sync_playwright().start()
        launch_kwargs: dict[str, Any] = {
            "headless": True,
            "args": list(STEALTH_ARGS),
        }
        if self._executable:
            launch_kwargs["executable_path"] = self._executable
        try:
            browser = self._pw.chromium.launch(**launch_kwargs)
        except Exception as exc:
            raise BrowserUnavailableError(f"浏览器启动失败: {exc}") from exc
        logger.info("headless browser launched (headless, stealth args)")
        return browser

    def mark_dead(self) -> None:
        """外部检测到浏览器已死（调用方捕获异常后调用）→ 清引用，下次 acquire 重启。"""
        with self._lock:
            self._cancel_idle_timer_locked()
            self._browser = None
            if self._state == "running":
                self._state = "idle"
            logger.info("browser marked dead (will relaunch on next acquire)")

    def new_stealth_context(self, browser: Any) -> Any:
        """隐身上下文：UA 覆写（去 Headless 标记）+ webdriver→undefined。"""
        return browser.new_context(user_agent=STEALTH_UA)

    @staticmethod
    def stealth_page_init() -> str:
        """addInitScript 用：navigator.webdriver → undefined。"""
        return "Object.defineProperty(navigator, 'webdriver', " \
               "{get: () => undefined});"


def resolve_executable(pkgvar_chromium_dir: Path) -> str | None:
    """浏览器可执行文件解析：PKGVAR 解压目录 → 环境变量 → None（系统默认）。

    PKGVAR 布局（T66.1 产物 zip 解压后，跨平台目录名与 chromium_dl 一致）：
        chromium/chrome-{linux,win64,mac}/headless_shell[.exe]
    """
    from chromium_dl import executable_name, executable_subdir
    cand = Path(pkgvar_chromium_dir) / executable_subdir() / executable_name()
    if cand.exists():
        return str(cand)
    import os
    env = os.environ.get("ALBUMSYNC_CHROMIUM_PATH", "")
    if env and Path(env).exists():
        return env
    return None


# 进程级单例（scheduler 注入配置后使用）
_manager: HeadlessBrowserManager | None = None
_manager_lock = threading.Lock()


def get_manager(idle_timeout_sec: float | None = None,
                executable_path: str | Path | None = None,
                pw_lib_site: str | Path | None = None) -> HeadlessBrowserManager:
    """进程单例（idle_timeout/executable_path/pw_lib_site 首次创建生效）。

    executable_path 支持显式传入已下载的 chromium（T66：PKGVAR 内 headless_shell）；
    未传时若环境变量 ALBUMSYNC_CHROMIUM_PATH 存在也自动采用。
    pw_lib_site：pip --target 安装目录（T67.2 sys.path 注入；延迟绑定同 exe）。
    """
    global _manager
    with _manager_lock:
        if _manager is None:
            exe = executable_path or os.environ.get("ALBUMSYNC_CHROMIUM_PATH") or None
            _manager = HeadlessBrowserManager(
                idle_timeout_sec=(
                    DEFAULT_IDLE_TIMEOUT_SEC
                    if idle_timeout_sec is None else idle_timeout_sec),
                executable_path=exe,
                pw_lib_site=pw_lib_site)
        else:
            # 状态查询先创建了无参单例 → 采集时补齐（T66.8a 延迟绑定；T67.2 同策略）
            if executable_path and not _manager._executable:
                _manager._executable = str(executable_path)
            if pw_lib_site and not _manager._pw_lib_site:
                _manager._pw_lib_site = str(pw_lib_site)
        return _manager
