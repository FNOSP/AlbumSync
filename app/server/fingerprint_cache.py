"""DeviceFingerprintCache 设备指纹缓存（T66.3，方案文档 §3.3）。

hwmeta 是设备级指纹（非账号凭据）：同一无头浏览器产出，全平台共享。
被动失效（登录 10000004 时调用方 invalidate）→ 下次登录触发重采。
加密落盘 PKGVAR（crypto_box）；并发 get 单飞（同一时刻只采一次）。

采集动作：acquire 浏览器 → 打开平台登录页 → 等 #hwmeta input value → 读取。
平台登录页 URL 注册表（honor/huawei），未来平台扩展注册即可。
"""

from __future__ import annotations

import json
import logging
import threading
import time
from pathlib import Path
from typing import Any

logger = logging.getLogger("albumsync.fingerprint_cache")

# 平台登录页注册表（采集入口；新平台在此注册）
PLATFORM_LOGIN_PAGES: dict[str, str] = {
    "honor": "https://cloud.honor.com/?langCode=zh-cn",
    "huawei": "https://cloud.huawei.com/",
}

CACHE_FILE = "device_fingerprint.json"
COLLECT_TIMEOUT_SEC = 30.0   # 页面加载 + hwmeta 生成等待上限
WAIT_POLL_SEC = 0.5


class FingerprintUnavailableError(Exception):
    """指纹采集失败（浏览器不可用 / 页面超时 / 值为空）。"""


class DeviceFingerprintCache:
    """设备级 hwmeta 缓存（进程内单例使用，存储加密落盘）。"""

    def __init__(self, cache_dir: Path) -> None:
        self._dir = Path(cache_dir)
        self._dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._inflight: dict[str, threading.Event] = {}
        self._mem: dict[str, dict[str, Any]] = {}
        self._key_bytes: bytes | None = None
        self._load()

    # ------------------------------------------------------------------
    # 存储（加密落盘）
    # ------------------------------------------------------------------

    def _load(self) -> None:
        path = self._cache_path()
        if not path.exists():
            return
        try:
            import crypto_box
            envelope = json.loads(path.read_text(encoding="utf-8"))
            data = json.loads(
                crypto_box.open_text(self._key(), envelope))
            if isinstance(data, dict):
                self._mem = data
        except Exception as exc:  # noqa: BLE001 - 损坏按空缓存处理
            logger.warning("fingerprint cache load failed (reset): %s", exc)
            self._mem = {}

    def _save(self) -> None:
        try:
            import crypto_box
            payload = json.dumps(self._mem, ensure_ascii=False)
            envelope = crypto_box.seal_text(self._key(), payload)
            envelope["schema"] = "device-fingerprint-cache"
            tmp = self._cache_path().with_suffix(".tmp")
            tmp.write_text(
                json.dumps(envelope, ensure_ascii=False, indent=2),
                encoding="utf-8")
            import os
            os.replace(tmp, self._cache_path())
        except Exception as exc:  # noqa: BLE001 - 存储失败不影响内存使用
            logger.warning("fingerprint cache save failed: %s", exc)

    def _key(self) -> bytes:
        """设备级密钥（PKGVAR secret.key，与应用共用机器密钥；实例内缓存一次）。"""
        if self._key_bytes is None:
            import crypto_box
            self._key_bytes = crypto_box.load_or_create_key(
                self._dir / "secret.key")
        return self._key_bytes

    def _cache_path(self) -> Path:
        return self._dir / CACHE_FILE

    # ------------------------------------------------------------------
    # 读 / 失效
    # ------------------------------------------------------------------

    def get_hwmeta(self, platform: str) -> str | None:
        """读缓存（miss 返回 None，由上层决定是否 collect）。"""
        with self._lock:
            entry = self._mem.get(platform)
        if not entry:
            return None
        return str(entry.get("hwmeta") or "") or None

    def invalidate(self, platform: str) -> None:
        """被动失效（登录 10000004 时调用方触发）。"""
        with self._lock:
            if platform in self._mem:
                del self._mem[platform]
                self._save()
        logger.info("fingerprint invalidated: platform=%s", platform)

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "platforms": {
                    p: {"collected_at": e.get("collected_at"),
                        "len": len(str(e.get("hwmeta") or ""))}
                    for p, e in self._mem.items()
                }
            }

    # ------------------------------------------------------------------
    # 采集（浏览器驱动；单飞防并发重复采集）
    # ------------------------------------------------------------------

    def collect(self, platform: str, manager: Any) -> str:
        """采集平台 hwmeta（acquire 浏览器 → 登录页 → 读 #hwmeta value）。

        单飞：同平台并发 collect 只执行一次，其余等结果共享。
        Returns: hwmeta 值。Raises: FingerprintUnavailableError。
        """
        url = PLATFORM_LOGIN_PAGES.get(platform)
        if not url:
            raise FingerprintUnavailableError(f"平台 {platform} 未注册采集入口")

        # 单飞判定（锁内注册；锁外执行采集）
        with self._lock:
            if platform in self._inflight:
                follower_event = self._inflight[platform]
            else:
                follower_event = None
                leader_event = threading.Event()
                self._inflight[platform] = leader_event

        if follower_event is not None:
            # follower：等领导者完成（其结果已写缓存）
            follower_event.wait(timeout=COLLECT_TIMEOUT_SEC * 3)
            val = self.get_hwmeta(platform)
            if val:
                return val
            raise FingerprintUnavailableError(
                f"并发采集等待超时或领导者失败: platform={platform}")

        # leader：执行采集（锁外），finally 通知 followers
        try:
            return self._collect_now(platform, url, manager)
        finally:
            with self._lock:
                self._inflight.pop(platform, None)
            leader_event.set()

    def _collect_now(self, platform: str, url: str, manager: Any) -> str:
        from browser_manager import BrowserUnavailableError
        browser = None
        try:
            browser = manager.acquire()
            ctx = manager.new_stealth_context(browser)
            page = ctx.new_page()
            try:
                page.add_init_script(manager.stealth_page_init())
                page.goto(url, wait_until="domcontentloaded",
                          timeout=COLLECT_TIMEOUT_SEC * 1000)
                # 登录入口跳转（荣耀首页点「登录账号」后才到 loginAuth）
                page = self._enter_login_page(page, platform)
                # 等 #hwmeta input 生成值（采集器异步产出）
                value = self._wait_hwmeta_value(page)
                if not value:
                    raise FingerprintUnavailableError(
                        f"hwmeta 值为空或超时: platform={platform}")
                with self._lock:
                    self._mem[platform] = {
                        "hwmeta": value,
                        "collected_at": time.time(),
                    }
                    self._save()
                logger.info("fingerprint collected: platform=%s len=%d",
                            platform, len(value))
                return value
            finally:
                try:
                    ctx.close()
                except Exception:  # noqa: BLE001
                    pass
        except BrowserUnavailableError as exc:
            raise FingerprintUnavailableError(str(exc)) from exc
        except Exception as exc:  # noqa: BLE001 - 页面层异常统一转译
            raise FingerprintUnavailableError(f"采集失败: {exc}") from exc
        finally:
            if browser is not None:
                manager.release()

    def _enter_login_page(self, page: Any, platform: str) -> Any:
        """平台入口跳转（荣耀首页需点「登录账号」；华为直达云空间首页）。"""
        try:
            if platform == "honor":
                btn = page.locator('button:has-text("登录账号")')
                btn.first.click(timeout=8000)
                page.wait_for_selector(
                    'input[name=password]', timeout=10000)
        except Exception as exc:  # noqa: BLE001 - 入口变化不致命（部分页直接含 hwmeta）
            logger.info("login entry nav skipped (%s): %s", platform, exc)
        return page

    def _wait_hwmeta_value(self, page: Any) -> str:
        deadline = time.monotonic() + COLLECT_TIMEOUT_SEC
        while time.monotonic() < deadline:
            try:
                val = page.evaluate(
                    "() => { const el = document.getElementById('hwmeta');"
                    " return el && el.value ? el.value : ''; }")
                if val:
                    return str(val)
            except Exception:  # noqa: BLE001 - evaluate 失败重试
                pass
            time.sleep(WAIT_POLL_SEC)
        return ""


# 进程级单例
_cache: DeviceFingerprintCache | None = None
_cache_lock = threading.Lock()


def get_cache(cache_dir: Path) -> DeviceFingerprintCache:
    global _cache
    with _cache_lock:
        if _cache is None:
            _cache = DeviceFingerprintCache(cache_dir)
        return _cache
