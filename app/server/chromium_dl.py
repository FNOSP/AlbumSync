"""Chromium 竞速下载器（T66.1，方案文档 §3.4）。

多源探测排名 → 冠军源断点续传下载 → 中途低速/断连切源续传（最多 3 轮）→
SHA256 统一校验（源可变校验唯一，防镜像投毒）→ 冠军源 24h 记忆 → 手动放置兜底。

纯标准库（urllib.request + Range 头），零新增下载依赖。
浏览器二进制不入 .fpk，存 PKGVAR（应用数据目录），卸载/升级保留。
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable

logger = logging.getLogger("albumsync.chromium_dl")

# ---------------------------------------------------------------------------
# 版本映射（Playwright build ↔ Chromium ↔ chrome-for-testing；升级时改这一处）
# ---------------------------------------------------------------------------

CHROMIUM_BUILD = "1178"
CHROMIUM_VERSION = "138.0.7204.15"
CHROMIUM_SHA256 = ""  # 首次下载后固化（见 ensure_sha256 说明）；空 = 跳过校验（开发模式）


def _platform_zip_stem() -> str:
    """当前平台的 zip 基名（Playwright 官方命名）。"""
    if sys.platform == "win32":
        return "chromium-headless-shell-win64"
    if sys.platform == "darwin":
        return "chromium-headless-shell-mac"
    return "chromium-headless-shell-linux"


def _google_cft_platform() -> str:
    """chrome-for-testing 源的平台段。"""
    if sys.platform == "win32":
        return "win64"
    if sys.platform == "darwin":
        return "mac-arm64" if sys.maxsize > 2**32 else "mac-x64"
    return "linux64"


_ZIP_STEM = _platform_zip_stem()

# 5 源（azureedge 已死剔除；速度为 2026-12-22 NAS 实测快照，运行时动态竞速）
SOURCES: list[dict[str, str]] = [
    {"id": "npmmirror-cdn", "url": (
        f"https://cdn.npmmirror.com/binaries/playwright/builds/chromium/"
        f"{CHROMIUM_BUILD}/{_ZIP_STEM}.zip")},
    {"id": "prss-microsoft", "url": (
        f"https://playwright.download.prss.microsoft.com/dbazure/download/playwright/"
        f"builds/chromium/{CHROMIUM_BUILD}/{_ZIP_STEM}.zip")},
    {"id": "npmmirror-registry", "url": (
        f"https://registry.npmmirror.com/-/binary/playwright/builds/chromium/"
        f"{CHROMIUM_BUILD}/{_ZIP_STEM}.zip")},
    {"id": "playwright-cdn", "url": (
        f"https://cdn.playwright.dev/dbazure/download/playwright/builds/chromium/"
        f"{CHROMIUM_BUILD}/{_ZIP_STEM}.zip")},
    {"id": "google-cft", "url": (
        f"https://storage.googleapis.com/chrome-for-testing-public/"
        f"{CHROMIUM_VERSION}/{_google_cft_platform()}/"
        f"chrome-headless-shell-{_google_cft_platform()}.zip")},
]

PROBE_RANGE_BYTES = 1024 * 1024      # 探测样本 1MB
PROBE_TIMEOUT_SEC = 3.0              # 探测超时（快慢分界）
SLOW_SPEED_BYTES = 300 * 1024        # 判定低速阈值 0.3MB/s
SLOW_WINDOW_SEC = 10.0               # 低速观察窗口
MAX_SOURCE_SWITCH = 3                # 最多切源轮数
CHAMPION_TTL_SEC = 24 * 3600         # 冠军源记忆有效期


class ChromiumDownloadError(Exception):
    """下载失败（全源不可用 / 校验不过 / 解压失败）。"""

    def __init__(self, message: str, *, stage: str = "") -> None:
        super().__init__(message)
        self.stage = stage


# ---------------------------------------------------------------------------
# 探测：并发 1MB 样本测速排名
# ---------------------------------------------------------------------------

def probe_sources(
    urls: list[str] | None = None,
    *,
    timeout: float = PROBE_TIMEOUT_SEC,
) -> list[dict[str, Any]]:
    """并发对候选源发 Range 请求拉 1MB 样本，按耗时升序排名。

    返回 [{url, elapsed_ms, ok}]；不可达/超时源被淘汰（ok=False 不进排名）。
    """
    targets = urls or [s["url"] for s in SOURCES]
    results: dict[str, dict[str, Any]] = {}

    def _probe(url: str) -> None:
        t0 = time.monotonic()
        try:
            req = urllib.request.Request(
                url, headers={"Range": f"bytes=0-{PROBE_RANGE_BYTES - 1}"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = resp.read(PROBE_RANGE_BYTES)
                elapsed = int((time.monotonic() - t0) * 1000)
                # 200/206 均接受（部分源对 Range 返回 200 全量——只消费样本长度）
                results[url] = {"url": url, "elapsed_ms": elapsed,
                                "ok": len(data) > 0}
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            results[url] = {"url": url, "elapsed_ms": -1, "ok": False,
                            "err": str(exc)[:80]}

    threads = [threading.Thread(target=_probe, args=(u,), daemon=True)
               for u in targets]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout + 1.5)

    ranked = sorted(
        (r for r in results.values() if r.get("ok")),
        key=lambda r: r["elapsed_ms"])
    for r in ranked:
        logger.info("chromium source probe ok: %sms %s",
                    r["elapsed_ms"], r["url"][:60])
    return ranked


# ---------------------------------------------------------------------------
# 下载：冠军源 + 断点续传 + 切源
# ---------------------------------------------------------------------------

def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def download_chromium(
    dest_dir: Path,
    *,
    progress_cb: Callable[[int, int], None] | None = None,
    urls: list[str] | None = None,
) -> Path:
    """竞速下载 chromium headless shell zip 到 dest_dir。

    流程：冠军源记忆查询 →（miss）探测排名 → 下载（.part 续传）→
    低速/断连续传切源（≤3 轮）→ SHA256 校验 → 原子 rename 就绪。
    Returns: 就绪 zip 路径。Raises: ChromiumDownloadError。
    """
    dest_dir = Path(dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    zip_path = dest_dir / f"{_ZIP_STEM}.zip"
    part_path = dest_dir / (zip_path.name + ".part")
    state_path = dest_dir / "champion.json"

    # 1) 冠军源记忆（24h TTL）
    ordered = _load_champion(state_path, urls)

    # 2) 无记忆 → 竞速探测
    if not ordered:
        ranked = probe_sources(urls)
        if not ranked:
            raise ChromiumDownloadError(
                "所有下载源不可达（探测 1MB 样本全部失败）", stage="probe")
        ordered = [r["url"] for r in ranked]

    # 3) 下载循环（冠军 → 亚军 → …，≤3 轮切换）
    # 切换语义：成功 → break；单源失败 → 换下家；3 家都失败 → 终止（不再
    # 尝试剩余源——保护用户流量，明确报错而非静默半包）。
    tried = 0
    last_exc: Exception | None = None
    for url in ordered:
        if tried >= MAX_SOURCE_SWITCH:
            break
        tried += 1
        try:
            _download_with_resume(url, part_path, progress_cb)
            _save_champion(state_path, url)
            last_exc = None
            break
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last_exc = exc
            logger.warning("chromium source failed (%s), switching: %s",
                           url[:50], exc)
            continue
    if last_exc is not None:
        raise ChromiumDownloadError(
            f"下载失败：已切换 {tried} 个源（{last_exc}）",
            stage="download")

    # 4) SHA256 校验（源可变、校验唯一）
    if CHROMIUM_SHA256:
        actual = _sha256_file(part_path)
        if actual != CHROMIUM_SHA256:
            part_path.unlink(missing_ok=True)
            raise ChromiumDownloadError(
                "SHA256 校验失败（下载源可能被篡改）", stage="verify")

    # 5) 原子就位 + 解压
    os.replace(part_path, zip_path)
    _extract_zip(zip_path, dest_dir)
    logger.info("chromium download ready: %s (%d bytes)",
                zip_path, zip_path.stat().st_size)
    # T68.1：回填 chromium 段指纹（合并写，不动 pw 字段；失败不阻断）
    try:
        from pw_installer import record_components
        try:
            from app_runtime import APP_VERSION
            record_components(dest_dir.parent, chromium_build=CHROMIUM_BUILD,
                              app_version=APP_VERSION)
        except Exception:  # noqa: BLE001
            record_components(dest_dir.parent, chromium_build=CHROMIUM_BUILD)
    except Exception as exc:  # noqa: BLE001
        logger.warning("components fingerprint write failed: %s", exc)
    return zip_path


def executable_subdir() -> str:
    """解压后的可执行文件目录名（跨平台，对齐 Playwright zip 内部布局）。"""
    # 实测：win64 zip 内部目录为 chrome-win（非 chrome-win64）
    return {"win32": "chrome-win", "darwin": "chrome-mac"}.get(
        sys.platform, "chrome-linux")


def executable_name() -> str:
    """解压后的可执行文件名（跨平台）。"""
    return "headless_shell.exe" if sys.platform == "win32" else "headless_shell"


def _extract_zip(zip_path: Path, dest_dir: Path) -> Path | None:
    """解压 zip 到 dest_dir（zip 内顶层目录如 chrome-linux/ 保持原样）。

    幂等：可执行文件已存在则跳过。Windows 下置可执行权限无意义（忽略错误）。
    """
    import zipfile
    exe_rel = f"{executable_subdir()}/{executable_name()}"
    exe_path = dest_dir / exe_rel
    if exe_path.exists():
        return exe_path
    try:
        with zipfile.ZipFile(zip_path) as zf:
            zf.extractall(dest_dir)
    except Exception as exc:  # noqa: BLE001 - 解压失败按未就绪处理
        logger.warning("chromium extract failed: %s", exc)
        return None
    if not exe_path.exists():
        logger.warning("chromium zip layout unexpected: %s not in archive",
                       exe_rel)
        return None
    if sys.platform != "win32":
        try:
            exe_path.chmod(0o755)
        except OSError:
            pass
    return exe_path


def _download_with_resume(
    url: str,
    part_path: Path,
    progress_cb: Callable[[int, int], None] | None,
) -> None:
    """单源下载（支持 .part 续传 + 低速监控）。

    低速判定：连续 SLOW_WINDOW_SEC 平均速度 < SLOW_SPEED_BYTES → 抛 URLError
    触发上层切源（.part 保留，下个源 Range: bytes=<已有>- 续传）。
    """
    have = part_path.stat().st_size if part_path.exists() else 0
    headers = {"Range": f"bytes={have}-"} if have else {}
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=30) as resp:
        # 200 = 源不支持 Range（重头下）；206 = 续传
        if resp.status == 200:
            have = 0
        total_hdr = resp.headers.get("Content-Range") or ""
        total = int(total_hdr.split("/")[-1]) if "/" in total_hdr else 0
        if not total:
            cl = resp.headers.get("Content-Length")
            total = have + int(cl) if cl else 0

        window_start = time.monotonic()
        window_bytes = 0
        mode = "ab" if have else "wb"
        with open(part_path, mode) as fh:
            while True:
                chunk = resp.read(256 * 1024)
                if not chunk:
                    break
                fh.write(chunk)
                have += len(chunk)
                window_bytes += len(chunk)
                if progress_cb and total:
                    progress_cb(have, total)
                # 低速监控（窗口滑动）
                elapsed = time.monotonic() - window_start
                if elapsed >= SLOW_WINDOW_SEC:
                    speed = window_bytes / elapsed
                    if speed < SLOW_SPEED_BYTES:
                        raise urllib.error.URLError(
                            f"slow speed {int(speed/1024)}KB/s < "
                            f"{SLOW_SPEED_BYTES//1024}KB/s")
                    window_start = time.monotonic()
                    window_bytes = 0


# ---------------------------------------------------------------------------
# 冠军记忆（24h TTL）
# ---------------------------------------------------------------------------

def _load_champion(state_path: Path, urls: list[str] | None) -> list[str]:
    try:
        data = json.loads(state_path.read_text(encoding="utf-8"))
        if time.time() - float(data.get("ts", 0)) < CHAMPION_TTL_SEC:
            champ = str(data.get("url") or "")
            rest = [u for u in (urls or [s["url"] for s in SOURCES])
                    if u != champ]
            logger.info("chromium champion source cached: %s", champ[:50])
            return [champ] + rest
    except Exception:  # noqa: BLE001 - 记忆损坏按无记忆处理
        pass
    return []


def _save_champion(state_path: Path, url: str) -> None:
    try:
        state_path.write_text(
            json.dumps({"url": url, "ts": time.time()}),
            encoding="utf-8")
    except OSError:
        pass


# ---------------------------------------------------------------------------
# 手动放置兜底 + 状态查询
# ---------------------------------------------------------------------------

def verify_manual_placement(manual_dir: Path) -> Path | None:
    """校验手动放置的 zip（PKGVAR/chromium/manual/）。

    文件名任意（*.zip），SHA256 过白名单即接受（复制到主目录就绪位）。
    Returns: 就绪 zip 路径；None = 无有效文件。
    """
    manual_dir = Path(manual_dir)
    if not manual_dir.exists():
        return None
    dest_dir = manual_dir.parent
    dest_dir.mkdir(parents=True, exist_ok=True)
    zip_path = dest_dir / f"{_ZIP_STEM}.zip"
    for cand in sorted(manual_dir.glob("*.zip")):
        if CHROMIUM_SHA256 and _sha256_file(cand) != CHROMIUM_SHA256:
            logger.warning("manual zip sha256 mismatch: %s", cand.name)
            continue
        os.replace(cand, zip_path)
        return zip_path
    return None


def chromium_status(chromium_dir: Path) -> dict[str, Any]:
    """状态聚合（browser/status API 用）：not_installed / downloading /
    extracting / ready。

    ready 判定基于**解压后的可执行文件**（zip 在 ≠ 可用）；zip 存在但
    可执行文件缺失 → extracting（后台解压中或解压失败待重试）。
    """
    chromium_dir = Path(chromium_dir)
    zip_path = chromium_dir / f"{_ZIP_STEM}.zip"
    part_path = chromium_dir / (zip_path.name + ".part")
    exe_path = (chromium_dir / executable_subdir() / executable_name())
    if exe_path.exists():
        # T68.2：ready 判定增加指纹校验（不匹配/历史无指纹 → stale 重装）
        stale = _components_stale_safe(chromium_dir)
        if stale is not False:  # True=不匹配 或 None=历史无指纹，均按 stale 重装
            from pw_installer import read_components
            fp = read_components(chromium_dir.parent) or {}
            return {"state": "stale",
                    "path": str(exe_path), "size": exe_path.stat().st_size,
                    "installed_build": str(fp.get("chromium_build") or "(unknown)"),
                    "expected_build": CHROMIUM_BUILD}
        return {"state": "ready",
                "path": str(exe_path), "size": exe_path.stat().st_size}
    if zip_path.exists():
        # zip 已就位但可执行未出现：尝试补解压（幂等，成功即 ready）
        exe = _extract_zip(zip_path, chromium_dir)
        if exe is not None and exe.exists():
            return {"state": "ready", "path": str(exe),
                    "size": exe.stat().st_size}
        return {"state": "extracting", "path": str(zip_path)}
    if part_path.exists():
        return {"state": "downloading",
                "part_bytes": part_path.stat().st_size}
    manual = verify_manual_placement(chromium_dir / "manual")
    if manual:
        return {"state": "ready", "path": str(manual),
                "size": manual.stat().st_size, "source": "manual"}
    return {"state": "not_installed"}


def _components_stale_safe(chromium_dir: Path) -> bool | None:
    """指纹比对容错封装（pw_installer 缺失/异常 → None 按未判定处理）。"""
    try:
        from pw_installer import components_stale
        return components_stale(Path(chromium_dir).parent)
    except Exception:  # noqa: BLE001
        return None
