"""playwright 库运行时安装器（T67.1）。

方案（用户定案 2026-12-25）：
- 不打包进 .fpk（ARM 架构中立）；运行时按需安装到应用私有目录。
- **测速与安装分工**：测速单独实现（urllib 并发探测镜像索引页排名），
  测速完毕后用 **pip 官方工具**从指定冠军源安装（不自研解压/依赖解析）。
- **应用隔离**：`pip install --target <PKGVAR>/lib/site-packages`——不写系统
  dist-packages、无需 sudo、无 venv、零跨应用污染（与 iCloud vendor 模式同构）。
- 升级 = 改 PW_VERSION 一处；pip 自选平台 wheel 变体（x86_64/aarch64 白送）。

卸载配套（T67.4）：cmd/uninstall_callback 两种模式均清理 PKGVAR/lib 与
PKGVAR/chromium（运行时组件不属于用户数据，避免版本错配滞留）。
"""

from __future__ import annotations

import json
import logging
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path
from typing import Any

logger = logging.getLogger("albumsync.pw_installer")

# ---------------------------------------------------------------------------
# 版本与源（升级改这一处）
# ---------------------------------------------------------------------------

PW_VERSION = "1.58.0"

# ---------------------------------------------------------------------------
# T68.1：组件依赖清单（版本指纹）—— lib/components.json
# 升级一致性判定的唯一数据源：pw 段与 chromium 段安装完成各自回填字段
# （合并写不覆盖对方）。status 层读它比对代码常量 → stale 态 → 自动重装。
# ---------------------------------------------------------------------------

COMPONENTS_FILE = "components.json"


def components_path(pkgvar: Path) -> Path:
    return Path(pkgvar) / "lib" / COMPONENTS_FILE


def record_components(pkgvar: Path, *, pw_version: str = "",
                      chromium_build: str = "",
                      app_version: str = "") -> dict[str, Any]:
    """回填组件指纹字段（合并写：只更新传入的非空字段）。

    pw 段与 chromium 段安装完成各调一次；原子写 tmp+replace。
    Returns: 合并后的完整指纹。
    """
    import os

    data = read_components(pkgvar) or {}
    if app_version:
        data["app_version"] = app_version
    if pw_version:
        data["pw_version"] = pw_version
    if chromium_build:
        data["chromium_build"] = chromium_build
    data.setdefault("app_version", "")
    data.setdefault("pw_version", "")
    data.setdefault("chromium_build", "")
    data["recorded_at"] = time.time()
    path = components_path(pkgvar)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".json.tmp")
        tmp.write_text(
            json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
        os.replace(tmp, path)
    except OSError as exc:
        logger.warning("components fingerprint write failed: %s", exc)
    return data


def read_components(pkgvar: Path) -> dict[str, Any] | None:
    """容错读指纹；缺失/损坏返回 None（按 stale 处理）。"""
    try:
        data = json.loads(
            components_path(pkgvar).read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, json.JSONDecodeError, ValueError):
        return None


def components_stale(pkgvar: Path) -> bool | None:
    """指纹比对：True=版本不匹配（stale）/ False=匹配 / None=无指纹。

    历史安装（T67 早期无指纹）→ None，调用方按 stale 处理
    （重装一次后获得指纹进入正常态）。
    """
    data = read_components(pkgvar)
    if data is None:
        return None
    from chromium_dl import CHROMIUM_BUILD
    if str(data.get("pw_version") or "") != PW_VERSION:
        return True
    if str(data.get("chromium_build") or "") != CHROMIUM_BUILD:
        return True
    return False

# PyPI 镜像（索引页测速 → 冠军传给 pip -i；ARM 无关——pip 自选 wheel 变体）
PW_MIRRORS: list[dict[str, str]] = [
    {"id": "aliyun", "url": "https://mirrors.aliyun.com/pypi/simple"},
    {"id": "tuna", "url": "https://pypi.tuna.tsinghua.edu.cn/simple"},
    {"id": "ustc", "url": "https://pypi.mirrors.ustc.edu.cn/simple"},
    {"id": "pypi", "url": "https://pypi.org/simple"},
]

PROBE_TIMEOUT_SEC = 3.0        # 索引页测速超时
CHAMPION_TTL_SEC = 24 * 3600   # 冠军源记忆（对齐 chromium_dl）
MAX_SOURCE_RETRY = 3           # pip 失败切源轮数上限
_INSTALL_LOCK = threading.Lock()
_INSTALLING = {"flag": False, "err": ""}


class PwInstallError(Exception):
    """安装失败（全源不可用 / pip 非零退出）。"""


# ---------------------------------------------------------------------------
# 目标目录
# ---------------------------------------------------------------------------

def pw_lib_dir(pkgvar: Path) -> Path:
    """pip --target 安装目录（应用私有，PKGVAR 内）。"""
    return Path(pkgvar) / "lib" / "site-packages"


# ---------------------------------------------------------------------------
# 测速：并发拉镜像索引页排名（纯 urllib）
# ---------------------------------------------------------------------------

def probe_mirrors(
    urls: list[str] | None = None,
    *,
    timeout: float = PROBE_TIMEOUT_SEC,
) -> list[dict[str, Any]]:
    """并发 GET 各镜像 simple/playwright/ 索引页，按耗时升序排名。

    返回 [{url, elapsed_ms, ok}]；不可达/超时淘汰（ok=False 不进排名）。
    """
    targets = urls or [m["url"] for m in PW_MIRRORS]
    results: dict[str, dict[str, Any]] = {}

    def _probe(url: str) -> None:
        t0 = time.monotonic()
        try:
            req = urllib.request.Request(
                f"{url.rstrip('/')}/playwright/", method="GET")
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = resp.read(8192)  # 只消费页头样本（测速足够）
                elapsed = int((time.monotonic() - t0) * 1000)
                results[url] = {"url": url, "elapsed_ms": elapsed,
                                "ok": len(data) > 0}
        except Exception as exc:  # noqa: BLE001 - 网络/解析失败按不可达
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
        logger.info("pw mirror probe ok: %sms %s", r["elapsed_ms"], r["url"])
    return ranked


def _champion_path(pkgvar: Path) -> Path:
    return Path(pkgvar) / "lib" / "pw_champion.json"


def _load_champion(pkgvar: Path, urls: list[str]) -> list[str]:
    """冠军记忆命中 → 冠军优先 + 其余按原顺序；miss/损坏 → 空列表。"""
    try:
        data = json.loads(_champion_path(pkgvar).read_text(encoding="utf-8"))
        if time.time() - float(data.get("ts", 0)) < CHAMPION_TTL_SEC:
            champ = str(data.get("url") or "")
            if champ in urls:
                rest = [u for u in urls if u != champ]
                logger.info("pw champion mirror cached: %s", champ)
                return [champ] + rest
    except Exception:  # noqa: BLE001 - 记忆损坏按无记忆
        pass
    return []


def _save_champion(pkgvar: Path, url: str) -> None:
    try:
        path = _champion_path(pkgvar)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps({"url": url, "ts": time.time()}), encoding="utf-8")
    except OSError:
        pass


# ---------------------------------------------------------------------------
# 安装：subprocess 调 pip 官方工具（--target 应用隔离）
# ---------------------------------------------------------------------------

def _pip_base_cmd(target: Path) -> list[str]:
    """pip 命令前缀（解释器自适应：应用进程哪个 python 就用哪个的 pip）。"""
    return [sys.executable, "-m", "pip", "install",
            "--target", str(target), "--no-cache-dir"]


def _pip_install_from(mirror: str, target: Path) -> None:
    """单源 pip 安装。非零退出抛 PwInstallError（带 stderr 摘要）。"""
    cmd = _pip_base_cmd(target) + ["-i", mirror, f"playwright=={PW_VERSION}"]
    logger.info("pw install via pip: -i %s playwright==%s -> %s",
                mirror, PW_VERSION, target)
    proc = subprocess.run(  # noqa: S603 - 参数全部受控（无用户输入拼接）
        cmd, capture_output=True, text=True, timeout=600)
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip()[-400:]
        raise PwInstallError(f"pip 安装失败 (exit={proc.returncode}): {err}")


def install_playwright(pkgvar: Path) -> dict[str, Any]:
    """测速选源 → pip 官方安装 → 冠军记忆。幂等（已装跳过）。

    Returns: {ok, mirror}。Raises: PwInstallError — 全源失败。
    """
    pkgvar = Path(pkgvar)
    target = pw_lib_dir(pkgvar)
    if pw_status(pkgvar).get("state") == "installed":
        return {"ok": True, "mirror": "(cached)"}

    urls = [m["url"] for m in PW_MIRRORS]
    ordered = _load_champion(pkgvar, urls)
    if not ordered:
        ranked = probe_mirrors(urls)
        if not ranked:
            raise PwInstallError("所有 PyPI 镜像不可达（索引页探测全失败）")
        ordered = [r["url"] for r in ranked]

    last_exc: PwInstallError | None = None
    tried = 0
    for mirror in ordered:
        if tried >= MAX_SOURCE_RETRY:
            break
        tried += 1
        try:
            target.mkdir(parents=True, exist_ok=True)
            _pip_install_from(mirror, target)
            _save_champion(pkgvar, mirror)
            # T68.1：回填 pw 段指纹（合并写，不动 chromium 字段）
            try:
                from app_runtime import APP_VERSION
                record_components(pkgvar, pw_version=PW_VERSION,
                                  app_version=APP_VERSION)
            except Exception:  # noqa: BLE001 - 指纹失败不阻断安装
                record_components(pkgvar, pw_version=PW_VERSION)
            last_exc = None
            break
        except PwInstallError as exc:
            last_exc = exc
            logger.warning("pw mirror failed (%s), switching: %s",
                           mirror, str(exc)[:120])
            continue
    if last_exc is not None:
        raise PwInstallError(
            f"playwright 安装失败：已尝试 {tried} 个镜像源（{last_exc}）")

    logger.info("pw install ready: playwright==%s @ %s", PW_VERSION, target)
    return {"ok": True, "mirror": ordered[0] if ordered else ""}


def ensure_installed(pkgvar: Path) -> dict[str, Any]:
    """线程安全入口：installing 中重入返回状态不并发执行。"""
    with _INSTALL_LOCK:
        _INSTALLING["flag"] = True
        _INSTALLING["err"] = ""
        try:
            return install_playwright(pkgvar)
        except PwInstallError as exc:
            _INSTALLING["err"] = str(exc)
            raise
        finally:
            _INSTALLING["flag"] = False


# ---------------------------------------------------------------------------
# 状态探测（browser/status API 用）
# ---------------------------------------------------------------------------

def pw_status(pkgvar: Path) -> dict[str, Any]:
    """状态四态：installed / installing / stale / not_installed。

    installed 判定：target 目录下存在 playwright/__init__.py **且指纹匹配**
    （T68.2 升级一致性）；指纹缺失（T67 历史安装）或版本不匹配 → stale
    （携带 installed/expected 双版本供 UI 展示），调用方触发重装。
    import 探测由 browser_manager 的 sys.path 注入路径负责，本层纯磁盘判定。
    """
    if _INSTALLING["flag"]:
        return {"state": "installing", "version": PW_VERSION,
                "err": _INSTALLING["err"]}
    init = pw_lib_dir(pkgvar) / "playwright" / "__init__.py"
    if init.exists():
        stale = components_stale(pkgvar)
        if stale is None:
            # 历史安装无指纹 → 按 stale 处理（重装一次后获得指纹）
            return {"state": "stale", "version": PW_VERSION,
                    "installed_version": "(unknown)",
                    "expected_version": PW_VERSION,
                    "path": str(pw_lib_dir(pkgvar))}
        if stale:
            fp = read_components(pkgvar) or {}
            return {"state": "stale",
                    "installed_version": str(fp.get("pw_version") or "?"),
                    "expected_version": PW_VERSION,
                    "path": str(pw_lib_dir(pkgvar))}
        return {"state": "installed", "version": PW_VERSION,
                "path": str(pw_lib_dir(pkgvar))}
    return {"state": "not_installed", "version": PW_VERSION}
