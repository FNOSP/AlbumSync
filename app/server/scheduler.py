#!/usr/bin/env python3
"""SchedulerManager：全局调度管理器（多账号版服务核心）。

职责（docs/multi-account-multi-platform-architecture.md §6.2）：
1. 账号注册表：dict[account_id, AccountRuntime]，启动时按 config 全量构建
2. 串行执行队列：全局 sync_gate（Lock）+ 引擎包装（_SerialSyncGate），
   手动触发 / 定时到点 / 启动即同步全部跨账号排队逐个执行
3. 调度：每账号 cron/watch 由各自 daemon 的 scheduler_loop 负责（不变），
   跨账号串行由闸门实现；改哪只账号重启哪只（按账号热重载）
4. 聚合健康：汇总各账号 health.json + daemon 状态 → /api/status、/health
5. 全局设置：时区/日志级别/可选目录登记；保存后广播重建全部运行时
"""
from __future__ import annotations

import base64
import binascii
import logging
import os
import random
import re
import shutil
import threading
import time
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any

from app_runtime import (
    APP_NAME,
    APP_VERSION,
    AccountRuntime,
    AppConfig,
    DEFAULT_ACCOUNT,
    DEFAULT_SETTINGS,
    _PASSWORD_CLEAR,
    _PASSWORD_MASK,
    derive_photos_dir,
    generate_account_id,
    is_dev_mode,
    migrate_config_v1_to_v2,
    resolve_storage_dir,
    validate_account,
    validate_settings,
)
import backup as backup_pkg
import fnos_openapi
from fnos_openapi import query_authorized_dirs
from identity import Requestor, current_requestor

logger = logging.getLogger("albumsync.scheduler")


def status_ok(res: dict) -> bool:
    """T64.5 辅助：登录结果状态是否成功/进入挑战（非错误即视为推进）。"""
    status = str((res or {}).get("status") or "")
    return status in ("ok", "2fa_required", "captcha_required")


# ---------------------------------------------------------------------------
# T66.5 LoginQueue：全应用统一登录编排（平台无关）
# ---------------------------------------------------------------------------

LOGIN_BATCH_INTERVAL_MIN = 30.0   # 批间隔下限（秒）
LOGIN_BATCH_INTERVAL_MAX = 90.0   # 批间隔上限（分批拟人）
LOGIN_FAILURE_BACKOFF_SEC = 1800  # 登录失败退避 30 分钟


class _LoginTask:
    """登录任务（handler 平台自治；queue 只管顺序）。"""

    __slots__ = ("account_id", "priority", "handler", "enqueued_at",
                 "label", "resumed")

    def __init__(self, account_id: str, priority: int, handler, label: str):
        self.account_id = account_id
        self.priority = priority          # 0=手动（用户在等） 10=自动重登
        self.handler = handler            # Callable[[], dict] 登录逻辑
        self.enqueued_at = time.time()
        self.label = label
        self.resumed = False              # yield 重入（用户已等，跳批间隔）


class LoginQueue:
    """全局串行登录队列：手动优先、批间隔拟人、失败退避。

    平台无关：任务自带 handler（web_login/自动重登各自包装）；
    yield 语义由 handler 返回 {status:"awaiting_input"} 实现——
    该任务视为「暂挂」，重新入队尾等待用户事件（输码/扫码完成后再触发）。
    """

    def __init__(self) -> None:
        self._tasks: list[_LoginTask] = []
        self._lock = threading.Lock()
        self._running = False
        self._last_finish_at = 0.0
        self._backoff_until: dict[str, float] = {}  # account_id → 退避截止

    def submit(self, account_id: str, handler, *, manual: bool = True,
               label: str = "") -> dict:
        """入队并（若空闲）触发消费。返回 {queued, backoff_remaining_sec}。"""
        now = time.time()
        with self._lock:
            until = self._backoff_until.get(account_id, 0.0)
            if until > now:
                return {"queued": False,
                        "backoff_remaining_sec": int(until - now)}
            priority = 0 if manual else 10
            self._tasks.append(_LoginTask(account_id, priority, handler,
                                          label or f"login-{account_id}"))
            self._tasks.sort(key=lambda t: (t.priority, t.enqueued_at))
        self._kick()
        return {"queued": True}

    def _kick(self) -> None:
        """空闲则起 worker 线程消费（已跑则由循环自续）。"""
        with self._lock:
            if self._running:
                return
            self._running = True
        threading.Thread(target=self._worker, daemon=True,
                         name="login-queue").start()

    def _worker(self) -> None:
        while True:
            with self._lock:
                if not self._tasks:
                    self._running = False
                    # 双检：退出瞬间可能有新任务入队（submit 的 kick 因
                    # _running=True 被跳过）→ 重新置位并继续消费
                    if self._tasks:
                        self._running = True
                    else:
                        return
                task = self._tasks.pop(0)
            # 批间隔（拟人）：批量/自动重登场景节流。手动任务（用户在屏幕前
            # 等待）与 yield 重入任务跳过——首响应优先。
            if self._last_finish_at > 0 and not task.resumed \
                    and task.priority != 0:
                gap = random.uniform(LOGIN_BATCH_INTERVAL_MIN,
                                     LOGIN_BATCH_INTERVAL_MAX)
                time.sleep(min(gap, 90.0))
            try:
                result = task.handler() or {}
            except Exception as exc:  # noqa: BLE001 - handler 异常按失败退避
                logger.warning("login queue task failed (%s): %s",
                               task.label, exc)
                result = {"status": "error"}
            self._last_finish_at = time.time()
            status = str(result.get("status") or "")
            if status == "awaiting_input":
                # yield：等用户输码/扫码 → 重入队尾（低优先级，让后续账号先走）
                with self._lock:
                    task.priority = 10
                    task.enqueued_at = time.time()
                    task.resumed = True
                    self._tasks.append(task)
                continue
            if status in ("error", "auth_expired"):
                self._backoff_until[task.account_id] = (
                    time.time() + LOGIN_FAILURE_BACKOFF_SEC)
                logger.info("login queue: backoff armed for %s (30min)",
                            task.account_id)

    def status(self) -> dict:
        with self._lock:
            return {
                "pending": len(self._tasks),
                "running": self._running,
                "backoff": {
                    k: int(v - time.time())
                    for k, v in self._backoff_until.items() if v > time.time()
                },
            }


# 模块级单例（server 生命周期内唯一）
_login_queue = LoginQueue()


def get_login_queue() -> LoginQueue:
    return _login_queue


_finger_cache_instance = None


def _get_fingerprint_cache(pkgvar: Path):
    """T66.5：设备指纹缓存单例（PKGVAR 目录；懒加载）。"""
    global _finger_cache_instance
    if _finger_cache_instance is None:
        from fingerprint_cache import DeviceFingerprintCache
        _finger_cache_instance = DeviceFingerprintCache(
            Path(pkgvar) / "chromium")
    return _finger_cache_instance


class SchedulerManager:
    """多账号运行时管理器：server.py 的唯一 runtime 入口。"""

    def __init__(self, pkgvar: Path) -> None:
        self.pkgvar = Path(pkgvar).resolve()
        (self.pkgvar / "logs").mkdir(parents=True, exist_ok=True)
        (self.pkgvar / "photos").mkdir(parents=True, exist_ok=True)

        # v1→v2 一次性迁移（幂等；失败 fail-fast，服务拒绝启动）
        migrate_config_v1_to_v2(self.pkgvar)

        self.app_config = AppConfig(self.pkgvar / "config.json", self.pkgvar)
        # v2 明文密码 → v3 密文信封（幂等；失败不阻塞启动，仅告警）
        try:
            self.app_config.migrate_encrypt_passwords()
        except Exception:
            logger.exception("明文密码加密迁移失败（配置保持原样）")
        # T52.2：授权目录判定缓存（前端轮询频繁，避免每次都调官方 API）
        self._auth_roots_cache: tuple[float, list[str], bool] | None = None  # (ts, roots, query_ok)
        self._AUTH_ROOTS_TTL = 30.0
        self.started_at = time.time()
        self.sync_gate = threading.Lock()  # 全局串行闸门（跨账号同步排队）
        self._lock = threading.RLock()
        self._runtimes: dict[str, AccountRuntime] = {}

        cfg = self.app_config.load()
        self._setup_service_logging(str(cfg["settings"].get("log_level") or "INFO"))
        for account in cfg["accounts"]:
            self._runtimes[account["id"]] = AccountRuntime(
                self.pkgvar, account, cfg["settings"], sync_gate=self.sync_gate
            )
        logger.info(
            "SchedulerManager initialized: pkgvar=%s version=%s accounts=%d",
            self.pkgvar, APP_VERSION, len(self._runtimes),
        )

    # ---------- 服务级日志 ----------

    def _setup_service_logging(self, level_name: str) -> None:
        """root logger：stream + logs/service.log（幂等替换全部 handler）。

        注意：会移除 root 上的全部 handler，AccountRuntime 的账号 handler
        在其之后挂载（init 顺序保证；save_settings 重建时先 setup 再重建运行时）。
        """
        service_log = self.pkgvar / "logs" / "service.log"
        root = logging.getLogger()
        root.setLevel(getattr(logging, level_name.upper(), logging.INFO))
        fmt = logging.Formatter(
            "%(asctime)s [%(levelname)s] %(name)s: %(message)s", datefmt="%Y-%m-%d %H:%M:%S"
        )
        file_handler = RotatingFileHandler(
            service_log, maxBytes=2 * 1024 * 1024, backupCount=3, encoding="utf-8"
        )
        file_handler.setFormatter(fmt)
        stream_handler = logging.StreamHandler()
        stream_handler.setFormatter(fmt)
        for old in list(root.handlers):
            root.removeHandler(old)
            try:
                old.close()
            except Exception:
                pass
        root.addHandler(file_handler)
        root.addHandler(stream_handler)

    # ---------- 内部工具 ----------

    def _load_cfg(self) -> dict[str, Any]:
        return self.app_config.load()

    def _find_account(self, cfg: dict[str, Any], account_id: str) -> dict[str, Any] | None:
        for account in cfg["accounts"]:
            if account.get("id") == account_id:
                return account
        return None

    def _persist(self, cfg: dict[str, Any]) -> None:
        self.app_config.save(cfg["settings"], cfg["accounts"])

    def _build_runtime(self, account: dict[str, Any], settings: dict[str, Any]) -> AccountRuntime:
        return AccountRuntime(self.pkgvar, account, settings, sync_gate=self.sync_gate)

    def _hot_reload_account(self, account_id: str) -> None:
        """按账号热重载：仅重建该账号的 AccountRuntime（改哪只重启哪）。"""
        cfg = self._load_cfg()
        account = self._find_account(cfg, account_id)
        if account is None:
            return
        old = self._runtimes.get(account_id)
        if old is not None:
            old.stop()
        self._runtimes[account_id] = self._build_runtime(account, cfg["settings"])
        logger.info("account %s hot-reloaded (enabled=%s)", account_id, account.get("enabled"))

    def _reload_all(self) -> None:
        """全局设置变更：广播重建全部运行时（先建新后停旧，缩短不可用窗口）。"""
        cfg = self._load_cfg()
        self._setup_service_logging(str(cfg["settings"].get("log_level") or "INFO"))
        old_runtimes = self._runtimes
        self._runtimes = {}
        for account in cfg["accounts"]:
            self._runtimes[account["id"]] = self._build_runtime(account, cfg["settings"])
        for rt in old_runtimes.values():
            rt.stop()
        logger.info("all runtimes reloaded (settings changed)")

    def _require_runtime(self, account_id: str) -> AccountRuntime:
        """取运行时并校验可见性；不存在与不可见一律 KeyError（API 层 404）。"""
        cfg = self._load_cfg()
        self._require_visible_account(cfg, account_id)
        rt = self._runtimes.get(account_id)
        if rt is None:
            raise KeyError(f"账号不存在: {account_id}")
        return rt

    # ---------- 多用户可见性（T30 路线 A：网关身份头直信） ----------

    @staticmethod
    def _is_visible(account: dict[str, Any], requestor: Requestor) -> bool:
        """单账号可见性：admin/系统/直连全可见；普通用户仅 owner=自己。"""
        if requestor.sees_all:
            return True
        return str(account.get("owner") or "") == requestor.user_id

    def _visible_accounts(self, cfg: dict[str, Any]) -> list[dict[str, Any]]:
        """按当前请求身份过滤 cfg 中的可见账号（不修改 cfg）。"""
        requestor = current_requestor()
        if requestor.sees_all:
            return cfg["accounts"]
        return [a for a in cfg["accounts"] if self._is_visible(a, requestor)]

    def _require_visible_account(self, cfg: dict[str, Any],
                                 account_id: str) -> dict[str, Any]:
        """取账号并校验可见性；不可见与不存在一律 KeyError（404，不泄露存在性）。"""
        account = self._find_account(cfg, account_id)
        if account is None or not self._is_visible(account, current_requestor()):
            raise KeyError(f"账号不存在: {account_id}")
        return account

    # ---------- 账号 CRUD ----------

    def _cached_auth_roots(self) -> tuple[list[str], bool]:
        """T52.2：带 30s TTL 缓存的授权根清单，返回 (roots, query_ok)。

        query_ok=False 表示官方 API 调用失败——此时判定应走"未知态"，不能误报失效。
        """
        now = time.time()
        if self._auth_roots_cache and now - self._auth_roots_cache[0] < self._AUTH_ROOTS_TTL:
            return self._auth_roots_cache[1], self._auth_roots_cache[2]
        try:
            roots, ok = fnos_openapi._query_authorized_with_status()
        except Exception as exc:
            logger.warning("query authorized roots failed: %s", exc)
            roots, ok = [], False
        self._auth_roots_cache = (now, roots, ok)
        return roots, ok

    def invalidate_auth_roots_cache(self) -> None:
        """授权变更时主动失效缓存（T52.2b 恢复检测用）。"""
        self._auth_roots_cache = None

    def _reconcile_auth_pause(self, cfg: dict[str, Any]) -> bool:
        """T52.2a/b/c：按授权有效性自动暂停/恢复账号同步（保留登录态）。

        - 授权失效（state=invalid）→ 停用账号（set_account_enabled 只停 daemon、不删 auth），
          并写 auth_paused_by_dir=True 标记，与用户手动停用区分。
        - 授权恢复且带该标记 → 自动恢复启用并清标记。
        - 用户手动停用的账号（无标记）绝不自动恢复。
        - API 失败（unknown）→ 什么都不做，避免误判。
        返回是否有配置变更（供调用方决定是否记录）。
        """
        auth_roots, auth_query_ok = self._cached_auth_roots()
        if not auth_query_ok:
            return False  # 未知态：不动任何账号，避免误停/误启
        changed = False
        for account in list(cfg["accounts"]):
            aid = account["id"]
            pd = str(account.get("photos_dir") or "").strip()
            verdict = fnos_openapi.check_dir_against_roots(
                pd, auth_roots, default_pkgvar=str(self.pkgvar))
            state = verdict["state"]
            paused_flag = bool(account.get("auth_paused_by_dir"))

            action = None
            if state == "invalid" and not paused_flag:
                # T52.2a：授权失效 → 自动暂停（即使当前已 enabled=False 也只补标记）
                account["auth_paused_by_dir"] = True
                if account.get("enabled", True):
                    account["enabled"] = False
                    action = "auto-paused: authorized dir revoked (login state kept)"
                else:
                    action = "marked auth-paused (already disabled)"
                changed = True
            elif state != "invalid" and paused_flag:
                # T52.2b：授权恢复 → 仅自动恢复"因授权失效被暂停"的账号
                account["auth_paused_by_dir"] = False
                account["enabled"] = True
                action = "auto-resumed: authorized dir restored"
                changed = True
            if action:
                # 关键：先落盘再热重载——_hot_reload_account 内部会重新 _load_cfg()，
                # 不 persist 的话它会读到旧 enabled，暂停/恢复不生效。
                self._persist(cfg)
                self._hot_reload_account(aid)
                logger.info("account %s %s", aid, action)
        return changed

    def list_accounts(self) -> list[dict[str, Any]]:
        """账号列表（脱敏摘要，附运行状态；按请求者身份过滤，T30.4）。"""
        with self._lock:
            # T52.2a/b/c：先按授权有效性自动暂停/恢复（幂等，仅变化时才写）
            self._reconcile_auth_pause(self._load_cfg())
            cfg = self._load_cfg()  # 重读（enabled/marker 可能被改）
            visible_ids = {a["id"] for a in self._visible_accounts(cfg)}
            # T52.2：批量拉一次授权根清单（TTL 缓存），对每个账号纯判定，避免 N 次 API
            auth_roots, auth_query_ok = self._cached_auth_roots()
            dup_counts = self._duplicate_counts(cfg)  # T70.1 角标
            items = []
            for account in cfg["accounts"]:
                if account["id"] not in visible_ids:
                    continue
                rt = self._runtimes.get(account["id"])
                if rt is not None:
                    item = rt.summary()
                else:
                    item = {
                        "id": account["id"], "name": account.get("name") or account["id"],
                        "platform": account.get("platform"), "enabled": account.get("enabled", True),
                        "username": account.get("username") or "",
                        "daemon_running": False, "ok": None, "auth_valid": None,
                        "last_sync_at": None, "last_error": "",
                    }
                # T52.2：附加 photos_dir_valid 三态（true/false/None 未知）
                pd = str(account.get("photos_dir") or "").strip()
                if not auth_query_ok:
                    item["photos_dir_valid"] = None  # API 失败 → 未知，前端不误报
                else:
                    verdict = fnos_openapi.check_dir_against_roots(
                        pd, auth_roots, default_pkgvar=str(self.pkgvar))
                    item["photos_dir_valid"] = verdict["authorized"]
                if account["id"] in dup_counts:
                    item["duplicate_count"] = dup_counts[account["id"]]
                items.append(item)
            return items

    @staticmethod
    def _mask_account(account: dict[str, Any]) -> dict[str, Any]:
        data = dict(account)
        if data.get("password"):
            data["password"] = _PASSWORD_MASK
        return data

    def get_account(self, account_id: str) -> dict[str, Any]:
        """账号详情（脱敏，photos_dir 为回退后的有效值；非 owner 一律 404，T30.4）。"""
        with self._lock:
            account = self._require_visible_account(self._load_cfg(), account_id)
            return self._mask_account(account)

    def create_account(self, payload: dict[str, Any]) -> dict[str, Any]:
        """创建账号：生成 id → 校验 → 持久化 → 构建运行时。"""
        with self._lock:
            cfg = self._load_cfg()
            account = dict(DEFAULT_ACCOUNT)
            for key in DEFAULT_ACCOUNT:
                if key in payload:
                    account[key] = payload[key]
            account["id"] = generate_account_id(
                payload.get("platform") or "huawei",
                {a["id"] for a in cfg["accounts"]},
            )
            if not str(account.get("name") or "").strip():
                account["name"] = f"账号 {account['id'][-6:]}"
            # 新账号强制停用：认证（含 2FA）完成前不启动 daemon/自动登录，
            # 用户显式启用后才运行（0.2.1 缺陷修复①②）
            account["enabled"] = False
            # T30.4 归属规则：admin/系统/直连可指定 owner（缺省=无主，admin 可见）；
            # 普通网关用户强制归属本人，payload 中的 owner 一律忽略
            if not current_requestor().sees_all:
                account["owner"] = current_requestor().user_id
            # photos_dir 子目录派生：显式给目录时落盘为 <目录>/<安全化账号名>，
            # 避免多账号共享同一目录互相覆盖（0.2.1 缺陷④）；留空走默认根 photos/<id>
            photos_dir = str(payload.get("photos_dir") or "").strip()
            if photos_dir:
                derived, err = derive_photos_dir(
                    photos_dir, account["name"], account["id"], cfg["accounts"])
                if err:
                    return {"status": "error", "message": err}
                account["photos_dir"] = derived
            else:
                account["photos_dir"] = ""
            error = validate_account(account, tz=cfg["settings"].get("timezone"))
            if error:
                return {"status": "error", "message": error}
            cfg["accounts"].append(account)
            try:
                self._persist(cfg)
            except Exception as exc:
                return {"status": "error", "message": f"写入配置失败: {exc}"}
            self._runtimes[account["id"]] = self._build_runtime(account, cfg["settings"])
            logger.info("account created: %s (platform=%s, enabled=false)", account["id"], account["platform"])
            return {
                "status": "ok",
                "message": "账号已创建（默认停用，请完成认证后启用）",
                "account": self._mask_account(account),
            }

    def update_account(self, account_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        """更新账号配置（密码掩码语义）→ 校验 → 持久化 → 按账号热重载。

        T30.4：非 owner 一律 404；普通用户不可变更归属（owner 强制保留原值）。
        """
        with self._lock:
            cfg = self._load_cfg()
            account = self._require_visible_account(cfg, account_id)
            data = dict(account)
            for key in DEFAULT_ACCOUNT:
                if key not in payload:
                    continue
                if key == "password":
                    value = payload["password"]
                    if value == _PASSWORD_CLEAR:
                        data["password"] = ""
                    elif value in (_PASSWORD_MASK, "", None):
                        pass  # 保留已存密码
                    else:
                        data["password"] = str(value)
                    continue
                data[key] = payload[key]
            data["id"] = account_id  # id 不可变
            if "platform" in payload and payload["platform"] != account.get("platform"):
                return {"status": "error", "message": "账号平台不支持修改"}
            # 普通用户不可变更归属（防止把账号挂到他人名下或窃取他人账号）
            if not current_requestor().sees_all:
                data["owner"] = str(account.get("owner") or "")
            # 向导创建流程专用：photos_dir 派生 <目录>/<安全化账号名> 子目录。
            # 普通设置页保存不携带该标记，存量路径原样保留（0.2.1 缺陷④）
            if payload.get("derive_subdir"):
                pd = str(data.get("photos_dir") or "").strip()
                if pd:
                    others = [a for a in cfg["accounts"] if a["id"] != account_id]
                    derived, err = derive_photos_dir(
                        pd, str(data.get("name") or ""), account_id, others)
                    if err:
                        return {"status": "error", "message": err}
                    data["photos_dir"] = derived
            error = validate_account(data, tz=cfg["settings"].get("timezone"))
            if error:
                return {"status": "error", "message": error}
            cfg["accounts"] = [data if a["id"] == account_id else a for a in cfg["accounts"]]
            try:
                self._persist(cfg)
            except Exception as exc:
                return {"status": "error", "message": f"写入配置失败: {exc}"}
            self._hot_reload_account(account_id)
            logger.info("account %s config saved", account_id)
            return {
                "status": "ok",
                "message": "配置已保存并热生效",
                "account": self._mask_account(data),
            }

    # ---------- T70.1 重复账号判定与互斥 ----------

    @staticmethod
    def _dup_key(account: dict[str, Any]) -> str | None:
        """重复判定键：platform + username（trim 后精确）。

        username 为空（纯 cURL 形态）不参与判重 → None。
        """
        username = str(account.get("username") or "").strip()
        if not username:
            return None
        return f"{str(account.get('platform') or '')}|{username}"

    def duplicate_group(self, account_id: str) -> list[dict[str, Any]]:
        """同键重复账号组（含自身；不可见账号已过滤）。

        返回逐项：id/name/enabled/photos_dir/last_sync_at（关联卡渲染用）。
        """
        with self._lock:
            cfg = self._load_cfg()
            account = self._require_visible_account(cfg, account_id)
            key = self._dup_key(account)
            if key is None:
                return [self._dup_item(account, cfg)]
            items = []
            for a in self._visible_accounts(cfg):
                if self._dup_key(a) == key:
                    items.append(self._dup_item(a, cfg))
            return items

    def _dup_item(self, account: dict[str, Any],
                  cfg: dict[str, Any]) -> dict[str, Any]:
        rt = self._runtimes.get(account["id"])
        last_sync = None
        if rt is not None:
            try:
                last_sync = (rt.summary() or {}).get("last_sync_at")
            except Exception:  # noqa: BLE001
                last_sync = None
        return {
            "id": account["id"],
            "name": account.get("name") or account["id"],
            "platform": account.get("platform"),
            "enabled": bool(account.get("enabled")),
            "username": account.get("username") or "",
            "photos_dir": account.get("photos_dir") or "",
            "last_sync_at": last_sync,
        }

    def _duplicate_counts(self, cfg: dict[str, Any]) -> dict[str, int]:
        """T70.1：账号 id → 同键总数（列表角标用；含自身，故 count=1 不显示）。"""
        counts: dict[str, int] = {}
        for a in self._visible_accounts(cfg):
            key = self._dup_key(a)
            if key is None:
                continue
            counts[key] = counts.get(key, 0) + 1
        return {
            a["id"]: counts[self._dup_key(a)]
            for a in self._visible_accounts(cfg)
            if self._dup_key(a) is not None and counts.get(self._dup_key(a), 0) > 1
        }

    def set_account_enabled(self, account_id: str, enabled: bool) -> dict[str, Any]:
        with self._lock:
            cfg = self._load_cfg()
            account = self._require_visible_account(cfg, account_id)  # 非 owner 404（T30.4）
            auto_disabled: list[str] = []
            if enabled:
                # T70.1 启用互斥：同键已启用兄弟先停用（含停 daemon）
                key = self._dup_key(account)
                if key is not None:
                    for a in cfg["accounts"]:
                        if (a["id"] != account_id and a.get("enabled")
                                and self._dup_key(a) == key
                                and self._is_visible(a, current_requestor())):
                            a["enabled"] = False
                            a.pop("auth_paused_by_dir", None)
                            auto_disabled.append(a["id"])
            account["enabled"] = bool(enabled)
            account.pop("auth_paused_by_dir", None)
            try:
                self._persist(cfg)
            except Exception as exc:
                return {"status": "error", "message": f"写入配置失败: {exc}"}
            self._hot_reload_account(account_id)
            for aid in auto_disabled:
                self._hot_reload_account(aid)
            message = "账号已启用" if enabled else "账号已停用"
            if auto_disabled:
                names = []
                for a in cfg["accounts"]:
                    if a["id"] in auto_disabled:
                        names.append(a.get("name") or a["id"])
                message = f"账号已启用；已自动停用 {len(auto_disabled)} 个重复账号（{'、'.join(names)}）"
            return {
                "status": "ok",
                "message": message,
                "auto_disabled": auto_disabled,
                "account": self._mask_account(account),
            }

    def delete_account(self, account_id: str) -> dict[str, Any]:
        """删除账号：停 daemon → 移除注册表 → 删配置 → 删账号目录（photos_dir 用户数据不动）。

        T70.1 护栏：启用中账号禁止删除（返回 busy → HTTP 409「请先停用」）。
        """
        with self._lock:
            cfg = self._load_cfg()
            account = self._require_visible_account(cfg, account_id)  # 非 owner 404（T30.4）
            if account.get("enabled"):
                return {
                    "status": "busy",
                    "message": "该账号正在启用中，请先停用后再删除",
                }
            rt = self._runtimes.pop(account_id, None)
            if rt is not None:
                rt.stop()
            cfg["accounts"] = [a for a in cfg["accounts"] if a["id"] != account_id]
            try:
                self._persist(cfg)
            except Exception as exc:
                # 配置写失败则恢复运行时，避免注册表与配置不一致
                self._runtimes[account_id] = self._build_runtime(account, cfg["settings"])
                return {"status": "error", "message": f"写入配置失败: {exc}"}
            import shutil as _shutil
            _shutil.rmtree(self.pkgvar / "accounts" / account_id, ignore_errors=True)
            logger.info("account deleted: %s", account_id)
            return {"status": "ok", "message": "账号已删除"}

    # ---------- 账号级操作（转发 AccountRuntime） ----------

    def account_status(self, account_id: str) -> dict[str, Any]:
        return self._require_runtime(account_id).status_snapshot()

    def account_auth_status(self, account_id: str) -> dict[str, Any]:
        return self._require_runtime(account_id).auth_status()

    def trigger_sync(self, account_id: str) -> dict[str, Any]:
        return self._require_runtime(account_id).trigger_sync()

    def start_dry_run(self, account_id: str) -> dict[str, Any]:
        return self._require_runtime(account_id).start_dry_run()

    def dry_run_status(self, account_id: str) -> dict[str, Any]:
        return self._require_runtime(account_id).dry_run_status()

    def tail_logs(self, account_id: str, lines: int = 200) -> list[str]:
        return self._require_runtime(account_id).tail_logs(lines)

    def web_login(self, account_id: str, *, via_queue: bool = False) -> dict[str, Any]:
        """账密登录入口。

        T66.5：via_queue=True 走统一登录队列（手动优先/批间隔/退避）；
        False = 直连（兼容既有 UI 立等结果的两段式交互——挑战/验证码
        面板是同步 UI 流，队列化用于批量/自动重登场景）。
        """
        rt = self._require_runtime(account_id)
        self._inject_fingerprint_getter(rt)
        if not via_queue:
            return rt.web_login()
        queue = get_login_queue()
        res = queue.submit(
            account_id, lambda: rt.web_login(), manual=True,
            label=f"web-login-{account_id}")
        if not res.get("queued"):
            wait = int(res.get("backoff_remaining_sec") or 0)
            return {"status": "error",
                    "message": f"登录失败退避中（约 {max(wait // 60, 1)} 分钟后可重试）"}
        return {"status": "queued"}

    def _inject_fingerprint_getter(self, rt: AccountRuntime) -> None:
        """T66.5/T66.3：荣耀 strategy 注入设备指纹 getter（幂等）。

        getter 组合：缓存命中直返 → miss 时（登录流程内）按需采集。
        注入失败静默（指纹缺失走极验 fallback，不影响既有路径）。
        T73.5：白名单放开 huawei（T66.6 引擎侧 patch 0012 已就位，但
        华为 strategy 此前从未接线——remoteLogin/cloudAuthLogin 恒带空
        hwmeta，风控降信任触发 2FA 风暴；本注入补完欠账）。getter 类
        通用化改名 _PlatformFingerprintGetter（逻辑零变化）。
        """
        strategy = getattr(rt, "strategy", None)
        if strategy is None or getattr(strategy, "_fingerprint_getter", None):
            return
        if str(getattr(rt, "platform", "") or "") not in ("honor", "huawei"):
            return

        class _PlatformFingerprintGetter:
            """缓存读 + invalidate/collect 委托（fingerprint_cache 单例）。"""

            def __init__(self, cache, idle_timeout: float, pkgvar: Path):
                self._cache = cache
                self._idle_timeout = idle_timeout
                self._pkgvar = Path(pkgvar)

            def __call__(self, platform: str) -> str:
                return self._cache.get_hwmeta(platform) or ""

            def invalidate(self, platform: str) -> None:
                self._cache.invalidate(platform)

            def collect(self, platform: str) -> str:
                from browser_manager import get_manager, resolve_executable
                exe = resolve_executable(self._chromium_dir())
                return self._cache.collect(
                    platform, get_manager(
                        self._idle_timeout, executable_path=exe,
                        pw_lib_site=self._pw_lib_site()))

            def _chromium_dir(self) -> Path:
                return self._pkgvar / "chromium"

            def _pw_lib_site(self) -> Path:
                from pw_installer import pw_lib_dir
                return pw_lib_dir(self._pkgvar)

        try:
            cache = _get_fingerprint_cache(self.pkgvar)
            cfg = self.app_config.load()
            timeout = float((cfg.get("settings") or {}).get(
                "headless_idle_timeout_sec") or 300)
            strategy._fingerprint_getter = _PlatformFingerprintGetter(
                cache, timeout, self.pkgvar)
        except Exception as exc:  # noqa: BLE001 - 注入失败走 fallback
            logger.info("fingerprint getter inject skipped: %s", exc)

    def login_queue_status(self) -> dict:
        """T66.7 状态 API 数据源。"""
        return get_login_queue().status()

    # ------------------------------------------------------------------
    # T66.7：浏览器登录组件状态 / 下载触发
    # ------------------------------------------------------------------

    def _chromium_dir(self) -> Path:
        return self.pkgvar / "chromium"

    def browser_component_status(self) -> dict:
        """聚合：Python 库安装态 + Chromium 下载态 + 指纹缓存 + 登录队列。"""
        from chromium_dl import chromium_status
        from browser_manager import get_manager
        from pw_installer import pw_status
        status: dict[str, Any] = {
            "python_lib": pw_status(self.pkgvar),
            "chromium": chromium_status(self._chromium_dir()),
        }
        try:
            cache = _get_fingerprint_cache(self.pkgvar)
            status["fingerprint"] = cache.status()
        except Exception as exc:  # noqa: BLE001
            status["fingerprint"] = {"error": str(exc)[:80]}
        try:
            cfg = self.app_config.load()
            idle = float((cfg.get("settings") or {}).get(
                "headless_idle_timeout_sec") or 300)
            from browser_manager import resolve_executable
            from pw_installer import pw_lib_dir
            status["browser"] = get_manager(
                idle, executable_path=resolve_executable(self._chromium_dir()),
                pw_lib_site=pw_lib_dir(self.pkgvar),
            ).status()
        except Exception as exc:  # noqa: BLE001
            status["browser"] = {"error": str(exc)[:80]}
        status["queue"] = get_login_queue().status()
        return status

    def browser_install(self) -> dict:
        """触发组件安装/重装（幂等）：pip 库 → Chromium 两段串行（T67.3/T68.3）。

        后台线程执行（pip ~50MB + Chromium ~110MB），进度经 browser/status
        轮询（python_lib 态 + chromium .part 大小）。
        T68.3 stale 语义：指纹不匹配（升级后版本错配）→ 清 lib/+chromium/
        全量重装（用户数据零触碰）；幂等跳过条件升级为「installed+ready+
        指纹匹配」——stale 态不再被跳过。
        """
        from chromium_dl import ChromiumDownloadError, chromium_status
        from pw_installer import pw_status
        lib_st = pw_status(self.pkgvar)
        chr_st = chromium_status(self._chromium_dir())
        if lib_st.get("state") == "installed" and chr_st.get("state") == "ready":
            return {"status": "ok", "state": "ready",
                    "message": "登录组件已就绪"}
        if lib_st.get("state") == "installing" or chr_st.get("state") == "downloading":
            return {"status": "ok", "state": "installing",
                    "message": "安装/下载进行中"}
        stale = (lib_st.get("state") == "stale"
                 or chr_st.get("state") == "stale")

        def _purge_components() -> None:
            """stale 重装前清空组件目录（只动 lib/chromium，用户数据零触碰）。"""
            import shutil
            for comp in ("lib", "chromium"):
                d = self.pkgvar / comp
                if d.exists():
                    logger.info("stale reinstall: purging %s", d)
                    shutil.rmtree(d, ignore_errors=True)

        def _worker():
            if stale:
                _purge_components()
            # ① pip 库（官方工具 --target 应用隔离；失败不继续 chromium）
            try:
                from pw_installer import ensure_installed
                ensure_installed(self.pkgvar)
                logger.info("pw library install completed")
            except Exception as exc:  # noqa: BLE001
                logger.warning("pw library install failed: %s", exc)
                return
            # ② Chromium 二进制（竞速下载）
            try:
                from chromium_dl import download_chromium
                download_chromium(self._chromium_dir())
                logger.info("chromium download completed")
            except ChromiumDownloadError as exc:
                logger.warning("chromium download failed: %s", exc)
            except Exception as exc:  # noqa: BLE001
                logger.warning("chromium download unexpected: %s", exc)

        threading.Thread(target=_worker, daemon=True,
                         name="browser-install").start()
        msg = ("组件版本不匹配，已开始重新安装（升级后自动一致化）" if stale
               else "已开始安装（Python 库约50MB → Chromium约110MB）")
        state = "reinstalling" if stale else "installing"
        return {"status": "ok", "state": state, "stale": stale,
                "message": msg}

    def refresh_captcha(self, account_id: str) -> dict[str, Any]:
        """刷新图片验证码（T57.6 荣耀两段式「换一张」）。"""
        return self._require_runtime(account_id).refresh_captcha()

    def submit_2fa(self, account_id: str, code: str) -> dict[str, Any]:
        return self._require_runtime(account_id).submit_2fa(code)

    def gallery_sms_submit(self, account_id: str, code: str) -> dict[str, Any]:
        """T58.5 登录第三步：提交图库短信验证码。"""
        return self._require_runtime(account_id).gallery_sms_submit(code)

    def gallery_sms_resend(self, account_id: str) -> dict[str, Any]:
        """T58.5 重发图库短信（重新触发 ensure_gallery_auth）。"""
        rt = self._require_runtime(account_id)
        ensure = getattr(rt.strategy, "ensure_gallery_auth", None)
        if ensure is None:
            return {"status": "error", "message": "当前平台不支持图库授权"}
        try:
            res = ensure(auto_trigger_sms=True)
        except Exception as exc:  # noqa: BLE001
            return {"status": "error", "message": str(exc)[:120]}
        remaining = int(res.get("cooldown_remaining_sec") or 0)
        if remaining > 0:
            minutes, seconds = divmod(remaining, 60)
            return {"status": "cooldown", "gallery": res,
                    "cooldown_remaining_sec": remaining,
                    "message": f"请 {minutes} 分 {seconds:02d} 秒后重试"}
        return {"status": "ok", "gallery": res}

    def force_sms_resend(self, account_id: str) -> dict[str, Any]:
        """T64.5 强制触发验证码（绕统一冷却；用户已在前端确认风控风险）。

        分平台 dispatch：
        - honor：ensure_gallery_auth(force=True)——strategy 侧绕冷却直发
        - huawei / icloud：重走 web_login（登录链重新触发挑战与发码）；
          冷却中时以线程本地标记放行 guard（强制语义），未冷却与普通登录无异
        - xiaomi：password_login_start(force_sms=True) 重走密码登录发码

        所有路径统一 forced_resend 日志留痕（含平台与账号 id，不含敏感值）。
        """
        rt = self._require_runtime(account_id)
        platform = str(getattr(rt, "platform", "") or "")
        logger.info("forced_resend platform=%s account=%s", platform, account_id)
        try:
            if platform == "honor":
                ensure = getattr(rt.strategy, "ensure_gallery_auth", None)
                if ensure is None:
                    return {"status": "error",
                            "message": "当前平台不支持图库授权"}
                res = ensure(auto_trigger_sms=True, force=True)
                return {"status": "ok", "gallery": res, "forced": True}
            if platform == "xiaomi":
                res = rt.password_login_start({"force_sms": True})
                res["forced"] = True
                status = str(res.get("status") or "ok")
                if status == "cooldown":
                    return {"status": "cooldown",
                            "cooldown_remaining_sec":
                                int(res.get("cooldown_remaining_sec") or 0),
                            "message": res.get("message") or "冷却中", "forced": True}
                return {"status": status, "result": res, "forced": True}
            if platform in ("huawei", "icloud"):
                # 重走 web_login：登录链自然重新触发挑战+发码。
                # 冷却中时以线程本地标记放行 guard（用户已确认强制语义）；
                # 未冷却则与普通登录无异（发码照常记录）。
                from providers import sms_guard
                from providers.sms_guard import forced_resend_marker
                remaining = sms_guard.cooldown_remaining(platform, rt.account_dir)
                with forced_resend_marker():
                    res = rt.web_login()
                out = {"status": "ok" if status_ok(res) else str(res.get("status") or ""),
                       "forced": True, "result": res}
                if remaining > 0:
                    out["bypassed_cooldown_sec"] = remaining
                status = str(res.get("status") or "")
                if status == "2fa_required":
                    out["message"] = res.get("message") or "验证码已重新发送"
                elif status == "captcha_required":
                    out["message"] = res.get("message") or "需要图片验证码"
                return out
            return {"status": "error",
                    "message": f"平台 {platform} 暂不支持强制重发验证码"}
        except Exception as exc:  # noqa: BLE001
            logger.warning("forced_resend failed platform=%s account=%s: %s",
                           platform, account_id, exc)
            return {"status": "error", "message": str(exc)[:160], "forced": True}

    def gallery_status(self, account_id: str) -> dict[str, Any]:
        """T58.5 图库授权态徽章数据。"""
        return self._require_runtime(account_id).gallery_status()

    def import_curl(self, account_id: str, curl_text: str) -> dict[str, Any]:
        return self._require_runtime(account_id).import_curl(curl_text)

    def import_longterm(self, account_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        return self._require_runtime(account_id).import_longterm(payload)

    def password_login_start(self, account_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        return self._require_runtime(account_id).password_login_start(payload)

    def password_login_captcha(self, account_id: str, code: str) -> dict[str, Any]:
        return self._require_runtime(account_id).password_login_captcha(code)

    def password_login_verify(self, account_id: str, code: str) -> dict[str, Any]:
        return self._require_runtime(account_id).password_login_verify(code)

    def password_login_status(self, account_id: str) -> dict[str, Any]:
        return self._require_runtime(account_id).password_login_status()

    def start_qr_login(self, account_id: str) -> dict[str, Any]:
        return self._require_runtime(account_id).start_qr_login()

    def qr_login_status(self, account_id: str) -> dict[str, Any]:
        return self._require_runtime(account_id).qr_login_status()

    def list_albums(self, account_id: str) -> list[dict[str, Any]]:
        return self._require_runtime(account_id).list_albums()

    # ---------- 聚合状态 / 健康 ----------

    def status_snapshot(self) -> dict[str, Any]:
        """聚合状态：应用信息 + 各账号摘要。"""
        with self._lock:
            return {
                "app": APP_NAME,
                "version": APP_VERSION,
                "uptime_sec": round(time.time() - self.started_at, 1),
                "accounts": self.list_accounts(),
                "updated_at": time.time(),
            }

    def service_health(self) -> dict[str, Any]:
        """/health：可见的启用账号 daemon 线程均存活（无可见账号视为正常，T30.4）。"""
        with self._lock:
            runtimes = list(self._runtimes.values())
        cfg = self._load_cfg()
        visible_ids = {a["id"] for a in self._visible_accounts(cfg)}
        visible = [rt for rt in runtimes if rt.account_id in visible_ids]
        alive_all = True
        for rt in visible:
            if rt.enabled:
                thread = rt._daemon_thread
                if not (thread and thread.is_alive()):
                    alive_all = False
                    break
        return {
            "success": True,
            "status": "ok" if alive_all else "degraded",
            "app": APP_NAME,
            "version": APP_VERSION,
            "accounts_total": len(visible),
            "daemon_running": alive_all,
            "uptime_sec": round(time.time() - self.started_at, 1),
        }

    # ---------- 全局设置 ----------

    def get_settings(self) -> dict[str, Any]:
        return dict(self._load_cfg()["settings"])

    def dev_mode(self) -> dict[str, Any]:
        """T61.2：暴露本地 dev 模式开关给前端（仅 ALBUM_SYNC_DEV=1 时为 True）。"""
        return {"dev_mode": is_dev_mode()}

    def save_settings(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            cfg = self._load_cfg()
            settings = dict(cfg["settings"])
            for key in DEFAULT_SETTINGS:
                if key in payload:
                    settings[key] = payload[key]
            error = validate_settings(settings)
            if error:
                return {"status": "error", "message": error}
            cfg["settings"] = settings
            try:
                self._persist(cfg)
            except Exception as exc:
                return {"status": "error", "message": f"写入配置失败: {exc}"}
            self._reload_all()
            logger.info("global settings saved; all runtimes reloaded")
            return {"status": "ok", "message": "全局设置已保存并热生效",
                    "settings": dict(settings)}

    # ---------- 目录探测（全局） ----------

    def probe_photos_dirs(self) -> list[dict[str, Any]]:
        """探测 fnOS 共享区中当前运行用户可访问的目录，供照片存储目录下拉选择。

        fnOS 未提供「读取本应用被授权目录清单」的 API（授权存于内核
        trim_acl），因此采用枚举 + os.access 实时探测：fnOS 的授权在
        内核层按路径生效，用户在「应用设置→访问权限」添加目录后无需
        重启，本探测即可识别（实测一致）。
        """
        candidates: list[str] = []

        # 0) 用户手动登记的目录（config.json 持久化；每次调用实时重新探测，
        #    fnOS 授权被撤销后再次展开弹窗即显示未授权并禁选）
        custom_set: set[str] = set()
        customs = self.get_settings().get("custom_photos_dirs") or []
        for p in customs:
            if isinstance(p, str) and p.strip():
                ps = p.strip()
                if ps not in custom_set:
                    custom_set.add(ps)
                    candidates.append(ps)

        # 0.5) T49.5 应用中心授权的目录（官方 API 实时查询，问题1修复核心）：
        #      用户在应用中心授权后无需手动登记、无需重启，下拉即时可见。
        #      只读展示——API 失败/未声明 scope 时静默降级，回退到其余探测路径。
        authorized_set: set[str] = set()
        try:
            for item in query_authorized_dirs():
                ap = item.get("path")
                if isinstance(ap, str) and ap.strip():
                    ap = ap.strip()
                    authorized_set.add(ap)
                    candidates.append(ap)
        except Exception as exc:  # 防御性：绝不让 API 异常影响下拉
            logger.warning("query_authorized_dirs failed in probe_photos_dirs: %s", exc)

        # 1) 官方 data-share 目录（config/resource 声明，环境变量由 fnOS 注入）
        env_paths = os.environ.get("TRIM_DATA_SHARE_PATHS", "")
        for part in re.split(r"[;:]", env_paths):
            part = part.strip()
            if part and os.path.isdir(part):
                candidates.append(part)

        # 2) 枚举 /vol1 共享区两级（跳过 @appdata/@appshare 等系统目录与隐藏项）
        vol_root = Path("/vol1")
        if vol_root.is_dir():
            try:
                for entry in vol_root.iterdir():
                    if entry.name.startswith(("@", ".")):
                        continue
                    try:
                        if not entry.is_dir():
                            continue
                    except OSError:
                        continue
                    candidates.append(str(entry))
                    try:
                        for sub in entry.iterdir():
                            if sub.name.startswith((".", "@")):
                                continue
                            try:
                                if sub.is_dir():
                                    candidates.append(str(sub))
                            except OSError:
                                continue
                    except OSError:
                        pass
            except OSError:
                pass

        # 去重保序 + 实时权限探测（os.access 每次都是真实系统调用，无缓存）
        seen: set[str] = set()
        result: list[dict[str, Any]] = []
        for path in candidates:
            if path in seen:
                continue
            seen.add(path)
            result.append({
                "path": path,
                "readable": os.access(path, os.R_OK),
                "writable": os.access(path, os.W_OK),
                "custom": path in custom_set,
                "authorized": path in authorized_set,  # T49.5 应用中心授权来源标记
            })
        # 可写目录排前，其余按路径排序
        result.sort(key=lambda item: (not item["writable"], item["path"]))
        return result

    def probe_single_dir(self, path: str) -> dict[str, Any]:
        """探测单个目录的当前访问权限（供前端对用户手输路径实时校验）。

        T48.6：探测与入库同源——统一走 resolve_storage_dir（realpath + /vol* 白名单），
        越界目录返回 out_of_bounds=True 且 writable=False，前端据此禁用选择。
        """
        raw = str(path or "").strip()
        registered_list = self.get_settings().get("custom_photos_dirs") or []
        p, err = resolve_storage_dir(raw, extra_roots=registered_list)
        if err:
            return {"path": raw, "exists": False, "readable": False,
                    "writable": False, "registered": False,
                    "out_of_bounds": "越界" in err, "error": err}
        registered = p in registered_list
        return {
            "path": p,
            "exists": os.path.isdir(p),
            "readable": os.access(p, os.R_OK),
            "writable": os.access(p, os.W_OK),
            "registered": registered,
            "out_of_bounds": False,
        }

    def add_custom_photos_dir(self, path: str) -> dict[str, Any]:
        """登记手输路径到「可选目录」清单：探测可写才入库（去重）。

        仅写 config.json 的 settings.custom_photos_dirs 单字段、不重建运行时。
        """
        # T48.7：全局目录清单属共享配置，普通网关用户不得修改（防跨用户污染）。
        # admin / socket 直连（sees_all=True）/ daemon 系统身份放行。
        if not current_requestor().sees_all:
            return {"status": "error",
                    "message": "无权限修改全局目录清单（需管理员或本机访问）"}
        probe = self.probe_single_dir(path)
        p = probe["path"]
        if probe.get("out_of_bounds"):
            # T48.6：越界目录（如 /tmp）直接拒绝，不写 config
            return {"status": "error", "message": probe.get("error") or f"目录越界: {p}"}
        if not probe["exists"]:
            return {"status": "error", "message": f"目录不存在: {p}"}
        if not probe["writable"]:
            return {
                "status": "error",
                "message": (
                    f"目录不可写: {p}（未在 fnOS「系统设置→应用→相册同步→"
                    "应用设置→访问权限」中授权，或仅只读；授权后立即生效）"
                ),
            }
        with self._lock:
            cfg = self._load_cfg()
            customs = cfg["settings"].get("custom_photos_dirs")
            if not isinstance(customs, list):
                customs = []
            customs = [str(v) for v in customs if isinstance(v, str) and v.strip()]
            if p in customs:
                return {"status": "ok", "message": "该目录已在可选目录清单中",
                        "custom_photos_dirs": customs}
            customs.append(p)
            cfg["settings"]["custom_photos_dirs"] = customs
            try:
                self._persist(cfg)
            except Exception as exc:
                return {"status": "error", "message": f"写入配置失败: {exc}"}
            logger.info("custom photos dir added: %s", p)
            return {"status": "ok", "message": "已添加到可选目录",
                    "custom_photos_dirs": customs}

    # ---------- 备份功能（T55）：全局配置读取 / 目标探测 / 凭据加密 ----------

    def get_backup_config(self) -> dict[str, Any]:
        """备份全局配置（运行时视图：webdav 密码出内存明文供连接测试；落盘仅密文信封）。"""
        settings = self._load_cfg()["settings"]
        bk = dict(DEFAULT_SETTINGS.get("backup") or {})
        bk.update(settings.get("backup") or {})
        # 密文解密（明文仅运行时返回给连接测试；GET settings 时前端只拿密文存在性）
        enc = bk.get("webdav_password_enc")
        if enc:
            try:
                cfg_store = AppConfig(self.pkgvar / "config.json", self.pkgvar)
                bk["webdav_password"] = cfg_store.decrypt_password(
                    "backup-global", enc
                )
            except Exception:  # noqa: BLE001 - 密文损坏降级空串
                bk["webdav_password"] = ""
        else:
            bk["webdav_password"] = ""
        return bk

    def probe_backup_target(self, payload: dict[str, Any]) -> dict[str, Any]:
        """连接测试：构造目标适配器 probe（NAS 目录 / WebDAV）。

        body: {type: nas|webdav, nas_path?, webdav_url?, webdav_username?,
               webdav_password?}（密码可传明文一次性测试，不落盘）
        """
        import backup_sync
        bk_type = str(payload.get("type") or "")
        if bk_type == "nas":
            raw = str(payload.get("nas_path") or "").strip()
            if not raw:
                return {"status": "error", "message": "NAS 目录路径必填"}
            # 授权根判定注入（同 T52 批量路径）
            try:
                roots = fnos_openapi.query_authorized_dirs()
                root_paths = [str(r.get("path")) for r in roots if r.get("path")]
            except Exception:  # noqa: BLE001 - API 失败 = 未知态不拦截
                root_paths = None
            tgt = backup_sync.LocalDirTarget(
                Path(raw), authorized_roots=root_paths,
                default_pkgvar=str(self.pkgvar),
            )
            res = tgt.probe()
            return {"status": "ok" if res["ok"] else "error",
                    "probe": res, "message": res.get("detail", "")}
        if bk_type == "webdav":
            url = str(payload.get("webdav_url") or "").strip()
            if not url:
                return {"status": "error", "message": "WebDAV URL 必填"}
            client = backup_sync.WebDavClient(
                url,
                username=str(payload.get("webdav_username") or ""),
                password=str(payload.get("webdav_password") or ""),
                timeout=10,
            )
            tgt = backup_sync.WebDavTarget(client)
            res = tgt.probe()
            return {"status": "ok" if res["ok"] else "error",
                    "probe": res, "message": res.get("detail", "")}
        return {"status": "error", "message": "type 仅支持 nas / webdav"}

    def save_backup_config(self, payload: dict[str, Any]) -> dict[str, Any]:
        """保存备份全局配置（WebDAV 密码明文 → 加密信封后落 settings.backup）。"""
        with self._lock:
            cfg = self._load_cfg()
            settings = dict(cfg["settings"])
            bk = dict(settings.get("backup") or {})
            for key in ("type", "nas_path", "webdav_url", "webdav_username",
                        "volume_size", "bucket_threshold", "schedule"):
                if key in payload:
                    bk[key] = payload[key]
            # 密码：明文传值 → 加密信封（空 = 清除）
            password = payload.get("webdav_password")
            if password is not None:
                if str(password):
                    cfg_store = AppConfig(self.pkgvar / "config.json", self.pkgvar)
                    bk["webdav_password_enc"] = cfg_store.encrypt_password(
                        "backup-global", str(password)
                    )
                else:
                    bk["webdav_password_enc"] = None
            settings["backup"] = bk
            error = validate_settings(settings)
            if error:
                return {"status": "error", "message": error}
            cfg["settings"] = settings
            try:
                self._persist(cfg)
            except Exception as exc:  # noqa: BLE001
                return {"status": "error", "message": f"写入配置失败: {exc}"}
            return {"status": "ok", "message": "备份配置已保存"}

    # ---------- 凭据备份（0.3.0） ----------

    def _backup_dir(self, settings: dict[str, Any]) -> Path:
        raw = str(settings.get("backup_dir") or "").strip()
        return Path(raw) if raw else (self.pkgvar / "backups")

    def list_backups(self) -> dict[str, Any]:
        """列出备份目录中的 .asbak 文件（新→旧，最多 50 条）。"""
        directory = self._backup_dir(self._load_cfg()["settings"])
        items: list[dict[str, Any]] = []
        if directory.is_dir():
            try:
                entries = sorted(directory.glob("*.asbak"), reverse=True)
            except OSError:
                entries = []
            for entry in entries[:50]:
                try:
                    st = entry.stat()
                except OSError:
                    continue
                items.append({
                    "name": entry.name,
                    "size": st.st_size,
                    "mtime": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(st.st_mtime)),
                })
        return {"directory": str(directory), "files": items}

    def export_backup(self, payload: dict[str, Any]) -> dict[str, Any]:
        """导出凭据备份：整包口令加密 → 落盘到备份目录 + 返回 base64 供浏览器下载。"""
        passphrase = str(payload.get("passphrase") or "")
        if len(passphrase) < 8:
            return {"status": "error", "message": "导出口令至少 8 个字符"}
        include_passwords = bool(payload.get("include_passwords", True))
        include_sessions = bool(payload.get("include_sessions", True))
        raw_ids = payload.get("account_ids")
        if isinstance(raw_ids, str):
            raw_ids = [raw_ids]
        wanted = {str(x) for x in raw_ids} if raw_ids else None

        with self._lock:
            cfg = self._load_cfg()
            visible = {a["id"] for a in self._visible_accounts(cfg)}
            accounts = [a for a in cfg["accounts"] if a["id"] in visible]
            if wanted is not None:
                accounts = [a for a in accounts if a["id"] in wanted]
            try:
                archive, manifest = backup_pkg.build_archive(
                    pkgvar=self.pkgvar, settings=cfg["settings"], accounts=accounts,
                    app_version=APP_VERSION, include_passwords=include_passwords,
                    include_sessions=include_sessions,
                )
                blob = backup_pkg.seal_container(archive, passphrase, manifest)
            except backup_pkg.BackupError as exc:
                return {"status": "error", "message": str(exc)}

            directory = self._backup_dir(cfg["settings"])
            try:
                directory.mkdir(parents=True, exist_ok=True)
                from fs_perms import secure_dir
                secure_dir(directory)
            except OSError as exc:
                return {"status": "error", "message": f"备份目录不可用: {directory}（{exc}）"}

            name = f"albumsync-backup-{time.strftime('%Y%m%d-%H%M%S')}.asbak"
            path = directory / name
            try:
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "wb") as fh:
                    fh.write(blob)
            except OSError as exc:
                return {"status": "error", "message": f"写入备份文件失败: {exc}"}

        logger.info(
            "credentials export ok: accounts=%d include_passwords=%s include_sessions=%s file=%s",
            len(accounts), include_passwords, include_sessions, path,
        )
        return {
            "status": "ok",
            "message": f"备份已导出到 {path}",
            "file": str(path),
            "filename": name,
            "size": len(blob),
            "data_b64": base64.b64encode(blob).decode("ascii"),
            "accounts": manifest["accounts"],
        }

    def inspect_backup(self, payload: dict[str, Any]) -> dict[str, Any]:
        """解密校验并预览备份包内容（不写盘）。"""
        blob = self._decode_backup_blob(payload)
        if isinstance(blob, dict):
            return blob
        try:
            header, archive = backup_pkg.open_container(blob, str(payload.get("passphrase") or ""))
            files = backup_pkg.parse_archive(archive)
            imported_cfg = backup_pkg.load_config_from_archive(files)
            secrets_map = backup_pkg.load_secrets_from_archive(files)
        except backup_pkg.BackupError as exc:
            return {"status": "error", "message": str(exc)}
        existing = {a["id"] for a in self._load_cfg()["accounts"]}
        accounts = []
        for acc in imported_cfg["accounts"]:
            if not isinstance(acc, dict):
                continue
            acc_id = str(acc.get("id") or "")
            acc_platform = str(acc.get("platform") or "huawei")
            accounts.append({
                "id": acc_id,
                "platform": acc_platform,
                "name": acc.get("name") or acc_id,
                "username": acc.get("username") or "",
                "conflict": acc_id in existing,
                "has_password": bool(secrets_map.get(acc_id)),
                "sessions": sorted(
                    backup_pkg.collect_session_files(files, acc_platform, acc_id).keys()
                ),
            })
        return {
            "status": "ok",
            "header": {k: header.get(k) for k in
                       ("schema", "app_version", "created_at", "flags") if k in header},
            "accounts": accounts,
        }

    def import_backup(self, payload: dict[str, Any]) -> dict[str, Any]:
        """导入备份包：merge（默认，按 id 覆盖）或 replace（清空后导入）。"""
        blob = self._decode_backup_blob(payload)
        if isinstance(blob, dict):
            return blob
        mode = str(payload.get("mode") or "merge")
        if mode not in ("merge", "replace"):
            return {"status": "error", "message": "mode 仅支持 merge / replace"}
        try:
            _header, archive = backup_pkg.open_container(blob, str(payload.get("passphrase") or ""))
            files = backup_pkg.parse_archive(archive)
            imported_cfg = backup_pkg.load_config_from_archive(files)
            secrets_map = backup_pkg.load_secrets_from_archive(files)
        except backup_pkg.BackupError as exc:
            return {"status": "error", "message": str(exc)}

        requestor = current_requestor()
        restored: list[str] = []
        with self._lock:
            cfg = self._load_cfg()
            incoming: list[dict[str, Any]] = []
            for raw_acc in imported_cfg["accounts"]:
                if not isinstance(raw_acc, dict):
                    continue
                acc_id = str(raw_acc.get("id") or "").strip()
                if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", acc_id):
                    return {"status": "error", "message": f"备份包含非法账号 id: {acc_id!r}"}
                merged = {k: v for k, v in raw_acc.items() if k in DEFAULT_ACCOUNT}
                merged["id"] = acc_id
                merged["password"] = str(secrets_map.get(acc_id) or "")
                merged["password_enc"] = None
                account = self.app_config.normalize_account(merged)
                if not requestor.sees_all:
                    account["owner"] = requestor.user_id
                error = validate_account(account, tz=cfg["settings"].get("timezone"))
                if error:
                    return {"status": "error", "message": f"账号 {acc_id} 配置非法: {error}"}
                incoming.append(account)

            if not incoming:
                return {"status": "error", "message": "备份包中没有可导入的账号"}

            if mode == "replace":
                final = incoming
            else:
                by_id = {a["id"]: a for a in cfg["accounts"]}
                for account in incoming:
                    by_id[account["id"]] = account
                final = list(by_id.values())

            # 会话文件先落盘，再写配置，最后整体热重载
            for account in incoming:
                self._restore_session_files(files, account)
            cfg["accounts"] = final
            try:
                self._persist(cfg)
            except Exception as exc:
                return {"status": "error", "message": f"写入配置失败: {exc}"}
            try:
                self._reload_all()
            except Exception as exc:
                logger.exception("导入后热重载失败")
                return {"status": "error", "message": f"配置已写入但热重载失败: {exc}"}
            restored = [a["id"] for a in incoming]

        logger.info("credentials import ok: mode=%s accounts=%s", mode, ",".join(restored))
        return {
            "status": "ok",
            "message": f"已导入 {len(restored)} 个账号（{mode}）",
            "mode": mode,
            "accounts": restored,
        }

    def _restore_session_files(self, files: dict[str, bytes], account: dict[str, Any]) -> None:
        acc_id = str(account.get("id") or "")
        sessions = backup_pkg.collect_session_files(
            files, str(account.get("platform") or "huawei"), acc_id
        )
        if not sessions:
            return
        acc_dir = self.pkgvar / "accounts" / acc_id
        acc_dir.mkdir(parents=True, exist_ok=True)
        from fs_perms import secure_dir
        secure_dir(acc_dir)
        for name, data in sessions.items():
            target = acc_dir / name
            try:
                fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "wb") as fh:
                    fh.write(data)
            except OSError as exc:
                logger.warning("恢复会话文件失败 %s: %s", target, exc)

    @staticmethod
    def _decode_backup_blob(payload: dict[str, Any]) -> bytes | dict[str, Any]:
        raw = payload.get("data_b64")
        if not isinstance(raw, str) or not raw.strip():
            return {"status": "error", "message": "缺少备份文件内容（data_b64）"}
        data = raw.strip()
        if data.startswith("data:"):
            data = data.split(",", 1)[-1]
        try:
            blob = base64.b64decode(data, validate=True)
        except (binascii.Error, ValueError):
            return {"status": "error", "message": "备份文件内容不是有效的 base64"}
        if len(blob) > backup_pkg.MAX_CONTAINER_BYTES:
            return {"status": "error", "message": "备份包过大（超过 16MB）"}
        return blob

    # ---------- 生命周期 ----------

    def stop(self) -> None:
        with self._lock:
            for rt in self._runtimes.values():
                rt.stop()
            logger.info("SchedulerManager stopped")
