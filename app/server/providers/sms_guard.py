"""跨平台短信/验证码触发冷却管理器（T64.1，R-008 方案 A）。

统一防护点：所有平台的验证码下发 API 调用前 `check_sms_guard()`，真实发码
成功后 `record_sms_sent()`。冷却记录按「平台 + 账号」隔离落盘到账号目录
`sms_last_sent.json`（仅 platform/sent_at/channel 时间戳，绝不含验证码、
手机号明文或凭据）。

设计约定：
- 冷却语义 = **距上次真实发码**的时间（guard 在 API 成功后落盘），不是
  挑战创建时间——避免「挑战重建但没发码」误占冷却。
- iCloud push 通道豁免冷却（Apple 侧触发、无短信风控），但保留发送记录
  （审计与「上次发送时间」展示）。
- force=True 一律放行（强制触发走上层显式端点 + 确认 + forced_resend 日志，
  guard 本身不做确认——确认属于 UI 职责）。
- 纯本地时间比较，无网络 IO；guard 故障的失败模式是拦截过严/过松，
  由单测边界用例兜底（299 拦 / 301 放 / 重启读盘 / push 豁免 / 平台隔离）。
"""

from __future__ import annotations

import json
import logging
import math
import os
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any

logger = logging.getLogger("albumsync.providers.sms_guard")

SMS_COOLDOWN_SEC = 300  # 两次验证码下发最小间隔 5 分钟（防风控，对齐 T63.3）
SMS_GUARD_FILE = "sms_last_sent.json"

# 豁免冷却的通道（仍记录发送时间）：iCloud 受信任设备推送由 Apple 侧触发，
# 无短信轰炸风控；按通道名判断，未知通道默认受冷却约束（保守拦截）。
_COOLDOWN_EXEMPT_CHANNELS = frozenset({"push"})


class _ForcedResend:
    """T64.5：强制重发标记（线程本地）。

    调用链深处的发码点（华为 CAS / iCloud 挑战触发）无法逐一传 force 形参，
    由调度层 force_sms_resend 用上下文管理器在线程本地打标记，
    check_sms_guard 检测到标记时放行（仍照常记录发送时间）。
    标记只存在于该线程的调用栈期间，不影响后台 daemon 与并发请求。
    """

    _tls = threading.local()

    def __enter__(self) -> "_ForcedResend":
        self._tls.active = True
        return self

    def __exit__(self, *exc) -> None:
        self._tls.active = False

    @classmethod
    def is_active(cls) -> bool:
        return bool(getattr(cls._tls, "active", False))


def forced_resend_marker() -> "_ForcedResend":
    """调度层用：with forced_resend_marker(): ... 强制发码（绕冷却）。"""
    return _ForcedResend()


def _guard_file(guard_dir: Path | str) -> Path:
    return Path(guard_dir) / SMS_GUARD_FILE


def _load_records(guard_dir: Path | str) -> dict[str, Any]:
    path = _guard_file(guard_dir)
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001 - 损坏文件按无记录处理（放行）
        logger.warning("sms guard: corrupted %s, treating as no record", path.name)
        return {}
    return data if isinstance(data, dict) else {}


def _write_records(guard_dir: Path | str, records: dict[str, Any]) -> None:
    """原子落盘（对齐 cas_auth._write_json_atomic 模式）。"""
    path = _guard_file(guard_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.stem}.{os.getpid()}.tmp")
    tmp.write_text(
        json.dumps(records, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, path)


def _last_sent_at(records: dict[str, Any], platform: str) -> float:
    try:
        return float(records.get(platform, {}).get("sent_at") or 0.0)
    except (TypeError, ValueError):
        return 0.0


def check_sms_guard(
    platform: str,
    guard_dir: Path | str,
    *,
    channel: str = "sms",
    force: bool = False,
    cooldown_sec: float = SMS_COOLDOWN_SEC,
) -> dict[str, Any]:
    """发码前检查。返回 {allowed, cooldown_remaining_sec, last_sent_at}。

    - 无记录 / 记录超龄 / force / 豁免通道 → allowed=True
    - 冷却命中 → allowed=False + 剩余秒（向上取整，299.x → 300 语义上仍拦，
      与荣耀 T63.3 的 ceil 边界一致：299 拦 / 301 放）
    """
    last = _last_sent_at(_load_records(guard_dir), platform)
    if force or _ForcedResend.is_active():
        logger.info("sms guard: forced resend allowed (platform=%s)", platform)
        return {"allowed": True, "cooldown_remaining_sec": 0, "last_sent_at": last}
    if channel in _COOLDOWN_EXEMPT_CHANNELS:
        return {"allowed": True, "cooldown_remaining_sec": 0, "last_sent_at": last}
    if last <= 0:
        return {"allowed": True, "cooldown_remaining_sec": 0, "last_sent_at": 0.0}
    elapsed = time.time() - last
    remaining = cooldown_sec - elapsed
    if remaining > 0:
        return {
            "allowed": False,
            "cooldown_remaining_sec": int(math.ceil(remaining)),
            "last_sent_at": last,
        }
    return {"allowed": True, "cooldown_remaining_sec": 0, "last_sent_at": last}


def record_sms_sent(
    platform: str,
    guard_dir: Path | str,
    *,
    channel: str = "sms",
) -> float:
    """真实发码 API 成功后调用：落盘发送时间点，返回该时间戳。

    记录结构 {"<platform>": {"sent_at": ts, "channel": ch}}——同账号多平台
    互不覆盖（键隔离）。channel 仅审计用，不影响读取。
    """
    now = time.time()
    records = _load_records(guard_dir)
    records[str(platform)] = {"sent_at": now, "channel": str(channel)}
    try:
        _write_records(guard_dir, records)
    except Exception as exc:  # noqa: BLE001 - 落盘失败不阻断发码结果
        logger.warning("sms guard: record write failed: %s", exc)
    logger.info(
        "sms guard: code sent recorded (platform=%s channel=%s)",
        platform,
        channel,
    )
    return now


def cooldown_remaining(
    platform: str,
    guard_dir: Path | str,
    *,
    cooldown_sec: float = SMS_COOLDOWN_SEC,
) -> int:
    """只读查询剩余秒数（0 = 可发）。供状态接口展示，不改变任何记录。"""
    res = check_sms_guard(platform, guard_dir, cooldown_sec=cooldown_sec)
    return int(res.get("cooldown_remaining_sec") or 0)
