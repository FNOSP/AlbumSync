#!/usr/bin/env python3
"""发码诊断安全工具（T72.3，2026-12-26 短信超发事件的工程化收口）。

== 为什么存在 ==
2026-12-26 事件：直连诊断脚本（heredoc 裸 HTTP 打 getSmsCode）绕过应用内
sms_guard，16 小时内真实发出 10+ 条短信。getSmsCode 是**写操作**（成功=发真
码），不允许当只读探测用。

== 纪律（硬规则） ==
任何 getSmsCode / 发码类接口的手工调用**必须经本工具**，禁止 heredoc 直连、
禁止临时脚本裸 urllib。本工具与应用读**同一份** sms_last_sent.json——冷却
状态双向互通（应用发过码 → 脚本被拦；脚本发过 → 应用被拦）。

== 用法 ==
    # 只读查询冷却（日常诊断首选，永不发码）
    python tools/sms_probe.py <account_id> --check-only

    # 合法发码探测（冷却中会被拒，放行才发 + 自动落盘记录）
    python tools/sms_probe.py <account_id>

    # 显式强制（需输入 YES 二次确认，日志留痕）
    python tools/sms_probe.py <account_id> --bypass

    # 禁验证硬闸：本会话拒绝一切发码（优先级高于 --bypass）
    python tools/sms_probe.py <account_id> --no-verify-actions

运行目录：项目根（hwcloudpd-fnos/）；PKGVAR 默认 dev-data，可 --pkgvar 指定
（NAS 上为 /vol1/@appdata/AlbumSync）。
"""
from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SERVER_DIR = PROJECT_ROOT / "app" / "server"
if SERVER_DIR.is_dir():
    # 开发仓库布局（hwcloudpd-fnos/tools/）
    sys.path.insert(0, str(SERVER_DIR))
else:
    # NAS 部署布局（<app_root>/tools/，server 代码在 <app_root>/server/）
    NAS_SERVER = PROJECT_ROOT / "server"
    if NAS_SERVER.is_dir():
        sys.path.insert(0, str(NAS_SERVER))

logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
logger = logging.getLogger("sms_probe")

# 二次验证类端点口径（T72.5 与 UI 测试驱动共享同一份清单）
VERIFY_ENDPOINTS = (
    "auth/login", "auth/2fa", "auth/qr/start", "auth/import-curl",
    "auth/gallery/resend", "auth/sms/force-resend",
    "auth/password-login/start", "auth/password-login/captcha",
    "auth/password-login/verify",
)


def _load_portal(account_id: str, pkgvar: Path):
    """加载账号门户会话（复用应用同款解密链路）。"""
    import crypto_box
    from providers.honor import portal_session as ps

    acc_dir = pkgvar / "accounts" / account_id
    if not acc_dir.is_dir():
        raise SystemExit(f"[ERROR] 账号目录不存在: {acc_dir}")
    key = crypto_box.load_or_create_key(acc_dir / "secret.key")
    return ps.load_portal_session(
        acc_dir / ps.portal_session_filename(account_id),
        key=key, account_id=account_id), acc_dir


def main() -> int:
    parser = argparse.ArgumentParser(description="发码诊断安全工具（冷却强制）")
    parser.add_argument("account_id", help="账号 id（如 acc-honor-2f99fa）")
    parser.add_argument("--pkgvar", default=str(SERVER_DIR / "dev-data"),
                        help="PKGVAR 目录（NAS: /vol1/@appdata/AlbumSync）")
    parser.add_argument("--check-only", action="store_true",
                        help="只读查询冷却，绝不发请求（日常诊断首选）")
    parser.add_argument("--bypass", action="store_true",
                        help="强制发码（需输入 YES 确认，日志留痕）")
    parser.add_argument("--no-verify-actions", action="store_true",
                        help="禁验证硬闸：本调用拒绝一切发码（优先级最高）")
    args = parser.parse_args()

    pkgvar = Path(args.pkgvar)
    portal, acc_dir = _load_portal(args.account_id, pkgvar)

    from providers import sms_guard
    remaining = sms_guard.cooldown_remaining("honor", acc_dir)

    if args.check_only:
        last = sms_guard.check_sms_guard("honor", acc_dir).get("last_sent_at")
        import time
        last_str = (time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(last))
                    if last else "(无记录)")
        print(json.dumps({
            "account": args.account_id, "platform": "honor",
            "cooldown_remaining_sec": remaining,
            "last_sent_at": last_str,
            "can_send": remaining == 0,
        }, ensure_ascii=False, indent=2))
        return 0

    if args.no_verify_actions:
        logger.warning("no-verify-actions 硬闸生效：拒绝一切发码动作"
                       "（优先级高于 --bypass）")
        return 2

    if remaining > 0 and not args.bypass:
        print(f"[BLOCKED] 冷却中，剩余 {remaining} 秒"
              f"（冷却记录：{acc_dir / sms_guard.SMS_GUARD_FILE}）"
              f"。未发出任何请求。")
        return 1

    if args.bypass:
        if remaining <= 0:
            print("[INFO] 冷却已过，无需 bypass，按正常路径发码。")
        else:
            confirm = input(f"冷却剩余 {remaining} 秒。强制发码将绕过冷却，"
                            "可能触发服务端风控。输入 YES 确认: ")
            if confirm.strip() != "YES":
                print("[ABORT] 未确认，未发出任何请求。")
                return 1
            logger.warning("bypass 发码（用户显式确认，冷却剩余 %ss）", remaining)

    # 放行路径：走应用同款 trigger（含 home 激活 + 完整头形态）
    from providers.honor import gallery_auth as ga
    logger.info("发码探测开始（account=%s）…", args.account_id)
    res = ga.trigger_gallery_sms(portal)
    if res.get("ok"):
        sms_guard.record_sms_sent("honor", acc_dir, channel="sms")
        print(f"[SENT] 发码成功，已落盘记录"
              f"（{acc_dir / sms_guard.SMS_GUARD_FILE}，应用侧同步可见）")
        return 0
    print(f"[FAILED] 发码失败: {res.get('detail')}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
