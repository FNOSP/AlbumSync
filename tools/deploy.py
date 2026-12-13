#!/usr/bin/env python3
r"""AlbumSync 一键打包部署脚本（Windows 侧运行，Python >=3.11）。

全流程：bump 版本 → 签名打包 → 产物校验 → scp 上传 → 卸载/安装/启动 → 全功能验证。
ssh/scp 走已配置的免密钥（无需 SSH_ASKPASS）；sudo 仍需 echo sam | sudo -S。

用法：
    python tools\deploy.py                  # 完整流程：bump + 打包 + 部署 + 验证
    python tools\deploy.py --no-bump        # 不递增版本，用 manifest 当前版本
    python tools\deploy.py --verify-only    # 只做远端验证（不 bump/打包/部署）
    python tools\deploy.py --skip-verify    # 部署后跳过验证

设计原则（来自 2026-12-10 实战最短路径 SOP）：
- 只用 Windows 原生 OpenSSH，绝不试 wsl.exe（内置硬黑名单，不可绕过）
- 不设 SSH_ASKPASS_REQUIRE=force（会强制密码认证反而失败）
- 升级必须 uninstall（保留数据）→ install-fpk -v 1 → start
- 产物版本用正则提取（manifest 里 key=value 之间是多空格）
- 每次打包必须 bump manifest.version（同版本重装不生效）
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tarfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOOLS = ROOT / "tools"
BUILD_SCRIPT = TOOLS / "build_fpk.py"
MANIFEST = ROOT / "manifest"
FPK = ROOT / "AlbumSync.fpk"

NAS = "sam@192.168.180.129"
NASWEB = "http://192.168.180.129:5666"
APPID = "AlbumSync"
SOCK = "/vol1/@appcenter/AlbumSync/app.sock"
PKGVAR = "/vol1/@appdata/AlbumSync"

SSH_OPTS = ["-o", "ConnectTimeout=8", "-o", "StrictHostKeyChecking=no", "-o", "BatchMode=yes"]

# 状态色（Windows 终端可能不支持，纯文本 fallback）
OK = "[OK]"
FAIL = "[FAIL]"
STEP = "[STEP]"


def log(msg: str) -> None:
    print(msg, flush=True)


def step(n: int, msg: str) -> None:
    log(f"\n{STEP} {n}. {msg}")


def run(cmd: list[str], desc: str, check: bool = True, timeout: int = 30,
        capture: bool = True) -> subprocess.CompletedProcess:
    """本地命令。"""
    r = subprocess.run(cmd, cwd=ROOT, capture_output=capture, text=True,
                       encoding="utf-8", errors="replace", timeout=timeout)
    if check and r.returncode != 0:
        log(f"{FAIL} {desc} 失败（exit={r.returncode}）")
        if r.stdout:
            log(r.stdout[-1500:])
        if r.stderr:
            log(r.stderr[-1500:])
        sys.exit(1)
    return r


def ssh(cmd: str, desc: str, check: bool = True, timeout: int = 30) -> subprocess.CompletedProcess:
    """远程命令（免密钥，sudo 用 echo sam | sudo -S）。"""
    r = run(["ssh", *SSH_OPTS, NAS, cmd], desc, check=check, timeout=timeout, capture=True)
    return r


def get_version() -> str:
    m = re.search(r"^version\s*=\s*(\S+)", MANIFEST.read_text(encoding="utf-8"), re.M)
    if not m:
        log(f"{FAIL} manifest 中未找到 version 字段")
        sys.exit(1)
    return m.group(1)


def bump_version() -> str:
    """递增 manifest.version 修订号，并在 changelog 顶部插入条目。"""
    text = MANIFEST.read_text(encoding="utf-8")
    m = re.search(r"^version\s*=\s*(\d+)\.(\d+)\.(\d+)", text, re.M)
    if not m:
        log(f"{FAIL} 无法解析 version：{m}")
        sys.exit(1)
    major, minor, patch = m.group(1), m.group(2), int(m.group(3))
    new = f"{major}.{minor}.{patch + 1}"
    text = re.sub(r"^version\s*=.*$", f"version                    = {new}", text, count=1, flags=re.M)
    marker = 'changelog                  = """\n'
    if marker in text:
        entry = f"- {new} 一键部署脚本构建（tools/deploy.py），功能无变更\n"
        text = text.replace(marker, marker + entry, 1)
    MANIFEST.write_text(text, encoding="utf-8")
    log(f"{OK} 版本递增：{m.group(0).split('=')[1].strip()} → {new}")
    return new


def precheck() -> None:
    log(f"{STEP} 0. 前置检查")
    if not BUILD_SCRIPT.is_file() or not (TOOLS / "fnpack.exe").is_file():
        log(f"{FAIL} 缺少 build_fpk.py 或 fnpack.exe")
        sys.exit(1)
    r = run([str(TOOLS / "fnpack.exe"), "cert", "status"], "证书状态")
    if "ready" not in r.stdout.lower():
        log(f"{FAIL} fnpack 证书未就绪：\n{r.stdout}")
        sys.exit(1)
    log(f"{OK} 证书 ready")
    r = ssh("echo SSH_KEY_AUTH_OK", "SSH 免密钥连通性")
    if "SSH_KEY_AUTH_OK" not in r.stdout:
        log(f"{FAIL} SSH 免密钥失败：{r.stdout}")
        sys.exit(1)
    log(f"{OK} SSH 免密钥连通")


def build_signed() -> str:
    log(f"{STEP} 1. 清理旧包 + 签名打包")
    for fpk in ROOT.glob("*.fpk"):
        fpk.unlink()
    py = sys.executable  # 调用者应为 Python >=3.11
    r = run([py, str(BUILD_SCRIPT)], "签名打包", timeout=180)
    if "[DONE]" not in r.stdout:
        log(f"{FAIL} 打包脚本未正常完成：\n{r.stdout[-1500:]}")
        sys.exit(1)
    log(r.stdout.strip().splitlines()[-1] if r.stdout.strip() else "")
    return str(FPK)


def verify_fpk(expected_ver: str) -> None:
    log(f"{STEP} 2. 产物校验")
    if not FPK.is_file():
        log(f"{FAIL} 未找到产物 {FPK}")
        sys.exit(1)
    with tarfile.open(FPK, "r:gz") as tf:
        names = tf.getnames()
        m = tf.extractfile("manifest").read().decode("utf-8")
        ver = re.search(r"^version\s*=\s*(\S+)", m, re.M).group(1)
        if ver != expected_ver:
            log(f"{FAIL} 产物版本 {ver} != 期望 {expected_ver}")
            sys.exit(1)
        need = ["META-INF/signature.json", "META-INF/checksums.json", "META-INF/developer.crt"]
        missing = [n for n in need if n not in names]
        if missing:
            log(f"{FAIL} 产物缺签名文件：{missing}")
            sys.exit(1)
        log(f"{OK} 产物版本 {ver}，签名三件套齐全")
    sha = hashlib.sha256(FPK.read_bytes()).hexdigest()
    log(f"{OK} SHA256={sha[:16]}...  大小={FPK.stat().st_size // 1024} KB")


def deploy(version: str) -> None:
    remote_fpk = f"/tmp/AlbumSync-{version}.fpk"
    log(f"{STEP} 3. 上传 fpk → {remote_fpk}")
    run(["scp", *SSH_OPTS, str(FPK), f"{NAS}:{remote_fpk}"], "scp 上传", timeout=120)
    log(f"{OK} 上传完成")

    log(f"{STEP} 4. 卸载（保留数据）")
    r = ssh("echo sam | sudo -S appcenter-cli uninstall AlbumSync 2>&1 | tail -3",
            "uninstall", check=False, timeout=240)
    out = r.stdout.strip()
    log(out[-200:] if out else "(无输出)")
    # 2026-12-13 教训：uninstall 失绝不能静默继续——install-fpk 会对"已安装"应用静默跳过，
    # 后续步骤全部空转（版本停留旧值、假部署成功）。典型失败 10030 = 应用声明了 wizard/uninstall
    # 卸载向导，fnOS 强制要求走 Web UI 卸载（CLI 无法渲染交互表单）——此时删掉 wizard/uninstall
    # 文件重新打包，或手动在 Web UI 卸载后重跑。
    if "uninstall success" not in (out or "") and "is not installed" not in (out or ""):
        log(f"{FAIL} 卸载失败，中止部署（继续跑 install 会静默跳过，造成假成功）")
        if "Web UI" in (out or "") or "10030" in (out or ""):
            log(f"{FAIL} 原因：wizard/uninstall 卸载向导阻断 CLI 卸载——请删除 wizard/uninstall 后重新打包")
        sys.exit(1)

    log(f"{STEP} 5. 安装 + 启动")
    r = ssh(f"echo sam | sudo -S appcenter-cli install-fpk {remote_fpk} -v 1 2>&1 | tail -3",
            "install-fpk", timeout=300)
    log(r.stdout.strip()[-300:] if r.stdout.strip() else "")
    ssh("echo sam | sudo -S appcenter-cli start AlbumSync 2>&1 | tail -2",
        "start", check=False, timeout=90)

    log(f"{STEP} 6. 等待 running")
    ready = False
    for i in range(20):
        # 注意：status 输出为 "running\n\n"（末尾空行），不能用 tail -1（会取到空行）
        r = ssh("echo sam | sudo -S appcenter-cli status AlbumSync 2>/dev/null",
                "status", check=False)
        if "running" in r.stdout:
            ready = True
            break
        time.sleep(2)
    if not ready:
        log(f"{FAIL} 20 次轮询后应用仍未 running")
        sys.exit(1)
    log(f"{OK} 应用 running（耗时约 {i * 2}s）")


def verify_remote(expected_ver: str) -> None:
    log(f"{STEP} 7. 全功能验证")
    # 7.1 版本 + 账号
    r = ssh(f"echo sam | sudo -S curl -s --unix-socket {SOCK} http://localhost/api/status 2>/dev/null",
            "api/status")
    raw = next((l for l in r.stdout.splitlines() if l.strip().startswith("{")), "")
    try:
        d = json.loads(raw)
    except json.JSONDecodeError:
        log(f"{FAIL} api/status 返回非法 JSON：{raw[:200]}")
        sys.exit(1)
    ver = d.get("version")
    accs = d.get("accounts", [])
    enabled = [a for a in accs if a.get("enabled")]
    daemon_ok = sum(1 for a in enabled if a.get("daemon_running"))
    log(f"{OK} api/status version={ver}，账号 {len(enabled)}/{len(accs)} 启用，daemon {daemon_ok}/{len(enabled)}")
    if ver != expected_ver:
        log(f"{FAIL} 运行版本 {ver} != 期望 {expected_ver}")
        sys.exit(1)
    if daemon_ok != len(enabled):
        log(f"{FAIL} 有启用账号 daemon 未运行")
        sys.exit(1)

    # 7.2 网关端点
    paths = ["/", "/api/status", "/index.html", "/js/platform.js", "/api/accounts", "/api/config"]
    bad = []
    for p in paths:
        r = ssh(f"curl -s -o /dev/null -w '%{{http_code}}' {NASWEB}/app/{APPID}{p}",
                f"网关 {p}", check=False)
        code = r.stdout.strip()
        if code != "200":
            bad.append(f"{p}={code}")
    if bad:
        log(f"{FAIL} 网关端点异常：{bad}")
        sys.exit(1)
    log(f"{OK} 网关 {len(paths)} 个端点全部 200")

    # 7.3 数据保全
    r = ssh(f"echo sam | sudo -S sh -c 'echo accounts=$(ls {PKGVAR}/accounts/ 2>/dev/null | wc -l); "
            f"echo config=$(test -f {PKGVAR}/config.json && echo OK || echo MISSING); "
            f"echo secret=$(test -f {PKGVAR}/secret.key && echo OK || echo MISSING)' 2>&1",
            "数据保全")
    out = r.stdout
    n_acc = re.search(r"accounts=(\d+)", out)
    if not n_acc or int(n_acc.group(1)) == 0 or "config=OK" not in out or "secret=OK" not in out:
        log(f"{FAIL} 数据保全异常：{out.strip()[-300:]}")
        sys.exit(1)
    log(f"{OK} 数据保全：{n_acc.group(1)} 账号 + config + secret 均在")

    # 7.4 日志异常
    r = ssh(f"echo sam | sudo -S sh -c 'tail -500 {PKGVAR}/info.log 2>/dev/null | "
            f"grep -ciE \"traceback|exception|\\[error\\]|critical\"' 2>&1",
            "日志异常统计", check=False)  # grep -c 无匹配返回 1，属正常（异常数=0）
    m = re.search(r"(\d+)", r.stdout)
    cnt = int(m.group(1)) if m else -1
    if cnt < 0:
        log(f"{FAIL} 无法统计日志异常：{r.stdout.strip()[-200:]}")
        sys.exit(1)
    log(f"{'OK' if cnt == 0 else '[WARN]'} 日志异常计数={cnt}")
    log(f"\n{OK} 全功能验证完成")


def main() -> None:
    ap = argparse.ArgumentParser(description="AlbumSync 一键打包部署脚本")
    ap.add_argument("--no-bump", action="store_true", help="不递增 manifest 版本")
    ap.add_argument("--verify-only", action="store_true", help="只做远端验证（不打包/部署）")
    ap.add_argument("--skip-verify", action="store_true", help="部署后跳过验证")
    args = ap.parse_args()

    if sys.version_info < (3, 11):
        log(f"{FAIL} 需要 Python >=3.11（当前 {sys.version.split()[0]}）")
        sys.exit(1)

    version = get_version()
    log(f"AlbumSync 一键部署 | 版本 {version} | NAS {NAS}")

    if args.verify_only:
        verify_remote(version)
        return

    precheck()
    if not args.no_bump:
        step(1, "bump 版本")
        version = bump_version()
    else:
        log(f"{STEP} 1. 跳过 bump，使用当前版本 {version}")

    build_signed()
    verify_fpk(version)
    deploy(version)
    if not args.skip_verify:
        verify_remote(version)

    log(f"\n{'=' * 50}")
    log(f"{OK} 部署完成：AlbumSync {version} @ {NASWEB}/app/{APPID}/")
    log(f"{'=' * 50}")


if __name__ == "__main__":
    main()
