"""平台感知的文件权限助手（Windows 开发 / Linux 生产）。

背景（2026-12-26 用户定案）：开发环境 Windows、实际部署环境 Linux，代码需显式
区分两平台语义——

- Linux（生产，POSIX）：`secure_file()` 落实 0600/0700 收紧，是安全边界；
- Windows（开发，NTFS）：`os.chmod` 不映射 POSIX 位（仅切换只读位），0600
  无实际隔离意义；本助手在此平台退化为「确保可读写」探测并记录 debug 日志，
  不抛错、不阻断。

用法（替代散落各处的裸 os.chmod / try-except 吞错）：

    from fs_perms import secure_file, secure_dir, perms_of

    secure_file(path)        # chmod 0600（POSIX）/ 可读写探测（Windows）
    secure_dir(path)         # chmod 0700（POSIX）/ 同上
    perms_of(path)           # 断言辅助：POSIX 返回实际 mode；Windows 返回 None

测试侧（test_crypto_box 等）按平台分流断言：
    mode = fs_perms.perms_of(path)
    if mode is not None:                     # POSIX
        assert mode & 0o777 == 0o600
    else:                                    # Windows：验证可读写
        assert os.access(path, os.R_OK | os.W_OK)
"""
from __future__ import annotations

import logging
import os
import sys
from pathlib import Path

logger = logging.getLogger("albumsync.fs_perms")

IS_WINDOWS = sys.platform == "win32"


def secure_file(path: str | os.PathLike[str], *, base_mode: int = 0o600) -> bool:
    """收紧文件权限：POSIX chmod；Windows 确保可读写（chmod 无 POSIX 语义）。

    返回 True = 权限语义已满足（POSIX chmod 成功 / Windows 可读写）。
    永不抛错（权限失败记录 warning，不阻断业务写盘）。
    """
    path = os.fspath(path)
    try:
        if IS_WINDOWS:
            # NTFS：chmod(0o600) 实际只切只读位（无隔离意义）。显式清除只读
            # 并探测可读写——开发环境文件可正常读写即满足功能需求；
            # 生产隔离由 Linux 部署侧 chmod 600 负责。
            os.chmod(path, 0o666)  # 清只读位（等价正常写权限）
            ok = os.access(path, os.R_OK | os.W_OK)
            if not ok:
                logger.warning("fs_perms: Windows 文件不可读写: %s", path)
            return ok
        os.chmod(path, base_mode)
        return (os.stat(path).st_mode & 0o777) == base_mode
    except OSError as exc:
        logger.warning("fs_perms: secure_file(%s) failed: %s", path, exc)
        return False


def secure_dir(path: str | os.PathLike[str], *, base_mode: int = 0o700) -> bool:
    """收紧目录权限（0700）；Windows 同 secure_file 的降级语义。"""
    return secure_file(path, base_mode=base_mode)


def perms_of(path: str | os.PathLike[str]) -> int | None:
    """断言辅助：POSIX 返回 st_mode & 0o777；Windows 返回 None（无 POSIX 位）。

    测试用例据此分流断言——Windows 上验证可读写而非权限位。
    """
    if IS_WINDOWS:
        return None
    try:
        return os.stat(os.fspath(path)).st_mode & 0o777
    except OSError:
        return None


def assert_secure_file(path: str | os.PathLike[str]) -> bool:
    """断言语义（测试/自检用）：平台归一化的「文件已安全」判定。

    POSIX = mode 0600（或调用方 secure 后的 base）；Windows = 可读写。
    """
    path = os.fspath(path)
    mode = perms_of(path)
    if mode is not None:
        return mode == 0o600
    try:
        return os.access(path, os.R_OK | os.W_OK) and Path(path).is_file()
    except OSError:
        return False
