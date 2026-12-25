#!/usr/bin/env python3
"""T67.4 卸载清理闭环单测：uninstall_callback 静态断言。

核心契约（用户定案 2026-12-25 17:50）：
1. 数据保留模式：必须删除 lib/（pip 组件）与 chromium/（浏览器二进制）
   ——运行时依赖与版本强绑定，避免旧组件滞留导致重装后加载陈旧依赖。
2. 用户数据绝不误删：accounts/ photos/ logs/ state.db/ secret.key
   保留清单在两种模式下都不出现在 rm 目标里。
3. 全清模式：rm -rf TRIM_PKGVAR 整体（天然覆盖依赖）。
4. bash -n 语法过。
"""
import subprocess
import unittest
from pathlib import Path

_CMD = Path(__file__).resolve().parent.parent / "cmd" / "uninstall_callback"
_SRC = _CMD.read_text(encoding="utf-8")


class TestUninstallCallback(unittest.TestCase):

    def test_bash_syntax_valid(self):
        # Windows 测试环境：bash = Git Bash（WSL 在沙箱黑名单内不可用）
        import shutil
        bash = shutil.which("bash")
        if bash is None:
            self.skipTest("无 bash 可用（跳过语法校验）")
        r = subprocess.run([bash, "-n", str(_CMD)],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, f"bash 语法错误: {r.stderr}")

    def test_keep_mode_removes_runtime_components(self):
        """保留数据模式必须删 lib/ + chromium/（T67.4 核心变更）。"""
        self.assertIn("wizard_data_action", _SRC)
        # 保留分支中调用组件清理函数
        self.assertIn("remove_runtime_components", _SRC)
        # 组件清理函数遍历 lib chromium 两个目录
        self.assertIn('for comp in lib chromium', _SRC)
        self.assertIn('${TRIM_PKGVAR}/${comp}', _SRC)

    def test_user_data_never_removed_in_keep_mode(self):
        """保留模式不得触碰用户数据路径。"""
        # rm -rf 只允许出现在组件函数与全清分支；用户数据目录无 rm
        for forbidden in ("rm -rf \"${TRIM_PKGVAR}/accounts",
                          "rm -rf \"${TRIM_PKGVAR}/photos",
                          "rm -rf \"${TRIM_PKGVAR}/logs",
                          "rm -rf \"${TRIM_PKGVAR}/state.db",
                          "rm -rf \"${TRIM_PKGVAR}/secret.key",
                          "rm -rf \"${TRIM_PKGVAR}/config.json"):
            self.assertNotIn(forbidden, _SRC,
                             f"保留模式误删用户数据: {forbidden}")

    def test_full_cleanup_removes_pkgvar(self):
        """全清模式：PKGVAR 整目录删除（天然带走依赖组件）。"""
        self.assertIn('rm -rf "${TRIM_PKGVAR}"', _SRC)

    def test_both_modes_logged(self):
        """两分支都有日志留痕。"""
        self.assertIn("Data keep mode", _SRC)
        self.assertIn("Full cleanup mode", _SRC)
        self.assertIn("runtime component", _SRC)


if __name__ == "__main__":
    unittest.main()


# ---------------------------------------------------------------------------
# T68.4：upgrade_callback 组件清理（升级一致性）
# ---------------------------------------------------------------------------

_UP_CMD = Path(__file__).resolve().parent.parent / "cmd" / "upgrade_callback"
_UP_SRC = _UP_CMD.read_text(encoding="utf-8")


class TestUpgradeCallback(unittest.TestCase):

    def test_bash_syntax_valid(self):
        import shutil
        bash = shutil.which("bash")
        if bash is None:
            self.skipTest("无 bash 可用")
        r = subprocess.run([bash, "-n", str(_UP_CMD)],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, f"bash 语法错误: {r.stderr}")

    def test_upgrade_removes_runtime_components(self):
        """升级回调必须清 lib/ + chromium/（版本一致性重装）。"""
        self.assertIn('for comp in lib chromium', _UP_SRC)
        self.assertIn('${TRIM_PKGVAR}/${comp}', _UP_SRC)
        self.assertIn("version-consistent reinstall", _UP_SRC)

    def test_upgrade_never_removes_user_data(self):
        for forbidden in ("rm -rf \"${TRIM_PKGVAR}/accounts",
                          "rm -rf \"${TRIM_PKGVAR}/photos",
                          "rm -rf \"${TRIM_PKGVAR}/logs",
                          "rm -rf \"${TRIM_PKGVAR}/state.db",
                          "rm -rf \"${TRIM_PKGVAR}/config.json"):
            self.assertNotIn(forbidden, _UP_SRC,
                             f"升级流程误删用户数据: {forbidden}")

    def test_upgrade_keeps_ownership_fix_logic(self):
        """既有 chown 属主修正逻辑不被破坏。"""
        self.assertIn("chown", _UP_SRC)
        self.assertIn("mkdir -p \"${TRIM_PKGVAR}/logs\"", _UP_SRC)
        self.assertIn("mkdir -p \"${TRIM_PKGVAR}/photos\"", _UP_SRC)
