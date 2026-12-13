#!/usr/bin/env python3
"""cmd/main 环境变量透传测试（T49.9）。

运行：PYTHONPATH=app/server python3 -m unittest tests.test_cmd_main_env -v
确保 fnOS 注入的开放 API token 与授权路径透传给降权后的服务进程。
"""
from __future__ import annotations

import unittest
from pathlib import Path

MAIN = Path(__file__).resolve().parent.parent / "cmd" / "main"


class TestCmdMainEnvPassthrough(unittest.TestCase):
    def setUp(self):
        self.src = MAIN.read_text(encoding="utf-8")

    def test_api_token_passthrough(self):
        # T49.9：TRIM_API_TOKEN 必须在 runuser env 白名单里透传，否则服务端无法调 apiscope
        self.assertIn("TRIM_API_TOKEN=\"${TRIM_API_TOKEN:-}\"", self.src)

    def test_accessible_paths_passthrough(self):
        # 授权路径作为 API 失败时的兜底数据源同样透传
        self.assertIn("TRIM_DATA_ACCESSIBLE_PATHS=\"${TRIM_DATA_ACCESSIBLE_PATHS:-}\"", self.src)

    def test_token_not_logged(self):
        # token 值绝不写日志（只允许透传，不 log_msg token）
        lines = [l for l in self.src.splitlines()
                 if "log_msg" in l and "TRIM_API_TOKEN" in l and "${TRIM_API_TOKEN}" in l]
        self.assertEqual(lines, [], "不得把 token 值写入日志")

    def test_runuser_env_block_present(self):
        self.assertIn("runuser -u", self.src)
        self.assertIn("-- env", self.src)


if __name__ == "__main__":
    unittest.main()
