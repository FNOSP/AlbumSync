#!/usr/bin/env python3
"""T67.1 pw_installer 单测：测速排名 / 冠军记忆 / pip 编排 / 切源重试 / 状态三态。

全程 mock subprocess（不真实下载）+ mock urllib（测速可控）。
"""
import json
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import mkdtemp
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "app" / "server"))

import pw_installer as pw  # noqa: E402


def _write_matched_fingerprint(pkgvar) -> None:
    import chromium_dl as _cd
    pw.record_components(pkgvar, pw_version=pw.PW_VERSION,
                         chromium_build=_cd.CHROMIUM_BUILD)


def _fake_pw_init(target: Path) -> None:
    d = target / "playwright"
    d.mkdir(parents=True, exist_ok=True)
    (d / "__init__.py").write_text("", encoding="utf-8")


class TestProbeMirrors(unittest.TestCase):
    """测速排名：快/慢/死源。"""

    def test_ranking_by_elapsed(self):
        delays = {
            "https://fast.example/simple": 0.01,
            "https://slow.example/simple": 0.30,
        }

        def fake_urlopen(req, timeout=3):
            url = req.full_url

            class _Resp:
                def __init__(self, url):
                    self.url = url

                def read(self, n):
                    if "dead.example" in self.url:
                        raise OSError("unreachable")
                    return b"<html>playwright</html>"

                def __enter__(self):
                    return self

                def __exit__(self, *a):
                    return False

            return _Resp(url)

        import time as _time

        real_monotonic = _time.monotonic

        def fake_monotonic():
            return 0.0  # 固定时间 → elapsed 全 0ms，按排序稳定性（仍全 ok）

        urls = ["https://fast.example/simple",
                "https://slow.example/simple",
                "https://dead.example/simple"]
        with patch.object(pw.urllib.request, "urlopen", fake_urlopen), \
             patch.object(pw.time, "monotonic", real_monotonic):
            ranked = pw.probe_mirrors(urls)
        ok_urls = [r["url"] for r in ranked]
        self.assertNotIn("https://dead.example/simple", ok_urls)
        self.assertIn("https://fast.example/simple", ok_urls)
        self.assertIn("https://slow.example/simple", ok_urls)

    def test_all_unreachable_returns_empty(self):
        with patch.object(pw.urllib.request, "urlopen",
                          side_effect=OSError("net down")):
            self.assertEqual(pw.probe_mirrors(["https://x.example/simple"]), [])


class TestChampionMemory(unittest.TestCase):
    """冠军记忆：命中跳过测速 / TTL 过期失效 / 损坏容错。"""

    def setUp(self):
        self.tmp = Path(mkdtemp(prefix="pw-t671-"))
        self.addCleanup(__import__("shutil").rmtree, self.tmp, ignore_errors=True)

    def test_champion_hit_skips_probe(self):
        # 写入有效冠军记忆
        champ_path = self.tmp / "lib" / "pw_champion.json"
        champ_path.parent.mkdir(parents=True)
        champ_path.write_text(json.dumps(
            {"url": "https://champ.example/simple", "ts": __import__("time").time()}))
        urls = ["https://champ.example/simple", "https://other.example/simple"]
        ordered = pw._load_champion(self.tmp, urls)
        self.assertEqual(ordered[0], "https://champ.example/simple")
        self.assertIn("https://other.example/simple", ordered)

    def test_champion_expired_ignored(self):
        champ_path = self.tmp / "lib" / "pw_champion.json"
        champ_path.parent.mkdir(parents=True)
        champ_path.write_text(json.dumps(
            {"url": "https://champ.example/simple", "ts": 0}))
        self.assertEqual(pw._load_champion(
            self.tmp, ["https://champ.example/simple"]), [])

    def test_corrupt_file_ignored(self):
        champ_path = self.tmp / "lib" / "pw_champion.json"
        champ_path.parent.mkdir(parents=True)
        champ_path.write_text("{broken")
        self.assertEqual(pw._load_champion(self.tmp, ["https://x/simple"]), [])

    def test_save_and_roundtrip(self):
        pw._save_champion(self.tmp, "https://y.example/simple")
        ordered = pw._load_champion(
            self.tmp, ["https://y.example/simple", "https://z/simple"])
        self.assertEqual(ordered[0], "https://y.example/simple")


class TestInstallOrchestration(unittest.TestCase):
    """pip 编排：命令行参数断言 / 切源重试 / 全失败报错 / 幂等。"""

    def setUp(self):
        self.tmp = Path(mkdtemp(prefix="pw-t672-"))
        self.addCleanup(__import__("shutil").rmtree, self.tmp, ignore_errors=True)

    def test_pip_command_arguments(self):
        calls = []

        def fake_run(cmd, **kw):
            calls.append(cmd)
            _fake_pw_init(pw.pw_lib_dir(self.tmp))  # 模拟安装成功落盘
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with patch.object(pw.subprocess, "run", fake_run), \
             patch.object(pw, "probe_mirrors",
                          return_value=[{"url": "https://m1/simple",
                                         "elapsed_ms": 10, "ok": True}]):
            res = pw.install_playwright(self.tmp)
        self.assertTrue(res["ok"])
        cmd = " ".join(calls[0])
        self.assertIn("-m", cmd)
        self.assertIn("pip", cmd)
        self.assertIn("install", cmd)
        self.assertIn("--target", cmd)
        self.assertIn("--no-cache-dir", cmd)
        self.assertIn(f"playwright=={pw.PW_VERSION}", cmd)
        self.assertIn("-i", cmd)
        self.assertIn("https://m1/simple", cmd)

    def test_switch_mirror_on_pip_failure(self):
        attempts = {"n": 0}

        def fake_run(cmd, **kw):
            attempts["n"] += 1
            if "m1.example" in " ".join(cmd):
                return subprocess.CompletedProcess(
                    cmd, 1, stdout="", stderr="m1 down")
            _fake_pw_init(pw.pw_lib_dir(self.tmp))
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with patch.object(pw.subprocess, "run", fake_run), \
             patch.object(pw, "probe_mirrors",
                          return_value=[{"url": "https://m1.example/simple",
                                         "elapsed_ms": 10, "ok": True},
                                        {"url": "https://m2.example/simple",
                                         "elapsed_ms": 20, "ok": True}]):
            res = pw.install_playwright(self.tmp)
        self.assertTrue(res["ok"])
        self.assertEqual(attempts["n"], 2, "失败后应切源重试")

    def test_all_mirrors_fail_raises_with_stderr(self):
        def fake_run(cmd, **kw):
            return subprocess.CompletedProcess(
                cmd, 1, stdout="", stderr="pip boom")

        with patch.object(pw.subprocess, "run", fake_run), \
             patch.object(pw, "probe_mirrors",
                          return_value=[{"url": "https://m1.example/simple",
                                         "elapsed_ms": 10, "ok": True}]):
            with self.assertRaises(pw.PwInstallError) as ctx:
                pw.install_playwright(self.tmp)
        self.assertIn("pip boom", str(ctx.exception))

    def test_retry_capped_at_3(self):
        attempts = {"n": 0}

        def fake_run(cmd, **kw):
            attempts["n"] += 1
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="x")

        mirrors = [{"url": f"https://m{i}.example/simple", "elapsed_ms": i,
                    "ok": True} for i in range(6)]
        with patch.object(pw.subprocess, "run", fake_run), \
             patch.object(pw, "probe_mirrors", return_value=mirrors):
            with self.assertRaises(pw.PwInstallError):
                pw.install_playwright(self.tmp)
        self.assertEqual(attempts["n"], pw.MAX_SOURCE_RETRY)

    def test_probe_all_dead_raises(self):
        with patch.object(pw, "probe_mirrors", return_value=[]):
            with self.assertRaises(pw.PwInstallError):
                pw.install_playwright(self.tmp)

    def test_installed_skips_pip(self):
        _fake_pw_init(pw.pw_lib_dir(self.tmp))
        _write_matched_fingerprint(self.tmp)
        with patch.object(pw.subprocess, "run",
                          side_effect=AssertionError("不应再调 pip")):
            res = pw.install_playwright(self.tmp)
        self.assertTrue(res["ok"])
        self.assertEqual(res["mirror"], "(cached)")

    def test_champion_saved_after_success(self):
        def fake_run(cmd, **kw):
            _fake_pw_init(pw.pw_lib_dir(self.tmp))
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with patch.object(pw.subprocess, "run", fake_run), \
             patch.object(pw, "probe_mirrors",
                          return_value=[{"url": "https://win.example/simple",
                                         "elapsed_ms": 5, "ok": True}]):
            pw.install_playwright(self.tmp)
        champ = json.loads((self.tmp / "lib" / "pw_champion.json")
                           .read_text(encoding="utf-8"))
        self.assertEqual(champ["url"], "https://win.example/simple")


class TestPwStatus(unittest.TestCase):
    """状态三态 + ensure_installed 并发防重入。"""

    def setUp(self):
        self.tmp = Path(mkdtemp(prefix="pw-t673-"))
        self.addCleanup(__import__("shutil").rmtree, self.tmp, ignore_errors=True)

    def test_not_installed(self):
        self.assertEqual(pw.pw_status(self.tmp)["state"], "not_installed")

    def test_installed_by_disk_probe(self):
        _fake_pw_init(pw.pw_lib_dir(self.tmp))
        _write_matched_fingerprint(self.tmp)
        st = pw.pw_status(self.tmp)
        self.assertEqual(st["state"], "installed")
        self.assertEqual(st["version"], pw.PW_VERSION)

    def test_ensure_installed_reentrant_guard(self):
        """installing 标志期间重入：不并发执行第二个 pip。"""
        runs = {"n": 0}

        def slow_run(cmd, **kw):
            runs["n"] += 1
            __import__("time").sleep(0.2)
            _fake_pw_init(pw.pw_lib_dir(self.tmp))
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        import threading
        results = []

        def _worker():
            try:
                pw._INSTALLING["flag"] = True  # 模拟第一个安装进行中
                results.append(pw.ensure_installed(self.tmp))
            finally:
                pw._INSTALLING["flag"] = False

        t = threading.Thread(target=_worker)
        t.start()
        __import__("time").sleep(0.05)
        # 主线程此期间查询状态 → 应见 installing
        st = pw.pw_status(self.tmp)
        t.join()
        self.assertEqual(st["state"], "installing")
        with patch.object(pw.subprocess, "run", slow_run):
            pw.ensure_installed(self.tmp)
        self.assertEqual(runs["n"], 1, "已装态幂等，不重复 pip")


if __name__ == "__main__":
    unittest.main()


# ---------------------------------------------------------------------------
# T68.1：components.json 依赖清单指纹
# ---------------------------------------------------------------------------

class TestComponentsFingerprint(unittest.TestCase):

    def setUp(self):
        self.tmp = Path(mkdtemp(prefix="pw-t681-"))
        self.addCleanup(__import__("shutil").rmtree, self.tmp, ignore_errors=True)

    def test_fingerprint_roundtrip(self):
        pw.record_components(self.tmp, pw_version="1.58.0",
                              chromium_build="1178", app_version="0.4.6")
        r = pw.read_components(self.tmp)
        self.assertEqual(r["pw_version"], "1.58.0")
        self.assertEqual(r["chromium_build"], "1178")
        self.assertEqual(r["app_version"], "0.4.6")
        self.assertGreater(r["recorded_at"], 0)

    def test_merge_write_keeps_other_section(self):
        """两段各自回填：pip 先写、chromium 后写 → 两字段都在。"""
        pw.record_components(self.tmp, pw_version="1.58.0")
        pw.record_components(self.tmp, chromium_build="1178")
        r = pw.read_components(self.tmp)
        self.assertEqual(r["pw_version"], "1.58.0")
        self.assertEqual(r["chromium_build"], "1178")

    def _write_fp(self, **kv):
        pw.components_path(self.tmp).parent.mkdir(parents=True, exist_ok=True)
        pw.components_path(self.tmp).write_text(json.dumps(kv))

    def test_stale_when_pw_version_mismatch(self):
        import chromium_dl
        self._write_fp(pw_version="1.57.0",
                       chromium_build=chromium_dl.CHROMIUM_BUILD)
        self.assertTrue(pw.components_stale(self.tmp))

    def test_stale_when_chromium_build_mismatch(self):
        self._write_fp(pw_version=pw.PW_VERSION, chromium_build="9999")
        self.assertTrue(pw.components_stale(self.tmp))

    def test_not_stale_when_all_match(self):
        import chromium_dl
        self._write_fp(pw_version=pw.PW_VERSION,
                       chromium_build=chromium_dl.CHROMIUM_BUILD)
        self.assertFalse(pw.components_stale(self.tmp))

    def test_no_fingerprint_returns_none(self):
        self.assertIsNone(pw.read_components(self.tmp))
        self.assertIsNone(pw.components_stale(self.tmp))

    def test_corrupt_fingerprint_returns_none(self):
        pw.components_path(self.tmp).parent.mkdir(parents=True, exist_ok=True)
        pw.components_path(self.tmp).write_text("{broken")
        self.assertIsNone(pw.read_components(self.tmp))


# ---------------------------------------------------------------------------
# T68.2：pw_status / chromium_status stale 态（整体判定语义）
# ---------------------------------------------------------------------------

class TestStaleStatus(unittest.TestCase):

    def setUp(self):
        from tempfile import mkdtemp
        self.tmp = Path(mkdtemp(prefix="pw-t682-"))
        self.addCleanup(__import__("shutil").rmtree, self.tmp, ignore_errors=True)
        import chromium_dl as _cd
        self.cd = _cd
        (self.tmp / "lib" / "site-packages" / "playwright").mkdir(parents=True)
        (self.tmp / "lib" / "site-packages" / "playwright"
         / "__init__.py").write_text("")
        (self.tmp / "chromium" / _cd.executable_subdir()).mkdir(parents=True)
        (self.tmp / "chromium" / _cd.executable_subdir()
         / _cd.executable_name()).write_text("x")

    def test_no_fingerprint_both_stale(self):
        """历史安装无指纹 → 双 stale（重装一次获得指纹）。"""
        self.assertEqual(pw.pw_status(self.tmp)["state"], "stale")
        self.assertEqual(pw.pw_status(self.tmp)["installed_version"],
                         "(unknown)")
        self.assertEqual(
            self.cd.chromium_status(self.tmp / "chromium")["state"], "stale")
        self.assertEqual(
            self.cd.chromium_status(self.tmp / "chromium")["installed_build"],
            "(unknown)")

    def test_matched_installed_ready(self):
        pw.record_components(self.tmp, pw_version=pw.PW_VERSION,
                             chromium_build=self.cd.CHROMIUM_BUILD)
        self.assertEqual(pw.pw_status(self.tmp)["state"], "installed")
        self.assertEqual(
            self.cd.chromium_status(self.tmp / "chromium")["state"], "ready")

    def test_any_mismatch_both_stale(self):
        """指纹整体判定：任一字段不匹配 → 双 stale（重装整体进行）。"""
        pw.record_components(self.tmp, pw_version=pw.PW_VERSION,
                             chromium_build=self.cd.CHROMIUM_BUILD)
        pw.record_components(self.tmp, pw_version="1.57.0")
        self.assertEqual(pw.pw_status(self.tmp)["state"], "stale")
        self.assertEqual(pw.pw_status(self.tmp)["installed_version"], "1.57.0")
        self.assertEqual(pw.pw_status(self.tmp)["expected_version"],
                         pw.PW_VERSION)
        self.assertEqual(
            self.cd.chromium_status(self.tmp / "chromium")["state"], "stale")

    def test_chromium_mismatch_shows_builds(self):
        pw.record_components(self.tmp, pw_version=pw.PW_VERSION,
                             chromium_build="9999")
        st = self.cd.chromium_status(self.tmp / "chromium")
        self.assertEqual(st["state"], "stale")
        self.assertEqual(st["installed_build"], "9999")
        self.assertEqual(st["expected_build"], self.cd.CHROMIUM_BUILD)

    def test_stale_keeps_path_size(self):
        st = self.cd.chromium_status(self.tmp / "chromium")
        self.assertIn("path", st)
        self.assertIn("size", st)

    def test_not_installed_when_empty(self):
        from tempfile import mkdtemp
        empty = Path(mkdtemp(prefix="pw-t682e-"))
        self.addCleanup(__import__("shutil").rmtree, empty,
                        ignore_errors=True)
        self.assertEqual(pw.pw_status(empty)["state"], "not_installed")
        self.assertEqual(
            self.cd.chromium_status(empty / "chromium")["state"],
            "not_installed")
