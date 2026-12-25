"""T66.7 浏览器登录组件 UI/API 测试。

前端静态断言：
1. 状态卡三态元素（badge/tip/actions/progress）
2. install 函数 + 轮询函数存在
3. 荣耀登录按钮文案改为「账密登录（设备指纹直登）」

后端 API：
4. browser_component_status 聚合结构（chromium/fingerprint/browser/queue）
5. browser_install 幂等（ready 时不再触发下载）
"""
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "app" / "server"))

_UI = Path(__file__).resolve().parent.parent / "app" / "ui"
_SRV = Path(__file__).resolve().parent.parent / "app" / "server"


class TestFrontendCard(unittest.TestCase):
    def setUp(self):
        self.src = (_UI / "js" / "platform-honor.js").read_text(encoding="utf-8")

    def test_status_card_elements(self):
        for el in ("honor-browser-state", "honor-browser-tip",
                   "honor-browser-actions", "honor-browser-progress",
                   "btn-browser-install"):
            self.assertIn(el, self.src, f"状态卡缺元素 {el}")

    def test_install_and_watch_functions(self):
        self.assertIn("async function honorInstallBrowser", self.src)
        self.assertIn("function honorWatchBrowserStatus", self.src)
        self.assertIn("async function honorRefreshBrowserCard", self.src)
        # 三态渲染
        self.assertIn('"badge ok"', self.src)
        self.assertIn('"badge warn"', self.src)
        self.assertIn('"badge off"', self.src)

    def test_login_card_copy_updated(self):
        self.assertIn("设备指纹直登", self.src)
        self.assertIn("honorWatchBrowserStatus()", self.src)

    def test_backend_routes(self):
        src = (_SRV / "server.py").read_text(encoding="utf-8")
        self.assertIn("/api/browser/status", src)
        self.assertIn("/api/browser/install", src)
        self.assertIn("browser_component_status", src)
        self.assertIn("browser_install", src)


class TestBackendApis(unittest.TestCase):
    def test_status_aggregation_shape(self):
        import scheduler as sched
        with patch.object(sched, "_get_fingerprint_cache") as gfc, \
                patch("chromium_dl.chromium_status",
                      return_value={"state": "ready", "size": 1}), \
                patch("pw_installer.pw_status",
                      return_value={"state": "installed", "version": "1.58.0"}):
            gfc.return_value = MagicMock(
                status=lambda: {"platforms": {"honor": {"len": 1500}}})
            mg = MagicMock()
            mg.pkgvar = Path(tempfile.mkdtemp())
            mg.app_config.settings = {}
            res = sched.SchedulerManager.browser_component_status(mg)
        self.assertIn("chromium", res)
        self.assertEqual(res["chromium"]["state"], "ready")
        self.assertIn("python_lib", res, "T67.3：状态聚合须含 pip 库态")
        self.assertEqual(res["python_lib"]["state"], "installed")
        self.assertIn("fingerprint", res)
        self.assertIn("browser", res)
        self.assertIn("queue", res)

    def test_install_idempotent_when_ready(self):
        import scheduler as sched
        with patch("chromium_dl.chromium_status",
                   return_value={"state": "ready"}), \
                patch("pw_installer.pw_status",
                      return_value={"state": "installed"}):
            mg = MagicMock()
            res = sched.SchedulerManager.browser_install(mg)
        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["state"], "ready")
        # 不应启动安装线程（无 download_chromium / ensure_installed 调用）
        with patch("chromium_dl.download_chromium") as dl, \
                patch("pw_installer.ensure_installed") as ei, \
                patch("chromium_dl.chromium_status",
                      return_value={"state": "ready"}), \
                patch("pw_installer.pw_status",
                      return_value={"state": "installed"}):
            mg2 = MagicMock()
            sched.SchedulerManager.browser_install(mg2)
        dl.assert_not_called()
        ei.assert_not_called()

    def test_install_triggers_download_when_missing(self):
        import scheduler as sched
        import time
        started = {"n": 0, "pip": 0}

        def fake_download(d):
            started["n"] += 1
            return Path(d) / "chromium-headless-shell-linux.zip"

        def fake_ensure(pkgvar):
            started["pip"] += 1
            return {"ok": True}

        with patch("chromium_dl.chromium_status",
                   return_value={"state": "not_installed"}), \
                patch("pw_installer.pw_status",
                      return_value={"state": "not_installed"}), \
                patch("chromium_dl.download_chromium",
                      side_effect=fake_download), \
                patch("pw_installer.ensure_installed",
                      side_effect=fake_ensure):
            mg = MagicMock()
            mg.pkgvar = Path(tempfile.mkdtemp())
            res = sched.SchedulerManager.browser_install(mg)
            # 等待必须在 patch 生效期内（with 内）——worker 的 chromium 段是
            # 函数内 from-import，with 退出后跑会命中真函数（网络探测）
            deadline = time.monotonic() + 5
            while (started["pip"] == 0 or started["n"] == 0) \
                    and time.monotonic() < deadline:
                time.sleep(0.05)
        self.assertEqual(res["state"], "installing", "T67.3 两段安装触发态")
        self.assertEqual(started["pip"], 1, "应先触发 pip 安装")
        self.assertEqual(started["n"], 1, "pip 成功后应触发 Chromium 下载")


if __name__ == "__main__":
    unittest.main()


# ---------------------------------------------------------------------------
# T68.3：stale 重装编排 + UI 文案
# ---------------------------------------------------------------------------

class TestStaleReinstall(unittest.TestCase):
    def test_stale_triggers_purge_and_reinstall(self):
        """stale → worker 先清 lib/chromium 再两段重装。"""
        import scheduler as sched
        import time
        from tempfile import mkdtemp
        import shutil as _shutil
        pkgvar = Path(mkdtemp(prefix="t683-"))
        self.addCleanup(_shutil.rmtree, pkgvar, ignore_errors=True)
        # 造 stale 现场：组件目录存在 + 不匹配指纹
        (pkgvar / "lib" / "site-packages" / "playwright").mkdir(parents=True)
        (pkgvar / "lib" / "site-packages" / "playwright"
         / "__init__.py").write_text("")
        (pkgvar / "chromium").mkdir()
        # 用户数据（不得被清）
        (pkgvar / "accounts").mkdir()
        (pkgvar / "photos").mkdir()
        (pkgvar / "logs").mkdir()
        (pkgvar / "state.db").write_text("user data")

        events = {"purge_seen_lib": False, "purge_seen_chromium": False,
                  "pip": 0, "dl": 0}

        def fake_ensure(p):
            events["pip"] += 1
            return {"ok": True}

        def fake_dl(d):
            events["dl"] += 1
            return Path(d) / "x.zip"

        with patch("chromium_dl.chromium_status",
                   return_value={"state": "stale"}), \
                patch("pw_installer.pw_status",
                      return_value={"state": "stale"}), \
                patch("pw_installer.ensure_installed", fake_ensure), \
                patch("chromium_dl.download_chromium", fake_dl):
            class _M:
                def __init__(self, pv):
                    self.pkgvar = pv

                def _chromium_dir(self):
                    return self.pkgvar / "chromium"
            res = sched.SchedulerManager.browser_install(_M(pkgvar))
            # 等待必须在 patch 生效期内（with 内）——否则线程跑到真函数
            deadline = time.monotonic() + 5
            while events["pip"] == 0 and time.monotonic() < deadline:
                time.sleep(0.05)
        self.assertTrue(res["stale"])
        self.assertEqual(res["state"], "reinstalling")
        self.assertGreaterEqual(events["pip"], 1, "应触发 pip 重装")
        # pip 已触发 → purge 必然已在其之前完成（worker 内顺序执行）
        # 注意：fake_ensure 不真装 lib，此处校验 purge 效果
        self.assertFalse((pkgvar / "lib" / "site-packages").exists()
                         or events["pip"] == 0,
                         "stale 重装前应清空 lib")
        self.assertFalse((pkgvar / "chromium").exists(),
                         "stale 重装前应清空 chromium")
        self.assertTrue((pkgvar / "accounts").exists(), "用户数据不得删除")
        self.assertTrue((pkgvar / "photos").exists(), "照片目录不得删除")
        self.assertTrue((pkgvar / "logs").exists(), "日志目录不得删除")
        self.assertTrue((pkgvar / "state.db").exists(), "数据库不得删除")

    def test_ui_stale_copy(self):
        src = (_UI / "js" / "platform-honor.js").read_text(encoding="utf-8")
        self.assertIn('"需更新"', src, "状态卡缺 stale 黄牌态")
        self.assertIn("组件版本", src, "stale 文案缺失")

    def test_matched_still_skips(self):
        """指纹匹配（installed+ready）仍然跳过重装。"""
        import scheduler as sched
        with patch("chromium_dl.chromium_status",
                   return_value={"state": "ready"}), \
                patch("pw_installer.pw_status",
                      return_value={"state": "installed"}):
            mg = MagicMock()
            res = sched.SchedulerManager.browser_install(mg)
        self.assertEqual(res["state"], "ready")
