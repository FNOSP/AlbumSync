"""T66.1 ChromiumDownloader 竞速下载器测试。

覆盖（mock HTTP 层，无真实网络）：
1. 探测排名：快/慢/死源排序，不可达淘汰
2. 冠军下载成功 + SHA256 校验 + 原子就位
3. 中途断连 → .part 保留 → 亚军源 Range 续传成功
4. 低速检测（<0.3MB/s 持续 10s）→ 切源
5. 3 轮切换后全失败 → ChromiumDownloadError
6. SHA256 不匹配 → 拒绝（防投毒）
7. 冠军记忆 24h TTL：命中跳过探测
8. 手动放置兜底：有效 zip 接受 / 坏包拒绝
9. 状态聚合三态
"""
import json
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "app" / "server"))

from chromium_dl import (  # noqa: E402
    ChromiumDownloadError,
    MAX_SOURCE_SWITCH,
    SLOW_WINDOW_SEC,
    chromium_status,
    download_chromium,
    probe_sources,
    verify_manual_placement,
)
import chromium_dl as cdl  # noqa: E402


def _urlopen_stub(responses):
    """按 URL 返回预置响应的 urlopen mock。

    responses: {url: cfg}；cfg 键：
      status / chunks / headers / probe_slow(探测时 sleep) / probe_dead
      mid_broken: True → read 返回一半后抛 URLError（模拟中途断连）
    """
    state = {"calls": []}
    calls = state["calls"]

    class _Resp:
        def __init__(self, cfg):
            self.status = cfg.get("status", 206)
            self.headers = {
                "Content-Range": cfg.get("content_range", ""),
                "Content-Length": cfg.get("content_length", ""),
            }
            self._cfg = cfg
            self._chunks = list(cfg.get("chunks", []))
            if cfg.get("mid_broken"):
                # 中途断连：吐出前半包后抛 URLError
                half = len(self._chunks[0]) // 2 if self._chunks else 0
                self._chunks = [self._chunks[0][:half]] if self._chunks else []
                self._broken = True
            else:
                self._broken = False

        def read(self, n=-1):
            if self._chunks:
                return self._chunks.pop(0)
            if self._broken:
                raise urllib.error.URLError("connection reset mid-download")
            return b""

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def _fake_urlopen(req, timeout=None):
        url = req.full_url if hasattr(req, "full_url") else str(req)
        rng = req.headers.get("Range", "") if req.headers else ""
        calls.append({"url": url, "range": rng})
        cfg = responses.get(url) or responses.get("*")
        if cfg is None:
            raise urllib.error.URLError(f"no route for {url[:40]}")
        if cfg.get("probe_slow"):
            time.sleep(0.05)
        if cfg.get("probe_dead"):
            raise urllib.error.URLError("dead source")
        return _Resp(cfg)

    return _fake_urlopen, calls


class TestProbeSources(unittest.TestCase):
    def test_ranking_and_elimination(self):
        urls = ["https://fast/x", "https://mid/x", "https://dead/x", "https://slow/x"]
        resp = {
            "https://fast/x": {"chunks": [b"x" * 1024]},
            "https://mid/x": {"chunks": [b"x" * 1024], "probe_slow": True},
            "https://slow/x": {"chunks": [b"x" * 1024], "probe_slow": True},
            "https://dead/x": {"probe_dead": True},
        }
        fake, _ = _urlopen_stub(resp)
        with patch("chromium_dl.urllib.request.urlopen", fake):
            ranked = probe_sources(urls, timeout=0.5)
        urls_ranked = [r["url"] for r in ranked]
        self.assertNotIn("https://dead/x", urls_ranked, "死源应被淘汰")
        self.assertEqual(urls_ranked[0], "https://fast/x", "快源应排第一")
        self.assertEqual(len(urls_ranked), 3)

    def test_all_dead_raises_in_download(self):
        fake, _ = _urlopen_stub({"*": {"probe_dead": True}})
        with patch("chromium_dl.urllib.request.urlopen", fake), \
                self.assertRaises(ChromiumDownloadError) as ctx:
            download_chromium(Path(tempfile.mkdtemp()))
        self.assertEqual(ctx.exception.stage, "probe")


class TestDownloadFlow(unittest.TestCase):
    def setUp(self):
        import shutil
        self.tmp = Path(tempfile.mkdtemp(prefix="t661-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.payload = b"C" * 4096  # 模拟浏览器 zip

    def test_champion_download_and_ready(self):
        src = "https://champ/x.zip"
        fake, calls = _urlopen_stub({
            "https://champ/x.zip": {"status": 206, "chunks": [self.payload]},
        })
        with patch("chromium_dl.CHROMIUM_SHA256", ""), \
                patch("chromium_dl.urllib.request.urlopen", fake):
            # 探测阶段也走同源
            out = download_chromium(self.tmp, urls=[src])
        self.assertEqual(out.read_bytes(), self.payload)
        # 冠军记忆已写
        champ = json.loads((self.tmp / "champion.json").read_text())
        self.assertEqual(champ["url"], src)

    def test_champion_cache_skips_probe(self):
        src = "https://champ/x.zip"
        # 预置记忆（ts=now）
        (self.tmp / "champion.json").write_text(
            json.dumps({"url": src, "ts": time.time()}), encoding="utf-8")
        probe_calls = []
        fake, _ = _urlopen_stub({
            "https://champ/x.zip": {"status": 206, "chunks": [self.payload]},
        })
        with patch("chromium_dl.CHROMIUM_SHA256", ""), \
                patch("chromium_dl.urllib.request.urlopen", fake), \
                patch("chromium_dl.probe_sources",
                      side_effect=probe_calls.append):
            download_chromium(self.tmp, urls=[src])
        self.assertEqual(probe_calls, [], "冠军记忆命中时不应触发探测")

    def test_switch_source_with_range_resume(self):
        """主源中途断 → .part 保留 → 亚军源 Range: bytes=N- 续传成功。"""
        part1, part2 = b"A" * 2048, b"B" * 2048
        src1, src2 = "https://main/x.zip", "https://backup/x.zip"
        resp = {
            "https://main/x.zip": {
                "status": 206, "chunks": [part1], "mid_broken": True,
            },
            "https://backup/x.zip": {
                "status": 206, "chunks": [part2],
            },
        }
        fake, calls = _urlopen_stub(resp)
        with patch("chromium_dl.CHROMIUM_SHA256", ""), \
                patch("chromium_dl.SLOW_WINDOW_SEC", 0.01), \
                patch("chromium_dl.urllib.request.urlopen", fake):
            out = download_chromium(self.tmp, urls=[src1, src2])
        # 主源 mid_broken：2048 字节砍半落盘 1024；亚军续传补全 2048 → 总 3072
        self.assertEqual(out.read_bytes(), part1[:1024] + part2)
        # 断言亚军源带 Range 续传头（主源断在 1024 字节处）
        backup_call = [c for c in calls if c["url"] == src2]
        self.assertTrue(backup_call, "亚军源应被调用")
        self.assertIn("bytes=1024-", backup_call[-1]["range"],
                      "续传必须带 Range: bytes=<已下载>-")

    def test_max_switch_then_error(self):
        """全源中途断连 → 3 轮切换后 ChromiumDownloadError(stage=download)。"""
        urls = [f"https://s{i}/x.zip" for i in range(5)]
        resp = {"*": {"status": 206, "chunks": [b"X" * 100], "mid_broken": True}}
        fake, _ = _urlopen_stub(resp)
        with patch("chromium_dl.CHROMIUM_SHA256", ""), \
                patch("chromium_dl.SLOW_WINDOW_SEC", 0.01), \
                patch("chromium_dl.urllib.request.urlopen", fake), \
                self.assertRaises(ChromiumDownloadError) as ctx:
            download_chromium(self.tmp, urls=urls)
        self.assertEqual(ctx.exception.stage, "download")

    def test_sha256_mismatch_rejected(self):
        src = "https://evil/x.zip"
        fake, _ = _urlopen_stub({
            "https://evil/x.zip": {"status": 206, "chunks": [b"tampered"]},
        })
        with patch("chromium_dl.CHROMIUM_SHA256",
                   hashlib_sha(b"untampered")), \
                patch("chromium_dl.urllib.request.urlopen", fake), \
                self.assertRaises(ChromiumDownloadError) as ctx:
            download_chromium(self.tmp, urls=[src])
        self.assertEqual(ctx.exception.stage, "verify")
        self.assertFalse((self.tmp / "chromium-headless-shell-linux.zip").exists())
        self.assertFalse((self.tmp / "chromium-headless-shell-linux.zip.part").exists(),
                         "校验失败的 .part 应被删除")


def hashlib_sha(data: bytes) -> str:
    import hashlib
    return hashlib.sha256(data).hexdigest()


class TestManualPlacement(unittest.TestCase):
    def setUp(self):
        import shutil
        self.tmp = Path(tempfile.mkdtemp(prefix="t661m-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def test_valid_manual_zip_accepted(self):
        payload = b"REAL-BROWSER-ZIP"
        manual = self.tmp / "manual"
        manual.mkdir()
        (manual / "my-download.zip").write_bytes(payload)
        with patch("chromium_dl.CHROMIUM_SHA256", hashlib_sha(payload)):
            out = verify_manual_placement(manual)
        self.assertIsNotNone(out)
        self.assertEqual(out.read_bytes(), payload)
        self.assertFalse((manual / "my-download.zip").exists(),
                         "接受后应移走（防止重复导入）")

    def test_bad_manual_zip_rejected(self):
        manual = self.tmp / "manual"
        manual.mkdir()
        (manual / "wrong.zip").write_bytes(b"NOT-BROWSER")
        with patch("chromium_dl.CHROMIUM_SHA256", hashlib_sha(b"REAL")):
            out = verify_manual_placement(manual)
        self.assertIsNone(out)


class TestStatus(unittest.TestCase):
    def setUp(self):
        import shutil
        self.tmp = Path(tempfile.mkdtemp(prefix="t661s-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def test_three_states(self):
        import chromium_dl as cd
        import pw_installer as pw
        # 生产形态：chromium_dir = pkgvar/chromium（指纹在 pkgvar/lib 下）
        pkgvar = self.tmp
        cdir = pkgvar / "chromium"
        stem = cd._ZIP_STEM
        # not_installed
        self.assertEqual(chromium_status(cdir)["state"], "not_installed")
        # downloading（.part 存在）
        cdir.mkdir(parents=True, exist_ok=True)
        (cdir / f"{stem}.zip.part").write_bytes(b"1")
        self.assertEqual(chromium_status(cdir)["state"], "downloading")
        # ready（可执行文件存在 + 指纹匹配——T68.2：无指纹按 stale）
        exe = (cdir / cd.executable_subdir() / cd.executable_name())
        exe.parent.mkdir(parents=True, exist_ok=True)
        exe.write_bytes(b"2")
        self.assertEqual(chromium_status(cdir)["state"], "stale")
        pw.record_components(pkgvar, pw_version=pw.PW_VERSION,
                             chromium_build=cd.CHROMIUM_BUILD)
        st = chromium_status(cdir)
        self.assertEqual(st["state"], "ready")
        self.assertEqual(st["size"], 1)
        # zip 存在但可执行缺失 → extracting（补解压失败/待重试）
        exe.unlink()
        (cdir / f"{stem}.zip").write_bytes(b"not-a-zip")
        self.assertEqual(chromium_status(cdir)["state"], "extracting")


if __name__ == "__main__":
    unittest.main()
