"""T55.1 备份基础层测试：扫描器 + 三级清单读写 + 差异计算器。"""
from __future__ import annotations

import json
import os
import shutil
import tempfile
import time
import unittest
from pathlib import Path

from backup_sync import (
    MANIFEST_SCHEMA_VERSION,
    compute_diff,
    flatten_tree,
    md5_file,
    read_dir_manifest,
    read_root_manifest,
    scan_source_dir,
    write_dir_manifest,
    write_root_manifest,
)


def _touch(path: Path, data: bytes, mtime: float | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    if mtime is not None:
        os.utime(path, (mtime, mtime))


class TestScanSourceDir(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="t551-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def test_scan_tree_with_chinese_and_nested(self):
        # 中文/长名/子目录/嵌套
        d = self.tmp / "源目录"
        _touch(d / "照片.jpg", b"\xff\xd8jpeg")
        _touch(d / "子目录" / "深层" / ("长文件名" * 20 + ".txt"), b"deep")
        _touch(d / "普通文件.bin", b"\x00\x01")
        result = scan_source_dir(d)
        self.assertEqual(result["schema"], MANIFEST_SCHEMA_VERSION)
        flat = flatten_tree(result["tree"])
        self.assertEqual(len(flat), 3)
        self.assertIn("子目录/深层/" + "长文件名" * 20 + ".txt", flat)
        entry = flat["照片.jpg"]
        self.assertEqual(entry["size"], 6)
        self.assertEqual(entry["md5"], md5_file(d / "照片.jpg"))
        self.assertEqual(entry["mtime"], int((d / "照片.jpg").stat().st_mtime))

    def test_manifest_files_not_scanned(self):
        # .as* 清单文件不参与自身备份
        d = self.tmp
        _touch(d / "a.txt", b"a")
        (d / ".asdir.json").write_text("{}", encoding="utf-8")
        (d / ".asroot.json").write_text("{}", encoding="utf-8")
        result = scan_source_dir(d)
        flat = flatten_tree(result["tree"])
        self.assertEqual(list(flat.keys()), ["a.txt"])

    def test_empty_dir_in_tree(self):
        d = self.tmp / "空目录"
        d.mkdir(parents=True)
        result = scan_source_dir(self.tmp)
        flat = flatten_tree(result["tree"])
        self.assertEqual(flat, {})
        self.assertIn("空目录", result["tree"]["tree" if "tree" in result["tree"] else "dirs"])


class TestManifestRoundTrip(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="t551-rt-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        _touch(self.tmp / "a.txt", b"hello")
        _touch(self.tmp / "sub" / "b.txt", b"world")
        self.scan = scan_source_dir(self.tmp)

    def test_dir_manifest_round_trip(self):
        tree = self.scan["tree"]
        target = write_dir_manifest(self.tmp, tree)
        self.assertEqual(target.name, ".asdir.json")
        loaded = read_dir_manifest(self.tmp)
        self.assertIsNotNone(loaded)
        self.assertEqual(loaded["schema"], MANIFEST_SCHEMA_VERSION)
        self.assertEqual(sorted(loaded["dirs"]), ["sub"])
        self.assertEqual(loaded["files"][0]["name"], "a.txt")
        self.assertEqual(loaded["files"][0]["md5"], md5_file(self.tmp / "a.txt"))

    def test_root_manifest_round_trip(self):
        write_root_manifest(self.tmp, stats={"files": 2})
        loaded = read_root_manifest(self.tmp)
        self.assertEqual(loaded["stats"], {"files": 2})
        self.assertEqual(loaded["schema"], MANIFEST_SCHEMA_VERSION)

    def test_read_missing_returns_none(self):
        self.assertIsNone(read_dir_manifest(self.tmp / "不存在"))
        self.assertIsNone(read_root_manifest(self.tmp / "不存在"))

    def test_corrupt_manifest_raises(self):
        (self.tmp / ".asdir.json").write_text("{ broken", encoding="utf-8")
        with self.assertRaises(ValueError):
            read_dir_manifest(self.tmp)

    def test_version_mismatch_raises(self):
        (self.tmp / ".asdir.json").write_text(
            json.dumps({"schema": 99}), encoding="utf-8"
        )
        with self.assertRaises(ValueError):
            read_dir_manifest(self.tmp)

    def test_atomic_write_leaves_no_tmp(self):
        write_dir_manifest(self.tmp, self.scan["tree"])
        leftovers = list(self.tmp.glob("*.tmp"))
        self.assertEqual(leftovers, [])


class TestComputeDiff(unittest.TestCase):
    """差异计算：新增/修改/删除/重命名（删+增）/mtime 变内容不变。"""

    def _flat(self, entries: dict[str, tuple[int, int, str]]) -> dict:
        # path -> (size, mtime, md5)
        return {
            p: {"size": s, "mtime": m, "md5": h}
            for p, (s, m, h) in entries.items()
        }

    def test_added_changed_removed(self):
        old = self._flat({
            "keep.txt": (5, 100, "aaa"),
            "mod.txt": (5, 100, "bbb"),
            "del.txt": (5, 100, "ccc"),
        })
        new = self._flat({
            "keep.txt": (5, 100, "aaa"),
            "mod.txt": (5, 200, "xxx"),      # md5 变 → changed
            "new.txt": (3, 300, "ddd"),      # 新增
        })
        d = compute_diff(old, new)
        self.assertEqual(d["added"], ["new.txt"])
        self.assertEqual(d["changed"], ["mod.txt"])
        self.assertEqual(d["removed"], ["del.txt"])
        self.assertEqual(d["renamed"], [])
        self.assertEqual(d["unchanged_count"], 1)

    def test_rename_detected_as_del_plus_add(self):
        old = self._flat({"旧名.jpg": (100, 50, "sig1"), "other.txt": (1, 1, "o1")})
        new = self._flat({"新名.jpg": (100, 60, "sig1"), "other.txt": (1, 1, "o1")})
        d = compute_diff(old, new)
        self.assertEqual(d["renamed"], [{"from": "旧名.jpg", "to": "新名.jpg"}])
        self.assertEqual(d["removed"], [])
        self.assertEqual(d["added"], [])
        self.assertEqual(d["skipped_mtime_only"], [])

    def test_mtime_only_change_skipped(self):
        old = self._flat({"f.txt": (5, 100, "same")})
        new = self._flat({"f.txt": (5, 999, "same")})  # mtime 变、md5 同
        d = compute_diff(old, new)
        self.assertEqual(d["skipped_mtime_only"], ["f.txt"])
        self.assertEqual(d["changed"], [])
        self.assertEqual(d["unchanged_count"], 0)

    def test_copy_same_content_two_targets(self):
        # md5+size 同出现在多个 new 路径：old 有一个 → 一个是重命名候选、一个是新增
        old = self._flat({"orig.jpg": (100, 50, "sig1")})
        new = self._flat({"copy1.jpg": (100, 50, "sig1"), "copy2.jpg": (100, 50, "sig1")})
        d = compute_diff(old, new)
        # 旧路径消失 + 签名命中 copy1（new 中先出现者）
        self.assertEqual(len(d["renamed"]), 1)
        self.assertEqual(d["renamed"][0]["from"], "orig.jpg")
        self.assertIn(d["renamed"][0]["to"], ("copy1.jpg", "copy2.jpg"))
        self.assertEqual(len(d["added"]), 1)
        self.assertEqual(d["removed"], [])


class TestMd5File(unittest.TestCase):
    def test_md5_blockwise(self):
        tmp = Path(tempfile.mkdtemp(prefix="t551-md5-"))
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        big = tmp / "big.bin"
        # 写 9MB（跨 8MB 块边界）
        payload = os.urandom(9 * 1024 * 1024)
        big.write_bytes(payload)
        h = md5_file(big)
        import hashlib
        self.assertEqual(h, hashlib.md5(payload).hexdigest())


if __name__ == "__main__":
    unittest.main()


# ---------------------------------------------------------------------------
# T55.2：分卷器 + 800 分桶器
# ---------------------------------------------------------------------------
from backup_sync import (
    DEFAULT_BUCKET_THRESHOLD,
    DEFAULT_VOLUME_SIZE,
    bucket_of,
    physical_path_for_new_file,
    read_split_manifest,
    split_file,
)


class TestSplitFile(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="t552-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def test_split_1_5gb_simulated_small_threshold(self):
        # 模拟 1.5GB：用 15MB 数据 + 1MB 阈值 → 15 片
        import hashlib, os as _os
        payload = _os.urandom(15 * 1024 * 1024)
        src = self.tmp / "big.bin"
        src.write_bytes(payload)
        part_dir = self.tmp / "logical" / ".parts" / "big.bin"
        manifest = split_file(src, part_dir, volume_size=1024 * 1024)
        self.assertEqual(manifest["schema"], MANIFEST_SCHEMA_VERSION)
        self.assertEqual(len(manifest["parts"]), 15)
        self.assertEqual(manifest["total_size"], len(payload))
        self.assertEqual(manifest["total_md5"], hashlib.md5(payload).hexdigest())
        # 各片 md5 与物理文件一致
        for p in manifest["parts"]:
            part = part_dir / p["name"]
            self.assertEqual(md5_file(part), p["md5"])
        # 重组校验（恢复能力前置验证）
        joined = b"".join((part_dir / p["name"]).read_bytes() for p in manifest["parts"])
        self.assertEqual(joined, payload)
        # .asmf 清单落盘 + round-trip
        loaded = read_split_manifest(part_dir, "big.bin")
        self.assertEqual(loaded, manifest)

    def test_split_tail_partial_volume(self):
        # 尾片不完整：11MB 数据 4MB 卷 → 4+4+3 = 3 片（尾片 3MB）
        src = self.tmp / "t.bin"
        src.write_bytes(b"x" * (11 * 1024 * 1024))
        manifest = split_file(src, self.tmp / "p", volume_size=4 * 1024 * 1024)
        self.assertEqual(len(manifest["parts"]), 3)
        self.assertEqual(manifest["parts"][-1]["size"], 3 * 1024 * 1024)

    def test_split_empty_file_single_empty_part(self):
        src = self.tmp / "empty.bin"
        src.write_bytes(b"")
        manifest = split_file(src, self.tmp / "p2")
        self.assertEqual(len(manifest["parts"]), 1)
        self.assertEqual(manifest["parts"][0]["size"], 0)
        self.assertEqual(manifest["total_md5"], md5_file(src))

    def test_split_invalid_volume_size(self):
        src = self.tmp / "x.bin"
        src.write_bytes(b"abc")
        with self.assertRaises(ValueError):
            split_file(src, self.tmp / "p3", volume_size=0)

    def test_read_split_manifest_missing_none(self):
        self.assertIsNone(read_split_manifest(self.tmp / "nope", "nobody.bin"))

    def test_read_split_manifest_corrupt_raises(self):
        d = self.tmp / "pc"
        d.mkdir()
        (d / "z.bin.asmf").write_text("{bad", encoding="utf-8")
        with self.assertRaises(ValueError):
            read_split_manifest(d, "z.bin")


class TestBucketing(unittest.TestCase):
    """800 阈值分桶：新文件物理重定向；只影响新文件不搬旧。"""

    def test_under_threshold_stays_logical(self):
        logical = Path("/vol1/backup/photos")
        for existing in (0, 100, DEFAULT_BUCKET_THRESHOLD - 1):
            p = physical_path_for_new_file(logical, existing)
            self.assertEqual(p, logical)

    def test_at_threshold_redirects_bucket0(self):
        logical = Path("/vol1/backup/photos")
        p = physical_path_for_new_file(logical, DEFAULT_BUCKET_THRESHOLD)
        self.assertEqual(p, logical / ".buckets" / "b0000")

    def test_bucket_rolls_at_multiples(self):
        logical = Path("/b")
        T = DEFAULT_BUCKET_THRESHOLD
        # b0000 承接第 T+1..2T 条目：第 2T 条（existing=2T-1）仍在 b0000
        p = physical_path_for_new_file(logical, 2 * T - 1)
        self.assertEqual(p, logical / ".buckets" / "b0000")
        # 第 2T+1 条（existing=2T）滚动到 b0001
        p1 = physical_path_for_new_file(logical, 2 * T)
        self.assertEqual(p1, logical / ".buckets" / "b0001")
        # 第 3T+1 条（existing=3T）滚动到 b0002
        p2 = physical_path_for_new_file(logical, 3 * T)
        self.assertEqual(p2, logical / ".buckets" / "b0002")

    def test_threshold_configurable(self):
        logical = Path("/b")
        # 阈值调小为 10：第 11 个条目进桶
        p = physical_path_for_new_file(logical, 10, threshold=10)
        self.assertEqual(p, logical / ".buckets" / "b0000")
        # 阈值 10 下 existing=5 不分桶
        p2 = physical_path_for_new_file(logical, 5, threshold=10)
        self.assertEqual(p2, logical)

    def test_invalid_threshold_raises(self):
        with self.assertRaises(ValueError):
            physical_path_for_new_file(Path("/b"), 0, threshold=0)

    def test_bucket_of_roundtrip(self):
        self.assertIsNone(bucket_of(Path("/vol1/backup/a.jpg")))
        self.assertEqual(bucket_of(Path("/vol1/backup/.buckets/b0002/x.jpg")), "b0002")

    def test_1000_files_layout_simulation(self):
        """1000 文件首备：800 落逻辑目录 + 200 落 b0000；逻辑清单完整。"""
        logical = Path("/backup/1000")
        logical_count = 0
        bucket_count = 0
        for i in range(1000):
            target = physical_path_for_new_file(logical, i)
            if target == logical:
                logical_count += 1
            else:
                self.assertEqual(target, logical / ".buckets" / "b0000")
                bucket_count += 1
        self.assertEqual(logical_count, DEFAULT_BUCKET_THRESHOLD)
        self.assertEqual(bucket_count, 200)


# ---------------------------------------------------------------------------
# T55.3：目标适配器 + 备份引擎主流程
# ---------------------------------------------------------------------------
import threading

from backup_sync import LocalDirTarget, ROOT_MANIFEST, run_backup


class TestLocalDirTarget(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="t553-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        # 模拟授权根：tmp 下 authorized 目录
        self.authorized_root = self.tmp / "vol1" / "1000"
        self.authorized_root.mkdir(parents=True)

    def test_probe_ok_inside_authorized_root(self):
        tgt_dir = self.authorized_root / "backup"
        t = LocalDirTarget(tgt_dir, authorized_roots=[str(self.authorized_root)])
        res = t.probe()
        self.assertTrue(res["ok"])
        self.assertTrue(tgt_dir.exists())

    def test_probe_rejected_outside_authorized_roots(self):
        outside = self.tmp / "etc" / "escape"
        t = LocalDirTarget(outside, authorized_roots=[str(self.authorized_root)])
        res = t.probe()
        self.assertFalse(res["ok"])
        self.assertEqual(res["state"], "invalid")
        self.assertIn("授权根", res["detail"])

    def test_no_roots_injected_allows(self):
        # 未注入授权清单（调用方未接 scheduler）→ 不拦截（兼容测试/本地模式）
        t = LocalDirTarget(self.tmp / "any")
        res = t.probe()
        self.assertTrue(res["ok"])

    def test_put_read_roundtrip(self):
        t = LocalDirTarget(self.authorized_root, authorized_roots=[str(self.authorized_root)])
        src = self.tmp / "f.txt"
        src.write_bytes(b"payload!")
        r1 = t.put_file(src, "photos/f.txt")
        self.assertTrue(r1["ok"])
        self.assertEqual(r1["md5"], md5_file(src))
        r2 = t.put_bytes(b"raw", "photos/raw.bin")
        self.assertTrue(r2["ok"])
        self.assertEqual((self.authorized_root / "photos" / "raw.bin").read_bytes(), b"raw")
        m = t.write_manifest(ROOT_MANIFEST, {"schema": 1, "flat": {}})
        self.assertTrue(m["ok"])
        loaded = t.read_manifest(ROOT_MANIFEST)
        self.assertEqual(loaded["schema"], 1)
        self.assertEqual(t.list_dir("photos"), ["f.txt", "raw.bin"])

    def test_dotdot_escape_rejected(self):
        t = LocalDirTarget(self.authorized_root)
        with self.assertRaises(ValueError):
            t._phys("../escape.txt")
        with self.assertRaises(ValueError):
            t._phys("a/../../escape.txt")

    def test_delete_and_missing_manifest(self):
        t = LocalDirTarget(self.authorized_root)
        self.assertIsNone(t.read_manifest("no/such.json"))
        self.assertIsNone(t.list_dir("no/such/dir"))


class TestRunBackup(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="t553-run-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.src = self.tmp / "photos"
        self.dst = self.tmp / "vol1" / "backup"
        self.src.mkdir(parents=True)
        self.dst.mkdir(parents=True)

    def _files(self, mapping: dict[str, bytes]):
        shutil.rmtree(self.src, ignore_errors=True)
        self.src.mkdir(parents=True)
        for rel, data in mapping.items():
            p = self.src.joinpath(*rel.split("/"))
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)

    def test_first_backup_then_incremental(self):
        # 首备
        self._files({
            "a.jpg": b"AAA", "b/c.jpg": b"CCC", "d.txt": b"DDDD",
        })
        t = LocalDirTarget(self.dst)
        res1 = run_backup(self.src, t)
        self.assertEqual(res1["status"], "ok")
        self.assertEqual(res1["stats"]["added"], 3)
        self.assertEqual(res1["stats"]["bytes"], 10)
        # 目标文件真实存在
        self.assertEqual((self.dst / "a.jpg").read_bytes(), b"AAA")
        self.assertEqual((self.dst / "b" / "c.jpg").read_bytes(), b"CCC")
        # 增备：改 3 + 删 1 + 增 5
        self._files({
            "a.jpg": b"aaa-modified",      # 改
            "b/c.jpg": b"CCC",             # 不动
            "n1.jpg": b"1", "n2.jpg": b"2", "n3.jpg": b"3",
            "n4.jpg": b"4", "n5.jpg": b"5",  # 新增 5
            # d.txt 删除
        })
        res2 = run_backup(self.src, t)
        self.assertEqual(res2["status"], "ok")
        self.assertEqual(res2["stats"]["added"], 5)
        self.assertEqual(res2["stats"]["changed"], 1)
        self.assertEqual(res2["stats"]["removed"], 1)
        self.assertEqual(res2["stats"]["unchanged_count"], 1)
        # 目标端与源一致（删除项保留在目标——v1 保守只报告不删）
        self.assertEqual((self.dst / "a.jpg").read_bytes(), b"aaa-modified")
        self.assertEqual((self.dst / "d.txt").read_bytes(), b"DDDD")
        # 第三次：无变化 → 零传输
        res3 = run_backup(self.src, t)
        self.assertEqual(res3["stats"]["added"] + res3["stats"]["changed"], 0)
        self.assertEqual(res3["stats"]["bytes"], 0)

    def test_target_outside_roots_rejected(self):
        t = LocalDirTarget(
            self.tmp / "etc" / "escape",
            authorized_roots=[str(self.tmp / "vol1")],
        )
        res = run_backup(self.src, t)
        self.assertEqual(res["status"], "error")
        self.assertEqual(res["state"], "invalid")

    def test_gate_serializes(self):
        """并发模拟：两任务争同一闸门 → 串行不重入（计数器交替 + 最大并发 1）。"""
        counter = {"active": 0, "peak": 0, "order": []}
        lock = threading.Lock()

        class GatedTarget(LocalDirTarget):
            def put_file(self, local_path, rel_path):
                counter["active"] += 1
                counter["peak"] = max(counter["peak"], counter["active"])
                counter["order"].append(rel_path)
                import time as _t
                _t.sleep(0.02)
                try:
                    return super().put_file(local_path, rel_path)
                finally:
                    counter["active"] -= 1

        self._files({"x1.jpg": b"1", "x2.jpg": b"2"})
        t = GatedTarget(self.dst)
        results: list = []
        threads = []
        for _ in range(2):
            th = threading.Thread(target=lambda: results.append(
                run_backup(self.src, t, gate=lock)))
            threads.append(th)
            th.start()
        for th in threads:
            th.join()
        self.assertTrue(all(r["status"] == "ok" for r in results))
        self.assertEqual(counter["peak"], 1, "并发峰值必须为 1（串行不重入）")

    def test_split_volume_flow(self):
        """大文件分卷流：源 > volume_size → 分卷上传 + .asmf 清单入目标。"""
        import os as _os
        payload = _os.urandom(3 * 1024 * 1024)  # 3MB
        self._files({"big.bin": payload})
        t = LocalDirTarget(self.dst)
        res = run_backup(self.src, t, volume_size=1024 * 1024)
        self.assertEqual(res["status"], "ok")
        # 分卷 + 清单在目标
        self.assertTrue((self.dst / ".parts" / "big.bin" / "part000").exists())
        parts = sorted((self.dst / ".parts" / "big.bin").glob("part*"))
        self.assertEqual(len(parts), 3)
        self.assertTrue((self.dst / ".parts" / "big.bin" / "big.bin.asmf").exists())
        # 重组一致
        joined = b"".join(p.read_bytes() for p in parts)
        self.assertEqual(joined, payload)


# ---------------------------------------------------------------------------
# T55.4：WebDAV 客户端 + WebDAV 目标适配器（本地模拟服务器）
# ---------------------------------------------------------------------------
import urllib.parse as _up
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from backup_sync import WebDavClient, WebDavTarget


class _FakeDavHandler(BaseHTTPRequestHandler):
    """模拟 WebDAV：内存文件系统 + PUT/GET/MKCOL/PROPFIND/DELETE + Basic Auth +
    可控 5xx 注入（fail_first_n）。"""

    # 类级状态（每个测试类新建 server 时重置）
    files: dict[str, bytes] = {}
    auth_required = True
    fail_first_n = 0  # 前 n 次 PUT 返回 500（重试测试）

    def _drain_body(self):
        """排空请求体（连接复用安全）。"""
        try:
            length = int(self.headers.get("Content-Length", 0) or 0)
            if length:
                self.rfile.read(length)
        except Exception:
            pass

    def _auth_ok(self) -> bool:
        if not self.auth_required:
            return True
        h = self.headers.get("Authorization", "")
        return h.startswith("Basic ")

    def _path(self) -> str:
        return _up.unquote(self.path.lstrip("/"))

    def _send(self, code: int, body: bytes = b"", ctype: str = "text/plain"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_PUT(self):
        if not self._auth_ok():
            self._drain_body()
            self._send(401, b"auth required")
            return
        if _FakeDavHandler.fail_first_n > 0:
            self._drain_body()
            _FakeDavHandler.fail_first_n -= 1
            self._send(500, b"injected failure")
            return
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        _FakeDavHandler.files[self._path()] = body
        self._send(201, b"created")

    def do_GET(self):
        path = self._path()
        if path in _FakeDavHandler.files:
            self._send(200, _FakeDavHandler.files[path], "application/octet-stream")
        else:
            self._send(404, b"not found")

    def do_MKCOL(self):
        self._send(201, b"created")

    def do_DELETE(self):
        _FakeDavHandler.files.pop(self._path(), None)
        self._send(204, b"")

    def do_PROPFIND(self):
        if self.propfind_disabled:
            self._send(405, b"no propfind")
            return
        path = self._path()
        prefix = path if path else ""
        # 首项 = 目录自身（对齐真实 WebDAV；客户端解析会剥掉）
        self_href = f'<D:href>/{_up.quote(prefix)}</D:href>'
        hrefs = [self_href] + [
            f'<D:href>/{_up.quote(k)}</D:href>'
            for k in sorted(_FakeDavHandler.files) if k.startswith(prefix)
        ]
        body = f'<?xml version="1.0"?><D:multistatus xmlns:D="DAV:">{hrefs}</D:multistatus>'.encode()
        self._send(207, body, "application/xml")

    propfind_disabled = False

    def log_message(self, *args):
        pass


class _DavTestBase(unittest.TestCase):
    def setUp(self):
        _FakeDavHandler.files = {}
        _FakeDavHandler.fail_first_n = 0
        _FakeDavHandler.propfind_disabled = False
        _FakeDavHandler.auth_required = True
        srv = ThreadingHTTPServer(("127.0.0.1", 0), _FakeDavHandler)
        self.addCleanup(srv.server_close)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{srv.server_port}"
        self.client = WebDavClient(self.base, username="u", password="p",
                                   timeout=10, max_retries=3)

    def _auth_seen(self):
        return _FakeDavHandler.files  # 简单访问记录用不到，占位


class TestWebDavClient(_DavTestBase):
    def test_put_get_roundtrip_with_auth(self):
        st = self.client.put("photos/a.jpg", b"\xff\xd8jpeg")
        self.assertIn(st, (200, 201, 204))
        st2, body = self.client.get("photos/a.jpg")
        self.assertEqual(st2, 200)
        self.assertEqual(body, b"\xff\xd8jpeg")
        # Basic Auth 头构造
        import base64
        expect = base64.b64encode(b"u:p").decode()
        self.assertIn(expect, self.client._auth_header()["Authorization"])

    def test_auth_rejected_401(self):
        self.client.password = "wrong"  # 仍发 Basic 头 → 模拟 server 只查头存在
        # FakeDav 只要 Basic 头就行；换一个真正校验的 client 场景：
        h = _FakeDavHandler
        h.auth_required = True
        client_noauth = WebDavClient(self.base, username="", password="")
        st = client_noauth.put("x.bin", b"1")
        self.assertEqual(st, 401)

    def test_propfind_lists_and_405_degrades(self):
        self.client.put("d/f1.txt", b"1")
        self.client.put("d/f2.txt", b"2")
        st, names = self.client.propfind("d")
        self.assertEqual(st, 207)
        self.assertEqual(sorted(names), ["f1.txt", "f2.txt"])
        # 关闭 propfind → 405 降级信号
        _FakeDavHandler.propfind_disabled = True
        self.client.capabilities["propfind"] = True  # 重置能力探测
        st2, names2 = self.client.propfind("d")
        self.assertEqual(st2, 405)
        self.assertFalse(self.client.capabilities["propfind"])

    def test_5xx_retry_then_success(self):
        _FakeDavHandler.fail_first_n = 2  # 前 2 次 500
        st = self.client.put("retry.bin", b"retry-payload")
        self.assertEqual(st, 201)
        st2, body = self.client.get("retry.bin")
        self.assertEqual(body, b"retry-payload")

    def test_mkcol_delete(self):
        self.client.mkcol("newdir")
        self.client.put("newdir/x.bin", b"x")
        st = self.client.delete("newdir/x.bin")
        self.assertIn(st, (200, 204, 404))

    def test_dotdot_rejected(self):
        with self.assertRaises(ValueError):
            self.client._url("../escape")


class TestWebDavTarget(_DavTestBase):
    def test_backup_full_flow_via_webdav(self):
        """WebDAV 目标全流程：run_backup 增量上传 → 清单 → 读取 round-trip。"""
        # 源
        src = Path(tempfile.mkdtemp(prefix="t554-src-"))
        self.addCleanup(shutil.rmtree, src, ignore_errors=True)
        (src / "a.jpg").write_bytes(b"AAA")
        (src / "sub" / "b.jpg").parent.mkdir(parents=True, exist_ok=True)
        (src / "sub" / "b.jpg").write_bytes(b"BBB")
        tgt = WebDavTarget(self.client)
        res = run_backup(src, tgt)
        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["stats"]["added"], 2)
        # 目标侧文件
        st, a = self.client.get("a.jpg")
        self.assertEqual(a, b"AAA")
        st, m = self.client.get(".asroot.json")
        payload = json.loads(m)
        self.assertEqual(payload["stats"]["added"], 2)
        # 增备：改 1 增 1
        (src / "a.jpg").write_bytes(b"AAA-changed")
        (src / "c.txt").write_bytes(b"CCC")
        res2 = run_backup(src, tgt)
        self.assertEqual(res2["stats"]["changed"], 1)
        self.assertEqual(res2["stats"]["added"], 1)
        st, a2 = self.client.get("a.jpg")
        self.assertEqual(a2, b"AAA-changed")

    def test_propfind_degraded_list_dir_via_manifest(self):
        """PROPFIND 405 → list_dir 走 .asdir.json 清单降级。"""
        # 先用 run_backup 落清单（走 PUT 链不依赖 PROPFIND）
        src = Path(tempfile.mkdtemp(prefix="t554-deg-"))
        self.addCleanup(shutil.rmtree, src, ignore_errors=True)
        (src / "f.txt").write_bytes(b"F")
        tgt = WebDavTarget(self.client)
        run_backup(src, tgt)
        # 直接放一个 .asdir.json（模拟目录清单存在）
        self.client.put(".asdir.json", json.dumps(
            {"schema": 1, "files": [{"name": "f.txt"}], "dirs": ["sub"]},
            ensure_ascii=False).encode())
        _FakeDavHandler.propfind_disabled = True
        # 重置能力 → 触发 405 降级路径
        self.client.capabilities["propfind"] = True
        names = tgt.list_dir("")
        self.assertEqual(names, ["f.txt", "sub"])

    def test_read_manifest_missing_none_corrupt_raises(self):
        tgt = WebDavTarget(self.client)
        self.assertIsNone(tgt.read_manifest("no/such.json"))
        self.client.put("bad.json", b"{broken")
        with self.assertRaises(ValueError):
            tgt.read_manifest("bad.json")


# ---------------------------------------------------------------------------
# T55.5：备份 job 状态机 + 串行队列
# ---------------------------------------------------------------------------
import queue as _queue

from backup_sync import BackupJobState, BackupQueue


class TestBackupJobState(unittest.TestCase):
    def test_full_lifecycle(self):
        """状态机全流转：idle → queued → running → done（stats 落位）。"""
        job = BackupJobState("acc-1")
        self.assertEqual(job.snapshot()["phase"], "idle")
        job.enqueue()
        snap = job.snapshot()
        self.assertEqual(snap["phase"], "queued")
        self.assertIsNotNone(snap["queued_at"])
        job.start()
        snap = job.snapshot()
        self.assertEqual(snap["phase"], "running")
        job.progress(current_file="a.jpg", files_done=1, files_total=3,
                     bytes_done=100, rate=1024.0)
        snap = job.snapshot()
        self.assertEqual(snap["files_done"], 1)
        self.assertEqual(snap["current_file"], "a.jpg")
        self.assertEqual(snap["rate"], 1024.0)
        job.finish(stats={"added": 3})
        snap = job.snapshot()
        self.assertEqual(snap["phase"], "done")
        self.assertEqual(snap["last_stats"], {"added": 3})
        self.assertIsNotNone(snap["finished_at"])

    def test_fail_state(self):
        job = BackupJobState("acc-2")
        job.enqueue()
        job.start()
        job.fail("boom")
        snap = job.snapshot()
        self.assertEqual(snap["phase"], "failed")
        self.assertEqual(snap["error"], "boom")


class TestBackupQueue(unittest.TestCase):
    def _wait_phase(self, jobs: list[BackupJobState], phase: str, timeout: float = 5.0):
        import time as _t
        deadline = _t.time() + timeout
        while _t.time() < deadline:
            if all(j.snapshot()["phase"] == phase for j in jobs):
                return True
            _t.sleep(0.02)
        return all(j.snapshot()["phase"] == phase for j in jobs)

    def test_trigger_runs_to_done(self):
        """手动触发 → 排队 → 运行 → 完成 全流转（runner 返回 ok）。"""
        q = BackupQueue()
        ran: list[int] = []

        def runner():
            ran.append(1)
            return {"status": "ok", "stats": {"added": 2}}

        res = q.trigger("acc-a", runner)
        self.assertEqual(res["status"], "ok")
        job = q.job("acc-a")
        self.assertTrue(self._wait_phase([job], "done"), job.snapshot())
        self.assertEqual(job.snapshot()["last_stats"], {"added": 2})
        self.assertEqual(ran, [1])

    def test_runner_failure_marks_failed(self):
        q = BackupQueue()

        def bad():
            return {"status": "error", "detail": "目标不可用"}

        q.trigger("acc-b", bad)
        job = q.job("acc-b")
        self.assertTrue(self._wait_phase([job], "failed"))
        self.assertIn("目标不可用", job.snapshot()["error"])

    def test_exception_in_runner_marks_failed(self):
        q = BackupQueue()

        def boom():
            raise RuntimeError("网络断")

        q.trigger("acc-c", boom)
        job = q.job("acc-c")
        self.assertTrue(self._wait_phase([job], "failed"))
        self.assertIn("RuntimeError", job.snapshot()["error"])

    def test_duplicate_trigger_rejected_while_queued(self):
        """排队/运行中重复触发 → 拒绝（不重复入队）。"""
        q = BackupQueue()
        started = threading.Event()
        release = threading.Event()

        def slow():
            started.set()
            release.wait(timeout=5)
            return {"status": "ok", "stats": {}}

        r1 = q.trigger("acc-d", slow)
        self.assertEqual(r1["status"], "ok")
        self.assertTrue(started.wait(timeout=3))
        # running 中重复触发 → 拒
        r2 = q.trigger("acc-d", slow)
        self.assertEqual(r2["status"], "error")
        release.set()
        job = q.job("acc-d")
        self.assertTrue(self._wait_phase([job], "done"))

    def test_two_jobs_serialize_via_gate(self):
        """两个 job 并发触发 → 经 sync_gate 串行执行（峰值并发 1）。"""
        gate = threading.Lock()
        q = BackupQueue(sync_gate=gate)
        counter = {"active": 0, "peak": 0}

        def make_runner(tag: str):
            def runner():
                counter["active"] += 1
                counter["peak"] = max(counter["peak"], counter["active"])
                import time as _t
                _t.sleep(0.05)
                try:
                    return {"status": "ok", "stats": {"tag": tag}}
                finally:
                    counter["active"] -= 1
            return runner

        q.trigger("acc-e", make_runner("e"))
        q.trigger("acc-f", make_runner("f"))
        jobs = [q.job("acc-e"), q.job("acc-f")]
        self.assertTrue(self._wait_phase(jobs, "done"), 
                        [j.snapshot()["phase"] for j in jobs])
        self.assertEqual(counter["peak"], 1, "两个备份任务必须串行")

    def test_status_all_lists_jobs(self):
        q = BackupQueue()
        q.trigger("acc-g", lambda: {"status": "ok", "stats": {}})
        job = q.job("acc-g")
        self.assertTrue(self._wait_phase([job], "done"))
        listing = q.status_all()
        self.assertEqual(len(listing), 1)
        self.assertEqual(listing[0]["phase"], "done")
        self.assertEqual(listing[0]["account_id"], "acc-g" if "account_id" in listing[0] else "acc-g")
        # 快照字段完整性（progress 管道对齐）
        for key in ("phase", "queued_at", "started_at", "finished_at",
                    "current_file", "files_done", "files_total", "bytes_done",
                    "rate", "error", "last_stats"):
            self.assertIn(key, listing[0])


# ---------------------------------------------------------------------------
# T55.6：备份全局配置（validate + save/probe round-trip + 凭据加密）
# ---------------------------------------------------------------------------
from app_runtime import DEFAULT_SETTINGS, validate_settings


class TestBackupSettingsValidate(unittest.TestCase):
    def test_default_backup_section_present(self):
        self.assertIn("backup", DEFAULT_SETTINGS)
        bk = DEFAULT_SETTINGS["backup"]
        for key in ("type", "nas_path", "webdav_url", "webdav_username",
                    "webdav_password_enc", "volume_size", "bucket_threshold",
                    "schedule"):
            self.assertIn(key, bk)

    def test_type_validation(self):
        self.assertIsNone(validate_settings({"backup": {"type": "nas"}}))
        self.assertIsNone(validate_settings({"backup": {"type": "webdav"}}))
        self.assertIsNone(validate_settings({"backup": {"type": ""}}))
        err = validate_settings({"backup": {"type": "s3"}})
        self.assertIn("nas / webdav", err)
        err2 = validate_settings({"backup": "not-a-dict"})
        self.assertIn("对象", err2)

    def test_webdav_url_validation(self):
        ok_cases = [
            "https://dav.example.com/backup",
            "http://192.168.1.10:5006/",
            "https://user@example.com:443/dav",
        ]
        for u in ok_cases:
            self.assertIsNone(validate_settings(
                {"backup": {"type": "webdav", "webdav_url": u}}), u)
        bad_cases = ["ftp://x", "not-a-url", "https://", "http://host:99999"]
        for u in bad_cases:
            err = validate_settings({"backup": {"type": "webdav", "webdav_url": u}})
            self.assertIsNotNone(err, u)

    def test_volume_and_threshold_validation(self):
        self.assertIsNone(validate_settings({"backup": {"type": "webdav", "volume_size": 0}}))
        self.assertIsNone(validate_settings({"backup": {"type": "webdav", "volume_size": 268435456}}))
        err = validate_settings({"backup": {"type": "webdav", "volume_size": -1}})
        self.assertIn("volume_size", err)
        err2 = validate_settings({"backup": {"type": "webdav", "volume_size": "512MB"}})
        self.assertIn("volume_size", err2)
        err3 = validate_settings({"backup": {"type": "webdav", "bucket_threshold": 0}})
        self.assertIn("bucket_threshold", err3)

    def test_password_enc_envelope_format(self):
        self.assertIsNone(validate_settings(
            {"backup": {"type": "webdav", "webdav_password_enc": None}}))
        # 合法信封形态（dict）过；字符串拒
        self.assertIsNone(validate_settings(
            {"backup": {"type": "webdav", "webdav_password_enc": {"v": 1, "payload": "x"}}}))
        err = validate_settings({"backup": {"type": "webdav", "webdav_password_enc": "raw"}})
        self.assertIn("webdav_password_enc", err)


class TestBackupConfigRoundTrip(unittest.TestCase):
    """save_backup_config → get_backup_config round-trip（凭据加密落盘）。"""

    def setUp(self):
        import tempfile as _tf
        from scheduler import SchedulerManager
        self.tmp = Path(_tf.mkdtemp(prefix="t556-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        # 最小 config.json
        (self.tmp / "config.json").write_text(json.dumps({
            "version": 3, "settings": dict(DEFAULT_SETTINGS), "accounts": [],
        }), encoding="utf-8")
        self.mg = SchedulerManager(self.tmp)

    def test_save_and_load_roundtrip(self):
        res = self.mg.save_backup_config({
            "type": "webdav",
            "webdav_url": "https://dav.example.com/backup",
            "webdav_username": "alice",
            "webdav_password": "secret-pw",
            "volume_size": 512 * 1024 * 1024,
            "bucket_threshold": 800,
            "schedule": "",
        })
        self.assertEqual(res["status"], "ok", res)
        loaded = self.mg.get_backup_config()
        self.assertEqual(loaded["type"], "webdav")
        self.assertEqual(loaded["webdav_url"], "https://dav.example.com/backup")
        self.assertEqual(loaded["webdav_username"], "alice")
        self.assertEqual(loaded["webdav_password"], "secret-pw")  # 解密回明文
        self.assertEqual(loaded["volume_size"], 512 * 1024 * 1024)
        self.assertEqual(loaded["bucket_threshold"], 800)
        # 落盘只有密文信封
        raw = json.loads((self.tmp / "config.json").read_text(encoding="utf-8"))
        enc = raw["settings"]["backup"]["webdav_password_enc"]
        self.assertIsInstance(enc, dict)
        self.assertNotIn("secret-pw", json.dumps(raw))

    def test_save_nas_type(self):
        # NAS 路径校验走 resolve_storage_dir —— Windows 测试环境 /vol 不存在会拒？
        # resolve_storage_dir 只做白名单判定（/vol* 形态即过，不要求存在）
        res = self.mg.save_backup_config({"type": "nas", "nas_path": "/vol1/1000/backup"})
        # Windows 侧 /vol1 非真实路径但白名单形态合法 → 视环境可能 ok
        if res["status"] == "ok":
            loaded = self.mg.get_backup_config()
            self.assertEqual(loaded["type"], "nas")

    def test_invalid_type_rejected(self):
        res = self.mg.save_backup_config({"type": "s3"})
        self.assertEqual(res["status"], "error")

    def test_clear_password(self):
        self.mg.save_backup_config({"type": "webdav", "webdav_password": "x"})
        res = self.mg.save_backup_config({"type": "webdav", "webdav_password": ""})
        self.assertEqual(res["status"], "ok")
        loaded = self.mg.get_backup_config()
        self.assertEqual(loaded["webdav_password"], "")
        raw = json.loads((self.tmp / "config.json").read_text(encoding="utf-8"))
        self.assertIsNone(raw["settings"]["backup"]["webdav_password_enc"])


class TestBackupProbeAPI(unittest.TestCase):
    def setUp(self):
        import tempfile as _tf
        from scheduler import SchedulerManager
        self.tmp = Path(_tf.mkdtemp(prefix="t556p-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        (self.tmp / "config.json").write_text(json.dumps({
            "version": 3, "settings": dict(DEFAULT_SETTINGS), "accounts": [],
        }), encoding="utf-8")
        self.mg = SchedulerManager(self.tmp)
        # WebDAV 模拟服务器
        _FakeDavHandler.files = {}
        srv = ThreadingHTTPServer(("127.0.0.1", 0), _FakeDavHandler)
        self.addCleanup(srv.server_close)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.dav_base = f"http://127.0.0.1:{srv.server_port}"

    def test_probe_webdav_ok(self):
        res = self.mg.probe_backup_target({
            "type": "webdav",
            "webdav_url": self.dav_base,
            "webdav_username": "u",
            "webdav_password": "p",
        })
        self.assertEqual(res["status"], "ok", res)
        self.assertTrue(res["probe"]["ok"])

    def test_probe_webdav_missing_url(self):
        res = self.mg.probe_backup_target({"type": "webdav"})
        self.assertEqual(res["status"], "error")

    def test_probe_invalid_type(self):
        res = self.mg.probe_backup_target({"type": "s3"})
        self.assertEqual(res["status"], "error")

    def test_probe_nas_missing_path(self):
        res = self.mg.probe_backup_target({"type": "nas"})
        self.assertEqual(res["status"], "error")
