#!/usr/bin/env python3
"""备份功能基础层（T55.1）：源目录扫描器 + 三级清单模型 + 差异计算器。

设计（司南 T55 方案，2026-12-13 用户拍板）：
- 三级清单：
  * `.asroot.json`  —— 备份根（schema 版本 / 创建时间 / 统计）
  * `.asdir.json`   —— 每个逻辑目录的清单（文件 name/size/mtime/md5 + 子目录引用）
  * `*.asmf`        —— 分卷文件清单（T55.2 实现；本层仅定义常量与读写桩）
- 原子写：tmp + os.replace（防中断产生半截清单）。
- 差异计算：三态（新增/变更/删除）+ 重命名识别为「删+增」+ mtime 变但 md5 同 → 跳过。
- md5 分块计算：8KB 块读取（大文件不整读内存）。

本模块为纯通用层：零平台名、零 fnOS 依赖、纯标准库。
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import threading
import time
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# 常量
# ---------------------------------------------------------------------------

MANIFEST_SCHEMA_VERSION = 1
ROOT_MANIFEST = ".asroot.json"
DIR_MANIFEST = ".asdir.json"
SPLIT_MANIFEST_SUFFIX = ".asmf"

_MD5_BLOCK = 8 * 1024 * 1024  # 8MB 块（大文件分块读）


# ---------------------------------------------------------------------------
# md5 计算
# ---------------------------------------------------------------------------

def md5_file(path: Path) -> str:
    """分块计算文件 md5（hex；文件不可读抛 OSError）。"""
    h = hashlib.md5()
    with open(path, "rb") as f:
        while True:
            block = f.read(_MD5_BLOCK)
            if not block:
                break
            h.update(block)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# 原子写
# ---------------------------------------------------------------------------

def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(
        json.dumps(payload, ensure_ascii=False, indent=1), encoding="utf-8"
    )
    os.replace(tmp, path)


# ---------------------------------------------------------------------------
# 源目录扫描器
# ---------------------------------------------------------------------------

def scan_source_dir(
    root: Path,
    *,
    follow_symlinks: bool = False,
) -> dict[str, Any]:
    """扫描源目录树，产出内存目录清单（树形）。

    Returns:
        {
          "schema": 1,
          "root": str(root),
          "scanned_at": <epoch>,
          "tree": {
            "files": [ {name, size, mtime, md5}, ... ],
            "dirs":  { "<子目录名>": <同结构递归>, ... },
          },
        }
    """
    tree = _scan_dir(root, follow_symlinks=follow_symlinks)
    return {
        "schema": MANIFEST_SCHEMA_VERSION,
        "root": str(root),
        "scanned_at": time.time(),
        "tree": tree,
    }


def _scan_dir(path: Path, *, follow_symlinks: bool) -> dict[str, Any]:
    files: list[dict[str, Any]] = []
    dirs: dict[str, Any] = {}
    with os.scandir(path) as it:
        entries = sorted(it, key=lambda e: e.name)
    for entry in entries:
        if entry.name.startswith(".as"):  # 清单文件不参与自身备份
            continue
        try:
            if entry.is_dir(follow_symlinks=follow_symlinks):
                dirs[entry.name] = _scan_dir(
                    Path(entry.path), follow_symlinks=follow_symlinks
                )
            elif entry.is_file(follow_symlinks=follow_symlinks):
                st = entry.stat(follow_symlinks=follow_symlinks)
                files.append({
                    "name": entry.name,
                    "size": st.st_size,
                    "mtime": int(st.st_mtime),
                    "md5": md5_file(Path(entry.path)),
                })
        except OSError:
            # 扫描失败的条目跳过（权限/消失竞态；备份引擎层统一报告）
            continue
    return {"files": files, "dirs": dirs}


# ---------------------------------------------------------------------------
# 清单读写（round-trip）
# ---------------------------------------------------------------------------

def write_dir_manifest(
    dir_path: Path,
    tree: dict[str, Any],
    *,
    extra: dict[str, Any] | None = None,
) -> Path:
    """目录清单 .asdir.json 原子落盘（tree = scan_source_dir 的 tree 形态）。"""
    payload = {
        "schema": MANIFEST_SCHEMA_VERSION,
        "updated_at": time.time(),
        "files": tree["files"],
        "dirs": sorted(tree["dirs"].keys()),
    }
    if extra:
        payload.update(extra)
    target = dir_path / DIR_MANIFEST
    _atomic_write_json(target, payload)
    return target


def read_dir_manifest(dir_path: Path) -> dict[str, Any] | None:
    """读目录清单；不存在返回 None；损坏/版本不符抛 ValueError。"""
    target = dir_path / DIR_MANIFEST
    if not target.exists():
        return None
    try:
        payload = json.loads(target.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"目录清单损坏: {target}") from exc
    if payload.get("schema") != MANIFEST_SCHEMA_VERSION:
        raise ValueError(
            f"目录清单 schema 版本不符: {payload.get('schema')} != {MANIFEST_SCHEMA_VERSION}"
        )
    return payload


def write_root_manifest(
    backup_root: Path,
    *,
    stats: dict[str, Any] | None = None,
) -> Path:
    """备份根清单 .asroot.json 原子落盘。"""
    payload = {
        "schema": MANIFEST_SCHEMA_VERSION,
        "created_at": time.time(),
        "stats": stats or {},
    }
    target = backup_root / ROOT_MANIFEST
    _atomic_write_json(target, payload)
    return target


def read_root_manifest(backup_root: Path) -> dict[str, Any] | None:
    """读备份根清单；不存在 None；损坏/版本不符抛 ValueError。"""
    target = backup_root / ROOT_MANIFEST
    if not target.exists():
        return None
    try:
        payload = json.loads(target.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"根清单损坏: {target}") from exc
    if payload.get("schema") != MANIFEST_SCHEMA_VERSION:
        raise ValueError(
            f"根清单 schema 版本不符: {payload.get('schema')}"
        )
    return payload


# ---------------------------------------------------------------------------
# 扁平化（树形清单 → 路径索引，差异计算用）
# ---------------------------------------------------------------------------

def flatten_tree(
    tree: dict[str, Any],
    *,
    prefix: str = "",
) -> dict[str, dict[str, Any]]:
    """树形清单 → {相对路径: 文件条目} 扁平索引（差异计算基础）。"""
    out: dict[str, dict[str, Any]] = {}
    for f in tree["files"]:
        out[prefix + f["name"]] = dict(f)
    for name, sub in tree["dirs"].items():
        out.update(flatten_tree(sub, prefix=f"{prefix}{name}/"))
    return out


# ---------------------------------------------------------------------------
# 分卷器（T55.2）
# ---------------------------------------------------------------------------

DEFAULT_VOLUME_SIZE = 512 * 1024 * 1024  # 512MB（用户手动可选；此为缺省）


def split_file(
    src: Path,
    part_dir: Path,
    *,
    volume_size: int = DEFAULT_VOLUME_SIZE,
) -> dict[str, Any]:
    """把大文件切分为 part000… 分卷（各卷 md5/size 入 .asmf 清单）。

    Args:
        src: 源文件
        part_dir: 分卷物理目录（逻辑目录下 .parts/<文件名>/）
        volume_size: 单卷字节数（必须 > 0）

    Returns:
        .asmf 清单 payload（含 schema/volume_size/parts 列表 + 总校验），
        并已原子写入 part_dir / <文件名>.asmf。
    """
    if volume_size <= 0:
        raise ValueError(f"volume_size 必须为正: {volume_size}")
    part_dir.mkdir(parents=True, exist_ok=True)
    total_md5 = hashlib.md5()
    parts: list[dict[str, Any]] = []
    index = 0
    with open(src, "rb") as f:
        while True:
            block = f.read(volume_size)
            if not block:
                break
            part_name = f"part{index:03d}"
            part_path = part_dir / part_name
            h = hashlib.md5()
            with open(part_path, "wb") as pf:
                pf.write(block)
                h.update(block)
            parts.append({
                "name": part_name,
                "size": len(block),
                "md5": h.hexdigest(),
            })
            total_md5.update(block)
            index += 1
    if not parts:  # 空文件：单空分卷保底（恢复时重组为空文件）
        part_path = part_dir / "part000"
        part_path.write_bytes(b"")
        parts.append({"name": "part000", "size": 0, "md5": hashlib.md5(b"").hexdigest()})
    payload = {
        "schema": MANIFEST_SCHEMA_VERSION,
        "filename": src.name,
        "total_size": src.stat().st_size,
        "total_md5": total_md5.hexdigest(),
        "volume_size": volume_size,
        "parts": parts,
    }
    manifest_path = part_dir / f"{src.name}{SPLIT_MANIFEST_SUFFIX}"
    _atomic_write_json(manifest_path, payload)
    return payload


def read_split_manifest(part_dir: Path, filename: str) -> dict[str, Any] | None:
    """读分卷清单 .asmf；不存在 None；损坏/版本不符 ValueError。"""
    target = part_dir / f"{filename}{SPLIT_MANIFEST_SUFFIX}"
    if not target.exists():
        return None
    try:
        payload = json.loads(target.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"分卷清单损坏: {target}") from exc
    if payload.get("schema") != MANIFEST_SCHEMA_VERSION:
        raise ValueError(f"分卷清单 schema 版本不符: {payload.get('schema')}")
    return payload


# ---------------------------------------------------------------------------
# 800 分桶器（T55.2）
# ---------------------------------------------------------------------------

DEFAULT_BUCKET_THRESHOLD = 800  # 目录条目超此值 → 新文件物理重定向分桶


def physical_path_for_new_file(
    logical_dir: Path,
    existing_entries: int,
    *,
    threshold: int = DEFAULT_BUCKET_THRESHOLD,
) -> Path:
    """新文件的物理落点（分桶只影响新文件，不搬旧文件）。

    条目数（含新文件）未超阈值 → 逻辑目录本身；
    超出 → .buckets/bNNNN/（NNNN 按 existing_entries 推导，桶满自然滚动）。

    Args:
        logical_dir: 逻辑目录（清单视角的路径）
        existing_entries: 该目录现有条目数（文件+子目录）
        threshold: 分桶阈值（>0）
    """
    if threshold <= 0:
        raise ValueError(f"threshold 必须为正: {threshold}")
    # 新文件是第 existing_entries+1 个条目
    projected = existing_entries + 1
    if projected <= threshold:
        return logical_dir
    bucket_index = (projected - threshold - 1) // threshold
    return logical_dir / ".buckets" / f"b{bucket_index:04d}"


def bucket_of(path: Path) -> str | None:
    """路径若在 .buckets/bNNNN/ 内 → 返回桶名；否则 None（逻辑直落）。"""
    parts = path.parts
    for i, p in enumerate(parts):
        if p == ".buckets" and i + 1 < len(parts):
            return parts[i + 1]
    return None

def compute_diff(
    old: dict[str, dict[str, Any]],
    new: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """两份扁平索引差异：三态 + 重命名（删+增）+ mtime 变内容不变（跳过）。

    Args:
        old / new: flatten_tree 产物（相对路径 → {size, mtime, md5}）

    Returns:
        {
          "added":   [path, ...],            # 新增（old 无）
          "changed": [path, ...],            # 内容变（md5 不同）
          "removed": [path, ...],            # 删除（new 无）
          "renamed": [ {"from": p, "to": q}, ... ],  # md5+size 同、路径变
          "skipped_mtime_only": [path, ...], # mtime 变但 md5 同 → 跳过
          "unchanged_count": int,
        }
    """
    added: list[str] = []
    changed: list[str] = []
    skipped_mtime_only: list[str] = []
    renamed: list[dict[str, str]] = []
    unchanged = 0

    # 重命名检测索引：md5+size → new 路径（候选池）
    new_by_sig: dict[tuple[str, int], str] = {}
    for p, f in new.items():
        new_by_sig[(f["md5"], f["size"])] = p

    removed_unmatched: list[str] = []
    for p, f_old in old.items():
        f_new = new.get(p)
        if f_new is None:
            # 疑似删除——但可能是重命名：同签名在 new 中另有路径？
            sig = (f_old["md5"], f_old["size"])
            renamed_to = new_by_sig.get(sig)
            if renamed_to and old.get(renamed_to) is None:
                renamed.append({"from": p, "to": renamed_to})
            else:
                removed_unmatched.append(p)
            continue
        if f_new["md5"] != f_old["md5"]:
            changed.append(p)
        elif f_new["mtime"] != f_old["mtime"]:
            skipped_mtime_only.append(p)  # 内容未变，仅时间戳动
        else:
            unchanged += 1

    # 新增：不在 old 且未被识别为重命名目标
    renamed_targets = {r["to"] for r in renamed}
    for p in new:
        if p not in old and p not in renamed_targets:
            added.append(p)

    return {
        "added": sorted(added),
        "changed": sorted(changed),
        "removed": sorted(removed_unmatched),
        "renamed": renamed,
        "skipped_mtime_only": sorted(skipped_mtime_only),
        "unchanged_count": unchanged,
    }


# ---------------------------------------------------------------------------
# 目标适配器协议 + NAS 本地目录实现（T55.3）
# ---------------------------------------------------------------------------

class TargetAdapter:
    """备份目标适配器协议（v1：NAS 本地目录 / T55.4 WebDAV）。

    子类实现：probe / put_file / put_bytes / delete_file / read_manifest /
    write_manifest / list_dir。
    """

    def probe(self) -> dict[str, Any]:
        """连通性/可用性探测 → {ok, writable, state, detail}。"""
        raise NotImplementedError

    def put_file(self, local_path: Path, rel_path: str) -> dict[str, Any]:
        """上传本地文件到目标逻辑路径 → {ok, size, md5}。"""
        raise NotImplementedError

    def put_bytes(self, data: bytes, rel_path: str) -> dict[str, Any]:
        """写字节到目标逻辑路径 → {ok, size, md5}。"""
        raise NotImplementedError

    def delete_file(self, rel_path: str) -> dict[str, Any]:
        """删除目标逻辑路径文件 → {ok}。"""
        raise NotImplementedError

    def read_manifest(self, rel_path: str) -> dict[str, Any] | None:
        """读目标侧清单 JSON；不存在 None。"""
        raise NotImplementedError

    def write_manifest(self, rel_path: str, payload: dict[str, Any]) -> dict[str, Any]:
        """写目标侧清单 JSON（原子）→ {ok}。"""
        raise NotImplementedError

    def list_dir(self, rel_path: str) -> list[str] | None:
        """列目标逻辑目录条目名；目录不存在 None。"""
        raise NotImplementedError


class LocalDirTarget(TargetAdapter):
    """NAS 本地目录目标（v1）。目标根必须在授权根内（T52 判定三态）。"""

    def __init__(self, root: Path, *, authorized_roots: list[str] | None = None,
                 default_pkgvar: str | None = None):
        self.root = Path(root)
        self._authorized_roots = authorized_roots
        self._default_pkgvar = default_pkgvar

    # -- 边界判定 -------------------------------------------------------

    def check_authorized(self) -> dict[str, Any]:
        """目标根授权三态判定（复用 fnos_openapi.check_dir_against_roots；
        适配器层不 import fnOS 模块——纯路径判定注入，测试/跨环境可用）。"""
        raw = str(self.root)
        if self._authorized_roots is None:
            # 未注入授权清单：不判拦截（由调用方 scheduler 注入；None=未知态放行）
            return {"authorized": True, "state": "ok", "matched_root": None}
        import fnos_openapi
        return fnos_openapi.check_dir_against_roots(
            raw, self._authorized_roots, default_pkgvar=self._default_pkgvar
        )

    # -- 物理路径 -------------------------------------------------------

    def _phys(self, rel_path: str) -> Path:
        """逻辑路径 → 物理路径（rel 以 / 分隔；防 .. 逃逸）。"""
        parts = [p for p in rel_path.split("/") if p not in ("", ".")]
        if ".." in parts:
            raise ValueError(f"目标相对路径含 ..: {rel_path}")
        return self.root.joinpath(*parts)

    # -- 协议实现 -------------------------------------------------------

    def probe(self) -> dict[str, Any]:
        verdict = self.check_authorized()
        if not verdict.get("authorized"):
            return {
                "ok": False, "writable": False, "state": verdict.get("state", "invalid"),
                "detail": f"目标目录不在授权根内: {self.root}",
            }
        try:
            exists = self.root.exists()
            writable = os.access(self.root, os.W_OK) if exists else False
            if not exists:
                self.root.mkdir(parents=True, exist_ok=True)
                writable = os.access(self.root, os.W_OK)
            return {
                "ok": writable, "writable": writable, "state": "ok" if writable else "unknown",
                "detail": f"{self.root} writable={writable}",
            }
        except OSError as exc:
            return {"ok": False, "writable": False, "state": "unknown", "detail": str(exc)}

    def put_file(self, local_path: Path, rel_path: str) -> dict[str, Any]:
        target = self._phys(rel_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(local_path, target)
        return {"ok": True, "size": target.stat().st_size, "md5": md5_file(target)}

    def put_bytes(self, data: bytes, rel_path: str) -> dict[str, Any]:
        target = self._phys(rel_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        h = hashlib.md5(data).hexdigest()
        return {"ok": True, "size": len(data), "md5": h}

    def delete_file(self, rel_path: str) -> dict[str, Any]:
        target = self._phys(rel_path)
        if target.exists():
            target.unlink()
        return {"ok": True}

    def read_manifest(self, rel_path: str) -> dict[str, Any] | None:
        target = self._phys(rel_path)
        if not target.exists():
            return None
        try:
            return json.loads(target.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise ValueError(f"目标清单损坏: {rel_path}") from exc

    def write_manifest(self, rel_path: str, payload: dict[str, Any]) -> dict[str, Any]:
        target = self._phys(rel_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        _atomic_write_json(target, payload)
        return {"ok": True}

    def list_dir(self, rel_path: str) -> list[str] | None:
        target = self._phys(rel_path)
        if not target.exists():
            return None
        return sorted(p.name for p in target.iterdir())


# ---------------------------------------------------------------------------
# 备份引擎主流程（T55.3）
# ---------------------------------------------------------------------------

def run_backup(
    source_dir: Path,
    target: TargetAdapter,
    *,
    gate: Any = None,
    volume_size: int | None = None,
    threshold: int = DEFAULT_BUCKET_THRESHOLD,
) -> dict[str, Any]:
    """备份引擎主流程（首备 + 增备统一）：扫描 → 差异 → 逐文件上传 → 清单更新。

    Args:
        source_dir: 源目录（照片目录）
        target: 目标适配器（LocalDirTarget / WebDAV）
        gate: 串行闸门（threading.Lock；None=直跑，测试用）
        volume_size: 分卷大小（None=不分卷直传）
        threshold: 分桶阈值

    Returns:
        {status, stats: {files_total/added/changed/removed/renamed/skipped/bytes},
         manifest_rel, detail?}
    """

    def _inner() -> dict[str, Any]:
        # ① 目标探测（授权三态 + 可写）
        probe = target.probe()
        if not probe.get("ok"):
            return {
                "status": "error",
                "detail": f"目标不可用: {probe.get('detail', '?')}",
                "state": probe.get("state"),
                "stats": {},
            }
        # ② 源扫描
        scan = scan_source_dir(source_dir)
        new_flat = flatten_tree(scan["tree"])
        # ③ 目标侧既有清单 → 扁平索引（无清单 = 首备）
        root_manifest = target.read_manifest(ROOT_MANIFEST)
        old_flat: dict[str, dict[str, Any]] = {}
        if root_manifest and root_manifest.get("flat"):
            old_flat = root_manifest["flat"]
        diff = compute_diff(old_flat, new_flat)
        # ④ 上传（added + changed；renamed 复用内容但路径变 → 也传）
        to_upload = diff["added"] + diff["changed"] + [r["to"] for r in diff["renamed"]]
        bytes_done = 0
        for rel in to_upload:
            src_file = source_dir.joinpath(*[p for p in rel.split("/") if p])
            if volume_size and src_file.stat().st_size > volume_size:
                # 大文件分卷（T55.2；分卷目录 .parts/<name>/，清单 .asmf 同入）
                part_dir_logical = f".parts/{src_file.name}"
                manifest = split_file(
                    src_file, source_dir.parent / ".tmp_parts" / src_file.name,
                    volume_size=volume_size,
                )
                # 分卷逐片上传
                for part in manifest["parts"]:
                    part_local = (source_dir.parent / ".tmp_parts" / src_file.name / part["name"])
                    target.put_file(
                        part_local, f"{part_dir_logical}/{part['name']}"
                    )
                target.write_manifest(
                    f"{part_dir_logical}/{src_file.name}{SPLIT_MANIFEST_SUFFIX}",
                    manifest,
                )
                bytes_done += manifest["total_size"]
            else:
                res = target.put_file(src_file, rel)
                if res.get("ok"):
                    bytes_done += res.get("size", 0)
        # ⑤ 清单更新（原子写；含扁平索引供下次差异）
        stats = {
            "files_total": len(new_flat),
            "added": len(diff["added"]),
            "changed": len(diff["changed"]),
            "removed": len(diff["removed"]),
            "renamed": len(diff["renamed"]),
            "skipped_mtime_only": len(diff["skipped_mtime_only"]),
            "unchanged_count": diff["unchanged_count"],
            "bytes": bytes_done,
        }
        target.write_manifest(ROOT_MANIFEST, {
            "schema": MANIFEST_SCHEMA_VERSION,
            "updated_at": time.time(),
            "stats": stats,
            "flat": new_flat,
        })
        return {"status": "ok", "stats": stats, "manifest_rel": ROOT_MANIFEST}

    if gate is None:
        return _inner()
    with gate:
        return _inner()


# ---------------------------------------------------------------------------
# WebDAV 客户端 + WebDAV 目标适配器（T55.4，纯标准库）
# ---------------------------------------------------------------------------

import base64 as _b64
import urllib.error
import urllib.parse as _up
import urllib.request as _ur


class WebDavClient:
    """WebDAV 客户端（urllib 纯标准库）：PUT/GET/MKCOL/PROPFIND/DELETE + Basic Auth
    + 超时重试。

    重试语义：网络层异常/5xx → 指数退避重试（默认 3 次，GET/PUT/DELETE 皆可重试；
    MKCOL 幂等）。PROPFIND 405 → capability propfind=False（降级走 GET 清单）。
    """

    def __init__(self, base_url: str, *, username: str = "", password: str = "",
                 timeout: int = 30, max_retries: int = 3, auth: Any = None):
        self.base_url = base_url.rstrip("/")
        self.username = username
        self.password = password
        self.timeout = timeout
        self.max_retries = max_retries
        self.capabilities: dict[str, bool] = {"propfind": True}
        self._auth = auth  # 可注入的 auth 签名函数（测试用；None=Basic）

    # -- 基础 ------------------------------------------------------------

    def _url(self, rel_path: str) -> str:
        parts = [p for p in rel_path.split("/") if p not in ("", ".")]
        if ".." in parts:
            raise ValueError(f"WebDAV 相对路径含 ..: {rel_path}")
        return self.base_url + "/" + "/".join(_up.quote(p) for p in parts)

    def _auth_header(self) -> dict[str, str]:
        if self._auth is not None:
            return {"Authorization": self._auth()}
        if self.username or self.password:
            token = _b64.b64encode(
                f"{self.username}:{self.password}".encode("utf-8")
            ).decode("ascii")
            return {"Authorization": f"Basic {token}"}
        return {}

    def _request(self, method: str, rel_path: str, *, data: bytes | None = None,
                 headers: dict[str, str] | None = None,
                 retry_on_5xx: bool = True) -> tuple[int, dict[str, str], bytes]:
        """发请求（带重试）；返回 (status, headers, body)。4xx 不重试。"""
        url = self._url(rel_path)
        last_exc: Exception | None = None
        attempts = max(1, self.max_retries)
        for i in range(attempts):
            req = _ur.Request(url, data=data, method=method)
            for k, v in self._auth_header().items():
                req.add_header(k, v)
            for k, v in (headers or {}).items():
                req.add_header(k, v)
            try:
                with _ur.urlopen(req, timeout=self.timeout) as resp:
                    return resp.status, dict(resp.headers), resp.read()
            except _ur.HTTPError as exc:
                body = b""
                try:
                    body = exc.read()
                except Exception:  # noqa: BLE001
                    pass
                status = exc.code
                if 500 <= status < 600 and retry_on_5xx and i < attempts - 1:
                    time.sleep(0.1 * (2 ** i))  # 退避 0.1s/0.2s/0.4s
                    continue
                return status, dict(exc.headers or {}), body
            except (_ur.URLError, OSError) as exc:
                last_exc = exc
                if i < attempts - 1:
                    time.sleep(0.1 * (2 ** i))
                    continue
                raise
        raise last_exc or RuntimeError("unreachable")

    # -- WebDAV 动作 ------------------------------------------------------

    def put(self, rel_path: str, data: bytes) -> int:
        st, _h, _b = self._request("PUT", rel_path, data=data,
                                   headers={"Content-Type": "application/octet-stream"})
        return st

    def get(self, rel_path: str) -> tuple[int, bytes]:
        st, _h, body = self._request("GET", rel_path)
        return st, body

    def mkcol(self, rel_path: str) -> int:
        st, _h, _b = self._request("MKCOL", rel_path, retry_on_5xx=True)
        return st

    def delete(self, rel_path: str) -> int:
        st, _h, _b = self._request("DELETE", rel_path)
        return st

    def propfind(self, rel_path: str) -> tuple[int, list[str]]:
        """PROPFIND 列目录；405 → 记 propfind=False 并返回降级信号。"""
        st, _h, body = self._request(
            "PROPFIND", rel_path,
            headers={"Depth": "1", "Content-Type": "application/xml"},
        )
        if st == 405:
            self.capabilities["propfind"] = False
            return 405, []
        if st != 207:
            return st, []
        return 207, _parse_propfind_names(body)


def _parse_propfind_names(body: bytes) -> list[str]:
    """极简 PROPFIND 207 响应解析：抽 <D:href> 或 <d:href> 的最后一段。"""
    import re
    text = body.decode("utf-8", "replace")
    hrefs = re.findall(r"<(?:\w+:)?href>\s*([^<]+?)\s*</(?:\w+:)?href>", text, re.I)
    names: list[str] = []
    for h in hrefs:
        name = h.rstrip("/").rsplit("/", 1)[-1]
        if name and _up.unquote(name) not in (".", ""):
            names.append(_up.unquote(name))
    # 第一个 href 是目录本身 → 去掉
    return names[1:] if names else []


class WebDavTarget(TargetAdapter):
    """WebDAV 备份目标（实现 T55.3 协议；能力降级：无 PROPFIND 时 GET 清单代列目录）。"""

    def __init__(self, client: WebDavClient):
        self.client = client

    def probe(self) -> dict[str, Any]:
        st, _names = self.client.propfind("")
        if st == 405 or st == 404 or st == 200 or st == 207:
            # 可达即 ok（PUT 权限实际以上传验证）
            return {"ok": True, "writable": True, "state": "ok",
                    "detail": f"WebDAV probe HTTP {st} propfind={self.client.capabilities['propfind']}"}
        return {"ok": False, "writable": False, "state": "unknown",
                "detail": f"WebDAV probe HTTP {st}"}

    def _ensure_parent(self, rel_path: str) -> None:
        """逐级 MKCOL 父目录（405/已存在皆容忍）。"""
        parts = [p for p in rel_path.split("/") if p]
        for i in range(1, len(parts)):
            prefix = "/".join(parts[:i])
            self.client.mkcol(prefix)

    def put_file(self, local_path: Path, rel_path: str) -> dict[str, Any]:
        self._ensure_parent(rel_path)
        data = local_path.read_bytes()
        st = self.client.put(rel_path, data)
        if st not in (200, 201, 204):
            return {"ok": False, "detail": f"PUT HTTP {st}"}
        return {"ok": True, "size": len(data), "md5": hashlib.md5(data).hexdigest()}

    def put_bytes(self, data: bytes, rel_path: str) -> dict[str, Any]:
        self._ensure_parent(rel_path)
        st = self.client.put(rel_path, data)
        if st not in (200, 201, 204):
            return {"ok": False, "detail": f"PUT HTTP {st}"}
        return {"ok": True, "size": len(data), "md5": hashlib.md5(data).hexdigest()}

    def delete_file(self, rel_path: str) -> dict[str, Any]:
        st = self.client.delete(rel_path)
        return {"ok": st in (200, 204, 404)}

    def read_manifest(self, rel_path: str) -> dict[str, Any] | None:
        st, body = self.client.get(rel_path)
        if st == 404:
            return None
        if st != 200:
            raise ValueError(f"目标清单读取失败 HTTP {st}: {rel_path}")
        try:
            return json.loads(body.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ValueError(f"目标清单损坏: {rel_path}") from exc

    def write_manifest(self, rel_path: str, payload: dict[str, Any]) -> dict[str, Any]:
        return self.put_bytes(
            json.dumps(payload, ensure_ascii=False).encode("utf-8"), rel_path
        )

    def list_dir(self, rel_path: str) -> list[str] | None:
        """列目录：PROPFIND 优先；能力降级 → GET 目录清单文件（.asdir.json）代。"""
        if self.client.capabilities.get("propfind", True):
            st, names = self.client.propfind(rel_path)
            if st == 207:
                return names
            if st == 404:
                return None
        # 降级：GET .asdir.json 的 dirs/files 字段
        st, body = self.client.get(
            (rel_path.rstrip("/") + "/" + DIR_MANIFEST) if rel_path else DIR_MANIFEST
        )
        if st == 404:
            return None
        if st != 200:
            return None
        try:
            payload = json.loads(body.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            return None
        names = [f["name"] for f in payload.get("files", [])]
        names += [d for d in payload.get("dirs", [])]
        return sorted(names) or None


# ---------------------------------------------------------------------------
# 备份 job 模型与串行队列（T55.5）
# ---------------------------------------------------------------------------

class BackupJobState:
    """单账号备份任务状态机：idle → queued → running → done/failed。

    状态字段对齐 daemon progress 快照（phase/files_done/files_total/bytes_done/rate），
    前端可直接渲染。线程安全（内部锁）。
    """

    def __init__(self, account_id: str):
        self.account_id = account_id
        self._lock = threading.Lock()
        self._state: dict[str, Any] = {
            "phase": "idle",       # idle / queued / running / done / failed
            "queued_at": None,
            "started_at": None,
            "finished_at": None,
            "current_file": "",
            "files_done": 0,
            "files_total": 0,
            "bytes_done": 0,
            "rate": 0.0,           # bytes/sec
            "error": "",
            "last_stats": None,    # 最近一次 run_backup 的 stats
        }

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            out = dict(self._state)
            out["account_id"] = self.account_id
            return out

    def mark(self, **fields) -> None:
        with self._lock:
            self._state.update(fields)

    # -- 状态机迁移 -----------------------------------------------------

    def enqueue(self) -> None:
        self.mark(phase="queued", queued_at=time.time(), error="")

    def start(self) -> None:
        self.mark(phase="running", started_at=time.time(),
                  files_done=0, bytes_done=0, current_file="")

    def progress(self, *, current_file: str = "", files_done: int = 0,
                 files_total: int = 0, bytes_done: int = 0, rate: float = 0.0) -> None:
        self.mark(current_file=current_file, files_done=files_done,
                  files_total=files_total, bytes_done=bytes_done, rate=rate)

    def finish(self, *, stats: dict[str, Any] | None = None) -> None:
        self.mark(phase="done", finished_at=time.time(), last_stats=stats,
                  current_file="")

    def fail(self, error: str) -> None:
        self.mark(phase="failed", finished_at=time.time(), error=error,
                  current_file="")


class BackupQueue:
    """全局备份串行队列：同一时刻仅一个备份任务运行；排队等待前端可见。

    内部单线程 worker + queue.Queue；与照片同步共用外部传入的 sync_gate
    （跨账号同步/备份全局互斥，不抢 IO）。
    """

    def __init__(self, sync_gate: Any = None):
        import queue
        self._queue: "queue.Queue[tuple[str, Any]]" = queue.Queue()
        self._gate = sync_gate
        self._jobs: dict[str, BackupJobState] = {}
        self._jobs_lock = threading.Lock()
        self._worker = threading.Thread(target=self._run_worker, daemon=True,
                                        name="backup-queue")
        self._worker.start()

    def job(self, account_id: str) -> BackupJobState:
        """取（或建）账号 job 状态。"""
        with self._jobs_lock:
            if account_id not in self._jobs:
                self._jobs[account_id] = BackupJobState(account_id)
            return self._jobs[account_id]

    def trigger(self, account_id: str, runner: Any) -> dict[str, Any]:
        """手动触发：job 入队（runner 签名 () -> dict run_backup 结果）。

        同一账号已有 queued/running 任务 → 拒绝重复入队。
        Returns: {status: ok/queued_already/error}
        """
        state = self.job(account_id)
        snap = state.snapshot()
        if snap["phase"] in ("queued", "running"):
            return {"status": "error", "message": "该账号已有备份任务排队/运行中"}
        state.enqueue()
        self._queue.put((account_id, runner))
        return {"status": "ok", "message": "已加入备份队列"}

    def _run_worker(self) -> None:
        import queue as _q
        while True:
            try:
                account_id, runner = self._queue.get(timeout=1)
            except _q.Empty:
                continue
            state = self.job(account_id)
            state.start()
            try:
                if self._gate is not None:
                    with self._gate:
                        result = runner()
                else:
                    result = runner()
            except Exception as exc:  # noqa: BLE001 - job 级隔离
                state.fail(f"{type(exc).__name__}: {exc}")
                continue
            if result.get("status") == "ok":
                state.finish(stats=result.get("stats"))
            else:
                state.fail(result.get("detail") or "备份失败")

    def status_all(self) -> list[dict[str, Any]]:
        """全部 job 快照（前端列表渲染）。"""
        with self._jobs_lock:
            return [self._jobs[a].snapshot() for a in sorted(self._jobs)]
