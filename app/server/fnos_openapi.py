#!/usr/bin/env python3
"""fnOS 官方开放 API 客户端（apiscope Unix Socket）。

通过官方 API 实时查询应用中心授权的目录清单——这是唯一既能实时反映授权变更、
包用户又有权调用的正解（环境变量是启动快照，appcenter 数据库包用户无权读）。

设计要点（docs/fnos-open-api-research.md）：
- 只读：仅调用 GET 类 req（getUserAccessibleFolders / getSharedAccessibleFolders），
  绝不调用 del* 接口（应用中心授权是系统层资产，应用无权也不应删除）。
- token 每次从 environ 读，不缓存、不持久化（官方要求）。
- 失败降级：token 缺失/socket 不可达/超时/业务错误 → 返回空清单，不抛异常，
  保证降级到现有 custom + TRIM_DATA_SHARE_PATHS 行为，应用仍可用。
"""
from __future__ import annotations

import json
import os
import re
import socket
import time
from typing import Any

# apiscope socket 与端点
APISCOPE_SOCKET = "/var/run/trim_open_gateway_apiscope.socket"
APISCOPE_PATH = "/api/v1/trimapp"

# 能力标识（从 /usr/trim/bin/trim_open_gateway 二进制提取并 socket 实调确认，见调研文档）
REQ_GET_USER_DIRS = "trim.file.getUserAccessibleFolders"
REQ_GET_SHARED_DIRS = "trim.file.getSharedAccessibleFolders"

# 成功业务码
CODE_OK = 0


def _token() -> str:
    """每次从环境变量读取 token（官方要求：不缓存，token 可能更新）。"""
    return (os.environ.get("TRIM_API_TOKEN") or "").strip()


def call(req: str, data: dict[str, Any] | None = None, *,
         timeout: float = 3.0, token: str | None = None) -> dict[str, Any]:
    """调用 apiscope 后端 API，返回解析后的 {code, msg, data}。

    任何失败（token 缺失/socket 不可达/超时/非法 JSON）都返回
    {"code": <非0>, "msg": <原因>, "data": None}，不抛异常。
    参数 token 仅供测试注入；生产从 environ 读。
    """
    tk = token if token is not None else _token()
    if not tk:
        return {"code": -1, "msg": "TRIM_API_TOKEN 未注入（请声明 api-scope 并重启应用）", "data": None}
    if not os.path.exists(APISCOPE_SOCKET):
        return {"code": -2, "msg": f"apiscope socket 不存在: {APISCOPE_SOCKET}", "data": None}

    body = json.dumps({
        "reqId": str(int(time.time() * 1000)),
        "req": req,
        "appName": (os.environ.get("TRIM_APPNAME") or "AlbumSync").strip(),
        "data": data or {},
    }).encode("utf-8")

    # Windows 本地开发无 AF_UNIX（生产 fnOS/Linux 才有），直接降级不崩
    af_unix = getattr(socket, "AF_UNIX", None)
    if af_unix is None:
        return {"code": -2, "msg": "当前平台不支持 AF_UNIX（仅 fnOS/Linux 可用）", "data": None}

    try:
        with socket.socket(af_unix, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect(APISCOPE_SOCKET)
            request = (
                f"POST {APISCOPE_PATH} HTTP/1.1\r\n"
                f"Host: localhost\r\n"
                f"Content-Type: application/json\r\n"
                f"Authorization: Bearer {tk}\r\n"
                f"Content-Length: {len(body)}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii") + body
            s.sendall(request)
            chunks: list[bytes] = []
            while True:
                buf = s.recv(65536)
                if not buf:
                    break
                chunks.append(buf)
        raw = b"".join(chunks)
        # 分离 HTTP 头/体（支持 \r\n\r\n 与 \n\n）
        sep = raw.find(b"\r\n\r\n")
        if sep >= 0:
            payload = raw[sep + 4:]
        else:
            sep = raw.find(b"\n\n")
            payload = raw[sep + 2:] if sep >= 0 else raw
        result = json.loads(payload.decode("utf-8"))
        if not isinstance(result, dict):
            return {"code": -3, "msg": "API 响应非对象", "data": None}
        return result
    except (OSError, TimeoutError, ValueError, UnicodeDecodeError) as exc:
        return {"code": -4, "msg": f"API 调用失败: {exc}", "data": None}


def _extract_paths(data: Any) -> list[dict[str, Any]]:
    """从 API data 中提取授权目录路径（兼容多种结构，鲁棒解析）。

    fnOS 版本间 data 结构可能不同（folders/paths/list 或嵌套对象数组），
    这里遍历常见形态，提取出 {path, perm, source} 列表；解析不出返回空。
    真实响应夹具在 T49.9 部署后校正。
    """
    out: list[dict[str, Any]] = []
    seen: set[str] = set()

    def add(path: str, perm: Any = None) -> None:
        p = str(path or "").strip()
        # fnOS 返回的都是 POSIX 绝对路径（/vol1/...）；不用 os.path.isabs——
        # Windows 本地开发时它对 '/vol1/...' 返回 False，会误杀合法路径。
        if not (p.startswith("/") or re.match(r"^[A-Za-z]:[\\/]", p)) or p in seen:
            return
        seen.add(p)
        out.append({"path": p, "perm": perm, "source": "fnos"})

    if data is None:
        return out
    if isinstance(data, list):
        for item in data:
            if isinstance(item, str):
                add(item)
            elif isinstance(item, dict):
                add(item.get("path") or item.get("folder") or item.get("dir") or "",
                    item.get("perm"))
        return out
    if isinstance(data, dict):
        # 常见包裹：folders / paths / list / accessiblePaths / authorizedPaths / items
        for key in ("folders", "paths", "list", "items", "accessiblePaths",
                    "authorizedPaths", "accessibleFolders", "data"):
            val = data.get(key)
            if isinstance(val, list) or isinstance(val, dict):
                nested = _extract_paths(val)
                if nested:
                    out.extend(nested)
                    # 去重（nested 内部去重，但跨 key 可能重复）
                    dedup: list[dict[str, Any]] = []
                    s2: set[str] = set()
                    for n in out:
                        if n["path"] not in s2:
                            s2.add(n["path"])
                            dedup.append(n)
                    out = dedup
        # 顶层直接是 {"path": ...}
        if not out and data.get("path"):
            add(data.get("path"), data.get("perm"))
    return out


def query_authorized_dirs(*, token: str | None = None) -> list[dict[str, Any]]:
    """查询应用中心授权的目录清单（只读）。

    同时调用 user + shared 两个 GET req，合并去重。任何失败都降级为空列表
    （不抛异常），让调用方回退到现有 custom + TRIM_DATA_SHARE_PATHS 行为。
    """
    result: list[dict[str, Any]] = []
    seen: set[str] = set()
    for req in (REQ_GET_USER_DIRS, REQ_GET_SHARED_DIRS):
        resp = call(req, {}, token=token)
        if resp.get("code") != CODE_OK:
            continue  # 单项失败不影响另一项
        for item in _extract_paths(resp.get("data")):
            if item["path"] not in seen:
                seen.add(item["path"])
                result.append(item)
    return result


def _query_authorized_with_status(*, token: str | None = None) -> tuple[list[str], bool]:
    """返回 (授权路径列表, 查询是否成功)。

    与 query_authorized_dirs 的区别：区分"清单真的为空"与"API 调用失败"——
    T52.1 判定授权失效时，API 失败必须返回未知态，不能误判成"授权全没了"。
    """
    paths: list[str] = []
    seen: set[str] = set()
    any_success = False
    for req in (REQ_GET_USER_DIRS, REQ_GET_SHARED_DIRS):
        resp = call(req, {}, token=token)
        if resp.get("code") != CODE_OK:
            continue
        any_success = True  # 至少一个 req 成功，说明 token/通道正常
        for item in _extract_paths(resp.get("data")):
            p = item["path"]
            if p not in seen:
                seen.add(p)
                paths.append(p)
    return paths, any_success


def _is_within(path: str, root: str) -> bool:
    """path 是否等于 root 或位于 root 子目录内（realpath + commonpath，非前缀匹配）。"""
    try:
        p = os.path.realpath(path)
        r = os.path.realpath(root)
        # commonpath 在不同盘符会抛 ValueError
        return os.path.commonpath([p, r]) == r
    except (ValueError, OSError):
        return False


def check_dir_against_roots(photos_dir: str, authorized_roots: list[str],
                            *, default_pkgvar: str | None = None) -> dict[str, Any]:
    """纯判定（不调 API）：账号目录是否落在给定授权根清单内。

    供批量场景复用——调用方先拉一次授权清单，再对每个账号判定，避免 N 次 API 调用。
    authorized_roots 为 None 语义由调用方处理；这里只做路径判定。
    """
    raw = str(photos_dir or "").strip()
    if not raw:
        return {"authorized": True, "state": "ok", "matched_root": None}
    if default_pkgvar and _is_within(raw, default_pkgvar):
        return {"authorized": True, "state": "ok", "matched_root": None}
    for root in authorized_roots or []:
        if _is_within(raw, root):
            return {"authorized": True, "state": "ok", "matched_root": root}
    return {"authorized": False, "state": "invalid", "matched_root": None}


def check_dir_authorized(photos_dir: str, *, token: str | None = None,
                         default_pkgvar: str | None = None) -> dict[str, Any]:
    """判定账号 photos_dir 是否仍落在应用中心授权目录内（T52.1）。

    返回 {"authorized": bool|None, "state": str, "matched_root": str|None}：
    - state="ok" + authorized=True：落在某授权根内
    - state="invalid" + authorized=False：API 查询成功，但不落在任何授权根内（真失效）
    - state="unknown" + authorized=None：API 失败/无 token（不能误判失效）
    - 应用自身数据目录（default_pkgvar 内，如默认 photos_dir）不依赖应用中心授权 → ok

    photos_dir 为空时视为"默认目录"，返回 ok（默认目录在应用数据目录内，不受授权影响）。
    """
    raw = str(photos_dir or "").strip()
    if not raw:
        return {"authorized": True, "state": "ok", "matched_root": None}  # 默认目录

    # 应用数据目录内的路径不依赖应用中心授权
    if default_pkgvar and _is_within(raw, default_pkgvar):
        return {"authorized": True, "state": "ok", "matched_root": None}

    paths, ok = _query_authorized_with_status(token=token)
    if not ok:
        return {"authorized": None, "state": "unknown", "matched_root": None}
    for root in paths:
        if _is_within(raw, root):
            return {"authorized": True, "state": "ok", "matched_root": root}
    return {"authorized": False, "state": "invalid", "matched_root": None}
