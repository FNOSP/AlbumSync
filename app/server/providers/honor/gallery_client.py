"""荣耀云图库数据面客户端（T58.2）。

基于 SPIKE-RESULT.md 增补六 + 增补九实测协议实现：
- queryAlbum：相册列表（实体相册 default-album-200--*；default-album-1 = 所有照片虚拟相册）
- dateInfo：日期分组 {date, photoNum, videoNum}
- queryFileInfo?date=：按日拉文件（含相册外照片；分页 count/currentNum/hasNext）
- queryFileDetail：POST → 1_ 原图 cloudPath + displayName + size + hash
- 统一 403/40014 → HonorGalleryAuthChallengeError 上抛（gallery_auth 两段式衔接）

所有请求经门户会话的 cookie opener（hc_CSRF_Token 头 + Device-Type）。
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from hwcloudpd.models import AlbumInfo, MediaStub

from providers.honor import cas_client as hc
from providers.honor.gallery_auth import (
    HonorGalleryAuthChallengeError,
    is_gallery_challenge,
)


class HonorGalleryError(Exception):
    """数据面 API 非挑战类错误（协议/参数/网络）。"""


def _headers(csrf_token: str) -> dict[str, str]:
    return {
        "User-Agent": hc.USER_AGENT,
        "Csrftoken": csrf_token,
        "Device-Type": "portal",
        "Accept": "application/json",
        "Referer": hc.PORTAL_BASE + "/album/timePhoto",
    }


def _get_json(portal_session: Any, url: str) -> dict[str, Any]:
    """GET → JSON；403/40014 统一转挑战错误。"""
    req = urllib.request.Request(url, method="GET",
                                 headers=_headers(portal_session.csrf_token))
    try:
        with portal_session._opener.open(req, timeout=30) as resp:
            return json.loads(resp.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as exc:
        body = ""
        try:
            body = exc.read(300).decode("utf-8", "ignore")
        except Exception:  # noqa: BLE001
            pass
        if is_gallery_challenge(exc.code, body):
            raise HonorGalleryAuthChallengeError(
                "图库需要短信二次授权（会话未授权或已失效）"
            ) from exc
        raise HonorGalleryError(f"GET HTTP {exc.code}: {body[:120]}") from exc
    except (urllib.error.URLError, OSError) as exc:
        raise HonorGalleryError(f"GET 网络失败: {exc}") from exc


def _post_json(portal_session: Any, url: str, payload: dict[str, Any]) -> dict[str, Any]:
    """POST JSON → 响应 JSON；403/40014 统一转挑战错误。"""
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers = _headers(portal_session.csrf_token)
    headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, method="POST", headers=headers)
    try:
        with portal_session._opener.open(req, timeout=30) as resp:
            return json.loads(resp.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as exc:
        body = ""
        try:
            body = exc.read(300).decode("utf-8", "ignore")
        except Exception:  # noqa: BLE001
            pass
        if is_gallery_challenge(exc.code, body):
            raise HonorGalleryAuthChallengeError(
                "图库需要短信二次授权（会话未授权或已失效）"
            ) from exc
        raise HonorGalleryError(f"POST HTTP {exc.code}: {body[:120]}") from exc
    except (urllib.error.URLError, OSError) as exc:
        raise HonorGalleryError(f"POST 网络失败: {exc}") from exc


def list_albums(portal_session: Any) -> list[AlbumInfo]:
    """相册列表 → 引擎 AlbumInfo（含 default-album-1 所有照片虚拟相册）。

    queryAlbum 分页 pageNo/pageSize；实测 data 为数组直接返回。
    """
    albums: list[AlbumInfo] = []
    page = 1
    while True:
        url = (hc.PORTAL_BASE + "/portal/gallery/queryAlbum"
               f"?pageNo={page}&pageSize=50&langCode=zh-cn")
        data = _get_json(portal_session, url)
        items = data.get("data") or []
        if not isinstance(items, list):
            break
        for a in items:
            aid = str(a.get("albumId") or "")
            if not aid:
                continue
            albums.append(AlbumInfo(
                album_id=aid,
                name=str(a.get("albumName") or ""),
                album_version="",
                owner_id=None,
                img_num=0,
                video_num=0,
                is_virtual=aid == "default-album-1",
                is_recycle=False,
            ))
        if len(items) < 50:
            break
        page += 1
    return albums


def date_groups(portal_session: Any) -> list[dict[str, Any]]:
    """dateInfo → [{date, photoNum, videoNum}]（增量同步遍历入口）。"""
    url = hc.PORTAL_BASE + "/portal/gallery/dateInfo?langCode=zh-cn"
    data = _get_json(portal_session, url)
    groups = data.get("data") or []
    return [g for g in groups if isinstance(g, dict) and g.get("date")]


def list_files_by_date(portal_session: Any, date: str, *,
                       current_num: int = 0, count: int = 20) -> dict[str, Any]:
    """按日拉文件（分页）：queryFileInfo?date= → {items: [MediaStub], hasNext}。

    字段映射（增补九 §5-⑩）：uniqueId→unique_id、albumId→album_id、
    datetaken→create_time_ms、fileType→file_type（int→str）、isHwFavorite→is_fav。
    """
    url = (hc.PORTAL_BASE + "/portal/gallery/queryFileInfo"
           f"?currentNum={current_num}&count={count}&date={urllib.parse.quote(date)}"
           f"&timestamp={_now_ms()}&langCode=zh-cn")
    data = _get_json(portal_session, url)
    d = data.get("data") or {}
    raw_items = d.get("itemList") or []
    items = []
    for it in raw_items:
        uid = str(it.get("uniqueId") or "")
        if not uid:
            continue
        items.append(MediaStub(
            unique_id=uid,
            album_id=str(it.get("albumId") or ""),
            album_name="",
            file_type=str(it.get("fileType") or "1"),
            create_time_ms=int(it.get("datetaken") or 0),
            is_fav=int(it.get("isHwFavorite") or 0),
        ))
    return {"items": items, "has_next": bool(d.get("hasNext")),
            "current_num": int(d.get("currentNum") or current_num)}


def file_detail(portal_session: Any, local_media_id: str, unique_id: str,
                *, file_type: int = 1) -> dict[str, Any]:
    """queryFileDetail → {name, size, cloud_path, hash, resolution}（1_ 原图路径）。"""
    url = hc.PORTAL_BASE + "/portal/gallery/queryFileDetail?langCode=zh-cn"
    payload = {
        "localMediaIdList": [local_media_id],
        "uniqueIdList": [unique_id],
        "type": file_type,
    }
    data = _post_json(portal_session, url, payload)
    raw = data.get("data")
    if isinstance(raw, list):
        raw = raw[0] if raw else None
    if not isinstance(raw, dict):
        raise HonorGalleryError(f"queryFileDetail 响应异常: {json.dumps(data)[:150]}")
    return {
        "name": str(raw.get("displayName") or ""),
        "size": int(raw.get("size") or 0),
        "cloud_path": str(raw.get("cloudPath") or ""),
        "hash": str(raw.get("hash") or ""),
        "resolution": str(raw.get("resolution") or ""),
    }


def gallery_stats(portal_session: Any) -> dict[str, Any]:
    """statInfo（POST body 空数组 `[]`——增补九实测形态）→ 照片/视频统计。

    Returns: {photo_num, video_num, photo_fav_num, video_fav_num, current_time_ms}
    """
    url = hc.PORTAL_BASE + "/portal/gallery/statInfo?langCode=zh-cn"
    req = urllib.request.Request(
        url, data=b"[]", method="POST",
        headers={**_headers(portal_session.csrf_token),
                 "Content-Type": "application/json"},
    )
    try:
        with portal_session._opener.open(req, timeout=30) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as exc:
        body = ""
        try:
            body = exc.read(300).decode("utf-8", "ignore")
        except Exception:  # noqa: BLE001
            pass
        if is_gallery_challenge(exc.code, body):
            raise HonorGalleryAuthChallengeError(
                "图库需要短信二次授权（会话未授权或已失效）"
            ) from exc
        raise HonorGalleryError(f"statInfo HTTP {exc.code}: {body[:120]}") from exc
    d = data.get("data") or {}
    return {
        "photo_num": int(d.get("photoNum") or 0),
        "video_num": int(d.get("videoNum") or 0),
        "photo_fav_num": int(d.get("photoFavNum") or 0),
        "video_fav_num": int(d.get("videoFavNum") or 0),
        "current_time_ms": int(d.get("currentTime") or 0),
    }


def _now_ms() -> int:
    import time
    return int(time.time() * 1000)


def fileproxy_download_url(cloud_path: str, file_name: str) -> str:
    """构造原图下载 URL（域名修正：fileproxy-drcn.cloud.honor.com，增补九定案）。"""
    return (hc.FILEPROXY_BASE + "/fileproxy/files/content?cloudPath="
            + urllib.parse.quote(cloud_path, safe="")
            + "&fileName=" + urllib.parse.quote(file_name, safe=""))
