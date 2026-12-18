# 荣耀云相册 Web API 调研报告（T56 候选）

> 调研日期：2026-12-14 · 方式：公开资料全网检索（荣耀官方支持文档 / 开发者平台 / GitHub / Gitee / 荣耀俱乐部）
> 结论先行：**协议层与华为云空间语义同源但命名已全面重构**（实证见 `spike-honor/SPIKE-RESULT.md`），接入可行，推荐**cURL 导入（P0）+ 自建 `providers/honor/` 独立客户端**路线，账密直登被极验滑块拦截（合规墙，不可也不应自动绕过）。本文不含任何账号凭据。
> **2026-12-14 深夜更新：T56.0 协议实证 spike 已完成**——全部图库端点、鉴权头、cookie 模型、登录链路已用纯标准库 urllib + bundle 逆向拿下，接口清单与华为的语义映射见 `docs/spike-honor/SPIKE-RESULT.md`（§1.1 对照表替换下文 §4 的推断版本）。

## 1. 背景：荣耀云与华为云的分家时间线

| 时间 | 事件 | 对本项目意义 |
|---|---|---|
| 2020-11 | 荣耀从华为独立 | 协议同源的起点 |
| 2020-11 ~ 2023-11 | 荣耀设备继续用**华为云空间** | 这批老设备的照片在 cloud.huawei.com，**现有 huawei provider 已覆盖**，无需新开发 |
| 2023-11-23 | 分水岭：此后上市设备（荣耀 100 系列及以后，除 Magic V2 RSR 保时捷设计）预装**荣耀云** | 这批设备的图库在 cloud.honor.com，才是本调研的目标 |

（来源：荣耀官方支持文档 zh-cn15841541、zh-cn15863271）

⚠️ 用户侧提示：老荣耀手机（2023-11-23 前上市）用华为账号 + 现有华为 provider 即可；**只有新荣耀设备需要本新平台**。这个边界要在 UI/文档里向用户讲清楚。

## 2. 官方开放 API：没有图库数据接口

荣耀开发者平台（developer.honor.com）开放的能力：荣耀账号 OAuth2.0（kitId=11001）、推送、IAP、运动健康、HONOR Connect 云云接入、媒体数据服务（MediaData Kit，**仅端侧 Android**，访问本机相册，非云相册）。**没有任何云相册/云空间的数据读写 API。**

OAuth 体系（仅供了解，非接入路径）：
- 授权：`https://hnoauth-login.cloud.honor.com/oauth2/v3/authorize`；换 token：`POST /oauth2/v3/token`（AT 1h + refresh_token，id_token JWT iss=`https://honorid.hihonor.com`）
- 这是给三方 App 接「荣耀账号登录」用的，拿到的 scope 不含云图库数据，**对备份相册没用**

普通用户唯一入口 = 网页版 `https://cloud.honor.com`（登录荣耀账号 → 图库模块，支持查看/下载/上传/删除）：
- 批量下载：单次 ≤100 条、≤20GB，打包 zip
- 批量上传：单次 ≤100 条、≤4GB（jpg/png/webp/heif + MP4/MOV/AVI/MKV）
- 网页端可「仅删云端保本地」（关同步开关后操作）

## 3. 开源生态：没有现成轮子（2026-12-14 二轮复查确认）

- GitHub / Gitee 搜索 `honorcloudpd` / `honor cloud photos download` / `hihonor cloud` / `hihonor gallery` / 荣耀云空间 逆向：**0 个云相册逆向项目**。荣耀相关开源只有固件/OTA 工具（honor-tools）、HiSuite 本地备份解密（kobackup-decrypt），均不相干。
- GitHub 仓库搜索 `hihonor cloud`、`honor cloud photo download` 均为 0 结果；用华为侧接口名（getSimpleFile/queryAlbumInfo/getSingleUrl）+ cloud.honor.com 全网检索无任何荣耀侧调用代码；上游 tuber0613/hwcloudpd 的 issues 搜 honor 为 0 条（连需求都没人提过）；Greasyfork 无 cloud.honor.com 专用脚本；Gitee 仅有官方 MediaData Kit 示例（**端侧本机相册**，非云相册）。
- **可作蓝图的华为同类项目**：`lehuaner/Cloud-Space-API`（Python SDK，MIT，含登录/图库/云盘全模块，接口映射文档完整）——基址写死 `cloud.huawei.com`，但其 `/album/*` 接口清单、cookie 模型（CSRFToken/userId）、traceId 前缀正是荣耀云 Web 端〔推断〕同构的那套。
- 本项目 vendored 引擎（hwcloudpd client.py/auth.py/cas_auth.py）本身就是最完整的华为协议实现，**移植蓝本现成**。
- **意外收获：官方 PC 客户端「图片传输助手」**（下载页 `https://cloud.honor.com/pcclient/download`，另有安卓版 migrate-apk）。用途 = 华为云图库 → 荣耀云迁移，即**同时登录双云的官方桌面应用**（必然实现华为云下载 + 荣耀云登录/上传全套协议）。XDA honor-tools 对 HonorSuite 的 patch + mitmproxy 逆向手法可复用 → 这是浏览器 DevTools 之外**第二条协议情报来源**，且能看到荣耀侧非浏览器形态的接口与鉴权。注意：一次迁移后华为账号锁定（仅支持迁移一次），逆向仅供协议观察，不做迁移工具。

## 4. 协议对照（已被实证修正——以 SPIKE-RESULT.md §1.1 为准）

> ⚠️ 本节为调研期推断，**实测证明荣耀已重构命名**：`/album/getSimpleFile` → `/gallery/queryFileInfo`、`queryAlbumInfo` → `/gallery/queryAlbum`、`galleryStatInfo` → `/gallery/statInfo`、`heartbeatCheck` → `/authorization/heartBeatCheck`、cookie `CSRFToken` → `hc_CSRF_Token`（请求头 `Csrftoken`）、下载走 `fileproxy-drcn.cloud.honor.com/files/content?cloudPath=`。分页参数 `currentNum/count` 与预定义相册 `default-album-1/2` 与华为一致。保留本节仅供「推断 vs 实证」对照存档。

域名平行替换（华为 → 荣耀）：

| 华为云空间 | 荣耀云〔推断/部分实证〕 | 作用 |
|---|---|---|
| `cloud.huawei.com` | `cloud.honor.com` ✅实证（官方文档反复引用） | 门户 + `/album/*` 业务 API |
| `id1.cloud.huawei.com/CAS/...` | 未知，待抓包 | CAS 账密登录流 |
| `oauth-login.cloud.huawei.com` | `hnoauth-login.cloud.honor.com`（实证，但属账号 OAuth 体系） | OAuth 登录 |

接口形态（华为 Web 端实证，荣耀〔推断〕同名同构）：

| 功能 | 端点（POST JSON，响应 `{code,msg,data}`） |
|---|---|
| 图库统计 | `/album/galleryStatInfo`（photoNum/videoNum/photoFavNum…） |
| 相册列表 | `/album/queryAlbumInfo`（albumList: albumId/albumName/photoNum/videoNum） |
| 文件分页列表 | `/album/getSimpleFile`（albumId + currentNum/count + type；1=图 9=视频 4=回收站） |
| 下载/缩略图直链 | `/album/getSingleUrl`（files=[{uniqueId,albumId}]，thumbType=imgszexqu 原图） |
| 文件详情 | `/album/queryCloudFileName`（支持 ownerId=共享维度） |
| 心跳保活 | `/album/heartbeatCheck`（CSRFToken 轮换） |
| 预定义相册 | default-album-1 相机 / -2 截图 / -3 回收站 / -4 隐藏 |

会话模型〔推断同构〕：API 鉴权不是 Bearer 而是 **cookie（CSRFToken + userId）+ 请求头 csrftoken/userid**；CSRFToken 由 `/html/getHomeData`、heartbeatCheck 轮换，需心跳保活；请求头带 `x-hw-*` 系列（品牌字段应改 HONOR）与 traceId 前缀。

**同构的依据**：荣耀云 Web 端沿用分家前的「cloud space」后端设计（接口路径、cookie 命名、批量下载限制文案均与华为平行）；但**荣耀 CAS 登录流的确切 URL、风控（chkRisk 等价物）、设备指纹字段，公开资料一概没有**——这是最大的不确定点，也是「cURL 导入先行」的核心理由：它完全绕开登录流。

## 5. 接入设计（对接现有架构零改动通用层）

项目接入点（T25 架构，新增平台=三件事）：
1. `providers/honor/`：`honor_client.py`（自建标准库客户端）+ `__init__.py`（Provider/AuthStrategy/能力声明）
2. `providers/__init__.py` PLATFORMS 登记 `"honor"` + session_files 清单（如 `honor_{id}_auth.json`、`curl.txt.imported`）
3. 通用层（app_runtime/scheduler/backup/前端）经 PLATFORMS 注册表自动获得，**零改动**

实现路线选择：
- ❌ 复用 HuaweiGalleryClient + 改 BASE_URL：vendored 引擎上游锁定、改域名要打一串 patch，且 cas_auth 深度绑定华为 CAS——污染补丁链
- ✅ **自建 `honor_client.py`**（对齐 xiaomi_client.py 模式，纯标准库 urllib）：从 vendored client.py 移植请求/响应形状（分页、traceId、CSRF 头、断点续传下载可复用 DownloadResult 语义），域名/头/常量荣耀化。协议若确认同构，工作量远小于小米（无扫码、无 serviceToken 续期机制）

Auth 策略分阶段：
- **Phase 1（P0）**：`supports_curl_import=True` 其余登录通道全 False。用户浏览器登录 cloud.honor.com → 复制 `/album/getSimpleFile` 或 `/heartbeatCheck` 请求为 cURL → 导入 → cookie 会话 + 心跳保活。`build_authenticator` 返回 NoAutoRelogin（对齐小米首版）。cURL 导入提示文案：需 cloud.honor.com 域下已登录请求。
- **Phase 2（后置）**：真实抓包荣耀登录流后（预计镜像华为 CAS 五段流程），补账密 + 设备信任 2FA 直登。

ProviderCapabilities 首版（保守，对齐 T52「v1 保守」原则）：
- `supports_delete=False`（网页端支持删除，但 v1 只下载；绝不调 del* 的口径同 fnOS 授权）
- `supports_qr_login=False`、`supports_web_login_2fa=False`（Phase 1）
- `supports_curl_import=True`、`supports_gallery_stats=True`、`supports_metadata_enrich=True`、`supports_favorites_filter=True`〔待抓包核对收藏字段〕
- `supports_burst_expansion=False`、`supports_live_photo_mov=False`（华为动态照片的 MOV 拆分逻辑荣耀侧未验证，v1 不启用）

## 6. 落地前必做：抓包验证 spike（约 1 次浏览器会话）

> 路线拍板（2026-12-14）：**网页版优先**（用户暂无桌面客户端）；PC 客户端抓包后置为可选交叉验证。
> 理由：① 协议血统对口——华为引擎逆向的正是华为云网页版 XHR，同形态比对最干净；② cURL 导入路线（Phase 1）用的就是浏览器请求，spike 成果两处复用；③ DevTools 零工具成本；④ PC 客户端接口疑似私有端点/异构，映射成本不确定。

1. Chrome/Edge **无痕窗口**登录 `cloud.honor.com`（冷登录触发设备信任验证码 = 风控情报，照录不误）
2. `F12` → Network → 过滤 XHR/Fetch，依次操作：进图库首页 → 开相册列表 → 点进相册 → **滚动列表触发分页**（重点核对参数名 currentNum/count）→ 点开/下载一张照片
3. 记录五要素：URL 路径（对照 §4 表：queryAlbumInfo/getSimpleFile/getSingleUrl/galleryStatInfo/heartbeatCheck 存在与否）、请求头（csrftoken/userid/x-* 头）、Cookie 名、请求体 JSON、响应 JSON 骨架
4. 交付：右键关键请求 → Copy as cURL (bash) 存文本文件（2~3 条即可开工）；或导出 HAR 文件。⚠️ 含登录 cookie，仅本地传递，不外发；入库文档不落凭据
5. 两个小实验：挂机 10~30 分钟后重操作，对比 CSRFToken/cookie 变化（验证心跳保活必要性）；登出→重登录，录完整登录流 URL 链（Phase 2 弹药）
6. WS 复现：解析 cURL → WSL Python urllib 独立复现「列表 + 下载直链 + 原图 GET」（对齐小米调研验证法）→ 对照 §4 逐项 ✓/✗
7. （可选，后置）官方 PC「图片传输助手」patch + mitmproxy 抓包（参考 XDA honor-tools 手法），交叉验证非浏览器形态接口；注意华为账号一次迁移即锁定

## 7. 风险与合规

- **协议同源性是推断不是实证**——spike 不过关则整体重估（接口可能改名/加签）
- 荣耀风控/设备指纹与华为可能已分叉（chkRisk 等价物未知）→ cURL 导入路线天然规避
- 荣耀云 Web 功能仍在快速演进（2024-08 时网页端还不能上传，2025 已支持），接口可能变动，需要 observer（ALBUMSYNC_HTTP_OBSERVER）留排障通道
- 合规：未公开内部接口，仅限**自有账号**备份用途，严禁商业/非法用途；对齐上游 hwcloudpd 与 Cloud-Space-API 的免责口径
- 设备覆盖边界（§1）必须在 UI 呈现，避免老荣耀用户误选 honor 平台

## 8. 建议任务拆解（T56 草案，待拍板后按拆解规则入 tasks.md）

- T56.0 抓包 spike：浏览器 DevTools 录制 + WSL urllib 复现（本报告 §6 全项）→ 产出协议实证清单（对照 §4 表逐项 ✓/✗）
- T56.1 `providers/honor/honor_client.py`：标准库客户端（登录态加载/心跳/相册列表/分页 stub/元数据/下载直链/流式下载），单测用 mock HTTP
- T56.2 `providers/honor/__init__.py`：HonorProvider + HonorAuthStrategy（cURL 导入 + NoAutoRelogin）+ HONOR_CAPABILITIES + PLATFORMS 注册 + session_files
- T56.3 cURL 导入解析：域名校验（cloud.honor.com）+ cookie/CSRFToken 提取 + auth.json 落盘（含 crypto_box 加密）+ 失效重导指引文案
- T56.4 端到端：真实账号首同步（少量相册）+ 增量同步 + 断点续传验证；UI 平台选择器出现「荣耀云相册」+ 设备覆盖边界提示
- T56.5（后置 Phase 2）账密直登调研：登录流抓包分析 + 两段式 2FA + 设备信任
