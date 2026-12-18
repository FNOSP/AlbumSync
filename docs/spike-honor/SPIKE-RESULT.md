# 荣耀云相册协议实证补充（T56.0 抓包 spike 执行记录）

> 执行日期：2026-12-14 深夜 · 方式：Windows Python 纯标准库 urllib 直连 + 前端 bundle 逆向分析（无浏览器自动化）
> 工作目录：`hwcloudpd-fnos/docs/spike-honor/`（保留了全部关键 JS bundle 供后续开发对照）
> 重大结论：**§4 的「同构推断」需要修正——荣耀云已全面重构协议命名**，但语义结构仍与华为一一对应；纯标准库可完整复现。账密直登被极验滑块+pageToken 会话绑定挡住（符合合规预期），**cURL 导入路线确认为唯一现实通道**。

## 1. 实测修正：协议并非 `/album/*` 同名同构

华为风格的 `/album/getSimpleFile`、`queryAlbumInfo`、`galleryStatInfo`、`heartbeatCheck`、`CSRFToken` cookie 在荣耀前端代码中**一个都不存在**。荣耀云 2023 年后重构为「portal 网关 + 语义化 REST」：

### 1.1 图库 API 全家福（实证：`driveApi-BbyfSKMB.js` + `index-Cr0y-IRu.js`）

| 功能 | 荣耀端点（base = `https://cloud.honor.com/portal`） | 方法与参数 | 华为对应（语义映射） |
|---|---|---|---|
| 相册列表 | `/gallery/queryAlbum` | GET | queryAlbumInfo |
| 图库统计 | `/gallery/statInfo` | POST body | galleryStatInfo |
| 文件分页列表 | `/gallery/queryFileInfo` | GET query: `currentNum, count, albumId, type, timestamp` | getSimpleFile |
| 日期时间线 | `/gallery/dateInfo` | GET query | galleryDateStatInfo |
| 连拍展开 | `/gallery/queryBurstPhotos` | GET query: `uniqueId` | getBurstFiles |
| 文件详情（下载句柄） | `/gallery/queryFileDetail` | POST body: `{localMediaIdList, uniqueIdList, type}` | queryCloudFileName + getSingleUrl |
| 原图/内容下载 | `{viteDownloadDomain}/fileproxy/files/content?cloudPath=...` | GET blob（域名 `https://fileproxy-drcn.cloud.honor.com`，来自 `/config/web`） | fileUrl GET |
| 批量下载打包 | `/file/batchFileDownloadInit` → 轮询 `/file/queryPackageDownloadStatus` → zip | POST | （华为无此形态） |
| 移动/恢复 | `/gallery/media/move`、`/gallery/media/recovery` | POST | — |
| 回收站删除 | `/gallery/media/recycle`（DELETE body） | DELETE | deleteRecycleFiles |
| 彻底销毁 | `/gallery/media/destroy` | DELETE | — |
| 心跳保活 | `/authorization/heartBeatCheck` | GET | heartbeatCheck |
| 用户信息 | `/user/info`、`/user/usage` | GET | — |
| 应用初始化状态轮询 | `/user/application/status` | GET（字段 `galleryInitStatus`: INITIALIZING→SUCCEEDED） | — |
| 配置 | `/config/web` | GET（吐出 OAuth 登录 URL、下载域名等） | — |

- 预定义相册 ID **保留了华为形态**：`default-album-1`（相机）、`default-album-2`（截图）——路由 `/album/camera/:albumId` 直接用。
- `cloudPath` 是文件唯一路径句柄（贯穿列表→下载）。
- 响应统一 `{code, desc, data}`，code=0 成功；401 时 `{"code":40025,"desc":"Wrong csrfToken: {0}"}`。

### 1.2 鉴权模型（实证：axios 拦截器源码）

- cookie `hc_CSRF_Token` → 请求头 **`Csrftoken`**（首字母大写驼峰，不是华为的 csrftoken 小写）
- 请求头 **`Device-Type`**: 触屏=0 / 桌面=1（`ontouchstart` 探测）
- 请求头 `X-Push-Uuid`：`window.name` 里的 `crypto.randomUUID()`（页面级随机，非账号绑定）
- 可选 `Authorization: <jwt>`：仅 JsBridge 内嵌 App 场景，Web 无
- `withCredentials: true` + axios baseURL `/portal` → 全部走 `cloud.honor.com/portal/*` 网关（APISIX，`X-AGW-TO-WAF` 头可证）

## 2. 登录流实证（OAuth → CAS 极验墙）

完整链路（全部 GET 均可用 urllib 复现）：

1. `cloud.honor.com/home` → 前端从 `GET /portal/config/web` 拿 `viteAccountLogin`
2. `GET https://hnoauth-login-drcn.cloud.hihonor.com/oauth2/v3/authorize?response_type=code&client_id=221000284&scope=openid%20profile%20.../mobile.number&access_type=offline&loginChannel=10000009&reqClientType=10&display=page&lowLogin=true&lang=zh-cn&redirect_uri=https://cloud.honor.com/home?langCode=zh-cn`
3. authorize 页返回**自动提交表单**（hidden: flowID/h/v/sso_st…），无 JsBridge 时 JS 跳 `var signin = 'https://hnid-drcn.cloud.hihonor.com:443/CAS/remoteLogin?service=<hnoauth oauth2/v3/login 全参>&loginUrl=...&clientID=221000284&lang=zh-cn&display=page&device=null&loginChannel=10000009&reqClientType=10&sL=0'`
4. `GET /CAS/remoteLogin?...` → 302 → `/CAS/portal/loginAuth.html?validated=true&...`（种 JSESSIONID；页面内嵌 `pageToken`/`pageTokenKey`/`hnidConfigString`）
5. 登录表单是 Vue SPA（`hwidSDKLogin.js`），账密提交走 **`POST /CAS/IDM_W/ajaxHandler/jsRemoteLogin?reflushCode=<random>`**，form-urlencoded，参数：`pageToken, pageTokenKey, userAccount, password(明文，无加密), accountType=2, reqClientType=10, loginChannel=10000009, service, loginUrl, lang, quickAuth, isThirdBind=0, hwmeta, lowLogin, sL, clientID, countryCode`
6. 前置 `POST /CAS/IDM_W/ajaxHandler/chkRisk`（返回 siteInfoList/siteID/extInfo/**isNeedImageCode=1**）

**卡点（合规墙）**：
- `chkRisk` 恒返回 `isNeedImageCode: 1` + `displayCaptchaType: 1` = **极验滑块**（geetest，getCaptcha API）。与华为引擎 `CaptchaRequiredError` 同语义：**纯协议自动登录到此必须停**。
- 尝试过 jsRemoteLogin 的多参数变体（loginSiteID/siteID/jsSiteID/extInfo/casPageFlowID/全 Referer 绑定/drcn 域 service），服务端报 `10006003 Can't get loginSiteID` 或 `10000004 Illegal Operation`——极验通过前登录不可达，属风控设计。
- 另有 `dev`（设备指纹上传）、`updateTrustBrowser`、`cloudAuthLogin`（2FA 短信验证码）、`getSMSCodeV3` 等端点已在 bundle 中定位，供 Phase 2 参考。

**结论：账密直登（Phase 2）在荣耀侧同样被滑块拦截，比华为更早（华为是登录后信任设备）**。cURL 导入路线（用户真实浏览器登录后复制请求）不受影响，是 v1 唯一通道。

## 3. 对 T56 任务拆解的修正

- T56.1 `honor_client.py`：接口按 §1.1 清单实现（不是华为别名）；分页语义 `currentNum/count` 与华为一致；下载走 fileproxy 域名 + cloudPath；`galleryInitStatus` 轮询可作为 provider 的 `pre_process`。
- T56.3 cURL 导入：**域名校验 `cloud.honor.com`**，必含 cookie `hc_CSRF_Token` + 请求头 `Csrftoken` 语义提示文案改荣耀版（复制 `/gallery/queryFileInfo` 或 `/authorization/heartBeatCheck` 请求）。
- T56.2 能力声明：`supports_delete=True` 技术上成立（recycle/destroy 都在），但按 v1 保守原则仍设 False；`supports_burst_expansion=True`（queryBurstPhotos 实证）；`supports_live_photo_mov` 待定（bundle 见 isHwBurst/fileType 字段，未见 MOV 拆分逻辑）。
- 心跳：`GET /portal/authorization/heartBeatCheck` 带 Csrftoken 头；CSRF 轮换行为未实测（需登录态），保守实现「探活失败→要求重导」。
- T56.5（账密直登）：降级为「调研归档」——极验滑块在协议层不可自动通过，对齐华为引擎的 CaptchaRequiredError 合规策略。

## 4. 凭据与安全声明

- 本 spike 使用了用户提供的测试账号在真实环境尝试登录；**登录未成功**（滑块拦截），云端数据未被访问。
- 测试账号密码未写入任何文档/文件；工作目录仅存 JS bundle 与 HTML（含会话无关的公共资源）。
- `login_auth.html` 中的 pageToken/pageTokenKey 是一次性会话令牌，已随会话失效。
- 后续真实联调需用户在浏览器完成一次登录后导出 cURL（对齐小米/华为路线）。
# 增补内容（写入 SPIKE-RESULT.md 末尾）

---

# 增补（2026-12-15 凌晨）：验证码深入实证——图片验证码路线打通

## 1. 验证码体系双通道（bundle 实证）

荣耀 CAS 登录有两种验证码，由页面配置 `displayCaptchaType` 决定：

| 类型 | displayCaptchaType | 形态 | 协议通道（已实测） | 应用内可行性 |
|---|---|---|---|---|
| 图形验证码 | "0" | 100x38 PNG + 4 位字符输入框 | `GET /CAS/authCodeImage?session_code_key=login_session_ramdom_code_key&_t=<ms>` → 200 image/png | ✅ 完全可行 |
| 极验 geetest | "1" | 滑块/点选汉字（观感也像图片验证码） | `POST /CAS/ajaxHandler/chkPreprocess {captchaType:1,clientType:cas,respType:1,operType:1,...}` → `{gt,challenge,hwType}` | ⚠️ 需自实现极验交互 |

实测数据：
- `/CAS/authCodeImage`：200，`image/png;charset=UTF-8`，461 字节，100x38 PNG（标准 4 位图形码；需 JSESSIONID 会话；「换一张」= 换 `_t` 重新 GET，同一会话）
- `chkPreprocess`：200，`{"hwType":0,"gt":"b6cfd6a68f...","challenge":"3b591c2e...","isSuccess":1}`（gt 为极验商户 ID，challenge 一次性）

用户实际看到「图片验证码」= 会话走了 type=0 自研图形码通道（或极验点选形态）。两条通道入口均已实证。

## 2. 用户三问的技术答案

**Q1 登录看到的是图片验证码** —— 荣耀 CAS 双通道验证码之一：type=0 自研 4 位图形码 / type=1 极验（滑块/点选，看起来也像图片码）。协议入口都拿到了。

**Q2 能否把图片验证码直接放进应用让用户操作拿验证结果** —— 能，且代价极小：
- 后端纯标准库：走 CAS 链（authorize → remoteLogin → loginAuth 拿 pageToken/JSESSIONID）→ GET 验证码 PNG 转 base64 喂前端
- 前端：`<img>` 展示 + 输入框 + 「换一张」（重 GET 带 `_t`）
- 提交：`jsRemoteLogin` 表单字段 `randomCode=<用户输入4位>`（type=0 分支 `getRandomCodeObj` 实证）
- **会话绑定铁律**：验证码图片绑定 JSESSIONID + session_code_key，取图与提交必须同一 HTTP 会话；后端挂起会话等用户输入——对齐现有华为 2FA 两段式 `submit_challenge` 的交互模型

**Q3 若不能放应用内，截图给用户+记录点击/滑动** —— 不需要：Q2 成立后无需截图转发。若个别会话被路由到极验点选/滑块，降级为「引导浏览器登录后 cURL 导入」保底路线。自实现极验轨迹协议（拖动轨迹加密上送）属对抗风控灰色地带，**建议不做**，保持与华为引擎 CaptchaRequiredError 同等合规边界。

## 3. 对 T56 任务的二次修正

T56.5 拆两段：
- **T56.5a 图片验证码登录（可做）**：`HonorAuthStrategy.web_login()` 走 CAS 链到取验证码图，抛 `CaptchaRequiredError(base64)`；UI 展示图+输入框；`submit_challenge(code)` 用挂起会话提交 `jsRemoteLogin`（含 randomCode）。会话（cookie jar + pageToken + service）序列化到账号目录，挂起有效期 5 分钟。
- **T56.5b 极验会话（不做，合规）**：检测 `displayCaptchaType=1` 且需极验时明确报错并引导 cURL 导入。

成功链路：jsRemoteLogin → callbackURL → GET 回调（OAuth code）→ cloud.honor.com 门户种 `hc_CSRF_Token` → 心跳保活。`updateTrustBrowser(trustBrowser=1)` 登录成功后调用，降低后续验证码频率。交互模型与 `providers/huawei` 两段式完全同构，UI/daemon 复用现有框架。

## 4. 增补实测命令归档

```
GET  https://hnid-drcn.cloud.hihonor.com/CAS/authCodeImage?session_code_key=login_session_ramdom_code_key&_t=<ms>
     -> 200 image/png 100x38（需 JSESSIONID 会话）
POST https://hnid-drcn.cloud.hihonor.com/CAS/ajaxHandler/chkPreprocess
     form: captchaType=1&clientType=cas&respType=1&operType=1&languageCode=zh-cn&lang=zh-cn&pageToken=...&pageTokenKey=...
     -> {gt, challenge, hwType, isSuccess}
jsRemoteLogin 增补字段（验证码）: randomCode=<4位码|极验JSON>, authcode=<图片码分支>, captchaTransNo=<极验流水>
```

---

# 增补二（2026-12-15 上午）：QR 扫码通道 + 信任设备免密续期方案

## 1. QR 扫码登录通道（完全绕开验证码，协议已全链路实证）

旧版登录页（/CAS/portal/login.html）的 hnidConfig 携带完整 QR 通道配置（三层编码：HTML 转义×2 → percent → HTML 转义）：

| 端点 | 方法 | 说明 |
|---|---|---|
| `https://hnid-drcn.cloud.hihonor.com/DimensionalCode/getqrInfo?appID=com.honor.hwidweb&loginChannel=7000700&reqClientType=700&confirmFlag=1&version=40200&appBrand=HONOR` | POST（空 body） | 实测 200：返回 `{qrToken, content}`，content 即二维码内容 URL |
| `https://hnid-drcn.cloud.hihonor.com/DimensionalCode/async?version=40200&t=<rand>` | POST form `qrToken=<token>` | 长轮询（2 秒间隔，qrcodeRequestInterval=2000）。resultCode：`0`=已确认（响应含 token/userAccount）、`103000202`=已扫码待手机确认、`103000201`=二维码超时、其他=继续轮询 |
| `https://hnid-drcn.cloud.hihonor.com/CAS/stRemoteLogin` | POST 表单 | 确认后提交：`loginUrl, service, loginChannel, reqClientType, userAccount, password=<token>, submitType=autoLoginInner, deviceID=7894564633456649, deviceType=0, authType=1, appID=com.honor.hwidweb, opType=4` → CAS 登录完成 → callbackURL |
| （新版 SDK 路径）`codeRemoteLogin` | ajax | isCodeLogin（version>=40200）时走 ajax：`{loginUrl, reqClientType, service, loginChannel, lang, appID, userID, siteID, accountType, code, qrCode, userAccount, clientID, opType}` |

**QR 通道意义：验证只发生在手机荣耀 App 内（扫码+确认），网页/程序侧零验证码、零极验**。组件源码已存档：`hwidSDKLoginQrCode.js`（chunk 18，hash b5f266be，路径 `/CAS/up/idmw_rss_68/js/mobile_rss/vuebuild/js/`）。

**限制（用户反馈）**：用户当前无荣耀设备，暂无法实测扫码闭环。票据获取 + 轮询错误码语义已实测（getqrInfo 200 + 轮询 103000200/201 返回形态）。

**遗留**：QR 登录成功后同样走 CAS 会话（TGT 种下）→ 与图片验证码登录殊途同归。

## 2. 信任设备免密续期（T57.8 方案，待实施）

**机制（bundle 实证）**：
1. 账密+验证码登录成功 → jsRemoteLogin 响应 `needPopTrust=true` → 前端弹「信任此浏览器」
2. 用户确认 → `POST /CAS/IDM_W/ajaxHandler/updateTrustBrowser {userAccount, operType:1, trustBrowser:1}` → 服务端种 **CAS TGT cookie**（华为系同名 CASTGC，长效；具体 cookie 名待一次真实登录确认——前端 bundle 无感知属正常，服务端行为）
3. **续期链**：门户会话（hc_CSRF_Token）过期 → 走 CAS 三步链 → **匿名 POST jsRemoteLogin（无账密字段，靠 TGT）** → 成功返回 callbackURL → 重建门户会话——**全程无验证码**
4. TGT 也失效 → 才降级到「账密+验证码」

**对齐华为引擎三层保险**（`_has_cas_tgt` → `login/jsRemoteLogin + notAuthTypeRemoteLogin:true` 免密快路 → 密码兜底）：
- 华为：`login/jsRemoteLogin`，form `{service, notAuthTypeRemoteLogin:"true"}`
- 荣耀：`jsRemoteLogin`（无前缀），form 含 `{loginUrl, reqClientType, service, loginChannel, lang, quickAuth, themeName, countryCode}`——checkLoginStatus 在每次进入登录页时自动触发（isOpenJsSdkPageRemoteLogin/Component/Dialog 开关）

**匿名实测（今日）**：无 TGT 时 POST jsRemoteLogin → `{"errorCode":"10000000","errorDesc":"Parameter siteID is invalid."}`——即「无登录态」的服务端形态（有 TGT 时此请求应返回 isSuccess=1 + callbackURL）。**注**：此错误码与验证码错误共享，T57.8 实现时需靠「是否携带 TGT cookie」区分语义（携带后成功=TGT 有效）。

**T57.8 实现方案（排后续任务）**：
1. `complete_login()` 增补：登录成功后显式检查 cookie jar 中 TGT（`CASTGC*` 前缀匹配，对齐华为 `_has_cas_tgt`）→ 存在则记入 portal session 元数据 `has_tgt: true`
2. `HonorAuthStrategy` 增 `renew_session()`：加载 portal session（含全部 CAS cookies）→ 走 CAS 三步链（拿新 pageToken）→ 匿名 jsRemoteLogin → 成功即重建门户会话（免验证码）；失败抛 AuthExpiredError → 走 web_login 完整流程
3. `is_valid()` 升级：心跳探活失败时先试 renew_session 再判定失效
4. 真机验证项：真实登录一次，确认 TGT cookie 真名与轮换行为（心跳是否轮换 TGT——华为侧 persist_cookie_jar_if_changed 语义）
5. 会话文件 schema v2（向后兼容读取 v1）

## 3. 探索结论（用户提问闭环）

**「跳过验证码」的可行路径**：
- ✅ **QR 扫码**（最彻底）：手机侧确认，程序侧零验证——但需荣耀设备
- ✅ **信任设备免密续期**（治本）：首次登录过一次验证码后，TGT 长效免密——**这正是用户想要的「续期不弹码」**，方案已定（T57.8），前提是一次真实登录确认 TGT 形态
- ❌ 极验自实现：合规红线，不做
- ⚠️ SMS 登录（curSiteSupportSMSLoginSites=1,7,8,5 站点 1 支持）：另一条免图形码路径（短信验证码登录），协议在 hwidSDKLoginSms.js 已存档，可作后续备选

---

# 增补三（2026-12-17 深夜）：T57.8 最小化验证——信任设备假设的实证修正

> 用户指令纠正：只做最小化验证（思路+可行性），不做完整实现。本轮为纯协议探测，
> **未部署、未发版、生产环境保持 0.3.48**（T57.8a/b/c 代码已落地本地但未上真机，
> 属「先行实现存疑」，其 jsRemoteLogin 免密续期路线经本轮验证【需要修正】）。

## 1. 对照实验矩阵（全部真机实测）

| 实验 | 变量 | 结果 |
|---|---|---|
| A1 无 TGT + jsRemoteLogin | 基线 | 10000000 Parameter siteID is invalid |
| A2 伪 CASTGC(/) + jsRemoteLogin | cookie | 10000000（与基线全同） |
| A3 伪 CASTGC(/CAS) | 路径 | 10000000（同） |
| A4 伪 CASTGCLOW | 名字变体 | 10000000（同） |
| A5 表单 sso_st | 表单字段 | 10000000（同） |
| A6 jsSiteID=1 + 伪TGT | 表单+cookie | **10006003 Can't get loginSiteID**（过参数校验卡会话态） |
| B1 chkRisk→jsRemoteLogin 无TGT | 序列 | 10000000（chkRisk 成功也不写会话 loginSiteID） |
| B2 chkRisk→jsRemoteLogin 伪TGT | 序列+cookie | 10000000（同） |
| C1 remoteLogin 全字段（账密） | 端点 | **10000004 Illegal Operation** |
| C2 remoteLogin 无账密 | 端点 | 10000004（同） |
| D1 stRemoteLogin 表单（QR 形态+账密） | 端点 | 302 回登录页（拒绝，无 TGT 种植） |
| E1 authorize 无 TGT | SSO 入口 | 200 登录页表单（基线） |
| E2 authorize 伪 TGT | SSO 入口 | 200 登录页表单（与基线同——服务端校验 TGT 值而非仅看存在性） |

## 2. 结论（假设修正）

1. **ajax 通道（jsRemoteLogin/remoteLogin）不消费 CASTGC cookie**：所有 TGT 变体实验报错完全一致。
   T57.8b 的 renew_session（匿名 jsRemoteLogin）路线**不可行**，需修正。
2. **jsRemoteLogin 需要前端 SDK 会话状态**（10006003 loginSiteID）：该状态由 SDK 运行时
   （hwid SDK 组件树）建立，纯后端协议层无法伪造。T57.5 状态机登录提交走的也是这条路，
   昨晚真机「验证码可重试」的归因实为「极验先行要求」。
3. **remoteLogin 的 10000004 = 极验先行**（displayCaptchaType=1 会话强制 geetest 三元组
   并入 randomCode 字段后才受理）。我们的 urllib 会话恒被路由到 type=1（无浏览器指纹头），
   用户浏览器会话可能拿 type=0（图片验证码）——解释了「用户看到图片验证码」与
   「程序侧拿到极验路由」的分歧。
4. **stRemoteLogin（QR 表单通道）活着但不吃账密形态**（302 回登录页）。
5. **authorize 入口对 TGT 有校验**（E2 与 E1 同形）：伪值不触发 SSO 直通——
   真实 TGT 是否直通**未知**（需真实登录种真 TGT 后再测，这是唯一剩余不确定点）。

## 3. 可行性判定（用户核心诉求：续期不弹验证码）

| 路线 | 可行性 | 依据 |
|---|---|---|
| jsRemoteLogin 免密续期（T57.8b 已写） | ❌ 不可行 | ajax 通道不读 TGT + loginSiteID 不可达 |
| authorize+TGT SSO 直通续期 | ⚠️ 待定（唯一存疑） | E2 证明服务端校验 TGT 值；真实 TGT 行为需登录后验证 |
| QR 扫码登录（手机确认） | ✅ 协议实证（用户暂无设备） | 增补二 §1 |
| 极验滑块自动通过 | ❌ 合规红线 | 不做 |
| 用户浏览器 type=0 图片验证码会话 | ⚠️ 依赖指纹 | 程序侧会话被路由 type=1 |

## 4. T57.8 后续修正方向（待用户拍板，本轮不动代码）

- T57.8b 的 renew_session 改走「authorize + 真实 TGT」通道（若 E 实验真 TGT 直通成立），
  或明确搁置、续期一律走完整登录。
- T57.3 的 CaptchaRetryError 语义修正（10000004 = 需极验先行，非「验证码错误」）。
- 前置依赖不变：一次真实登录拿真 TGT + 观察浏览器侧 displayCaptchaType 路由。

---

# 增补四（2026-12-18 凌晨）：真实登录桥接验证——loginAuth 会话恒定极验路由

> 用户指令：先真实登录一次（用 WorkBuddy 内置浏览器）→ 内置浏览器本会话不可用、
> 图片卡片不渲染 → 改用「协议桥接」：我跑真实 CAS 链 + 验证码字符画展示给用户输码。
> 用户配合输码两次（lwmm / kb9s / 8lkf），全部被服务端拒绝。

## 1. 桥接登录实测结果

| 尝试 | 提交形态 | 服务端响应 |
|---|---|---|
| lwmm | T57.3 submit_login（无 chkRisk 前置） | 10000000 Parameter siteID is invalid |
| kb9s | 同上（换图后） | 10000000 |
| ZZZZ 占位 | chkRisk 前置 + extInfo + siteID + jsSiteID | **10000004 Illegal Operation** |
| 8lkf | 同上（用户真实识码） | 10000004 |

## 2. 决定性发现

1. **displayCaptchaType 恒为 1**：连续 5 个新会话 + 移动 UA + 完整 Chrome 指纹头
   （sec-ch-ua/Sec-Fetch 系全量）全部路由到极验。该判定在服务端（IP 信誉/TLS 指纹层），
   HTTP 头无法影响。
2. **用户「浏览器看到图片验证码」的真相修正**：极验 new_captcha 的「点选汉字」形态
   观感就是图片验证码（一张大图里按序点击文字）——用户看到的极可能就是它。
3. **错误码语义修正（最终版）**：
   - 10000000（siteID invalid）= 缺 chkRisk 前置时的表单级拒绝
   - 10000004（Illegal Operation）= 极验会话下 randomCode 通道不接受任何形态
     （4 位字符、极验三元组 JSON 均拒绝）——**该会话被锁定为极验先行**
4. authCodeImage 端点在 type=1 会话仍出图（服务端保留传统码渲染），但提交侧封死。

## 3. 对 T57 的影响（重要）

**T57.3 的「图片验证码可重试」路线在该环境不可达**：所有 urllib 会话（含真机 NAS 出口）
都被路由到极验。真实用户浏览器登录 = 极验点选（人过）。**应用内图片验证码两段式
登录（T57.1-57.6 的核心链路）在荣耀当前风控策略下无法完成闭环**——除非：
- a) 用户账号/IP 信誉变化导致服务端路由 type=0（不可控）
- b) 应用内嵌真实浏览器内核（Electron/WebView，过极验点选）——重量级
- c) cURL 导入通道（用户浏览器登录后导出）——**唯一稳定可行的认证路线**

## 4. 登录后验证目标（TGT/SSO 直通）状态

真实登录未完成 → 「登录成功后服务端种什么 TGT cookie」「authorize+TGT 是否 SSO 直通」
两个问题仍未验证。但鉴于 3-c 结论，**认证主通道应转向 cURL 导入**，TGT 续期验证
顺延至 cURL 导入落地后（导入的 cookie 里若含 CASTGC，直接做 authorize 直通实验）。

---

# 增补五（2026-12-18 凌晨）：Playwright 真实登录成功——T57.8 全部核心假设验证通过 ✅

> 用户指点使用 playwright-browser-use 技能（用户级安装，此前误搜官方 workbuddy-browser-use 未果）。
> 真实 Chrome 指纹环境 + 用户测试账号完成全链路验证。

## 1. 登录实测（Playwright + 系统 Chrome）

- **账密登录零验证码**：真实 Chrome（Playwright channel）打开 cloud.honor.com → 点击登录 →
  账密表单（无极验、无图形码）→ fill 账密 → 点击登录 → **直接成功**（页面显示
  134******56 + 4.99GB + 功能面板）。
- **证实指纹路由假设**：真实浏览器会话 = 信任路由（免验证码）；urllib 会话 = 极验路由。
  差异在 TLS/浏览器指纹层，HTTP 头无法伪造（增补三结论加强）。

## 2. 登录态全量提取（context.cookies，含 HttpOnly）

| Cookie | Domain | 特征 | 意义 |
|---|---|---|---|
| **CASTGC** | .hnid-drcn.cloud.hihonor.com | HttpOnly，101 字符，会话级 | **TGT 信任票据（华为同名猜想实证！）** |
| hnid_cas_sid + sid | .hnid-drcn.cloud.hihonor.com | expires 1829061261（≈2028 年） | **长效 CAS 会话** |
| hc_CSRF_Token | .cloud.honor.com | 60 分钟 | 门户会话（T57 已用） |
| hc_loginID / device-type / cloudHonor-agw-cookie | .cloud.honor.com | 60 分钟 | 门户辅助 |
| HonorID_CAS_ISCASLOGIN / CASLOGINSITE / LOGINACCSITE | .hihonor.com | 会话级 | 登录状态标记 |

## 3. 决定性实验：TGT 免密续期（用户核心诉求）✅ 验证通过

实验设计：清空全部 cookie → 只恢复 CAS 域 8 个 cookie（CASTGC + sid 等）→
直接 GET `hnoauth-login-drcn/oauth2/v3/authorize`：

**结果：秒发 OAuth code（`?code=DQB-REDACTED...`）→ 回调 cloud.honor.com → 完整登录态恢复。**
全程零验证码、零交互。

→ **T57.8 免密续期路线实证成立**：会话过期后带 CASTGC 重走 authorize 即可自动重建
门户会话（TGT 长效 + sid 到 2028 年）。T57.8b 的 renew_session 只需把「匿名 jsRemoteLogin」
改为「带 CAS cookie GET authorize 跟随 302 链」即完全正确。

## 4. 门户心跳 + 用户信息（T57.4 同款验证）

- `GET /portal/authorization/heartBeatCheck`（Csrftoken 头）→ `{"code":0,"data":true}` ✅
- `GET /portal/user/info` → userId `8550086500231690586` ✅
- `GET /portal/user/application/status` → galleryInitStatus=**SUCCEEDED** ✅

## 5. 图库数据面（新发现：二次认证墙）

- `GET /portal/gallery/queryAlbum` / `POST /portal/gallery/statInfo` → **403 `{"code":40014,
  "desc":"User Need two factor authentication"}`**
- 点击图库卡片 → 弹「身份验证」对话框：短信验证码到 134******56（cloudAuthLogin 流程，
  与华为图库 step-up unlock 同款语义）
- 已触发短信下发（重新发送 52s 倒计时确认）→ **等待用户手机收码输入后图库数据面开放**

## 6. 修正后的 T57.8 实施定案

- renew_session：加载 portal session 的 CAS cookies（CASTGC/sid）→ GET authorize
  （redirect_uri=门户 home）→ 跟随 302 → 落门户 → 心跳校验 → 重建 portal.json ✅
- 登录主通道：Playwright 真实浏览器代填账密（T57 现有两段式保留给未来指纹路由变化）
- cURL 导入通道（T58）：cookie export 能力已验证（context.cookies 可导出全量含 HttpOnly）

---

# 增补六（2026-12-18 凌晨终章）：图库二次授权 + 数据面全链路验证 ✅✅

## 1. 图库二次授权（短信验证码闭环）

- 点击图库 → 弹「身份验证」对话框（短信到 134******56，60s 倒计时）
- 用户手机收码（132881）→ 填入 → 确认 → **图库页面打开**（timePhoto，真实相册列表）
- 语义：与华为图库 step-up unlock（cloudAuthLogin）同款——门户会话 + 图库域二次授权

## 2. 数据面 API 全通（带授权会话实测）

| API | 状态 | 真实数据 |
|---|---|---|
| `GET /portal/gallery/queryAlbum` | 200 | 相册「测试1」：albumId=default-album-200--1646566052-1797263310486，cloudPath 句柄，lpath=/Pictures/测试1 |
| `GET /portal/gallery/dateInfo` | 200 | 2026-12-14，photoNum=2, videoNum=0 |
| `GET /portal/gallery/queryFileInfo?currentNum=0&count=20&albumId=<id>&timestamp=<ms>` | 200 | itemList：localMediaId/uniqueId/cloudPath（2_ 前缀缩略图路径）/datetaken/orientation/fileType=1，hasNext=false |
| `POST /portal/gallery/queryFileDetail {localMediaIdList, uniqueIdList, type:1}` | 200 | displayName=IMG_20261214_235040.jpg, resolution=3072x4096, size=1982585, cloudPath（**1_ 前缀原图路径**）, hash |
| `GET {fileproxy-drcn}/fileproxy/files/content?cloudPath=<1_路径>&fileName=<displayName>` | 200 | **1,378,587 字节 JPEG 真实原图**（JFIC+ICC 头，credentials:include + Csrftoken 头） |

**关键实现细节（T58 必读）**：
- 原图 cloudPath 前缀 `1_`、列表/缩略前缀 `2_`（queryFileInfo 返回 2_，queryFileDetail 返回 1_）
- fileproxy 下载必须带 `fileName` 参数 + `credentials: 'include'`（cookie 跨子域）+ Csrftoken 头
- statInfo POST body 格式：`{need_refresh: 0}` 不行（20018）——实际前端传法待查（非关键）
- queryFileInfo 的 type 参数语义未细究（1=图片 9=视频 4=回收站，与华为一致推测）

## 3. T57/T58 通道全景图（最终版）

```
登录主通道（推荐）：Playwright 真实 Chrome → 账密直登（零验证码）→ 全量 cookie（含 CASTGC HttpOnly）
续期通道（已实证）：CASTGC + sid cookie → GET authorize → 302 秒发 code → 免密重建门户会话
图库授权（新增）：门户会话 + 短信二次验证（用户手机收码）→ 数据面开放（会话级，有效期待测）
数据面（已实测）：queryAlbum/dateInfo/queryFileInfo/queryFileDetail/fileproxy 下载 全通
T57 现有代码修正方向：
- T57.3 submit_login 保留（指纹路由变化时兜底）
- T57.8b renew_session 改「带 CASTGC GET authorize 跟随 302」路线
- T58 Provider 直接按本增补 API 形态实现（cloudPath 1_/2_ 前缀、fileName+credentials 下载）
```

---

# 增补七（2026-12-18 上午）：免密续期完整闭环 urllib 实证 ✅✅✅

> 用户要求：定位「code 换门户会话」的 API（此前唯一缺口），补齐 T57.8b 最后一块拼图。

## 1. 关键发现：换会话 API = `POST /portal/authorization/login`

- **定位方法**：Playwright `page.on('response')` 抓全链路网络 → 302 落 `home?code=...` 后 SPA 静态壳加载，
  Home 组件发出的第一个 /portal/ 请求就是它。
- **精确形态**（405/400 逐项排除法实证）：
  - 方法：**POST**（GET 405）
  - 传参：**查询参数 + JSON body 双份**（`?code=<code>&redirectUrl=<门户URL>`，body `{"code":..., "redirectUrl":...}`；
    只给 query 缺 redirectUrl 报 20001；空 body 报 20018）
  - 响应：`{"code":0,"desc":"success","data":true}` + **Set-Cookie 种下全套门户 cookie**（hc_CSRF_Token/hc_loginID/device-type/cloudHonor-agw-cookie，60 分钟）

## 2. urllib 纯代码完整续期闭环（无浏览器）✅

```
① GET authorize（jar 带 CASTGC/sid 等 CAS 域 8 cookie）
② GET signin(CAS/remoteLogin) → 302 → hnoauth /oauth2/v3/login → 302 → home?code=xxx（2-3 跳，code ~300 chars）
③ POST /portal/authorization/login?code=...&redirectUrl=... + JSON body → 200 code=0
   → hc_CSRF_Token 等 4 个门户 cookie 种下（jar 捕获）
④ GET heartBeatCheck（Csrftoken 头）→ 200 {"code":0,"data":true}  ← 会话活
⑤ GET /portal/user/info → 200 userId=8550086500231690586         ← 身份对
```

**全程零验证码、零浏览器、纯标准库。** T57.8b 的 renew_session 路线至此完整成立。

## 3. 续期后的边界确认

- **图库数据面不随门户会话恢复**：续期后 `queryAlbum` → 403 `{"code":40014,"desc":"User Need two factor authentication"}`
  → 图库二次授权（短信）是**独立会话域**，与门户会话分开；T58 需处理「续期后图库重授权」流程（预期：portal 会话 +
  cloudAuthLogin 短信链复用，有效期待测）。

## 4. renew_session 实现定案（对齐增补五 §6，补最后一步）

```python
# cas_client.renew_session 重写（v2）：
# 1. HonorCasSession 注入 CAS 域 cookies（含 CASTGC）
# 2. GET authorize → 解析 signin → GET signin 跟 302 链到 home?code=...
# 3. POST cloud.honor.com/portal/authorization/login?code=..&redirectUrl=..（JSON body）
# 4. jar 里收割 hc_CSRF_Token 等门户 cookie → complete_login 闭环（心跳探活）
# 5. 失败路径：authorize 无 302（落 loginAuth.html）= TGT 失效 → SessionRenewalError → 降级 web_login
```

## 5. TGT 失效判定信号（实现时用）

- authorize 返回 200 且页面是 `loginAuth.html?validated=true`（daemon 重启丢 CASTGC 时实测）
  而非 302 链 → CASTGC 失效/缺失 → 走完整登录。这是 renew_session 的降级触发点。

---

# 增补八（2026-12-18 全天）：六小时长效免密续期验证 PASS ✅✅✅

> 用户要求：验证免密登录能否保持 6 小时。

## 实验设计

- 脚本：`.workbuddy-t57/t57_6h_verify.py`（urllib 纯代码，无浏览器）
- 种子：真实登录后的 CAS 域 11 cookie（含 CASTGC），每轮结束回写最新值（防服务端轮换造成假性失效）
- 节奏：13 轮（T+0.0h ~ T+6.0h）× 30 分钟间隔，覆盖门户 cookie 60 分钟有效期的整个生命周期
- 每轮 = 完整免密续期闭环：authorize → 302 code → POST authorization/login → heartBeatCheck

## 结果：13/13 全 PASS

| 指标 | 值 |
|---|---|
| 轮次 | R00~R12（08:57 → 14:57，持续 6h0m15s） |
| 每轮形态 | 稳定 2 跳重定向拿 code（296 chars）→ login 200 → 心跳 `{"code":0,"data":true}` |
| 失败/降级/风控 | **零** |
| CASTGC 轮换 | 未发生（种子回写 11 cookie 稳定） |

## 结论

1. **TGT 免密续期 6 小时长效成立**：30 分钟周期 daemon 式续期可无限维持门户会话（TGT 本身长效 + sid 到 2028 年，实际寿命远超 6h）。
2. **零风控**：urllib 纯代码流量在续期链路上不被指纹路由拦截（与登录链路的风控差异再次证实——风控只在账密登录入口）。
3. T57.8b 续期方案的最后一项可行性验证完成，实现路线全部就绪（见增补七 §4）。
