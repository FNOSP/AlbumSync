# T66 跨平台账号密码登录闭环方案（评审稿）

> 版本：v1.0（2026-12-22）
> 状态：**待评审** —— 评审通过后拆解为原子任务进 tasks.md 执行
> 作者：逆向调研（2026-12-22，全部结论基于实测）
> 关联需求：荣耀账密登录可用性 + 华为频繁 2FA 缓解 + 未来平台浏览器基础设施

---

## 一、背景与问题

### 1.1 现状

| 平台 | 账密登录现状 | 根因 |
|---|---|---|
| **荣耀** | ❌ **从未成功过**（T57 至今） | urllib 会话恒被路由到极验（`displayCaptchaType=1`），提交侧封死（`10000004 Illegal Operation`） |
| **华为** | ✅ 可登录，但**频繁要求 2FA 短信码** | `hwmeta` 指纹恒为空（cas_auth.py 两处写死 `""`）→ 每次登录都是「陌生设备」→ 无法累积 `trustBrowser` 信任 |
| 小米 / iCloud | ✅ 正常 | 不涉及指纹墙 |

### 1.2 关键实证（2026-12-22 逆向调研，全部可复现）

1. **极验墙的真实构成**：`旧端点（chkPreprocess）+ 空 hwmeta`。改用 `chkPreprocessV2` 端点 + 带上合法 hwmeta → `10000004` 消失，**urllib 直达密码校验层**（实测返回 70002003 密码错 / 70002057 限流，均为业务层错误码）
2. **hwmeta 是设备级指纹**（非账号级）：登录页 chunk8/模块 806 的采集器产出（canvas/WebGL/UA/屏幕/时区/插件/行为轨迹 → 自定义 base64 封装，约 1.5KB）。**借用浏览器的 hwmeta 跨会话、跨账号可用**（实测验证）
3. **真实浏览器不被当前风控拦截**：Playwright（含**无头模式**，UA 带 HeadlessChrome、webdriver=true 全裸奔）提交账密 → 直达密码校验，无极验拦截。荣耀当前只校验 hwmeta 合法性，不检测无头/自动化特征
4. **无头 Chromium 在 fnOS 上可运行**：NAS 实机（Debian 12 / glibc 2.36 / x86_64）拉起官方 headless_shell（Chromium 138）→ `--version` 与 `--dump-dom https://cloud.honor.com/` 均成功
5. **内存实测**（NAS 3.8G 环境）：空页 419MB / 渲染登录页 492MB / 一次性启动峰值 432MB@9 秒
6. **社区先例**：飞牛应用中心已有 Octop（腾讯，Playwright+Chromium 的 .fpk）等浏览器内嵌应用——形态合法

### 1.3 目标

1. 荣耀账密登录从「完全不可用」→「应用内可登录」
2. 华为登录的 2FA 频率下降（信任累积，预期收益，需实测验证）
3. 建立全平台共享的浏览器基础设施（防抖 / 队列 / 竞速下载），未来平台即插即用
4. 保持现有 cURL 导入为永久保底路径，任何浏览器环节失败不阻塞核心功能

---

## 二、总体架构（三层解耦）

```
┌────────────────────────────────────────────────────────────┐
│  LoginQueue（全局唯一登录队列，平台无关）                    │
│  - 统一入口：UI 手动登录 + daemon 自动重登                  │
│  - 优先级：手动 > 自动；FIFO 同级                           │
│  - 串行消费 + 批间隔 30–90s（分批登录，行为拟人）           │
│  - yield 机制：等用户输码/扫码的任务让出队列不阻塞后续       │
│  - 任务自带 handler（各平台实现各自登录逻辑）               │
└──────────────────┬─────────────────────────────────────────┘
                   │ acquire() / release()
┌──────────────────▼─────────────────────────────────────────┐
│  HeadlessBrowserManager（设备级浏览器资源，平台无关）       │
│  - 引用计数 + 空闲延迟关闭（防抖，默认 5 分钟）             │
│  - 状态机 idle/running/closing，竞态安全                    │
│  - 崩溃自愈：标记 dead，下次 acquire 自动重启               │
│  - Playwright headless + 三件隐身措施                       │
│  - 一次会话可访问多平台登录页（多 context 隔离）            │
└──────────────────┬─────────────────────────────────────────┘
                   │ 产出
┌──────────────────▼─────────────────────────────────────────┐
│  DeviceFingerprintCache（设备级指纹缓存，全平台共享）       │
│  ├─ hwmeta_honor  → 荣耀 CAS 登录表单                      │
│  ├─ hwmeta_huawei → 华为 remoteLogin/cloudAuthLogin 表单   │
│  │    （替换 cas_auth.py:699/1509 两处空值）               │
│  └─ 未来平台按需扩展（同缓存层，字段名区分）                │
└────────────────────────────────────────────────────────────┘
```

**分层收益**：
- LoginQueue 不感知平台 → 新平台 = 写一个 handler + 入队，零架构改动
- Manager 不感知业务 → 未来 Google/夸克等任何需要浏览器的平台直接复用
- 指纹缓存设备级共享 → 一次浏览器会话产出多平台指纹，成本不变收益翻倍

---

## 三、组件设计

### 3.1 HeadlessBrowserManager（防抖核心）

```
acquire()：引用计数 0→1 且浏览器不存在 → 启动（~9 秒）
           引用 >0 或防抖期内 → 直接复用（零成本）
release()：引用 1→0 → 不立即关闭，启动空闲计时器
           计时器内有新 acquire → 取消防抖，复用
           计时器到期 → browser.close()，内存归还
```

| 参数 | 默认 | 说明 |
|---|---|---|
| `idle_timeout_sec` | 300 | 防抖窗口：覆盖「连续配多账号」场景；**0 = 用完即关**（低内存设备模式） |
| 启动成本 | ~9 秒 | 仅冷启动/竞态重启/缓存失效时付出 |
| 内存峰值 | ~500MB | 只在有登录活动的窗口内存在，平时归零 |

**隐身三件套**（降低未来风控升级风险）：
- `--disable-blink-features=AutomationControlled`
- Context UA 覆写（去掉 HeadlessChrome 标记）
- `navigator.webdriver` → undefined（init script）

**多账号典型时序**（用户连续登录 3 个荣耀账号）：
```
A → 队列 → hwmeta 无缓存 → 浏览器启动 → 采集+登录 → release（防抖计时）
B → 队列 → hwmeta 缓存命中 → 纯 urllib 登录（浏览器闲置无害）
C → 同 B
5 分钟无登录 → 浏览器关闭，内存归零
```
→ 浏览器只在指纹冷启动/失效时短暂存在，**90%+ 登录走纯 urllib（零浏览器成本）**

### 3.2 LoginQueue（统一登录编排）

| 规则 | 设计 |
|---|---|
| 串行 | 全应用同一时刻只执行一个登录任务（多浏览器并发被结构性消除） |
| 优先级 | 手动（用户在屏幕前等）> 自动重登；同级 FIFO |
| 分批 | 应用重启后 N 账号失效 → 逐个登录 + 批间随机 30–90 秒间隔 |
| yield | 等用户输码/扫码的任务让出队列（等外部事件），事件到达重新入队 |
| 失败退避 | 复用 T64 sms_guard 冷却模式：登录失败 30 分钟退避 |

**现有设施复用**：`scheduler.py`（队列挂载点，每账号 `_login_lock` 保留防同账号并发）、`sms_guard.py`（退避/冷却模式同构）、config 全局设置（新增 `headless_idle_timeout_sec` / `login_batch_interval_sec`）。

### 3.3 DeviceFingerprintCache

```
存储：加密落盘应用数据目录（设备级，非账号目录）
内容：{platform: hwmeta_value, collected_at, browser_profile_id}
失效策略：被动失效（登录返回 10000004/isNeedImageCode 时触发重采）
         —— 不主动定时刷新，避免无谓启动浏览器
采集：Manager.acquire() → 无头打开平台登录页 → 等 #hwmeta input value → 读取 → 存缓存
```

**华为侧预期收益（机制推理，T66 需实测）**：
`updateTrustBrowser(trustBrowser=1)` 绑定设备指纹——空指纹永远无法建立信任。
带指纹登录成功 → 信任累积 → 后续走 TGT 免密续期（代码已有快路）→ 2FA 频率大幅下降。
验收实验：同一账号连续两次登录，观察第二次是否免 2FA。

### 3.4 ChromiumDownloader（竞速下载）

**为什么不打进 .fpk 安装包**：+110MB 包体膨胀（应用中心审核风险）、版本解耦、按需原则（只用 cURL 的用户不需要）。

**候选源（已实测，速度为 2026-12-22 NAS 快照，运行时动态竞速）**：

| # | 源 | 实测速度 |
|---|---|---|
| 1 | `cdn.npmmirror.com/binaries/playwright/builds/...` | 8.9 MB/s |
| 2 | `playwright.download.prss.microsoft.com/dbazure/...` | 6.3 MB/s |
| 3 | `registry.npmmirror.com/-/binary/playwright/...` | 5.1 MB/s |
| 4 | `cdn.playwright.dev/dbazure/...` | 4.6 MB/s |
| 5 | `storage.googleapis.com/chrome-for-testing-public/...` | 3.6 MB/s |
| 6 | ~~playwright.azureedge.net~~ | 死链，剔除 |

**流程**：
```
探测（~3 秒）：并发 Range 请求拉 1MB 样本（max-time 3）→ 按耗时排名，不可达淘汰
下载：冠军源全量（110MB）+ SHA256 校验 + .part 断点续传 + 进度回报 UI
切换：下载中连续 10s < 0.3MB/s 或连接断 → 保留 .part → 切亚军源 Range 续传（最多 3 轮）
缓存：冠军源记忆 24h TTL，下次直接用
兜底：全源失败 → UI 提示手动放置路径（手机下载 zip → 文件管理器拖入 → 校验）
```

**安全**：所有源下载产物过**同一个官方 SHA256**（源可变、校验唯一，防镜像投毒）。
**实现**：纯 `urllib.request` + Range 头（保持零第三方依赖原则；Playwright Python 库是唯一新增依赖，约 40MB site-packages）。

### 3.5 荣耀登录链改造（urllib 复刻）

基于实证的协议修正（`providers/honor/cas_client.py`）：

| 项 | 现状 | 改为 |
|---|---|---|
| 预检端点 | `chkPreprocess`（旧） | `chkPreprocessV2`（`reqClientType=cas&operation=1&operType=1&languageCode=zh-cn` + `page-token` 头） |
| 提交端点 | `jsRemoteLogin` | `remoteLogin`（IDM_W 路径） |
| hwmeta | 空 | DeviceFingerprintCache 注入 |
| captchaTransNo | 无 | V2 预检返回值透传 |
| 错误分流 | — | `10000004` → 触发指纹重采后重试一次；`70002057` 限流 → 退避提示；`70002003` → InvalidCredentials |

登录成功后走既有 `complete_login`（callbackURL → 门户会话 → 图库授权第三步，全部复用）。

---

## 四、风险与对策

| 风险 | 等级 | 对策 |
|---|---|---|
| 荣耀未来开启无头/自动化检测 | 中 | 隐身三件套先上；检测升级 → 切 camofox/CloakBrowser（drop-in 替换，Manager 层隔离）；最终保底 cURL 导入 |
| hwmeta 过期/失效 | 中 | 被动失效重采（一次 9 秒浏览器会话）；缓存命中时零成本 |
| 账号因高频登录被限流（70002057，已实测触发过） | 中 | LoginQueue 批间隔 + 失败退避 + sms_guard 冷却复用 |
| 下载源全不可达 | 低 | 5 源竞速 + 手动放置兜底 + cURL 保底，功能降级不炸 |
| NAS 内存不足（<2G 可用） | 低 | `idle_timeout_sec=0` 用完即关模式；hwmeta 缓存命中时浏览器根本不启动 |
| 纯标准库原则被打破 | 原则取舍 | 仅 Playwright 一个库（登录基础设施专用）；核心引擎/其他平台零影响；评审拍板 |
| 合规边界 | 已评估 | 不自实现极验、不做指纹伪造（浏览器产出的是真实 Chromium 指纹）；行为节流（队列/间隔/退避）降低风控对抗性 |

---

## 五、验收标准

1. **荣耀端到端**：应用 UI 输账密 → 无头采集 hwmeta（首次）→ urllib 登录成功 → 图库授权 → queryAlbum 200（真实账号复验）
2. **华为信任实验**：同账号两次登录，第二次免 2FA（或明确记录未达成的实测数据）
3. **防抖验证**：连续 3 账号登录，浏览器只启动一次；5 分钟后自动关闭（内存归零）
4. **竞速下载**：断网主源 → 自动切源续传成功；SHA256 校验拦截篡改包（单测）
5. **降级验证**：Chromium 未安装/下载失败时，四平台 cURL/账密既有功能不受影响
6. 单测全绿 + Playwright 实测走完整链路（双轨制验收）

---

## 六、实施拆解（评审通过后细化为原子任务）

| 任务组 | 内容 | 依赖 |
|---|---|---|
| T66.1 | ChromiumDownloader（竞速/续传/校验/手动兜底）+ 状态 API + UI | — |
| T66.2 | HeadlessBrowserManager（防抖/状态机/隐身/自愈） | T66.1 |
| T66.3 | DeviceFingerprintCache（采集/存储/失效重采） | T66.2 |
| T66.4 | 荣耀 urllib 登录改造（V2 端点 + hwmeta 注入 + 错误分流） | T66.3 |
| T66.5 | LoginQueue（统一编排/优先级/分批/yield）+ 各平台接入 | T66.2 |
| T66.6 | 华为指纹注入 + 信任累积实验 | T66.3 |
| T66.7 | 端到端验收 + 全量回归 + Playwright 实测 + 发版 | 全部 |

预估依赖引入：`playwright` Python 包（唯一）。磁盘：PKGVAR +150MB（二进制+库）。

---

## 附录 A：实测证据索引（复现命令）

- 极验墙破解：`providers/honor` urllib + 浏览器 hwmeta → `70002057`（密码校验层，无 10000004）
- 无头过墙：Playwright headless 系统Chrome → 提交账密 → `70002057`（同有头行为）
- NAS 可运行：`headless_shell --version` → Chromium 138；`--dump-dom cloud.honor.com` 成功
- 内存：空页 419MB / 渲染 492MB / 一次性 432MB@9s
- 下载源测速：5 源 3.6–8.9 MB/s（NAS 实测）

## 附录 B：与既有设施的关系

- **cURL 导入**：永久保底，与 T66 并存（UI 同时提供两条路）
- **T64 sms_guard**：冷却/退避模式复用到登录失败退避
- **极验合规边界**（SPIKE 定案）：不变——不自实现极验滑块/点选；T66 的浏览器只在「指纹采集」角色使用，遇到极验弹层时转人工提示（截图给用户人工过）

---

## 增补（2026-12-25 · T67）：playwright 库运行时安装策略（部署缺口修复）

> 缺口实证：T66.8 NAS 验收发现 .fpk 不含 playwright 库、fnOS python311 亦无此包
> → `playwright_available: false`，指纹直登在部署环境降级（本地 dev 因 Python 恰好
> 装过而长期掩盖）。

### 用户定案四原则（2026-12-25 对话）

1. **不打包进 .fpk**——未来适配 ARM 架构，保持包体平台中立；
2. **测速与安装分工**——测速单独实现（urllib 并发探测镜像索引页排名），
   安装交给 **pip 官方工具**（拒绝代码解压/自研依赖解析）；
3. **应用隔离**——`pip install --target <PKGVAR>/lib/site-packages`：不写系统
   dist-packages、无需 sudo、无 venv、零跨应用污染（与 iCloud vendor 模式同构）；
   pip 自选平台 wheel 变体（x86_64/aarch64 白送）；
4. **卸载闭环**——两种卸载模式（保留数据/全清）均删除 `lib/` + `chromium/`
   运行时组件：依赖与运行时版本强绑定（playwright wheel ↔ chromium build ↔
   应用代码），保留旧组件会导致重装后新版本加载陈旧/不兼容依赖。

### 实现（app/server/pw_installer.py，16 单测）

- 源测速：并发 GET 镜像 `simple/playwright/` 页头排名（清华/阿里/中科大/官方），
  冠军记忆 24h TTL（对齐 chromium_dl 模式）；
- 安装：`subprocess` 调 `python -m pip install --target … --no-cache-dir
  playwright==1.58.0 -i <冠军源>`；失败切排名下一源（≤3 轮）；全失败抛错带
  pip stderr 摘要；
- browser_manager 懒导入前 `ensure_pw_path()` 注入 sys.path（幂等去重，
  get_manager 延迟绑定同 executable 策略）；
- browser_install 串行两段：pip 库（失败即停不碰 Chromium）→ Chromium 竞速；
  browser/status 增加 `python_lib` 三态节，UI 状态卡两段文案。

### NAS 双轨验收（2026-12-25 18:05-18:07 实测）

零预装 NAS（系统 playwright 已清）→ API 触发安装 → 阿里镜像测速夺冠（0.10s
索引）→ pip 100 秒装齐 → `playwright_available: true` → sys.path 注入 →
UI 状态卡「就绪」→ 点账密登录 → 指纹采集（私有组件）→ 直登提交（70002057
限流 = 账号冷却，链路本身全通）。卸载清理脚本 5 项单测绿（双模式断言）。

---

## 增补（2026-12-25 · T68）：组件版本指纹 + 升级一致性闭环

> 缺口：T67 交付后组件目录无版本登记——升级后版本错配（旧 pw+新代码 /
> 新 wheel+旧 Chromium）会静默失败。用户定案：需要依赖清单，升级流程做判断。

### 三层防线（覆盖矩阵）

| 升级路径 | 防线 | 机制 |
|---|---|---|
| CLI uninstall→install | T67.4 uninstall_callback | 全清组件（已交付） |
| 应用中心 GUI 升级（保 app_id，不跑 uninstall） | T68.4 upgrade_callback | 清 lib/+chromium/ |
| 任何漏网路径（脚本失败/手工拷贝） | T68.2/T68.3 启动自愈 | 指纹不匹配→stale→自动清+重装 |

### 依赖清单（lib/components.json）

```json
{"app_version": "0.4.7", "pw_version": "1.58.0",
 "chromium_build": "1178", "recorded_at": 1798196048.39}
```
pip 段与 chromium 段安装完成各自回填（合并写不覆盖对方）。
`pw_status`/`chromium_status` 比对代码常量：任一不匹配 → `stale` 态
（整体判定——重装也是整体）；历史无指纹（T67 早装）按 stale，重装一次
获得指纹。**不做 pip 原地升级**（--target --upgrade 有孤儿包/dist-info 冲突坑），
stale 即清空全量重装（实测 ~100 秒）。

### NAS 双轨验收（2026-12-25 18:49-18:54）

部署 0.4.7（uninstall→install 路径）→ uninstall_callback 清组件 →
API 触发安装 → 过渡态 stale（chromium 下载中指纹未回填）→ pip 装齐 +
chromium ready → components.json 三字段落盘 → `playwright_available: true`
→ UI 状态卡「就绪」。fpk 包内 upgrade_callback/uninstall_callback 均含
新清理逻辑（tar 解包核验）。
