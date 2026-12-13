# fnOS 开放 API 调研：应用授权目录实时查询

> 调研时间 2026-12-11，来源：官方开发文档 developer.fnnas.com/docs/api/calling/
> + 测试机 `/usr/trim/bin/trim_open_gateway` 二进制字符串提取 + apiscope socket 实调。
> 目的：为 T49 "授权目录实时读取" 提供权威接口依据。

## 1. 为什么需要开放 API（背景结论）

fnOS 授权目录的三种数据来源对比：

| 来源 | 实时性 | 应用可读性 | 结论 |
|---|---|---|---|
| `TRIM_DATA_ACCESSIBLE_PATHS` 环境变量 | ❌ 进程启动时的快照 | ✅ 可读 | 不能用于实时；仅启动兜底 |
| `appcenter` PostgreSQL `app_authorization_path` 表 | ✅ 实时写入 | ❌ 包用户 Permission denied | 无权读取 |
| **官方开放 API（apiscope socket）** | ✅ 实时查询 | ✅ 有 token 即可 | **正解** |

## 2. 官方 API 调用方式（权威）

```
POST /api/v1/trimapp
Unix Socket: /var/run/trim_open_gateway_apiscope.socket
Content-Type: application/json
Authorization: Bearer <TRIM_API_TOKEN>
body: {"reqId":"1","req":"<能力标识>","appName":"AlbumSync","data":{}}
```

- token 由系统在调用应用脚本时注入环境变量 `TRIM_API_TOKEN`，**每次从 environ 读，不缓存、不持久化**。
- token 会随应用重新注册/重装/环境变化更新。
- 前置：应用包 `config/resource` 必须声明 `api-scope`，否则不注入 token（当前 AlbumSync 未声明，实测进程 token 数=0）。

## 3. Scope 与 req 清单（二进制提取实测）

从 `/usr/trim/bin/trim_open_gateway` 提取到的能力标识：

| 用途 | req 名称 | scope | 我们是否使用 |
|---|---|---|---|
| **查用户授权目录** | `trim.file.getUserAccessibleFolders` | `trim.file.userAccess` | ✅ 核心（问题1） |
| **查共享授权目录** | `trim.file.getSharedAccessibleFolders` | `trim.file.sharedAccess` | ✅ 核心（问题1） |
| 删用户授权目录 | `trim.file.delUserAccessibleFolder` | trim.file.userAccess | ❌ **绝不用**（用户拍板：不动应用中心授权） |
| 删共享授权目录 | `trim.file.delSharedAccessibleFolder` | trim.file.sharedAccess | ❌ **绝不用** |
| 检查路径 ACL | `trim.file.checkUserACL` | trim.file.userAcl | 可选（辅助探测） |
| 路径转换 | `trim.file.pathInternal` | trim.file.path | 可选 |

二进制中还见 `appmodel.GetUserAccessibleFoldersReq` / `DelUserAccessibleFolderReq` /
`GetUserAccessibleFoldersReq` / `AuthorizedPathsResult` 等 gRPC 结构名，佐证 req 命名。

## 4. socket 实调验证记录

```
# 错误 req 名 → 200005 Not Found
req="trim.file.sharedAccess.getList" → {"code":200005,"msg":"Not Found"}

# 正确 req 名（无 token）→ 200004 Unauthorized（证明 req 有效，只差 token）
req="trim.file.getUserAccessibleFolders" → {"code":200004,"msg":"Unauthorized"}
req="trim.file.getSharedAccessibleFolders" → {"code":200004,"msg":"Unauthorized"}
```

错误码：200004=Unauthorized（缺/invalid token），200005=Not Found（req 名错误），0=成功。

## 5. 待 T49.2 后补全的响应夹具

声明 api-scope + 重启应用注入 token 后，用真实 token 调两个 GET req，把 `data` 结构
（预期含路径列表，可能带 perm/类型字段）记录到 `tests/fixtures/authorized_dirs.json`，
作为 T49.3/T49.4 单测的 mock 夹具。

## 6. 设计边界（用户拍板，不可越界）

- 官方 API **只调用 GET 类**（getUserAccessibleFolders / getSharedAccessibleFolders），**只读**。
- **应用内不提供删除入口**（T52 最终设计）：目录输入框为下拉菜单、纯选择、禁手写路径；
  取消授权统一引导用户去 fnOS 应用中心（系统设置→应用→相册同步→访问权限）。
- **绝不调 del* 接口**（应用无权也不应删除应用中心授权这一系统层资产）。
- 刷新后应用中心授权仍在 → GET 再次拉到 → 用户可重新选择。

## 7. 授权失效检测与自动暂停（T52）

### 响应结构实测确认
- `trim.file.getSharedAccessibleFolders` data={} → `code:0, data:{"paths":[]}`
- `trim.file.getUserAccessibleFolders` data={"uid":1000} → `code:0, data:{"paths":[]}`
- **必须传 uid**（多用户按 uid 隔离）；响应为 `data.paths`（字符串数组）。

### token 注入机制（踩坑记录）
- fnOS 在调用应用生命周期脚本时注入 `TRIM_API_TOKEN`（实测长度 43）。
- `cmd/main` 用 `runuser ... -- env 白名单` 降权启动服务时**必须显式透传 TRIM_API_TOKEN**
  与 TRIM_DATA_ACCESSIBLE_PATHS，否则服务进程拿不到（已修）。
- 排查进程环境定位服务 PID 时**不能用 `pgrep -f "server.py"`**（会匹配到执行 grep 的 shell 自己，
  拿到空 token 假象）；必须用 `ps -eo pid,args | grep python3.11.*server.py`。

### 授权失效判定（三态，绝不误报）
- `check_dir_authorized` / `check_dir_against_roots`：账号 photos_dir（如 `/vol1/1000/photo/主号`）
  用 realpath + commonpath 判断是否落在授权根（`/vol1/1000/photo`）内，非 startswith 前缀。
- 三态：`ok`（有效）/ `invalid`（查询成功但不在任何授权根内，真失效）/ `unknown`（API 失败，不动任何账号）。
- 默认目录（应用数据目录内）不依赖应用中心授权，恒为有效。

### 失效自动暂停（保留登录态）
- scheduler `_reconcile_auth_pause()` 在 list_accounts（前端轮询）时惰性执行：
  - 失效账号 → `set_account_enabled(False)` 停 daemon（只改 enabled，**不删 auth.json 登录态**），
    写标记 `auth_paused_by_dir=True`（与用户手动停用区分）；daemon 停 → 不再刷同步错误日志。
  - 授权恢复 → 仅对带该标记的账号自动启用并清标记；用户手动停用的绝不误恢复。
  - API 失败（unknown）→ 什么都不做，避免误停/误启。
- **关键**：`auth_paused_by_dir` 必须加入 `DEFAULT_ACCOUNT`，否则 `AppConfig.save` 的白名单重构
  会丢弃该字段（调试时表现为 enabled 变了但标记没落盘）。
- 前端 `acctStatusBadge` 失效优先显示"同步目录不可用"红徽标 + 引导文案（首页卡片 + 状态总览共用）；
  目录下拉对失效账号保留"⚠当前目录（不可用）"选项，避免保存丢值且可见。
