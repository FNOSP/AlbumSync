# WorkBuddy 问题反馈：内置浏览器无法被 Agent（WorkBuddy 自身）识别与操作

> 反馈人：用户（油炸牛油果）
> 日期：2026-12-18
> 客户端版本：WorkBuddy 5.13.2（Windows x64）
> 会话环境：Windows 11 / 工作区 E:/workspace/fn/hwcloudpd / 栈师专家（fullstack-dev-engineer）

## 问题描述

用户在 WorkBuddy 右侧面板的**内置浏览器**中打开了网页（https://cloud.honor.com/home）并完成了登录。但 Agent（WorkBuddy AI 本身）**完全无法识别、访问或操作这个内置浏览器**——无法读取页面内容、无法获取其 cookie/会话、无法执行页面内 JS、也无法看到用户已登录的状态。

## 实际影响（本次真实踩坑记录）

任务需要「用户在内置浏览器登录后，Agent 提取登录态 cookie 用于协议验证」。实际尝试了以下全部路径，均失败：

| 尝试 | 结果 |
|---|---|
| workbuddy-browser-use 技能 | Skill 系统中不存在（无法加载） |
| ToolSearch 搜索浏览器工具 | 无任何可调用的浏览器控制工具 |
| WebFetch 抓取已登录页面 | 只能拿 JS 渲染前的空壳 HTML，无登录态 |
| 直接读内置浏览器 cookie 存储（Chromium SQLite） | 文件被 WorkBuddy 进程独占锁（Permission denied，含 immutable 只读模式、FileShare 流读取均失败） |
| 页面内 JS（fetch 回传本地服务器） | 被 Mixed Content 安全策略拦截（https 页面禁 fetch http://127.0.0.1） |
| 页面内 JS（location.href 跳转回传） | 用户执行受挫，javascript: 前缀被地址栏自动剥离（Chrome 安全机制），交互成本高 |

**结论**：用户在内置浏览器完成的所有操作（登录、验证码、扫码），Agent 侧全部「不可见」，导致本可以直接完成的任务（登录态提取）被迫放弃或要求用户改用外部浏览器 + 手动 DevTools 导出。

## 期望行为（建议）

按优先级：

1. **Agent 可查询/操作内置浏览器**：提供 browser 工具（列出已打开标签页、读取当前页面 URL 与内容、获取/导出 cookie、执行 JS、导航），与 workbuddy-browser-use 文档宣传的能力对齐
2. **cookie 提取通道**：至少提供「内置浏览器会话导出」能力（如 cURL 复制、cookie JSON 导出），解决登录态传递
3. **短期缓解**：解除 cookie SQLite 的独占锁（或提供安全的读取接口），让 Agent 能通过本地文件拿到会话

## 环境信息

- WorkBuddy 桌面客户端 5.13.2（C:\Users\87351\AppData\Local\Programs\WorkBuddy\versions\5.13.2\WorkBuddy-app.exe）
- 内置浏览器内核：EdgeWebView2（msedgewebview2.exe，159.0.4402.55）
- 用户数据目录：C:\Users\87351\.workbuddy\app\session（Network\Cookies 被 WorkBuddy-app.exe 独占）
- 右侧面板确实可以正常打开网页（用户视角功能正常），问题仅在 Agent 侧不可见
