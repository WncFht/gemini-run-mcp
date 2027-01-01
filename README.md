# gemini-run-mcp

轻量、零依赖的 Gemini Web 异步并发 MCP 服务，把浏览器里的 Gemini（Ultra / Pro / 普通账号）直接变成 Antigravity、Claude Code、Codex 等宿主的云端并行 Subagent。

提供 `gemini_run`、`gemini_wait`、`gemini_cancel` 三个正交工具，附带只读伴生 CLI `gemini-run-wait`，在支持后台命令自动唤醒的宿主中实现 **0 轮询、0 中间 Token 消耗** 的异步收割。

## 核心特点

- **非阻塞并发与 0 Token 唤醒**：`gemini_run` 默认立即返回 `(sessionId, runId)`；长思考任务在后台挂一条 `gemini-run-wait`，完成瞬间自动唤醒，不再浪费宿主模型的轮询配额。
- **零抄写单包投喂与会话增量去重**：`files` 直接支持单文件、目录、glob 与 `!exclude`（自动尊重 `.gitignore`、保留传入顺序），超过 48 KB 自动合并为 **1 个带行号与精简目录地图的 `context-bundle.txt`** 上传（2.5 MB 护栏防静默截断，超限报 Top 5 占用目录）；同一 `sessionId` 续问自动按 `sha256` 跳过未改文件，只传增量。
- **极简纯 HTTP 架构（Submit-then-Poll）**：零 `curl`、零第三方依赖，全程仅用 Node.js 原生 `fetch()`。提交任务 3 秒拿到路由坐标即断流，后续由云端权威快照（`hNvQHb`）单源轮询收割，彻底规避长连接 O(N²) 流量积压与断尾问题（26k 字长报告流量从 30 MB 降至 ~1 MB）。
- **子智能体自收敛与云端真取消**：内置 `GOAL_STATUS` 与不可变根锚点追踪，自动等待并行子智能体与系统续写链完全收敛；`gemini_cancel` 调用官方 `stopGeneration` 接口直接停掉云端任务，即便跨窗口或 MCP 重启后依然生效。
- **网页端双向接力 & 直读浏览器无感续期**：每次调用返回 `webUrl`（也可把网页 `c_...` 会话传给 `sessionId` 继续推进）；通过 Node.js 内置 `node:sqlite` + 系统钥匙串直读本机 Chrome 等浏览器已登录的 `.google.com` 白名单会话（无需另开窗口重复登录，彻底避开 Google 风控拦截），过期 25ms 无感自动续期。

## 订阅、可用模型与思考强度

登录时会自动同步当前账号实际可用的模型列表（随时可用 `gemini-run-mcp auth status` 查看）：

| Google 订阅 | 可用模型（`model` 参数） | 说明 |
| --- | --- | --- |
| **Google AI Ultra** | `carbon`、`neon`、`helium`、`auto` | 解锁 Ultra 专属 `Carbon`（深度推理/复杂架构与代码二审） |
| **Google AI Pro** | `neon`、`helium`、`auto` | 完整支持 `Neon High` 深度思考、代码审查、多模态读图与多轮续聊 |
| **普通账号** | 按账号实际下发自动识别 | 以 `auth status` 实时列出的模型为准 |

常用模型与思考强度（`reasoningEffort`）：

- **模型**：`carbon`（Ultra 最强推理）· `neon`（Pro 均衡主力）· `helium`（Fast 快速响应/读图）· `auto`（轻量自动），也支持直接传模型展示名或 16 位 `modeId`。
- **思考强度**：`high`（Extended 深度思考，默认）· `medium` · `low`（Standard 快速）· `auto`。
- **透明归属**：每次结果都会返回服务端真实执行的 `actual: { model, thinkingLevel, downgraded }`，不会静默掩盖降级。

## 通信与工作方式

全链路仅依赖 Node.js 原生 `fetch()` 访问同源 `gemini.google.com` 接口（固定走稳定性最高的 `remy` 模式，完整支持 Pro / Ultra 单轮、多轮续聊与深度思考）：

- **提交（~3 秒 / ~3 KB）**：`executeSubscription` 拿到首帧路由坐标（`conversationId`、`rootRequestId`、`resumeToken`）后立即断流，不维持脆弱长连接；若首帧即含完整结果或阻断卡则 0 轮询直接返回。
- **收割（单源真值）**：通过 `batchexecute(hNvQHb)` 按不可变根锚点退避轮询（`2s → 4s → 8s → 15s`，正文增长时自动切回 `2s` 降低尾延迟），自动追踪多子智能体卡片状态与系统自动续写链直至终态，落盘到 `outputs/<runId>.md`。
- **真取消**：`gemini_cancel` 持持久化 `resumeToken` 调用官方 `executeQuery(stopGeneration)` 接口，真正中止云端生成并释放并发槽（跨窗口与 `owner-dead` 同样有效）。
- **上下文投喂**：`files` 支持文件、目录、glob 与 `!exclude`，文本与 `gitDiff` 统一打包为带行号的结构化格式（`<= 48 KB` 零上传内联，`> 48 KB` 合并为单个 `context-bundle.txt` 走 Scotty 上传并做 6 小时缓存，2.5 MB 上限保护）；图片/PDF/音视频按原生媒体附件上传；复用 `sessionId` 时自动按文件 `sha256` 去重。
- **代理与重启恢复**：支持 `HTTP_PROXY` / `HTTPS_PROXY` / `NO_PROXY`（仅 `http://` 与 `https://`，不支持 `socks*://`）；MCP 进程退出或重启后，调用 `gemini_wait` 即可用同一套 `hNvQHb` 轮询无缝接管未完成任务。

## 快速开始

**环境要求**：Node.js `>= 24.14.0`、macOS 或 Linux、本机已安装任意 Chromium 系浏览器（Chrome / Brave / Edge / Arc / Chromium）。

```bash
git clone https://github.com/WncFht/gemini-run-mcp.git
cd gemini-run-mcp
cp config.example.json config.json
npm link   # 注册全局命令 gemini-run-mcp 与 gemini-run-wait
```

完成账号同步（只需在日常 Chrome / Brave / Edge / Arc 里已登录 [gemini.google.com](https://gemini.google.com)，无需重复登录）：

```bash
# 自动读取本机浏览器登录态；若有多账号（/u/0、/u/1...）会列出并选择
gemini-run-mcp auth login

# 指定浏览器、Profile 或 Google 多账号槽位（如 /u/1/）
gemini-run-mcp auth login --authuser 1
gemini-run-mcp auth login --browser chrome --profile Default --authuser 1

# 或手动导入现成 Cookie 文件 / 从旧 agx 迁移
gemini-run-mcp auth import --cookie /path/to/cookie.txt --authuser 0
gemini-run-mcp auth import --from-agx <account> --authuser 1

# 查看当前登录状态与该账号实时可用模型
gemini-run-mcp auth status

# 手动从浏览器重新同步最新 Cookie（自动按已绑定邮箱锁定槽位）
gemini-run-mcp auth refresh
```

在 MCP 客户端（Antigravity / Claude Code 等）的 `mcp_config.json` 中注册：

```json
{
  "mcpServers": {
    "gemini": {
      "command": "node",
      "args": ["/abs/path/to/gemini-run-mcp/server.mjs"],
      "env": {
        "GEMINI_MCP_CONFIG": "/abs/path/to/gemini-run-mcp/config.json"
      }
    }
  }
}
```

可选：将 [skill/SKILL.md](skill/SKILL.md) 链接到宿主的 skills 目录，让主 Agent 自动按最佳实践调用与收割。

## 使用方法

| 工具 | 作用 | 常用参数 |
| --- | --- | --- |
| `gemini_run` | 启动新任务或续接会话（默认非阻塞立即返回） | `prompt`（必填）、`model`、`reasoningEffort`、`cwd`、`files`、`gitDiff`（`"working"` / `"staged"` / git ref / `{ mode: "ref", ref }`）、`sessionId`（`g_...` 或网页 `c_...`）、`label`、`waitMs` |
| `gemini_wait` | 查进度、批量等待与收取正文（含 `outputPath`、`webUrl`、`actual`） | `targets`（`[{ sessionId, runId }]`）、`sessionIds`、`mode`（`"any"` \| `"all"`）、`waitMs`、`includeOutput`、`recent` |
| `gemini_cancel` | 中止指定会话的本地轮询与云端生成并释放并发槽 | `sessionIds`（必填） |

推荐工作流（0 轮询）：

1. 调用 1～3 次 `gemini_run` 并行派发任务（带 `cwd` / `files` / `gitDiff`），立刻拿到 `(sessionId, runId)`。
2. 在后台挂一条只读守望命令：
   ```bash
   gemini-run-wait --mode any g_aaaaaaaaaaaaaaaa:run_1111111111111111 [...]
   ```
   任一任务完成、需要输入（`needs_input`）或属主进程退出（`owner-dead`）时会立刻退出唤醒宿主（退出码：`0` 就绪/超时、`2` 参数或目录错、`3` 目标不存在、`130`/`143` 信号中断）。
3. 唤醒后调用一次 `gemini_wait({ targets: [...], waitMs: 0 })` 收取正文与完整归档文件 `outputPath`；若要追问，带原 `sessionId` 再调 `gemini_run` 即可。

## 常用配置

未设置 `GEMINI_MCP_CONFIG` 时读取同目录 `config.json`；默认数据目录为 `~/.local/state/gemini-run-mcp`（可用 `GEMINI_MCP_DATA_DIR` 覆盖）。日常只需关注以下几项（完整参数见 [config.example.json](config.example.json)）：

| 配置项 | 默认值 | 说明 |
| --- | --- | --- |
| `defaultModel` | `"auto"` | 默认模型（Ultra 可改为 `"carbon"` 或 `"neon"`，Pro 可改为 `"neon"`） |
| `defaultReasoningEffort` | `"high"` | 默认思考强度（`low` / `medium` / `high` / `auto`） |
| `maxConcurrent` | `3` | 跨窗口共享的最大并行任务数 |
| `proxy` | `""` | 代理地址（留空自动读取 `HTTPS_PROXY` / `HTTP_PROXY` / `NO_PROXY`） |
| `autoRefresh` | `true` | Cookie 过期时自动从本机浏览器重新同步最新会话（macOS 首次需在系统钥匙串弹窗点“始终允许”） |
| `autoApprovePermissions` | `true` | 自动放行权限确认卡（`CARD_STYLE_PERMISSION`；问卷与草稿卡等仍返回 `needs_input`） |

## 测试

```bash
npm test
```

## 致谢

本项目对 Gemini Web（BG3）GraphQL、`batchexecute`（`hNvQHb` / `otAQ7b`）与 Scotty 上传协议的理解与细节校准深度受益于开源项目 [`xsser/agx`](https://github.com/xsser/agx) 的前期逆向与工程实践，特此致谢。

## License

[MIT](LICENSE)
