# gemini-run-mcp

轻量、零依赖的 Gemini Web 异步并发 MCP 服务，把浏览器里的 Gemini（Ultra / Pro / 普通账号）直接变成 Antigravity、Claude Code、Codex 等宿主的云端并行 Subagent。

提供 `gemini_run`、`gemini_wait`、`gemini_cancel` 三个正交工具，附带只读伴生 CLI `gemini-run-wait`，在支持后台命令自动唤醒的宿主中实现 **0 轮询、0 中间 Token 消耗** 的异步收割。

## 核心特点

- **非阻塞并发与 0 Token 唤醒**：`gemini_run` 默认立即返回 `(sessionId, runId)`；长思考任务在后台挂一条 `gemini-run-wait`，完成瞬间自动唤醒，不再浪费宿主模型的轮询配额。
- **零抄写投喂本地文件与多模态**：直接传本地路径 `files`（代码、截图、PDF、音视频）和 `gitDiff`，由 MCP 服务端直读磁盘投喂，主模型无需把文件内容抄进上下文。
- **极简纯 HTTP 通信与云端真值收割**：零 `curl`、零第三方依赖，全程复用 Node.js 原生 `fetch()`（同源 GraphQL 提交任务拿到路由坐标即断流，随后由云端权威状态 `hNvQHb` 单源收割）；天然避免长连接流压积压，支持多子智能体自动续写链收敛，且 MCP 重启后无缝接管绝不丢任务。
- **网页端双向接力**：每次调用返回对应的 `webUrl`（`gemini.google.com/app/...`），也可以把浏览器里聊到一半的 `c_...` 会话直接传给 `sessionId` 继续推进。
- **单账号无感续期**：原生 WebSocket CDP 登录并维护独立浏览器配置目录，Cookie 轮转过期时自动无头刷新。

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

- **传输层（Submit-then-Poll）**：全程使用 Node.js 原生 `fetch()` 走同源 `gemini.google.com` 接口（默认 `remy` 模式，完整支持 Pro / Ultra 单轮、多轮续聊与深度思考）：
  - **提交**：`executeSubscription` 拿到首帧路由坐标（`conversationId`、`rootRequestId`、`resumeToken`）后立即断流，不驻留冗余长连接；
  - **收割**：通过 `batchexecute(hNvQHb)` 按不可变根锚点单源轮询云端权威状态，自动追踪系统续写链与并行子智能体收敛；
  - **真取消**：`gemini_cancel` 会用持久化的 `resumeToken` 调用官方 `executeQuery(stopGeneration)` 接口直接中止云端生成，即便跨窗口或 MCP 重启后仍可生效。
  - 代理支持 `HTTP_PROXY` / `HTTPS_PROXY` / `NO_PROXY`（仅 `http://` 与 `https://`，不支持 `socks*://`）。
- **上下文投喂**：小体积文本与 `gitDiff` 自动内联（0 额外上传耗时）；大文本以及图片/PDF/音视频自动走 Google Scotty 上传并做 6 小时进程内去重缓存。
- **断网与重启恢复**：云端作业在拿到路由坐标后即落盘；进程退出或重启后，调用 `gemini_wait` 即可用同一套 `hNvQHb` 轮询逻辑无缝接管并落盘到 `outputs/<runId>.md`。

## 快速开始

**环境要求**：Node.js `>= 24.14.0`、macOS 或 Linux、本机已安装任意 Chromium 系浏览器（Chrome / Brave / Edge / Arc / Chromium）。

```bash
git clone https://github.com/WncFht/gemini-run-mcp.git
cd gemini-run-mcp
cp config.example.json config.json
npm link   # 注册全局命令 gemini-run-mcp 与 gemini-run-wait
```

完成账号登录：

```bash
# 推荐：打开专用浏览器登录 Google（保存独立 CDP Profile，后续过期自动无头续期）
gemini-run-mcp auth login

# 若 Chrome 同浏览器下登录了多个 Google 账号，可用 --authuser <n> 指定槽位（如 /u/1/）
gemini-run-mcp auth login --authuser 1

# 或直接导入现成 Cookie 文件 / 从旧 agx 迁移（同样支持 --authuser <n>）
gemini-run-mcp auth import --cookie /path/to/cookie.txt --authuser 0
gemini-run-mcp auth import --from-agx <account> --authuser 1

# 查看当前登录状态与该账号实时可用模型
gemini-run-mcp auth status

# 手动无头刷新 Cookie（依赖已建立的 CDP Profile）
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
| `gemini_cancel` | 中止指定会话当前轮次并释放并发槽 | `sessionIds`（必填） |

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
| `autoRefresh` | `true` | Cookie 过期时自动无头刷新（需先跑过 `auth login`） |

## 测试

```bash
npm test
```

## 致谢

本项目对 Gemini Web（BG3）WebChannel、`batchexecute`（`hNvQHb` / `otAQ7b`）与 Scotty 上传协议的理解与细节校准深度受益于开源项目 [`xsser/agx`](https://github.com/xsser/agx) 的前期逆向与工程实践，特此致谢。

## License

[MIT](LICENSE)
