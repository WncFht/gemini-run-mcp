# gemini-run-mcp

轻量、零依赖的单账号 Gemini Web 异步并发 MCP（Model Context Protocol）服务，基于原生 HTTP/2 与 WebChannel v8。通过 `gemini_run`、`gemini_wait`、`gemini_cancel` 三个正交工具调度并发任务，并附带纯只读伴生 CLI `gemini-run-wait`，让支持后台 shell 自动唤醒的宿主实现 0 轮询、低延迟收割。

## 特性

- **默认非阻塞并行**：`gemini_run` 默认 `waitMs: 0` 立即返回 `sessionId`（`g_...`）、`runId`（`run_...`）与全局并发水位 `slots`；短任务也可显式传 `waitMs > 0` 单次拿结果。
- **零抄写上下文投喂**：原生支持 `cwd`、`files[]` 与 `gitDiff`（`"working"` / `"staged"` / git ref 字符串 / `{ mode: "ref", ref }`）。二进制与超阈值文本自动走 Scotty 并行上传（进程内 6 小时去重缓存），小文本直接内联进 prompt。
- **按轮次精确收取**：`gemini_wait` 同时支持 `sessionIds` 与精确轮次 `targets: [{ sessionId, runId }]`，即使会话已续接新轮次仍可从 `outputs/<runId>.json` 取回历史轮次与 `outputPath`；也支持在 `gemini_run` 中直接传入云端 `c_...` 绑定续聊。
- **`ownerPid` + `owner-dead` 无死锁崩溃接管**：`server.mjs` 收到 `SIGTERM` / `SIGINT` / stdin EOF 时，未过 `ROUTED` 同步落盘 `failed`，已过 `ROUTED` 则保留云端坐标与 `status: "running"` 并清空 `ownerPid`（绝不发 `TYPE=terminate`）；`gemini-run-wait` 检测到 `owner-dead` 立刻以 `exit 0` 唤醒宿主，新 `server.mjs` 在 `gemini_wait` 中不抢 `slotLock` 直接后台拉起 `hNvQHb` 异步接管。
- **单账号无感续期与透明降级**：支持原生 WebSocket CDP 登录与无头单飞续期（`auth.refresh.lock` + 10 秒冷却），终态结果强制附带 `actual: { model, thinkingLevel, modeCategory, slug, downgraded }` 与 `webUrl`。
- **无常驻 Daemon 跨进程并发锁**：基于永久槽位文件与内核 `flock(2)`（Linux 调 `flock`，macOS 调内置 `/usr/bin/perl`）控制多窗口并发上限；零第三方 npm 依赖。

## 环境要求

- Node.js `>= 24.14.0`（纯内置模块，使用全局 `WebSocket` 与 `http.setGlobalProxyFromEnv`）
- macOS（自带 `/usr/bin/perl`）或 Linux（util-linux `flock`）
- 本机安装任意 Chromium 系浏览器（Chrome / Brave / Edge / Chromium），用于 `auth login` 与无头续期

## 快速开始

克隆仓库并复制配置模板：

```bash
git clone https://github.com/WncFht/gemini-run-mcp.git
cd gemini-run-mcp
cp config.example.json config.json
```

完成单账号认证（二选一）：

```bash
# 方式一：打开浏览器完成 Google 登录并保存 CDP Profile（推荐，支持后续无感续期）
node ./server.mjs auth login
# 多账号时可指定 --authuser <n>（例如 /u/1/）
node ./server.mjs auth login --authuser 1

# 方式二：一次性导入现成 Cookie 文件或从本机 agx 账号迁移（同样支持 --authuser <n>）
node ./server.mjs auth import --from-agx [account]
# 或
node ./server.mjs auth import --cookie /path/to/cookie.txt --authuser 0

# 查看登录状态与实时可用模型
node ./server.mjs auth status

# 手动无头刷新 Cookie 与 Bootstrap（依赖已保存的 CDP Profile，支持 --authuser <n>）
node ./server.mjs auth refresh
```

在 MCP 客户端配置（如 Antigravity / Claude Code 的 `mcp_config.json`）中注册 stdio 服务：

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

也可在目录内执行 `npm link`，之后直接使用 `gemini-run-mcp`（MCP 与 `auth` CLI）和 `gemini-run-wait`（伴生唤醒 CLI）。

可选：将 [skill/SKILL.md](skill/SKILL.md) 链接或复制到宿主的 skills 目录，指导宿主如何高效委派与收割。

## 工具接口

| 工具 | 作用 | 常用参数 |
| --- | --- | --- |
| `gemini_run` | 启动新任务或续接已有会话（默认非阻塞立即返回） | `prompt`（必填）、`cwd`、`files`、`gitDiff`（`"working"` / `"staged"` / git ref 字符串 / `{ mode: "ref", ref }`）、`model`（`carbon\|neon\|helium\|auto`、display name 或 16 位 `modeId`）、`reasoningEffort`（`low\|medium\|high\|auto`）、`sessionId`（`g_...` 或云端 `c_...`）、`label`、`waitMs`（默认 `0`）、`timeoutMs` |
| `gemini_wait` | 查状态、批量等待、接管 `owner-dead` 与收取结果 | `targets`（`[{ sessionId, runId }]`，与 `sessionIds`/`recent` 互斥）、`sessionIds`、`mode`（`"any"` \| `"all"`，默认 `"any"`）、`waitMs`（默认 `120000`，`0` 为瞬时轮询）、`includeOutput`（默认 `true`）、`recent`（`0..20`） |
| `gemini_cancel` | 中止指定会话当前轮次并确认退出释放槽位 | `sessionIds`（必填非空数组） |

典型并发流程：

1. 连续调用 `gemini_run` 启动 2–3 个任务，立即获取各自的 `(sessionId, runId)` 与 `slots: { active, limit }`。
2. 先执行主模型自己的独立工作；如需查看进展可调用 `gemini_wait({ waitMs: 0, includeOutput: false })` 读取 `phase`、`sinceUpdateSec`、`statusUpdates`、`thoughtHeaders` 与 240 字 `preview`。
3. 收取结果时调用 `gemini_wait({ targets: [...], mode: "any", waitMs: 120000 })`，按水填充预算返回 `output` 与完整 `outputPath`，以及 `actual`、`webUrl`、`blockingCard`（当 `status === "needs_input"` 时）。
4. 追问或切换模型时，传原 `sessionId`（`g_...` 或云端 `c_...`）和新 `prompt` 再次调用 `gemini_run`。

> 说明：`gemini_cancel` 会中止本地流/轮询并发送 `TYPE=terminate`；对 `chat` 模式可停止云端生成，但实测 `remy`（Agent 模式）云端任务可能仍在后台完成，可按返回的 `webUrl` 核对。

## 伴生唤醒 CLI（`gemini-run-wait`）

在支持后台 shell 命令退出自动唤醒的宿主中，每个逻辑批次只需挂起 **1 个** `gemini-run-wait`，实现 **0 轮询、0 中间上下文消耗**：

```bash
gemini-run-wait --data-dir /abs/path/to/data-dir --mode any --timeout-sec 1800 \
  g_aaaaaaaaaaaaaaaa:run_1111111111111111 \
  g_bbbbbbbbbbbbbbbb:run_2222222222222222
```

- **纯只读监听**：使用 `fs.watch(sessionsDir)`（20ms 防抖）+ 1 秒兜底，不创建目录、不触碰锁文件；终态集合包含 `needs_input`。
- **`owner-dead` 提前唤醒**：若任一目标处于 `running` 且 `ownerPid` 缺失或已退出，立即以 `exit 0` 输出 `reason: "owner-dead"`，唤醒宿主调 `gemini_wait` 接管 `hNvQHb`（或将未路由轮次标为 `stale`）。
- **退出码**：`0` 表示 `ready` / `owner-dead` / `timeout`；`2` 表示参数错误或数据目录不可读；`3` 表示目标不存在（`reason: "not-found"`）；`130` / `143` 表示 `SIGINT` / `SIGTERM`。

## 配置与环境变量

默认值见 [config.example.json](config.example.json)。未设置 `GEMINI_MCP_CONFIG` 时读取同目录 `config.json`，不存在则回退内置默认值。

| 环境变量 | 说明 |
| --- | --- |
| `GEMINI_MCP_CONFIG` | 自定义 JSON 配置文件路径。 |
| `GEMINI_MCP_DATA_DIR` | 运行时数据目录（含 `auth.json`、`cdp-profile/`、`slots/`、`sessions/`、`outputs/`），默认 `$XDG_STATE_HOME/gemini-run-mcp` 或 `~/.local/state/gemini-run-mcp`。 |
| `HTTPS_PROXY` / `HTTP_PROXY` / `NO_PROXY` | 代理设置；优先使用 `config.proxy`（仅支持 `http://` 与 `https://`，显式拒绝 `socks*://`）。 |

核心配置项：

| 配置项 | 默认值 | 说明 |
| --- | --- | --- |
| `dataDir` | `""` | 自定义运行时数据目录；留空时使用默认 XDG 目录。 |
| `proxy` | `""` | 统一代理 URL（同时作用于 `node:http2` CONNECT 隧道与 `fetch`）。 |
| `defaultModel` / `defaultReasoningEffort` | `"auto"` / `"high"` | 默认模型与推理强度（`low` / `medium` / `high` / `auto`）。 |
| `featureMode` | `"remy"` | 默认会话模式（`remy` 为 Agent 模式，`chat` 为普通对话模式）。 |
| `maxConcurrent` | `3` | 跨窗口共享的最大并发任务槽数。 |
| `defaultWaitMs` / `maxWaitMs` | `120000` / `150000` | `gemini_wait` 默认与最大阻塞等待时长（毫秒）。 |
| `timeoutMs` / `maxTimeoutMs` | `600000` / `1800000` | 兜底默认与硬上限总超时（毫秒）；按模型档位默认为 `helium: 120s`、`neon: 600s`、`carbon: 1200s`。 |
| `maxInlineBytes` | `49152` | 文本与 `gitDiff` URL 编码后内联阈值；超出则改走 Scotty 上传。 |
| `maxInlineOutputChars` / `maxBatchInlineChars` | `12000` / `24000` | 单条与整批水填充内联正文上限；超限时返回首尾片段与完整 `outputPath`。 |
| `autoRefresh` / `browser` | `true` / `""` | 遇鉴权失效时是否自动无头单飞续期，以及浏览器二进制提示（留空自动探测）。 |
| `cancelWaitMs` | `3000` | `gemini_cancel` 等待终态落盘与锁释放的上限（毫秒）。 |

## 项目结构与测试

```text
├── config.example.json  # 示例配置
├── package.json         # ESM 与 gemini-run-mcp / gemini-run-wait 入口定义
├── protocol.mjs         # 协议常量、最小 Protobuf、WebChannel 帧解析与快照提取
├── auth.mjs             # 单账号 auth.json、原生 WS CDP 登录/单飞续期与 Bootstrap
├── transport.mjs        # HTTP/2 连接池、统一代理、WebChannel 流、hNvQHb 与 Scotty
├── context.mjs          # 显式 files[] 与 gitDiff 读取、魔数嗅探与上传路由
├── run-reader.mjs       # 纯只读轮次状态读取与 ownerPid 存活探测
├── store.mjs            # 配置加载、flock 双锁、归档快照与水填充预算
├── server.mjs           # CLI 分发（mcp / auth）、3 工具路由与优雅停机接管
├── wait.mjs             # 零依赖只读伴生唤醒 CLI（gemini-run-wait）
├── skill/SKILL.md       # 可选宿主技能说明
└── test.mjs             # 离线单测与 Mock 集成测试
```

运行测试：

```bash
npm test
```

## 致谢

本项目对 Gemini Web（BG3）WebChannel、`batchexecute`（`hNvQHb` / `otAQ7b`）与 Scotty 上传协议的理解与细节校准深度受益于开源项目 [`xsser/agx`](https://github.com/xsser/agx) 的前期逆向与工程实践，特此致谢。

## License

[MIT](LICENSE)
