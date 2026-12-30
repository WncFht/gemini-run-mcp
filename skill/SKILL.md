---
name: gemini-run-mcp
description: 仅在用户明确要求使用 Gemini Web / gemini MCP（gemini_run、gemini_wait、gemini_cancel）时加载；不要用于普通本地任务。
---

# gemini-run-mcp 使用要点

- **选型**：常规主力用默认（或 `neon` + `high`）；Ultra 硬核二审用 `carbon` + `high`；快答/读图用 `helium` + `low`。收割后留意 `actual.downgraded`。
- **投喂与打包（宁宽勿窄）**：`files` 不占主 Agent 上下文，直接传 `cwd` + `files`（支持单文件、目录、glob、`!exclude`）和 `gitDiff`，不要把代码抄进 `prompt`。做审查/架构审计时**目标文件放 `files` 最前、相关主线目录放后**，用 `!pattern` 排除测试/文档/实验产物（自动尊重 `.gitignore`，>48 KB 自动合并成 1 个带行号单包，上限 2.5 MB；超限时按报错 Top 5 目录加 `!exclude` 或拆成并行调用）。
- **复用会话（增量复审）**：同一任务的改后复审或追问**务必复用原 `sessionId`**（云端保留首轮快照），只需传 `gitDiff` 或直接复传同组 `files`（未改文件自动按哈希跳过，仅重传变更文件）；若 Gemini 指出包外缺失文件，直接带原 `sessionId` 补传那几个文件即可。
- **Prompt 纪律**：需要完整长文或结构化报告时，明确要求**直接输出纯文本 Markdown（不要生成 Canvas/文档卡片）**。
- **0 Token 收割（并发上限取 `slots.limit`）**：
  1. 派发 `gemini_run`（默认 `waitMs: 0`）；
  2. 支持后台命令唤醒时，每批挂 1 条 `gemini-run-wait --mode any <sessionId>:<runId> [...]`（不要循环调 `gemini_wait` 轮询），唤醒后调 1 次 `gemini_wait({ targets, waitMs: 0 })` 收割，截断时读 `outputPath`；不支持后台唤醒则直接调 `gemini_wait({ targets })`；
  3. 遇 `reason: "owner-dead"` 调 `gemini_wait({ targets })` 自动接管云端任务。
- **异常与取消**：`needs_input` 把 `blockingCard` 与 `webUrl` 交给用户；`auth_expired` 提示执行 `gemini-run-mcp auth login` / `auth refresh`；派错或需腾槽直接调 `gemini_cancel`（同步停云端）。
