---
name: gemini-run-mcp
description: 仅在用户明确要求使用 Gemini Web / gemini MCP（gemini_run、gemini_wait、gemini_cancel）时加载；不要用于普通本地任务。
---

# gemini-run-mcp 使用要点

- **选型**：常规主力用默认（或 `neon` + `high`）；Ultra 硬核二审用 `carbon` + `high`；快答/读图用 `helium` + `low`。收割后留意 `actual.downgraded`。
- **投喂**：本地代码、diff 或多模态文件直接传 `cwd` + `files` / `gitDiff`，不要把文件内容抄进 `prompt`。
- **Prompt 纪律**：需要完整长文或结构化报告时，明确要求**直接输出纯文本 Markdown（不要生成 Canvas/文档卡片）**。
- **0 Token 收割（上限 3 路并发）**：
  1. 派发 `gemini_run`（默认 `waitMs: 0`）；
  2. 支持后台命令唤醒时，每批挂 1 条 `gemini-run-wait --mode any <sessionId>:<runId> [...]`（不要循环调 `gemini_wait` 轮询），唤醒后调 1 次 `gemini_wait({ targets, waitMs: 0 })` 收割，截断时读 `outputPath`；不支持后台唤醒则直接调 `gemini_wait({ targets })`；
  3. 遇 `reason: "owner-dead"` 调 `gemini_wait({ targets })` 自动接管云端任务。
- **异常与取消**：`needs_input` 把 `blockingCard` 与 `webUrl` 交给用户；`auth_expired` 提示执行 `gemini-run-mcp auth login` / `auth refresh`；派错或需腾槽直接调 `gemini_cancel`（同步停云端）。
