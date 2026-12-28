---
name: gemini-run-mcp
description: 通过 gemini_run / gemini_wait / gemini_cancel 异步并发委派 Gemini Web 任务（深度推理、多文件审查、多模态读图/PDF、独立 Ultra Carbon 配额），配合 gemini-run-wait 实现 0 Token 等待收割。
---

# gemini-run-mcp 使用指南

## 何时委派

- 需要深度推理（`model: "carbon"` + `reasoningEffort: "high"`）、独立第二意见或多文件代码审查时。
- 需要解析图片、PDF、音频、视频等多模态文件时（二进制自动走 Scotty 上传）。
- 需要并发运行多个独立子任务并节省当前宿主配额时。

## 零抄写上下文投喂

不要把本地文件内容粘贴进 `prompt`。直接传：

- `cwd`：绝对工作目录路径；
- `files`：显式路径数组（相对 `cwd` 或 `cwd` 内绝对路径）；
- `gitDiff`：`"working"`、`"staged"`、git ref 或 `{ mode: "ref", ref: "..." }`。

服务端会按编码后字节阈值自动内联小文本或走 Scotty 上传，主模型零上下文复制开销。

## 0 Token 异步并发收割

1. 连续调用 `gemini_run({ prompt, cwd, files, model, reasoningEffort })`（默认 `waitMs: 0`），记录每个返回的 `sessionId`（`g_...`）与 `runId`（`run_...`）。
2. 先完成宿主本地独立工作；需要等待时，为该批次挂 **1 个** 后台守望命令：
   ```bash
   gemini-run-wait --mode any <sessionId>:<runId> [...]
   ```
3. 收到唤醒通知后：
   - `reason: "ready"`：调 `gemini_wait({ targets: [...], waitMs: 0 })` 一次收齐 `ready` 项；仍有 `pending` 时仅对剩余项重挂。若正文被截断，读取返回的 `outputPath`。
   - `reason: "owner-dead"`：立即调 `gemini_wait({ targets: [...] })`；已过 `ROUTED` 的云端任务会自动在后台无锁接管 `hNvQHb` 续轮询，未过 `ROUTED` 的标 `stale`。
   - `reason: "timeout"`：调 `gemini_wait({ targets: [...] })` 核实活状态。

## 特殊终态处理

- `status: "needs_input"`：Gemini 云端弹出了交互式问卷或确认卡片，将 `blockingCard` 与 `webUrl` 展示给用户处理。
- `errorCode: "auth_expired"`：提示用户执行 `gemini-run-mcp auth login`（或 `auth refresh`）。
- 需要续聊时传原 `g_...`（或直接传云端 `c_...`）与新 `prompt` 再次调用 `gemini_run`。
