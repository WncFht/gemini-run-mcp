#!/usr/bin/env node
import { watch, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { parseArgs } from 'node:util';
import { assertReadableSessionsDir, defaultDataDir, isOwnerDead, readJsonIfExists,
  readRunReadOnly, runIdPattern, sessionIdPattern, sinceUpdateSec, TERMINAL_STATUSES } from './run-reader.mjs';

const help = `Usage: gemini-run-wait [options] <sessionId>:<runId> [...]
  --data-dir <path>     Override GEMINI_MCP_DATA_DIR, GEMINI_MCP_CONFIG dataDir, or the XDG state directory
  --mode any|all        Wait for any target (default) or all targets
  --timeout-sec <N>     Wait 1 to 7200 seconds (default 1800)
  --timeout-ms <N>      Specify the timeout in milliseconds instead
  -h, --help            Show this help
Exit 0 on ready, owner-dead, or timeout; 2 on invalid arguments or unreadable data; 3 on a missing target; 130/143 on SIGINT/SIGTERM.`;

function configuredDir() {
  const path = process.env.GEMINI_MCP_CONFIG?.trim();
  if (path) {
    try { return readJsonIfExists(path)?.dataDir; }
    catch (err) { if (!['EACCES', 'EPERM', 'ENOTDIR', 'EISDIR'].includes(err.code)) throw err; }
  }
}

function options() {
  const { values, positionals } = parseArgs({ allowPositionals: true, options: {
    help: { type: 'boolean', short: 'h' }, mode: { type: 'string', default: 'any' },
    'data-dir': { type: 'string' }, 'timeout-sec': { type: 'string' }, 'timeout-ms': { type: 'string' },
  } });
  if (values.help) return { help: true };
  if (!['any', 'all'].includes(values.mode)) throw new Error('--mode must be any or all');
  if (values['timeout-sec'] !== undefined && values['timeout-ms'] !== undefined) throw new Error('Specify only one timeout option');
  const milliseconds = values['timeout-ms'] !== undefined;
  const timeout = values['timeout-ms'] ?? values['timeout-sec'] ?? '1800';
  const timeoutMs = Number(timeout) * (milliseconds ? 1 : 1000);
  if (!/^\d+$/.test(timeout) || timeoutMs < 1 || timeoutMs > 7200000) throw new Error('Expected a positive integer timeout of at most 7200 seconds');
  if (!positionals.length) throw new Error('Expected at least one <sessionId>:<runId> pair');
  const targets = positionals.map(pair => {
    const [sessionId, runId, extra] = pair.split(':');
    if (!sessionIdPattern.test(sessionId) || !runIdPattern.test(runId) || extra !== undefined) {
      throw new Error('Expected g_<16 lowercase hex digits>:run_<16 lowercase hex digits>');
    }
    return { sessionId, runId };
  });
  if (values['data-dir'] === '') throw new Error('--data-dir requires a path');
  const dir = resolve(values['data-dir'] || process.env.GEMINI_MCP_DATA_DIR || configuredDir() || defaultDataDir);
  return { targets, mode: values.mode, timeoutMs, dir };
}

function snapshot(dir, targets) {
  const ready = [], ownerDead = [], pending = [], missing = [];
  for (const target of targets) {
    const state = readRunReadOnly(dir, target.sessionId, target.runId);
    if (!state) missing.push(target);
    else if (TERMINAL_STATUSES.has(state.status)) {
      ready.push({ ...target, status: state.status, durationMs: state.durationMs,
        ...(state.error ? { error: String(state.error).slice(0, 400) } : {}),
        ...(state.errorCode ? { errorCode: state.errorCode } : {}) });
    } else if (isOwnerDead(state)) {
      ownerDead.push({ ...target, status: state.status, phase: state.phase,
        routed: Boolean(state.conversationId && state.requestId), sinceUpdateSec: sinceUpdateSec(state.updatedAt) });
    } else {
      pending.push({ ...target, status: state.status, phase: state.phase, sinceUpdateSec: sinceUpdateSec(state.updatedAt) });
    }
  }
  return { ready, ownerDead, pending, missing };
}

async function wait({ targets, mode, timeoutMs, dir }) {
  const sessions = assertReadableSessionsDir(dir);
  const started = performance.now();
  const { promise, resolve: finish, reject } = Promise.withResolvers();
  let watcher, eventTimer, pollTimer, deadlineTimer;
  function check(expired = false) {
    try {
      const { ready, ownerDead, pending, missing } = snapshot(dir, targets);
      if (missing.length) return finish({ ok: false, reason: 'not-found', missing });
      const elapsedSec = Math.floor((performance.now() - started) / 1000);
      if (ownerDead.length) {
        return finish({ ok: true, reason: 'owner-dead', mode, waitExpired: false, elapsedSec, ready, ownerDead, pending,
          next: 'Call gemini_wait with targets to take over polling via hNvQHb or recover stale runs.' });
      }
      const met = mode === 'any' ? ready.length > 0 : !pending.length;
      if (met || expired || performance.now() - started >= timeoutMs) {
        finish({ ok: true, reason: met ? 'ready' : 'timeout', mode, waitExpired: !met, elapsedSec, ready, ownerDead, pending,
          ...(met ? {} : { next: 'Call gemini_wait with targets to verify live status or recover stale runs.' }) });
      }
    } catch (err) { reject(err); }
  }
  const schedule = () => { eventTimer ??= setTimeout(() => { eventTimer = undefined; check(); }, 20); };
  const interrupt = signal => finish({ ok: false, reason: 'interrupted', signal });
  try {
    process.once('SIGINT', interrupt);
    process.once('SIGTERM', interrupt);
    try {
      watcher = watch(sessions, schedule);
      watcher.on('error', () => { watcher.close(); schedule(); });
    } catch { /* Watch handles may be unavailable; 1s poll timer continues checking. */ }
    pollTimer = setInterval(check, 1000);
    deadlineTimer = setTimeout(() => check(true), timeoutMs);
    check();
    return await promise;
  } finally {
    watcher?.close();
    clearTimeout(eventTimer); clearInterval(pollTimer); clearTimeout(deadlineTimer);
    process.off('SIGINT', interrupt); process.off('SIGTERM', interrupt);
  }
}

try {
  const args = options();
  if (args.help) writeFileSync(1, help + '\n');
  else {
    const result = await wait(args);
    writeFileSync(1, JSON.stringify(result) + '\n');
    if (result.reason === 'not-found') process.exitCode = 3;
    if (result.reason === 'interrupted') process.exitCode = result.signal === 'SIGINT' ? 130 : 143;
  }
} catch (err) {
  writeFileSync(2, JSON.stringify({ ok: false, error: err.message.slice(0, 500) }) + '\n');
  process.exitCode = 2;
}
