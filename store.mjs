import { randomBytes } from 'node:crypto';
import { closeSync, existsSync, mkdirSync, openSync, readFileSync, readSync,
  readdirSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { acquireFileLock, atomicWriteJson } from './auth.mjs';
import { defaultDataDir, TERMINAL_STATUSES, isRouted, readJsonIfExists as read } from './run-reader.mjs';
export { assertReadableSessionsDir, isOwnerDead, isPidAlive, isRouted, readRunReadOnly, TERMINAL_STATUSES } from './run-reader.mjs';

const defaults = {
  dataDir: '',
  proxy: '',
  defaultModel: 'auto',
  defaultReasoningEffort: 'high',
  maxConcurrent: 3,
  defaultWaitMs: 120000,
  maxWaitMs: 150000,
  timeoutMs: 600000,
  maxTimeoutMs: 1800000,
  maxInlineBytes: 49152,
  maxInlineOutputChars: 12000,
  maxBatchInlineChars: 24000,
  autoRefresh: true,
  browser: '',
  cancelWaitMs: 3000,
};

function loadConfig() {
  const custom = process.env.GEMINI_MCP_CONFIG?.trim();
  const path = custom ? resolve(custom) : new URL('./config.json', import.meta.url);
  if (!custom && !existsSync(path)) return { ...defaults };
  return { ...defaults, ...JSON.parse(readFileSync(path, 'utf8')) };
}

export const config = loadConfig();
export const maxConcurrent = Math.max(1, config.maxConcurrent);
export const dataDir = resolve(process.env.GEMINI_MCP_DATA_DIR || config.dataDir || defaultDataDir);
export const id = prefix => prefix + '_' + randomBytes(8).toString('hex');

const sessionFile = sid => join(dataDir, 'sessions', sid + '.json');
const historyFile = rid => join(dataDir, 'outputs', rid + '.json');
const pendingTerminalFile = rid => join(dataDir, 'outputs', rid + '.pending');
export const outputFile = rid => join(dataDir, 'outputs', rid + '.md');
export const abortFile = (sid, rid) => join(dataDir, 'sessions', `${sid}.abort.${rid}`);
export const stopStateFile = (sid, rid) => join(dataDir, 'sessions', `${sid}.stop.${rid}.json`);
export const stopLockFile = (sid, rid) => join(dataDir, 'sessions', `${sid}.stop.${rid}.lock`);
const slots = Array.from({ length: maxConcurrent }, (_, i) => join(dataDir, 'slots', `slot-${i}.lock`));

export function initializeStore() {
  for (const dir of ['slots', 'sessions', 'outputs']) {
    mkdirSync(join(dataDir, dir), { recursive: true, mode: 0o700 });
  }
  for (const path of slots) closeSync(openSync(path, 'a', 0o600));
}

export const acquireSessionLock = sid => acquireFileLock(join(dataDir, 'sessions', sid + '.lock'));
// Held from before publishing a running owner through the last worker write.
export const acquireExecutionLock = sid => acquireFileLock(join(dataDir, 'sessions', sid + '.run.lock'));
export const acquireStopLock = (sid, rid) => acquireFileLock(stopLockFile(sid, rid));
export function acquireSlotLock() {
  for (const path of slots) {
    const release = acquireFileLock(path);
    if (release) return release;
  }
  return null;
}

export function writeOutputSync(path, text = '') {
  const tmp = `${path}.${id('tmp')}`;
  try {
    writeFileSync(tmp, String(text), { flag: 'wx', mode: 0o600 });
    renameSync(tmp, path);
  } finally {
    rmSync(tmp, { force: true });
  }
}

export const session = sid => read(sessionFile(sid));
export const save = state => atomicWriteJson(sessionFile(state.sessionId), state, 0o600);
export const remember = state => atomicWriteJson(historyFile(state.runId), state, 0o600);
export function requestAbort(sid, rid) {
  const path = abortFile(sid, rid);
  if (existsSync(path)) return readAbortRequest(sid, rid);
  const payload = { sessionId: sid, runId: rid, requestedAt: Date.now() };
  try {
    writeFileSync(path, JSON.stringify(payload, null, 2) + '\n', { flag: 'wx', mode: 0o600 });
    return payload;
  } catch (err) {
    if (err?.code === 'EEXIST') return readAbortRequest(sid, rid);
    throw err;
  }
}
export function readAbortRequest(sid, rid) {
  try {
    const data = read(abortFile(sid, rid));
    return data && typeof data === 'object' && !Array.isArray(data) ? data : null;
  } catch {
    return null;
  }
}
export const hasAbortRequest = (sid, rid) => existsSync(abortFile(sid, rid));
export function clearAbortRequest(sid, rid) {
  try { rmSync(abortFile(sid, rid), { force: true }); }
  catch { /* best effort */ }
}
export function readStopState(sid, rid) {
  try {
    const data = read(stopStateFile(sid, rid));
    return data && typeof data === 'object' && !Array.isArray(data) ? data : null;
  } catch {
    return null;
  }
}
export function writeStopState(sid, rid, data) {
  atomicWriteJson(stopStateFile(sid, rid), data, 0o600);
}
export function clearStopState(sid, rid) {
  try { rmSync(stopStateFile(sid, rid), { force: true }); }
  catch { /* best effort */ }
}
export const stopConfirmFallbackFile = rid => join(dataDir, 'outputs', `${rid}.stopped`);
export const hasStopConfirmFallback = rid => existsSync(stopConfirmFallbackFile(rid));
export function writeStopConfirmFallback(rid, verifiedTurn) {
  atomicWriteJson(stopConfirmFallbackFile(rid), { runId: rid, stopConfirmed: true, verifiedTurn, confirmedAt: Date.now() }, 0o600);
}
export function readStopConfirmation(sid, rid) {
  const state = readStopState(sid, rid);
  if (state?.stopConfirmed === true) return state;
  const fallback = hasStopConfirmFallback(rid) ? read(stopConfirmFallbackFile(rid)) : null;
  return fallback?.stopConfirmed === true ? fallback : null;
}
export function clearStopConfirmFallback(rid) {
  try { rmSync(stopConfirmFallbackFile(rid), { force: true }); }
  catch { /* best effort */ }
}

export function sessionIds() {
  const dir = join(dataDir, 'sessions');
  if (!existsSync(dir)) return [];
  return readdirSync(dir)
    .filter(name => /^g_[0-9a-f]{16}\.json$/.test(name))
    .map(name => name.slice(0, -5));
}

export function findSessionByConversationId(conversationId) {
  if (!conversationId) return null;
  const matches = sessionIds()
    .map(session)
    .filter(s => s?.conversationId === conversationId)
    .sort((a, b) => (b.updatedAt || 0) - (a.updatedAt || 0));
  return matches[0] || null;
}

export const runningSessions = () => sessionIds().map(session).filter(s => s?.status === 'running');

export function countActiveSlots() {
  const active = runningSessions().filter(s => {
    if (s.takeover || !s.ownerPid) return false;
    const release = acquireExecutionLock(s.sessionId);
    release?.();
    return !release;
  }).length;
  return Math.min(maxConcurrent, active);
}

export const slotSummary = () => ({ active: countActiveSlots(), limit: maxConcurrent });

export function recentSessions(limit) {
  if (!limit || limit <= 0) return [];
  return sessionIds()
    .map(session)
    .filter(s => s && s.status !== 'running')
    .sort((a, b) => (b.finishedAt || b.updatedAt || 0) - (a.finishedAt || a.updatedAt || 0))
    .slice(0, limit);
}

// The history rename can succeed even if the subsequent session save never runs.
export function terminalHistory({ sessionId, runId }) {
  let history;
  try { history = read(historyFile(runId)); }
  catch (err) {
    if (err.code === 'EISDIR') return null;
    throw err;
  }
  return history?.sessionId === sessionId && history.runId === runId && TERMINAL_STATUSES.has(history.status)
    ? history : null;
}

// The per-run Markdown rename is the publication point, even if history is still pending.
function publishedPending({ sessionId, runId }) {
  const pending = read(pendingTerminalFile(runId));
  return pending?.sessionId === sessionId && existsSync(pending.outputPath) ? pending : null;
}

export function hasPublishedOutput(state) {
  return Boolean(state.pendingTerminal?.outputWritten || terminalHistory(state) || publishedPending(state));
}

// Caller holds the execution lock through output publication and metadata commits.
export function finish(state, status, error = '', fullText = null) {
  const path = state.outputPath || outputFile(state.runId);
  const published = state.pendingTerminal?.outputWritten;
  let text = fullText;
  if (text == null || (published && !text)) {
    text = existsSync(path) ? readFileSync(path, 'utf8') : (state.preview || '');
  }
  const abortExists = !published && hasAbortRequest(state.sessionId, state.runId);
  const confirmation = readStopConfirmation(state.sessionId, state.runId);
  let effStatus = published ? state.pendingTerminal.status : status;
  let effError = (published ? state.pendingTerminal.error : error) || '';
  if (abortExists && effStatus !== 'cancelled' && effStatus !== 'completed' && effStatus !== 'needs_input') {
    effStatus = 'cancelled';
    effError = 'Cancelled by user.';
  }
  const now = Date.now();
  const terminal = {
    ...state,
    status: effStatus,
    error: effError,
    preview: text.slice(0, 240),
    outputChars: text.length,
    totalChars: text.length,
    outputPath: path,
    phase: effStatus,
    ownerPid: null,
    takeover: false,
    finishedAt: now,
    updatedAt: now,
    durationMs: now - state.startedAt,
    resumable: Boolean(state.conversationId),
  };
  delete terminal.commitFailed;
  delete terminal.pendingTerminal;
  if (effStatus === 'cancelled' || effStatus === 'completed' || effStatus === 'needs_input' || effStatus === 'stale') {
    delete terminal.errorCode;
  }
  if (confirmation || terminal.cloudStopped === true) {
    Object.assign(terminal, confirmation?.verifiedTurn);
    terminal.cloudStopped = true;
    terminal.pendingCloudStop = false;
  } else if (['cancelled', 'timeout', 'failed'].includes(effStatus) && (terminal.resumeToken || isRouted(terminal))) {
    terminal.cloudStopped = false;
    terminal.pendingCloudStop = true;
  }
  if (!published) {
    // Stage the full outcome beside the output so recovery also works if sessions/ is read-only.
    atomicWriteJson(pendingTerminalFile(state.runId), terminal);
    writeOutputSync(path, text);
  }
  try {
    remember(terminal);
    return commitSession(terminal);
  } catch (err) {
    // Freeze the actual outcome only after the Markdown rename succeeded.
    state.pendingTerminal = { status: effStatus, error: effError, outputWritten: true, totalChars: text.length };
    throw err;
  }
}

function commitSession(terminal) {
  const { sessionId, runId } = terminal;
  const currentState = session(sessionId);
  if (!currentState || currentState.runId === runId) save(terminal);
  try { rmSync(pendingTerminalFile(runId), { force: true }); } catch { /* best effort */ }
  clearAbortRequest(sessionId, runId);
  if (!terminal.pendingCloudStop) {
    clearStopState(sessionId, runId);
    clearStopConfirmFallback(runId);
  }
  return terminal;
}

// Caller owns execution. Restore published results before interpreting any abort marker.
export function recover(state, expectedRunId = state?.runId) {
  if (state?.status !== 'running' || state.runId !== expectedRunId) return state;
  const history = terminalHistory(state);
  if (history) return commitSession(history);
  const published = publishedPending(state);
  if (published) {
    remember(published);
    return commitSession(published);
  }
  const pending = state.pendingTerminal;
  if (pending?.outputWritten && TERMINAL_STATUSES.has(pending.status)) {
    const path = state.outputPath || outputFile(state.runId);
    if (existsSync(path) && (statSync(path).size || !pending.totalChars)) {
      return finish(state, pending.status, pending.error);
    }
    delete state.pendingTerminal;
  }
  if (hasAbortRequest(state.sessionId, state.runId)) {
    if (state.resumeToken) return state;
    return finish(state, 'cancelled', 'Cancelled by user (owner was offline).', state.preview || '');
  }
  if (isRouted(state)) return state;
  const cleaned = { ...state };
  delete cleaned.errorCode;
  delete cleaned.commitFailed;
  delete cleaned.pendingTerminal;
  return finish(cleaned, 'stale', 'Owner exited before turn was routed to Gemini.', state.preview || '');
}

export function current(sid, rid) {
  const state = session(sid);
  return rid && state?.runId !== rid ? read(historyFile(rid)) : state;
}

// Water-filling fair budget: short outputs take what they need; remaining chars split evenly across long ones.
export function allocateOutputBudgets(items, maxPerItem = config.maxInlineOutputChars, maxTotal = config.maxBatchInlineChars) {
  const budgets = new Map();
  const finished = items.filter(s => s?.finishedAt);
  const sorted = [...finished].sort((a, b) => (a.totalChars || 0) - (b.totalChars || 0));
  let remaining = maxTotal;
  for (let i = 0; i < sorted.length; i++) {
    const left = sorted.length - i;
    const share = Math.min(maxPerItem, Math.floor(remaining / left));
    const take = Math.min(sorted[i].totalChars || 0, share);
    budgets.set(sorted[i].runId, share);
    remaining -= take;
  }
  return budgets;
}

// Read only head/tail bytes even for multi-megabyte outputs.
export function inline(state, budget) {
  const { totalChars = 0, outputPath } = state;
  if (!outputPath || !existsSync(outputPath)) return { output: '', truncated: false };
  if (totalChars <= budget) return { output: readFileSync(outputPath, 'utf8'), truncated: false };
  if (budget <= 0) return { output: '', truncated: true };
  const marker = '\n…\n'.slice(0, budget);
  const tail = Math.floor((budget - marker.length) / 2);
  const head = budget - marker.length - tail;
  const size = statSync(outputPath).size;
  const fd = openSync(outputPath, 'r');
  function edge(chars, fromEnd) {
    if (!chars) return '';
    const bytes = Buffer.alloc(Math.min(size, chars * 4 + 4));
    const n = readSync(fd, bytes, 0, bytes.length, fromEnd ? size - bytes.length : 0);
    const text = bytes.toString('utf8', 0, n);
    return fromEnd ? text.slice(-chars).replace(/^[\uDC00-\uDFFF]/, '')
      : text.slice(0, chars).replace(/[\uD800-\uDBFF]$/, '');
  }
  try { return { output: edge(head, false) + marker + edge(tail, true), truncated: true }; }
  finally { closeSync(fd); }
}
