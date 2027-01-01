import { randomBytes } from 'node:crypto';
import { closeSync, existsSync, mkdirSync, openSync, readFileSync, readSync,
  readdirSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { acquireFileLock, atomicWriteJson } from './auth.mjs';
import { defaultDataDir, isOwnerDead, isPidAlive, isRouted, readJsonIfExists as read, TERMINAL_STATUSES } from './run-reader.mjs';
export { assertReadableSessionsDir, isOwnerDead, isPidAlive, isRouted, readRunReadOnly, TERMINAL_STATUSES } from './run-reader.mjs';

const defaults = {
  dataDir: '',
  proxy: '',
  defaultModel: 'auto',
  defaultReasoningEffort: 'high',
  maxConcurrent: 3,
  defaultWaitMs: 120000,
  maxWaitMs: 150000,
  timeoutMs: 7200000,
  maxTimeoutMs: 7200000,
  maxInlineBytes: 49152,
  maxBundleBytes: 2621440,
  maxInlineOutputChars: 12000,
  maxBatchInlineChars: 24000,
  autoRefresh: true,
  autoApprovePermissions: true,
  browser: '',
  syncTargets: [],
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
export const outputFile = rid => join(dataDir, 'outputs', rid + '.md');
export const abortFile = (sid, rid) => join(dataDir, 'sessions', `${sid}.abort.${rid}`);
const slots = Array.from({ length: maxConcurrent }, (_, i) => join(dataDir, 'slots', `slot-${i}.lock`));

export function initializeStore() {
  for (const dir of ['slots', 'sessions', 'outputs']) {
    mkdirSync(join(dataDir, dir), { recursive: true, mode: 0o700 });
  }
  for (const path of slots) closeSync(openSync(path, 'a', 0o600));
}

export const acquireSessionLock = sid => acquireFileLock(join(dataDir, 'sessions', sid + '.lock'));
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
  try {
    writeFileSync(abortFile(sid, rid), JSON.stringify({ sessionId: sid, runId: rid, requestedAt: Date.now() }), { flag: 'wx', mode: 0o600 });
  } catch (err) {
    if (err.code !== 'EEXIST') throw err;
  }
}
export const hasAbortRequest = (sid, rid) => existsSync(abortFile(sid, rid));
export const clearAbortRequest = (sid, rid) => rmSync(abortFile(sid, rid), { force: true });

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
  const active = runningSessions().filter(s => !s.takeover && s.ownerPid && isPidAlive(s.ownerPid)).length;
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

function readHistory(rid) {
  return rid ? read(historyFile(rid)) : null;
}

export function hasPendingOrTerminal(state) {
  const hist = readHistory(state?.runId);
  if (!hist || hist.sessionId !== state.sessionId || hist.runId !== state.runId) return false;
  if (TERMINAL_STATUSES.has(hist.status)) return true;
  const path = hist.outputPath || state.outputPath || outputFile(state.runId);
  return Boolean(hist.pendingTerminal && existsSync(path));
}

function commitSession(terminal) {
  const currentState = session(terminal.sessionId);
  if (!currentState || currentState.runId === terminal.runId) save(terminal);
  clearAbortRequest(terminal.sessionId, terminal.runId);
  return terminal;
}

const CLEAN_ERROR_STATUSES = new Set(['completed', 'cancelled', 'needs_input', 'stale']);

function settleFromHistory(state) {
  const hist = readHistory(state?.runId);
  if (!hist || hist.sessionId !== state.sessionId || hist.runId !== state.runId) return null;
  if (TERMINAL_STATUSES.has(hist.status)) return commitSession(hist);
  const path = hist.outputPath || state.outputPath || outputFile(state.runId);
  if (hist.pendingTerminal && existsSync(path)) {
    const text = readFileSync(path, 'utf8');
    const { pendingTerminal, ...base } = hist;
    const terminal = {
      ...base,
      ...pendingTerminal,
      ...(CLEAN_ERROR_STATUSES.has(pendingTerminal.status) ? { errorCode: '' } : {}),
      preview: text.slice(0, 240),
      outputChars: text.length,
      totalChars: text.length,
      outputPath: path,
      phase: pendingTerminal.status,
      ownerPid: null,
      takeover: false,
      updatedAt: pendingTerminal.finishedAt || Date.now(),
      resumable: Boolean(base.conversationId),
    };
    remember(terminal);
    return commitSession(terminal);
  }
  return null;
}

// Caller holds the session lock through output publication and metadata commits.
export function finish(state, status, error = '', fullText = null) {
  const settled = settleFromHistory(state);
  if (settled) return settled;
  const path = state.outputPath || outputFile(state.runId);
  let text = fullText;
  if (text === null || text === undefined) {
    text = existsSync(path) ? readFileSync(path, 'utf8') : (state.preview || '');
  }
  const now = Date.now();
  const terminal = {
    ...state,
    status,
    error: error || '',
    ...(CLEAN_ERROR_STATUSES.has(status) ? { errorCode: '' } : {}),
    preview: text.slice(0, 240),
    outputChars: text.length,
    totalChars: text.length,
    outputPath: path,
    phase: status,
    ownerPid: null,
    takeover: false,
    finishedAt: now,
    updatedAt: now,
    durationMs: now - state.startedAt,
    resumable: Boolean(state.conversationId),
  };
  delete terminal.pendingTerminal;
  // Two-phase commit inside existing outputs/<rid>.json: intent -> .md -> terminal -> sessions/<sid>.json.
  remember({
    ...state,
    outputPath: path,
    pendingTerminal: {
      status,
      error: terminal.error,
      errorCode: terminal.errorCode || '',
      finishedAt: now,
      durationMs: terminal.durationMs,
      ...(typeof terminal.cloudStopped === 'boolean' ? { cloudStopped: terminal.cloudStopped } : {}),
    },
  });
  writeOutputSync(path, text);
  remember(terminal);
  return commitSession(terminal);
}

// Caller MUST hold session.lock (lock itself proves previous owner is gone).
export function recover(state, expectedRunId = state?.runId) {
  if (!state || state.status !== 'running') return state;
  if (expectedRunId && state.runId !== expectedRunId) return state;
  const settled = settleFromHistory(state);
  if (settled) return settled;
  if (isRouted(state)) return state;
  return finish(state, 'stale', 'Owner exited before turn was routed to Gemini.', state.preview || '');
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
