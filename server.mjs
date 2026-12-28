#!/usr/bin/env node
import { fstatSync, realpathSync, statSync } from 'node:fs';
import { Socket } from 'node:net';
import { isAbsolute } from 'node:path';
import { createInterface } from 'node:readline';
import { setTimeout as delay } from 'node:timers/promises';
import { readAuth, refreshAuthSingleflight, runAuthCli } from './auth.mjs';
import { prepareTurnContext } from './context.mjs';
import { buildWebUrl, formatErrorCode, MODE_CATEGORY, resolveModelAndEffort } from './protocol.mjs';
import { cloudSessionPattern, isOwnerDead, runIdPattern, sessionIdPattern, sinceUpdateSec, TERMINAL_STATUSES } from './run-reader.mjs';
import * as store from './store.mjs';
import { AuthExpiredError, configureProxy, H2Pool, pollHnvqhbUntilDone, scottyUpload, streamTurn } from './transport.mjs';

const { config: c } = store;
// Must run before any auth CLI command or outbound HTTP/2 / fetch call.
configureProxy(c.proxy);

const sidSchema = { type: 'string', pattern: sessionIdPattern.source };
const runSessionSchema = { type: 'string', pattern: `^(?:${sessionIdPattern.source.slice(1, -1)}|${cloudSessionPattern.source.slice(1, -1)})$` };
const idsSchema = { type: 'array', items: sidSchema, uniqueItems: true };
const integer = (min, max, val) => ({ type: 'integer', minimum: min, maximum: max, ...(val !== undefined ? { default: val } : {}) });
const choice = (values, val) => ({ type: 'string', enum: values, ...(val !== undefined ? { default: val } : {}) });
const tool = (name, description, properties, required = [], constraints = {}) => ({
  name, description, inputSchema: { type: 'object', properties, required, additionalProperties: false, ...constraints },
});

const tools = [
  tool('gemini_run', 'Start a Gemini Web turn asynchronously. Default waitMs=0 returns immediately with sessionId (g_...), runId (run_...), resolved settings and slots. Pass cwd, explicit files[], and/or gitDiff to inject local context without copying contents (binaries/oversized text upload via Scotty). Pass g_... to resume or cloud c_... to bind and continue. Hang one `gemini-run-wait --mode any <sessionId>:<runId> [...]` per batch and collect with gemini_wait({ targets, waitMs: 0 }).', {
    prompt: { type: 'string', minLength: 1, description: 'Task prompt sent to Gemini.' },
    cwd: { type: 'string', description: 'Absolute existing directory for resolving files[] and gitDiff.' },
    files: { type: 'array', items: { type: 'string', minLength: 1, maxLength: 1024 }, description: 'Explicit file paths within cwd.' },
    gitDiff: {
      description: 'Include git diff from cwd: "working", "staged", a git ref string, or { mode: "working"|"staged"|"ref", ref }.',
      oneOf: [
        { type: 'string', minLength: 1, maxLength: 200 },
        { type: 'object', properties: { mode: choice(['working', 'staged', 'ref']), ref: { type: 'string', minLength: 1, maxLength: 200 } }, required: ['mode'], additionalProperties: false },
      ],
    },
    model: { type: 'string', minLength: 1, maxLength: 80, default: c.defaultModel, description: 'Alias (carbon|neon|helium|auto), display name, or 16-hex modeId.' },
    reasoningEffort: choice(['low', 'medium', 'high', 'auto'], c.defaultReasoningEffort),
    sessionId: { ...runSessionSchema, description: 'Local g_... to resume, or cloud c_... to bind (returns canonical g_...).' },
    label: { type: 'string', maxLength: 80 },
    waitMs: integer(0, c.maxWaitMs, 0),
    timeoutMs: { ...integer(1, c.maxTimeoutMs), description: `Wall-clock limit in ms (default by model: helium 120000, neon 600000, carbon 1200000; max ${c.maxTimeoutMs}).` },
  }, ['prompt']),
  tool('gemini_wait', `Snapshot target turns and collect results alongside slots. Use targets for exact (sessionId, runId) pairs across resumes. Routed owner-dead turns are automatically taken over via hNvQHb in the background without acquiring a slotLock. Terminal output shares a ${c.maxBatchInlineChars}-char water-filled budget (up to ${c.maxInlineOutputChars} each); read outputPath for the full answer when truncated.`, {
    targets: { type: 'array', minItems: 1, uniqueItems: true, items: { type: 'object', properties: { sessionId: sidSchema, runId: { type: 'string', pattern: runIdPattern.source } }, required: ['sessionId', 'runId'], additionalProperties: false } },
    sessionIds: idsSchema,
    mode: choice(['any', 'all'], 'any'),
    waitMs: integer(0, c.maxWaitMs, c.defaultWaitMs),
    includeOutput: { type: 'boolean', default: true },
    recent: { ...integer(0, 20, 0), description: 'When sessionIds is omitted, also include up to N recently finished sessions.' },
  }, [], { not: { anyOf: [{ required: ['targets', 'sessionIds'] }, { required: ['targets', 'recent'] }] } }),
  tool('gemini_cancel', `Cancel active runs and wait up to ${c.cancelWaitMs} ms for finalization. Note: TYPE=terminate stops local streaming/polling and chat turns, but remy (agent) cloud tasks may still finish in the background; check the returned webUrl.`, {
    sessionIds: { ...idsSchema, minItems: 1 },
  }, ['sessionIds']),
];

const sessionIdsHint = 'sessionIds: ["g_..."]', targetsHint = 'targets: [{ sessionId, runId }]';
const waitHint = `${sessionIdsHint} or ${targetsHint}`;
const aliasHints = {
  gemini_run: { effort: 'reasoningEffort', file: 'files', diff: 'gitDiff', conversationId: 'sessionId' },
  gemini_wait: { jobId: waitHint, sessionId: waitHint, runId: targetsHint },
  gemini_cancel: { jobId: sessionIdsHint, sessionId: sessionIdsHint },
};

function validate(value, schema, key) {
  const fail = msg => { throw new Error(`${key}: ${msg}`); };
  if (schema.oneOf) {
    const errs = [];
    for (const branch of schema.oneOf) { try { validate(value, branch, key); return; } catch (e) { errs.push(e.message); } }
    fail(`matched none of the allowed forms (${errs.join(' | ')})`);
  }
  switch (schema.type) {
    case 'object': {
      if (!value || typeof value !== 'object' || Array.isArray(value)) fail('expected object');
      const missing = (schema.required || []).filter(p => !Object.hasOwn(value, p));
      const unknown = Object.keys(value).filter(p => !Object.hasOwn(schema.properties, p));
      if (missing.length || unknown.length) {
        const msgs = [];
        if (missing.length) msgs.push('missing required fields: ' + missing.join(', '));
        if (unknown.length) msgs.push('unknown fields: ' + unknown.join(', '));
        msgs.push('allowed fields: ' + Object.keys(schema.properties).join(', '));
        for (const p of unknown) if (Object.hasOwn(aliasHints[key] ?? {}, p)) msgs.push(`for ${p} use ${aliasHints[key][p]}`);
        fail(msgs.join('. '));
      }
      for (const { required } of schema.not?.anyOf ?? []) {
        if (required.every(p => Object.hasOwn(value, p))) fail(required.join(' and ') + ' are mutually exclusive');
      }
      for (const [p, v] of Object.entries(value)) validate(v, schema.properties[p], p);
      break;
    }
    case 'array':
      if (!Array.isArray(value)) fail('expected array');
      if (value.length < (schema.minItems || 0)) fail(`expected at least ${schema.minItems} item(s)`);
      for (const v of value) validate(v, schema.items, key);
      if (schema.uniqueItems && new Set(key === 'targets' ? value.map(t => `${t.sessionId}:${t.runId}`) : value).size !== value.length) fail('duplicate item');
      break;
    case 'integer':
      if (!Number.isSafeInteger(value) || value < schema.minimum || value > schema.maximum) fail(`expected integer in [${schema.minimum}, ${schema.maximum}]`);
      break;
    case 'string':
      if (typeof value !== 'string' || value.length < (schema.minLength || 0) || value.length > (schema.maxLength ?? Infinity)) fail('invalid string');
      if (schema.pattern && !new RegExp(schema.pattern).test(value)) fail('invalid ID format');
      if (schema.enum && !schema.enum.includes(value)) fail('expected one of ' + schema.enum.join(', '));
      break;
    case 'boolean':
      if (typeof value !== 'boolean') fail('expected boolean');
  }
}

const errorResult = (code, error, details) => ({ ok: false, code, error, ...details });
const pool = new H2Pool();
const workers = new Map();
const listeners = new Set();
let closing = false;
const wake = () => { for (const fn of listeners) fn(); };
function tick(ms, signal) {
  return new Promise(resolve => {
    const done = () => { clearTimeout(timer); listeners.delete(done); signal?.removeEventListener('abort', done); resolve(); };
    const timer = setTimeout(done, Math.min(ms, 250));
    listeners.add(done);
    signal?.addEventListener('abort', done, { once: true });
    if (signal?.aborted) done();
  });
}

function defaultTimeoutForModel({ modeCategoryNum: cat } = {}) {
  if (cat === MODE_CATEGORY.fast || cat === MODE_CATEGORY['flash-lite']) return Math.min(120_000, c.maxTimeoutMs);
  if (cat === MODE_CATEGORY.ultra) return Math.min(1_200_000, c.maxTimeoutMs);
  if (cat === MODE_CATEGORY.pro || cat === MODE_CATEGORY.thinking) return Math.min(600_000, c.maxTimeoutMs);
  return Math.min(c.timeoutMs, c.maxTimeoutMs);
}

function resolveCwd(requestedCwd, fallbackCwd) {
  const raw = requestedCwd ?? fallbackCwd ?? process.cwd();
  if (!raw || !isAbsolute(raw)) throw new Error('cwd must be an absolute path.');
  const real = realpathSync(raw);
  if (!statSync(real).isDirectory()) throw new Error('cwd must be an existing directory.');
  return real;
}

function validateGitDiff(gitDiff) {
  if (!gitDiff) return;
  const val = typeof gitDiff === 'string' ? gitDiff.trim() : (gitDiff.mode === 'ref' ? String(gitDiff.ref || '').trim() : 'ok');
  if (!val || val.startsWith('-')) throw new Error('Invalid gitDiff ref (must be non-empty and not start with "-").');
}

async function tryRefreshAuth(prevUpdatedAt = 0) {
  if (!c.autoRefresh) return null;
  const r = await refreshAuthSingleflight(store.dataDir, prevUpdatedAt, { browser: c.browser, autoRefresh: true })
    .catch(err => { console.error('Auth refresh failed:', err.message); return null; });
  return r?.refreshed && r.auth ? r.auth : null;
}

const isRouted = s => Boolean(s.conversationId && s.requestId);
const authExpiredMsg = 'Gemini auth expired. Run `gemini-run-mcp auth login` or `auth refresh`.';

function projectItem(s, includeOutput, budget) {
  if (s.status === 'not-found') return s;
  const out = {
    sessionId: s.sessionId, runId: s.runId, status: s.status, phase: s.phase,
    ...(s.conversationId ? { conversationId: s.conversationId } : {}),
    ...(s.label ? { label: s.label } : {}),
    ...(s.model ? { model: s.model } : {}),
    ...(s.modelDisplay ? { modelDisplay: s.modelDisplay } : {}),
    ...(s.reasoningEffort ? { reasoningEffort: s.reasoningEffort } : {}),
    resumable: Boolean(s.resumable),
    ...(['running', 'cancelling'].includes(s.status) ? { sinceUpdateSec: sinceUpdateSec(s.updatedAt) } : {}),
    ...(isOwnerDead(s) ? { ownerDead: true } : {}),
    durationMs: s.status === 'running' ? Math.max(0, Date.now() - s.startedAt) : s.durationMs,
    ...(s.statusUpdates?.length ? { statusUpdates: s.statusUpdates } : {}),
    ...(s.thoughtHeaders?.length ? { thoughtHeaders: s.thoughtHeaders } : {}),
    ...(s.webUrl ? { webUrl: s.webUrl } : {}),
    ...(s.actual ? { actual: s.actual } : {}),
    ...(s.blockingCard ? { blockingCard: s.blockingCard } : {}),
    ...(s.finishedAt ? { finishedAt: s.finishedAt, outputPath: s.outputPath, totalChars: s.totalChars } : {}),
    ...(s.preview && (s.status === 'running' || !includeOutput) ? { preview: s.preview } : {}),
    ...(s.error ? { error: s.error } : {}),
    ...(s.errorCode ? { errorCode: s.errorCode } : {}),
  };
  if (includeOutput && s.finishedAt) Object.assign(out, store.inline(s, budget ?? c.maxInlineOutputChars));
  return out;
}

function createThrottledSaver(state) {
  let lastSavedAt = 0, lastPhase = state.phase;
  return (patch, force = false) => {
    if (closing) return;
    Object.assign(state, patch);
    const now = Date.now();
    if (!force && now - lastSavedAt < 1000 && state.phase === lastPhase) return;
    lastSavedAt = now; lastPhase = state.phase;
    state.updatedAt = now; state.durationMs = now - state.startedAt;
    store.save(state);
    wake();
  };
}

function applyTurnFields(state, src, authuser) {
  if (src.conversationId) state.conversationId = src.conversationId;
  if (src.requestId) state.requestId = src.requestId;
  if (src.responseId) state.responseId = src.responseId;
  if (state.conversationId) state.webUrl = buildWebUrl(state.conversationId, authuser) || state.webUrl;
  if (src.actual) state.actual = src.actual;
  if (src.statusUpdates?.length) state.statusUpdates = src.statusUpdates;
  if (src.thoughtHeaders?.length) state.thoughtHeaders = src.thoughtHeaders;
  if (src.blockingCard) state.blockingCard = src.blockingCard;
}

async function runPollLoop(state, auth, modelSpec, timeoutMs, controller, saveProgress, getText, setText) {
  let curAuth = auth, retriedAuth = false;
  const deadlineMs = Math.max(state.startedAt + timeoutMs, Date.now() + 30_000);
  for (;;) {
    try {
      const poll = await pollHnvqhbUntilDone(curAuth, {
        conversationId: state.conversationId, requestId: state.requestId, responseId: state.responseId,
        deadlineMs, signal: controller.signal, requestedSpec: modelSpec,
        onProgress: p => saveProgress({
          ...(p.phase ? { phase: p.phase } : {}),
          ...(p.thoughtHeaders?.length ? { thoughtHeaders: p.thoughtHeaders } : {}),
          ...(p.outputChars ? { outputChars: p.outputChars } : {}),
          ...(p.textPreview ? { preview: p.textPreview } : {}),
        }),
      });
      if (poll.aborted || controller.signal.aborted) return { status: 'cancelled', error: 'Cancelled by user.', fullText: getText() };
      if (!poll.done) return { status: 'timeout', errorCode: 'timeout', error: `Timed out after ${timeoutMs}ms while polling hNvQHb.`, fullText: getText() };
      if (poll.text) setText(poll.text);
      applyTurnFields(state, poll, curAuth.authuser);
      if (poll.blockingCard) return { status: 'needs_input', error: '', fullText: getText() };
      if (!getText().trim()) {
        state.errorCode = 'empty_response';
        return { status: 'failed', error: 'Gemini completed without returning any text.', fullText: '' };
      }
      return { status: 'completed', error: '', fullText: getText() };
    } catch (err) {
      if (controller.signal.aborted) return { status: 'cancelled', error: 'Cancelled by user.', fullText: getText() };
      if (err instanceof AuthExpiredError) {
        if (!retriedAuth) {
          retriedAuth = true;
          const next = await tryRefreshAuth(curAuth.updatedAt);
          if (controller.signal.aborted) return { status: 'cancelled', error: 'Cancelled by user.', fullText: getText() };
          if (next) { curAuth = next; continue; }
        }
        state.errorCode = 'auth_expired';
        return { status: 'failed', error: authExpiredMsg, fullText: getText() };
      }
      state.errorCode = 'poll_error';
      return { status: 'failed', error: err.message, fullText: getText() };
    }
  }
}

function launchWorker({ state, auth, prompt, attachments = [], modelSpec, timeoutMs, unlock, releaseSlot, takeover = false }) {
  const controller = new AbortController();
  let latestText = '';
  const abortPollTimer = setInterval(() => {
    if (store.hasAbortRequest(state.sessionId, state.runId)) controller.abort('cancel');
  }, 500);
  abortPollTimer.unref?.();
  const saveProgress = createThrottledSaver(state);
  workers.set(state.runId, { state, controller, unlock, releaseSlot, abortPollTimer, getText: () => latestText });

  const fallbackPoll = async curAuth => {
    saveProgress({ phase: 'POLLING' }, true);
    return runPollLoop(state, curAuth, modelSpec, timeoutMs, controller, saveProgress, () => latestText, t => { latestText = t; });
  };

  void (async () => {
    let result;
    try {
      if (takeover) {
        result = await runPollLoop(state, auth, modelSpec, timeoutMs, controller, saveProgress, () => latestText, t => { latestText = t; });
      } else {
        let curAuth = auth, retriedAuth = false;
        const identifiers = state.conversationId
          ? { conversationId: state.conversationId, ...(state.parentRequestId && state.parentResponseId ? { parentRequestId: state.parentRequestId, parentResponseId: state.parentResponseId } : {}) }
          : {};
        for (;;) {
          try {
            const res = await streamTurn(pool, curAuth, {
              prompt, modelSpec, featureMode: state.featureMode || c.featureMode || 'remy',
              identifiers, attachments, timeoutMs, signal: controller.signal,
            }, {
              onRouted: ({ conversationId, requestId }) => saveProgress({
                conversationId, requestId, webUrl: buildWebUrl(conversationId, curAuth.authuser),
                resumable: true, phase: state.phase === 'starting' ? 'ROUTED' : state.phase,
              }, true),
              onProgress: p => saveProgress({
                ...(p.phase ? { phase: p.phase } : {}),
                ...(p.statusUpdates?.length ? { statusUpdates: p.statusUpdates } : {}),
                ...(p.thoughtHeaders?.length ? { thoughtHeaders: p.thoughtHeaders } : {}),
                outputChars: p.outputChars ?? state.outputChars,
                ...(p.textPreview ? { preview: p.textPreview } : {}),
              }),
            });
            if (res.text) latestText = res.text;
            applyTurnFields(state, res, curAuth.authuser);
            if (controller.signal.aborted) result = { status: 'cancelled', error: 'Cancelled by user.', fullText: latestText };
            else if (res.needsHnvqhb) result = await fallbackPoll(curAuth);
            else if (res.blockingCard) result = { status: 'needs_input', error: '', fullText: latestText };
            else if (res.errors?.length) {
              state.errorCode = formatErrorCode(res.errors[0]);
              result = { status: 'failed', error: res.errors[0].message || JSON.stringify(res.errors[0]).slice(0, 300), fullText: latestText };
            } else if (res.timedOut) {
              state.errorCode = 'timeout';
              result = { status: 'timeout', error: `Timed out after ${timeoutMs}ms.`, fullText: latestText };
            } else if (res.phase === 'FAILED') result = { status: 'failed', error: 'Gemini reported phase FAILED.', fullText: latestText };
            else if (res.phase === 'STOPPED') result = { status: 'cancelled', error: 'Gemini reported phase STOPPED.', fullText: latestText };
            else if (!latestText.trim()) {
              state.errorCode = res.sawTerminal ? 'empty_response' : 'incomplete_stream';
              result = {
                status: 'failed',
                error: res.sawTerminal ? 'Gemini completed without returning any text.' : 'WebChannel stream ended before completion without output.',
                fullText: '',
              };
            } else result = { status: 'completed', error: '', fullText: latestText };
            break;
          } catch (err) {
            if (controller.signal.aborted) { result = { status: 'cancelled', error: 'Cancelled by user.', fullText: latestText }; break; }
            if (err instanceof AuthExpiredError) {
              const next = await tryRefreshAuth(curAuth.updatedAt);
              if (controller.signal.aborted) { result = { status: 'cancelled', error: 'Cancelled by user.', fullText: latestText }; break; }
              if (next) {
                curAuth = next;
                if (!isRouted(state) && !retriedAuth) { retriedAuth = true; continue; }
                if (isRouted(state)) { result = await fallbackPoll(curAuth); break; }
              }
              state.errorCode = 'auth_expired';
              result = { status: 'failed', error: authExpiredMsg, fullText: latestText };
              break;
            }
            if (isRouted(state)) { result = await fallbackPoll(curAuth); break; }
            result = { status: 'failed', error: err.message, fullText: latestText };
            break;
          }
        }
      }
    } catch (err) {
      result = { status: 'failed', error: err.message, fullText: latestText };
    }
    if (!closing) {
      if (result.errorCode) state.errorCode = result.errorCode;
      for (let retryMs = 250; !closing; retryMs = Math.min(retryMs * 2, 5000)) {
        try { store.finish(state, result.status, result.error, result.fullText); break; }
        catch (err) { console.error('Retrying terminal commit', state.runId, err.message); await delay(retryMs); }
      }
    }
    clearInterval(abortPollTimer);
    try { releaseSlot?.(); } catch { /* ignore */ }
    try { unlock?.(); } catch { /* ignore */ }
    workers.delete(state.runId);
    wake();
  })();
}

function maybeTakeover(state) {
  if (closing || !isOwnerDead(state) || !isRouted(state)) return state;
  const unlock = store.acquireSessionLock(state.sessionId);
  if (!unlock) return state;
  let transferred = false;
  try {
    const fresh = store.session(state.sessionId);
    if (!fresh || fresh.runId !== state.runId || !isOwnerDead(fresh) || !isRouted(fresh)) return fresh || state;
    const auth = readAuth(store.dataDir);
    if (!auth?.cookie) {
      fresh.errorCode = 'auth_expired';
      return store.finish(fresh, 'failed', 'Cannot resume polling: auth.json missing. Run `gemini-run-mcp auth login`.', fresh.preview || '');
    }
    // Never acquire slotLock on hNvQHb takeover to prevent deadlock when all slots are busy.
    Object.assign(fresh, { ownerPid: process.pid, takeover: true, phase: 'POLLING', updatedAt: Date.now() });
    store.save(fresh);
    const modelSpec = { modeCategoryNum: fresh.modeCategoryNum ?? 0, thinkingNum: fresh.thinkingNum ?? 0, requestedModel: fresh.model || 'auto' };
    launchWorker({ state: fresh, auth, prompt: '', modelSpec, timeoutMs: fresh.timeoutMs || defaultTimeoutForModel(modelSpec), unlock, releaseSlot: null, takeover: true });
    transferred = true;
    return fresh;
  } finally { if (!transferred) unlock(); }
}

async function run(a, signal) {
  validateGitDiff(a.gitDiff);
  let auth = readAuth(store.dataDir);
  if (!auth?.cookie) return errorResult('auth_expired', 'Not authenticated. Run `gemini-run-mcp auth login` or `gemini-run-mcp auth import`.');
  if (auth.authStatus !== 'ok') auth = (await tryRefreshAuth(auth.updatedAt || 0)) || auth;
  if (auth.authStatus !== 'ok') return errorResult('auth_expired', authExpiredMsg);

  let sessionId = a.sessionId, seedConversationId = '';
  if (sessionId && cloudSessionPattern.test(sessionId)) {
    const existing = store.findSessionByConversationId(sessionId);
    if (existing) sessionId = existing.sessionId;
    else { seedConversationId = sessionId; sessionId = store.id('g'); }
  } else if (!sessionId) sessionId = store.id('g');

  let unlock, releaseSlot, transferred = false;
  try {
    let prev = null;
    if (a.sessionId && !seedConversationId) {
      if (!store.session(sessionId)) return errorResult('not-found', 'Unknown session.', { sessionId });
      unlock = store.acquireSessionLock(sessionId);
      while (!unlock) {
        const active = store.session(sessionId);
        if (active?.status === 'running') {
          const hint = isOwnerDead(active) && isRouted(active) ? ' Owner exited after routing; call gemini_wait to take over via hNvQHb.' : '';
          return errorResult('session-busy', 'Session is already running.' + hint, { sessionId, activeRunId: active.runId });
        }
        if (closing) throw new Error('Server shutting down');
        await delay(10);
        unlock = store.acquireSessionLock(sessionId);
      }
      prev = store.recover(store.session(sessionId));
      if (prev.status === 'running') return errorResult('session-busy', 'Session still has a routed running turn; call gemini_wait to recover it.', { sessionId, activeRunId: prev.runId });
      if (!prev.conversationId) return errorResult('not-resumable', 'No cloud conversationId was recorded.', { sessionId });
    }

    const cwd = resolveCwd(a.cwd, prev?.cwd);
    const modelSpec = resolveModelAndEffort(a.model ?? prev?.model ?? c.defaultModel ?? 'auto', a.reasoningEffort ?? prev?.reasoningEffort ?? c.defaultReasoningEffort ?? 'high', auth.models || []);
    const timeoutMs = Math.min(c.maxTimeoutMs, a.timeoutMs ?? defaultTimeoutForModel(modelSpec));
    if (closing) throw new Error('Server shutting down');

    releaseSlot = store.acquireSlotLock();
    if (!releaseSlot) {
      const running = store.runningSessions().map(({ sessionId: sid, runId, label, model }) => ({ sessionId: sid, runId, ...(label ? { label } : {}), ...(model ? { model } : {}) }));
      return errorResult('capacity-full', 'All worker slots are occupied.', { slots: { active: store.maxConcurrent, limit: store.maxConcurrent }, running });
    }
    unlock ??= store.acquireSessionLock(sessionId);
    if (!unlock) throw new Error('Fresh session ID collision. Please retry.');

    let ctx, retriedCtxAuth = false;
    for (;;) {
      try {
        ctx = await prepareTurnContext({ cwd, files: a.files, gitDiff: a.gitDiff, maxInlineBytes: c.maxInlineBytes, uploadFn: item => scottyUpload(auth, item), signal });
        break;
      } catch (err) {
        if (err instanceof AuthExpiredError && !retriedCtxAuth) {
          retriedCtxAuth = true;
          const next = await tryRefreshAuth(auth.updatedAt);
          if (next) { auth = next; continue; }
        }
        if (err instanceof AuthExpiredError) return errorResult('auth_expired', authExpiredMsg);
        throw err;
      }
    }

    if (closing) throw new Error('Server shutting down');
    const [parentRequestId, parentResponseId] = prev?.requestId && prev?.responseId
      ? [prev.requestId, prev.responseId]
      : [prev?.parentRequestId || '', prev?.parentResponseId || ''];
    const runId = store.id('run'), now = Date.now(), convId = prev?.conversationId || seedConversationId || '';
    const state = {
      sessionId, runId, conversationId: convId, requestId: '', responseId: '',
      parentRequestId, parentResponseId,
      webUrl: convId ? buildWebUrl(convId, auth.authuser) : '', label: a.label ?? prev?.label ?? '',
      cwd, model: modelSpec.requestedModel, modelDisplay: modelSpec.modelDisplay,
      modeCategoryNum: modelSpec.modeCategoryNum, thinkingNum: modelSpec.thinkingNum,
      reasoningEffort: modelSpec.effortKey, featureMode: c.featureMode || 'remy', timeoutMs,
      status: 'running', phase: 'starting', ownerPid: process.pid, takeover: false,
      statusUpdates: [], thoughtHeaders: [], outputChars: 0, totalChars: 0, preview: '',
      outputPath: store.outputFile(runId), actual: null, blockingCard: null, error: '', errorCode: '',
      contextStats: ctx.stats, resumable: Boolean(convId), turnCount: (prev?.turnCount || 0) + 1,
      startedAt: now, updatedAt: now, finishedAt: null, durationMs: 0,
    };
    if (prev) store.remember(prev);
    store.clearAbortRequest(sessionId, runId);
    store.save(state);
    launchWorker({ state, auth, prompt: ctx.inlineText ? `${ctx.inlineText}\n\n${a.prompt}` : a.prompt, attachments: ctx.attachments, modelSpec, timeoutMs, unlock, releaseSlot });
    transferred = true;

    if (a.waitMs) {
      const response = await collect([state], 'all', a.waitMs, true, 0, signal);
      if (!response.waitExpired) return { ok: true, slots: response.slots, ...response.items[0] };
    }
    return {
      ok: true, status: 'running', sessionId, runId,
      ...(convId ? { conversationId: convId, webUrl: state.webUrl } : {}),
      resolved: { model: modelSpec.modelDisplay, modeCategory: modelSpec.modeCategory, reasoningEffort: modelSpec.effortKey, featureMode: state.featureMode, timeoutMs, context: ctx.stats },
      slots: store.slotSummary(),
      next: 'Hang one background `gemini-run-wait --mode any <sessionId>:<runId> [...]` per batch and collect with gemini_wait({ targets, waitMs: 0 }), or call gemini_wait({ targets }).',
    };
  } finally { if (!transferred) { releaseSlot?.(); unlock?.(); } }
}

const missing = sessionId => ({ sessionId, status: 'not-found' });
function snapshot(explicit) {
  const states = (explicit ?? store.sessionIds()).map(id => store.session(id) || missing(id));
  return explicit ? states : states.filter(s => s.status === 'running');
}
function inspect(target) {
  if (!target.runId) {
    if (target.status === 'not-found') return target;
    const s = store.current(target.sessionId);
    return s ? maybeTakeover(s) : missing(target.sessionId);
  }
  const s = store.current(target.sessionId, target.runId);
  return s?.sessionId === target.sessionId && s.runId === target.runId ? maybeTakeover(s) : { ...target, status: 'not-found' };
}
async function collect(targets, mode, waitMs, includeOutput, recent, signal) {
  const deadline = performance.now() + waitMs;
  let states, ready;
  for (;;) {
    signal?.throwIfAborted();
    states = targets.map(inspect);
    const missingPair = states.some(s => s.runId && s.status === 'not-found');
    const done = s => TERMINAL_STATUSES.has(s.status) && !(s.runId && s.status === 'not-found');
    ready = missingPair || !states.length || (mode === 'all' ? states.every(done) : states.some(done));
    const remaining = deadline - performance.now();
    if (ready || remaining <= 0) break;
    await tick(remaining, signal);
  }
  if (recent > 0) {
    const seen = new Set(states.map(s => s.sessionId));
    for (const r of store.recentSessions(recent)) if (!seen.has(r.sessionId)) states.push(r);
  }
  const budgets = includeOutput ? store.allocateOutputBudgets(states, c.maxInlineOutputChars, c.maxBatchInlineChars) : new Map();
  return { ok: true, waitExpired: !ready, slots: store.slotSummary(), items: states.map(s => projectItem(s, includeOutput, budgets.get(s.runId))) };
}

async function cancel(a) {
  const targets = snapshot(a.sessionIds);
  for (const s of targets.filter(s => s.status === 'running')) {
    store.requestAbort(s.sessionId, s.runId);
    workers.get(s.runId)?.controller.abort('cancel');
  }
  const deadline = performance.now() + c.cancelWaitMs;
  const items = await Promise.all(targets.map(async target => {
    const { sessionId, runId, webUrl, featureMode } = target;
    const base = status => ({ sessionId, ...(runId ? { runId } : {}), status, ...(webUrl ? { webUrl } : {}),
      ...(featureMode === 'remy' && status !== 'not-found' && status !== 'already-terminal' ? { note: 'remy cloud tasks may still finish in the background; check webUrl.' } : {}) });
    if (!runId) return base('not-found');
    if (target.status !== 'running') return base('already-terminal');
    for (;;) {
      const s = store.current(sessionId, runId);
      if (s?.status === 'running' && isOwnerDead(s)) {
        const unlock = store.acquireSessionLock(sessionId);
        if (unlock) {
          try {
            const fresh = store.session(sessionId);
            if (fresh?.runId === runId && fresh.status === 'running') { store.finish(fresh, 'cancelled', 'Cancelled by user (owner was offline).', fresh.preview || ''); return base('cancelled'); }
          } finally { unlock(); }
        }
      }
      if (s && s.status !== 'running') {
        if (store.session(sessionId)?.runId !== runId) return base(s.status === 'cancelled' ? 'cancelled' : 'already-terminal');
        const unlock = store.acquireSessionLock(sessionId);
        if (unlock) { unlock(); return base(s.status === 'cancelled' ? 'cancelled' : 'already-terminal'); }
      }
      const left = deadline - performance.now();
      if (left <= 0) return { ...base('cancelling'), sinceUpdateSec: sinceUpdateSec(s?.updatedAt) };
      await tick(left);
    }
  }));
  return { ok: true, slots: store.slotSummary(), items };
}

function startMcpServer() {
  store.initializeStore();
  const versions = ['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05'];
  const requests = new Map();
  function stdio(fd, stream) {
    if (stream instanceof Socket || !fstatSync(fd).isSocket()) return stream;
    try {
      const { Pipe, constants } = process.binding('pipe_wrap');
      const handle = new Pipe(constants.SOCKET);
      return handle.open(fd) === 0 ? new Socket({ handle, readable: fd === 0, writable: fd === 1 }) : stream;
    } catch { return stream; }
  }
  const input = stdio(0, process.stdin), output = stdio(1, process.stdout);
  const lines = createInterface({ input, crlfDelay: Infinity });
  let writes = Promise.resolve();
  const send = frame => (writes = writes.then(() => new Promise(resolve => {
    if (output.destroyed) return resolve();
    output.write(JSON.stringify({ jsonrpc: '2.0', ...frame }) + '\n', resolve);
  })));

  async function dispatch(message, signal) {
    const { method, params = {} } = message;
    if (method === 'initialize') return {
      protocolVersion: versions.includes(params.protocolVersion) ? params.protocolVersion : '2024-11-05',
      capabilities: { tools: {} }, serverInfo: { name: 'gemini-run-mcp', version: '1.0.0' },
      instructions: 'Launch Gemini Web turns with gemini_run (default waitMs=0) and keep each (sessionId, runId) pair. Pass cwd/files/gitDiff for local context. In hosts with background shell wakeup, hang one `gemini-run-wait --mode any <sessionId>:<runId> [...]` per batch and collect with gemini_wait({ targets, waitMs: 0 }); on reason="owner-dead", call gemini_wait({ targets }) to take over hNvQHb polling.',
    };
    if (method === 'ping') return {};
    if (method === 'tools/list') return { tools };
    if (method !== 'tools/call') throw Object.assign(new Error('Method not found'), { code: -32601 });
    const spec = tools.find(t => t.name === params.name);
    if (!spec) throw Object.assign(new Error('Unknown tool'), { code: -32602 });
    let payload;
    try {
      const a = params.arguments === undefined ? {} : params.arguments;
      validate(a, spec.inputSchema, spec.name);
      if (spec.name === 'gemini_run') payload = await run(a, signal);
      if (spec.name === 'gemini_cancel') payload = await cancel(a);
      if (spec.name === 'gemini_wait') payload = await collect(a.targets ?? snapshot(a.sessionIds), a.mode ?? 'any', a.waitMs ?? c.defaultWaitMs, a.includeOutput ?? true, a.sessionIds ? 0 : (a.recent ?? 0), signal);
    } catch (err) {
      if (signal.aborted) throw Object.assign(new Error('Request cancelled'), { code: -32800 });
      payload = errorResult('tool-error', err.message);
    }
    return { isError: !payload.ok, content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }] };
  }

  lines.on('line', async line => {
    let message;
    try { message = JSON.parse(line); } catch { return send({ id: null, error: { code: -32700, message: 'Parse error' } }); }
    if (closing) return;
    if (message?.jsonrpc !== '2.0' || typeof message.method !== 'string') return send({ id: null, error: { code: -32600, message: 'Invalid request' } });
    const { id, method } = message;
    if (id === undefined) { if (method === 'notifications/cancelled') requests.get(message.params?.requestId)?.abort(); return; }
    const controller = new AbortController();
    requests.set(id, controller);
    try { await send({ id, result: await dispatch(message, controller.signal) }); }
    catch (err) { await send({ id, error: { code: err.code || -32603, message: err.message } }); }
    finally { requests.delete(id); }
  });

  function shutdown() {
    if (closing) return;
    closing = true;
    lines.close(); input.destroy();
    for (const req of requests.values()) req.abort();
    for (const w of workers.values()) {
      clearInterval(w.abortPollTimer);
      const s = w.state;
      if (isRouted(s)) {
        // Never send TYPE=terminate on shutdown; clear ownerPid so next gemini_wait resumes via hNvQHb.
        s.ownerPid = null; s.updatedAt = Date.now(); s.durationMs = s.updatedAt - s.startedAt;
        try { store.save(s); } catch { /* best effort */ }
      } else {
        try { store.finish({ ...s, errorCode: 'shutdown' }, 'failed', 'server shutdown before routed', w.getText?.() || ''); } catch { /* best effort */ }
      }
      w.controller.abort('shutdown');
      try { w.releaseSlot?.(); } catch { /* ignore */ }
      try { w.unlock?.(); } catch { /* ignore */ }
    }
    workers.clear();
    pool.closeAll({ force: true });
    wake();
  }
  lines.on('close', shutdown); output.on('error', shutdown);
  process.on('SIGINT', shutdown); process.on('SIGTERM', shutdown);
}

if (process.argv[2] === 'auth') {
  try { process.exitCode = await runAuthCli(process.argv.slice(3), { dataDir: store.dataDir, browser: c.browser }); }
  catch (err) { console.error(err.message); process.exitCode = 1; }
} else startMcpServer();
