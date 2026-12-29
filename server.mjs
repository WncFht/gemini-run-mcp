#!/usr/bin/env node
import { fstatSync, realpathSync, statSync } from 'node:fs';
import { Socket } from 'node:net';
import { isAbsolute } from 'node:path';
import { createInterface } from 'node:readline';
import { setTimeout as delay } from 'node:timers/promises';
import { readAuth, refreshAuthSingleflight, runAuthCli } from './auth.mjs';
import { prepareTurnContext } from './context.mjs';
import { buildWebUrl, formatErrorCode, MODE_CATEGORY, resolveModelAndEffort } from './protocol.mjs';
import { cloudSessionPattern, isOwnerDead, isRouted, runIdPattern, sessionIdPattern, sinceUpdateSec, TERMINAL_STATUSES } from './run-reader.mjs';
import * as store from './store.mjs';
import { AuthExpiredError, configureProxy, executeTurn, pollTurn, scottyUpload, stopTurn } from './transport.mjs';

const { config: c } = store;
// Must run before any auth CLI command or outbound fetch call.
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
  tool('gemini_run', 'Start or resume an async Gemini Web turn (default waitMs=0). Pass cwd + files/gitDiff for local context; pass g_... or cloud c_... in sessionId to continue.', {
    prompt: { type: 'string', minLength: 1, description: 'Task prompt.' },
    cwd: { type: 'string', description: 'Absolute directory for files[] and gitDiff.' },
    files: { type: 'array', items: { type: 'string', minLength: 1, maxLength: 1024 }, description: 'File paths within cwd (code or media).' },
    gitDiff: {
      description: '"working", "staged", a git ref, or { mode: "working"|"staged"|"ref", ref }.',
      oneOf: [
        { type: 'string', minLength: 1, maxLength: 200 },
        { type: 'object', properties: { mode: choice(['working', 'staged', 'ref']), ref: { type: 'string', minLength: 1, maxLength: 200 } }, required: ['mode'], additionalProperties: false },
      ],
    },
    model: { type: 'string', minLength: 1, maxLength: 80, default: c.defaultModel, description: 'carbon|neon|helium|auto, display name, or 16-hex modeId.' },
    reasoningEffort: choice(['low', 'medium', 'high', 'auto'], c.defaultReasoningEffort),
    sessionId: { ...runSessionSchema, description: 'Local g_... or cloud c_... to continue.' },
    label: { type: 'string', maxLength: 80 },
    waitMs: integer(0, c.maxWaitMs, 0),
    timeoutMs: { ...integer(1, c.maxTimeoutMs), description: `Limit in ms (defaults: helium 120s, neon 600s, carbon 1200s; max ${c.maxTimeoutMs}).` },
  }, ['prompt']),
  tool('gemini_wait', `Snapshot or wait for runs. Prefer targets for exact (sessionId, runId) pairs. Inline output shares ${c.maxBatchInlineChars} chars (${c.maxInlineOutputChars} max each); read outputPath if truncated.`, {
    targets: { type: 'array', minItems: 1, uniqueItems: true, items: { type: 'object', properties: { sessionId: sidSchema, runId: { type: 'string', pattern: runIdPattern.source } }, required: ['sessionId', 'runId'], additionalProperties: false } },
    sessionIds: idsSchema,
    mode: choice(['any', 'all'], 'any'),
    waitMs: integer(0, c.maxWaitMs, c.defaultWaitMs),
    includeOutput: { type: 'boolean', default: true },
    recent: { ...integer(0, 20, 0), description: 'Include up to N recently finished sessions when sessionIds is omitted.' },
  }, [], { not: { anyOf: [{ required: ['targets', 'sessionIds'] }, { required: ['targets', 'recent'] }] } }),
  tool('gemini_cancel', `Stop active runs (local and cloud) and wait up to ${c.cancelWaitMs} ms.`, {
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
const workers = new Map();
const inflightStops = new Map();
const confirmedStops = new Set();
const listeners = new Set();
let closing = false;
const wake = () => { for (const fn of listeners) fn(); };
function tick(ms, signal) {
  return new Promise(resolve => {
    const done = () => { clearTimeout(timer); listeners.delete(done); signal?.removeEventListener('abort', done); resolve(); };
    const timer = setTimeout(done, Math.min(ms, 250));
    timer.unref?.();
    listeners.add(done);
    signal?.addEventListener('abort', done, { once: true });
    if (signal?.aborted) done();
  });
}
function raceTimeout(promise, ms, signal = null) {
  if (ms <= 0 || signal?.aborted) return Promise.resolve(undefined);
  let timer;
  let onAbort;
  const timeout = new Promise(resolve => {
    const done = () => {
      clearTimeout(timer);
      if (onAbort) signal?.removeEventListener('abort', onAbort);
      resolve(undefined);
    };
    onAbort = done;
    timer = setTimeout(done, ms);
    timer.unref?.();
    signal?.addEventListener('abort', done, { once: true });
  });
  return Promise.race([promise, timeout]).finally(() => {
    clearTimeout(timer);
    if (onAbort) signal?.removeEventListener('abort', onAbort);
  });
}
function sleepUnref(ms) {
  if (ms <= 0) return Promise.resolve();
  return new Promise(resolve => {
    const timer = setTimeout(resolve, ms);
    timer.unref?.();
  });
}
const hasDurableStopConfirmation = (sid, rid) =>
  confirmedStops.has(`${sid}:${rid}`) || Boolean(store.readStopConfirmation(sid, rid));
const getAbortRequestedAt = marker =>
  typeof marker?.requestedAt === 'number' && Number.isFinite(marker.requestedAt) && marker.requestedAt > 0
    ? Math.min(Date.now(), marker.requestedAt)
    : null;

const canReconcileStop = s => s?.status === 'cancelled' || s?.status === 'timeout'
  || (s?.status === 'failed' && s.pendingCloudStop === true);
const canVerifyStop = s => isRouted(s) || Boolean(s?.conversationId && s.clientTurnId);

function reconciledStop(state) {
  const turn = store.readStopConfirmation(state.sessionId, state.runId)?.verifiedTurn;
  return { ...state, ...turn, cloudStopped: true, pendingCloudStop: false, updatedAt: Date.now() };
}

// Caller MUST already hold the session lock for sid.
function reconcileTerminalCloudStopLocked(sid, rid) {
  let allWritten = true;
  let touchedTerminal = false;
  const fresh = store.session(sid);
  if (fresh?.runId === rid && canReconcileStop(fresh)) {
    touchedTerminal = true;
    if (fresh.cloudStopped !== true || fresh.pendingCloudStop) {
      const updated = reconciledStop(fresh);
      try { store.remember(updated); } catch { allWritten = false; }
      if (allWritten) {
        try { store.save(updated); } catch { allWritten = false; }
      }
    }
  } else if (!fresh || fresh.runId !== rid) {
    // Session has moved to a newer runId: update ONLY archived history, never touch sessions/<sid>.json.
    const hist = store.readRunReadOnly(store.dataDir, sid, rid);
    if (canReconcileStop(hist)) {
      touchedTerminal = true;
      if (hist.cloudStopped !== true || hist.pendingCloudStop) {
        try { store.remember(reconciledStop(hist)); }
        catch { allWritten = false; }
      }
    }
  }
  if (touchedTerminal && allWritten) {
    store.clearStopState(sid, rid);
    store.clearStopConfirmFallback(rid);
  }
  return touchedTerminal ? allWritten : false;
}

async function reconcileTerminalCloudStop(sid, rid) {
  // If the run is still actively running, its owner/recovery path will read stop confirmation before finish().
  const peek = store.session(sid);
  if (peek?.runId === rid && peek.status === 'running') return false;

  // Always acquire a fresh session lock before touching session/history metadata.
  for (let i = 0; i < 8 && !closing; i++) {
    let unlock;
    try { unlock = store.acquireSessionLock(sid); } catch { return false; }
    if (!unlock) {
      await sleepUnref(25);
      continue;
    }
    try {
      return reconcileTerminalCloudStopLocked(sid, rid);
    } finally {
      try { unlock(); } catch { /* ignore */ }
    }
  }
  // Session lock remained busy: best-effort update archived history if runId was superseded,
  // but keep stop confirmation intact until persisted cleanly under lock.
  const cur = store.session(sid);
  if (cur && cur.runId !== rid) {
    const hist = store.readRunReadOnly(store.dataDir, sid, rid);
    if (canReconcileStop(hist) && (hist.cloudStopped !== true || hist.pendingCloudStop)) {
      try { store.remember(reconciledStop(hist)); }
      catch { /* keep stop confirmation */ }
    }
  }
  return false;
}

async function ensureCloudStopped(sid, rid, resumeToken, auth, { deadlineMs, stopTimeoutMs, reconcileAfter = true } = {}) {
  try {
    const token = String(resumeToken || '').trim();
    if (!auth?.cookie) return undefined;
    const routed = store.current(sid, rid);
    if (!token && !(routed?.pendingCloudStop && canVerifyStop(routed))) return undefined;
    const effStopTimeoutMs = stopTimeoutMs ?? Math.max(5000, c.cancelWaitMs);
    const effDeadlineMs = deadlineMs ?? (Date.now() + effStopTimeoutMs);
    const key = `${sid}:${rid}`;

    const checkAlreadyTerminal = () => {
      const cur = store.session(sid);
      if (!cur) return { skip: false };
      if (cur.runId === rid && cur.status === 'running' && store.hasPublishedOutput(cur)) {
        return { skip: true, result: cur.cloudStopped };
      }
      if (cur.runId !== rid || cur.status !== 'running') {
        const hist = cur.runId === rid ? cur : store.readRunReadOnly(store.dataDir, sid, rid);
        if (hist?.cloudStopped === true) return { skip: true, result: true };
        if (canReconcileStop(hist) && hist.pendingCloudStop === true) return { skip: false };
        return { skip: true, result: undefined };
      }
      return { skip: false };
    };

    for (;;) {
      if (hasDurableStopConfirmation(sid, rid)) {
        confirmedStops.add(key);
        if (reconcileAfter) await reconcileTerminalCloudStop(sid, rid);
        return true;
      }

      if (inflightStops.has(key)) {
        const rem = effDeadlineMs - Date.now();
        const res = await raceTimeout(inflightStops.get(key), rem);
        if (res === true) return true;
        if (hasDurableStopConfirmation(sid, rid)) return true;
        if (res === undefined || Date.now() >= effDeadlineMs) return res;
      }

      const termCheck = checkAlreadyTerminal();
      if (termCheck.skip) return termCheck.result;

      let unlockStop;
      try {
        unlockStop = store.acquireStopLock(sid, rid);
      } catch (err) {
        console.error('Failed to acquire stop lock', rid, err?.message || err);
        return false;
      }
      if (!unlockStop) {
        const rem = effDeadlineMs - Date.now();
        if (rem <= 0) return undefined;
        await sleepUnref(Math.min(30, rem));
        continue;
      }

      try {
        if (hasDurableStopConfirmation(sid, rid)) {
          confirmedStops.add(key);
          if (reconcileAfter) await reconcileTerminalCloudStop(sid, rid);
          return true;
        }
        const freshTerm = checkAlreadyTerminal();
        if (freshTerm.skip) return freshTerm.result;
        const handoff = store.readStopState(sid, rid)?.handoff;
        const claim = { sessionId: sid, runId: rid, stopClaimPid: process.pid, stopConfirmed: false, claimedAt: Date.now() };
        try { store.writeStopState(sid, rid, claim); } catch { /* best effort */ }
        const request = async () => {
          const signal = AbortSignal.timeout(effStopTimeoutMs);
          if (token && (await stopTurn(auth, token, { timeoutMs: effStopTimeoutMs, signal })).stopped) {
            return { stopConfirmed: true };
          }
          if (!canVerifyStop(routed)) return null;
          // A false stop can mean the turn finished naturally. Probe once, carrying the
          // synthesis grace window across retries even when a different worker verifies.
          const result = await pollTurn(auth, {
            conversationId: routed.conversationId, rootRequestId: routed.rootRequestId,
            requestId: routed.requestId, responseId: routed.responseId, clientTurnId: routed.clientTurnId,
            timeoutMs: 0, handoff, signal,
          });
          if (result.handoff) store.writeStopState(sid, rid, { ...claim, handoff: result.handoff });
          if (!result.done || result.rpcError || result.blockingCard) return null;
          const { conversationId, requestId, responseId } = result;
          return { stopConfirmed: true, verifiedTurn: { conversationId, requestId, responseId } };
        };
        const p = request().catch(() => null);
        inflightStops.set(key, p.then(Boolean));
        try {
          const confirmation = await p;
          if (confirmation) {
            confirmedStops.add(key);
            try {
              store.writeStopState(sid, rid, { ...claim, ...confirmation, confirmedAt: Date.now() });
            } catch {
              try { store.writeStopConfirmFallback(rid, confirmation.verifiedTurn); } catch { /* best effort */ }
            }
            if (reconcileAfter) await reconcileTerminalCloudStop(sid, rid);
            return true;
          }
          return false;
        } finally {
          inflightStops.delete(key);
        }
      } finally {
        try { unlockStop(); } catch { /* ignore */ }
      }
    }
  } catch (err) {
    console.error('ensureCloudStopped failed', rid, err?.message || err);
    return false;
  }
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

async function tryRefreshAuth(prevUpdatedAt = 0, signal = null) {
  if (!c.autoRefresh || signal?.aborted) return null;
  const r = await refreshAuthSingleflight(store.dataDir, prevUpdatedAt, { browser: c.browser, autoRefresh: true, signal })
    .catch(err => { console.error('Auth refresh failed:', err.message); return null; });
  return r?.refreshed && r.auth ? r.auth : null;
}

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

function createThrottledSaver(state, isReleased = () => false) {
  let lastSavedAt = 0, lastPhase = state.phase;
  return (patch, force = false) => {
    if (closing || isReleased()) return;
    Object.assign(state, patch);
    const now = Date.now();
    if (!force && now - lastSavedAt < 1000 && state.phase === lastPhase) return;
    lastSavedAt = now; lastPhase = state.phase;
    state.updatedAt = now; state.durationMs = now - state.startedAt;
    try { store.save(state); }
    catch (err) { console.error('Failed to save turn progress', state.runId, err.message); }
    wake();
  };
}

function applyTurnFields(state, src, authuser) {
  if (src.conversationId) state.conversationId = src.conversationId;
  if (src.rootRequestId && (src.conversationId || state.conversationId) && !state.rootRequestId) {
    state.rootRequestId = src.rootRequestId;
  }
  if (src.requestId) state.requestId = src.requestId;
  if (src.responseId) state.responseId = src.responseId;
  if (src.resumeToken && !state.resumeToken) state.resumeToken = src.resumeToken;
  if (src.clientTurnId && !state.clientTurnId) state.clientTurnId = src.clientTurnId;
  if (state.conversationId) state.webUrl = buildWebUrl(state.conversationId, authuser) || state.webUrl;
  if (src.actual) state.actual = src.actual;
  if (src.thoughtHeaders?.length) state.thoughtHeaders = src.thoughtHeaders;
  if (src.blockingCard) state.blockingCard = src.blockingCard;
}

function launchWorker({ state, auth, prompt, attachments = [], modelSpec, timeoutMs, unlock, releaseSlot, takeover = false }) {
  const controller = new AbortController();
  const cancelController = new AbortController();
  let latestText = '';
  let curAuth = auth;
  let cancelRequested = false;
  let subscriptionDispatched = false;
  let workerReleased = false;
  let stopPromise = null;
  let cancelGraceTimer = null;

  const releaseLocksOnce = () => {
    if (workerReleased) return;
    workerReleased = true;
    try { releaseSlot?.(); } catch { /* ignore */ }
    try { unlock?.(); } catch { /* ignore */ }
  };

  const clearCancelGrace = () => {
    if (cancelGraceTimer) {
      clearTimeout(cancelGraceTimer);
      cancelGraceTimer = null;
    }
  };

  const hasDurableCancel = () => {
    try {
      return cancelRequested || store.hasAbortRequest(state.sessionId, state.runId);
    } catch {
      return cancelRequested;
    }
  };

  const dispatchWorkerStop = () => {
    if (!state.resumeToken || !curAuth?.cookie) return stopPromise;
    if (!stopPromise) {
      const stopTimeoutMs = Math.max(5000, c.cancelWaitMs);
      stopPromise = ensureCloudStopped(state.sessionId, state.runId, state.resumeToken, curAuth, {
        deadlineMs: Date.now() + stopTimeoutMs,
        stopTimeoutMs,
      })
        .then(stopped => {
          if (stopped === true) {
            state.cloudStopped = true;
            state.pendingCloudStop = false;
          }
          return stopped;
        })
        .catch(() => false);
    }
    return stopPromise;
  };

  const computeCancelGraceMs = () => {
    const marker = store.readAbortRequest(state.sessionId, state.runId);
    const originAt = getAbortRequestedAt(marker) ?? Date.now();
    const graceCap = Math.min(Math.floor(c.cancelWaitMs * 0.5), 2500);
    return Math.max(0, originAt + graceCap - Date.now());
  };

  const requestCancel = () => {
    cancelRequested = true;
    if (!cancelController.signal.aborted) cancelController.abort('cancel');
    if (controller.signal.aborted) return;
    // Abort immediately before subscription dispatch, during takeover, or once resumeToken is known.
    if (!subscriptionDispatched || takeover || state.resumeToken) {
      clearCancelGrace();
      controller.abort('cancel');
      return;
    }
    if (!cancelGraceTimer) {
      const graceMs = computeCancelGraceMs();
      if (graceMs <= 0) {
        controller.abort('cancel');
        return;
      }
      cancelGraceTimer = setTimeout(() => {
        cancelGraceTimer = null;
        if (!controller.signal.aborted) controller.abort('cancel');
      }, graceMs);
      cancelGraceTimer.unref?.();
    }
  };

  const abortPollTimer = setInterval(() => {
    try {
      if (store.hasAbortRequest(state.sessionId, state.runId)) requestCancel();
    } catch { /* ignore */ }
  }, 100);
  abortPollTimer.unref?.();
  const saveProgress = createThrottledSaver(state, () => workerReleased);
  workers.set(state.runId, {
    state,
    controller,
    cancelController,
    releaseLocksOnce,
    abortPollTimer,
    clearCancelGrace,
    requestCancel,
    isCancelRequested: () => cancelRequested,
    getStopPromise: () => stopPromise,
    getText: () => latestText,
  });

  const deadlineMs = takeover ? Math.max(state.startedAt + timeoutMs, Date.now() + 20_000) : state.startedAt + timeoutMs;

  void (async () => {
    try {
      let result;
      try {
        let retriedAuth = false;
        for (;;) {
          const isTakeover = takeover || isRouted(state);
          const identifiers = isTakeover
            ? {
                conversationId: state.conversationId,
                rootRequestId: state.rootRequestId || state.requestId,
                requestId: state.requestId,
                responseId: state.responseId,
                resumeToken: state.resumeToken || '',
                clientTurnId: state.clientTurnId || '',
              }
            : (state.conversationId
              ? { conversationId: state.conversationId, ...(state.parentRequestId && state.parentResponseId ? { parentRequestId: state.parentRequestId, parentResponseId: state.parentResponseId } : {}) }
              : {});
          try {
            const res = await executeTurn(curAuth, {
              prompt, modelSpec,
              identifiers, attachments, takeover: isTakeover,
              timeoutMs: Math.max(1000, deadlineMs - Date.now()),
              signal: controller.signal,
              cancelSignal: cancelController.signal,
              checkCancelled: hasDurableCancel,
            }, {
              onCancelDetected: () => {
                requestCancel();
              },
              onDispatch: () => {
                subscriptionDispatched = true;
              },
              onDispatchReset: () => {
                subscriptionDispatched = false;
                if (hasDurableCancel() && !controller.signal.aborted) {
                  cancelRequested = true;
                  if (!cancelController.signal.aborted) cancelController.abort('cancel');
                  clearCancelGrace();
                  controller.abort('cancel');
                }
              },
              onResumeToken: ({ resumeToken, conversationId, rootRequestId, requestId, clientTurnId }) => {
                saveProgress({
                  ...(conversationId ? { conversationId, webUrl: buildWebUrl(conversationId, curAuth.authuser), resumable: true } : {}),
                  ...(rootRequestId ? { rootRequestId: state.rootRequestId || rootRequestId } : {}),
                  ...(requestId ? { requestId } : {}),
                  ...(resumeToken ? { resumeToken } : {}),
                  ...(clientTurnId ? { clientTurnId } : {}),
                }, true);
                if (hasDurableCancel()) requestCancel();
              },
              onRouted: ({ conversationId, rootRequestId, requestId, responseId, resumeToken, clientTurnId }) => {
                saveProgress({
                  ...(conversationId ? { conversationId, webUrl: buildWebUrl(conversationId, curAuth.authuser), resumable: true } : {}),
                  ...(rootRequestId ? { rootRequestId: state.rootRequestId || rootRequestId } : {}),
                  ...(requestId ? { requestId } : {}),
                  ...(resumeToken ? { resumeToken } : {}),
                  ...(clientTurnId ? { clientTurnId } : {}),
                  ...(responseId ? { responseId } : {}),
                  phase: state.phase === 'starting' ? 'ROUTED' : state.phase,
                }, true);
                if (hasDurableCancel()) requestCancel();
              },
              onProgress: p => saveProgress({
                ...(p.phase ? { phase: p.phase } : {}),
                ...(p.requestId ? { requestId: p.requestId } : {}),
                ...(p.responseId ? { responseId: p.responseId } : {}),
                ...(p.thoughtHeaders?.length ? { thoughtHeaders: p.thoughtHeaders } : {}),
                outputChars: p.outputChars ?? state.outputChars,
                ...(p.textPreview ? { preview: p.textPreview } : {}),
              }),
            });
            if (res.text) latestText = res.text;
            applyTurnFields(state, res, curAuth.authuser);
            if (res.stopped || res.phase === 'STOPPED') {
              delete state.errorCode;
              state.cloudStopped = true;
              state.pendingCloudStop = false;
              result = { status: 'cancelled', error: 'Stopped on Gemini cloud.', fullText: latestText };
            } else if (controller.signal.aborted || cancelController.signal.aborted || res.aborted || hasDurableCancel()) {
              delete state.errorCode;
              result = { status: 'cancelled', error: 'Cancelled by user.', fullText: latestText };
            } else if (res.blockingCard) {
              delete state.errorCode;
              result = { status: 'needs_input', error: '', fullText: latestText };
            } else if (res.errors?.length) {
              state.errorCode = formatErrorCode(res.errors[0]);
              result = { status: 'failed', error: res.errors[0].message || JSON.stringify(res.errors[0]).slice(0, 300), fullText: latestText };
            } else if (res.rpcError) {
              state.errorCode = res.errorCode || 'rpc_error';
              result = { status: 'failed', error: `Gemini RPC error (${state.errorCode}).`, fullText: latestText };
            } else if (res.timedOut) {
              state.errorCode = 'timeout';
              result = { status: 'timeout', error: `Timed out after ${timeoutMs}ms.`, fullText: latestText };
            } else if (res.phase === 'FAILED') result = { status: 'failed', error: 'Gemini reported phase FAILED.', fullText: latestText };
            else if (!latestText.trim()) {
              state.errorCode = res.done || res.emptyResponse ? 'empty_response' : 'incomplete_turn';
              result = {
                status: 'failed',
                error: res.done || res.emptyResponse ? 'Gemini completed without returning any text.' : 'Turn ended before completion without output.',
                fullText: '',
              };
            } else {
              delete state.errorCode;
              result = { status: 'completed', error: '', fullText: latestText };
            }
            // A failed local result can still represent a confirmed terminal cloud turn.
            if (result.status === 'failed' && (res.phase === 'FAILED' || res.phase === 'COMPLETED' || res.emptyResponse)) {
              state.cloudStopped = true;
            }
            break;
          } catch (err) {
            if (controller.signal.aborted || cancelController.signal.aborted || hasDurableCancel()) {
              cancelRequested = true;
              result = { status: 'cancelled', error: 'Cancelled by user.', fullText: latestText };
              break;
            }
            if (err instanceof AuthExpiredError && !retriedAuth) {
              retriedAuth = true;
              const refreshSignal = AbortSignal.any([controller.signal, cancelController.signal]);
              const next = await tryRefreshAuth(curAuth.updatedAt, refreshSignal);
              if (closing || workerReleased) break;
              if (controller.signal.aborted || cancelController.signal.aborted || hasDurableCancel()) {
                cancelRequested = true;
                result = { status: 'cancelled', error: 'Cancelled by user.', fullText: latestText };
                break;
              }
              if (next) { curAuth = next; continue; }
            }
            if (err instanceof AuthExpiredError) {
              state.errorCode = 'auth_expired';
              result = { status: 'failed', error: authExpiredMsg, fullText: latestText };
              break;
            }
            result = { status: 'failed', error: err.message, fullText: latestText };
            break;
          }
        }
      } catch (err) {
        result = { status: 'failed', error: err.message, fullText: latestText };
      }
      if (!closing && !workerReleased && result) {
        let committed = false;
        let retryMs = 100;
        for (let attempt = 0; attempt < 5 && !closing && !workerReleased; attempt++) {
          // Defer stop dispatch until all frames in the subscription chunk have been parsed.
          const cancelling = hasDurableCancel();
          const needsStop = cancelling || result.status === 'timeout' || result.status === 'failed';
          if (!state.pendingTerminal?.outputWritten && !state.cloudStopped && needsStop) {
            if (cancelling) {
              cancelRequested = true;
              delete state.errorCode;
              result = { status: 'cancelled', error: 'Cancelled by user.', fullText: latestText };
            }
            const sp = dispatchWorkerStop();
            let stopped;
            if (sp) {
              const marker = store.readAbortRequest(state.sessionId, state.runId);
              const originAt = getAbortRequestedAt(marker) ?? Date.now();
              const stopWaitBudget = Math.max(300, Math.min(c.cancelWaitMs, originAt + Math.max(300, c.cancelWaitMs - 150) - Date.now()));
              stopped = await raceTimeout(sp, stopWaitBudget);
              if (closing || workerReleased) break;
            }
            if (state.resumeToken || isRouted(state)) {
              state.cloudStopped = stopped === true || hasDurableStopConfirmation(state.sessionId, state.runId);
              state.pendingCloudStop = !state.cloudStopped;
            }
          }
          if (closing || workerReleased) break;
          try {
            store.finish(state, result.status, result.error, result.fullText);
            committed = true;
            break;
          } catch (err) {
            console.error('Retrying terminal commit', state.runId, err.message);
            if (!closing && !workerReleased && state.pendingTerminal?.outputWritten) {
              state.commitFailed = true;
              if (result.status !== 'failed' && result.status !== 'timeout') delete state.errorCode;
              try {
                store.save({ ...state, updatedAt: Date.now() });
              } catch { /* best effort */ }
            }
            if (attempt < 4 && !closing && !workerReleased) {
              await sleepUnref(retryMs);
              retryMs = Math.min(retryMs * 2, 1600);
            }
          }
        }
        if (!committed && !closing && !workerReleased) {
          console.error('Exhausted terminal commit retries', state.runId);
          if (result.status !== 'failed' && result.status !== 'timeout') delete state.errorCode;
          try {
            store.save({
              ...state,
              ownerPid: null,
              takeover: false,
              commitFailed: true,
              pendingTerminal: state.pendingTerminal || {
                status: result.status,
                error: result.error || '',
                outputWritten: false,
                totalChars: String(result.fullText || '').length,
              },
              updatedAt: Date.now(),
            });
          } catch (err) {
            console.error('Failed to clear ownerPid after commit exhaustion', state.runId, err?.message || err);
          }
        }
      }
    } catch (err) {
      console.error('Worker failed unexpectedly', state.runId, err?.message || err);
    } finally {
      clearCancelGrace();
      clearInterval(abortPollTimer);
      releaseLocksOnce();
      workers.delete(state.runId);
      wake();
    }
  })();
}

async function maybeTakeover(state, exactRunId = false, maxWaitMs = c.cancelWaitMs, signal = null, pendingStop = null) {
  if (closing || signal?.aborted || state?.status !== 'running' || workers.has(state.runId)) return state;
  // A live MCP process can outlast its worker. Claim execution before re-reading the run.
  const unlock = store.acquireExecutionLock(state.sessionId);
  if (!unlock) return state;
  let transferred = false;
  try {
    const fresh = store.session(state.sessionId);
    if (exactRunId && fresh?.runId !== state.runId) {
      return store.readRunReadOnly(store.dataDir, state.sessionId, state.runId)
        || { sessionId: state.sessionId, runId: state.runId, status: 'not-found' };
    }
    if (!fresh || fresh.runId !== state.runId || fresh.status !== 'running') return fresh || state;
    const recovered = store.recover(fresh);
    if (recovered.status !== 'running') return recovered;
    if (store.hasAbortRequest(fresh.sessionId, fresh.runId)) {
      delete fresh.errorCode;
      if (fresh.resumeToken) {
        const auth = readAuth(store.dataDir);
        if (auth?.cookie) {
          const stopTimeoutMs = Math.max(5000, c.cancelWaitMs);
          const sp = pendingStop || ensureCloudStopped(fresh.sessionId, fresh.runId, fresh.resumeToken, auth, {
            deadlineMs: Date.now() + Math.max(c.cancelWaitMs, maxWaitMs),
            stopTimeoutMs,
          }).catch(() => false);
          if (maxWaitMs > 0) {
            const stopped = await raceTimeout(sp, Math.min(maxWaitMs, c.cancelWaitMs), signal);
            if (closing || signal?.aborted) return fresh;
            if (stopped === true || hasDurableStopConfirmation(fresh.sessionId, fresh.runId)) {
              fresh.cloudStopped = true;
              fresh.pendingCloudStop = false;
            } else {
              fresh.cloudStopped = false;
              fresh.pendingCloudStop = true;
            }
          } else {
            const confirmed = hasDurableStopConfirmation(fresh.sessionId, fresh.runId);
            fresh.cloudStopped = confirmed;
            fresh.pendingCloudStop = !confirmed;
          }
        } else {
          const confirmed = hasDurableStopConfirmation(fresh.sessionId, fresh.runId);
          fresh.cloudStopped = confirmed;
          fresh.pendingCloudStop = !confirmed;
        }
      }
      if (closing) return fresh;
      return store.finish(fresh, 'cancelled', 'Cancelled by user (owner was offline).', fresh.preview || '');
    }
    if (!isRouted(fresh)) return fresh;
    const auth = readAuth(store.dataDir);
    if (!auth?.cookie) {
      fresh.errorCode = 'auth_expired';
      return store.finish(fresh, 'failed', 'Cannot resume polling: auth.json missing. Run `gemini-run-mcp auth login`.', fresh.preview || '');
    }
    // Never acquire slotLock on hNvQHb takeover to prevent deadlock when all slots are busy.
    delete fresh.errorCode;
    delete fresh.commitFailed;
    delete fresh.pendingTerminal;
    Object.assign(fresh, { ownerPid: process.pid, takeover: true, phase: 'POLLING', updatedAt: Date.now() });
    store.save(fresh);
    const modelSpec = { modeCategoryNum: fresh.modeCategoryNum ?? 0, thinkingNum: fresh.thinkingNum ?? 0, requestedModel: fresh.model || 'auto' };
    launchWorker({ state: fresh, auth, prompt: '', modelSpec, timeoutMs: fresh.timeoutMs || defaultTimeoutForModel(modelSpec), unlock, releaseSlot: null, takeover: true });
    transferred = true;
    return fresh;
  } finally { if (!transferred) unlock(); }
}

async function run(a, signal) {
  signal?.throwIfAborted();
  validateGitDiff(a.gitDiff);
  let auth = readAuth(store.dataDir);
  if (!auth?.cookie) return errorResult('auth_expired', 'Not authenticated. Run `gemini-run-mcp auth login` or `gemini-run-mcp auth import`.');
  if (auth.authStatus !== 'ok') {
    auth = (await tryRefreshAuth(auth.updatedAt || 0, signal)) || auth;
    signal?.throwIfAborted();
  }
  if (auth.authStatus !== 'ok') return errorResult('auth_expired', authExpiredMsg);

  let cloudUnlock, unlock, releaseExecution, releaseSlot, transferred = false;
  try {
    let sessionId = a.sessionId, seedConversationId = '';
    if (sessionId && cloudSessionPattern.test(sessionId)) {
      const cloudId = sessionId;
      cloudUnlock = store.acquireSessionLock(cloudId);
      while (!cloudUnlock) {
        signal?.throwIfAborted();
        if (closing) throw new Error('Server shutting down');
        await delay(10);
        cloudUnlock = store.acquireSessionLock(cloudId);
      }
      const existing = store.findSessionByConversationId(cloudId);
      if (existing) {
        cloudUnlock();
        cloudUnlock = null;
        sessionId = existing.sessionId;
      } else {
        seedConversationId = cloudId;
        sessionId = store.id('g');
      }
    } else if (!sessionId) sessionId = store.id('g');

    let prev = null;
    if (a.sessionId && !seedConversationId) {
      if (!store.session(sessionId)) return errorResult('not-found', 'Unknown session.', { sessionId });
      unlock = store.acquireSessionLock(sessionId);
      while (!unlock) {
        signal?.throwIfAborted();
        const active = store.session(sessionId);
        if (active?.status === 'running') {
          const hint = isOwnerDead(active) && isRouted(active) ? ' Owner exited after routing; call gemini_wait to take over via hNvQHb.' : '';
          return errorResult('session-busy', 'Session is already running.' + hint, { sessionId, activeRunId: active.runId });
        }
        if (closing) throw new Error('Server shutting down');
        await delay(10);
        unlock = store.acquireSessionLock(sessionId);
      }
      releaseExecution = store.acquireExecutionLock(sessionId);
      if (!releaseExecution) return errorResult('session-busy', 'Session is already running.', { sessionId, activeRunId: store.session(sessionId)?.runId });
      prev = store.recover(store.session(sessionId));
      if (prev.status === 'running') return errorResult('session-busy', 'Session still has a routed running turn; call gemini_wait to recover it.', { sessionId, activeRunId: prev.runId });
      if (prev.pendingCloudStop === true && prev.cloudStopped !== true) {
        let confirmed = hasDurableStopConfirmation(sessionId, prev.runId);
        if (!confirmed && (prev.resumeToken || canVerifyStop(prev))) {
          const stopTimeoutMs = Math.max(5000, c.cancelWaitMs);
          const sp = ensureCloudStopped(sessionId, prev.runId, prev.resumeToken, auth, {
            deadlineMs: Date.now() + c.cancelWaitMs,
            stopTimeoutMs,
            reconcileAfter: false,
          }).catch(() => false);
          const stopped = await raceTimeout(sp, c.cancelWaitMs, signal);
          if (signal?.aborted) {
            sp.then(ok => { if (ok === true && !closing) void reconcileTerminalCloudStop(sessionId, prev.runId); });
            signal.throwIfAborted();
          }
          confirmed = stopped === true || hasDurableStopConfirmation(sessionId, prev.runId);
          if (!confirmed) {
            // Reconcile asynchronously under a fresh lock if the delayed stop completes after we release unlock.
            sp.then(ok => { if (ok === true && !closing) void reconcileTerminalCloudStop(sessionId, prev.runId); });
          }
        }
        if (!confirmed || !reconcileTerminalCloudStopLocked(sessionId, prev.runId)) {
          return errorResult('pending-cloud-stop', 'Previous run still has an unconfirmed cloud stop. Retry gemini_cancel first.', { sessionId, runId: prev.runId });
        }
        prev = store.session(sessionId) || { ...prev, cloudStopped: true, pendingCloudStop: false };
      }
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
          const next = await tryRefreshAuth(auth.updatedAt, signal);
          signal?.throwIfAborted();
          if (next) { auth = next; continue; }
        }
        if (err instanceof AuthExpiredError) return errorResult('auth_expired', authExpiredMsg);
        throw err;
      }
    }

    if (closing) throw new Error('Server shutting down');
    signal?.throwIfAborted();
    const [parentRequestId, parentResponseId] = prev?.requestId && prev?.responseId
      ? [prev.requestId, prev.responseId]
      : [prev?.parentRequestId || '', prev?.parentResponseId || ''];
    const runId = store.id('run'), now = Date.now(), convId = prev?.conversationId || seedConversationId || '';
    const state = {
      sessionId, runId, conversationId: convId, rootRequestId: '', requestId: '', responseId: '',
      parentRequestId, parentResponseId, resumeToken: '', clientTurnId: '',
      webUrl: convId ? buildWebUrl(convId, auth.authuser) : '', label: a.label ?? prev?.label ?? '',
      cwd, model: modelSpec.requestedModel, modelDisplay: modelSpec.modelDisplay,
      modeCategoryNum: modelSpec.modeCategoryNum, thinkingNum: modelSpec.thinkingNum,
      reasoningEffort: modelSpec.effortKey, timeoutMs,
      status: 'running', phase: 'starting', ownerPid: process.pid, takeover: false,
      thoughtHeaders: [], outputChars: 0, totalChars: 0, preview: '',
      outputPath: store.outputFile(runId), actual: null, blockingCard: null, error: '', errorCode: '',
      contextStats: ctx.stats, resumable: Boolean(convId), turnCount: (prev?.turnCount || 0) + 1,
      startedAt: now, updatedAt: now, finishedAt: null, durationMs: 0,
    };
    releaseExecution ??= store.acquireExecutionLock(sessionId);
    if (!releaseExecution) throw new Error('Fresh session ID collision. Please retry.');
    if (prev) store.remember(prev);
    store.clearAbortRequest(sessionId, runId);
    store.save(state);
    unlock();
    cloudUnlock?.();
    cloudUnlock = null;
    launchWorker({ state, auth, prompt: ctx.inlineText ? `${ctx.inlineText}\n\n${a.prompt}` : a.prompt, attachments: ctx.attachments, modelSpec, timeoutMs, unlock: releaseExecution, releaseSlot });
    transferred = true;

    if (a.waitMs) {
      const response = await collect([state], 'all', a.waitMs, true, 0, signal);
      if (!response.waitExpired) return { ok: true, slots: response.slots, ...response.items[0] };
    }
    return {
      ok: true, status: 'running', sessionId, runId,
      ...(convId ? { conversationId: convId, webUrl: state.webUrl } : {}),
      resolved: { model: modelSpec.modelDisplay, modeCategory: modelSpec.modeCategory, reasoningEffort: modelSpec.effortKey, timeoutMs, context: ctx.stats },
      slots: store.slotSummary(),
      next: `Wait with \`gemini-run-wait --mode any ${sessionId}:${runId}\` then gemini_wait({ targets, waitMs: 0 }), or call gemini_wait({ targets }).`,
    };
  } finally {
    cloudUnlock?.();
    if (!transferred) { releaseSlot?.(); releaseExecution?.(); unlock?.(); }
  }
}

const missing = sessionId => ({ sessionId, status: 'not-found' });
function snapshot(explicit) {
  const states = (explicit ?? store.sessionIds()).map(id => store.session(id) || missing(id));
  return explicit ? states : states.filter(s => s.status === 'running');
}
async function inspect(target, maxWaitMs = c.cancelWaitMs, signal = null) {
  if (!target.runId) {
    if (target.status === 'not-found') return target;
    const s = store.current(target.sessionId);
    return s ? await maybeTakeover(s, false, maxWaitMs, signal) : missing(target.sessionId);
  }
  const s = store.current(target.sessionId, target.runId);
  return s?.sessionId === target.sessionId && s.runId === target.runId ? await maybeTakeover(s, true, maxWaitMs, signal) : { ...target, status: 'not-found' };
}
function peekTargetReady(target) {
  if (!target.runId) {
    if (target.status === 'not-found') return true;
    const s = store.session(target.sessionId);
    return !s || TERMINAL_STATUSES.has(s.status);
  }
  const s = store.readRunReadOnly(store.dataDir, target.sessionId, target.runId);
  return !s || TERMINAL_STATUSES.has(s.status);
}
async function collect(targets, mode, waitMs, includeOutput, recent, signal) {
  const deadline = performance.now() + waitMs;
  let states, ready;
  for (;;) {
    signal?.throwIfAborted();
    const fastAnyReady = mode === 'any' && targets.some(peekTargetReady);
    const maxInspectWait = (waitMs <= 0 || fastAnyReady) ? 0 : Math.max(0, Math.floor(deadline - performance.now()));
    states = await Promise.all(targets.map(t => inspect(t, maxInspectWait, signal)));
    signal?.throwIfAborted();
    const hasMissing = states.some(s => s.status === 'not-found');
    const done = s => TERMINAL_STATUSES.has(s.status);
    ready = hasMissing || !states.length || (mode === 'all' ? states.every(done) : states.some(done));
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
  const auth = readAuth(store.dataDir);
  const stopPromises = new Map();
  const localWorkers = new Map();
  const deliveryErrors = new Map();
  const stopTimeoutMs = Math.max(5000, c.cancelWaitMs);
  const wallDeadline = Date.now() + c.cancelWaitMs;
  for (const s of targets.filter(s => s.status === 'running')) {
    const w = workers.get(s.runId);
    if (w) localWorkers.set(s.runId, w);
    if (store.hasPublishedOutput(s)) continue;
    let delivered, abortWriteErr;
    try {
      delivered = store.requestAbort(s.sessionId, s.runId);
    } catch (err) {
      abortWriteErr = err;
    }
    if (!delivered && !w && !store.hasAbortRequest(s.sessionId, s.runId)) {
      if (store.current(s.sessionId, s.runId)?.status !== 'running') continue;
      deliveryErrors.set(
        s.runId,
        `Failed to persist cancellation marker: ${abortWriteErr?.message || 'marker file is missing or unreadable'}`,
      );
      continue;
    }
    w?.requestCancel();
    if (s.resumeToken && auth?.cookie) {
      stopPromises.set(
        s.runId,
        ensureCloudStopped(s.sessionId, s.runId, s.resumeToken, auth, { deadlineMs: wallDeadline, stopTimeoutMs }).catch(() => false),
      );
    }
  }
  const deadline = performance.now() + c.cancelWaitMs;
  const items = await Promise.all(targets.map(async target => {
    const { sessionId, runId, webUrl } = target;
    if (runId && deliveryErrors.has(runId)) {
      return {
        sessionId,
        runId,
        status: 'cancel_failed',
        ...(webUrl ? { webUrl } : {}),
        error: deliveryErrors.get(runId),
      };
    }
    const resolveCloudStopped = async (finalState = null) => {
      const candidates = [];
      const sp = stopPromises.get(runId);
      const wp = localWorkers.get(runId)?.getStopPromise();
      if (sp) candidates.push(sp);
      if (wp && wp !== sp) candidates.push(wp);
      let sawFalse = false;
      for (const p of candidates) {
        const rem = Math.max(0, deadline - performance.now());
        const settled = await raceTimeout(p, rem);
        if (settled === true) return { cloudStopped: true };
        if (settled === false) sawFalse = true;
      }
      if (finalState?.cloudStopped === true) return { cloudStopped: true };
      const disk = store.readRunReadOnly(store.dataDir, sessionId, runId);
      if (disk?.cloudStopped === true) return { cloudStopped: true };
      if (hasDurableStopConfirmation(sessionId, runId)) return { cloudStopped: true };
      if (sawFalse || finalState?.cloudStopped === false || disk?.cloudStopped === false) return { cloudStopped: false };
      return {};
    };
    const base = async (status, finalState = null) => ({
      sessionId,
      ...(runId ? { runId } : {}),
      status,
      ...(webUrl ? { webUrl } : {}),
      ...(status !== 'not-found' && status !== 'already-terminal' ? await resolveCloudStopped(finalState) : {}),
    });
    if (!runId) return base('not-found');
    if (target.status !== 'running') {
      if (canReconcileStop(target) && target.pendingCloudStop === true && target.cloudStopped !== true && (target.resumeToken || canVerifyStop(target))) {
        if (auth?.cookie) {
          const sp = ensureCloudStopped(sessionId, runId, target.resumeToken, auth, {
            deadlineMs: wallDeadline,
            stopTimeoutMs,
          }).catch(() => false);
          stopPromises.set(runId, sp);
        }
        return base('cancelled', target);
      }
      return base('already-terminal');
    }
    for (;;) {
      const s = await maybeTakeover(store.current(sessionId, runId), true,
        Math.max(0, deadline - performance.now()), null, stopPromises.get(runId));
      if (s && s.status !== 'running') return base(s.status === 'cancelled' ? 'cancelled' : 'already-terminal', s);
      const left = deadline - performance.now();
      if (left <= 0) return { ...(await base('cancelling', s)), sinceUpdateSec: sinceUpdateSec(s?.updatedAt) };
      await tick(left);
    }
  }));
  const failedDelivery = items.find(it => it.status === 'cancel_failed');
  return {
    ok: !failedDelivery,
    ...(failedDelivery ? { code: 'cancel-delivery-failed', error: failedDelivery.error } : {}),
    slots: store.slotSummary(),
    items,
  };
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
      capabilities: { tools: {} }, serverInfo: { name: 'gemini-run-mcp', version: '1.1.0' },
      instructions: 'Async Gemini Web tasks: launch with gemini_run (default waitMs=0). Where background shell wakeup exists, run one `gemini-run-wait --mode any <sessionId>:<runId> [...]` per batch instead of loop-polling, then collect with gemini_wait({ targets, waitMs: 0 }). On owner-dead, call gemini_wait({ targets }) to resume cloud polling.',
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
      w.clearCancelGrace?.();
      clearInterval(w.abortPollTimer);
      const s = w.state;
      const keepForRecovery = isRouted(s)
        || Boolean(s.pendingTerminal?.outputWritten)
        || (Boolean(s.resumeToken) && (w.isCancelRequested?.() || store.hasAbortRequest(s.sessionId, s.runId)));
      if (keepForRecovery) {
        // Never stop cloud generation on shutdown; clear ownerPid so next gemini_wait/gemini_cancel resumes or reconciles cancel.
        s.ownerPid = null; s.updatedAt = Date.now(); s.durationMs = s.updatedAt - s.startedAt;
        try { store.save(s); } catch { /* best effort */ }
      } else {
        try { store.finish({ ...s, errorCode: 'shutdown' }, 'failed', 'server shutdown before routed', w.getText?.() || ''); } catch { /* best effort */ }
      }
      w.cancelController?.abort('shutdown');
      w.controller.abort('shutdown');
      w.releaseLocksOnce?.();
    }
    workers.clear();
    wake();
  }
  lines.on('close', shutdown); output.on('error', shutdown);
  process.on('SIGINT', shutdown); process.on('SIGTERM', shutdown);
}

if (process.argv[2] === 'auth') {
  try { process.exitCode = await runAuthCli(process.argv.slice(3), { dataDir: store.dataDir, browser: c.browser }); }
  catch (err) { console.error(err.message); process.exitCode = 1; }
} else startMcpServer();
