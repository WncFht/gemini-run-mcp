#!/usr/bin/env node
import { fstatSync, realpathSync, statSync } from 'node:fs';
import { Socket } from 'node:net';
import { isAbsolute } from 'node:path';
import { createInterface } from 'node:readline';
import { setTimeout as delay } from 'node:timers/promises';
import { authPaths, canonicalCookie, pushAuthToTargets, readAuth, refreshAuthSingleflight, runAuthCli } from './auth.mjs';
import { prepareTurnContext } from './context.mjs';
import {
  MODE_CATEGORY_INT_TO_ENUM,
  THINKING_LEVEL_INT_TO_ENUM,
  buildWebUrl,
  formatErrorCode,
  resolveModelAndEffort,
} from './protocol.mjs';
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
    files: { type: 'array', items: { type: 'string', minLength: 1, maxLength: 1024 }, description: 'Paths, dirs, globs, or !excludes within cwd (order preserved; put review targets first, background dirs after). Text >48KB packs into 1 bundle (max 2.5MB); unchanged files auto-skip when resuming sessionId.' },
    gitDiff: {
      description: '"working", "staged", a git ref, or { mode: "working"|"staged"|"ref", ref }.',
      oneOf: [
        { type: 'string', minLength: 1, maxLength: 200 },
        { type: 'object', properties: { mode: choice(['working', 'staged', 'ref']), ref: { type: 'string', minLength: 1, maxLength: 200 } }, required: ['mode'], additionalProperties: false },
      ],
    },
    model: { type: 'string', minLength: 1, maxLength: 80, default: c.defaultModel, description: 'carbon|neon|helium|auto, display name, or 16-hex modeId.' },
    reasoningEffort: choice(['low', 'medium', 'high', 'auto'], c.defaultReasoningEffort),
    sessionId: { ...runSessionSchema, description: 'Reuse g_... (or cloud c_...) for follow-ups/re-reviews so prior context stays in memory — pass only gitDiff or re-pass files[] (only modified files re-send).' },
    label: { type: 'string', maxLength: 80 },
    autoApprovePermissions: { type: 'boolean', default: c.autoApprovePermissions, description: 'Auto-approve Gemini Web permission confirmation cards (cardStyle=PERMISSION).' },
    waitMs: integer(0, c.maxWaitMs, 0),
    timeoutMs: { ...integer(1, c.maxTimeoutMs, c.timeoutMs), description: 'Optional wall-clock limit in ms (timeout attempts cloud stop).' },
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
const listeners = new Set();
let closing = false;
const shutdownController = new AbortController();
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

const inflightStops = new Map();
const lastLockProbe = new Map();

function stopCloudOnce(runId, resumeToken, timeoutMs = Math.max(5000, c.cancelWaitMs), signal = shutdownController.signal) {
  if (!resumeToken) return Promise.resolve(false);
  const key = `${runId}:${resumeToken}`;
  if (inflightStops.has(key)) return inflightStops.get(key);
  const p = stopTurn(authSource, resumeToken, { timeoutMs, signal })
    .then(r => Boolean(r.stopped))
    .catch(() => false)
    .finally(() => inflightStops.delete(key));
  inflightStops.set(key, p);
  return p;
}

async function reconcileCloudStop(prev, timeoutMs = Math.max(5000, c.cancelWaitMs), signal) {
  if (!prev || !isRouted(prev) || prev.cloudStopped !== false) return { stopped: true, state: prev };
  const commit = patch => {
    const updated = { ...prev, ...patch, cloudStopped: true, updatedAt: Date.now() };
    store.remember(updated);
    if (store.session(prev.sessionId)?.runId === prev.runId) store.save(updated);
    return { stopped: true, state: updated };
  };
  if (prev.resumeToken) {
    if (await stopCloudOnce(prev.runId, prev.resumeToken, timeoutMs, signal)) return commit({});
  }
  signal?.throwIfAborted();
  try {
    const probe = await pollTurn(authSource, {
      conversationId: prev.conversationId,
      rootRequestId: prev.rootRequestId || prev.requestId,
      requestId: prev.requestId,
      responseId: prev.responseId,
      clientTurnId: prev.clientTurnId || '',
      autoApprovePermissions: false,
      timeoutMs: 0,
      signal,
    });
    if (probe.done && !probe.rpcError && !probe.hasRunningSubcards) {
      return commit({
        ...(probe.requestId ? { requestId: probe.requestId } : {}),
        ...(probe.responseId ? { responseId: probe.responseId } : {}),
      });
    }
  } catch (err) {
    if (signal?.aborted || err instanceof AuthExpiredError) throw err;
  }
  return { stopped: false, state: prev };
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

async function tryRefreshAuth(prevUpdatedAt = 0, signal) {
  if (signal?.aborted) throw (signal.reason instanceof Error ? signal.reason : new Error('aborted'));
  const r = await refreshAuthSingleflight(store.dataDir, prevUpdatedAt, { browser: c.browser, autoRefresh: c.autoRefresh, signal })
    .catch(err => {
      if (signal?.aborted) throw err;
      console.error('Auth refresh failed:', err.message);
      return null;
    });
  if (r?.refreshed && !r.reused && r.auth && c.syncTargets?.length) {
    void pushAuthToTargets(store.dataDir, r.auth, c.syncTargets, { quiet: true }).catch(err => {
      console.error('Auth sync fan-out failed:', err.message);
    });
  }
  return r?.refreshed && r.auth ? r.auth : null;
}

const authFile = authPaths(store.dataDir).authFile;
const authFp = a => (a?.cookie ? `${String(a.authuser || '0').trim() || '0'}:${canonicalCookie(a.cookie)}` : '');

// Single process-level auth source with stat-cached hot-reload (no global blacklist poisoning).
const authSource = (() => {
  let cached = null;
  let sig = '';

  const statSig = () => {
    try {
      const st = statSync(authFile, { bigint: true });
      return `${st.ino}:${st.mtimeNs}:${st.ctimeNs}:${st.size}`;
    } catch (err) {
      if (err.code === 'ENOENT') return '';
      throw err;
    }
  };

  const get = (force = false) => {
    const nextSig = statSig();
    if (!nextSig) {
      cached = null;
      sig = '';
      return null;
    }
    if (force || nextSig !== sig) {
      const data = readAuth(store.dataDir);
      cached = data;
      sig = data ? nextSig : '';
    }
    return cached;
  };

  const recover = async (failedAuth, signal) => {
    if (signal?.aborted) throw (signal.reason instanceof Error ? signal.reason : new Error('aborted'));
    let disk = null;
    try { disk = get(true); } catch { disk = null; }
    if (
      disk?.authStatus === 'ok' &&
      disk.cookie &&
      (authFp(disk) !== authFp(failedAuth) || (disk.updatedAt || 0) > (failedAuth?.updatedAt || 0))
    ) {
      return disk;
    }
    const next = await tryRefreshAuth(Math.max(disk?.updatedAt || 0, failedAuth?.updatedAt || 0), signal);
    if (!next || next.authStatus !== 'ok') return null;
    cached = next;
    sig = '';
    return next;
  };

  return { get, recover };
})();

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
    ...(typeof s.cloudStopped === 'boolean' ? { cloudStopped: s.cloudStopped } : {}),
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
    try { store.save(state); } catch (err) { console.error('Failed to save progress', state.runId, err.message); }
    wake();
  };
}

function applyTurnFields(state, src, authuser) {
  if (src.conversationId) state.conversationId = src.conversationId;
  if (src.rootRequestId && !state.rootRequestId) state.rootRequestId = src.rootRequestId;
  if (src.requestId) state.requestId = src.requestId;
  if (src.responseId) state.responseId = src.responseId;
  if (src.resumeToken && !state.resumeToken) state.resumeToken = src.resumeToken;
  if (src.clientTurnId && !state.clientTurnId) state.clientTurnId = src.clientTurnId;
  if (state.conversationId && (authuser || !state.webUrl)) {
    state.webUrl = buildWebUrl(state.conversationId, authuser) || state.webUrl;
  }
  if (src.actual) state.actual = src.actual;
  if (src.thoughtHeaders?.length) state.thoughtHeaders = src.thoughtHeaders;
  if (src.blockingCard) state.blockingCard = src.blockingCard;
}

function launchWorker({ state, prompt, attachments = [], sentHashes = null, modelSpec, timeoutMs, unlock, releaseSlot, takeover = false }) {
  const controller = new AbortController();
  const cancelController = new AbortController();
  let latestText = '';
  let subscriptionDispatched = false;
  let approvalDispatched = false;
  let cancelGraceTimer = null;
  const triggerCancel = () => {
    if (cancelController.signal.aborted) return;
    cancelController.abort('cancel');
    if ((subscriptionDispatched && !takeover && !state.resumeToken && !isRouted(state)) || approvalDispatched) {
      const graceMs = Math.min(Math.floor(c.cancelWaitMs / 2), 1500);
      if (graceMs > 0) {
        cancelGraceTimer = setTimeout(() => controller.abort('cancel'), graceMs);
        cancelGraceTimer.unref?.();
        return;
      }
    }
    controller.abort('cancel');
  };
  const abortPollTimer = setInterval(() => {
    if (store.hasAbortRequest(state.sessionId, state.runId)) triggerCancel();
  }, 500);
  abortPollTimer.unref?.();
  const saveProgress = createThrottledSaver(state);
  workers.set(state.runId, { state, controller, cancel: triggerCancel, unlock, releaseSlot, abortPollTimer, getText: () => latestText });

  const deadlineMs = takeover ? Math.max(state.startedAt + timeoutMs, Date.now() + 20_000) : state.startedAt + timeoutMs;

  void (async () => {
    let result;
    try {
      const finishCancelled = async () => {
        if (!closing && (state.resumeToken || isRouted(state))) {
          state.cloudStopped = await stopCloudOnce(state.runId, state.resumeToken, undefined, shutdownController.signal);
        }
        return { status: 'cancelled', error: 'Cancelled by user.', fullText: latestText };
      };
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
        const res = await executeTurn(authSource, {
          prompt, modelSpec,
          identifiers, attachments, takeover: isTakeover,
          autoApprovePermissions: state.autoApprovePermissions ?? c.autoApprovePermissions,
          timeoutMs: Math.max(1000, deadlineMs - Date.now()),
          signal: controller.signal,
          cancelSignal: cancelController.signal,
        }, {
          onDispatch: () => { subscriptionDispatched = true; },
          onDispatchReset: () => {
            subscriptionDispatched = false;
            if (cancelController.signal.aborted) {
              clearTimeout(cancelGraceTimer);
              controller.abort('cancel');
            }
          },
          onResumeToken: resumeToken => {
            saveProgress({ resumeToken }, true);
            if (cancelController.signal.aborted) {
              clearTimeout(cancelGraceTimer);
              controller.abort('cancel');
            }
          },
          onRouted: ({ conversationId, rootRequestId, requestId, responseId, resumeToken, clientTurnId }) => {
            saveProgress({
              conversationId,
              rootRequestId: state.rootRequestId || rootRequestId || requestId,
              requestId,
              ...(responseId ? { responseId } : {}),
              ...(resumeToken ? { resumeToken } : {}),
              ...(clientTurnId ? { clientTurnId } : {}),
              ...(sentHashes && Object.keys(sentHashes).length ? { syncedFiles: { ...(state.syncedFiles || {}), ...sentHashes } } : {}),
              webUrl: buildWebUrl(conversationId, authSource.get()?.authuser),
              resumable: true,
              phase: state.phase === 'starting' ? 'ROUTED' : state.phase,
            }, true);
            if (cancelController.signal.aborted && (resumeToken || state.resumeToken)) {
              clearTimeout(cancelGraceTimer);
              controller.abort('cancel');
            }
          },
          onApprovalDispatch: () => { approvalDispatched = true; },
          onApprovalDispatchReset: () => {
            approvalDispatched = false;
            if (cancelController.signal.aborted) {
              clearTimeout(cancelGraceTimer);
              controller.abort('cancel');
            }
          },
          onReanchor: ({ conversationId, rootRequestId, requestId, responseId, resumeToken, clientTurnId }) => {
            if (resumeToken) approvalDispatched = false;
            saveProgress({
              conversationId,
              rootRequestId,
              requestId,
              responseId: responseId || '',
              resumeToken: resumeToken || '',
              clientTurnId: clientTurnId || '',
              thoughtHeaders: [],
              outputChars: 0,
              preview: '',
              blockingCard: null,
              webUrl: buildWebUrl(conversationId, authSource.get()?.authuser),
              resumable: true,
            }, true);
            if (cancelController.signal.aborted && resumeToken) {
              clearTimeout(cancelGraceTimer);
              controller.abort('cancel');
            }
          },
          onProgress: p => saveProgress({
            ...(p.phase ? { phase: p.phase } : {}),
            ...(p.requestId ? { requestId: p.requestId } : {}),
            ...(p.responseId ? { responseId: p.responseId } : {}),
            ...(p.thoughtHeaders?.length ? { thoughtHeaders: p.thoughtHeaders } : {}),
            ...(p.outputChars !== undefined ? { outputChars: p.outputChars, preview: p.textPreview || '' } : {}),
          }),
        });
        clearTimeout(cancelGraceTimer);
        if (res.text) latestText = res.text;
        applyTurnFields(state, res, authSource.get()?.authuser);
        if (sentHashes && Object.keys(sentHashes).length && isRouted(state) && res.phase !== 'FAILED' && !res.errors?.length) {
          state.syncedFiles = { ...(state.syncedFiles || {}), ...sentHashes };
        }
        const naturallyCompleted = res.done && !res.aborted && !res.stopped && !res.errors?.length && !res.rpcError && !res.timedOut && res.phase !== 'FAILED';
        if (naturallyCompleted && res.blockingCard) {
          result = { status: 'needs_input', error: '', fullText: latestText };
        } else if (naturallyCompleted && latestText.trim()) {
          result = { status: 'completed', error: '', fullText: latestText };
        } else if (controller.signal.aborted || cancelController.signal.aborted || res.aborted) {
          result = await finishCancelled();
        } else if (res.stopped || res.phase === 'STOPPED') {
          state.cloudStopped = true;
          result = { status: 'cancelled', error: 'Stopped on Gemini cloud.', fullText: latestText };
        } else if (res.blockingCard) {
          result = { status: 'needs_input', error: '', fullText: latestText };
        } else if (res.errors?.length) {
          state.errorCode = formatErrorCode(res.errors[0]);
          result = { status: 'failed', error: res.errors[0].message || JSON.stringify(res.errors[0]).slice(0, 300), fullText: latestText };
        } else if (res.rpcError) {
          state.errorCode = res.errorCode || 'rpc_error';
          if (isRouted(state)) state.cloudStopped = false;
          result = { status: 'failed', error: `Gemini RPC error (${state.errorCode}).`, fullText: latestText };
        } else if (res.timedOut) {
          state.errorCode = 'timeout';
          if (state.resumeToken || isRouted(state)) {
            const cloudStopped = await stopCloudOnce(state.runId, state.resumeToken, undefined, shutdownController.signal);
            state.cloudStopped = cloudStopped;
            const warn = cloudStopped ? '' : ' Cloud stop unconfirmed; wait or start a new session before retrying.';
            result = { status: 'timeout', error: `Timed out after ${timeoutMs}ms.${warn}`, fullText: latestText };
          } else {
            result = { status: 'timeout', error: `Timed out after ${timeoutMs}ms.`, fullText: latestText };
          }
        } else if (res.phase === 'FAILED') {
          result = { status: 'failed', error: 'Gemini reported phase FAILED.', fullText: latestText };
        } else if (!latestText.trim()) {
          state.errorCode = res.done || res.emptyResponse ? 'empty_response' : 'incomplete_turn';
          if (!res.done && !res.emptyResponse && isRouted(state)) state.cloudStopped = false;
          result = {
            status: 'failed',
            error: res.done || res.emptyResponse ? 'Gemini completed without returning any text.' : 'Turn ended before completion without output.',
            fullText: '',
          };
        } else {
          result = { status: 'completed', error: '', fullText: latestText };
        }
      } catch (err) {
        clearTimeout(cancelGraceTimer);
        if (controller.signal.aborted || cancelController.signal.aborted) {
          result = await finishCancelled();
        } else if (err instanceof AuthExpiredError) {
          state.errorCode = 'auth_expired';
          if (isRouted(state)) state.cloudStopped = false;
          result = { status: 'failed', error: authExpiredMsg, fullText: latestText };
        } else {
          if (isRouted(state)) state.cloudStopped = false;
          result = { status: 'failed', error: err.message, fullText: latestText };
        }
      }
    } catch (err) {
      result = { status: 'failed', error: err.message, fullText: latestText };
    }
    clearTimeout(cancelGraceTimer);
    if (!closing) {
      for (let retryMs = 250; !closing; retryMs = Math.min(retryMs * 2, 5000)) {
        try { store.finish(state, result.status, result.error, result.fullText); break; }
        catch (err) { console.error('Retrying terminal commit', state.runId, err.message); await delay(retryMs); }
      }
    }
    clearInterval(abortPollTimer);
    try { releaseSlot?.(); } catch { /* ignore */ }
    try { unlock?.(); } catch { /* ignore */ }
    workers.delete(state.runId);
    lastLockProbe.delete(state.runId);
    wake();
  })();
}

async function maybeTakeover(state) {
  if (closing || !state || state.status !== 'running' || workers.has(state.runId)) return state;
  if (!isOwnerDead(state)) {
    const now = Date.now();
    if (now - (lastLockProbe.get(state.runId) || 0) < 1000) return state;
    lastLockProbe.set(state.runId, now);
  }
  const unlock = store.acquireSessionLock(state.sessionId);
  if (!unlock) return state;
  let transferred = false;
  try {
    let fresh = store.session(state.sessionId);
    if (!fresh || fresh.runId !== state.runId || fresh.status !== 'running') {
      lastLockProbe.delete(state.runId);
      return fresh || state;
    }
    fresh = store.recover(fresh, state.runId);
    if (fresh.status !== 'running') {
      lastLockProbe.delete(state.runId);
      return fresh;
    }
    let auth = null;
    try { auth = authSource.get(true); } catch { auth = null; }
    if (store.hasAbortRequest(fresh.sessionId, fresh.runId)) {
      if (fresh.resumeToken || isRouted(fresh)) {
        fresh.cloudStopped = await stopCloudOnce(fresh.runId, fresh.resumeToken);
      }
      if (closing) return fresh;
      lastLockProbe.delete(state.runId);
      return store.finish(fresh, 'cancelled', 'Cancelled by user (owner was offline).', fresh.preview || '');
    }
    if (!auth?.cookie) {
      fresh.errorCode = 'auth_expired';
      if (isRouted(fresh)) fresh.cloudStopped = false;
      lastLockProbe.delete(state.runId);
      return store.finish(fresh, 'failed', 'Cannot resume polling: auth.json missing. Run `gemini-run-mcp auth login`.', fresh.preview || '');
    }
    // Never acquire slotLock on hNvQHb takeover to prevent deadlock when all slots are busy.
    Object.assign(fresh, { ownerPid: process.pid, takeover: true, phase: 'POLLING', updatedAt: Date.now() });
    store.save(fresh);
    let modelSpec;
    try {
      modelSpec = resolveModelAndEffort(fresh.model || 'auto', fresh.reasoningEffort || 'high', auth.models || []);
      if (!modelSpec.modeId && fresh.modeId) modelSpec.modeId = fresh.modeId;
    } catch {
      const modeCategoryNum = fresh.modeCategoryNum ?? 0;
      const thinkingNum = fresh.thinkingNum ?? 0;
      modelSpec = {
        requestedModel: fresh.model || 'auto',
        modeId: fresh.modeId || '',
        modeCategoryNum,
        modeCategory: MODE_CATEGORY_INT_TO_ENUM[modeCategoryNum] || 'MODE_CATEGORY_UNSPECIFIED',
        thinkingNum,
        thinkingLevel: THINKING_LEVEL_INT_TO_ENUM[thinkingNum] || 'THINKING_LEVEL_UNSPECIFIED',
      };
    }
    launchWorker({ state: fresh, prompt: '', modelSpec, timeoutMs: fresh.timeoutMs || c.timeoutMs, unlock, releaseSlot: null, takeover: true });
    transferred = true;
    return fresh;
  } finally { if (!transferred) unlock(); }
}

async function run(a, signal) {
  validateGitDiff(a.gitDiff);
  let auth = authSource.get(true);
  if (!auth?.cookie) return errorResult('auth_expired', 'Not authenticated. Run `gemini-run-mcp auth login` or `gemini-run-mcp auth import`.');
  if (auth.authStatus !== 'ok') auth = (await authSource.recover(auth, signal)) || auth;
  signal?.throwIfAborted();
  if (auth.authStatus !== 'ok') return errorResult('auth_expired', authExpiredMsg);

  let sessionId = a.sessionId, seedConversationId = '', cloudUnlock = null;
  let unlock, releaseSlot, transferred = false;
  try {
    if (sessionId && cloudSessionPattern.test(sessionId)) {
      const cloudId = sessionId;
      cloudUnlock = store.acquireSessionLock(`cloud-${cloudId}`);
      while (!cloudUnlock) {
        signal?.throwIfAborted();
        if (closing) throw new Error('Server shutting down');
        await delay(100);
        cloudUnlock = store.acquireSessionLock(`cloud-${cloudId}`);
      }
      const existing = store.findSessionByConversationId(cloudId);
      if (existing) {
        sessionId = existing.sessionId;
        cloudUnlock();
        cloudUnlock = null;
      } else {
        seedConversationId = cloudId;
        sessionId = store.id('g');
      }
    } else if (!sessionId) {
      sessionId = store.id('g');
    }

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
        await delay(100);
        unlock = store.acquireSessionLock(sessionId);
      }
      prev = store.recover(store.session(sessionId));
      if (prev.status === 'running') return errorResult('session-busy', 'Session still has a routed running turn; call gemini_wait to recover it.', { sessionId, activeRunId: prev.runId });
      if (isRouted(prev) && prev.cloudStopped === false) {
        let rec;
        try {
          rec = await reconcileCloudStop(prev, undefined, signal);
        } catch (err) {
          if (err instanceof AuthExpiredError) return errorResult('auth_expired', authExpiredMsg);
          throw err;
        }
        signal?.throwIfAborted();
        prev = rec.state;
        if (!rec.stopped) {
          return errorResult('pending-cloud-stop', 'Previous turn could not be confirmed stopped on Gemini cloud; retry or call gemini_cancel before reusing this session.', { sessionId, activeRunId: prev.runId });
        }
      }
      if (!prev.conversationId) return errorResult('not-resumable', 'No cloud conversationId was recorded.', { sessionId });
    }

    auth = authSource.get() || auth;
    const cwd = resolveCwd(a.cwd, prev?.cwd);
    const modelSpec = resolveModelAndEffort(a.model ?? prev?.model ?? c.defaultModel ?? 'auto', a.reasoningEffort ?? prev?.reasoningEffort ?? c.defaultReasoningEffort ?? 'high', auth.models || []);
    const timeoutMs = Math.min(c.maxTimeoutMs, a.timeoutMs ?? c.timeoutMs);
    if (closing) throw new Error('Server shutting down');

    releaseSlot = store.acquireSlotLock();
    if (!releaseSlot) {
      const running = store.runningSessions().map(({ sessionId: sid, runId, label, model }) => ({ sessionId: sid, runId, ...(label ? { label } : {}), ...(model ? { model } : {}) }));
      return errorResult('capacity-full', 'All worker slots are occupied.', { slots: { active: store.maxConcurrent, limit: store.maxConcurrent }, running });
    }
    unlock ??= store.acquireSessionLock(sessionId);
    if (!unlock) throw new Error('Fresh session ID collision. Please retry.');

    const prevSynced = prev?.conversationId && prev?.syncedFiles ? prev.syncedFiles : null;
    let ctx;
    try {
      ctx = await prepareTurnContext({
        cwd,
        files: a.files,
        gitDiff: a.gitDiff,
        syncedFiles: prevSynced,
        maxInlineBytes: c.maxInlineBytes,
        maxBundleBytes: c.maxBundleBytes,
        uploadFn: item => scottyUpload(authSource, item),
        signal,
      });
    } catch (err) {
      if (signal?.aborted) throw err;
      if (err instanceof AuthExpiredError) return errorResult('auth_expired', authExpiredMsg);
      throw err;
    }

    if (closing) throw new Error('Server shutting down');
    const [parentRequestId, parentResponseId] = prev?.requestId && prev?.responseId
      ? [prev.requestId, prev.responseId]
      : [prev?.parentRequestId || '', prev?.parentResponseId || ''];
    const runId = store.id('run'), now = Date.now(), convId = prev?.conversationId || seedConversationId || '';
    const state = {
      sessionId, runId, conversationId: convId, rootRequestId: '', requestId: '', responseId: '',
      parentRequestId, parentResponseId, resumeToken: '', clientTurnId: '',
      webUrl: convId ? buildWebUrl(convId, authSource.get()?.authuser) : '', label: a.label ?? prev?.label ?? '',
      cwd, model: modelSpec.requestedModel, modelDisplay: modelSpec.modelDisplay,
      modeId: modelSpec.modeId || '',
      modeCategoryNum: modelSpec.modeCategoryNum, thinkingNum: modelSpec.thinkingNum,
      reasoningEffort: modelSpec.effortKey, timeoutMs,
      autoApprovePermissions: a.autoApprovePermissions ?? prev?.autoApprovePermissions ?? c.autoApprovePermissions,
      status: 'running', phase: 'starting', ownerPid: process.pid, takeover: false,
      thoughtHeaders: [], outputChars: 0, totalChars: 0, preview: '',
      outputPath: store.outputFile(runId), actual: null, blockingCard: null, error: '', errorCode: '',
      contextStats: ctx.stats, syncedFiles: prevSynced ? { ...prevSynced } : {}, resumable: Boolean(convId), turnCount: (prev?.turnCount || 0) + 1,
      startedAt: now, updatedAt: now, finishedAt: null, durationMs: 0,
    };
    if (prev) store.remember(prev);
    store.clearAbortRequest(sessionId, runId);
    store.save(state);
    if (cloudUnlock) { cloudUnlock(); cloudUnlock = null; }
    launchWorker({ state, prompt: ctx.inlineText ? `${ctx.inlineText}\n\n${a.prompt}` : a.prompt, attachments: ctx.attachments, sentHashes: ctx.sentHashes, modelSpec, timeoutMs, unlock, releaseSlot });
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
    if (!transferred) { releaseSlot?.(); unlock?.(); }
  }
}

const missing = sessionId => ({ sessionId, status: 'not-found' });
function snapshot(explicit) {
  const states = (explicit ?? store.sessionIds()).map(id => store.session(id) || missing(id));
  return explicit ? states : states.filter(s => s.status === 'running');
}
async function inspect(target) {
  if (!target.runId) {
    if (target.status === 'not-found') return target;
    const s = store.current(target.sessionId);
    return s ? await maybeTakeover(s) : missing(target.sessionId);
  }
  const s = store.current(target.sessionId, target.runId);
  return s?.sessionId === target.sessionId && s.runId === target.runId ? await maybeTakeover(s) : { ...target, status: 'not-found' };
}
async function collect(targets, mode, waitMs, includeOutput, recent, signal) {
  const deadline = performance.now() + waitMs;
  let states, ready;
  for (;;) {
    signal?.throwIfAborted();
    states = await Promise.all(targets.map(inspect));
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
  const stopPromises = new Map();
  const stopTimeoutMs = Math.max(5000, c.cancelWaitMs);
  for (const s of targets.filter(s => s.status === 'running')) {
    if (store.hasPendingOrTerminal(s)) continue;
    store.requestAbort(s.sessionId, s.runId);
    workers.get(s.runId)?.cancel();
    if (s.resumeToken) {
      stopPromises.set(s.runId, { token: s.resumeToken, promise: stopCloudOnce(s.runId, s.resumeToken, stopTimeoutMs) });
    }
  }
  const deadline = performance.now() + c.cancelWaitMs;
  const items = await Promise.all(targets.map(async target => {
    const { sessionId, runId, webUrl } = target;
    const ensureStopPromise = token => {
      if (!token) return null;
      const cur = stopPromises.get(runId);
      if (cur?.token === token) return cur;
      const next = { token, promise: stopCloudOnce(runId, token, stopTimeoutMs) };
      stopPromises.set(runId, next);
      return next;
    };
    const resolveCloudStopped = async (fallbackState = null) => {
      if (fallbackState && TERMINAL_STATUSES.has(fallbackState.status) && typeof fallbackState.cloudStopped === 'boolean') {
        return { cloudStopped: fallbackState.cloudStopped };
      }
      const curState = fallbackState || store.current(sessionId, runId);
      const latestToken = curState?.resumeToken || '';
      const entry = latestToken ? ensureStopPromise(latestToken) : (!curState ? stopPromises.get(runId) : null);
      if (entry) {
        const rem = Math.max(0, deadline - performance.now());
        const settled = await Promise.race([
          entry.promise,
          rem > 0 ? delay(rem).then(() => undefined) : Promise.resolve(undefined),
        ]);
        if (settled !== undefined) return { cloudStopped: settled };
      }
      if (typeof fallbackState?.cloudStopped === 'boolean') return { cloudStopped: fallbackState.cloudStopped };
      return {};
    };
    const base = async (status, fallbackState = null) => ({
      sessionId,
      ...(runId ? { runId } : {}),
      status,
      ...(webUrl ? { webUrl } : {}),
      ...(status !== 'not-found' && status !== 'already-terminal' ? await resolveCloudStopped(fallbackState) : {}),
    });
    if (!runId) return base('not-found');
    if (target.status !== 'running') {
      if (isRouted(target) && target.cloudStopped === false) {
        const unlock = store.acquireSessionLock(sessionId);
        if (unlock) {
          try {
            const fresh = store.session(sessionId);
            if (fresh?.runId === runId && isRouted(fresh) && fresh.cloudStopped === false) {
              try {
                const rec = await reconcileCloudStop(fresh, stopTimeoutMs);
                return { sessionId, runId, status: 'already-terminal', ...(webUrl ? { webUrl } : {}), cloudStopped: rec.stopped };
              } catch (err) {
                if (err instanceof AuthExpiredError) {
                  return { sessionId, runId, status: 'already-terminal', ...(webUrl ? { webUrl } : {}), cloudStopped: false, errorCode: 'auth_expired', error: authExpiredMsg };
                }
                throw err;
              }
            }
          } finally { unlock(); }
        }
      }
      return base('already-terminal');
    }
    for (;;) {
      const s = store.current(sessionId, runId);
      if (s?.status === 'running' && !workers.has(runId)) {
        const unlock = store.acquireSessionLock(sessionId);
        if (unlock) {
          try {
            let fresh = store.session(sessionId);
            if (fresh?.runId === runId && fresh.status === 'running') {
              fresh = store.recover(fresh, runId);
              if (fresh.status !== 'running') {
                return base(fresh.status === 'cancelled' ? 'cancelled' : 'already-terminal', fresh);
              }
              if (fresh.resumeToken) ensureStopPromise(fresh.resumeToken);
              const cs = await resolveCloudStopped(fresh);
              if (typeof cs.cloudStopped === 'boolean') fresh.cloudStopped = cs.cloudStopped;
              else if (isRouted(fresh)) fresh.cloudStopped = false;
              const finished = store.finish(fresh, 'cancelled', 'Cancelled by user (owner was offline).', fresh.preview || '');
              return base('cancelled', finished);
            }
          } finally { unlock(); }
        }
      }
      if (s && s.status !== 'running') {
        if (store.session(sessionId)?.runId !== runId) return base(s.status === 'cancelled' ? 'cancelled' : 'already-terminal', s);
        const unlock = store.acquireSessionLock(sessionId);
        if (unlock) { unlock(); return base(s.status === 'cancelled' ? 'cancelled' : 'already-terminal', s); }
      }
      const left = deadline - performance.now();
      if (left <= 0) {
        if (s && s.status !== 'running') return base(s.status === 'cancelled' ? 'cancelled' : 'already-terminal', s);
        return { ...(await base('cancelling', s)), sinceUpdateSec: sinceUpdateSec(s?.updatedAt) };
      }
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
    shutdownController.abort('shutdown');
    lines.close(); input.destroy();
    for (const req of requests.values()) req.abort();
    for (const w of workers.values()) {
      clearInterval(w.abortPollTimer);
      const s = w.state;
      let alreadyFinalizing = false;
      try { alreadyFinalizing = store.hasPendingOrTerminal(s); } catch { alreadyFinalizing = true; }
      if (!alreadyFinalizing) {
        if (isRouted(s) || s.resumeToken || store.hasAbortRequest(s.sessionId, s.runId)) {
          // Never stop cloud generation on shutdown; clear ownerPid so next gemini_wait resumes via hNvQHb.
          s.ownerPid = null; s.updatedAt = Date.now(); s.durationMs = s.updatedAt - s.startedAt;
          try { store.save(s); } catch { /* best effort */ }
        } else {
          try { store.finish({ ...s, errorCode: 'shutdown' }, 'failed', 'server shutdown before routed', w.getText?.() || ''); } catch { /* best effort */ }
        }
      }
      w.controller.abort('shutdown');
      try { w.releaseSlot?.(); } catch { /* ignore */ }
      try { w.unlock?.(); } catch { /* ignore */ }
    }
    workers.clear();
    wake();
  }
  lines.on('close', shutdown); output.on('error', shutdown);
  process.on('SIGINT', shutdown); process.on('SIGTERM', shutdown);
}

if (process.argv[2] === 'auth') {
  try { process.exitCode = await runAuthCli(process.argv.slice(3), { dataDir: store.dataDir, browser: c.browser, syncTargets: c.syncTargets }); }
  catch (err) { console.error(err.message); process.exitCode = 1; }
} else startMcpServer();
