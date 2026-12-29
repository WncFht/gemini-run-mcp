import { createHash, randomUUID } from 'node:crypto';
import http from 'node:http';
import {
  AUTH_ERROR_CODES,
  PROTO,
  batchexecutePost,
  buildAgentPageUrl,
  buildExtHeader,
  buildRpcEndpoints,
  buildSubscribeBody,
  computeActualAttribution,
  createJsonObjectStreamParser,
  extractFrameSnapshot,
  formatErrorCode,
  parseHnvqhbResponse,
  parseValidXsrfToken,
  resolveRpcPrefix,
} from './protocol.mjs';

export class AuthExpiredError extends Error {
  constructor(message = 'Gemini session expired or unauthorized.', { statusCode = 401, routed = false, coords = null } = {}) {
    super(message);
    this.name = 'AuthExpiredError';
    this.code = 'auth_expired';
    this.statusCode = statusCode;
    this.routed = routed;
    this.coords = coords;
  }
}

let proxyState = { proxy: '', noProxy: '' };
let resetGlobalProxy = null;

export function configureProxy(proxyUrl = '') {
  const raw = String(
    proxyUrl ||
      process.env.HTTPS_PROXY ||
      process.env.https_proxy ||
      process.env.HTTP_PROXY ||
      process.env.http_proxy ||
      '',
  ).trim();
  const noProxy = String(process.env.NO_PROXY || process.env.no_proxy || '').trim();
  if (raw) {
    if (/^socks/i.test(raw)) {
      throw new Error(`SOCKS proxies are not supported (${raw}); configure an http:// or https:// proxy.`);
    }
    const parsed = new URL(raw);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      throw new Error(`Unsupported proxy protocol "${parsed.protocol}"; use http:// or https://.`);
    }
  }
  if (resetGlobalProxy) {
    resetGlobalProxy();
    resetGlobalProxy = null;
  }
  proxyState = { proxy: raw, noProxy };
  if (raw && typeof http.setGlobalProxyFromEnv === 'function') {
    // Node >= 24.14 / >= 25.5 global fetch/http proxy requires snake_case / UPPER_SNAKE_CASE keys.
    resetGlobalProxy = http.setGlobalProxyFromEnv({
      http_proxy: raw,
      https_proxy: raw,
      HTTP_PROXY: raw,
      HTTPS_PROXY: raw,
      no_proxy: noProxy,
      NO_PROXY: noProxy,
    });
  }
  return { ...proxyState };
}

function abortableSleep(ms, signal) {
  if (ms <= 0) return Promise.resolve();
  return new Promise(resolve => {
    if (signal?.aborted) return resolve();
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      resolve();
    };
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

const xsrfCache = new Map();

function xsrfCacheKey(auth, effOrigin) {
  const acct = createHash('sha256').update(String(auth?.cookie || '')).digest('hex').slice(0, 16);
  return `${effOrigin}:${acct}`;
}

async function refreshXsrfToken(auth, { origin = PROTO.origin, timeoutMs = 15_000, signal, prevXsrf = '' } = {}) {
  const effOrigin = String(origin).replace(/\/+$/, '');
  const { xsrfUrl } = buildRpcEndpoints(resolveRpcPrefix(auth), effOrigin);
  const reqSignal = signal
    ? AbortSignal.any([signal, AbortSignal.timeout(timeoutMs)])
    : AbortSignal.timeout(timeoutMs);
  const res = await fetch(xsrfUrl, {
    headers: {
      Accept: 'text/plain',
      'User-Agent': PROTO.userAgent,
      ...(auth?.cookie ? { Cookie: auth.cookie } : {}),
    },
    signal: reqSignal,
  });
  if (res.status === 401 || res.status === 403) {
    try { await res.body?.cancel(); } catch { /* ignore */ }
    throw new AuthExpiredError(`XSRF refresh HTTP ${res.status}`, { statusCode: res.status });
  }
  if (res.status !== 200) {
    try { await res.body?.cancel(); } catch { /* ignore */ }
    throw new Error(`XSRF refresh HTTP ${res.status}`);
  }
  const ct = res.headers.get('content-type') || '';
  const tok = parseValidXsrfToken(await res.text(), ct);
  if (!tok) {
    throw new AuthExpiredError(`XSRF refresh failed (HTTP ${res.status})`, { statusCode: 401 });
  }
  if (auth && typeof auth === 'object') auth.graphqlXsrf = tok;
  if (auth?.cookie) xsrfCache.set(xsrfCacheKey(auth, effOrigin), { from: prevXsrf, token: tok });
  return tok;
}

async function graphqlPost(
  url,
  body,
  auth,
  { extHeader = '', origin = PROTO.origin, timeoutMs = 20_000, signal, preSendSignal, checkCancelled, onDispatch, onDispatchReset } = {},
) {
  const effOrigin = String(origin).replace(/\/+$/, '');
  const authuser = String(auth?.authuser || '0').trim() || '0';
  const deadline = Date.now() + timeoutMs;
  const rem = () => Math.max(1000, deadline - Date.now());
  const prepSignal = signal && preSendSignal
    ? AbortSignal.any([signal, preSendSignal])
    : (preSendSignal || signal);
  const checkNotCancelled = () => {
    if (preSendSignal?.aborted) throw (preSendSignal.reason instanceof Error ? preSendSignal.reason : new Error('aborted'));
    if (signal?.aborted) throw (signal.reason instanceof Error ? signal.reason : new Error('aborted'));
    if (checkCancelled?.()) throw new Error('aborted');
  };
  const send = xsrf => {
    const reqSignal = signal
      ? AbortSignal.any([signal, AbortSignal.timeout(rem())])
      : AbortSignal.timeout(rem());
    const init = {
      method: 'POST',
      headers: {
        Origin: effOrigin,
        Referer: buildAgentPageUrl(authuser, '/agent', effOrigin),
        'Content-Type': 'application/json',
        Accept: 'application/json',
        'X-Framework-XSRF-Token': xsrf || '',
        'User-Agent': PROTO.userAgent,
        ...(auth?.cookie ? { Cookie: auth.cookie } : {}),
        ...(extHeader ? { 'x-goog-ext-525001261-bin': extHeader } : {}),
      },
      body,
      signal: reqSignal,
    };
    onDispatch?.();
    try {
      checkNotCancelled();
    } catch (err) {
      onDispatchReset?.();
      throw err;
    }
    return fetch(url, init);
  };
  checkNotCancelled();
  const diskXsrf = auth?.graphqlXsrf || '';
  const cached = auth?.cookie ? xsrfCache.get(xsrfCacheKey(auth, effOrigin)) : null;
  let xsrf = cached && (!diskXsrf || cached.from === diskXsrf) ? cached.token : diskXsrf;
  if (!xsrf) xsrf = await refreshXsrfToken(auth, { origin: effOrigin, timeoutMs: rem(), signal: prepSignal, prevXsrf: diskXsrf });
  let res = await send(xsrf);
  if (res.status === 400) {
    try { await res.body?.cancel(); } catch { /* ignore */ }
    onDispatchReset?.();
    checkNotCancelled();
    xsrf = await refreshXsrfToken(auth, { origin: effOrigin, timeoutMs: rem(), signal: prepSignal, prevXsrf: diskXsrf });
    res = await send(xsrf);
  }
  if (res.status === 401 || res.status === 403) {
    try { await res.body?.cancel(); } catch { /* ignore */ }
    throw new AuthExpiredError(`GraphQL HTTP ${res.status}`, { statusCode: res.status });
  }
  return res;
}

export async function submitTurn(
  auth,
  {
    prompt,
    modelSpec = {},
    identifiers = {},
    attachments = [],
    turnId = randomUUID(),
    timeoutMs = 30_000,
    signal,
    cancelSignal,
    checkCancelled,
    onCancelDetected,
    onDispatch,
    onDispatchReset,
    onResumeToken,
    onRouted,
    resumeTokenWaitMs = 1500,
    origin = PROTO.origin,
    locale = auth?.locale || 'en-US',
    timezone,
  },
) {
  if (signal?.aborted) throw (signal.reason instanceof Error ? signal.reason : new Error('aborted'));
  if (cancelSignal?.aborted) throw (cancelSignal.reason instanceof Error ? cancelSignal.reason : new Error('aborted'));
  if (checkCancelled?.()) throw new Error('aborted');
  const effOrigin = String(origin).replace(/\/+$/, '');
  const { gqlSubscribeUrl } = buildRpcEndpoints(resolveRpcPrefix(auth), effOrigin);
  const { body } = buildSubscribeBody({ prompt, turnId, auth, modelSpec, identifiers, attachments });
  const extHeader = buildExtHeader({
    bl: auth?.bl || PROTO.defaultBl,
    locale,
    timezone,
    modeCategoryNum: modelSpec.modeCategoryNum,
    thinkingLevelNum: modelSpec.thinkingNum,
    modeId: modelSpec.modeId,
  });

  const subAbort = new AbortController();
  const combinedSignal = signal ? AbortSignal.any([signal, subAbort.signal]) : subAbort.signal;
  const res = await graphqlPost(gqlSubscribeUrl, body, auth, {
    extHeader,
    origin: effOrigin,
    timeoutMs,
    signal: combinedSignal,
    preSendSignal: cancelSignal,
    checkCancelled,
    onDispatch,
    onDispatchReset,
  });
  if (!res.ok) {
    const txt = (await res.text().catch(() => '')).slice(0, 240);
    throw new Error(`executeSubscription HTTP ${res.status}: ${txt}`);
  }
  if (/text\/html/i.test(res.headers.get('content-type') || '')) {
    try { await res.body?.cancel(); } catch { /* ignore */ }
    throw new AuthExpiredError('executeSubscription returned HTML login page.', { statusCode: 401 });
  }
  if (!res.body) throw new Error('executeSubscription returned an empty response body.');

  const state = {
    phase: '',
    conversationId: identifiers.conversationId || '',
    turnConversationId: '',
    rootRequestId: '',
    requestId: '',
    responseId: '',
    resumeToken: '',
    text: '',
    errors: [],
    blockingCard: null,
    actualRaw: { modelAttributionName: '', resolvedModeCategory: '', thinkingLevel: '' },
    done: false,
  };
  let authErr = null;
  const provisionalResponseIds = new Set([identifiers.parentResponseId]);
  let routedEmitted = false;
  const parser = createJsonObjectStreamParser();

  const applyObjects = objs => {
    for (const obj of objs) {
      const snap = extractFrameSnapshot(obj);
      if (snap.phase) state.phase = snap.phase;
      if (snap.conversationId) {
        state.conversationId = snap.conversationId;
        state.turnConversationId = snap.conversationId;
      }
      // Only a conversation ID from this subscription can establish the new root.
      if (snap.requestId && state.turnConversationId) {
        state.requestId = snap.requestId;
        if (!state.rootRequestId) state.rootRequestId = snap.requestId;
      }
      // Routing can echo the previous response. Keep it out of both the answer and poll anchors.
      if (!state.rootRequestId && snap.responseId) provisionalResponseIds.add(snap.responseId);
      const current = state.rootRequestId && (!snap.responseId || !provisionalResponseIds.has(snap.responseId));
      if (current && snap.responseId) state.responseId = snap.responseId;
      if (snap.resumeToken && snap.resumeToken !== state.resumeToken) {
        state.resumeToken = snap.resumeToken;
        onResumeToken?.({
          resumeToken: state.resumeToken,
          conversationId: state.turnConversationId,
          rootRequestId: state.rootRequestId,
          requestId: state.requestId,
          clientTurnId: turnId,
        });
      }
      // Persist routing before handling errors, including partial errors on this same object.
      if (!routedEmitted && state.rootRequestId && snap.phase !== 'FAILED') {
        routedEmitted = true;
        onRouted?.({
          conversationId: state.conversationId,
          rootRequestId: state.rootRequestId,
          requestId: state.requestId,
          responseId: state.responseId,
          resumeToken: state.resumeToken,
          clientTurnId: turnId,
        });
      }
      if (current) {
        if (snap.text) state.text = snap.text;
        if (snap.modelAttributionName) state.actualRaw.modelAttributionName = snap.modelAttributionName;
        if (snap.resolvedModeCategory) state.actualRaw.resolvedModeCategory = snap.resolvedModeCategory;
        if (snap.thinkingLevel) state.actualRaw.thinkingLevel = snap.thinkingLevel;
        if (snap.blockingCard) {
          state.blockingCard = snap.blockingCard;
          state.done = true;
        }
      }
      if (snap.errors.length) {
        state.errors.push(...snap.errors);
        for (const e of snap.errors) {
          const code = formatErrorCode(e);
          if (AUTH_ERROR_CODES.has(code)) {
            authErr = new AuthExpiredError(`GraphQL error code=${code}: ${e.message || ''}`, { statusCode: 401 });
          }
        }
        state.done = true;
      }
      if (snap.phase === 'FAILED' || snap.phase === 'STOPPED') {
        state.done = true;
      } else if (PROTO.terminalPhases.has(snap.phase) && state.text.trim()) {
        state.done = true;
      }
    }
  };

  const buildResult = aborted => ({
    aborted,
    done: aborted ? false : state.done,
    phase: state.phase,
    conversationId: state.conversationId,
    rootRequestId: state.rootRequestId,
    requestId: state.requestId,
    responseId: state.responseId,
    resumeToken: state.resumeToken,
    clientTurnId: turnId,
    text: state.text,
    errors: state.errors,
    blockingCard: state.blockingCard,
    actual: computeActualAttribution(modelSpec, state.actualRaw),
  });

  const reader = res.body.getReader();
  let routedTimer = null;
  let streamReadErr = null;
  const clearRoutedTimer = () => {
    if (routedTimer) {
      clearTimeout(routedTimer);
      routedTimer = null;
    }
  };
  cancelSignal?.addEventListener('abort', clearRoutedTimer, { once: true });
  try {
    while (true) {
      let chunk;
      try {
        chunk = await reader.read();
      } catch (err) {
        streamReadErr = err;
        break;
      }
      const { value, done } = chunk;
      if (done) {
        applyObjects(parser.end());
        break;
      }
      applyObjects(parser.push(value));
      // Finish the current chunk before aborting so co-located errors/fast completions are never missed.
      if (authErr || state.done) {
        subAbort.abort('routed');
        break;
      }
      const cancelPending = Boolean(cancelSignal?.aborted || signal?.aborted);
      const durableCancel = !cancelPending && Boolean(checkCancelled?.());
      if (durableCancel) onCancelDetected?.();
      const cancelNow = Boolean(cancelPending || durableCancel || cancelSignal?.aborted || signal?.aborted);
      if (cancelNow) {
        clearRoutedTimer();
        if (state.resumeToken) {
          subAbort.abort('routed');
          break;
        }
      } else if (state.conversationId && state.rootRequestId) {
        if (state.resumeToken || resumeTokenWaitMs <= 0) {
          subAbort.abort('routed');
          break;
        }
        if (!routedTimer) {
          routedTimer = setTimeout(() => {
            routedTimer = null;
            if (cancelSignal?.aborted || checkCancelled?.()) {
              onCancelDetected?.();
              return;
            }
            subAbort.abort('routed');
          }, resumeTokenWaitMs);
          routedTimer.unref?.();
        }
      }
    }
  } finally {
    clearRoutedTimer();
    cancelSignal?.removeEventListener('abort', clearRoutedTimer);
    try { await reader.cancel(); } catch { /* ignore */ }
  }

  if (streamReadErr && !subAbort.signal.aborted) {
    if (signal?.aborted || cancelSignal?.aborted || checkCancelled?.()) return buildResult(true);
    // Once valid routing coordinates are captured, post-routing stream resets hand off to pollTurn (hNvQHb).
    if (!authErr && !(state.conversationId && state.rootRequestId)) {
      throw streamReadErr;
    }
  }

  if (state.phase === 'STOPPED') return buildResult(false);
  if (authErr) throw authErr;
  if (signal?.aborted || cancelSignal?.aborted || checkCancelled?.()) return buildResult(true);
  if (!state.done && (!state.conversationId || !state.rootRequestId)) {
    throw new Error('executeSubscription ended before routing (missing conversationId or requestId).');
  }

  return buildResult(false);
}

export async function stopTurn(auth, resumeToken, { origin = PROTO.origin, timeoutMs = 10_000, signal } = {}) {
  const token = String(resumeToken || '').trim();
  if (!token) return { stopped: false };
  const effOrigin = String(origin).replace(/\/+$/, '');
  const { gqlQueryUrl } = buildRpcEndpoints(resolveRpcPrefix(auth), effOrigin);
  const body = JSON.stringify({
    querySignature: PROTO.gqlStopSignature,
    variables: { input: { resumeToken: token, partialResponseAlreadyPresented: true } },
  });
  const res = await graphqlPost(gqlQueryUrl, body, auth, { origin: effOrigin, timeoutMs, signal });
  if (!res.ok) {
    try { await res.body?.cancel(); } catch { /* ignore */ }
    return { stopped: false, status: res.status };
  }
  const raw = await res.json().catch(() => null);
  const list = Array.isArray(raw) ? raw : [raw];
  return { stopped: list.some(x => x?.data?.stopGeneration?.stopped === true), status: res.status };
}

export async function pollTurn(
  auth,
  {
    conversationId,
    rootRequestId = '',
    requestId = '',
    responseId = '',
    clientTurnId = '',
    modelSpec = {},
    timeoutMs = 600_000,
    graceMs = 30_000,
    handoff,
    pollIntervalMs,
    signal,
    origin = PROTO.origin,
  },
  { onProgress } = {},
) {
  const effOrigin = String(origin).replace(/\/+$/, '');
  const deadline = Date.now() + timeoutMs;
  const anchorReqId = rootRequestId || requestId;
  const minBackoff = pollIntervalMs ?? 2000;
  const maxBackoff = pollIntervalMs ?? 15_000;
  let backoff = minBackoff;
  let graceSince = handoff?.since ?? null;
  let graceKey = handoff?.key || '';
  let rpcErrSince = null;
  let lastText = '';
  let lastTurn = null;
  let probed = false;

  while (!signal?.aborted) {
    const rem = deadline - Date.now();
    if (probed && rem <= 0) {
      return {
        done: false,
        timedOut: true,
        ...(graceKey ? { handoff: { key: graceKey, since: graceSince } } : {}),
        aborted: false,
        conversationId,
        rootRequestId: anchorReqId,
        requestId: lastTurn?.requestId || anchorReqId,
        responseId: lastTurn?.responseId || responseId,
        text: lastText,
        thoughtHeaders: lastTurn?.thoughtHeaders || [],
        blockingCard: null,
        actual: computeActualAttribution(modelSpec, lastTurn || {}),
      };
    }
    probed = true;
    const inner = JSON.stringify([conversationId, 10, null, 1, [0], [4], null, 1]);
    let res, rawText;
    try {
      ({ res, rawText } = await batchexecutePost('hNvQHb', inner, auth, {
        origin: effOrigin,
        timeoutMs: Math.min(20_000, Math.max(1000, rem > 0 ? rem : 10_000)),
        signal,
      }));
    } catch (err) {
      if (signal?.aborted) break;
      // Retry transient network resets / per-request timeouts until overall deadline.
      backoff = maxBackoff;
      const wait = Math.min(backoff, Math.max(0, deadline - Date.now()));
      if (wait <= 0) continue;
      await abortableSleep(wait, signal);
      continue;
    }
    if (res.status === 401 || res.status === 403) {
      throw new AuthExpiredError(`hNvQHb HTTP ${res.status}`, { statusCode: res.status, routed: true });
    }
    if (res.status === 429 || res.status >= 500) {
      backoff = maxBackoff;
      const wait = Math.min(backoff, Math.max(0, deadline - Date.now()));
      if (wait <= 0) continue;
      await abortableSleep(wait, signal);
      continue;
    }
    if (!res.ok) throw new Error(`hNvQHb HTTP ${res.status}`);

    const parsed = parseHnvqhbResponse(rawText, {
      rootReqId: anchorReqId,
      targetRespId: responseId,
      clientTurnId,
    });
    if (parsed.authExpired) {
      throw new AuthExpiredError(`hNvQHb auth expired (${parsed.errorCode || 'login_redirect'})`, {
        statusCode: 401,
        routed: true,
      });
    }
    if (parsed.rpcError) {
      if (rpcErrSince === null) rpcErrSince = Date.now();
      if (Date.now() - rpcErrSince >= graceMs * 2) {
        return {
          done: true,
          rpcError: true,
          errorCode: parsed.errorCode || 'rpc_error',
          aborted: false,
          timedOut: false,
          conversationId,
          rootRequestId: anchorReqId,
          requestId: lastTurn?.requestId || anchorReqId,
          responseId: lastTurn?.responseId || responseId,
          text: lastText,
          thoughtHeaders: lastTurn?.thoughtHeaders || [],
          blockingCard: null,
          actual: computeActualAttribution(modelSpec, lastTurn || {}),
        };
      }
    } else {
      rpcErrSince = null;
    }
    if (parsed.turn) {
      const t = parsed.turn;
      const grew = t.text.length > lastText.length;
      lastTurn = t;
      if (t.text) lastText = t.text;
      if (grew) backoff = minBackoff;
      const isTerminal = Boolean(t.completeFlag || t.candStatus === 2);
      const hasText = Boolean(t.text.trim());
      const finish = extra => ({
        done: true,
        aborted: false,
        timedOut: false,
        conversationId: t.conversationId || conversationId,
        rootRequestId: t.rootRequestId || anchorReqId,
        requestId: t.requestId || anchorReqId,
        responseId: t.responseId || responseId,
        text: t.text,
        thoughtHeaders: t.thoughtHeaders,
        blockingCard: t.blockingCard,
        actual: computeActualAttribution(modelSpec, t),
        ...extra,
      });

      onProgress?.({
        phase: t.hasOpenSubcards ? 'RUNNING' : 'POLLING',
        requestId: t.requestId,
        responseId: t.responseId,
        thoughtHeaders: t.thoughtHeaders,
        textPreview: t.text.slice(-240),
        outputChars: t.text.length,
      });

      const waitGrace = key => {
        if (graceKey !== key || graceSince === null) {
          graceKey = key;
          graceSince = Date.now();
        }
        return Date.now() - graceSince >= graceMs;
      };

      if (t.isStopped && !t.hasOpenSubcards) return finish({ stopped: true });
      if (t.hasBlocked) {
        return finish({
          blockingCard: t.blockingCard || {
            kind: 'blocked',
            title: 'Action required',
            summary: 'Gemini requires user confirmation or input in the web UI.',
          },
        });
      }
      if (t.hasOpenSubcards) {
        graceSince = null;
        graceKey = '';
      } else if (isTerminal && hasText) {
        // When subagents just completed on a turn that spawned them, wait graceMs for cloud to mount the synthesis continuation turn.
        if (t.curHasSubcards) {
          if (waitGrace(`${t.requestId}:subcard-handoff`)) return finish({ emptyResponse: false });
        } else {
          return finish({ emptyResponse: false });
        }
      } else if (isTerminal) {
        // Empty terminal turn may still receive a delayed system auto-continuation child.
        if (waitGrace(`${t.requestId}:empty`)) return finish({ emptyResponse: true });
      } else {
        graceSince = null;
        graceKey = '';
      }
    }

    const wait = Math.min(backoff, Math.max(0, deadline - Date.now()));
    if (wait <= 0) continue;
    await abortableSleep(wait, signal);
    backoff = Math.min(maxBackoff, backoff * 2);
  }

  return {
    done: false,
    aborted: true,
    timedOut: false,
    conversationId,
    rootRequestId: anchorReqId,
    requestId: lastTurn?.requestId || anchorReqId,
    responseId: lastTurn?.responseId || responseId,
    text: lastText,
    thoughtHeaders: lastTurn?.thoughtHeaders || [],
    blockingCard: null,
    actual: computeActualAttribution(modelSpec, lastTurn || {}),
  };
}

export async function executeTurn(auth, params, callbacks = {}) {
  const {
    prompt = '',
    modelSpec = {},
    identifiers = {},
    attachments = [],
    takeover = false,
    timeoutMs = 600_000,
    graceMs = 30_000,
    pollIntervalMs,
    resumeTokenWaitMs,
    signal,
    cancelSignal,
    checkCancelled,
    origin = PROTO.origin,
    locale = auth?.locale || 'en-US',
    timezone,
  } = params;
  const deadline = Date.now() + timeoutMs;

  let coords = {
    conversationId: identifiers.conversationId || '',
    rootRequestId: identifiers.rootRequestId || identifiers.requestId || '',
    requestId: identifiers.requestId || '',
    responseId: identifiers.responseId || '',
    resumeToken: identifiers.resumeToken || '',
    clientTurnId: identifiers.clientTurnId || '',
  };

  if (!takeover) {
    const sub = await submitTurn(auth, {
      prompt,
      modelSpec,
      identifiers,
      attachments,
      timeoutMs: Math.min(30_000, Math.max(1000, deadline - Date.now())),
      ...(resumeTokenWaitMs !== undefined ? { resumeTokenWaitMs } : {}),
      signal,
      cancelSignal,
      checkCancelled,
      onCancelDetected: callbacks.onCancelDetected,
      onDispatch: callbacks.onDispatch,
      onDispatchReset: callbacks.onDispatchReset,
      onResumeToken: callbacks.onResumeToken,
      onRouted: callbacks.onRouted,
      origin,
      locale,
      timezone,
    });
    if (sub.conversationId && sub.rootRequestId) {
      coords = {
        conversationId: sub.conversationId,
        rootRequestId: sub.rootRequestId,
        requestId: sub.requestId,
        responseId: sub.responseId,
        resumeToken: sub.resumeToken,
        clientTurnId: sub.clientTurnId,
      };
    }
    if (sub.aborted || sub.done) return sub;
    if (signal?.aborted || cancelSignal?.aborted || checkCancelled?.()) {
      return { ...sub, aborted: true, done: false };
    }
  }

  if (signal?.aborted || cancelSignal?.aborted || checkCancelled?.()) {
    return {
      done: false,
      aborted: true,
      timedOut: false,
      conversationId: coords.conversationId,
      rootRequestId: coords.rootRequestId,
      requestId: coords.requestId,
      responseId: coords.responseId,
      resumeToken: coords.resumeToken,
      clientTurnId: coords.clientTurnId,
      text: '',
      thoughtHeaders: [],
      blockingCard: null,
      actual: computeActualAttribution(modelSpec, {}),
    };
  }

  const pollSignals = [signal, cancelSignal].filter(Boolean);
  const pollSignal = pollSignals.length > 1 ? AbortSignal.any(pollSignals) : pollSignals[0];

  const polled = await pollTurn(
    auth,
    {
      ...coords,
      modelSpec,
      timeoutMs: Math.max(0, deadline - Date.now()),
      graceMs,
      pollIntervalMs,
      signal: pollSignal,
      origin,
    },
    callbacks,
  );
  return { ...polled, resumeToken: coords.resumeToken };
}

const SCOTTY_CACHE_MAX = 256;
const SCOTTY_TTL_MS = 6 * 3600 * 1000;
const scottyCache = new Map();
export function clearScottyCache() { scottyCache.clear(); }

function resolveUploadUrl(auth, origin) {
  const raw = String(auth?.uploadUrl || PROTO.uploadUrl).trim();
  const u = new URL(raw);
  const isLoopback = /^http:\/\/127\.0\.0\.1(?::\d+)?$/.test(origin || '');
  if (isLoopback) return raw.startsWith(origin) ? raw : `${origin}/upload/`;
  return u.protocol === 'https:' && PROTO.allowedUploadHosts.has(u.hostname.toLowerCase()) ? raw : PROTO.uploadUrl;
}

export async function scottyUpload(
  auth,
  { data, mimeType, filename = 'file.bin', timeoutMs = 60000, signal, origin = PROTO.origin },
) {
  const buf = Buffer.isBuffer(data) ? data : Buffer.from(data);
  if (!buf.length) throw new Error(`Cannot upload empty payload (${filename}).`);
  if (!auth?.cookie) throw new AuthExpiredError('Missing cookie for Scotty upload.');
  const normMime = String(mimeType || 'application/octet-stream').split(';')[0].trim().toLowerCase();
  const acctHash = createHash('sha256').update(String(auth.gaiaId || auth.email || auth.cookie)).digest('hex').slice(0, 16);
  const dataHash = createHash('sha256').update(buf).digest('hex');
  const cacheKey = `${acctHash}:${dataHash}:${normMime}`;
  const cached = scottyCache.get(cacheKey);
  if (cached && cached.exp > Date.now()) return cached.blobId;
  if (cached) scottyCache.delete(cacheKey);

  const effOrigin = String(origin || PROTO.origin).replace(/\/+$/, '');
  const uploadUrl = resolveUploadUrl(auth, effOrigin);
  const baseHeaders = {
    Origin: effOrigin,
    Referer: `${effOrigin}/`,
    'Push-ID': auth?.uploadFeed || PROTO.uploadFeed,
    'X-Tenant-Id': PROTO.uploadTenant,
    Cookie: auth.cookie,
    ...(auth?.uploadPctx ? { 'X-Client-Pctx': auth.uploadPctx } : {}),
  };
  const deadline = Date.now() + timeoutMs;
  const remMs = cap => Math.max(1000, Math.min(cap, deadline - Date.now()));
  const mkSig = ms => (signal ? AbortSignal.any([signal, AbortSignal.timeout(ms)]) : AbortSignal.timeout(ms));

  const initRes = await fetch(uploadUrl, {
    method: 'POST',
    headers: {
      ...baseHeaders,
      'X-Goog-Upload-Command': 'start',
      'X-Goog-Upload-Protocol': 'resumable',
      'X-Goog-Upload-Header-Content-Length': String(buf.length),
      'X-Goog-Upload-Header-Content-Type': normMime,
    },
    body: '',
    signal: mkSig(remMs(30000)),
  });
  if (initRes.status === 401 || initRes.status === 403) {
    try { await initRes.body?.cancel(); } catch { /* ignore */ }
    throw new AuthExpiredError(`Scotty upload init HTTP ${initRes.status}`, { statusCode: initRes.status });
  }
  if (!initRes.ok) {
    try { await initRes.body?.cancel(); } catch { /* ignore */ }
    throw new Error(`Scotty upload init failed (HTTP ${initRes.status}).`);
  }
  const sessionUrl = initRes.headers.get('x-goog-upload-url') || initRes.headers.get('location') || '';
  try { await initRes.body?.cancel(); } catch { /* ignore */ }
  const isLoopback = /^http:\/\/127\.0\.0\.1(?::\d+)?$/.test(effOrigin);
  if (!sessionUrl.startsWith('https://') && !(isLoopback && sessionUrl.startsWith(`${effOrigin}/`))) {
    throw new Error('Scotty upload init returned an invalid upload URL.');
  }

  const chunkSize = 2 * 1024 * 1024;
  let finalRes = null;
  let finalText = '';
  for (let offset = 0; offset < buf.length; offset += chunkSize) {
    const end = Math.min(offset + chunkSize, buf.length);
    const cmd = end >= buf.length ? 'upload, finalize' : 'upload';
    const res = await fetch(sessionUrl, {
      method: 'POST',
      headers: {
        ...baseHeaders,
        'X-Goog-Upload-Command': cmd,
        'X-Goog-Upload-Offset': String(offset),
        'Content-Type': normMime,
      },
      body: buf.subarray(offset, end),
      signal: mkSig(remMs(timeoutMs)),
    });
    finalText = await res.text();
    if (res.status === 401 || res.status === 403) {
      throw new AuthExpiredError(`Scotty chunk HTTP ${res.status}`, { statusCode: res.status });
    }
    if (!res.ok) throw new Error(`Scotty upload chunk failed (HTTP ${res.status}).`);
    finalRes = res;
    if (res.headers.get('x-goog-upload-status')?.toLowerCase() === 'final') break;
  }

  let blobId = (
    finalRes?.headers.get('x-goog-upload-header-blob-id') ||
    finalRes?.headers.get('x-goog-upload-blob-id') ||
    finalRes?.headers.get('x-goog-upload-id') ||
    ''
  ).trim();
  if (!blobId && finalText.trim()) {
    const trimmed = finalText.trim();
    const ct = finalRes?.headers.get('content-type') || '';
    if (/^\s*</.test(trimmed)) {
      throw new Error('Scotty upload returned HTML instead of a blobId.');
    }
    try {
      const parsed = JSON.parse(trimmed);
      blobId = String(parsed.blobId || parsed.scottyBlobId || parsed.blob_ref || parsed.blobRef || parsed.id || '').trim();
    } catch {
      // Google Scotty UploadServer returns text/html for plain /contrib_service/... blob paths.
      if (/text\/html/i.test(ct) && !/^\/[A-Za-z0-9._\-/]+$/.test(trimmed)) {
        throw new Error('Scotty upload returned HTML instead of a blobId.');
      }
      blobId = trimmed;
    }
  }
  if (!blobId) throw new Error('Scotty upload completed without returning a blobId.');

  const now = Date.now();
  if (scottyCache.size >= SCOTTY_CACHE_MAX) {
    for (const [k, v] of scottyCache) {
      if (v.exp <= now) scottyCache.delete(k);
    }
    while (scottyCache.size >= SCOTTY_CACHE_MAX) scottyCache.delete(scottyCache.keys().next().value);
  }
  scottyCache.set(cacheKey, { blobId, exp: now + SCOTTY_TTL_MS });
  return blobId;
}
