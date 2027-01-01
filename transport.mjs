import { createHash, randomUUID } from 'node:crypto';
import http from 'node:http';
import { canonicalCookie } from './auth.mjs';
import {
  AUTH_ERROR_CODES,
  CARD_STYLE,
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
  isAutoApprovablePermissionCard,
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

const normFp = a => (a?.cookie ? `${String(a.authuser || '0').trim() || '0'}:${canonicalCookie(a.cookie)}` : '');

// Per-RPC bounded recovery: infinite new-cookie rotations, max 1 same-cookie retry, zero global poisoning.
async function callWithAuth(authOrSource, fn, signal) {
  if (typeof authOrSource?.get !== 'function') return fn(authOrSource);
  let cur = authOrSource.get();
  const seenVersions = new Set();
  const failedFps = new Set();
  let sameFpRetries = 0;
  for (;;) {
    const curFp = normFp(cur);
    if (cur) seenVersions.add(`${curFp}|${cur.updatedAt || 0}`);
    try {
      return await fn(cur);
    } catch (err) {
      if (!(err instanceof AuthExpiredError) || signal?.aborted) throw err;
      const next = await authOrSource.recover(cur, signal);
      if (!next || signal?.aborted) throw err;
      const nextFp = normFp(next);
      if (seenVersions.has(`${nextFp}|${next.updatedAt || 0}`)) throw err;
      if (nextFp && nextFp === curFp) {
        if (++sameFpRetries > 1) throw err;
      } else {
        if (nextFp && failedFps.has(nextFp)) throw err;
        if (curFp) failedFps.add(curFp);
        sameFpRetries = 0;
      }
      cur = next;
    }
  }
}

const xsrfCache = new Map();

function xsrfCacheKey(auth, effOrigin) {
  const au = String(auth?.authuser || '0').trim() || '0';
  const prefix = resolveRpcPrefix(auth);
  const acct = createHash('sha256').update(String(auth?.cookie || '')).digest('hex').slice(0, 16);
  return `${effOrigin}:${au}:${prefix}:${acct}`;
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
  const tok = parseValidXsrfToken(await res.text(), res.headers.get('content-type') || '');
  if (!tok) {
    throw new AuthExpiredError('XSRF refresh returned invalid token', { statusCode: 401 });
  }
  if (auth && typeof auth === 'object') auth.graphqlXsrf = tok;
  if (auth?.cookie) {
    const key = xsrfCacheKey(auth, effOrigin);
    if (xsrfCache.size >= 64 && !xsrfCache.has(key)) xsrfCache.delete(xsrfCache.keys().next().value);
    xsrfCache.set(key, { from: prevXsrf, token: tok });
  }
  return tok;
}

async function graphqlPost(
  url,
  body,
  auth,
  { extHeader = '', origin = PROTO.origin, timeoutMs = 20_000, signal, preSendSignal, onDispatch, onDispatchReset } = {},
) {
  const effOrigin = String(origin).replace(/\/+$/, '');
  const authuser = String(auth?.authuser || '0').trim() || '0';
  const deadline = Date.now() + timeoutMs;
  const rem = () => Math.max(1000, deadline - Date.now());
  const checkPreSend = () => {
    if (preSendSignal?.aborted) throw (preSendSignal.reason instanceof Error ? preSendSignal.reason : new Error('aborted'));
    if (signal?.aborted) throw (signal.reason instanceof Error ? signal.reason : new Error('aborted'));
  };
  const preSignal = () => {
    const list = [signal, preSendSignal].filter(Boolean);
    return list.length > 1 ? AbortSignal.any(list) : list[0];
  };
  const send = xsrf => {
    const reqSignal = signal
      ? AbortSignal.any([signal, AbortSignal.timeout(rem())])
      : AbortSignal.timeout(rem());
    return fetch(url, {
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
    });
  };
  checkPreSend();
  const diskXsrf = auth?.graphqlXsrf || '';
  const cached = auth?.cookie ? xsrfCache.get(xsrfCacheKey(auth, effOrigin)) : null;
  let xsrf = cached && (!diskXsrf || cached.from === diskXsrf) ? cached.token : diskXsrf;
  if (!xsrf) xsrf = await refreshXsrfToken(auth, { origin: effOrigin, timeoutMs: rem(), signal: preSignal(), prevXsrf: diskXsrf });
  checkPreSend();
  onDispatch?.();
  let res = await send(xsrf);
  if (res.status === 400) {
    try { await res.body?.cancel(); } catch { /* ignore */ }
    onDispatchReset?.();
    checkPreSend();
    xsrf = await refreshXsrfToken(auth, { origin: effOrigin, timeoutMs: rem(), signal: preSignal(), prevXsrf: diskXsrf });
    checkPreSend();
    onDispatch?.();
    res = await send(xsrf);
  }
  if (res.status === 401 || res.status === 403) {
    try { await res.body?.cancel(); } catch { /* ignore */ }
    onDispatchReset?.();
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
    remyMetadata = null,
    turnId = randomUUID(),
    timeoutMs = 30_000,
    resumeTokenWaitMs = 1500,
    signal,
    cancelSignal,
    origin = PROTO.origin,
    locale = auth?.locale || 'en-US',
    timezone,
    onDispatch,
    onDispatchReset,
    onResumeToken,
    onRouted,
  },
) {
  if (signal?.aborted) throw (signal.reason instanceof Error ? signal.reason : new Error('aborted'));
  if (cancelSignal?.aborted) throw (cancelSignal.reason instanceof Error ? cancelSignal.reason : new Error('aborted'));
  const effOrigin = String(origin).replace(/\/+$/, '');
  const { gqlSubscribeUrl } = buildRpcEndpoints(resolveRpcPrefix(auth), effOrigin);
  const { body } = buildSubscribeBody({ prompt, turnId, auth, modelSpec, identifiers, attachments, remyMetadata });
  const isSubagentApproval = Boolean(remyMetadata?.subagentConversationId);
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
    onDispatch,
    onDispatchReset,
  });
  if (!res.ok) {
    const txt = (await res.text().catch(() => '')).slice(0, 240);
    throw new Error(`executeSubscription HTTP ${res.status}: ${txt}`);
  }
  if (/text\/html/i.test(res.headers.get('content-type') || '')) {
    try { await res.body?.cancel(); } catch { /* ignore */ }
    onDispatchReset?.();
    throw new AuthExpiredError('executeSubscription returned HTML login page.', { statusCode: 401 });
  }
  if (!res.body) throw new Error('executeSubscription returned an empty response body.');

  const parentRequestId = identifiers.parentRequestId || '';
  const parentResponseId = identifiers.parentResponseId || '';
  const provisionalResponseIds = new Set(parentResponseId ? [parentResponseId] : []);
  const state = {
    phase: '',
    turnConversationId: '',
    conversationId: identifiers.conversationId || '',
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
  let routedEmitted = false;
  let resumeEmitted = false;
  let routedTimer = null;
  const parser = createJsonObjectStreamParser();

  const applyObjects = objs => {
    for (const obj of objs) {
      const snap = extractFrameSnapshot(obj, state.conversationId);
      if (snap.phase) state.phase = snap.phase;
      if (snap.conversationId) {
        state.turnConversationId = snap.conversationId;
        state.conversationId = snap.conversationId;
      }
      if (snap.resumeToken) {
        state.resumeToken = snap.resumeToken;
        if (!resumeEmitted) {
          resumeEmitted = true;
          onResumeToken?.(snap.resumeToken);
        }
      }
      const isNewReq = Boolean(snap.requestId && snap.requestId !== parentRequestId && state.turnConversationId);
      if (isNewReq && !state.rootRequestId) {
        state.rootRequestId = snap.requestId;
        state.requestId = snap.requestId;
      } else if (state.rootRequestId && snap.requestId && snap.requestId !== parentRequestId) {
        state.requestId = snap.requestId;
      }

      if (!state.rootRequestId) {
        if (snap.responseId) provisionalResponseIds.add(snap.responseId);
      } else {
        const isProvisionalResp = Boolean(snap.responseId && provisionalResponseIds.has(snap.responseId));
        if (!isProvisionalResp) {
          if (snap.responseId) state.responseId = snap.responseId;
          if (snap.text) state.text = snap.text;
          if (snap.modelAttributionName) state.actualRaw.modelAttributionName = snap.modelAttributionName;
          if (snap.resolvedModeCategory) state.actualRaw.resolvedModeCategory = snap.resolvedModeCategory;
          if (snap.thinkingLevel) state.actualRaw.thinkingLevel = snap.thinkingLevel;
          if (snap.blockingCard) {
            state.blockingCard = snap.blockingCard;
            state.done = true;
          }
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
      const emitRouted = () => {
        if (routedEmitted) return;
        routedEmitted = true;
        onRouted?.({
          conversationId: state.turnConversationId,
          rootRequestId: state.rootRequestId,
          requestId: state.requestId || state.rootRequestId,
          responseId: state.responseId,
          resumeToken: state.resumeToken,
          clientTurnId: turnId,
        });
      };
      if (snap.phase === 'FAILED' || snap.phase === 'STOPPED') {
        state.done = true;
      } else if (isSubagentApproval && snap.phase === 'HANDED_OFF' && state.turnConversationId && !snap.errors.length) {
        state.done = true;
        emitRouted();
      } else if (PROTO.terminalPhases.has(snap.phase) && state.rootRequestId && state.text.trim()) {
        state.done = true;
      }
      if (state.turnConversationId && state.rootRequestId && state.phase !== 'FAILED') emitRouted();
    }
  };

  const buildResult = aborted => ({
    aborted,
    done: aborted ? false : state.done,
    phase: state.phase,
    conversationId: state.turnConversationId || state.conversationId,
    rootRequestId: state.rootRequestId,
    requestId: state.requestId || state.rootRequestId,
    responseId: state.responseId,
    resumeToken: state.resumeToken,
    clientTurnId: turnId,
    text: state.text,
    errors: state.errors,
    blockingCard: state.blockingCard,
    actual: computeActualAttribution(modelSpec, state.actualRaw),
  });

  const reader = res.body.getReader();
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) {
        applyObjects(parser.end());
        break;
      }
      applyObjects(parser.push(value));
      // Finish the current chunk before aborting so co-located errors/fast completions are never missed.
      const routed = Boolean(state.turnConversationId && state.rootRequestId);
      if (authErr || state.done || (routed && (state.resumeToken || resumeTokenWaitMs <= 0))) {
        subAbort.abort('routed');
        break;
      }
      if (routed && !routedTimer && resumeTokenWaitMs > 0) {
        routedTimer = setTimeout(() => subAbort.abort('routed'), resumeTokenWaitMs);
        routedTimer.unref?.();
      }
    }
  } catch (err) {
    if (!subAbort.signal.aborted) {
      if (signal?.aborted || cancelSignal?.aborted) return buildResult(true);
      // Preserve authErr over subsequent stream read errors; once routed, hand transient resets off to pollTurn.
      if (!authErr && !(state.turnConversationId && state.rootRequestId)) throw err;
    }
  } finally {
    clearTimeout(routedTimer);
    try { await reader.cancel(); } catch { /* ignore */ }
  }

  if (state.phase === 'STOPPED') return buildResult(false);
  if (authErr) throw authErr;
  if (signal?.aborted || cancelSignal?.aborted) return buildResult(true);
  if (!state.done && (!state.turnConversationId || !state.rootRequestId)) {
    throw new Error('executeSubscription ended before routing (missing conversationId or requestId).');
  }

  return buildResult(false);
}

export async function stopTurn(authOrSource, resumeToken, { origin = PROTO.origin, timeoutMs = 10_000, signal } = {}) {
  const token = String(resumeToken || '').trim();
  if (!token) return { stopped: false };
  const effOrigin = String(origin).replace(/\/+$/, '');
  const body = JSON.stringify({
    querySignature: PROTO.gqlStopSignature,
    variables: { input: { resumeToken: token, partialResponseAlreadyPresented: true } },
  });
  return callWithAuth(
    authOrSource,
    async cur => {
      const { gqlQueryUrl } = buildRpcEndpoints(resolveRpcPrefix(cur), effOrigin);
      const res = await graphqlPost(gqlQueryUrl, body, cur, { origin: effOrigin, timeoutMs, signal });
      if (!res.ok) {
        try { await res.body?.cancel(); } catch { /* ignore */ }
        return { stopped: false, status: res.status };
      }
      if (/text\/html/i.test(res.headers.get('content-type') || '')) {
        try { await res.body?.cancel(); } catch { /* ignore */ }
        throw new AuthExpiredError('stopGeneration returned HTML login page.', { statusCode: 401 });
      }
      const raw = await res.json().catch(() => null);
      const list = Array.isArray(raw) ? raw : [raw];
      for (const x of list) {
        const errs = [
          ...(Array.isArray(x?.errors) ? x.errors : []),
          ...(x?.error ? [x.error] : []),
        ];
        for (const e of errs) {
          const code = formatErrorCode(typeof e === 'string' ? { message: e } : e);
          if (AUTH_ERROR_CODES.has(code)) {
            throw new AuthExpiredError(`stopGeneration error code=${code}: ${e?.message || ''}`, { statusCode: 401 });
          }
        }
      }
      return { stopped: list.some(x => x?.data?.stopGeneration?.stopped === true), status: res.status };
    },
    signal,
  );
}

const MAX_AUTO_APPROVALS = 10;
const FALLBACK_BLOCKED_CARD = {
  kind: 'blocked',
  title: 'Action required',
  summary: 'Gemini requires user confirmation or input in the web UI.',
};

function mergeCoords(prev, next = {}) {
  return {
    ...prev,
    ...(next.conversationId ? { conversationId: next.conversationId } : {}),
    ...(next.rootRequestId ? { rootRequestId: next.rootRequestId } : {}),
    ...(next.requestId ? { requestId: next.requestId } : {}),
    ...(next.responseId ? { responseId: next.responseId } : {}),
    ...(next.resumeToken ? { resumeToken: next.resumeToken } : {}),
    ...(next.clientTurnId ? { clientTurnId: next.clientTurnId } : {}),
  };
}

function replaceCoords(fallbackCid, next) {
  return {
    conversationId: next.conversationId || fallbackCid,
    rootRequestId: next.rootRequestId,
    requestId: next.requestId || next.rootRequestId,
    responseId: next.responseId || '',
    resumeToken: next.resumeToken || '',
    clientTurnId: next.clientTurnId || '',
  };
}

function getCardKey(card, conversationId, requestId) {
  if (card.uri) return card.uri;
  const targetCid = card.subagentCid || conversationId;
  const targetReqId = card.subagentCid ? (card.subagentTurnId || card.originRequestId || '') : requestId;
  return `${targetCid}:${targetReqId}:${card.title}:${card.summary || ''}`;
}

function isTransientApprovalError(err) {
  return /executeSubscription HTTP (?:429|502|503|504)\b/.test(err?.message || '');
}

async function submitTurnWithAuth(authOrSource, params, callbacks = {}) {
  const {
    prompt = '',
    modelSpec = {},
    identifiers = {},
    attachments = [],
    remyMetadata = null,
    timeoutMs = 30_000,
    resumeTokenWaitMs = 1500,
    signal,
    cancelSignal,
    origin = PROTO.origin,
    locale,
    timezone,
  } = params;
  let coords = {
    conversationId: identifiers.conversationId || '',
    rootRequestId: identifiers.rootRequestId || identifiers.requestId || '',
    requestId: identifiers.requestId || '',
    responseId: identifiers.responseId || '',
    resumeToken: identifiers.resumeToken || '',
    clientTurnId: identifiers.clientTurnId || '',
  };
  const submitSignal = cancelSignal && signal
    ? AbortSignal.any([signal, cancelSignal])
    : (signal || cancelSignal);
  let routedInAttempt = false;
  const sub = await callWithAuth(
    authOrSource,
    async cur => {
      // Never duplicate-POST executeSubscription if a prior attempt already routed before throwing AuthExpiredError.
      if (routedInAttempt) return null;
      return submitTurn(cur, {
        prompt, modelSpec, identifiers, attachments, remyMetadata,
        timeoutMs, resumeTokenWaitMs, signal, cancelSignal, origin,
        locale: locale ?? cur?.locale ?? 'en-US',
        timezone,
        onDispatch: callbacks.onDispatch,
        onDispatchReset: callbacks.onDispatchReset,
        onResumeToken: tok => {
          coords.resumeToken = tok;
          callbacks.onResumeToken?.(tok);
        },
        onRouted: routedCoords => {
          routedInAttempt = true;
          coords = mergeCoords(coords, routedCoords);
          callbacks.onRouted?.(coords);
        },
      });
    },
    submitSignal,
  );
  if (sub) coords = mergeCoords(coords, sub);
  return { sub, coords };
}

async function fetchHnvqhb(authOrSource, conversationId, parseOpts, { origin, deadline, singleProbe = false, signal }) {
  const inner = JSON.stringify([conversationId, 10, null, 1, [0], [4], null, 1]);
  return callWithAuth(
    authOrSource,
    async cur => {
      const curRem = deadline - Date.now();
      const out = await batchexecutePost('hNvQHb', inner, cur, {
        origin,
        timeoutMs: Math.min(20_000, Math.max(1000, curRem > 0 ? curRem : (singleProbe ? 10_000 : 1000))),
        signal,
      });
      if (out.res.status === 401 || out.res.status === 403) {
        throw new AuthExpiredError(`hNvQHb HTTP ${out.res.status}`, { statusCode: out.res.status, routed: true });
      }
      if (!out.res.ok) return { res: out.res, parsed: null };
      const p = parseHnvqhbResponse(out.rawText, parseOpts);
      if (p.authExpired) {
        throw new AuthExpiredError(`hNvQHb auth expired (${p.errorCode || 'login_redirect'})`, {
          statusCode: 401,
          routed: true,
        });
      }
      return { res: out.res, parsed: p };
    },
    signal,
  );
}

async function collectBlockingCards(authOrSource, t, { turnCid, approved, origin, deadline, signal }) {
  const cards = [...(t.blockingCards || (t.blockingCard ? [t.blockingCard] : []))];
  const nonApprovable = cards.find(c => !approved.has(getCardKey(c, turnCid, t.requestId)) && !isAutoApprovablePermissionCard(c));
  if (nonApprovable) return { cards, immediate: nonApprovable, transientCids: [] };

  const unapprovedSubCids = new Set(
    cards
      .filter(c => c.subagentCid && !approved.has(getCardKey(c, turnCid, t.requestId)))
      .map(c => c.subagentCid),
  );
  const toFetch = (t.blockedSubagentCids || []).filter(cid => !unapprovedSubCids.has(cid));
  if (!toFetch.length) return { cards, immediate: null, transientCids: [] };

  const fetched = await Promise.all(toFetch.map(async subCid => {
    try {
      const out = await fetchHnvqhb(authOrSource, subCid, { latest: true }, { origin, deadline, signal });
      if (out.res.status === 429 || out.res.status >= 500 || out.parsed?.rpcError) return { subCid, transient: true };
      if (!out.res.ok || !out.parsed?.turn) return { subCid, failed: true };
      return { subCid, turn: out.parsed.turn };
    } catch (err) {
      if (err instanceof AuthExpiredError || signal?.aborted) throw err;
      return { subCid, transient: true };
    }
  }));

  const transientCids = [];
  for (const item of fetched) {
    if (item.transient) { transientCids.push(item.subCid); continue; }
    if (item.failed) {
      return {
        cards,
        immediate: {
          kind: 'blocked',
          title: 'Action required',
          summary: `Blocked subagent ${item.subCid} could not be inspected.`,
          subagentCid: item.subCid,
        },
        transientCids,
      };
    }
    for (const c of item.turn.blockingCards || []) {
      if (c.subagentCid) { cards.push(c); continue; }
      const subTurnId = c.originRequestId || item.turn.requestId;
      cards.push({ ...c, subagentCid: item.subCid, ...(subTurnId ? { subagentTurnId: subTurnId } : {}) });
    }
  }
  return { cards, immediate: null, transientCids };
}

export async function pollTurn(
  authOrSource,
  {
    conversationId,
    rootRequestId = '',
    requestId = '',
    responseId = '',
    clientTurnId = '',
    handedOff = false,
    autoApprovePermissions = false,
    modelSpec = {},
    timeoutMs = 7_200_000,
    graceMs = 30_000,
    resumeTokenWaitMs = 1500,
    pollIntervalMs,
    signal,
    cancelSignal,
    origin = PROTO.origin,
  },
  { onProgress, onReanchor, onApprovalDispatch, onApprovalDispatchReset } = {},
) {
  const effOrigin = String(origin).replace(/\/+$/, '');
  const singleProbe = timeoutMs <= 0;
  const deadline = Date.now() + timeoutMs;
  let anchorReqId = rootRequestId || requestId;
  let curResponseId = responseId;
  let curClientTurnId = clientTurnId;
  let curHandedOff = handedOff;
  const minBackoff = pollIntervalMs ?? 2000;
  const maxBackoff = pollIntervalMs ?? 15_000;
  let backoff = minBackoff;
  let graceSince = null;
  let graceKey = '';
  let rpcErrSince = null;
  let lastText = '';
  let lastTurn = null;
  const supersededReqIds = new Set();
  const approved = new Map(); // cardKey -> { at, subCid, hasUri }
  let totalAutoApprovals = 0;
  let probed = false;

  const lastApprovedAt = subCid => {
    let latest = -1;
    for (const entry of approved.values()) {
      if (entry.subCid === subCid && entry.at > latest) latest = entry.at;
    }
    return latest;
  };

  const reanchor = nextCoords => {
    anchorReqId = nextCoords.rootRequestId;
    curResponseId = nextCoords.responseId || '';
    curClientTurnId = nextCoords.clientTurnId || '';
    lastText = '';
    lastTurn = null;
    graceSince = null;
    graceKey = '';
    backoff = minBackoff;
    supersededReqIds.clear();
    onReanchor?.(nextCoords);
  };

  while (!signal?.aborted) {
    const rem = deadline - Date.now();
    if (probed && rem <= 0) {
      return {
        done: false,
        timedOut: true,
        aborted: false,
        conversationId,
        rootRequestId: anchorReqId,
        requestId: lastTurn?.requestId || anchorReqId,
        responseId: lastTurn?.responseId || curResponseId,
        text: lastText,
        thoughtHeaders: lastTurn?.thoughtHeaders || [],
        blockingCard: null,
        hasRunningSubcards: Boolean(lastTurn?.hasRunningSubcards),
        actual: computeActualAttribution(modelSpec, lastTurn || {}),
      };
    }
    probed = true;
    let res, parsed;
    try {
      ({ res, parsed } = await fetchHnvqhb(
        authOrSource,
        conversationId,
        { rootReqId: anchorReqId, targetRespId: curResponseId, clientTurnId: curClientTurnId },
        { origin: effOrigin, deadline, singleProbe, signal },
      ));
    } catch (err) {
      if (signal?.aborted) break;
      if (err instanceof AuthExpiredError) throw err;
      // Retry transient network resets / per-request timeouts until overall deadline.
      backoff = maxBackoff;
      const wait = Math.min(backoff, Math.max(0, deadline - Date.now()));
      if (wait <= 0) continue;
      await abortableSleep(wait, signal);
      continue;
    }
    if (res.status === 429 || res.status >= 500) {
      backoff = maxBackoff;
      const wait = Math.min(backoff, Math.max(0, deadline - Date.now()));
      if (wait <= 0) continue;
      await abortableSleep(wait, signal);
      continue;
    }
    if (!res.ok) throw new Error(`hNvQHb HTTP ${res.status}`);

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
          responseId: lastTurn?.responseId || curResponseId,
          text: lastText,
          thoughtHeaders: lastTurn?.thoughtHeaders || [],
          blockingCard: null,
          hasRunningSubcards: Boolean(lastTurn?.hasRunningSubcards),
          actual: computeActualAttribution(modelSpec, lastTurn || {}),
        };
      }
    } else {
      rpcErrSince = null;
    }
    if (parsed.turn) {
      const t = parsed.turn;
      const turnChanged = Boolean(lastTurn && t.requestId && t.requestId !== lastTurn.requestId);
      // Skip stale replica snapshots reverting to an already-superseded earlier turn or ancestor.
      if (!(turnChanged && supersededReqIds.has(t.requestId))) {
        for (const id of t.ancestorReqIds || []) supersededReqIds.add(id);
        if (turnChanged) {
          if (lastTurn.requestId) supersededReqIds.add(lastTurn.requestId);
          lastTurn = t;
          lastText = t.text;
          backoff = minBackoff;
          graceSince = null;
          graceKey = '';
        } else {
          const grew = t.text.length > lastText.length;
          lastTurn = t;
          if (t.text) lastText = t.text;
          if (grew) backoff = minBackoff;
        }
        const isTerminal = Boolean(t.completeFlag || t.candStatus === 2);
        const hasText = Boolean(t.text.trim());
        const finish = extra => ({
          done: true,
          aborted: false,
          timedOut: false,
          conversationId: t.conversationId || conversationId,
          rootRequestId: t.rootRequestId || anchorReqId,
          requestId: t.requestId || anchorReqId,
          responseId: t.responseId || curResponseId,
          text: t.text,
          thoughtHeaders: t.thoughtHeaders,
          blockingCard: t.blockingCard,
          hasRunningSubcards: Boolean(t.hasRunningSubcards),
          actual: computeActualAttribution(modelSpec, t),
          ...extra,
        });

        onProgress?.({
          phase: t.hasOpenSubcards ? 'RUNNING' : 'POLLING',
          requestId: t.requestId,
          responseId: t.responseId,
          thoughtHeaders: t.thoughtHeaders,
          textPreview: lastText.slice(-240),
          outputChars: lastText.length,
        });

        const waitGrace = key => {
          if (graceKey !== key || graceSince === null) {
            graceKey = key;
            graceSince = Date.now();
          }
          return Date.now() - graceSince >= graceMs;
        };

        const approveCard = async (card, key, turnCid, turnReqId) => {
          if (Date.now() >= deadline) return { outcome: 'deadline' };
          if (totalAutoApprovals >= MAX_AUTO_APPROVALS) return { outcome: 'stop', card };
          const isSubagent = Boolean(card.subagentCid && card.subagentCid !== turnCid);
          const parentRequestId = card.originRequestId || t.requestId;
          const parentResponseId = card.originResponseId || t.responseId;
          const identifiers = isSubagent
            ? { conversationId: card.subagentCid }
            : {
                conversationId: turnCid,
                ...(parentRequestId && parentResponseId ? { parentRequestId, parentResponseId } : {}),
              };
          const remyMetadata = isSubagent
            ? { subagentConversationId: card.subagentCid, ...(card.subagentTurnId ? { subagentTurnId: card.subagentTurnId } : {}) }
            : null;
          const prevAnchor = anchorReqId;
          let reanchoredCoords = null;
          const isValidRootReq = rid => Boolean(rid && rid !== prevAnchor && rid !== turnReqId);
          const applyRootReanchor = coords => {
            if (isSubagent || !isValidRootReq(coords.rootRequestId)) return;
            const first = !reanchoredCoords;
            reanchoredCoords = replaceCoords(turnCid, coords);
            if (first) reanchor(reanchoredCoords);
            else onReanchor?.(reanchoredCoords);
          };

          let subRes;
          try {
            subRes = await submitTurnWithAuth(
              authOrSource,
              {
                prompt: card.approveQuery,
                modelSpec,
                identifiers,
                remyMetadata,
                timeoutMs: Math.min(30_000, Math.max(1000, deadline - Date.now())),
                resumeTokenWaitMs,
                signal,
                cancelSignal,
                origin: effOrigin,
              },
              {
                onDispatch: isSubagent ? undefined : onApprovalDispatch,
                onDispatchReset: isSubagent ? undefined : onApprovalDispatchReset,
                onRouted: applyRootReanchor,
                onResumeToken: tok => {
                  if (!isSubagent && reanchoredCoords) {
                    reanchoredCoords = { ...reanchoredCoords, resumeToken: tok };
                    onReanchor?.(reanchoredCoords);
                  }
                },
              },
            );
          } catch (err) {
            if (signal?.aborted || cancelSignal?.aborted) return { outcome: 'abort' };
            if (err instanceof AuthExpiredError) throw err;
            if (isTransientApprovalError(err) && !waitGrace(`approve:${key}`)) {
              backoff = minBackoff;
              return { outcome: 'retry' };
            }
            return { outcome: 'stop', card };
          } finally {
            if (!isSubagent) onApprovalDispatchReset?.();
          }
          if (signal?.aborted || cancelSignal?.aborted || subRes.sub?.aborted) return { outcome: 'abort' };
          const { sub, coords: nextCoords } = subRes;
          if (sub?.errors?.length || sub?.phase === 'FAILED' || (isSubagent && sub?.phase === 'STOPPED')) {
            return { outcome: 'stop', card };
          }
          if (!isSubagent) {
            if (!reanchoredCoords && isValidRootReq(nextCoords.rootRequestId)) {
              applyRootReanchor(nextCoords);
            } else if (reanchoredCoords) {
              const merged = mergeCoords(reanchoredCoords, {
                ...(isValidRootReq(nextCoords.requestId) ? { requestId: nextCoords.requestId } : {}),
                ...(nextCoords.responseId ? { responseId: nextCoords.responseId } : {}),
                ...(nextCoords.resumeToken ? { resumeToken: nextCoords.resumeToken } : {}),
              });
              if (
                merged.requestId !== reanchoredCoords.requestId ||
                merged.responseId !== reanchoredCoords.responseId ||
                merged.resumeToken !== reanchoredCoords.resumeToken
              ) {
                reanchoredCoords = merged;
                if (merged.responseId) curResponseId = merged.responseId;
                onReanchor?.(reanchoredCoords);
              }
            }
            if (!reanchoredCoords) return { outcome: 'stop', card };
          }

          totalAutoApprovals++;
          approved.set(key, { at: Date.now(), subCid: isSubagent ? card.subagentCid : '', hasUri: Boolean(card.uri) });
          backoff = minBackoff;
          graceSince = null;
          graceKey = '';
          if (isSubagent) return { outcome: 'continue' };

          curHandedOff = sub?.phase === 'HANDED_OFF';
          if (sub?.done) {
            const base = {
              conversationId: reanchoredCoords.conversationId,
              rootRequestId: reanchoredCoords.rootRequestId,
              requestId: reanchoredCoords.requestId,
              responseId: reanchoredCoords.responseId,
              text: sub.text || '',
              thoughtHeaders: [],
              hasRunningSubcards: false,
              actual: sub.actual,
            };
            if (sub.phase === 'STOPPED') return { outcome: 'finish', extra: { ...base, blockingCard: null, stopped: true } };
            if (sub.blockingCard) {
              if (!isAutoApprovablePermissionCard(sub.blockingCard) || totalAutoApprovals >= MAX_AUTO_APPROVALS) {
                return { outcome: 'finish', extra: { ...base, blockingCard: sub.blockingCard } };
              }
              curHandedOff = true;
            } else if (sub.text?.trim()) {
              return { outcome: 'finish', extra: { ...base, blockingCard: null, emptyResponse: false } };
            }
          }
          return { outcome: 'reanchored' };
        };

        if (t.isStopped) return finish({ stopped: true });
        if (!t.hasBlocked) {
          for (const [k, v] of approved) if (!v.hasUri) approved.delete(k);
        }
        if (t.hasBlocked) {
          if (!autoApprovePermissions) return finish({ blockingCard: t.blockingCard || FALLBACK_BLOCKED_CARD });
          const turnCid = t.conversationId || conversationId;
          const turnReqId = t.requestId || anchorReqId;
          const { cards, immediate, transientCids } = await collectBlockingCards(
            authOrSource, t, { turnCid, approved, origin: effOrigin, deadline, signal },
          );
          if (signal?.aborted) break;
          if (immediate) return finish({ blockingCard: immediate });

          const seenKeys = new Set();
          const pending = [];
          const waiting = [];
          for (const c of cards) {
            const key = getCardKey(c, turnCid, turnReqId);
            if (seenKeys.has(key)) continue;
            seenKeys.add(key);
            if (approved.has(key)) {
              if (c.kind === 'action_card' && c.cardStyle === CARD_STYLE.PERMISSION) {
                waiting.push({ card: c, key });
                continue;
              }
              return finish({ blockingCard: c });
            }
            if (!isAutoApprovablePermissionCard(c)) return finish({ blockingCard: c });
            pending.push({ card: c, key });
          }

          if (pending.length) {
            pending.sort((a, b) => Number(!a.card.subagentCid) - Number(!b.card.subagentCid));
            let nextAction = '';
            for (const { card, key } of pending) {
              const step = await approveCard(card, key, turnCid, turnReqId);
              if (step.outcome === 'abort') { nextAction = 'abort'; break; }
              if (step.outcome === 'stop') return finish({ blockingCard: step.card });
              if (step.outcome === 'finish') return finish(step.extra);
              if (step.outcome === 'reanchored' || step.outcome === 'deadline' || step.outcome === 'retry') {
                nextAction = step.outcome;
                break;
              }
            }
            if (nextAction === 'abort' || signal?.aborted) break;
            if (nextAction === 'reanchored' || nextAction === 'deadline') continue;
          } else if (transientCids.length) {
            if (waitGrace(`inspect:${[...transientCids].sort().join(',')}`)) {
              return finish({
                blockingCard: {
                  ...FALLBACK_BLOCKED_CARD,
                  summary: `Blocked subagent(s) ${transientCids.join(', ')} could not be inspected.`,
                },
              });
            }
          } else if (!cards.length) {
            const blockedCids = t.blockedSubagentCids || [];
            const now = Date.now();
            const withinGrace = blockedCids.length > 0 && blockedCids.every(cid => {
              const at = lastApprovedAt(cid);
              return at >= 0 && now - at < graceMs;
            });
            if (!withinGrace) return finish({ blockingCard: FALLBACK_BLOCKED_CARD });
          } else {
            const now = Date.now();
            const expired = waiting.find(w => {
              const since = Math.max(approved.get(w.key)?.at ?? now, w.card.subagentCid ? lastApprovedAt(w.card.subagentCid) : -1);
              return now - since >= graceMs;
            });
            if (expired) return finish({ blockingCard: expired.card });
          }
        } else if (t.hasOpenSubcards) {
          graceSince = null;
          graceKey = '';
        } else if (isTerminal && hasText) {
          // Wait graceMs for cloud to mount a synthesis continuation turn after subcards or HANDED_OFF root turn.
          if (t.curHasSubcards || (curHandedOff && t.isRootTurn)) {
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
    responseId: lastTurn?.responseId || curResponseId,
    text: lastText,
    thoughtHeaders: lastTurn?.thoughtHeaders || [],
    blockingCard: null,
    hasRunningSubcards: Boolean(lastTurn?.hasRunningSubcards),
    actual: computeActualAttribution(modelSpec, lastTurn || {}),
  };
}

export async function executeTurn(authOrSource, params, callbacks = {}) {
  const {
    prompt = '',
    modelSpec = {},
    identifiers = {},
    attachments = [],
    takeover = false,
    autoApprovePermissions = false,
    timeoutMs = 7_200_000,
    graceMs = 30_000,
    resumeTokenWaitMs = 1500,
    pollIntervalMs,
    signal,
    cancelSignal,
    origin = PROTO.origin,
    locale,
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

  let sub = null;
  let deferApprovalToPoll = false;
  if (!takeover) {
    ({ sub, coords } = await submitTurnWithAuth(
      authOrSource,
      {
        prompt, modelSpec, identifiers, attachments,
        timeoutMs: Math.min(30_000, Math.max(1000, deadline - Date.now())),
        resumeTokenWaitMs, signal, cancelSignal, origin, locale, timezone,
      },
      {
        onDispatch: callbacks.onDispatch,
        onDispatchReset: callbacks.onDispatchReset,
        onResumeToken: tok => {
          coords.resumeToken = tok;
          callbacks.onResumeToken?.(tok);
        },
        onRouted: routedCoords => {
          coords = mergeCoords(coords, routedCoords);
          callbacks.onRouted?.(coords);
        },
      },
    ));
    deferApprovalToPoll = Boolean(
      sub &&
      !sub.aborted &&
      sub.done &&
      autoApprovePermissions &&
      !sub.errors?.length &&
      sub.phase !== 'FAILED' &&
      sub.phase !== 'STOPPED' &&
      isAutoApprovablePermissionCard(sub.blockingCard),
    );
    if (sub && (sub.aborted || sub.done) && !deferApprovalToPoll) return sub;
  }

  const polled = await pollTurn(
    authOrSource,
    {
      ...coords,
      handedOff: sub?.phase === 'HANDED_OFF' || deferApprovalToPoll,
      autoApprovePermissions,
      modelSpec,
      timeoutMs: Math.max(0, deadline - Date.now()),
      graceMs,
      resumeTokenWaitMs,
      pollIntervalMs,
      signal,
      cancelSignal,
      origin,
    },
    {
      onProgress: callbacks.onProgress,
      onApprovalDispatch: callbacks.onApprovalDispatch,
      onApprovalDispatchReset: callbacks.onApprovalDispatchReset,
      onReanchor: nextCoords => {
        coords = replaceCoords(coords.conversationId, nextCoords);
        callbacks.onReanchor?.(coords);
      },
    },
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
  authOrSource,
  { data, mimeType, filename = 'file.bin', timeoutMs = 60000, signal, origin = PROTO.origin },
) {
  const buf = Buffer.isBuffer(data) ? data : Buffer.from(data);
  if (!buf.length) throw new Error(`Cannot upload empty payload (${filename}).`);
  const normMime = String(mimeType || 'application/octet-stream').split(';')[0].trim().toLowerCase();
  const dataHash = createHash('sha256').update(buf).digest('hex');
  const effOrigin = String(origin || PROTO.origin).replace(/\/+$/, '');
  const deadline = Date.now() + timeoutMs;
  const remMs = cap => Math.max(1000, Math.min(cap, deadline - Date.now()));
  const mkSig = ms => (signal ? AbortSignal.any([signal, AbortSignal.timeout(ms)]) : AbortSignal.timeout(ms));

  return callWithAuth(authOrSource, async auth => {
    if (!auth?.cookie) throw new AuthExpiredError('Missing cookie for Scotty upload.');
    const acctHash = createHash('sha256').update(String(auth.gaiaId || auth.email || auth.cookie)).digest('hex').slice(0, 16);
    const cacheKey = `${acctHash}:${dataHash}:${normMime}`;
    const cached = scottyCache.get(cacheKey);
    if (cached && cached.exp > Date.now()) return cached.blobId;
    if (cached) scottyCache.delete(cacheKey);

    const uploadUrl = resolveUploadUrl(auth, effOrigin);
    const baseHeaders = {
      Origin: effOrigin,
      Referer: `${effOrigin}/`,
      'Push-ID': auth?.uploadFeed || PROTO.uploadFeed,
      'X-Tenant-Id': PROTO.uploadTenant,
      Cookie: auth.cookie,
      ...(auth?.uploadPctx ? { 'X-Client-Pctx': auth.uploadPctx } : {}),
    };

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
  }, signal);
}
