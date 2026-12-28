import { createHash } from 'node:crypto';
import http from 'node:http';
import http2 from 'node:http2';
import net from 'node:net';
import tls from 'node:tls';
import {
  PROTO,
  AUTH_ERROR_CODES,
  batchexecutePost,
  buildWebChannelPayloads,
  computeActualAttribution,
  createWebChannelFrameParser,
  extractFrameSnapshot,
  formatErrorCode,
  parseHnvqhbResponse,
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
  if (raw) {
    // Node 24+ requires snake_case / UPPER_SNAKE_CASE keys.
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

function shouldBypassProxy(hostname, noProxy) {
  if (!noProxy) return false;
  const normHost = s => {
    const low = String(s || '').trim().toLowerCase();
    const bracketed = /^\[([^\]]+)\](?::\d+)?$/.exec(low);
    if (bracketed) return bracketed[1];
    return low.split(':').length === 2 ? low.replace(/:\d+$/, '') : low;
  };
  const host = normHost(hostname);
  for (const raw of noProxy.split(',')) {
    const pat = normHost(raw);
    if (!pat) continue;
    if (pat === '*') return true;
    const clean = pat.replace(/^\./, '');
    if (host === clean || host.endsWith(`.${clean}`)) return true;
  }
  return false;
}

function createTunnelSocket(targetUrl, timeoutMs = 15000) {
  const proxyUrl = new URL(proxyState.proxy);
  const proxyPort = Number(proxyUrl.port) || (proxyUrl.protocol === 'https:' ? 443 : 80);
  const targetPort = Number(targetUrl.port) || 443;
  const authority = `${targetUrl.hostname}:${targetPort}`;
  const authHeader = proxyUrl.username || proxyUrl.password
    ? `Proxy-Authorization: Basic ${Buffer.from(`${decodeURIComponent(proxyUrl.username)}:${decodeURIComponent(proxyUrl.password)}`).toString('base64')}\r\n`
    : '';

  const stripBrackets = h => h.replace(/^\[|\]$/g, '');
  const sniOpt = h => {
    const clean = stripBrackets(h);
    return net.isIP(clean) ? {} : { servername: clean };
  };
  return new Promise((resolve, reject) => {
    let settled = false;
    let tlsSock = null;
    const sock = proxyUrl.protocol === 'https:'
      ? tls.connect({ host: stripBrackets(proxyUrl.hostname), port: proxyPort, ...sniOpt(proxyUrl.hostname) })
      : net.connect({ host: stripBrackets(proxyUrl.hostname), port: proxyPort });
    let buf = Buffer.alloc(0);
    const fail = err => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      sock.off('close', onClose);
      sock.off('data', onData);
      sock.off('error', fail);
      tlsSock?.destroy();
      sock.destroy();
      reject(err);
    };
    const timer = setTimeout(() => fail(new Error(`Proxy CONNECT/TLS timeout to ${authority}`)), timeoutMs);
    const onClose = () => fail(new Error(`Proxy closed connection during CONNECT to ${authority}`));
    sock.once('error', fail);
    sock.once('close', onClose);
    const onData = chunk => {
      buf = Buffer.concat([buf, chunk]);
      const idx = buf.indexOf('\r\n\r\n');
      if (idx === -1) {
        if (buf.length > 16384) fail(new Error('Proxy CONNECT response header too large.'));
        return;
      }
      sock.off('data', onData);
      sock.off('error', fail);
      sock.off('close', onClose);
      const statusLine = buf.subarray(0, idx).toString('latin1').split('\r\n')[0] || '';
      if (!/^HTTP\/1\.[01]\s+200\b/.test(statusLine)) {
        return fail(new Error(`Proxy CONNECT failed for ${authority}: ${statusLine}`));
      }
      tlsSock = tls.connect({
        socket: sock,
        ...sniOpt(targetUrl.hostname),
        ALPNProtocols: ['h2'],
      });
      tlsSock.once('secureConnect', () => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        tlsSock.off('error', fail);
        resolve(tlsSock);
      });
      tlsSock.once('error', fail);
    };
    sock.on('data', onData);
    sock.once(proxyUrl.protocol === 'https:' ? 'secureConnect' : 'connect', () => {
      sock.write(`CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n${authHeader}\r\n`);
    });
  });
}

export class H2Pool {
  constructor() {
    this.entries = new Map();
    this.pending = new Map();
    this.draining = new Set();
    this.closed = false;
  }

  async _open(origin) {
    if (this.closed) throw new Error('H2Pool is closed.');
    const u = new URL(origin);
    const useProxy = Boolean(proxyState.proxy) && u.protocol === 'https:' && !shouldBypassProxy(u.hostname, proxyState.noProxy);
    const tunnelSock = useProxy ? await createTunnelSocket(u) : null;
    if (this.closed) {
      tunnelSock?.destroy();
      throw new Error('H2Pool is closed.');
    }
    let session;
    try {
      session = http2.connect(origin, useProxy ? { createConnection: () => tunnelSock } : undefined);
    } catch (err) {
      tunnelSock?.destroy();
      throw err;
    }
    if (this.closed) {
      session.destroy();
      throw new Error('H2Pool is closed.');
    }
    const entry = { origin, session, active: 0, draining: false, closed: false };
    const drop = () => {
      if (this.entries.get(origin) === entry) this.entries.delete(origin);
    };
    session.on('goaway', () => {
      entry.draining = true;
      drop();
      this.draining.add(entry);
      if (entry.active === 0 && !entry.closed) {
        entry.closed = true;
        this.draining.delete(entry);
        session.close();
      }
    });
    session.on('close', () => {
      entry.closed = true;
      drop();
      this.draining.delete(entry);
    });
    session.on('error', () => {
      entry.closed = true;
      drop();
      this.draining.delete(entry);
      try { session.destroy(); } catch { /* ignore */ }
    });
    this.entries.set(origin, entry);
    return entry;
  }

  async acquire(origin) {
    while (true) {
      if (this.closed) throw new Error('H2Pool is closed.');
      let entry = this.entries.get(origin);
      if (!entry || entry.draining || entry.closed || entry.session.destroyed || entry.session.closed) {
        let p = this.pending.get(origin);
        if (!p) {
          p = this._open(origin).finally(() => this.pending.delete(origin));
          this.pending.set(origin, p);
        }
        entry = await p;
      }
      if (this.closed) throw new Error('H2Pool is closed.');
      if (entry.draining || entry.closed || entry.session.destroyed || entry.session.closed) continue;
      entry.active++;
      let released = false;
      return {
        session: entry.session,
        release: () => {
          if (released) return;
          released = true;
          entry.active = Math.max(0, entry.active - 1);
          if (entry.draining && entry.active === 0 && !entry.closed) {
            entry.closed = true;
            this.draining.delete(entry);
            try { entry.session.close(); } catch { /* ignore */ }
          }
        },
      };
    }
  }

  closeAll({ force = false } = {}) {
    this.closed = true;
    const all = [...this.entries.values(), ...this.draining];
    this.entries.clear();
    this.draining.clear();
    for (const entry of all) {
      entry.closed = true;
      try { force ? entry.session.destroy() : entry.session.close(); } catch { /* ignore */ }
    }
  }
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

async function h2Request(pool, origin, headers, body = null, { timeoutMs = 20000, signal } = {}) {
  const abortErr = () => (signal.reason instanceof Error ? signal.reason : new Error('aborted'));
  if (signal?.aborted) throw abortErr();
  const { session, release } = await pool.acquire(origin);
  if (signal?.aborted) {
    release();
    throw abortErr();
  }
  return new Promise((resolve, reject) => {
    let settled = false;
    let req = null;
    const chunks = [];
    let respHeaders = {};
    const finish = (err, res) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      signal?.removeEventListener('abort', onAbort);
      release();
      if (err) reject(err);
      else resolve(res);
    };
    const timer = setTimeout(() => {
      try { req?.close(http2.constants.NGHTTP2_CANCEL); } catch { /* ignore */ }
      finish(new Error(`HTTP/2 request timeout after ${timeoutMs}ms`));
    }, timeoutMs);
    const onAbort = () => {
      try { req?.close(http2.constants.NGHTTP2_CANCEL); } catch { /* ignore */ }
      finish(abortErr());
    };
    signal?.addEventListener('abort', onAbort, { once: true });
    if (signal?.aborted) return finish(abortErr());
    try {
      req = session.request(headers, { endStream: body == null });
    } catch (err) {
      return finish(err);
    }
    req.on('response', hdrs => { respHeaders = hdrs; });
    req.on('data', c => chunks.push(c));
    req.on('end', () => finish(null, {
      status: Number(respHeaders[':status'] || 0),
      headers: respHeaders,
      body: Buffer.concat(chunks).toString('utf8'),
    }));
    req.on('error', err => finish(err));
    req.on('close', () => finish(new Error('HTTP/2 stream closed before end')));
    if (body != null) req.end(body);
  });
}

function mergeUnique(target, items) {
  for (const x of items) {
    if (x && !target.includes(x)) target.push(x);
  }
}

export async function streamTurn(pool, auth, params, callbacks = {}) {
  const {
    prompt,
    modelSpec,
    featureMode = 'remy',
    identifiers = {},
    attachments = [],
    timeoutMs = 600_000,
    signal,
    origin = PROTO.origin,
    paHost = auth?.paHost || PROTO.paHost,
    locale = auth?.locale || 'en-US',
    timezone,
  } = params;
  const effOrigin = String(origin).replace(/\/+$/, '');
  const effPaHost = String(paHost).replace(/\/+$/, '');
  const basePath = PROTO.gqlStreamPath;
  const baseHeaders = {
    origin: effOrigin,
    referer: `${effOrigin}/`,
    ...(auth?.cookie ? { cookie: auth.cookie } : {}),
  };
  const payload = buildWebChannelPayloads({
    prompt, auth, modelSpec, featureMode, identifiers, attachments, locale, timezone, origin: effOrigin,
  });
  const baseRid = Math.floor(10000 + Math.random() * 80000);
  const deadline = Date.now() + timeoutMs;

  const hsPath = `${basePath}?VER=8&RID=${baseRid}&CVER=22&X-HTTP-Session-Id=gsessionid&%24httpHeaders=${payload.encodedInitHeaders}&t=1${payload.authuserQs}`;
  const hs = await h2Request(
    pool,
    effPaHost,
    { ':method': 'POST', ':path': hsPath, ...baseHeaders, 'content-type': 'application/x-www-form-urlencoded' },
    'count=0',
    { timeoutMs: Math.min(20000, Math.max(1000, deadline - Date.now())), signal },
  );
  if (hs.status === 401 || hs.status === 403) {
    throw new AuthExpiredError(`WebChannel handshake HTTP ${hs.status}`, { statusCode: hs.status });
  }
  const gsid = String(hs.headers['x-http-session-id'] || '').trim();
  const sidMatch = /"c","([^"]+)"/.exec(hs.body);
  const sid = sidMatch?.[1] || '';
  if (!gsid || !sid) {
    throw new Error(`WebChannel handshake failed (HTTP ${hs.status}): ${hs.body.slice(0, 240)}`);
  }
  const gsidQ = encodeURIComponent(gsid);
  const sidQ = encodeURIComponent(sid);

  const state = {
    phase: '',
    conversationId: identifiers.conversationId || '',
    requestId: '',
    responseId: '',
    text: '',
    statusUpdates: [],
    thoughtHeaders: [],
    errors: [],
    blockingCard: null,
    actualRaw: { modelAttributionName: '', resolvedModeCategory: '', thinkingLevel: '' },
    sawTerminal: false,
    sawControlStop: false,
    routedEmitted: false,
    lastAid: 0,
    sentForward: false,
  };
  let consecutiveEmptyEof = 0;
  let backoffStep = 0;
  let attempt = 0;
  let authErr = null;
  let timedOut = false;
  let reconnectRequested = false;

  const handleFrame = frame => {
    if (typeof frame.aid === 'number' && frame.aid > state.lastAid) state.lastAid = frame.aid;
    if (frame.kind === 'complete') state.sawTerminal = true;
    else if (frame.kind === 'reconnect') reconnectRequested = true;
    else if (frame.kind === 'stop' || frame.kind === 'close') state.sawControlStop = true;
    if (frame.kind !== 'event') return;

    const snap = extractFrameSnapshot(frame.event);
    callbacks.onRawFrame?.(frame.event, snap);
    if (snap.phase) state.phase = snap.phase;
    if (snap.conversationId) state.conversationId = snap.conversationId;
    if (snap.requestId) state.requestId = snap.requestId;
    if (snap.responseId) state.responseId = snap.responseId;
    if (snap.text) state.text = snap.text;
    mergeUnique(state.statusUpdates, snap.statusUpdates);
    mergeUnique(state.thoughtHeaders, snap.thoughtHeaders);
    if (snap.modelAttributionName) state.actualRaw.modelAttributionName = snap.modelAttributionName;
    if (snap.resolvedModeCategory) state.actualRaw.resolvedModeCategory = snap.resolvedModeCategory;
    if (snap.thinkingLevel) state.actualRaw.thinkingLevel = snap.thinkingLevel;
    if (snap.blockingCard) state.blockingCard = snap.blockingCard;
    if (snap.errors.length) {
      state.errors.push(...snap.errors);
      for (const e of snap.errors) {
        const code = formatErrorCode(e);
        if (AUTH_ERROR_CODES.has(code)) {
          authErr = new AuthExpiredError(`WebChannel error code=${code}: ${e.message || ''}`, {
            statusCode: 401,
            routed: state.routedEmitted,
            coords: { conversationId: state.conversationId, requestId: state.requestId, responseId: state.responseId },
          });
        }
      }
      state.sawTerminal = true;
    }
    if (!authErr && !state.routedEmitted && state.conversationId && state.requestId) {
      state.routedEmitted = true;
      callbacks.onRouted?.({ conversationId: state.conversationId, requestId: state.requestId });
    }
    if (PROTO.terminalPhases.has(snap.phase)) state.sawTerminal = true;
    callbacks.onProgress?.({
      phase: state.phase,
      statusUpdates: [...state.statusUpdates],
      thoughtHeaders: [...state.thoughtHeaders],
      textPreview: state.text.slice(-240),
      outputChars: state.text.length,
    });
  };

  try {
    while (!state.sawTerminal && !state.sawControlStop && !authErr && !signal?.aborted) {
      const rem = deadline - Date.now();
      if (rem <= 0) { timedOut = true; break; }
      attempt++;
      reconnectRequested = false;
      const backStartedAt = Date.now();
      const backPath = `${basePath}?gsessionid=${gsidQ}&VER=8&RID=rpc&SID=${sidQ}&AID=${state.lastAid}&CI=0&TYPE=xmlhttp&%24httpHeaders=${payload.encodedAuthHeaders}&t=${attempt}${payload.authuserQs}`;
      const { session, release } = await pool.acquire(effPaHost);
      if (signal?.aborted) { release(); break; }
      let attemptBytes = 0;
      let gotEvent = false;
      let backErr = null;
      let backStatus = 0;
      let timer = null;
      let req = null;
      const parser = createWebChannelFrameParser();
      const abortBack = () => {
        try { req?.close(http2.constants.NGHTTP2_CANCEL); } catch { /* ignore */ }
      };
      const onAbort = () => abortBack();
      signal?.addEventListener('abort', onAbort, { once: true });
      timer = setTimeout(abortBack, rem);

      let fwdPromise = null;
      try {
        req = session.request({ ':method': 'GET', ':path': backPath, ...baseHeaders });
        await new Promise(resolve => {
          req.on('response', hdrs => {
            backStatus = Number(hdrs[':status'] || 0);
            if (backStatus === 401 || backStatus === 403) {
              authErr = new AuthExpiredError(`WebChannel backchannel HTTP ${backStatus}`, {
                statusCode: backStatus,
                routed: state.routedEmitted,
                coords: { conversationId: state.conversationId, requestId: state.requestId, responseId: state.responseId },
              });
              abortBack();
              return;
            }
            if (backStatus !== 200) {
              backErr = new Error(`WebChannel backchannel HTTP ${backStatus}`);
              abortBack();
              return;
            }
            if (!state.sentForward) {
              state.sentForward = true;
              const fwdPath = `${basePath}?gsessionid=${gsidQ}&VER=8&SID=${sidQ}&RID=${baseRid + 1}&AID=${state.lastAid}&%24httpHeaders=${payload.encodedAuthHeaders}&t=1${payload.authuserQs}`;
              fwdPromise = h2Request(
                pool,
                effPaHost,
                { ':method': 'POST', ':path': fwdPath, ...baseHeaders, 'content-type': 'application/x-www-form-urlencoded' },
                payload.forwardBody,
                { timeoutMs: Math.min(20000, Math.max(1000, deadline - Date.now())), signal },
              ).then(res => {
                if (res.status === 401 || res.status === 403) {
                  authErr = new AuthExpiredError(`WebChannel forward HTTP ${res.status}`, { statusCode: res.status });
                  abortBack();
                } else if (res.status !== 200) {
                  backErr = new Error(`WebChannel forward HTTP ${res.status}: ${res.body.slice(0, 240)}`);
                  abortBack();
                }
              }).catch(err => {
                backErr = err;
                abortBack();
              });
            }
          });
          req.on('data', chunk => {
            attemptBytes += chunk.length;
            for (const f of parser.push(chunk)) {
              if (f.kind === 'event') gotEvent = true;
              handleFrame(f);
              if (state.sawTerminal || state.sawControlStop || reconnectRequested || authErr) abortBack();
            }
          });
          req.on('end', () => {
            for (const f of parser.end()) {
              if (f.kind === 'event') gotEvent = true;
              handleFrame(f);
            }
            resolve();
          });
          req.on('error', err => {
            if (!state.sawTerminal && !authErr && !signal?.aborted) backErr = backErr || err;
            resolve();
          });
          req.on('close', resolve);
        });
        if (fwdPromise) await fwdPromise;
      } finally {
        clearTimeout(timer);
        signal?.removeEventListener('abort', onAbort);
        release();
      }

      if (authErr || state.sawTerminal || state.sawControlStop || signal?.aborted) break;
      if (backErr && attempt === 1 && !state.routedEmitted) throw backErr;
      if (Date.now() >= deadline) { timedOut = true; break; }
      const backLifeMs = Date.now() - backStartedAt;
      if (gotEvent) {
        consecutiveEmptyEof = 0;
        backoffStep = 0;
      } else if (attemptBytes === 0 && ++consecutiveEmptyEof >= 2) {
        break;
      }
      if (!gotEvent && (attemptBytes === 0 || backLifeMs < 1000)) {
        const delay = Math.min(1000, 250 * 2 ** backoffStep++);
        await abortableSleep(Math.min(delay, Math.max(0, deadline - Date.now())), signal);
      }
    }
  } finally {
    // Only explicit cancel sends TYPE=terminate; disconnect/handoff/shutdown must NOT.
    if (signal?.aborted && signal.reason === 'cancel') {
      const termPath = `${basePath}?gsessionid=${gsidQ}&VER=8&SID=${sidQ}&RID=${baseRid + 2}&AID=${state.lastAid}&TYPE=terminate&%24httpHeaders=${payload.encodedAuthHeaders}&t=1${payload.authuserQs}`;
      await h2Request(pool, effPaHost, { ':method': 'POST', ':path': termPath, ...baseHeaders }, '', { timeoutMs: 5000 }).catch(() => {});
    }
  }

  if (authErr) throw authErr;
  const needsHnvqhb = Boolean(
    !signal?.aborted &&
      !state.errors.length &&
      !state.blockingCard &&
      state.phase !== 'FAILED' &&
      state.phase !== 'STOPPED' &&
      state.conversationId &&
      (state.requestId || state.responseId) &&
      (!state.sawTerminal || !state.text.trim()),
  );
  return {
    text: state.text,
    phase: state.phase,
    sawTerminal: state.sawTerminal,
    timedOut,
    aborted: Boolean(signal?.aborted),
    conversationId: state.conversationId,
    requestId: state.requestId,
    responseId: state.responseId,
    statusUpdates: state.statusUpdates,
    thoughtHeaders: state.thoughtHeaders,
    errors: state.errors,
    blockingCard: state.blockingCard,
    actual: computeActualAttribution(modelSpec, state.actualRaw),
    needsHnvqhb,
  };
}

export async function pollHnvqhbUntilDone(
  auth,
  {
    conversationId,
    requestId = '',
    responseId = '',
    deadlineMs,
    emptyGraceMs = 45_000,
    signal,
    origin = PROTO.origin,
    requestedSpec = {},
    onProgress,
  },
) {
  let limit = 3;
  let backoff = 2000;
  let emptyTerminalSince = null;

  while (!signal?.aborted) {
    const rem = deadlineMs - Date.now();
    if (rem <= 0) return { done: false, aborted: false, timedOut: true };
    const inner = JSON.stringify([conversationId, limit, null, 1, [0], [4], null, 1]);
    const { res, rawText } = await batchexecutePost('hNvQHb', inner, auth, {
      origin,
      timeoutMs: Math.min(20000, Math.max(1000, rem)),
      signal,
    });
    if (res.status === 401 || res.status === 403) {
      throw new AuthExpiredError(`hNvQHb HTTP ${res.status}`, { statusCode: res.status, routed: true });
    }
    if (res.status === 429 || res.status >= 500) {
      const wait = Math.min(backoff, Math.max(0, deadlineMs - Date.now()));
      if (wait <= 0) return { done: false, aborted: false, timedOut: true };
      await abortableSleep(wait, signal);
      backoff = Math.min(15000, backoff * 2);
      continue;
    }
    if (!res.ok) throw new Error(`hNvQHb HTTP ${res.status}`);

    const parsed = parseHnvqhbResponse(rawText, { targetReqId: requestId, targetRespId: responseId });
    if (parsed.authExpired) {
      throw new AuthExpiredError(`hNvQHb auth expired (${parsed.errorCode || 'login_redirect'})`, {
        statusCode: 401,
        routed: true,
      });
    }
    if (!parsed.turn) {
      limit = 15;
    } else {
      const t = parsed.turn;
      const isTerminal = t.completeFlag || t.candStatus === 2;
      const hasText = Boolean(t.text.trim());
      onProgress?.({
        phase: isTerminal && hasText ? 'COMPLETED' : 'POLLING',
        thoughtHeaders: t.thoughtHeaders,
        textPreview: t.text.slice(-240),
        outputChars: t.text.length,
      });
      const finish = emptyResponse => ({
        done: true,
        emptyResponse,
        conversationId: t.conversationId || conversationId,
        requestId: t.requestId || requestId,
        responseId: t.responseId || responseId,
        text: t.text,
        thoughtHeaders: t.thoughtHeaders,
        blockingCard: t.blockingCard,
        actual: computeActualAttribution(requestedSpec, t),
      });
      if (t.blockingCard || (isTerminal && hasText)) return finish(false);
      if (isTerminal) {
        // Remy may emit a system auto-continuation child turn shortly after an empty parent completes.
        if (emptyTerminalSince === null) emptyTerminalSince = Date.now();
        if (Date.now() - emptyTerminalSince >= emptyGraceMs) return finish(true);
      } else {
        emptyTerminalSince = null;
      }
    }
    const wait = Math.min(backoff, Math.max(0, deadlineMs - Date.now()));
    if (wait <= 0) return { done: false, aborted: false, timedOut: true };
    await abortableSleep(wait, signal);
    backoff = Math.min(15000, backoff * 2);
  }
  return { done: false, aborted: true, timedOut: false };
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
    throw new AuthExpiredError(`Scotty upload init HTTP ${initRes.status}`, { statusCode: initRes.status });
  }
  if (!initRes.ok) throw new Error(`Scotty upload init failed (HTTP ${initRes.status}).`);
  const sessionUrl = initRes.headers.get('x-goog-upload-url') || initRes.headers.get('location') || '';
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
