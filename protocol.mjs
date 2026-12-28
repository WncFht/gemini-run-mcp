import { createHash, randomUUID } from 'node:crypto';
import { StringDecoder } from 'node:string_decoder';

// Single volatile protocol constants table.
export const PROTO = {
  origin: 'https://gemini.google.com',
  paHost: 'https://geminiweb-pa.clients6.google.com',
  rpcPrefix: '/_/BardChatUi',
  defaultBl: 'boq_gemini-web-uiserver_20261120.16_p0',
  gqlStreamPath: '/v1/executeGraphqlStream',
  gqlSignature: '2//jkyLeqbh5nmFyM/1TSaWdaQv9jYNtCq858xN60Xi+M=',
  gqlOperation: 'graphqlSubscriptionChatTransportSubscription',
  capabilities: [4, 33, 22, 6, 16, 19, 20, 38],
  uploadUrl: 'https://push.clients6.google.com/upload/',
  uploadFeed: 'feeds/mcudyrk2a4khkz',
  uploadPctx: 'CgcSBWjK7pYx',
  uploadTenant: 'bard-storage',
  allowedUploadHosts: new Set([
    'push.clients6.google.com',
    'contribution-qw.usercontent.google.com',
    'contribution-rt.usercontent.google.com',
  ]),
  userAgent:
    'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36',
  terminalPhases: new Set([
    'COMPLETED',
    'FAILED',
    'STOPPED',
    'HANDED_OFF',
    'REQUIRES_CLIENT_ACTION',
  ]),
};

export const MODE_CATEGORY = {
  fast: 1,
  thinking: 2,
  pro: 3,
  auto: 4,
  'flash-lite': 6,
  ultra: 8,
};

export const MODE_CATEGORY_ENUM_TO_INT = {
  MODE_CATEGORY_UNSPECIFIED: 0,
  MODE_CATEGORY_FAST: 1,
  MODE_CATEGORY_THINKING: 2,
  MODE_CATEGORY_PRO: 3,
  MODE_CATEGORY_AUTO: 4,
  MODE_CATEGORY_FAST_DYNAMIC_THINKING: 5,
  MODE_CATEGORY_FLASH_LITE: 6,
  MODE_CATEGORY_FLASH_PLUS: 7,
  MODE_CATEGORY_ULTRA: 8,
};

export const MODE_CATEGORY_INT_TO_ENUM = Object.fromEntries(
  Object.entries(MODE_CATEGORY_ENUM_TO_INT).map(([k, v]) => [v, k]),
);

// Never map DEEP_THINK(3): server silently downgrades it to STANDARD(1).
export const THINKING_LEVEL = {
  auto: 0,
  low: 1,
  high: 2,
  medium: 4,
};

export const THINKING_LEVEL_ENUM_TO_INT = {
  THINKING_LEVEL_UNSPECIFIED: 0,
  THINKING_LEVEL_STANDARD: 1,
  THINKING_LEVEL_EXTENDED: 2,
  THINKING_LEVEL_MEDIUM: 4,
};

export const THINKING_LEVEL_INT_TO_ENUM = Object.fromEntries(
  Object.entries(THINKING_LEVEL_ENUM_TO_INT).map(([k, v]) => [v, k]),
);

const THINKING_SHORT = { 0: 'auto', 1: 'low', 2: 'high', 4: 'medium' };
const THINKING_RANK = { 0: 0, 1: 1, 4: 2, 2: 3 };
const CATEGORY_RANK = { 4: 0, 6: 1, 1: 2, 5: 3, 2: 4, 3: 5, 7: 6, 8: 7 };
const FALLBACK_MODEL_CATEGORY = { carbon: 'ultra', neon: 'pro', helium: 'fast' };

export const FEATURE_MODE = {
  remy: 'FEATURE_MODE_REMY',
  chat: '',
};

export const AUTH_ERROR_CODES = new Set([
  '1061', '7', '16', '401', '403', 'UNAUTHENTICATED', 'PERMISSION_DENIED',
]);

// Minimal unsigned protobuf encoder.
export function encodeVarint(value) {
  let v = BigInt(value);
  const out = [];
  do {
    let byte = Number(v & 0x7fn);
    v >>= 7n;
    if (v > 0n) byte |= 0x80;
    out.push(byte);
  } while (v > 0n);
  return Buffer.from(out);
}
export const pv = (field, value) => Buffer.concat([encodeVarint((field << 3) | 0), encodeVarint(value)]);
export const pb = (field, data) => {
  const buf = Buffer.isBuffer(data) ? data : Buffer.from(data);
  return Buffer.concat([encodeVarint((field << 3) | 2), encodeVarint(buf.length), buf]);
};
export const ps = (field, text) => pb(field, Buffer.from(String(text), 'utf8'));
export const pp = (field, values) => pb(field, Buffer.concat(values.map(encodeVarint)));

export function parseCookieString(cookieStr) {
  const jar = {};
  for (const part of String(cookieStr || '').split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (k && v) jar[k] = v;
  }
  return jar;
}

export function sapisidHash(cookiesOrStr, origin = PROTO.origin) {
  const c = typeof cookiesOrStr === 'string' ? parseCookieString(cookiesOrStr) : (cookiesOrStr || {});
  const effOrigin = String(origin || PROTO.origin).replace(/\/+$/, '');
  const ts = Math.floor(Date.now() / 1000);
  const s0 = c.SAPISID || c['__Secure-3PAPISID'] || '';
  const sign = (prefix, val) =>
    `${prefix} ${ts}_${createHash('sha1').update(`${ts} ${val} ${effOrigin}`).digest('hex')}`;
  const parts = [];
  if (s0) parts.push(sign('SAPISIDHASH', s0));
  if (c['__Secure-1PAPISID']) parts.push(sign('SAPISID1PHASH', c['__Secure-1PAPISID']));
  if (c['__Secure-3PAPISID']) parts.push(sign('SAPISID3PHASH', c['__Secure-3PAPISID']));
  return parts.join(' ');
}

export function normalizeRpcPrefix(raw) {
  const s = String(raw || '').trim().replace(/\/+$/, '');
  const idx = s.indexOf('/_/BardChatUi');
  return s.startsWith('/') && idx >= 0 ? `${s.slice(0, idx)}/_/BardChatUi` : PROTO.rpcPrefix;
}

export function buildAgentSourcePath(authuser = '0', pagePath = '/agent') {
  const clean = pagePath === '/app' || pagePath === 'app' ? '/app' : '/agent';
  const au = String(authuser || '0').trim();
  return /^\d+$/.test(au) && au !== '0' ? `/u/${au}${clean}` : clean;
}

export function buildAgentPageUrl(authuser = '0', pagePath = '/agent', origin = PROTO.origin) {
  return `${String(origin || PROTO.origin).replace(/\/+$/, '')}${buildAgentSourcePath(authuser, pagePath)}`;
}

export function buildWebUrl(conversationId, authuser = '0', origin = PROTO.origin) {
  const slug = String(conversationId || '').trim().replace(/^c_/, '');
  if (!slug) return '';
  return `${buildAgentPageUrl(authuser, '/app', origin)}/${encodeURIComponent(slug)}`;
}

export function buildRpcEndpoints(rpcPrefix = PROTO.rpcPrefix, origin = PROTO.origin) {
  const base = String(origin || PROTO.origin).replace(/\/+$/, '');
  const prefix = normalizeRpcPrefix(rpcPrefix);
  return {
    xsrfUrl: `${base}${prefix}/graphql/xsrfToken`,
    batchexecuteUrl: `${base}${prefix}/data/batchexecute`,
  };
}

export async function batchexecutePost(
  rpcId,
  innerPayload,
  auth,
  { origin = PROTO.origin, timeoutMs = 20000, signal } = {},
) {
  const effOrigin = String(origin || PROTO.origin).replace(/\/+$/, '');
  const authuser = String(auth?.authuser || '0').trim() || '0';
  const sourcePath = buildAgentSourcePath(authuser, '/agent');
  const defaultPrefix = /^\d+$/.test(authuser) && authuser !== '0'
    ? `/u/${authuser}${PROTO.rpcPrefix}`
    : PROTO.rpcPrefix;
  const { batchexecuteUrl } = buildRpcEndpoints(auth?.rpcPrefix || defaultPrefix, effOrigin);
  const reqid = String((Date.now() % 900000) + 100000);
  let url = `${batchexecuteUrl}?rpcids=${encodeURIComponent(rpcId)}&source-path=${encodeURIComponent(sourcePath)}&bl=${encodeURIComponent(auth?.bl || PROTO.defaultBl)}&hl=en-US&_reqid=${reqid}&rt=c`;
  if (auth?.fSid) url += `&f.sid=${encodeURIComponent(auth.fSid)}`;
  const form = new URLSearchParams({
    'f.req': JSON.stringify([[[rpcId, innerPayload, null, 'generic']]]),
  });
  if (auth?.snlm0e) form.set('at', auth.snlm0e);
  const reqSignal = signal
    ? AbortSignal.any([signal, AbortSignal.timeout(timeoutMs)])
    : AbortSignal.timeout(timeoutMs);
  const res = await fetch(url, {
    method: 'POST',
    headers: {
      Origin: effOrigin,
      Referer: buildAgentPageUrl(authuser, '/agent', effOrigin),
      'X-Same-Domain': '1',
      'User-Agent': PROTO.userAgent,
      'Content-Type': 'application/x-www-form-urlencoded;charset=UTF-8',
      ...(auth?.cookie ? { Cookie: auth.cookie } : {}),
    },
    body: form.toString(),
    signal: reqSignal,
  });
  const rawText = await res.text();
  return { res, rawText, entries: parseBatchexecuteEntries(rawText) };
}

export function stripXssiPrefix(text) {
  const s = String(text || '').trimStart();
  if (!s.startsWith(")]}'")) return s;
  const nl = s.indexOf('\n');
  return nl === -1 ? '' : s.slice(nl + 1);
}

export function buildExtHeaders({
  bl = PROTO.defaultBl,
  turnId,
  locale = 'en-US',
  timezone = Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC',
  modeCategoryNum = 1,
  thinkingLevelNum = 0,
  modeId = '',
} = {}) {
  const parts = [pv(1, 1)];
  if (modeId) parts.push(ps(5, modeId));
  parts.push(ps(7, locale), pp(9, PROTO.capabilities));
  if (modeCategoryNum > 0) parts.push(pv(15, modeCategoryNum));
  if (thinkingLevelNum > 0) parts.push(pv(16, thinkingLevelNum));
  parts.push(ps(17, randomUUID()), pb(18, ps(1, bl)), ps(28, timezone));
  return {
    'x-goog-ext-525001261-bin': Buffer.concat(parts).toString('base64'),
    'x-goog-ext-73010989-bin': pv(1, 0).toString('base64'),
    'x-goog-ext-525005358-bin': Buffer.concat([ps(1, turnId || randomUUID()), pv(2, 1)]).toString('base64'),
    'x-goog-ext-73010990-bin': Buffer.concat([pv(1, 0), pv(2, 0), pv(3, 0)]).toString('base64'),
  };
}

export function resolveModelAndEffort(requestedModel = 'auto', requestedEffort = 'high', availableModels = []) {
  const effKey = String(requestedEffort || 'auto').trim().toLowerCase();
  const thinkingNum = effKey in THINKING_LEVEL
    ? THINKING_LEVEL[effKey]
    : (effKey.toUpperCase() in THINKING_LEVEL_ENUM_TO_INT ? THINKING_LEVEL_ENUM_TO_INT[effKey.toUpperCase()] : null);
  if (thinkingNum === null) {
    throw new Error(`Unsupported reasoningEffort "${requestedEffort}". Use: auto, low, medium, high.`);
  }
  const thinkingEnum = THINKING_LEVEL_INT_TO_ENUM[thinkingNum];
  const models = Array.isArray(availableModels) ? availableModels : [];
  const raw = String(requestedModel || 'auto').trim();
  const lower = raw.toLowerCase().replace(/[\s_]+/g, '-');
  const norm = s => String(s || '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
  const pickByCat = catNum => {
    const hits = models.filter(m => m && (m.modeCategoryNum === catNum || MODE_CATEGORY_ENUM_TO_INT[m.modeCategory] === catNum));
    return hits.length === 1 ? hits[0] : null;
  };
  const make = (modeCategoryNum, modeId = '', displayName = '') => ({
    requestedModel: raw || 'auto',
    modeId,
    modeCategory: MODE_CATEGORY_INT_TO_ENUM[modeCategoryNum] || 'MODE_CATEGORY_UNSPECIFIED',
    modeCategoryNum,
    modelDisplay: displayName || MODE_CATEGORY_INT_TO_ENUM[modeCategoryNum] || raw,
    effortKey: THINKING_SHORT[thinkingNum] || 'auto',
    thinkingLevel: thinkingEnum,
    thinkingNum,
  });

  if (/^[0-9a-f]{16}$/i.test(raw)) {
    const id = raw.toLowerCase();
    const rec = models.find(m => String(m?.id || '').toLowerCase() === id);
    const cat = rec?.modeCategoryNum ?? MODE_CATEGORY_ENUM_TO_INT[rec?.modeCategory] ?? 0;
    return make(cat, id, rec?.displayName || id);
  }
  if (!raw || lower === 'auto') {
    const rec = pickByCat(MODE_CATEGORY.auto);
    return make(MODE_CATEGORY.auto, rec?.id || '', rec?.displayName || 'Auto');
  }
  const exact = models.filter(m => m?.displayName && norm(m.displayName) === norm(raw));
  if (exact.length === 1) {
    const m = exact[0];
    return make(m.modeCategoryNum ?? MODE_CATEGORY_ENUM_TO_INT[m.modeCategory] ?? 0, m.id || '', m.displayName);
  }
  const token = models.filter(m => {
    const words = String(m?.displayName || '').toLowerCase().split(/[\s_-]+/);
    return words.includes(lower) || words.includes(raw.toLowerCase());
  });
  if (token.length === 1) {
    const m = token[0];
    return make(m.modeCategoryNum ?? MODE_CATEGORY_ENUM_TO_INT[m.modeCategory] ?? 0, m.id || '', m.displayName);
  }
  const catAlias = lower in MODE_CATEGORY ? lower : FALLBACK_MODEL_CATEGORY[lower];
  if (catAlias) {
    const catNum = MODE_CATEGORY[catAlias];
    const rec = pickByCat(catNum);
    return make(catNum, rec?.id || '', rec?.displayName || catAlias);
  }
  const upper = raw.toUpperCase().replace(/[\s-]+/g, '_');
  if (upper in MODE_CATEGORY_ENUM_TO_INT) {
    const catNum = MODE_CATEGORY_ENUM_TO_INT[upper];
    const rec = pickByCat(catNum);
    return make(catNum, rec?.id || '', rec?.displayName || upper);
  }
  const names = models.map(m => m?.displayName).filter(Boolean).join(', ');
  throw new Error(`Unknown model "${raw}".${names ? ` Available: ${names}` : ''} Or pass auto / 16-hex modeId.`);
}

export function buildWebChannelPayloads({
  prompt,
  turnId = randomUUID(),
  auth,
  modelSpec,
  featureMode = 'remy',
  identifiers = {},
  attachments = [],
  locale = auth?.locale || 'en-US',
  timezone = Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC',
  origin = PROTO.origin,
}) {
  const fmKey = featureMode in FEATURE_MODE ? featureMode : 'remy';
  const featureEnum = FEATURE_MODE[fmKey];
  const ids = {};
  if (identifiers.conversationId) {
    ids.conversationId = identifiers.conversationId;
    if (identifiers.parentRequestId && identifiers.parentResponseId) {
      ids.parentRequestId = identifiers.parentRequestId;
      ids.parentResponseId = identifiers.parentResponseId;
    }
  }
  const query = { text: prompt, isZeroStatePrompt: false };
  if (attachments.length) query.attachments = attachments;
  const reqObj = {
    query,
    enableTokenStreaming: true,
    disableQuiz: false,
    clientCapabilities: ['MULTI_MODE_PICKER'],
    isAgentChat: Boolean(featureEnum),
    clientTurnId: turnId,
    identifiers: ids,
  };
  if (featureEnum) reqObj.userSelectedFeatureMode = featureEnum;
  if (modelSpec.modeId) reqObj.requestedModeId = modelSpec.modeId;
  if (modelSpec.modeCategoryNum > 0) reqObj.requestedModeCategory = modelSpec.modeCategory;
  if (modelSpec.thinkingNum > 0) reqObj.requestedThinkingLevel = modelSpec.thinkingLevel;

  const variables = {
    input: { request: reqObj, clientTurnId: turnId },
    turnConnections: [],
    sidebarConnections: [],
    isAgentDirectMessage: false,
  };
  const clientMetadata = { locale, requestSource: 'SOURCE_UNSPECIFIED', turnId };
  if (modelSpec.modeId) clientMetadata.modeId = modelSpec.modeId;

  const req0 = JSON.stringify({
    sessionRequest: {
      initialRequest: {
        clientSessionTimeUsec: '0',
        clientMetadata,
        sessionStart: {
          bard: { requestTemplate: reqObj, interactionMode: 'BARD_INTERACTION_MODE_CLASSIC' },
        },
      },
    },
  });
  const req1 = JSON.stringify({
    start: {
      subscriptionId: '1',
      persistedQueryId: auth?.gqlSignature || PROTO.gqlSignature,
      operationName: PROTO.gqlOperation,
      variablesJson: JSON.stringify(variables),
    },
  });
  const authuser = String(auth?.authuser || '0');
  const authLines = [];
  const sap = sapisidHash(auth?.cookie || '', origin);
  if (sap) authLines.push(`Authorization:${sap}`);
  authLines.push(
    `X-Goog-AuthUser:${authuser}`,
    `X-Goog-Api-Key:${auth?.apiKey || ''}`,
    'X-Client-Protocol:webchannel',
  );
  if (auth?.serverToken) authLines.push(`X-Server-Token:${auth.serverToken}`);
  const extHeaders = buildExtHeaders({
    bl: auth?.bl || PROTO.defaultBl,
    turnId,
    locale,
    timezone,
    modeCategoryNum: modelSpec.modeCategoryNum,
    thinkingLevelNum: modelSpec.thinkingNum,
    modeId: modelSpec.modeId,
  });
  const initLines = [
    ...authLines,
    'X-WebChannel-Content-Type:application/json',
    ...Object.entries(extHeaders).map(([k, v]) => `${k}:${v}`),
  ];
  const encodeHdrs = lines => encodeURIComponent(lines.map(l => `${l}\r\n`).join(''));
  return {
    turnId,
    authuserQs: authuser !== '0' ? `&authuser=${encodeURIComponent(authuser)}` : '',
    encodedAuthHeaders: encodeHdrs(authLines),
    encodedInitHeaders: encodeHdrs(initLines),
    forwardBody:
      `count=2&ofs=0&req0___data__=${encodeURIComponent(req0)}&req1___data__=${encodeURIComponent(req1)}`,
  };
}

function classifyWebChannelFrame(frame) {
  const out = [];
  if (!Array.isArray(frame)) return out;
  for (const entry of frame) {
    if (!Array.isArray(entry) || entry.length < 2) continue;
    const aid = typeof entry[0] === 'number' ? entry[0] : undefined;
    const payload = entry[1];
    const tag = Array.isArray(payload) ? payload[0] : payload;
    if (tag === 'noop' || tag === 'stop' || tag === 'close') {
      out.push({ kind: tag, aid });
      continue;
    }
    if (tag === 'c' && Array.isArray(payload)) {
      const hb = typeof payload[5] === 'number' && payload[5] >= 100 ? payload[5] : null;
      out.push({ kind: 'session', aid, sid: typeof payload[1] === 'string' ? payload[1] : '', heartbeatMs: hb });
      continue;
    }
    if (!Array.isArray(payload)) continue;
    for (const msg of payload) {
      if (!msg || typeof msg !== 'object') continue;
      if ('complete' in msg || msg.sessionResponse?.disconnectConfirmed != null) {
        out.push({ kind: 'complete', aid, msg });
      } else if (msg.sessionResponse?.reconnect != null) {
        out.push({ kind: 'reconnect', aid, msg });
      } else if (msg.stop != null) {
        out.push({ kind: 'stop', aid, msg });
      } else if (msg.close != null) {
        out.push({ kind: 'close', aid, msg });
      } else if (typeof msg.event?.payloadJson === 'string') {
        try {
          const event = JSON.parse(msg.event.payloadJson);
          if (event && typeof event === 'object') out.push({ kind: 'event', aid, event });
        } catch {
          // Skip malformed event payloadJson.
        }
      }
    }
  }
  return out;
}

export function createWebChannelFrameParser({ maxFrameBytes = 4 * 1024 * 1024 } = {}) {
  const decoder = new StringDecoder('utf8');
  let buf = '';
  let scan = null;

  function scanArrayEnd(start) {
    if (!scan || scan.start !== start) {
      scan = { start, idx: start, depth: 0, inStr: false, esc: false };
    }
    for (let i = scan.idx; i < buf.length; i++) {
      const ch = buf[i];
      if (scan.inStr) {
        if (scan.esc) scan.esc = false;
        else if (ch === '\\') scan.esc = true;
        else if (ch === '"') scan.inStr = false;
        continue;
      }
      if (ch === '"') scan.inStr = true;
      else if (ch === '[') scan.depth++;
      else if (ch === ']') {
        if (--scan.depth === 0) {
          scan = null;
          return i + 1;
        }
      }
    }
    scan.idx = buf.length;
    return -1;
  }

  function drain(flush) {
    const out = [];
    let pos = 0;
    while (pos < buf.length) {
      while (pos < buf.length && ' \t\r\n'.includes(buf[pos])) pos++;
      if (pos >= buf.length) { scan = null; break; }
      const ch = buf[pos];
      if (ch >= '0' && ch <= '9') {
        scan = null;
        const nl = buf.indexOf('\n', pos);
        if (nl === -1) {
          if (!flush && buf.length - pos <= 32) break;
          pos = buf.length;
          break;
        }
        pos = nl + 1;
        continue;
      }
      if (ch !== '[') {
        scan = null;
        const nl = buf.indexOf('\n', pos);
        if (nl === -1) {
          if (!flush && Buffer.byteLength(buf.slice(pos), 'utf8') <= maxFrameBytes) break;
          pos = buf.length;
          break;
        }
        pos = nl + 1;
        continue;
      }
      const end = scanArrayEnd(pos);
      if (end === -1) {
        if (flush || Buffer.byteLength(buf.slice(pos), 'utf8') > maxFrameBytes) {
          scan = null;
          const nl = buf.indexOf('\n', pos);
          pos = nl === -1 ? buf.length : nl + 1;
          continue;
        }
        break;
      }
      const slice = buf.slice(pos, end);
      if (Buffer.byteLength(slice, 'utf8') > maxFrameBytes) {
        pos = end;
        continue;
      }
      try {
        out.push(...classifyWebChannelFrame(JSON.parse(slice)));
        pos = end;
      } catch {
        const nl = buf.indexOf('\n', pos);
        pos = nl === -1 ? end : nl + 1;
      }
    }
    if (pos >= buf.length) {
      buf = '';
      scan = null;
    } else if (pos > 0) {
      buf = buf.slice(pos);
      if (scan) {
        scan.start -= pos;
        scan.idx -= pos;
      }
    }
    if (!scan && Buffer.byteLength(buf, 'utf8') > maxFrameBytes) buf = '';
    return out;
  }

  return {
    push(chunk) {
      buf += typeof chunk === 'string' ? chunk : decoder.write(chunk);
      return drain(false);
    },
    end() {
      buf += decoder.end();
      return drain(true);
    },
  };
}

export function parseWebChannelHandshake(body) {
  const parser = createWebChannelFrameParser();
  const frames = [...parser.push(String(body || '')), ...parser.end()];
  const session = frames.find(f => f.kind === 'session' && f.sid);
  return {
    sid: session?.sid || '',
    heartbeatMs: session?.heartbeatMs ?? null,
  };
}

const CANNED_PREFIX_RE =
  /^\s*(?:I['\u2019]m having a hard time fulfilling your request\.\s*Can I help you with something else instead\?|I seem to be encountering an error\.\s*Can I try something else for you\?|I encountered an error doing what you asked\.\s*Could you try again\?(?:\s*I['\u2019]ll need your permission to turn on the Workspace app\.)?|I['\u2019]ll need your permission to turn on the Workspace app\.)\s*/i;

function stripCannedPrefix(text) {
  let cur = text;
  let had = false;
  while (CANNED_PREFIX_RE.test(cur)) {
    had = true;
    cur = cur.replace(CANNED_PREFIX_RE, '');
  }
  return [cur, had];
}

const AST_SKIP = new Set([
  '__typename', 'id', 'sourceItemId', 'conversationId', 'requestId', 'responseId',
  'clientTurnId', 'draftId', 'resumeToken', 'language', 'mimeType', 'url', 'uri', 'href',
]);

function extractAstText(node, parts, top = false) {
  if (Array.isArray(node)) {
    for (const item of node) {
      const before = parts.length;
      extractAstText(item, parts, false);
      if (top && parts.length > before && parts.at(-1) && !parts.at(-1).endsWith('\n')) parts.push('\n');
    }
    return;
  }
  if (!node || typeof node !== 'object') return;
  for (const k of ['markdownResponse', 'markdown', 'displayText', 'code']) {
    if (typeof node[k] === 'string' && node[k]) return void parts.push(node[k]);
  }
  if (typeof node.text === 'string' && node.text) return void parts.push(node.text);
  if (node.text && typeof node.text === 'object') return extractAstText(node.text, parts, false);
  for (const [k, v] of Object.entries(node)) {
    if (!AST_SKIP.has(k) && v && typeof v === 'object') extractAstText(v, parts, false);
  }
}

function collectStrings(node, keys, out, skipKeys) {
  if (Array.isArray(node)) return void node.forEach(item => collectStrings(item, keys, out, skipKeys));
  if (!node || typeof node !== 'object') return;
  for (const k of keys) {
    if (typeof node[k] === 'string') {
      const s = node[k].trim();
      if (s && !out.includes(s)) out.push(s);
    }
  }
  for (const [k, v] of Object.entries(node)) {
    if (k !== '__typename' && k !== 'id' && !skipKeys?.has(k) && v && typeof v === 'object') {
      collectStrings(v, keys, out, skipKeys);
    }
  }
}

export function detectBlockingCard(node) {
  if (!node || typeof node !== 'object') return null;
  if (Array.isArray(node)) {
    for (const item of node) {
      const hit = detectBlockingCard(item);
      if (hit) return hit;
    }
    return null;
  }
  if (Array.isArray(node['151']) && node['151'].length) {
    const qs = Array.isArray(node['151'][0]) ? node['151'][0] : node['151'];
    const first = Array.isArray(qs?.[0]) ? String(qs[0][0] || '').trim() : '';
    if (first) return { kind: 'questionnaire', title: first, summary: `Questionnaire (${qs.length} question(s)): ${first}` };
  }
  if (Array.isArray(node['154']) && node['154'].length >= 3) {
    const p = node['154'];
    const title = String(p[1] || 'Action confirmation').trim();
    const warning = String(p[2] || '').trim();
    return { kind: 'action_card', title, summary: warning ? `${title}: ${warning}` : title };
  }
  for (const v of Object.values(node)) {
    if (v && typeof v === 'object') {
      const hit = detectBlockingCard(v);
      if (hit) return hit;
    }
  }
  return null;
}

export function formatErrorCode(err) {
  if (!err || typeof err !== 'object') return 'UNKNOWN';
  const pickBard = list => {
    if (!Array.isArray(list)) return undefined;
    for (const d of list) {
      if (d?.metadata?.bard_error_code != null) return d.metadata.bard_error_code;
    }
    return undefined;
  };
  const pickCode = list => {
    if (!Array.isArray(list)) return undefined;
    for (const d of list) {
      if (d?.code != null) return d.code;
    }
    return undefined;
  };
  const st = err.extensions?.status;
  const code =
    pickBard(err.details) ??
    pickBard(st?.details) ??
    err.code ??
    pickCode(err.details) ??
    pickCode(st?.details) ??
    st?.code ??
    st?.status ??
    err.extensions?.code ??
    err.status;
  if (typeof code === 'number' && Number.isInteger(code)) return String(code);
  return code == null ? 'UNKNOWN' : String(code);
}

export function extractFrameSnapshot(item) {
  const snap = {
    phase: '',
    conversationId: '',
    requestId: '',
    responseId: '',
    text: '',
    statusUpdates: [],
    thoughtHeaders: [],
    modelAttributionName: '',
    resolvedModeCategory: '',
    thinkingLevel: '',
    errors: [],
    blockingCard: null,
  };
  if (!item || typeof item !== 'object') return snap;
  const pushErr = e => {
    if (e && typeof e === 'object') snap.errors.push(e);
    else if (typeof e === 'string' && e.trim()) snap.errors.push({ message: e.trim() });
  };
  if (Array.isArray(item.errors)) item.errors.forEach(pushErr);
  if (item.error) pushErr(item.error);

  const gen = item.data?.generate;
  if (!gen || typeof gen !== 'object') return snap;
  if (typeof gen.phase === 'string') snap.phase = gen.phase;
  if (gen.error) pushErr(gen.error);
  if (typeof gen.conversationId === 'string' && gen.conversationId) snap.conversationId = gen.conversationId;
  if (typeof gen.requestId === 'string' && gen.requestId) snap.requestId = gen.requestId;
  if (!snap.conversationId && gen.conversation) {
    snap.conversationId = gen.conversation.conversationId || gen.conversation.id || '';
  }

  const turn = gen.turn;
  if (!turn || typeof turn !== 'object') return snap;
  const cti = turn.currentTurnIdentifiers;
  if (cti) {
    if (cti.conversationId) snap.conversationId = cti.conversationId;
    if (cti.requestId) snap.requestId = cti.requestId;
    if (cti.responseId) snap.responseId = cti.responseId;
  }
  if (!snap.conversationId && turn.conversationId) snap.conversationId = turn.conversationId;
  if (!snap.requestId && turn.requestId) snap.requestId = turn.requestId;
  if (!snap.responseId && turn.responseId) snap.responseId = turn.responseId;

  const resp = turn.response && typeof turn.response === 'object' ? turn.response : turn;
  if (resp.selectedResponseId) snap.responseId = resp.selectedResponseId;
  else if (!snap.responseId && resp.responseId) snap.responseId = resp.responseId;

  const mr = Array.isArray(resp.modelResponses) ? resp.modelResponses : [];
  const chosen = mr.find(x => x && x.responseId === resp.selectedResponseId) || mr.find(x => x && typeof x === 'object') || null;
  for (const src of [resp, chosen]) {
    if (!src) continue;
    if (typeof src.modelAttributionName === 'string' && src.modelAttributionName.trim()) snap.modelAttributionName = src.modelAttributionName.trim();
    if (typeof src.resolvedModeCategory === 'string' && src.resolvedModeCategory.trim()) snap.resolvedModeCategory = src.resolvedModeCategory.trim();
    if (typeof src.thinkingLevel === 'string' && src.thinkingLevel.trim()) snap.thinkingLevel = src.thinkingLevel.trim();
  }
  if (chosen) {
    if (!snap.responseId && chosen.responseId) snap.responseId = chosen.responseId;
    if (typeof chosen.markdownResponse === 'string' && chosen.markdownResponse.trim()) snap.text = chosen.markdownResponse;
    else if (typeof chosen.textResponse?.text === 'string' && chosen.textResponse.text.trim()) snap.text = chosen.textResponse.text;
    else if (typeof chosen.textResponse === 'string' && chosen.textResponse.trim()) snap.text = chosen.textResponse;
  }
  if (!snap.text && Array.isArray(resp.selectedParsedResponse?.constrainedChildren)) {
    const parts = [];
    extractAstText(resp.selectedParsedResponse.constrainedChildren, parts, true);
    const joined = parts.join('').trim();
    if (joined) snap.text = joined;
  }
  if (snap.text) {
    const [cleaned, had] = stripCannedPrefix(snap.text);
    const isFinal = resp.finalResponse === true || PROTO.terminalPhases.has(snap.phase);
    if (had) snap.text = cleaned.trim() ? cleaned.trimStart() : (isFinal ? snap.text : '');
  }

  const thKeys = ['thoughtHeader', 'thoughtToolHeader', 'toolThoughtHeader', 'header', 'title'];
  for (const src of [chosen, resp]) {
    if (!src) continue;
    for (const k of ['thinkingState', 'thoughtSteps', 'thoughtBlocks', 'thoughts', 'structuredThought', 'structuredThoughtSteps']) {
      if (src[k]) collectStrings(src[k], thKeys, snap.thoughtHeaders);
    }
  }
  if (Array.isArray(resp.statusUpdateResponses)) {
    const suKeys = ['displayMessage', 'statusMessage', 'toolName', 'message', 'text', 'title', 'label', 'summary'];
    const suSkip = new Set(['remyModelThoughtSummary', 'modelThoughtSummary', 'emoji']);
    for (const su of resp.statusUpdateResponses) {
      if (!su || typeof su !== 'object') continue;
      if (su.remyProcessingState?.remyModelThoughtSummary) {
        collectStrings(su.remyProcessingState.remyModelThoughtSummary, [...thKeys, 'text'], snap.thoughtHeaders);
      }
      collectStrings(su, suKeys, snap.statusUpdates, suSkip);
    }
  }
  snap.blockingCard = detectBlockingCard(chosen) || detectBlockingCard(resp);
  return snap;
}

export function parseBatchexecuteEntries(rawText) {
  const entries = [];
  for (const line of stripXssiPrefix(rawText).split(/\r?\n/)) {
    const s = line.trim();
    if (!s.startsWith('[')) continue;
    try {
      const row = JSON.parse(s);
      if (Array.isArray(row)) {
        for (const entry of row) {
          if (Array.isArray(entry) && entry.length >= 2) entries.push(entry);
        }
      }
    } catch {
      // Skip non-JSON chunk length lines.
    }
  }
  return entries;
}

function decodeHnvqhbTurn(t) {
  if (!Array.isArray(t)) return null;
  const ids = Array.isArray(t[0]) ? t[0] : [];
  const parent = Array.isArray(t[1]) ? t[1] : [];
  const userPrompts = Array.isArray(t[2]?.[0]) ? t[2][0] : null;
  const t3 = Array.isArray(t[3]) ? t[3] : [];
  const cands = Array.isArray(t3[0]) ? t3[0] : [];
  const cand = Array.isArray(cands[0]) && typeof cands[0][0] === 'string'
    ? cands[0]
    : (typeof cands[0] === 'string' ? cands : []);
  const requestId = String(ids[1] || '');
  const responseId = typeof cand[0] === 'string' ? cand[0] : '';
  return {
    conversationId: String(ids[0] || ''),
    requestId,
    responseId,
    parentRequestId: String(parent[1] || ''),
    isSystemContinuation: Array.isArray(userPrompts) && userPrompts.length === 0,
    text: Array.isArray(cand[1]) && typeof cand[1][0] === 'string' ? cand[1][0] : '',
    candStatus: Array.isArray(cand[8]) && typeof cand[8][0] === 'number' ? cand[8][0] : null,
    completeFlag: t3[9] === true || t3[9] === 1,
    modelAttributionName: typeof t3[21] === 'string' ? t3[21] : '',
    modeCatNum: typeof t3[24] === 'number' ? t3[24] : null,
    thinkingNum: typeof t3[25] === 'number' ? t3[25] : null,
    slug: typeof t3[31] === 'string' ? t3[31] : '',
    thoughtHeaders: typeof cand[37]?.[0]?.[0] === 'string'
      ? cand[37][0][0].split('\n').map(s => s.trim()).filter(Boolean)
      : [],
    blockingCard: cand[12] ? detectBlockingCard(cand[12]) : null,
  };
}

export function parseHnvqhbResponse(rawText, { targetReqId = '', targetRespId = '' } = {}) {
  const raw = String(rawText || '');
  if (/^\s*</.test(raw)) {
    return { authExpired: true, turn: null, errorCode: 'login_html' };
  }
  const entries = parseBatchexecuteEntries(raw);
  let sawBatchFrame = false;
  let rawTurns = [];
  for (const entry of entries) {
    if (entry[0] === 'er') {
      sawBatchFrame = true;
      return { authExpired: true, turn: null, errorCode: String(entry[2] ?? 'er') };
    }
    if (entry[0] === 'wrb.fr' && entry[1] === 'hNvQHb') {
      sawBatchFrame = true;
      if (!entry[2]) {
        const codes = Array.isArray(entry[5]) ? entry[5].map(String) : [];
        if (codes.some(c => AUTH_ERROR_CODES.has(c))) {
          return { authExpired: true, turn: null, errorCode: codes[0] };
        }
        return { authExpired: false, turn: null, rpcError: true, errorCode: codes[0] || '' };
      }
      try {
        const parsed = JSON.parse(entry[2]);
        if (Array.isArray(parsed?.[0])) {
          rawTurns = parsed[0];
          break;
        }
      } catch {
        // Continue scanning entries.
      }
    }
  }
  if (!sawBatchFrame && !raw.trimStart().startsWith(")]}'") && raw.includes('accounts.google.com/ServiceLogin')) {
    return { authExpired: true, turn: null, errorCode: 'login_redirect' };
  }
  if (!targetReqId && !targetRespId) return { authExpired: false, turn: null };
  // hNvQHb returns newest-first; reverse to chronological order to follow system continuation chains.
  const turns = rawTurns.map(decodeHnvqhbTurn).filter(Boolean).reverse();
  const root = turns.find(
    t => (targetRespId && t.responseId === targetRespId) || (targetReqId && t.requestId === targetReqId),
  );
  if (!root) return { authExpired: false, turn: null };

  let cur = root;
  let lastNonEmptyText = cur.text;
  const visited = new Set(cur.requestId ? [cur.requestId] : []);
  for (;;) {
    const next = cur.requestId && turns.find(
      t => t.isSystemContinuation && t.parentRequestId === cur.requestId && t.requestId && !visited.has(t.requestId),
    );
    if (!next) break;
    visited.add(next.requestId);
    cur = next;
    if (cur.text) lastNonEmptyText = cur.text;
  }

  return {
    authExpired: false,
    turn: {
      conversationId: cur.conversationId,
      requestId: cur.requestId,
      responseId: cur.responseId,
      text: cur.text || ((cur.completeFlag || cur.candStatus === 2) ? lastNonEmptyText : ''),
      completeFlag: cur.completeFlag,
      candStatus: cur.candStatus,
      thoughtHeaders: cur.thoughtHeaders,
      blockingCard: cur.blockingCard,
      modelAttributionName: cur.modelAttributionName,
      modeCatNum: cur.modeCatNum,
      thinkingNum: cur.thinkingNum,
      slug: cur.slug,
    },
  };
}

export function computeActualAttribution(requested = {}, actual = {}) {
  const actCatNum = typeof actual.modeCatNum === 'number'
    ? actual.modeCatNum
    : (MODE_CATEGORY_ENUM_TO_INT[actual.resolvedModeCategory || actual.modeCategory] ?? null);
  const actThinkNum = typeof actual.thinkingNum === 'number'
    ? actual.thinkingNum
    : (THINKING_LEVEL_ENUM_TO_INT[actual.thinkingLevel] ?? null);
  const reqCatNum = typeof requested.modeCategoryNum === 'number'
    ? requested.modeCategoryNum
    : (requested.modeCatNum ?? null);
  const reqThinkNum = typeof requested.thinkingNum === 'number' ? requested.thinkingNum : null;

  const modelDowngraded =
    reqCatNum > 0 && reqCatNum !== MODE_CATEGORY.auto &&
    actCatNum > 0 && (CATEGORY_RANK[actCatNum] ?? -1) < (CATEGORY_RANK[reqCatNum] ?? -1);
  const thinkingDowngraded =
    reqThinkNum > 0 && actThinkNum !== null &&
    (THINKING_RANK[actThinkNum] ?? -1) < (THINKING_RANK[reqThinkNum] ?? -1);

  return {
    model: actual.modelAttributionName || actual.slug || MODE_CATEGORY_INT_TO_ENUM[actCatNum] || '',
    thinkingLevel: actThinkNum !== null ? (THINKING_SHORT[actThinkNum] || '') : '',
    modeCategory: MODE_CATEGORY_INT_TO_ENUM[actCatNum] || actual.resolvedModeCategory || '',
    slug: actual.slug || '',
    downgraded: Boolean(modelDowngraded || thinkingDowngraded),
  };
}
