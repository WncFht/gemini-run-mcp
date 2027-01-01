import { randomUUID } from 'node:crypto';
import { StringDecoder } from 'node:string_decoder';

// Single volatile protocol constants table.
export const PROTO = {
  origin: 'https://gemini.google.com',
  rpcPrefix: '/_/BardChatUi',
  defaultBl: 'boq_gemini-web-uiserver_20261120.16_p0',
  gqlSignature: '2//jkyLeqbh5nmFyM/1TSaWdaQv9jYNtCq858xN60Xi+M=',
  gqlStopSignature: '2/JhL8GIbdRGuC0vQBPDR5QO8bf0j8tbEVB0TOzsiOOFU=',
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
    'REQUIRES_CLIENT_ACTION',
  ]),
};

// Official GOAL_STATUS enum from Gemini Web frontend bundle.
export const GOAL_STATUS = {
  UNSPECIFIED: 0,
  DONE: 1,
  BLOCKED: 2,
  FAILED: 3,
  RUNNING: 4,
};

// Official RemyConfirmationCard cardStyle enum.
export const CARD_STYLE = {
  PERMISSION: 1,
  DRAFT_APPROVAL: 2,
  TRANSPARENT: 3,
  HORIZONTAL_MEDIA: 4,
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

export function normalizeRpcPrefix(raw) {
  const s = String(raw || '').trim().replace(/\/+$/, '');
  const idx = s.indexOf('/_/BardChatUi');
  return s.startsWith('/') && idx >= 0 ? `${s.slice(0, idx)}/_/BardChatUi` : PROTO.rpcPrefix;
}

export function resolveRpcPrefix(auth) {
  const au = String(auth?.authuser || '0').trim() || '0';
  const fallback = /^\d+$/.test(au) && au !== '0' ? `/u/${au}${PROTO.rpcPrefix}` : PROTO.rpcPrefix;
  return normalizeRpcPrefix(auth?.rpcPrefix || fallback);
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
  const gqlBase = `${base}${prefix}/graphql/schemas/GEMINI_WEB_GRAPHQL`;
  return {
    xsrfUrl: `${base}${prefix}/graphql/xsrfToken`,
    batchexecuteUrl: `${base}${prefix}/data/batchexecute`,
    gqlSubscribeUrl: `${gqlBase}/executeSubscription`,
    gqlQueryUrl: `${gqlBase}/executeQuery`,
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
  const { batchexecuteUrl } = buildRpcEndpoints(resolveRpcPrefix(auth), effOrigin);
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

export function buildExtHeader({
  bl = PROTO.defaultBl,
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
  return Buffer.concat(parts).toString('base64');
}

export function resolveModelAndEffort(requestedModel = 'auto', requestedEffort = 'high', availableModels = []) {
  const effKey = String(requestedEffort || 'auto').trim().toLowerCase();
  const thinkingNum = Object.hasOwn(THINKING_LEVEL, effKey)
    ? THINKING_LEVEL[effKey]
    : (Object.hasOwn(THINKING_LEVEL_ENUM_TO_INT, effKey.toUpperCase()) ? THINKING_LEVEL_ENUM_TO_INT[effKey.toUpperCase()] : null);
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
    const exactAuto = models.find(m => m?.displayName && norm(m.displayName) === 'auto');
    const rec = exactAuto || pickByCat(MODE_CATEGORY.auto);
    const cat = rec?.modeCategoryNum ?? MODE_CATEGORY_ENUM_TO_INT[rec?.modeCategory] ?? MODE_CATEGORY.auto;
    return make(cat, rec?.id || '', rec?.displayName || 'Auto');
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
  const catAlias = Object.hasOwn(MODE_CATEGORY, lower) ? lower : (Object.hasOwn(FALLBACK_MODEL_CATEGORY, lower) ? FALLBACK_MODEL_CATEGORY[lower] : null);
  if (catAlias) {
    const catNum = MODE_CATEGORY[catAlias];
    const rec = pickByCat(catNum);
    return make(catNum, rec?.id || '', rec?.displayName || catAlias);
  }
  const upper = raw.toUpperCase().replace(/[\s-]+/g, '_');
  if (Object.hasOwn(MODE_CATEGORY_ENUM_TO_INT, upper)) {
    const catNum = MODE_CATEGORY_ENUM_TO_INT[upper];
    const rec = pickByCat(catNum);
    return make(catNum, rec?.id || '', rec?.displayName || upper);
  }
  const names = models.map(m => m?.displayName).filter(Boolean).join(', ');
  throw new Error(`Unknown model "${raw}".${names ? ` Available: ${names}` : ''} Or pass auto / 16-hex modeId.`);
}

export function buildSubscribeBody({
  prompt,
  turnId = randomUUID(),
  auth,
  modelSpec,
  identifiers = {},
  attachments = [],
  remyMetadata = null,
}) {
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
    isAgentChat: true,
    userSelectedFeatureMode: 'FEATURE_MODE_REMY',
    clientTurnId: turnId,
    identifiers: ids,
  };
  if (remyMetadata && typeof remyMetadata === 'object') reqObj.remyMetadata = remyMetadata;
  if (modelSpec.modeId) reqObj.requestedModeId = modelSpec.modeId;
  if (modelSpec.modeCategoryNum > 0) reqObj.requestedModeCategory = modelSpec.modeCategory;
  if (modelSpec.thinkingNum > 0) reqObj.requestedThinkingLevel = modelSpec.thinkingLevel;

  return {
    turnId,
    body: JSON.stringify({
      querySignature: PROTO.gqlSignature,
      variables: {
        input: { request: reqObj, clientTurnId: turnId },
        turnConnections: [],
        sidebarConnections: [],
        isAgentDirectMessage: false,
      },
    }),
  };
}

// Incremental parser for streaming JSON arrays of objects (`[{...},{...}]`) from executeSubscription.
export function createJsonObjectStreamParser({ maxObjectBytes = 4 * 1024 * 1024 } = {}) {
  const decoder = new StringDecoder('utf8');
  let buf = '';
  let scan = null;
  let skipping = null;

  function stepState(st, startIdx) {
    for (let i = startIdx; i < buf.length; i++) {
      const ch = buf[i];
      if (st.inStr) {
        if (st.esc) st.esc = false;
        else if (ch === '\\') st.esc = true;
        else if (ch === '"') st.inStr = false;
        continue;
      }
      if (ch === '"') st.inStr = true;
      else if (ch === '{') st.depth++;
      else if (ch === '}' && --st.depth === 0) return i + 1;
    }
    return -1;
  }

  function scanObjectEnd(start) {
    if (!scan || scan.start !== start) {
      scan = { start, idx: start, depth: 0, inStr: false, esc: false };
    }
    const end = stepState(scan, scan.idx);
    if (end !== -1) {
      scan = null;
      return end;
    }
    scan.idx = buf.length;
    return -1;
  }

  function drain(flush) {
    const out = [];
    let pos = 0;
    while (pos < buf.length) {
      if (skipping) {
        const end = stepState(skipping, pos);
        if (end === -1) { pos = buf.length; break; }
        skipping = null;
        pos = end;
        continue;
      }
      while (pos < buf.length && ' \t\r\n[,]'.includes(buf[pos])) pos++;
      if (pos >= buf.length) { scan = null; break; }
      if (buf[pos] !== '{') {
        scan = null;
        const nextBrace = buf.indexOf('{', pos);
        if (nextBrace === -1) { pos = buf.length; break; }
        pos = nextBrace;
        continue;
      }
      const end = scanObjectEnd(pos);
      if (end === -1) {
        if (flush) {
          scan = null;
          pos = buf.length;
        } else if (Buffer.byteLength(buf.slice(pos), 'utf8') > maxObjectBytes) {
          // Stay synchronized across chunks until the oversized object closes.
          skipping = { depth: scan.depth, inStr: scan.inStr, esc: scan.esc };
          scan = null;
          pos = buf.length;
        }
        break;
      }
      const slice = buf.slice(pos, end);
      pos = end;
      if (Buffer.byteLength(slice, 'utf8') > maxObjectBytes) continue;
      try {
        const obj = JSON.parse(slice);
        if (obj && typeof obj === 'object') out.push(obj);
      } catch {
        // Skip malformed object.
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

export function isAutoApprovablePermissionCard(card) {
  return Boolean(
    card &&
    card.kind === 'action_card' &&
    card.cardStyle === CARD_STYLE.PERMISSION &&
    card.approveQuery &&
    !card.disabled,
  );
}

export function detectBlockingCards(node, conversationId = '', out = [], uri = '') {
  if (!node || typeof node !== 'object') return out;
  if (Array.isArray(node)) {
    if (
      node.length === 2 &&
      Array.isArray(node[0]) && node[0].length === 1 && typeof node[0][0] === 'string' &&
      node[1] && typeof node[1] === 'object' && !Array.isArray(node[1])
    ) {
      return detectBlockingCards(node[1], conversationId, out, node[0][0]);
    }
    for (const item of node) detectBlockingCards(item, conversationId, out, uri);
    return out;
  }
  const origin = Array.isArray(node['8']) ? node['8'] : null;
  const originRequestId = typeof origin?.[1] === 'string' && origin[1] ? origin[1] : '';
  const originResponseId = typeof origin?.[2] === 'string' && origin[2] ? origin[2] : '';
  const cardMeta = (fallbackSubCid = '') => {
    const rawSubCid = (typeof origin?.[0] === 'string' && origin[0]) || fallbackSubCid;
    const isSubagent = Boolean(rawSubCid && conversationId && rawSubCid !== conversationId);
    return {
      ...(uri ? { uri } : {}),
      ...(originRequestId ? { originRequestId } : {}),
      ...(originResponseId ? { originResponseId } : {}),
      ...(isSubagent ? { subagentCid: rawSubCid, ...(originRequestId ? { subagentTurnId: originRequestId } : {}) } : {}),
    };
  };
  if (Array.isArray(node['151']) && node['151'].length) {
    if (origin?.[3] === true) return out;
    const qs = Array.isArray(node['151'][0]) ? node['151'][0] : node['151'];
    const first = Array.isArray(qs?.[0]) ? String(qs[0][0] || '').trim() : '';
    if (first) {
      out.push({
        kind: 'questionnaire',
        title: first,
        summary: `Questionnaire (${qs.length} question(s)): ${first}`,
        ...cardMeta(),
      });
      return out;
    }
  }
  if (Array.isArray(node['154']) && node['154'].length >= 3) {
    if (origin?.[3] === true) return out;
    const p = node['154'];
    const title = String(p[1] || 'Action confirmation').trim();
    const warning = String(p[2] || '').trim();
    const btn = Array.isArray(p[6]) ? p[6][0] : null;
    const approveQuery = typeof btn?.[1]?.[3] === 'string' ? btn[1][3].trim() : '';
    const disabled = btn?.[2] === true;
    const cardStyle = typeof p[9] === 'number' ? p[9] : null;
    out.push({
      kind: 'action_card',
      title,
      summary: warning ? `${title}: ${warning}` : title,
      ...(cardStyle !== null ? { cardStyle } : {}),
      ...(approveQuery ? { approveQuery } : {}),
      ...(disabled ? { disabled: true } : {}),
      ...cardMeta(typeof p[18] === 'string' ? p[18] : ''),
    });
    return out;
  }
  for (const v of Object.values(node)) {
    if (v && typeof v === 'object') detectBlockingCards(v, conversationId, out);
  }
  return out;
}

export function detectBlockingCard(node, conversationId = '') {
  return detectBlockingCards(node, conversationId)[0] || null;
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

export function extractFrameSnapshot(item, fallbackConversationId = '') {
  const snap = {
    phase: '',
    conversationId: '',
    requestId: '',
    responseId: '',
    resumeToken: '',
    text: '',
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
  if (typeof gen.resumeToken === 'string' && gen.resumeToken) snap.resumeToken = gen.resumeToken;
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
  const cardCid = snap.conversationId || fallbackConversationId;
  snap.blockingCard = detectBlockingCard(chosen, cardCid) || detectBlockingCard(resp, cardCid);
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

function compareTimestamp(a, b) {
  return (a[0] - b[0]) || (a[1] - b[1]);
}

function decodeHnvqhbTurn(t) {
  if (!Array.isArray(t)) return null;
  const ids = Array.isArray(t[0]) ? t[0] : [];
  const parent = Array.isArray(t[1]) ? t[1] : [];
  const q0 = Array.isArray(t[2]?.[0]) ? t[2][0][0] : t[2]?.[0];
  const hasPromptText = typeof q0 === 'string'
    ? q0.trim().length > 0
    : (Array.isArray(q0) && q0.some(x => typeof x === 'string' && x.trim().length > 0));
  const parentReqId = String(parent[1] || '');
  const clientTurnId = typeof t[15] === 'string' ? t[15].trim() : '';
  // Real wire evidence: client-initiated turns (including web image-only follow-ups) carry UUID t[15];
  // cloud system continuation turns always have t[15] absent/empty AND no query.text at t[2][0][0].
  const isSystemContinuation = Boolean(parentReqId) && !hasPromptText && !clientTurnId;
  const t3 = Array.isArray(t[3]) ? t[3] : [];
  const cands = Array.isArray(t3[0]) ? t3[0] : [];
  const cand = Array.isArray(cands[0]) && typeof cands[0][0] === 'string'
    ? cands[0]
    : (typeof cands[0] === 'string' ? cands : []);
  const rawSubcards = [];
  let hasBlockedGoal = false;
  for (const item of Array.isArray(t3[4]) ? t3[4] : []) {
    const s12 = item?.[12];
    if (!Array.isArray(s12)) continue;
    if (Array.isArray(s12[10])) {
      for (const sc of s12[10]) {
        if (!Array.isArray(sc)) continue;
        rawSubcards.push({
          cid: typeof sc[1] === 'string' ? sc[1] : '',
          status: typeof sc[2]?.[4]?.[0] === 'number' ? sc[2][4][0] : null,
          isComplete: sc[2]?.[13] === true,
        });
      }
    } else if (s12[4]?.[0] === GOAL_STATUS.BLOCKED) {
      hasBlockedGoal = true;
    }
  }
  // Deduplicate subcards by cid keeping the last reported state.
  const subcardByCid = new Map();
  const subcards = [];
  for (const sc of rawSubcards) {
    if (!sc.cid) subcards.push(sc);
    else subcardByCid.set(sc.cid, sc);
  }
  subcards.push(...subcardByCid.values());
  const settledSubCids = new Set(
    subcards
      .filter(sc => sc.isComplete || sc.status === GOAL_STATUS.DONE || sc.status === GOAL_STATUS.FAILED)
      .map(sc => sc.cid)
      .filter(Boolean),
  );
  const conversationId = String(ids[0] || '');
  const blockingCards = (cand[12] ? detectBlockingCards(cand[12], conversationId) : [])
    .filter(c => !(c.subagentCid && settledSubCids.has(c.subagentCid)));
  const blockedSubagentCids = [...new Set(
    subcards
      .filter(sc => sc.status === GOAL_STATUS.BLOCKED && !sc.isComplete && sc.cid)
      .map(sc => sc.cid),
  )];
  const ts = Array.isArray(t[4]) ? [Number(t[4][0] || 0), Number(t[4][1] || 0)] : [0, 0];
  return {
    conversationId,
    requestId: String(ids[1] || ''),
    responseId: typeof cand[0] === 'string' ? cand[0] : '',
    parentRequestId: parentReqId,
    clientTurnId,
    timestamp: ts,
    isSystemContinuation,
    text: Array.isArray(cand[1]) && typeof cand[1][0] === 'string' ? cand[1][0] : '',
    candStatus: Array.isArray(cand[8]) && typeof cand[8][0] === 'number' ? cand[8][0] : null,
    completeFlag: t3[9] === true || t3[9] === 1,
    stoppedFlag: t3[10] === true || t3[10] === 1,
    subcards,
    blockedSubagentCids,
    hasBlockedGoal,
    modelAttributionName: typeof t3[21] === 'string' ? t3[21] : '',
    modeCatNum: typeof t3[24] === 'number' ? t3[24] : null,
    thinkingNum: typeof t3[25] === 'number' ? t3[25] : null,
    slug: typeof t3[31] === 'string' ? t3[31] : '',
    thoughtHeaders: typeof cand[37]?.[0]?.[0] === 'string'
      ? cand[37][0][0].split('\n').map(s => s.trim()).filter(Boolean)
      : [],
    blockingCards,
    blockingCard: blockingCards[0] || null,
  };
}

export function parseValidXsrfToken(raw, contentType = '') {
  if (/(?:text\/html|application\/xhtml\+xml)/i.test(String(contentType || ''))) return '';
  const tok = String(raw || '').replace(/\r?\n$/, '');
  if (!tok || tok.startsWith('<') || !/^[\x21-\x7e]{1,512}$/.test(tok)) return '';
  try {
    new Headers({ 'X-Framework-XSRF-Token': tok });
    return tok;
  } catch {
    return '';
  }
}

export function parseHnvqhbResponse(
  rawText,
  { rootReqId = '', targetReqId = '', targetRespId = '', clientTurnId = '', latest = false } = {},
) {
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
      const code = String(entry[2] ?? 'er');
      if (AUTH_ERROR_CODES.has(code)) {
        return { authExpired: true, turn: null, errorCode: code };
      }
      return { authExpired: false, turn: null, rpcError: true, errorCode: code };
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
  const anchorReqId = rootReqId || targetReqId;
  if (!anchorReqId && !targetRespId && !clientTurnId && !latest) return { authExpired: false, turn: null };

  // hNvQHb returns newest-first; reverse to chronological order.
  const turns = rawTurns.map(decodeHnvqhbTurn).filter(Boolean).reverse();
  let root;
  if (anchorReqId) {
    root = turns.find(t => t.requestId === anchorReqId) ||
      (targetRespId && turns.find(t => t.responseId === targetRespId && t.isSystemContinuation && t.parentRequestId === anchorReqId)) ||
      null;
  } else {
    root = (targetRespId && turns.find(t => t.responseId === targetRespId)) ||
      (clientTurnId && turns.find(t => t.clientTurnId === clientTurnId)) ||
      null;
    if (!root && latest) {
      root = turns.findLast(t => !t.isSystemContinuation) || turns.at(-1) || null;
      if (root?.isSystemContinuation) {
        const seen = new Set(root.requestId ? [root.requestId] : []);
        while (root.parentRequestId && !seen.has(root.parentRequestId)) {
          const parent = turns.find(t => t.requestId === root.parentRequestId);
          if (!parent) break;
          seen.add(parent.requestId);
          root = parent;
        }
      }
    }
  }
  if (!root) return { authExpired: false, turn: null };

  // Walk immutable root -> system continuation chain; pick latest surviving sibling by timestamp.
  const hasOpen = list => list.some(
    sc => !sc.isComplete && sc.status !== GOAL_STATUS.DONE && sc.status !== GOAL_STATUS.FAILED,
  );
  const hasRunning = list => list.some(
    sc => !sc.isComplete && sc.status !== GOAL_STATUS.DONE && sc.status !== GOAL_STATUS.FAILED && sc.status !== GOAL_STATUS.BLOCKED,
  );
  let cur = root;
  let sawSubcards = cur.subcards.length > 0;
  let ancestorHasOpenSubcards = false;
  let ancestorHasRunningSubcards = false;
  let ancestorBlockingCards = [];
  let ancestorBlockedSubagentCids = [];
  const visited = new Set(cur.requestId ? [cur.requestId] : []);
  const ancestorReqIds = [];
  for (;;) {
    if (!cur.requestId) break;
    const children = turns.filter(
      t => t.isSystemContinuation && t.parentRequestId === cur.requestId && t.requestId && !visited.has(t.requestId),
    );
    if (!children.length) break;
    children.sort((a, b) => compareTimestamp(a.timestamp, b.timestamp));
    const next = children.at(-1);
    ancestorReqIds.push(cur.requestId);
    if (cur.subcards.length > 0) {
      ancestorHasOpenSubcards = hasOpen(cur.subcards);
      ancestorHasRunningSubcards = hasRunning(cur.subcards);
      ancestorBlockedSubagentCids = cur.blockedSubagentCids;
      ancestorBlockingCards = cur.blockingCards;
    } else if (cur.text.trim() || cur.stoppedFlag) {
      ancestorHasOpenSubcards = false;
      ancestorHasRunningSubcards = false;
      ancestorBlockedSubagentCids = [];
      ancestorBlockingCards = cur.stoppedFlag ? [] : cur.blockingCards;
    } else if (cur.blockingCards.length > 0) {
      ancestorBlockingCards = cur.blockingCards;
    }
    visited.add(next.requestId);
    cur = next;
    sawSubcards ||= cur.subcards.length > 0;
  }

  // Frontier-turn authority when cur has text or reports its own subcards (immune to stale unhydrated ancestor subcards);
  // for empty, subcard-less intermediate wakeup continuations, inherit open ancestor subcards and unresolved blocking state.
  const inheritAncestor = !cur.subcards.length && !cur.text.trim() && !cur.stoppedFlag;
  const hasOpenSubcards = cur.subcards.length > 0
    ? hasOpen(cur.subcards)
    : (inheritAncestor && ancestorHasOpenSubcards);
  const hasRunningSubcards = cur.subcards.length > 0
    ? hasRunning(cur.subcards)
    : (inheritAncestor && ancestorHasRunningSubcards);
  const blockingCards = cur.blockingCards.length > 0
    ? cur.blockingCards
    : (inheritAncestor ? ancestorBlockingCards : []);
  const blockedSubagentCids = cur.subcards.length > 0
    ? cur.blockedSubagentCids
    : (inheritAncestor ? ancestorBlockedSubagentCids : []);
  const hasBlocked = Boolean(
    blockingCards.length ||
      cur.hasBlockedGoal ||
      blockedSubagentCids.length,
  );
  const isStopped = Boolean(cur.stoppedFlag && !cur.text.trim());

  return {
    authExpired: false,
    turn: {
      conversationId: cur.conversationId,
      rootRequestId: anchorReqId || root.requestId,
      requestId: cur.requestId,
      responseId: cur.responseId,
      ancestorReqIds,
      isRootTurn: cur.requestId === root.requestId,
      text: cur.text,
      completeFlag: cur.completeFlag,
      candStatus: cur.candStatus,
      isStopped,
      hasSubcards: sawSubcards,
      curHasSubcards: cur.subcards.length > 0,
      hasOpenSubcards,
      hasRunningSubcards,
      hasBlocked,
      blockedSubagentCids,
      thoughtHeaders: cur.thoughtHeaders,
      blockingCards,
      blockingCard: blockingCards[0] || null,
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

  const isAutoRequested = reqCatNum === MODE_CATEGORY.auto || String(requested.requestedModel || '').trim().toLowerCase() === 'auto';
  const modelDowngraded =
    reqCatNum > 0 && !isAutoRequested &&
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
