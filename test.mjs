import assert from 'node:assert/strict';
import { createCipheriv, createHash, pbkdf2Sync } from 'node:crypto';
import { execFileSync, spawn } from 'node:child_process';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  renameSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import { tmpdir } from 'node:os';
import { join, sep } from 'node:path';
import { createInterface } from 'node:readline';
import { DatabaseSync } from 'node:sqlite';
import { setTimeout as delay } from 'node:timers/promises';
import { after, test } from 'node:test';
import {
  acquireFileLock,
  authPaths,
  bootstrapFromAgent,
  decryptChromiumCookieValue,
  extractBrowserCookiesFromDb,
  filterGoogleCookies,
  probeAuthusers,
  readAuth,
  refreshAuthSingleflight,
  runAuthCli,
  writeAuth,
} from './auth.mjs';
import { prepareTurnContext, sniffBinaryMime } from './context.mjs';
import {
  AUTH_ERROR_CODES,
  GOAL_STATUS,
  MODE_CATEGORY,
  THINKING_LEVEL,
  THINKING_LEVEL_ENUM_TO_INT,
  buildSubscribeBody,
  buildWebUrl,
  computeActualAttribution,
  createJsonObjectStreamParser,
  detectBlockingCard,
  extractFrameSnapshot,
  parseHnvqhbResponse,
  parseValidXsrfToken,
  resolveModelAndEffort,
} from './protocol.mjs';
import { readRunReadOnly } from './run-reader.mjs';
import * as store from './store.mjs';
import {
  AuthExpiredError,
  clearScottyCache,
  configureProxy,
  executeTurn,
  pollTurn,
  scottyUpload,
  stopTurn,
  submitTurn,
} from './transport.mjs';

const selfDir = import.meta.dirname;
const tmp = mkdtempSync(join(tmpdir(), 'gemini-mcp-tests-'));
const ws = join(tmp, 'ws');
mkdirSync(ws);

const liveClients = new Set();
const PROXY_ENV_KEYS = ['HTTP_PROXY', 'http_proxy', 'HTTPS_PROXY', 'https_proxy', 'NO_PROXY', 'no_proxy'];
const initialProxyEnv = Object.fromEntries(
  PROXY_ENV_KEYS.filter(k => k in process.env).map(k => [k, process.env[k]]),
);

after(async () => {
  await Promise.all([...liveClients].map(c => c.close()));
  for (const k of PROXY_ENV_KEYS) delete process.env[k];
  try { configureProxy(''); } catch { /* ignore */ }
  for (const k of PROXY_ENV_KEYS) {
    if (k in initialProxyEnv) process.env[k] = initialProxyEnv[k];
  }
  rmSync(tmp, { recursive: true, force: true });
});

function listen(server, host = '127.0.0.1') {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, host, () => {
      server.off('error', reject);
      resolve(server.address());
    });
  });
}

function closeServer(server) {
  return new Promise(resolve => {
    try {
      server.closeAllConnections?.();
      server.close(() => resolve());
    } catch {
      resolve();
    }
  });
}

function generateTestCerts(dir) {
  const certDir = join(dir, 'certs');
  mkdirSync(certDir, { recursive: true });
  const caKey = join(certDir, 'ca.key');
  const caCert = join(certDir, 'ca.pem');
  const key = join(certDir, 'server.key');
  const csr = join(certDir, 'server.csr');
  const cert = join(certDir, 'server.pem');
  const ext = join(certDir, 'ext.cnf');
  writeFileSync(
    ext,
    'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1\n',
  );
  const ssl = args => execFileSync('openssl', args, { stdio: ['ignore', 'ignore', 'pipe'] });
  ssl(['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes',
    '-keyout', caKey, '-out', caCert, '-days', '2', '-subj', '/CN=GeminiTestCA']);
  ssl(['req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes',
    '-keyout', key, '-out', csr, '-subj', '/CN=localhost']);
  ssl(['x509', '-req', '-in', csr, '-CA', caCert, '-CAkey', caKey, '-CAcreateserial',
    '-out', cert, '-days', '2', '-extfile', ext]);
  return { caCert, key: readFileSync(key), cert: readFileSync(cert) };
}

const certs = generateTestCerts(tmp);

async function until(fn, message = 'condition', timeoutMs = 10000) {
  const deadline = performance.now() + timeoutMs;
  for (;;) {
    const value = await fn();
    if (value) return value;
    assert.ok(performance.now() < deadline, `timed out waiting for ${message}`);
    await delay(20);
  }
}

function makeBatchexecute(rpcId, payload) {
  const inner = typeof payload === 'string' ? payload : JSON.stringify(payload);
  const outer = JSON.stringify([['wrb.fr', rpcId, inner, null, null, null, 'generic']]);
  return `)]}'\n\n${outer.length}\n${outer}\n`;
}

function makeWrbError(rpcId, codes) {
  const outer = JSON.stringify([['wrb.fr', rpcId, null, null, null, codes, 'generic']]);
  return `)]}'\n\n${outer.length}\n${outer}\n`;
}

function makeHnvqhbTurn({
  conversationId = 'c_1234567890abcdef',
  requestId = 'r_1111',
  responseId = 'rc_1111',
  parentRequestId = '',
  parentResponseId = '',
  clientTurnId = '',
  timestamp = [1798485000, 0],
  userPrompts = ['user prompt'],
  text = 'ok',
  completeFlag = true,
  stoppedFlag = null,
  candStatus = 2,
  modelAttributionName = 'Gemini Test',
  modeCatNum = 3,
  thinkingNum = 2,
  slug = 'test-slug',
  thoughtText = '',
  blockingCard = null,
  subcards = [],
  topGoalStatus = null,
} = {}) {
  const cand = [];
  cand[0] = responseId;
  cand[1] = [text];
  cand[8] = candStatus === null ? null : [candStatus];
  if (blockingCard) cand[12] = blockingCard;
  if (thoughtText) cand[37] = [[thoughtText]];
  const t3 = [];
  t3[0] = [cand];
  if (subcards.length || topGoalStatus !== null) {
    const items = [];
    for (const sc of subcards) {
      const s2 = [];
      if (sc.status != null) s2[4] = [sc.status, sc.cid || 'c_sub'];
      if (sc.isComplete) s2[13] = true;
      const s12 = [];
      s12[10] = [[sc.title || 'subtask', sc.cid || 'c_sub', s2]];
      const entry = [];
      entry[12] = s12;
      items.push(entry);
    }
    if (topGoalStatus !== null) {
      const s12 = [];
      s12[4] = [topGoalStatus, conversationId];
      const entry = [];
      entry[12] = s12;
      items.push(entry);
    }
    t3[4] = items;
  }
  t3[9] = completeFlag;
  if (stoppedFlag !== null) t3[10] = stoppedFlag;
  t3[21] = modelAttributionName;
  t3[24] = modeCatNum;
  t3[25] = thinkingNum;
  t3[31] = slug;
  const turn = [];
  turn[0] = [conversationId, requestId];
  turn[1] = parentRequestId ? [conversationId, parentRequestId, parentResponseId] : null;
  turn[2] = [userPrompts];
  turn[3] = t3;
  turn[4] = timestamp;
  if (clientTurnId) turn[15] = clientTurnId;
  return turn;
}

function connectMcp({ env = process.env, nodeArgs = [] } = {}) {
  const child = spawn(process.execPath, [...nodeArgs, join(selfDir, 'server.mjs')], {
    cwd: ws,
    env,
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  let stderr = '';
  child.stderr.setEncoding('utf8').on('data', d => { stderr += d; });
  const pending = new Map();
  let nextId = 0;
  function fail(err) {
    for (const { reject } of pending.values()) reject(err);
    pending.clear();
  }
  child.on('error', fail);
  child.stdin.on('error', fail);
  const closed = new Promise(resolve => child.once('close', (code, signal) => {
    fail(new Error(`MCP exited (code=${code}, signal=${signal}): ${stderr}`));
    resolve({ code, signal, stderr });
  }));
  createInterface({ input: child.stdout }).on('line', line => {
    const m = JSON.parse(line);
    const entry = pending.get(m.id);
    if (!entry) return;
    if (m.error) entry.reject(new Error(m.error.message));
    else entry.resolve(m.result);
  });
  const write = msg => child.stdin.write(JSON.stringify({ jsonrpc: '2.0', ...msg }) + '\n');
  function rpc(method, params) {
    const id = ++nextId;
    let timer;
    const promise = new Promise((resolve, reject) => {
      pending.set(id, { resolve, reject });
      timer = setTimeout(() => reject(new Error(`MCP request timed out: ${method}`)), 30_000);
      write({ id, method, params });
    }).finally(() => { clearTimeout(timer); pending.delete(id); });
    return Object.assign(promise, { id });
  }
  async function call(name, args = {}) {
    const result = await rpc('tools/call', { name, arguments: args });
    const payload = JSON.parse(result.content[0].text);
    assert.equal(Boolean(result.isError), !payload.ok);
    return payload;
  }
  const client = {
    rpc,
    call,
    notify: (method, params) => write({ method, params }),
    child,
    closed,
    getStderr: () => stderr,
    async close() {
      if (child.exitCode !== null || child.signalCode !== null) return closed;
      child.stdin.end();
      return closed;
    },
  };
  liveClients.add(client);
  return client;
}

function runWatcher(args, extraEnv = {}, nodeArgs = []) {
  const child = spawn(process.execPath, [...nodeArgs, join(selfDir, 'wait.mjs'), ...args], {
    cwd: ws,
    env: { ...process.env, ...extraEnv },
    stdio: ['ignore', 'pipe', 'pipe'],
    timeout: 15000,
  });
  let stdout = '', stderr = '';
  child.stdout.setEncoding('utf8').on('data', d => { stdout += d; });
  child.stderr.setEncoding('utf8').on('data', d => { stderr += d; });
  const done = new Promise((resolve, reject) => {
    child.once('error', reject);
    child.once('close', code => resolve({ code, stdout, stderr }));
  });
  return { child, done };
}

async function execWatcher(args, extraEnv = {}, expected = 0, nodeArgs = []) {
  const { code, stdout, stderr } = await runWatcher(args, extraEnv, nodeArgs).done;
  assert.equal(code, expected, stderr || stdout);
  const raw = expected === 2 ? stderr : stdout;
  assert.equal(expected === 2 ? stdout : stderr, '');
  const line = raw.trimEnd();
  assert.ok(!line.includes('\n'), `expected single JSON line, got: ${raw}`);
  return JSON.parse(line);
}

// =============================================================================
// 1. protocol.mjs
// =============================================================================

test('protocol: enums forbid 3=DEEP_THINK, resolveModelAndEffort, computeActualAttribution, buildWebUrl', () => {
  assert.ok(!Object.values(THINKING_LEVEL).includes(3));
  assert.ok(!Object.values(THINKING_LEVEL_ENUM_TO_INT).includes(3));
  assert.ok(!('THINKING_LEVEL_DEEP_THINK' in THINKING_LEVEL_ENUM_TO_INT));
  assert.equal(THINKING_LEVEL.auto, 0);
  assert.equal(THINKING_LEVEL.low, 1);
  assert.equal(THINKING_LEVEL.medium, 4);
  assert.equal(THINKING_LEVEL.high, 2);
  assert.equal(MODE_CATEGORY.ultra, 8);
  assert.ok(AUTH_ERROR_CODES.has('1061') && AUTH_ERROR_CODES.has('7') && AUTH_ERROR_CODES.has('16'));

  const models = [
    { id: 'aaaa1111bbbb2222', displayName: 'Carbon Ultra', modeCategory: 'MODE_CATEGORY_ULTRA', modeCategoryNum: 8 },
    { id: 'cccc3333dddd4444', displayName: 'Neon Pro', modeCategory: 'MODE_CATEGORY_PRO', modeCategoryNum: 3 },
    { id: 'eeee5555ffff6666', displayName: 'Helium Fast', modeCategory: 'MODE_CATEGORY_FAST', modeCategoryNum: 1 },
  ];
  assert.equal(resolveModelAndEffort('carbon', 'high', models).modeId, 'aaaa1111bbbb2222');
  assert.equal(resolveModelAndEffort('neon', 'medium', models).thinkingNum, 4);
  assert.equal(resolveModelAndEffort('helium', 'low', models).modeCategoryNum, 1);
  assert.equal(resolveModelAndEffort('Neon Pro', 'auto', models).modeId, 'cccc3333dddd4444');
  assert.equal(resolveModelAndEffort('eeee5555ffff6666', 'low', models).modeCategoryNum, 1);
  assert.equal(resolveModelAndEffort('auto', 'high', models).modeCategoryNum, 4);
  // Real Ultra/Pro accounts expose Auto with cat=6 (FLASH_LITE) + explicit modeId; exact displayName match must resolve it.
  const modelsWithAuto6 = [...models, { id: '8c46e95b1a07cecc', displayName: 'Auto', modeCategory: 'MODE_CATEGORY_FLASH_LITE', modeCategoryNum: 6 }];
  const autoResolved = resolveModelAndEffort('auto', 'high', modelsWithAuto6);
  assert.equal(autoResolved.modeId, '8c46e95b1a07cecc');
  assert.equal(autoResolved.modeCategoryNum, 6);
  assert.throws(() => resolveModelAndEffort('auto', 'DEEP_THINK', models), /Unsupported reasoningEffort/);
  assert.throws(() => resolveModelAndEffort('auto', '3', models), /Unsupported reasoningEffort/);
  assert.throws(() => resolveModelAndEffort('nonexistent-model', 'high', models), /Unknown model/);

  // Downgrade rankings: auto(0) < low(1) < medium(4) < high(2).
  assert.equal(computeActualAttribution({ modeCategoryNum: 3, thinkingNum: 2 }, { modeCatNum: 3, thinkingNum: 4 }).downgraded, true);
  assert.equal(computeActualAttribution({ modeCategoryNum: 3, thinkingNum: 4 }, { modeCatNum: 3, thinkingNum: 1 }).downgraded, true);
  assert.equal(computeActualAttribution({ modeCategoryNum: 3, thinkingNum: 4 }, { modeCatNum: 3, thinkingNum: 2 }).downgraded, false);
  assert.equal(computeActualAttribution({ modeCategoryNum: 3, thinkingNum: 2 }, { modeCatNum: 3, thinkingNum: 2 }).downgraded, false);
  assert.equal(computeActualAttribution({ modeCategoryNum: 8, thinkingNum: 2 }, { modeCatNum: 3, thinkingNum: 2 }).downgraded, true);
  assert.equal(computeActualAttribution({ modeCategoryNum: 4, thinkingNum: 0 }, { modeCatNum: 1, thinkingNum: 1 }).downgraded, false);

  const attr = computeActualAttribution(
    { modeCategoryNum: 3, thinkingNum: 2 },
    { modelAttributionName: '3.0 Pro', resolvedModeCategory: 'MODE_CATEGORY_PRO', thinkingLevel: 'THINKING_LEVEL_MEDIUM', slug: 'pro-slug' },
  );
  assert.deepEqual(attr, {
    model: '3.0 Pro',
    thinkingLevel: 'medium',
    modeCategory: 'MODE_CATEGORY_PRO',
    slug: 'pro-slug',
    downgraded: true,
  });

  assert.equal(buildWebUrl('c_abc123def'), 'https://gemini.google.com/app/abc123def');
  assert.equal(buildWebUrl('abc123def', '2'), 'https://gemini.google.com/u/2/app/abc123def');
  assert.equal(buildWebUrl(''), '');
});

test('protocol: JSON object stream parser handles split UTF-8/emoji, maxObjectBytes, resumeToken, subscribe body', () => {
  const parser = createJsonObjectStreamParser({ maxObjectBytes: 4096 });
  const text = '你好世界🦊🚀';
  const raw = Buffer.from(JSON.stringify([
    { data: { generate: { phase: 'ROUTED', conversationId: 'c_1', requestId: 'r_1', resumeToken: 'tok-xyz' } } },
    { data: { generate: { phase: 'COMPLETED', turn: { response: { modelResponses: [{ markdownResponse: text }] } } } } },
  ]), 'utf8');
  const zhPos = raw.indexOf(Buffer.from('界'));
  const emojiPos = raw.indexOf(Buffer.from('🦊'));
  const chunks = [
    raw.subarray(0, zhPos + 1),
    raw.subarray(zhPos + 1, zhPos + 2),
    raw.subarray(zhPos + 2, emojiPos + 2),
    raw.subarray(emojiPos + 2, emojiPos + 3),
    raw.subarray(emojiPos + 3),
  ];
  const parsed = chunks.flatMap(c => parser.push(c)).concat(parser.end());
  assert.equal(parsed.length, 2);
  const s0 = extractFrameSnapshot(parsed[0]);
  assert.equal(s0.conversationId, 'c_1');
  assert.equal(s0.requestId, 'r_1');
  assert.equal(s0.resumeToken, 'tok-xyz');
  assert.equal(extractFrameSnapshot(parsed[1]).text, text);

  // Oversized object (both same-chunk and split across chunks) stays synchronized and parses subsequent objects.
  const p2 = createJsonObjectStreamParser({ maxObjectBytes: 120 });
  const out2 = p2.push(Buffer.from(`[{"big":"${'x'.repeat(200)}"},{"ok":1}]`)).concat(p2.end());
  assert.deepEqual(out2, [{ ok: 1 }]);
  const p3 = createJsonObjectStreamParser({ maxObjectBytes: 80 });
  const out3 = [
    ...p3.push(Buffer.from(`[{"nested":{"a":"${'y'.repeat(100)}`)),
    ...p3.push(Buffer.from(`"},"b":"{not-top-level}"},{"after":2}]`)),
    ...p3.end(),
  ];
  assert.deepEqual(out3, [{ after: 2 }]);

  // buildSubscribeBody always uses remy + MULTI_MODE_PICKER (no AST).
  const { body } = buildSubscribeBody({
    prompt: 'hi',
    auth: {},
    modelSpec: { modeCategoryNum: 3, modeCategory: 'MODE_CATEGORY_PRO', thinkingNum: 2, thinkingLevel: 'THINKING_LEVEL_EXTENDED', modeId: 'cccc3333dddd4444' },
  });
  const reqObj = JSON.parse(body).variables.input.request;
  assert.equal(reqObj.isAgentChat, true);
  assert.equal(reqObj.userSelectedFeatureMode, 'FEATURE_MODE_REMY');
  assert.deepEqual(reqObj.clientCapabilities, ['MULTI_MODE_PICKER']);
});

test('protocol: parseHnvqhbResponse auth expiry, no false positive on ServiceLogin text, strict ID match, exact indices, 151/154 cards', () => {
  assert.deepEqual(parseHnvqhbResponse('<html><body>Sign in</body></html>'), {
    authExpired: true, turn: null, errorCode: 'login_html',
  });
  assert.deepEqual(parseHnvqhbResponse('Redirect to accounts.google.com/ServiceLogin'), {
    authExpired: true, turn: null, errorCode: 'login_redirect',
  });

  // Normal answer containing accounts.google.com/ServiceLogin must NOT trigger authExpired.
  const serviceLoginAnswer = makeBatchexecute('hNvQHb', [[
    makeHnvqhbTurn({
      requestId: 'r_ok',
      responseId: 'rc_ok',
      text: 'The URL is https://accounts.google.com/ServiceLogin for reference.',
      completeFlag: true,
      candStatus: 2,
      modelAttributionName: 'Gemini Neon',
      modeCatNum: 3,
      thinkingNum: 2,
      slug: 'neon-v1',
      thoughtText: 'Step 1\nStep 2\n',
    }),
  ]]);
  const ok = parseHnvqhbResponse(serviceLoginAnswer, { targetReqId: 'r_ok' });
  assert.equal(ok.authExpired, false);
  assert.equal(ok.turn.text, 'The URL is https://accounts.google.com/ServiceLogin for reference.');
  assert.equal(ok.turn.completeFlag, true);
  assert.equal(ok.turn.candStatus, 2);
  assert.equal(ok.turn.modelAttributionName, 'Gemini Neon');
  assert.equal(ok.turn.modeCatNum, 3);
  assert.equal(ok.turn.thinkingNum, 2);
  assert.equal(ok.turn.slug, 'neon-v1');
  assert.deepEqual(ok.turn.thoughtHeaders, ['Step 1', 'Step 2']);

  // Auth error envelopes: wrb.fr null [7]/[16]/[1061] and er frame.
  for (const code of [7, 16, 1061]) {
    const r = parseHnvqhbResponse(makeWrbError('hNvQHb', [code]), { targetReqId: 'r_ok' });
    assert.equal(r.authExpired, true);
    assert.equal(r.errorCode, String(code));
  }
  const erFrame = `)]}'\n\n20\n[["er",null,401]]\n`;
  assert.deepEqual(parseHnvqhbResponse(erFrame), { authExpired: true, turn: null, errorCode: '401' });

  // Non-auth RPC error returns rpcError without authExpired.
  const nonAuth = parseHnvqhbResponse(makeWrbError('hNvQHb', [5]), { targetReqId: 'r_ok' });
  assert.equal(nonAuth.authExpired, false);
  assert.equal(nonAuth.rpcError, true);

  // Strict matching: never falls back to turns[-1].
  const twoTurns = makeBatchexecute('hNvQHb', [[
    makeHnvqhbTurn({ requestId: 'r_1', responseId: 'rc_1', text: 'first' }),
    makeHnvqhbTurn({ requestId: 'r_2', responseId: 'rc_2', text: 'second' }),
  ]]);
  assert.equal(parseHnvqhbResponse(twoTurns, { targetReqId: 'r_missing', targetRespId: 'rc_missing' }).turn, null);
  assert.equal(parseHnvqhbResponse(twoTurns, { targetRespId: 'rc_1' }).turn.text, 'first');
  const childOnly = makeBatchexecute('hNvQHb', [[
    makeHnvqhbTurn({ requestId: 'r_child', parentRequestId: 'r_root', responseId: 'rc_child', userPrompts: [] }),
  ]]);
  const child = parseHnvqhbResponse(childOnly, { rootReqId: 'r_root', targetRespId: 'rc_child' }).turn;
  assert.equal(child.requestId, 'r_child');
  assert.equal(child.rootRequestId, 'r_root');
  assert.equal(parseHnvqhbResponse(childOnly, { rootReqId: 'r_other', targetRespId: 'rc_child' }).turn, null);

  // Blocking cards 151 (questionnaire) and 154 (action_card).
  assert.deepEqual(detectBlockingCard({ 151: [[['Choose env?'], ['Confirm?']]] }), {
    kind: 'questionnaire',
    title: 'Choose env?',
    summary: 'Questionnaire (2 question(s)): Choose env?',
  });
  assert.deepEqual(detectBlockingCard({ 154: [null, 'Send email', 'External recipient'] }), {
    kind: 'action_card',
    title: 'Send email',
    summary: 'Send email: External recipient',
  });
  const cardResp = makeBatchexecute('hNvQHb', [[
    makeHnvqhbTurn({ requestId: 'r_card', completeFlag: false, candStatus: 1, blockingCard: { 154: [null, 'Delete', 'Irreversible'] } }),
  ]]);
  assert.equal(parseHnvqhbResponse(cardResp, { targetReqId: 'r_card' }).turn.blockingCard.kind, 'action_card');

  // System auto-continuation chain (newest-first on wire): r_user(empty) -> r_sys1(empty) -> r_sys2(final),
  // while NEVER advancing into a subsequent real user turn (r_next_user).
  const chainResp = makeBatchexecute('hNvQHb', [[
    makeHnvqhbTurn({ requestId: 'r_next_user', responseId: 'rc_next_user', parentRequestId: 'r_sys2', userPrompts: ['follow up'], text: 'other-user-answer' }),
    makeHnvqhbTurn({ requestId: 'r_sys2', responseId: 'rc_sys2', parentRequestId: 'r_sys1', userPrompts: [], text: 'final-synthesis' }),
    makeHnvqhbTurn({ requestId: 'r_sys1', responseId: 'rc_sys1', parentRequestId: 'r_user', userPrompts: [], text: '' }),
    makeHnvqhbTurn({ requestId: 'r_user', responseId: 'rc_user', text: '' }),
  ]]);
  const chained = parseHnvqhbResponse(chainResp, { rootReqId: 'r_user' }).turn;
  assert.equal(chained.requestId, 'r_sys2');
  assert.equal(chained.rootRequestId, 'r_user');
  assert.equal(chained.responseId, 'rc_sys2');
  assert.equal(chained.text, 'final-synthesis');

  // Sibling continuation turns sharing the same parentRequestId pick the latest timestamp,
  // and clientTurnId (t[15]) serves as fallback anchor.
  const siblingResp = makeBatchexecute('hNvQHb', [[
    makeHnvqhbTurn({ requestId: 'r_sib_old', parentRequestId: 'r_root', timestamp: [1798485010, 0], userPrompts: [], text: 'stale-sibling' }),
    makeHnvqhbTurn({ requestId: 'r_sib_new', parentRequestId: 'r_root', timestamp: [1798485040, 0], userPrompts: [], text: 'latest-sibling' }),
    makeHnvqhbTurn({ requestId: 'r_root', clientTurnId: 'ctid-1', timestamp: [1798485000, 0], text: 'preview' }),
  ]]);
  const sib = parseHnvqhbResponse(siblingResp, { clientTurnId: 'ctid-1' }).turn;
  assert.equal(sib.requestId, 'r_sib_new');
  assert.equal(sib.text, 'latest-sibling');

  // Open subcards, GOAL_STATUS.BLOCKED, and t3[10] stoppedFlag.
  const subOpenResp = makeBatchexecute('hNvQHb', [[
    makeHnvqhbTurn({
      requestId: 'r_sub',
      text: '正在并行调研...',
      completeFlag: true,
      candStatus: 2,
      subcards: [
        { cid: 'c_s1', status: GOAL_STATUS.DONE, isComplete: true },
        { cid: 'c_s2', status: null, isComplete: false },
      ],
    }),
  ]]);
  const subOpen = parseHnvqhbResponse(subOpenResp, { rootReqId: 'r_sub' }).turn;
  assert.equal(subOpen.hasSubcards, true);
  assert.equal(subOpen.hasOpenSubcards, true);
  assert.equal(subOpen.isRootTurn, true);

  const blockedGoal = parseHnvqhbResponse(makeBatchexecute('hNvQHb', [[
    makeHnvqhbTurn({ requestId: 'r_blk', text: '', topGoalStatus: GOAL_STATUS.BLOCKED }),
  ]]), { rootReqId: 'r_blk' }).turn;
  assert.equal(blockedGoal.hasBlocked, true);

  const stoppedTurn = parseHnvqhbResponse(makeBatchexecute('hNvQHb', [[
    makeHnvqhbTurn({ requestId: 'r_stp', text: '', stoppedFlag: true }),
  ]]), { rootReqId: 'r_stp' }).turn;
  assert.equal(stoppedTurn.isStopped, true);

  // Non-root empty/stopped continuation must NOT fall back to T0 preview text,
  // and subcards deduplicate by cid so later DONE overrides earlier RUNNING.
  const dedupAndEmptyResp = makeBatchexecute('hNvQHb', [[
    makeHnvqhbTurn({
      requestId: 'r_t1_stopped', parentRequestId: 'r_t0_prev', userPrompts: [], text: '',
      completeFlag: true, stoppedFlag: true, candStatus: 2,
      subcards: [{ cid: 'c_s1', status: GOAL_STATUS.DONE, isComplete: true }],
    }),
    makeHnvqhbTurn({
      requestId: 'r_t0_prev', text: '正在调研预告...', completeFlag: true, candStatus: 2,
      subcards: [{ cid: 'c_s1', status: GOAL_STATUS.RUNNING, isComplete: false }],
    }),
  ]]);
  const dTurn = parseHnvqhbResponse(dedupAndEmptyResp, { rootReqId: 'r_t0_prev' }).turn;
  assert.equal(dTurn.requestId, 'r_t1_stopped');
  assert.equal(dTurn.text, '');
  assert.equal(dTurn.isStopped, true);
  assert.equal(dTurn.hasOpenSubcards, false);

  // Auto(cat=6) requestedModel='auto' does not falsely flag downgraded when server reports cat=4.
  assert.equal(
    computeActualAttribution({ requestedModel: 'auto', modeCategoryNum: 6, thinkingNum: 0 }, { modeCatNum: 4, thinkingNum: 0 }).downgraded,
    false,
  );
});

// =============================================================================
// 2. auth.mjs
// =============================================================================

test('auth: anonymous /agent HTTP 200 + 1-model otAQ7b is marked expired; valid session is ok', async () => {
  let mode = 'anon';
  const srv = http.createServer((req, res) => {
    if (req.url.startsWith('/agent') || /^\/u\/\d+\/agent/.test(req.url)) {
      const wiz = mode === 'anon'
        ? { cfb2h: 'boq_test', FdrFJe: '123', QrtxK: '0' }
        : { cfb2h: 'boq_test', FdrFJe: '123', SNlM0e: 'at-token', oPEP7c: 'u@example.com', S06Grb: '42', QrtxK: 0 };
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end(`<html lang="en-US"><script>window.WIZ_global_data = ${JSON.stringify(wiz)};</script></html>`);
    } else if (req.url.includes('/graphql/xsrfToken')) {
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.end(mode === 'anon' ? 'xsrf-anon' : 'xsrf-ok-token');
    } else if (req.url.includes('/data/batchexecute')) {
      const entry = [];
      entry[15] = [['0000000000000001', 'Auto', 'Auto', ...Array(14).fill(null), 4]];
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.end(makeBatchexecute('otAQ7b', entry));
    } else {
      res.writeHead(404).end();
    }
  });
  const addr = await listen(srv);
  const origin = `http://127.0.0.1:${addr.port}`;
  try {
    const anon = await bootstrapFromAgent('__Secure-1PSID=fake', { origin });
    assert.equal(anon.authStatus, 'expired');
    assert.equal(anon.models.length, 0);

    mode = 'ok';
    const valid = await bootstrapFromAgent('__Secure-1PSID=real', { authuser: '3', origin });
    assert.equal(valid.authStatus, 'ok');
    assert.equal(valid.email, 'u@example.com');
    assert.equal(valid.authuser, '0');
    assert.equal(valid.models.length, 1);
    assert.equal(valid.models[0].modeCategory, 'MODE_CATEGORY_AUTO');
  } finally {
    await closeServer(srv);
  }
});

test('auth: filterGoogleCookies enforces domain precedence, expiry, whitelist and sanitization', () => {
  const future = Math.floor(Date.now() / 1000) + 3600;
  const past = Math.floor(Date.now() / 1000) - 60;
  const jar = filterGoogleCookies([
    { name: 'SID', value: 'from-root', domain: '.google.com', expires: future },
    { name: 'SID', value: 'from-dot-sub', domain: '.accounts.google.com', expires: future },
    { name: 'SID', value: 'from-host-sub', domain: 'accounts.google.com', expires: future },
    { name: 'SID', value: 'from-gemini', domain: 'gemini.google.com', expires: future },
    { name: 'HSID', value: 'from-root-h', domain: '.google.com', expires: future },
    { name: 'HSID', value: 'from-sub-h', domain: 'accounts.google.com', expires: future },
    { name: 'APISID', value: 'from-root-a', domain: '.google.com', expires: future },
    { name: 'APISID', value: 'from-dot-sub-a', domain: '.www.google.com', expires: future },
    { name: 'OSID', value: 'expired', domain: 'gemini.google.com', expires: past },
    { name: 'SAPISID', value: 'evil', domain: 'notgoogle.com', expires: future },
    { name: 'NID', value: 'bad;inject', domain: 'gemini.google.com', expires: future },
    { name: 'UNLISTED', value: 'ignored', domain: 'gemini.google.com', expires: future },
  ]);
  assert.deepEqual(jar, {
    SID: 'from-gemini',
    HSID: 'from-sub-h',
    APISID: 'from-dot-sub-a',
  });
});

test('auth: refreshAuthSingleflight double-check reuse, 10s cooldown, acquireFileLock idempotency, --from-agx traversal', async () => {
  const dir = mkdtempSync(join(tmp, 'auth-'));
  const lockPath = join(dir, 'test.lock');
  const unlock = acquireFileLock(lockPath);
  assert.ok(unlock);
  assert.equal(acquireFileLock(lockPath), null);
  unlock();
  unlock(); // idempotent double unlock
  const unlock2 = acquireFileLock(lockPath);
  assert.ok(unlock2);
  unlock2();

  // Double-check reuse: disk.updatedAt > prevUpdatedAt skips harvestFn completely.
  writeAuth(dir, { cookie: 'c=1', authStatus: 'ok', updatedAt: 2000, authuser: '0' });
  let harvests = 0;
  const reused = await refreshAuthSingleflight(dir, 1000, {
    harvestFn: async () => { harvests++; return 'c=2'; },
    bootstrapFn: async c => ({ cookie: c, authStatus: 'ok', updatedAt: 3000, authuser: '0' }),
  });
  assert.equal(reused.refreshed, true);
  assert.equal(reused.reused, true);
  assert.equal(harvests, 0);

  // Cooldown prevents storms within minCooldownMs.
  const firstRefresh = await refreshAuthSingleflight(dir, 2000, {
    minCooldownMs: 10_000,
    harvestFn: async () => { harvests++; return 'c=3'; },
    bootstrapFn: async c => ({ cookie: c, authStatus: 'ok', updatedAt: 4000, authuser: '0' }),
  });
  assert.equal(firstRefresh.refreshed, true);
  assert.equal(firstRefresh.reused, false);
  assert.equal(harvests, 1);

  const cooled = await refreshAuthSingleflight(dir, 4000, {
    minCooldownMs: 10_000,
    harvestFn: async () => { harvests++; return 'c=4'; },
    bootstrapFn: async c => ({ cookie: c, authStatus: 'ok', updatedAt: 5000, authuser: '0' }),
  });
  assert.equal(cooled.refreshed, false);
  assert.equal(cooled.reason, 'cooldown');
  assert.equal(harvests, 1);

  // --from-agx rejects path traversal.
  for (const bad of ['../evil', 'a/b', 'a\\b', '..']) {
    const code = await runAuthCli(['import', '--from-agx', bad], { dataDir: dir });
    assert.equal(code, 1, `should reject ${bad}`);
  }

  // --authuser validation and unknown flag rejection across login/refresh/import.
  const errs = [];
  const origErr = console.error;
  console.error = (...args) => errs.push(args.join(' '));
  try {
    const badCalls = [
      ['login', '--authuser', 'abc'],
      ['login', '--authuser', '-1'],
      ['login', '--authuser'],
      ['login', '--browser'],
      ['login', '--profile'],
      ['login', '--unknown'],
      ['refresh', '--authuser', '1.5'],
      ['refresh', '--unknown'],
      ['import', '--cookie', '/tmp/none', '--authuser', 'abc'],
      ['import', '--cookie', '/tmp/none', '--authuser='],
      ['import', '--cookie', '/tmp/none', '--bogus'],
      ['import', '--authuser', '2'],
    ];
    for (const args of badCalls) {
      errs.length = 0;
      const code = await runAuthCli(args, { dataDir: dir });
      assert.equal(code, 1, `should reject ${args.join(' ')}`);
      assert.match(errs.join('\n'), /Usage:/, `should print usage for ${args.join(' ')}`);
    }
  } finally {
    console.error = origErr;
  }

  // Email-pinned refresh relocates the right account when Google multi-login slot order shifts.
  const pinDir = mkdtempSync(join(tmp, 'auth-pin-'));
  writeAuth(pinDir, { cookie: 'old', authStatus: 'expired', updatedAt: 1000, authuser: '1', email: 'ultra@example.com' });
  const fakeSlots = {
    '0': { email: 'pro@example.com', gaiaId: '1', authuser: '0', authStatus: 'ok', models: [] },
    '1': { email: 'other@example.com', gaiaId: '2', authuser: '1', authStatus: 'ok', models: [] },
    '2': { email: 'ultra@example.com', gaiaId: '3', authuser: '2', authStatus: 'ok', models: [] },
  };
  const pinned = await refreshAuthSingleflight(pinDir, 1000, {
    harvestFn: async () => '__Secure-1PSID=fresh; SAPISID=s',
    bootstrapFn: async (cookie, { authuser }) => {
      const slot = fakeSlots[authuser] || fakeSlots['0'];
      return { ...slot, cookie, updatedAt: Date.now() };
    },
  });
  assert.equal(pinned.refreshed, true);
  assert.equal(pinned.auth.email, 'ultra@example.com');
  assert.equal(pinned.auth.authuser, '2');
});

test('auth: decryptChromiumCookieValue, extractBrowserCookiesFromDb (v24 WAL + strict host/key scope), probeAuthusers', async () => {
  const key = pbkdf2Sync('test-secret', 'saltysalt', 1003, 16, 'sha1');
  const iv = Buffer.alloc(16, 0x20);
  const enc = (plainBuf, prefix = 'v10') => {
    const c = createCipheriv('aes-128-cbc', key, iv);
    return Buffer.concat([Buffer.from(prefix, 'ascii'), c.update(plainBuf), c.final()]);
  };
  const v24Payload = (host, val) => Buffer.concat([
    createHash('sha256').update(host, 'utf8').digest(),
    Buffer.from(val, 'utf8'),
  ]);

  assert.equal(
    decryptChromiumCookieValue(enc(v24Payload('.google.com', 'tok-1psid')), { v10: key }, '.google.com', 24),
    'tok-1psid',
  );
  assert.equal(
    decryptChromiumCookieValue(enc(Buffer.from('legacy-val', 'utf8'), 'v11'), { v11: key }, '.google.com', 20),
    'legacy-val',
  );
  assert.equal(
    decryptChromiumCookieValue(enc(Buffer.from('wrong-key', 'utf8')), { v10: Buffer.alloc(16, 1) }, '.google.com', 24),
    '',
  );

  // Real temporary SQLite DB in WAL mode with v24 encrypted Google cookies, expired rows, and non-Google cookies.
  const dbDir = mkdtempSync(join(tmp, 'cdb-'));
  const dbPath = join(dbDir, 'Cookies');
  const db = new DatabaseSync(dbPath);
  try {
    db.exec('PRAGMA journal_mode = WAL;');
    db.exec('CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);');
    db.exec('CREATE TABLE cookies (host_key TEXT, name TEXT, value TEXT, encrypted_value BLOB, expires_utc INTEGER, last_access_utc INTEGER);');
    db.prepare("INSERT INTO meta VALUES ('version', '24')").run();
    const futureUs = BigInt(Math.floor(Date.now() / 1000) + 3600 + 11644473600) * 1000000n;
    const pastUs = BigInt(Math.floor(Date.now() / 1000) - 60 + 11644473600) * 1000000n;
    const ins = db.prepare('INSERT INTO cookies VALUES (?, ?, ?, ?, ?, ?)');
    ins.run('.google.com', '__Secure-1PSID', '', enc(v24Payload('.google.com', 'psid-root')), futureUs, 100n);
    ins.run('.google.com', 'SAPISID', '', enc(v24Payload('.google.com', 'sapisid-val')), futureUs, 200n);
    ins.run('gemini.google.com', '__Secure-1PSIDTS', '', enc(v24Payload('gemini.google.com', 'ts-gemini')), futureUs, 300n);
    ins.run('.google.com', '__Secure-1PSIDTS', '', enc(v24Payload('.google.com', 'ts-root')), futureUs, 400n);
    ins.run('.google.com', 'OSID', '', enc(v24Payload('.google.com', 'expired-val')), pastUs, 500n);
    ins.run('.github.com', '__Secure-1PSID', '', enc(v24Payload('.github.com', 'other-site')), futureUs, 600n);
    ins.run('.google.com', 'UNLISTED', 'ignored', Buffer.alloc(0), futureUs, 700n);

    // Read while DB is still open in WAL mode (simulates live running Chrome).
    const extracted = extractBrowserCookiesFromDb(dbPath, { v10: key });
    assert.equal(extracted.hasCore, true);
    assert.deepEqual(extracted.jar, {
      '__Secure-1PSID': 'psid-root',
      SAPISID: 'sapisid-val',
      '__Secure-1PSIDTS': 'ts-gemini',
    });
  } finally {
    db.close();
  }

  // probeAuthusers discovers /u/0 and /u/1 and stops when /u/2 falls back to /u/0.
  const probed = await probeAuthusers('c=1', {
    maxSlots: 6,
    bootstrapFn: async (_cookie, { authuser }) => {
      if (authuser === '0') return { authStatus: 'ok', authuser: '0', email: 'a@example.com', gaiaId: '1', models: [] };
      if (authuser === '1') return { authStatus: 'ok', authuser: '1', email: 'b@example.com', gaiaId: '2', models: [] };
      return { authStatus: 'ok', authuser: '0', email: 'a@example.com', gaiaId: '1', models: [] };
    },
  });
  assert.deepEqual(probed.map(a => [a.authuser, a.email]), [
    ['0', 'a@example.com'],
    ['1', 'b@example.com'],
  ]);
});

// =============================================================================
// 3. transport.mjs
// =============================================================================

test('transport: configureProxy rejects socks5, toggles global proxy via setGlobalProxyFromEnv, resets direct', async () => {
  assert.throws(() => configureProxy('socks5://127.0.0.1:1080'), /SOCKS proxies are not supported/);
  assert.throws(() => configureProxy('socks://127.0.0.1:1080'), /SOCKS proxies are not supported/);
  assert.throws(() => configureProxy('ftp://127.0.0.1:21'), /Unsupported proxy protocol/);

  let proxyHits = 0;
  const target = http.createServer((req, res) => { res.writeHead(200); res.end('direct-ok'); });
  const proxy = http.createServer((req, res) => {
    proxyHits++;
    const u = new URL(req.url);
    const up = http.request({ hostname: u.hostname, port: u.port, path: u.pathname + u.search, method: req.method, agent: false }, upRes => {
      res.writeHead(upRes.statusCode, upRes.headers);
      upRes.pipe(res);
    });
    up.on('error', err => { res.writeHead(502); res.end(err.message); });
    req.pipe(up);
  });
  const tAddr = await listen(target);
  const pAddr = await listen(proxy);
  const prev = { ...process.env };
  try {
    delete process.env.HTTP_PROXY; delete process.env.http_proxy;
    delete process.env.HTTPS_PROXY; delete process.env.https_proxy;
    process.env.NO_PROXY = '[::1]:8080';
    const on = configureProxy(`http://127.0.0.1:${pAddr.port}`);
    assert.equal(on.proxy, `http://127.0.0.1:${pAddr.port}`);
    assert.equal(on.noProxy, '[::1]:8080');
    const r1 = await httpGetRaw(`http://127.0.0.1:${tAddr.port}/`);
    assert.equal(r1, 'direct-ok');
    if (typeof http.setGlobalProxyFromEnv === 'function') {
      assert.equal(proxyHits, 1, 'http.get should route through global proxy');
    }

    const off = configureProxy('');
    assert.equal(off.proxy, '');
    const r2 = await httpGetRaw(`http://127.0.0.1:${tAddr.port}/`);
    assert.equal(r2, 'direct-ok');
    if (typeof http.setGlobalProxyFromEnv === 'function') {
      assert.equal(proxyHits, 1, 'reset should restore direct connection');
    }
  } finally {
    for (const k of ['HTTP_PROXY', 'http_proxy', 'HTTPS_PROXY', 'https_proxy', 'NO_PROXY', 'no_proxy']) {
      delete process.env[k];
    }
    configureProxy('');
    for (const k of ['HTTP_PROXY', 'http_proxy', 'HTTPS_PROXY', 'https_proxy', 'NO_PROXY', 'no_proxy']) {
      if (k in prev) process.env[k] = prev[k];
    }
    await closeServer(target);
    await closeServer(proxy);
  }
});

function httpGetRaw(url) {
  return new Promise((resolve, reject) => {
    const req = http.get(url, { headers: { connection: 'close' } }, res => {
      let body = '';
      res.setEncoding('utf8');
      res.on('data', d => { body += d; });
      res.on('end', () => resolve(body));
    });
    req.on('error', reject);
  });
}

test('transport: submitTurn + stopTurn + executeTurn (XSRF 400 retry, fast terminal, subagent eviction, stopGeneration, 1167 fail-fast)', async () => {
  let scenario = '';
  let stats = {};
  let hnvqhbReply = () => makeBatchexecute('hNvQHb', [[]]);

  const srv = http.createServer((req, res) => {
    let body = '';
    req.on('data', c => { body += c; });
    req.on('end', () => {
      if (req.url.includes('/graphql/xsrfToken')) {
        stats.xsrfRefreshes = (stats.xsrfRefreshes || 0) + 1;
        res.writeHead(200, { 'content-type': 'text/plain' });
        res.end('fresh-xsrf-token');
        return;
      }
      if (req.url.includes('/executeQuery')) {
        stats.stops = (stats.stops || 0) + 1;
        const parsed = JSON.parse(body || '{}');
        stats.lastStopToken = parsed?.variables?.input?.resumeToken || '';
        if (scenario === 'stop-400' && req.headers['x-framework-xsrf-token'] !== 'fresh-xsrf-token') {
          res.writeHead(400).end('BAD_XSRF');
          return;
        }
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify([{ data: { stopGeneration: { stopped: true, cancelledLocalStreams: 0 } }, path: [] }]));
        return;
      }
      if (req.url.includes('/executeSubscription')) {
        stats.submits = (stats.submits || 0) + 1;
        if (scenario === 'sub-400' && req.headers['x-framework-xsrf-token'] !== 'fresh-xsrf-token') {
          res.writeHead(400).end('<html>BAD_XSRF</html>');
          return;
        }
        if (scenario === 'sub-401') {
          res.writeHead(401).end('unauthorized');
          return;
        }
        if (scenario === 'err-1061') {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify([
            { errors: [{ code: 1061, message: 'unauth' }], data: { generate: { conversationId: 'c_x', requestId: 'r_x', phase: 'FAILED' } } },
          ]));
          return;
        }
        if (scenario === 'fast-complete') {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify([
            {
              data: {
                generate: {
                  phase: 'COMPLETED',
                  conversationId: 'c_fast',
                  requestId: 'r_fast',
                  resumeToken: 'rt-fast',
                  turn: { response: { selectedResponseId: 'rc_fast', modelResponses: [{ responseId: 'rc_fast', markdownResponse: 'instant-reply' }] } },
                },
              },
            },
          ]));
          return;
        }
        if (scenario === 'empty-failed' || scenario === 'empty-stopped') {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify([
            { data: { generate: { phase: scenario === 'empty-failed' ? 'FAILED' : 'STOPPED', conversationId: 'c_term', requestId: 'r_term' } } },
          ]));
          return;
        }
        // Standard ROUTED frame kept open to verify submitTurn aborts immediately after routing.
        res.writeHead(200, { 'content-type': 'application/json' });
        res.write('[' + JSON.stringify({
          data: { generate: { phase: 'ROUTED', conversationId: 'c_routed', requestId: 'r_root', resumeToken: 'rt-123' } },
        }) + ',');
        res.on('close', () => { stats.subAborted = true; });
        return;
      }
      if (req.url.includes('/data/batchexecute')) {
        stats.hnvqhbCalls = (stats.hnvqhbCalls || 0) + 1;
        res.writeHead(200, { 'content-type': 'text/plain' });
        res.end(hnvqhbReply(stats.hnvqhbCalls));
        return;
      }
      res.writeHead(404).end();
    });
  });
  const addr = await listen(srv);
  const origin = `http://127.0.0.1:${addr.port}`;
  const modelSpec = { modeCategoryNum: 3, modeCategory: 'MODE_CATEGORY_PRO', thinkingNum: 2, thinkingLevel: 'THINKING_LEVEL_EXTENDED', modeId: '' };

  try {
    // 0) Pre-aborted signal makes zero requests.
    stats = {};
    const pre = new AbortController();
    pre.abort('cancel');
    await assert.rejects(() => executeTurn({ cookie: 'c=1', graphqlXsrf: 'ok' }, { prompt: 'hi', modelSpec, origin, signal: pre.signal }));
    assert.equal(stats.submits || 0, 0);

    // 1) HTTP 400 BAD_XSRF refreshes xsrfToken once and retries cleanly.
    scenario = 'sub-400'; stats = {};
    const auth400 = { cookie: 'c=1', authuser: '0', bl: 'boq_test', graphqlXsrf: 'stale-xsrf' };
    hnvqhbReply = () => makeBatchexecute('hNvQHb', [[makeHnvqhbTurn({ conversationId: 'c_routed', requestId: 'r_root', responseId: 'rc_root', text: 'after-xsrf-refresh' })]]);
    const r400 = await executeTurn(auth400, { prompt: 'hi', modelSpec, origin, pollIntervalMs: 20 });
    assert.equal(r400.done, true);
    assert.equal(r400.text, 'after-xsrf-refresh');
    assert.equal(stats.xsrfRefreshes, 1);
    assert.equal(auth400.graphqlXsrf, 'fresh-xsrf-token');
    await until(() => stats.subAborted, 'executeSubscription aborted after ROUTED');

    // 2) HTTP 401 and GraphQL code=1061 throw AuthExpiredError without calling onRouted.
    scenario = 'sub-401'; stats = {};
    await assert.rejects(() => executeTurn({ cookie: 'c=1', graphqlXsrf: 'ok' }, { prompt: 'hi', modelSpec, origin }), AuthExpiredError);
    scenario = 'err-1061'; stats = {};
    let routedCalled = false;
    await assert.rejects(
      () => executeTurn({ cookie: 'c=1', graphqlXsrf: 'ok' }, { prompt: 'hi', modelSpec, origin }, { onRouted: () => { routedCalled = true; } }),
      AuthExpiredError,
    );
    assert.equal(routedCalled, false);

    // 3) Fast COMPLETED with text in first chunk returns with 0 hNvQHb polls.
    scenario = 'fast-complete'; stats = {};
    const rFast = await executeTurn({ cookie: 'c=1', graphqlXsrf: 'ok' }, { prompt: 'hi', modelSpec, origin });
    assert.equal(rFast.done, true);
    assert.equal(rFast.text, 'instant-reply');
    assert.equal(rFast.resumeToken, 'rt-fast');
    assert.equal(stats.hnvqhbCalls || 0, 0);

    // 4) Explicit FAILED / STOPPED do not poll hNvQHb.
    for (const [sc, phase] of [['empty-failed', 'FAILED'], ['empty-stopped', 'STOPPED']]) {
      scenario = sc; stats = {};
      const res = await executeTurn({ cookie: 'c=1', graphqlXsrf: 'ok' }, { prompt: 'hi', modelSpec, origin });
      assert.equal(res.phase, phase);
      assert.equal(stats.hnvqhbCalls || 0, 0);
    }

    // 5) Multi-subagent lifecycle: T0 preview (open subcards) -> all subcards DONE (grace wait) ->
    //    T1 mounted -> T1 evicted and T2 reparented to T0 -> T2 completes!
    scenario = 'subagent-evict'; stats = {};
    let onRoutedCoords = null;
    hnvqhbReply = n => {
      if (n === 1) {
        return makeBatchexecute('hNvQHb', [[
          makeHnvqhbTurn({
            conversationId: 'c_routed', requestId: 'r_root', responseId: 'rc_root', text: '正在并行调研...',
            completeFlag: true, candStatus: 2,
            subcards: [{ cid: 'c_s1', status: null, isComplete: false }, { cid: 'c_s2', status: GOAL_STATUS.RUNNING, isComplete: false }],
          }),
        ]]);
      }
      if (n === 2) {
        // All subcards just finished, T1 not mounted yet -> must NOT return T0 preview during graceMs.
        return makeBatchexecute('hNvQHb', [[
          makeHnvqhbTurn({
            conversationId: 'c_routed', requestId: 'r_root', responseId: 'rc_root', text: '正在并行调研...',
            completeFlag: true, candStatus: 2,
            subcards: [{ cid: 'c_s1', status: GOAL_STATUS.DONE, isComplete: true }, { cid: 'c_s2', status: GOAL_STATUS.DONE, isComplete: true }],
          }),
        ]]);
      }
      if (n === 3) {
        // Intermediate T1 appears under r_root.
        return makeBatchexecute('hNvQHb', [[
          makeHnvqhbTurn({ conversationId: 'c_routed', requestId: 'r_t1', parentRequestId: 'r_root', userPrompts: [], text: '', completeFlag: false, candStatus: 1, timestamp: [1798485010, 0] }),
          makeHnvqhbTurn({ conversationId: 'c_routed', requestId: 'r_root', responseId: 'rc_root', text: '正在并行调研...', completeFlag: true, candStatus: 2, subcards: [{ cid: 'c_s1', status: GOAL_STATUS.DONE, isComplete: true }] }),
        ]]);
      }
      // Poll 4: T1 evicted by cloud; T2 reparented directly to r_root with full synthesis!
      return makeBatchexecute('hNvQHb', [[
        makeHnvqhbTurn({ conversationId: 'c_routed', requestId: 'r_t2', responseId: 'rc_t2', parentRequestId: 'r_root', userPrompts: [], text: '完整合成长文 15103 字', completeFlag: true, candStatus: 2, timestamp: [1798485020, 0] }),
        makeHnvqhbTurn({ conversationId: 'c_routed', requestId: 'r_root', responseId: 'rc_root', text: '正在并行调研...', completeFlag: true, candStatus: 2, subcards: [{ cid: 'c_s1', status: GOAL_STATUS.DONE, isComplete: true }] }),
      ]]);
    };
    const rSub = await executeTurn(
      { cookie: 'c=1', authuser: '0', bl: 'boq_test', graphqlXsrf: 'ok' },
      { prompt: 'research', modelSpec, origin, pollIntervalMs: 25, graceMs: 500 },
      { onRouted: c => { onRoutedCoords = c; } },
    );
    assert.equal(onRoutedCoords.rootRequestId, 'r_root');
    assert.equal(onRoutedCoords.resumeToken, 'rt-123');
    assert.equal(rSub.done, true);
    assert.equal(rSub.rootRequestId, 'r_root');
    assert.equal(rSub.requestId, 'r_t2');
    assert.equal(rSub.text, '完整合成长文 15103 字');
    assert.equal(stats.hnvqhbCalls, 4);

    // 6) stopTurn calls executeQuery(stopGeneration) with XSRF 400 retry, and pollTurn detects t3[10]=true.
    scenario = 'stop-400'; stats = {};
    const authStop = { cookie: 'c=1', authuser: '0', graphqlXsrf: 'stale' };
    const st = await stopTurn(authStop, 'rt-stop-me', { origin });
    assert.equal(st.stopped, true);
    assert.equal(stats.lastStopToken, 'rt-stop-me');
    assert.equal(stats.xsrfRefreshes, 1);

    hnvqhbReply = () => makeBatchexecute('hNvQHb', [[
      makeHnvqhbTurn({ conversationId: 'c_routed', requestId: 'r_root', text: '', completeFlag: true, stoppedFlag: true, candStatus: 2 }),
    ]]);
    const rStopped = await pollTurn({ cookie: 'c=1', authuser: '0' }, { conversationId: 'c_routed', rootRequestId: 'r_root', origin, pollIntervalMs: 20 });
    assert.equal(rStopped.done, true);
    assert.equal(rStopped.stopped, true);

    // 7) Persistent non-auth RPC error (e.g. 1167) fails after graceMs*2 instead of hanging until timeoutMs.
    hnvqhbReply = () => makeWrbError('hNvQHb', [1167]);
    const rRpcErr = await pollTurn({ cookie: 'c=1', authuser: '0' }, { conversationId: 'c_bad', rootRequestId: 'r_bad', origin, timeoutMs: 10_000, graceMs: 30, pollIntervalMs: 15 });
    assert.equal(rRpcErr.done, true);
    assert.equal(rRpcErr.rpcError, true);
    assert.equal(rRpcErr.errorCode, '1167');
  } finally {
    await closeServer(srv);
  }
});

test('transport: executeTurn takeover retries 503, handles auth expiry, follows delayed continuation, rejects empty', async () => {
  const seenLimits = [];
  let mode = 'sequence';
  let step = 0;
  const srv = http.createServer((req, res) => {
    let body = '';
    req.on('data', c => { body += c; });
    req.on('end', () => {
      const form = new URLSearchParams(body);
      const reqArr = JSON.parse(form.get('f.req'));
      const inner = JSON.parse(reqArr[0][0][1]);
      seenLimits.push(inner[1]);
      if (mode === 'http-401') {
        res.writeHead(401).end('unauthorized');
        return;
      }
      if (mode === 'wrb-7') {
        res.writeHead(200, { 'content-type': 'text/plain' });
        res.end(makeWrbError('hNvQHb', [7]));
        return;
      }
      step++;
      if (step === 1) {
        res.writeHead(503).end('try again');
      } else {
        res.writeHead(200, { 'content-type': 'text/plain' });
        res.end(makeBatchexecute('hNvQHb', [[
          makeHnvqhbTurn({ requestId: 'r_target', responseId: 'rc_target', text: 'done-answer', completeFlag: true, candStatus: 2, modeCatNum: 3, thinkingNum: 2 }),
        ]]));
      }
    });
  });
  const addr = await listen(srv);
  const origin = `http://127.0.0.1:${addr.port}`;
  const auth = { cookie: '__Secure-1PSID=test', authuser: '0', bl: 'boq_test' };
  try {
    const done = await executeTurn(auth, {
      takeover: true,
      identifiers: { conversationId: 'c_1234567890abcdef', rootRequestId: 'r_target' },
      modelSpec: { modeCategoryNum: 3, thinkingNum: 2 },
      timeoutMs: 15_000,
      pollIntervalMs: 30,
      origin,
    });
    assert.equal(done.done, true);
    assert.equal(done.text, 'done-answer');
    assert.deepEqual(seenLimits, [10, 10]);
    assert.equal(done.actual.downgraded, false);

    mode = 'http-401';
    await assert.rejects(
      () => executeTurn(auth, { takeover: true, identifiers: { conversationId: 'c_1', rootRequestId: 'r_1' }, timeoutMs: 5000, pollIntervalMs: 30, origin }),
      AuthExpiredError,
    );
    mode = 'wrb-7';
    await assert.rejects(
      () => executeTurn(auth, { takeover: true, identifiers: { conversationId: 'c_1', rootRequestId: 'r_1' }, timeoutMs: 5000, pollIntervalMs: 30, origin }),
      AuthExpiredError,
    );

    // Empty terminal parent waits graceMs for a delayed system continuation child,
    // and flags emptyResponse=true if no text ever arrives.
    let graceCalls = 0;
    mode = 'grace-recover';
    srv.removeAllListeners('request');
    srv.on('request', (req, res) => {
      req.resume();
      req.on('end', () => {
        graceCalls++;
        res.writeHead(200, { 'content-type': 'text/plain' });
        if (mode === 'grace-recover') {
          if (graceCalls === 1) {
            res.end(makeBatchexecute('hNvQHb', [[
              makeHnvqhbTurn({ requestId: 'r_p', responseId: 'rc_p', text: '', completeFlag: true, candStatus: 2 }),
            ]]));
          } else {
            res.end(makeBatchexecute('hNvQHb', [[
              makeHnvqhbTurn({ requestId: 'r_sys', responseId: 'rc_sys', parentRequestId: 'r_p', userPrompts: [], text: 'recovered-from-system-turn', completeFlag: true, candStatus: 2 }),
              makeHnvqhbTurn({ requestId: 'r_p', responseId: 'rc_p', text: '', completeFlag: true, candStatus: 2 }),
            ]]));
          }
        } else {
          res.end(makeBatchexecute('hNvQHb', [[
            makeHnvqhbTurn({ requestId: 'r_empty', responseId: 'rc_empty', text: '', completeFlag: true, candStatus: 2 }),
          ]]));
        }
      });
    });
    const recovered = await executeTurn(auth, {
      takeover: true,
      identifiers: { conversationId: 'c_grace', rootRequestId: 'r_p' },
      timeoutMs: 10_000,
      graceMs: 500,
      pollIntervalMs: 30,
      origin,
    });
    assert.equal(recovered.done, true);
    assert.equal(recovered.emptyResponse, false);
    assert.equal(recovered.requestId, 'r_sys');
    assert.equal(recovered.text, 'recovered-from-system-turn');

    mode = 'grace-empty';
    const emptyDone = await executeTurn(auth, {
      takeover: true,
      identifiers: { conversationId: 'c_empty', rootRequestId: 'r_empty' },
      timeoutMs: 10_000,
      graceMs: 60,
      pollIntervalMs: 20,
      origin,
    });
    assert.equal(emptyDone.done, true);
    assert.equal(emptyDone.emptyResponse, true);
    assert.equal(emptyDone.text, '');
  } finally {
    await closeServer(srv);
  }
});

test('transport: scottyUpload two-step upload, 6h cache hit, HTML blobId rejection', async () => {
  clearScottyCache();
  let starts = 0;
  let uploads = 0;
  let replyMode = 'ok';
  const srv = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', () => {
      const cmd = req.headers['x-goog-upload-command'];
      if (cmd === 'start') {
        starts++;
        res.writeHead(200, { 'x-goog-upload-url': `http://127.0.0.1:${addr.port}/upload/session-1` });
        res.end('');
        return;
      }
      if (cmd === 'upload, finalize') {
        uploads++;
        if (replyMode === 'html') {
          res.writeHead(200, { 'content-type': 'text/html' });
          res.end('<html>login</html>');
          return;
        }
        if (replyMode === 'html-prose') {
          res.writeHead(200, { 'content-type': 'text/html; charset=UTF-8' });
          res.end('Sign in required');
          return;
        }
        if (replyMode === 'scotty-path-html-ct') {
          res.writeHead(200, { 'content-type': 'text/html; charset=UTF-8' });
          res.end('/contrib_service/ttl_1d/abc123def456');
          return;
        }
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ blobId: 'blob-xyz-' + uploads }));
        return;
      }
      res.writeHead(400).end('bad cmd');
    });
  });
  const addr = await listen(srv);
  const origin = `http://127.0.0.1:${addr.port}`;
  const auth = { cookie: '__Secure-1PSID=test', email: 'u@test', uploadUrl: `${origin}/upload/` };
  try {
    const b1 = await scottyUpload(auth, { data: Buffer.from('hello-scotty'), mimeType: 'text/plain', filename: 'a.txt', origin });
    const b2 = await scottyUpload(auth, { data: Buffer.from('hello-scotty'), mimeType: 'text/plain', filename: 'b.txt', origin });
    assert.equal(b1, 'blob-xyz-1');
    assert.equal(b2, 'blob-xyz-1');
    assert.equal(starts, 1);
    assert.equal(uploads, 1);

    replyMode = 'scotty-path-html-ct';
    const b3 = await scottyUpload(auth, { data: Buffer.from('real-scotty-path'), mimeType: 'image/png', filename: 'p.png', origin });
    assert.equal(b3, '/contrib_service/ttl_1d/abc123def456');

    replyMode = 'html';
    await assert.rejects(
      () => scottyUpload(auth, { data: Buffer.from('different-payload'), mimeType: 'text/plain', filename: 'c.txt', origin }),
      /HTML instead of a blobId/,
    );
    replyMode = 'html-prose';
    await assert.rejects(
      () => scottyUpload(auth, { data: Buffer.from('another-payload'), mimeType: 'text/plain', filename: 'd.txt', origin }),
      /HTML instead of a blobId/,
    );
  } finally {
    clearScottyCache();
    await closeServer(srv);
  }
});

// =============================================================================
// 4. context.mjs
// =============================================================================

test('context: magic sniffing, exclusions, NUL reject, symlink escape, dir reject, gitDiff flag guard, encoded byte routing', async () => {
  // Valid binary signatures.
  assert.equal(sniffBinaryMime(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])), 'image/png');
  assert.equal(sniffBinaryMime(Buffer.from([0xff, 0xd8, 0xff, 0xe0])), 'image/jpeg');
  assert.equal(sniffBinaryMime(Buffer.from('GIF87a1234')), 'image/gif');
  assert.equal(sniffBinaryMime(Buffer.from('GIF89a1234')), 'image/gif');
  assert.equal(sniffBinaryMime(Buffer.concat([Buffer.from('RIFF'), Buffer.alloc(4), Buffer.from('WEBP')])), 'image/webp');
  assert.equal(sniffBinaryMime(Buffer.concat([Buffer.from('RIFF'), Buffer.alloc(4), Buffer.from('WAVE')])), 'audio/wav');
  assert.equal(sniffBinaryMime(Buffer.from('%PDF-1.7')), 'application/pdf');
  assert.equal(sniffBinaryMime(Buffer.from('ID3\x04\x00\x00')), 'audio/mpeg');
  assert.equal(sniffBinaryMime(Buffer.from([0xff, 0xfb, 0x90, 0x00])), 'audio/mpeg');
  assert.equal(sniffBinaryMime(Buffer.from([0, 0, 0, 24, ...Buffer.from('ftypisom')])), 'video/mp4');
  // Exclusions: UTF-16LE BOM and ftypavif.
  assert.equal(sniffBinaryMime(Buffer.from([0xff, 0xfe, 0x41, 0x00])), '');
  assert.equal(sniffBinaryMime(Buffer.from([0, 0, 0, 24, ...Buffer.from('ftypavif')])), '');

  const cdir = mkdtempSync(join(tmp, 'ctx-'));
  const outside = join(tmp, 'outside.txt');
  writeFileSync(outside, 'secret');
  writeFileSync(join(cdir, 'nul.bin'), Buffer.from([0x61, 0x00, 0x62, 0x63]));
  writeFileSync(join(cdir, 'utf16.txt'), Buffer.from([0xff, 0xfe, 0x41, 0x00]));
  mkdirSync(join(cdir, 'subdir'));
  symlinkSync(outside, join(cdir, 'escape.txt'));
  writeFileSync(join(cdir, 'cjk.txt'), '中'.repeat(20)); // 60 UTF-8 bytes -> 180 URL-encoded bytes
  writeFileSync(join(cdir, 'img.png'), Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00]));

  await assert.rejects(() => prepareTurnContext({ cwd: cdir, files: ['nul.bin'] }), /NUL bytes/);
  await assert.rejects(() => prepareTurnContext({ cwd: cdir, files: ['utf16.txt'] }), /NUL bytes/);
  await assert.rejects(() => prepareTurnContext({ cwd: cdir, files: ['escape.txt'] }), /escapes cwd/);
  await assert.rejects(() => prepareTurnContext({ cwd: cdir, files: ['subdir'] }), /not a regular file/);
  await assert.rejects(() => prepareTurnContext({ cwd: cdir, gitDiff: '-p' }), /Invalid gitDiff/);
  await assert.rejects(() => prepareTurnContext({ cwd: cdir, gitDiff: { mode: 'ref', ref: '--output=/tmp/x' } }), /Invalid gitDiff/);

  // Raw bytes (60) < maxInlineBytes (120) < URL-encoded bytes (>180) => routes text to Scotty upload.
  const uploaded = [];
  const ctxUp = await prepareTurnContext({
    cwd: cdir,
    files: ['cjk.txt', 'img.png'],
    maxInlineBytes: 120,
    uploadFn: async item => { uploaded.push(item.filename); return 'blob-' + item.filename; },
  });
  assert.equal(ctxUp.inlineText, '');
  assert.equal(ctxUp.stats.inlinedFiles, 0);
  assert.equal(ctxUp.stats.uploadedFiles, 2);
  assert.deepEqual(uploaded.sort(), ['cjk.txt', 'img.png']);

  // Above encoded threshold => text inlined, PNG uploaded.
  const ctxIn = await prepareTurnContext({
    cwd: cdir,
    files: ['cjk.txt', 'img.png'],
    maxInlineBytes: 1000,
    uploadFn: async item => 'blob-' + item.filename,
  });
  assert.ok(ctxIn.inlineText.includes('<file path="cjk.txt">'));
  assert.equal(ctxIn.stats.inlinedFiles, 1);
  assert.equal(ctxIn.stats.uploadedFiles, 1);
  assert.equal(ctxIn.attachments[0].blob.fileType, 'FILE_TYPE_IMAGE');
});

// =============================================================================
// 5. store.mjs + wait.mjs + server.mjs full-chain integration
// =============================================================================

const fixtureA = { sessionId: 'g_000000000000000a', runId: 'run_000000000000000a' };
const fixtureB = { sessionId: 'g_000000000000000b', runId: 'run_000000000000000b' };
const pairArg = ({ sessionId, runId }) => `${sessionId}:${runId}`;
function publish(dir, target, status, extra = {}) {
  const file = join(dir, 'sessions', target.sessionId + '.json');
  const record = { ...target, status, durationMs: 12, updatedAt: Date.now() - 2000, ...extra };
  writeFileSync(file + '.tmp', JSON.stringify(record));
  renameSync(file + '.tmp', file);
}

test('wait.mjs: read-only guarantee, needs_input wakeup, mode any/all, owner-dead wakeup, exit codes 0/2/3', async () => {
  const dir = mkdtempSync(join(tmp, 'wait-'));
  mkdirSync(join(dir, 'sessions'));
  const absent = join(dir, 'does-not-exist');
  const lock = join(dir, 'sessions', fixtureA.sessionId + '.lock');
  writeFileSync(lock, 'sentinel');
  const beforeLock = statSync(lock, { bigint: true });

  // Invalid args / missing sessions dir => exit 2, no dir created.
  for (const args of [[], ['--mode', 'both'], ['--timeout-sec', '0'], ['bad-pair'], ['--data-dir', absent, pairArg(fixtureA)]]) {
    const res = await execWatcher(args, {}, 2);
    assert.ok(res.error);
  }
  assert.equal(existsSync(absent), false);

  // Missing target => exit 3.
  publish(dir, fixtureA, 'completed');
  const miss = await execWatcher(['--data-dir', dir, '--mode', 'any', pairArg(fixtureA), pairArg(fixtureB)], {}, 3);
  assert.deepEqual(miss, { ok: false, reason: 'not-found', missing: [fixtureB] });

  // Read-only timeout leaves lock untouched and does not create dirs.
  publish(dir, fixtureA, 'running', { ownerPid: process.pid });
  const beforeTree = readdirSync(dir, { recursive: true }).sort();
  const timed = await execWatcher(['--data-dir', dir, '--timeout-ms', '80', pairArg(fixtureA)], {}, 0);
  assert.equal(timed.reason, 'timeout');
  assert.equal(timed.waitExpired, true);
  assert.deepEqual(readdirSync(dir, { recursive: true }).sort(), beforeTree);
  const afterLock = statSync(lock, { bigint: true });
  for (const k of ['ino', 'size', 'mtimeNs', 'ctimeNs', 'atimeNs']) assert.equal(afterLock[k], beforeLock[k]);

  // needs_input terminal wakeup + mode any / mode all.
  publish(dir, fixtureA, 'running', { ownerPid: process.pid });
  publish(dir, fixtureB, 'running', { ownerPid: process.pid });
  const anyP = execWatcher(['--data-dir', dir, '--mode', 'any', '--timeout-sec', '4', pairArg(fixtureA), pairArg(fixtureB)], {}, 0);
  const allP = execWatcher(['--data-dir', dir, '--mode', 'all', '--timeout-sec', '4', pairArg(fixtureA), pairArg(fixtureB)], {}, 0);
  await delay(120);
  publish(dir, fixtureA, 'needs_input');
  const anyRes = await anyP;
  assert.equal(anyRes.reason, 'ready');
  assert.equal(anyRes.ready[0].status, 'needs_input');
  assert.equal(anyRes.pending[0].sessionId, fixtureB.sessionId);
  publish(dir, fixtureB, 'completed');
  const allRes = await allP;
  assert.equal(allRes.reason, 'ready');
  assert.equal(allRes.ready.length, 2);

  // owner-dead early wakeup (exit 0).
  publish(dir, fixtureA, 'running', { ownerPid: 99999999, conversationId: 'c_dead123456', requestId: 'r_dead' });
  const od = await execWatcher(['--data-dir', dir, '--timeout-sec', '4', pairArg(fixtureA)], {}, 0);
  assert.equal(od.reason, 'owner-dead');
  assert.equal(od.waitExpired, false);
  assert.equal(od.ownerDead[0].routed, true);
  assert.match(od.next, /hNvQHb/);

  if (process.getuid?.() !== 0) {
    const sdir = join(dir, 'sessions');
    chmodSync(sdir, 0o000);
    try { await execWatcher(['--data-dir', dir, pairArg(fixtureA)], {}, 2); }
    finally { chmodSync(sdir, 0o700); }
  }
});

test('store.recover(state, expectedRunId) does not overwrite a newer runId', () => {
  const newRunId = 'run_00000000000000ff';
  const state = { sessionId: fixtureA.sessionId, runId: newRunId, status: 'running', ownerPid: 99999999, startedAt: Date.now() - 100 };
  const unchanged = store.recover(state, 'run_0000000000000001');
  assert.equal(unchanged, state);
  assert.equal(unchanged.status, 'running');
});

test('store: allocateOutputBudgets water-filling and inline multibyte truncation', () => {
  const budgets = store.allocateOutputBudgets([
    { runId: 'run_s', finishedAt: 1, totalChars: 10 },
    { runId: 'run_m', finishedAt: 1, totalChars: 60 },
    { runId: 'run_l', finishedAt: 1, totalChars: 200 },
    { runId: 'run_open', finishedAt: null, totalChars: 5 },
  ], 80, 120);
  assert.equal(budgets.get('run_s'), 40);
  assert.equal(budgets.get('run_m'), 55);
  assert.equal(budgets.get('run_l'), 55);
  assert.equal(budgets.has('run_open'), false);

  const mbText = '你'.repeat(20) + '🦊'.repeat(20) + '界'.repeat(20);
  const mbPath = join(tmp, 'mb.md');
  writeFileSync(mbPath, mbText, 'utf8');
  assert.deepEqual(store.inline({ totalChars: mbText.length, outputPath: mbPath }, mbText.length), { output: mbText, truncated: false });
  assert.deepEqual(store.inline({ totalChars: mbText.length, outputPath: mbPath }, 0), { output: '', truncated: true });
  const cut = store.inline({ totalChars: mbText.length, outputPath: mbPath }, 15);
  assert.equal(cut.truncated, true);
  assert.ok(cut.output.includes('\n…\n'));
  assert.ok(cut.output.length <= 15);
  assert.ok(!cut.output.includes('\uFFFD'));

  const emojiText = '🦊'.repeat(30);
  const emojiPath = join(tmp, 'emoji.md');
  writeFileSync(emojiPath, emojiText, 'utf8');
  const emojiCut = store.inline({ totalChars: emojiText.length, outputPath: emojiPath }, 9);
  assert.equal(emojiCut.truncated, true);
  assert.equal(emojiCut.output, '🦊\n…\n🦊');
  assert.ok(!/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/.test(emojiCut.output));
});

test('server integration: MCP stdio, aliases, full-slot hNvQHb takeover, cloud stopGeneration cancel, parent coord inheritance, SIGTERM', async () => {
  const data = mkdtempSync(join(tmp, 'srv-data-'));
  const cfgPath = join(tmp, 'srv-config.json');
  writeFileSync(cfgPath, JSON.stringify({
    dataDir: data,
    maxConcurrent: 2,
    defaultModel: 'neon',
    defaultReasoningEffort: 'high',
    autoRefresh: false,
    cancelWaitMs: 2500,
    timeoutMs: 30_000,
    maxWaitMs: 30_000,
  }));
  writeAuth(data, {
    email: 'test@example.com',
    gaiaId: '1',
    authuser: '0',
    cookie: '__Secure-1PSID=test; SAPISID=sap',
    bl: 'boq_test',
    apiKey: 'k',
    graphqlXsrf: 'xsrf-srv',
    uploadUrl: 'https://push.clients6.google.com/upload/',
    models: [
      { id: 'cccc3333dddd4444', displayName: 'Neon', modeCategory: 'MODE_CATEGORY_PRO', modeCategoryNum: 3 },
      { id: 'eeee5555ffff6666', displayName: 'Helium', modeCategory: 'MODE_CATEGORY_FAST', modeCategoryNum: 1 },
    ],
    updatedAt: Date.now(),
    authStatus: 'ok',
  });

  // Single unified HTTPS mock server for executeSubscription, executeQuery(stopGeneration), and batchexecute(hNvQHb).
  const cloud = {
    stopTokens: [],
    capturedRequests: [],
    hnvqhbTexts: new Map(), // requestId -> text
    turnCounter: 0,
  };

  const mockHttp = https.createServer({ key: certs.key, cert: certs.cert }, (req, res) => {
    let body = '';
    req.on('data', c => { body += c; });
    req.on('end', () => {
      if (req.url.includes('/graphql/xsrfToken')) {
        res.writeHead(200, { 'content-type': 'text/plain' });
        res.end('xsrf-srv');
        return;
      }
      if (req.url.includes('/executeQuery')) {
        const parsed = JSON.parse(body || '{}');
        cloud.stopTokens.push(parsed?.variables?.input?.resumeToken || '');
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify([{ data: { stopGeneration: { stopped: true, cancelledLocalStreams: 0 } }, path: [] }]));
        return;
      }
      if (req.url.includes('/executeSubscription')) {
        const parsed = JSON.parse(body || '{}');
        const reqObj = parsed?.variables?.input?.request || {};
        const prompt = String(reqObj?.query?.text || '');
        const n = ++cloud.turnCounter;
        cloud.capturedRequests.push({ n, prompt, identifiers: reqObj.identifiers || {} });
        if (prompt.includes('[HANG_UNROUTED]')) {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.write('[');
          return;
        }
        if (prompt.includes('[FAIL_UNROUTED]')) {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify([{ errors: [{ code: 500, message: 'boom-before-route' }] }]));
          return;
        }
        if (prompt.includes('[HANG_ROUTED]')) {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.write('[' + JSON.stringify({
            data: { generate: { conversationId: `c_hang_${n}`, requestId: `r_hang_${n}`, resumeToken: `rt_hang_${n}`, phase: 'ROUTED' } },
          }) + ',');
          return;
        }
        const convId = reqObj?.identifiers?.conversationId || 'c_conv_inherit_1';
        const reqId = `r_turn_${n}`;
        const respId = `rc_turn_${n}`;
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify([{
          data: {
            generate: {
              conversationId: convId,
              requestId: reqId,
              resumeToken: `rt_${n}`,
              phase: 'COMPLETED',
              turn: {
                currentTurnIdentifiers: { conversationId: convId, requestId: reqId, responseId: respId },
                response: {
                  selectedResponseId: respId,
                  finalResponse: true,
                  modelResponses: [{ responseId: respId, markdownResponse: `reply-${n}:${prompt}`, resolvedModeCategory: 'MODE_CATEGORY_PRO', thinkingLevel: 'THINKING_LEVEL_EXTENDED' }],
                },
              },
            },
          },
        }]));
        return;
      }
      if (req.url.includes('batchexecute')) {
        const form = new URLSearchParams(body);
        const fReq = JSON.parse(form.get('f.req'));
        const inner = JSON.parse(fReq[0][0][1]);
        const convId = inner[0];
        const turns = [];
        for (const [rid, text] of cloud.hnvqhbTexts.entries()) {
          turns.push(makeHnvqhbTurn({ conversationId: convId, requestId: rid, responseId: 'rc_' + rid, text, completeFlag: true, candStatus: 2 }));
        }
        res.writeHead(200, { 'content-type': 'text/plain' });
        res.end(makeBatchexecute('hNvQHb', [turns]));
        return;
      }
      res.writeHead(404).end();
    });
  });
  const httpAddr = await listen(mockHttp);

  const preload = join(tmp, 'mock-preload.cjs');
  writeFileSync(preload, `
    const origFetch = globalThis.fetch;
    globalThis.fetch = (input, init) => {
      const raw = typeof input === 'string' ? input : input.url;
      if (raw.startsWith('https://gemini.google.com/') || raw.startsWith('https://push.clients6.google.com/')) {
        const u = new URL(raw);
        return origFetch(process.env.MOCK_HTTP_ORIGIN + u.pathname + u.search, init);
      }
      return origFetch(input, init);
    };
  `);

  const env = {
    ...process.env,
    HTTP_PROXY: '',
    http_proxy: '',
    HTTPS_PROXY: '',
    https_proxy: '',
    GEMINI_MCP_DATA_DIR: data,
    GEMINI_MCP_CONFIG: cfgPath,
    MOCK_HTTP_ORIGIN: `https://127.0.0.1:${httpAddr.port}`,
    NODE_EXTRA_CA_CERTS: certs.caCert,
  };
  const nodeArgs = ['--require', preload];
  const a = connectMcp({ env, nodeArgs });
  const b = connectMcp({ env, nodeArgs });

  try {
    // 1) initialize + tools/list + alias correction (effort -> reasoningEffort)
    const init = await a.rpc('initialize', { protocolVersion: '2025-11-25' });
    assert.equal(init.serverInfo.name, 'gemini-run-mcp');
    assert.match(init.instructions, /gemini-run-wait/);
    const { tools } = await a.rpc('tools/list');
    assert.deepEqual(tools.map(t => t.name), ['gemini_run', 'gemini_wait', 'gemini_cancel']);
    const badAlias = await a.call('gemini_run', { prompt: 'hi', effort: 'high' });
    assert.equal(badAlias.code, 'tool-error');
    assert.match(badAlias.error, /for effort use reasoningEffort/);

    // 2) Full-slot deadlock-free hNvQHb takeover while all 2 slots are occupied.
    const h1 = await a.call('gemini_run', { cwd: ws, prompt: '[HANG_ROUTED] slot1', waitMs: 0 });
    const h2 = await b.call('gemini_run', { cwd: ws, prompt: '[HANG_ROUTED] slot2', waitMs: 0 });
    await until(() => {
      const s1 = readRunReadOnly(data, h1.sessionId, h1.runId);
      const s2 = readRunReadOnly(data, h2.sessionId, h2.runId);
      return s1?.rootRequestId && s1?.resumeToken && s2?.rootRequestId && s2?.resumeToken;
    }, 'both slots routed with resumeToken');
    const denied = await a.call('gemini_run', { cwd: ws, prompt: 'overflow', waitMs: 0 });
    assert.equal(denied.code, 'capacity-full');

    const deadTarget = { sessionId: 'g_dead000000000001', runId: 'run_dead000000000001' };
    cloud.hnvqhbTexts.set('r_dead_takeover', 'recovered-at-full-capacity');
    publish(data, deadTarget, 'running', {
      ownerPid: 99999999,
      conversationId: 'c_dead_conv',
      rootRequestId: 'r_dead_takeover',
      requestId: 'r_dead_takeover',
      responseId: '',
      model: 'neon',
      modeCategoryNum: 3,
      thinkingNum: 2,
      reasoningEffort: 'high',
      timeoutMs: 10_000,
      outputPath: join(data, 'outputs', deadTarget.runId + '.md'),
      startedAt: Date.now() - 500,
    });
    const taken = await a.call('gemini_wait', { targets: [deadTarget], waitMs: 5000 });
    assert.equal(taken.waitExpired, false);
    assert.equal(taken.items[0].status, 'completed');
    assert.equal(taken.items[0].output, 'recovered-at-full-capacity');

    // 3) gemini_cancel: local cancel + cross-window cancel both call cloud stopGeneration with resumeToken!
    const cLocal = await a.call('gemini_cancel', { sessionIds: [h1.sessionId] });
    assert.equal(cLocal.items[0].status, 'cancelled');
    assert.equal(cLocal.items[0].cloudStopped, true);

    const cCross = await a.call('gemini_cancel', { sessionIds: [h2.sessionId] });
    assert.equal(cCross.items[0].status, 'cancelled');
    assert.equal(cCross.items[0].cloudStopped, true);
    assert.equal(cloud.stopTokens.length, 2);
    assert.ok(cloud.stopTokens.every(t => t.startsWith('rt_hang_')));

    const cAlready = await a.call('gemini_cancel', { sessionIds: [h1.sessionId] });
    assert.equal(cAlready.items[0].status, 'already-terminal');
    assert.ok(!('cloudStopped' in cAlready.items[0]));

    // 4) Paired parent coordinate inheritance across an unrouted failure.
    const t1 = await a.call('gemini_run', { cwd: ws, prompt: 'turn1', waitMs: 5000 });
    assert.equal(t1.status, 'completed');
    const t1Disk = readRunReadOnly(data, t1.sessionId, t1.runId);
    assert.ok(t1Disk.requestId && t1Disk.responseId);

    const t2 = await a.call('gemini_run', { cwd: ws, sessionId: t1.sessionId, prompt: '[FAIL_UNROUTED] turn2', waitMs: 5000 });
    assert.equal(t2.status, 'failed');
    const t3 = await a.call('gemini_run', { cwd: ws, sessionId: t1.sessionId, prompt: 'turn3', waitMs: 5000 });
    assert.equal(t3.status, 'completed');
    const t3Req = cloud.capturedRequests.find(r => r.prompt === 'turn3');
    assert.deepEqual(t3Req.identifiers, {
      conversationId: t1Disk.conversationId,
      parentRequestId: t1Disk.requestId,
      parentResponseId: t1Disk.responseId,
    });

    // 5) SIGTERM graceful shutdown: unrouted -> failed; routed -> stays running + coords + ownerPid:null, no stopGeneration.
    const cShut = connectMcp({ env, nodeArgs });
    await cShut.rpc('initialize', { protocolVersion: '2025-11-25' });
    const stopsBefore = cloud.stopTokens.length;
    const unrouted = await cShut.call('gemini_run', { cwd: ws, prompt: '[HANG_UNROUTED]', waitMs: 0 });
    const routed = await cShut.call('gemini_run', { cwd: ws, prompt: '[HANG_ROUTED]', waitMs: 0 });
    await until(() => readRunReadOnly(data, routed.sessionId, routed.runId)?.rootRequestId, 'routed before SIGTERM');
    cShut.child.kill('SIGTERM');
    await cShut.closed;
    await delay(150);

    const uAfter = readRunReadOnly(data, unrouted.sessionId, unrouted.runId);
    const rAfter = readRunReadOnly(data, routed.sessionId, routed.runId);
    assert.equal(uAfter.status, 'failed');
    assert.equal(uAfter.errorCode, 'shutdown');
    assert.equal(rAfter.status, 'running');
    assert.equal(rAfter.ownerPid, null);
    assert.ok(rAfter.conversationId && rAfter.rootRequestId && rAfter.resumeToken);
    assert.equal(cloud.stopTokens.length, stopsBefore, 'SIGTERM must NOT stop cloud generation');
  } finally {
    await a.close();
    await b.close();
    await closeServer(mockHttp);
  }
});

// =============================================================================
// 6. Focused regression tests (P1-08, P1-07, P2-07, P2-09, P2-10, P1-01/04/05, P2-01/03)
// =============================================================================

test('transport: proxy cleanup restores direct connections', async () => {
  let proxyHits = 0;

  const proxySrv = http.createServer((req, res) => {
    proxyHits++;
    res.writeHead(502).end('proxy-should-not-be-hit');
  });
  const directTarget = http.createServer((req, res) => {
    res.writeHead(200).end('loopback-direct');
  });

  const proxyAddr = await listen(proxySrv);
  const targetAddr = await listen(directTarget);
  const prev = { ...process.env };
  try {
    // Simulate a host environment with HTTPS_PROXY set and NO_PROXY unset.
    delete process.env.NO_PROXY; delete process.env.no_proxy;
    delete process.env.HTTP_PROXY; delete process.env.http_proxy;
    process.env.HTTPS_PROXY = `http://127.0.0.1:${proxyAddr.port}`;
    configureProxy(`http://127.0.0.1:${proxyAddr.port}`);

    // P2-10: clearing proxy env vars before configureProxy('') prevents host HTTPS_PROXY leak after restore.
    const savedHost = { HTTPS_PROXY: `http://127.0.0.1:${proxyAddr.port}` };
    for (const k of ['HTTP_PROXY', 'http_proxy', 'HTTPS_PROXY', 'https_proxy', 'NO_PROXY', 'no_proxy']) delete process.env[k];
    configureProxy('');
    process.env.HTTPS_PROXY = savedHost.HTTPS_PROXY;
    const directRes = await httpGetRaw(`http://127.0.0.1:${targetAddr.port}/`);
    assert.equal(directRes, 'loopback-direct');
    assert.equal(proxyHits, 0, 'configureProxy("") before env restore must keep subsequent loopback direct');
  } finally {
    for (const k of ['HTTP_PROXY', 'http_proxy', 'HTTPS_PROXY', 'https_proxy', 'NO_PROXY', 'no_proxy']) delete process.env[k];
    configureProxy('');
    for (const k of ['HTTP_PROXY', 'http_proxy', 'HTTPS_PROXY', 'https_proxy', 'NO_PROXY', 'no_proxy']) {
      if (k in prev) process.env[k] = prev[k];
    }
    await closeServer(proxySrv);
    await closeServer(directTarget);
  }
});

test('regression P1-07: bootstrapFromAgent throws on transient XSRF errors and refreshAuthSingleflight preserves disk auth.json', async () => {
  let xsrfMode = '503';
  const srv = http.createServer((req, res) => {
    if (req.url.startsWith('/agent')) {
      const wiz = { cfb2h: 'boq_test', FdrFJe: '123', SNlM0e: 'at-token', oPEP7c: 'u@example.com', S06Grb: '42', QrtxK: 0 };
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end(`<html lang="en-US"><script>window.WIZ_global_data = ${JSON.stringify(wiz)};</script></html>`);
    } else if (req.url.includes('/graphql/xsrfToken')) {
      if (xsrfMode === '408') { res.writeHead(408).end('request timeout'); return; }
      if (xsrfMode === '404') { res.writeHead(404).end('not found'); return; }
      if (xsrfMode === '429') { res.writeHead(429).end('rate limited'); return; }
      if (xsrfMode === '503') { res.writeHead(503).end('unavailable'); return; }
      if (xsrfMode === 'drop') { req.socket.destroy(); return; }
      if (xsrfMode === 'slow') { setTimeout(() => { try { res.writeHead(200).end('late'); } catch {} }, 400); return; }
      if (xsrfMode === '401') { res.writeHead(401).end('unauthorized'); return; }
      if (xsrfMode === 'html') { res.writeHead(200, { 'content-type': 'text/html' }).end('<html>login</html>'); return; }
      if (xsrfMode === 'html-prose') { res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' }).end('Sign in required'); return; }
      if (xsrfMode === 'html-token') { res.writeHead(200, { 'content-type': 'text/html' }).end('looks-like-token-1234'); return; }
      if (xsrfMode === 'nul-token') { res.writeHead(200, { 'content-type': 'text/plain' }).end('x\u0000y'); return; }
      if (xsrfMode === 'unicode-token') { res.writeHead(200, { 'content-type': 'text/plain' }).end('foo☃'); return; }
      res.writeHead(200, { 'content-type': 'text/plain' }).end('xsrf-ok');
    } else {
      res.writeHead(200).end(makeBatchexecute('otAQ7b', []));
    }
  });
  const addr = await listen(srv);
  const origin = `http://127.0.0.1:${addr.port}`;
  const dir = mkdtempSync(join(tmp, 'auth-p107-'));
  try {
    for (const m of ['408', '404', '429', '503', 'drop']) {
      xsrfMode = m;
      await assert.rejects(() => bootstrapFromAgent('__Secure-1PSID=ok', { origin, timeoutMs: 2000 }));
    }
    xsrfMode = 'slow';
    await assert.rejects(() => bootstrapFromAgent('__Secure-1PSID=ok', { origin, timeoutMs: 120 }));

    for (const m of ['401', 'html', 'html-prose', 'html-token', 'nul-token', 'unicode-token']) {
      xsrfMode = m;
      const rBad = await bootstrapFromAgent('__Secure-1PSID=ok', { origin });
      assert.equal(rBad.authStatus, 'expired', `xsrfMode=${m} should be expired`);
      assert.equal(rBad.xsrfValid, false, `xsrfMode=${m} should have xsrfValid=false`);
    }

    // Transient 408 and 503 during refreshAuthSingleflight must NOT overwrite disk auth.json with expired.
    writeAuth(dir, { cookie: '__Secure-1PSID=ok', authStatus: 'ok', updatedAt: 1000, authuser: '0' });
    for (const code of ['408', '503']) {
      xsrfMode = code;
      await assert.rejects(() => refreshAuthSingleflight(dir, 1000, {
        minCooldownMs: 0,
        harvestFn: async () => '__Secure-1PSID=ok',
        bootstrapFn: (cookie, opts) => bootstrapFromAgent(cookie, { ...opts, origin }),
      }), new RegExp(`HTTP ${code}`));
      assert.equal(readAuth(dir).authStatus, 'ok');
    }

    // Real 401 during refreshAuthSingleflight DOES mark disk auth.json expired.
    xsrfMode = '401';
    const exp = await refreshAuthSingleflight(dir, 1000, {
      minCooldownMs: 0,
      harvestFn: async () => '__Secure-1PSID=ok',
      bootstrapFn: (cookie, opts) => bootstrapFromAgent(cookie, { ...opts, origin }),
    });
    assert.equal(exp.refreshed, false);
    assert.equal(exp.reason, 'expired');
    assert.equal(readAuth(dir).authStatus, 'expired');
  } finally {
    await closeServer(srv);
  }
});

test('regression P2-07: parseHnvqhbResponse distinguishes auth vs non-auth er frames', () => {
  assert.deepEqual(parseHnvqhbResponse(`)]}'\n\n20\n[["er",null,401]]\n`), {
    authExpired: true, turn: null, errorCode: '401',
  });
  assert.deepEqual(parseHnvqhbResponse(`)]}'\n\n20\n[["er",null,1061]]\n`), {
    authExpired: true, turn: null, errorCode: '1061',
  });
  assert.deepEqual(parseHnvqhbResponse(`)]}'\n\n18\n[["er",null,5]]\n`), {
    authExpired: false, turn: null, rpcError: true, errorCode: '5',
  });
  assert.deepEqual(parseHnvqhbResponse(`)]}'\n\n21\n[["er",null,1167]]\n`), {
    authExpired: false, turn: null, rpcError: true, errorCode: '1167',
  });
});

test('regression P2-09: prepareTurnContext keeps 0-byte text files inline when oversized and disambiguates duplicate basenames', async () => {
  const cdir = mkdtempSync(join(tmp, 'ctx-p209-'));
  mkdirSync(join(cdir, 'a'));
  mkdirSync(join(cdir, 'b'));
  mkdirSync(join(cdir, 'src'));
  writeFileSync(join(cdir, 'empty.txt'), '');
  writeFileSync(join(cdir, 'readme.md'), '');
  writeFileSync(join(cdir, 'src', 'readme.md'), 'z'.repeat(200));
  writeFileSync(join(cdir, 'a', 'index.js'), 'x'.repeat(200));
  writeFileSync(join(cdir, 'b', 'index.js'), 'y'.repeat(200));
  const pngHeader = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x01]);
  writeFileSync(join(cdir, 'a', 'logo.png'), pngHeader);
  writeFileSync(join(cdir, 'b', 'logo.png'), Buffer.concat([pngHeader, Buffer.from([0x02])]));

  const uploaded = [];
  const ctx = await prepareTurnContext({
    cwd: cdir,
    files: ['empty.txt', 'readme.md', 'src/readme.md', 'a/index.js', 'b/index.js', 'a/logo.png', 'b/logo.png'],
    maxInlineBytes: 100,
    uploadFn: async item => {
      assert.ok(item.data.length > 0, `must never upload empty payload (${item.filename})`);
      uploaded.push(item.filename);
      return 'blob:' + item.filename;
    },
  });
  assert.equal(ctx.inlineText, '<file path="empty.txt"></file>\n\n<file path="readme.md"></file>');
  assert.equal(ctx.stats.inlinedFiles, 2);
  assert.equal(ctx.stats.uploadedFiles, 5);
  assert.deepEqual(uploaded.sort(), ['a/index.js', 'a/logo.png', 'b/index.js', 'b/logo.png', 'src/readme.md']);
  assert.deepEqual(ctx.attachments.map(a => a.name).sort(), ['a/index.js', 'a/logo.png', 'b/index.js', 'b/logo.png', 'src/readme.md']);

  // P2-07: real file named git.diff + synthetic gitDiff never collide (both inline and uploaded).
  const gdir = mkdtempSync(join(tmp, 'ctx-gitdiff-'));
  execFileSync('git', ['init', '-q'], { cwd: gdir });
  execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: gdir });
  execFileSync('git', ['config', 'user.name', 'Test'], { cwd: gdir });
  writeFileSync(join(gdir, 'git.diff'), 'initial-content\n');
  execFileSync('git', ['add', 'git.diff'], { cwd: gdir });
  execFileSync('git', ['commit', '-qm', 'init'], { cwd: gdir });
  writeFileSync(join(gdir, 'git.diff'), 'modified-real-file\n');

  const ctxGitInline = await prepareTurnContext({ cwd: gdir, files: ['git.diff'], gitDiff: 'working', maxInlineBytes: 10000 });
  assert.ok(ctxGitInline.inlineText.includes('<file path="git.diff">\nmodified-real-file\n\n</file>'));
  assert.ok(ctxGitInline.inlineText.includes('<file path="git-diff-1.diff">\n'));
  assert.equal(ctxGitInline.stats.inlinedFiles, 2);

  const gitUploaded = [];
  const ctxGitUp = await prepareTurnContext({
    cwd: gdir,
    files: ['git.diff'],
    gitDiff: 'working',
    maxInlineBytes: 10,
    uploadFn: async item => { gitUploaded.push(item.filename); return 'blob:' + item.filename; },
  });
  assert.deepEqual(gitUploaded.sort(), ['git-diff-1.diff', 'git.diff']);
  assert.deepEqual(ctxGitUp.attachments.map(a => a.name).sort(), ['git-diff-1.diff', 'git.diff']);
});

test('regression P1-01, P1-04, P1-05, P2-01, P2-03: cloud lock serialization, pre-routing cancel stopTurn, exactRunId takeover, signal abort, missing sessionIds wait', async () => {
  const data = mkdtempSync(join(tmp, 'srv-reg-'));
  const cfgPath = join(tmp, 'srv-reg-config.json');
  writeFileSync(cfgPath, JSON.stringify({
    dataDir: data,
    maxConcurrent: 3,
    defaultModel: 'neon',
    defaultReasoningEffort: 'high',
    autoRefresh: true,
    cancelWaitMs: 3000,
    timeoutMs: 30_000,
    maxWaitMs: 30_000,
  }));
  const baseAuth = {
    email: 'test@example.com',
    gaiaId: '1',
    authuser: '0',
    cookie: '__Secure-1PSID=test; SAPISID=sap',
    bl: 'boq_test',
    apiKey: 'k',
    graphqlXsrf: 'xsrf-reg',
    uploadUrl: 'https://push.clients6.google.com/upload/',
    models: [
      { id: 'cccc3333dddd4444', displayName: 'Neon', modeCategory: 'MODE_CATEGORY_PRO', modeCategoryNum: 3 },
    ],
    updatedAt: Date.now(),
    authStatus: 'ok',
  };
  writeAuth(data, baseAuth);

  const cloud = {
    stopTokens: [],
    submits: [],
    hnvqhbConvs: [],
    uploadHold: null,
    delayRouteRelease: null,
    onPollErr400: null,
  };

  const mockHttp = https.createServer({ key: certs.key, cert: certs.cert }, (req, res) => {
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8');
      if (req.url.includes('/graphql/xsrfToken')) {
        res.writeHead(200, { 'content-type': 'text/plain' });
        res.end('xsrf-reg');
        return;
      }
      if (req.url.includes('/upload/')) {
        const cmd = req.headers['x-goog-upload-command'];
        if (cmd === 'start') {
          const finishStart = () => {
            res.writeHead(200, { 'x-goog-upload-url': `https://push.clients6.google.com/upload/sess-1` });
            res.end('');
          };
          if (cloud.uploadHold) {
            cloud.uploadHold.started();
            cloud.uploadHold.release.then(finishStart);
          } else {
            finishStart();
          }
          return;
        }
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ blobId: 'blob-reg-1' }));
        return;
      }
      if (req.url.includes('/executeQuery')) {
        const parsed = JSON.parse(body || '{}');
        cloud.stopTokens.push(parsed?.variables?.input?.resumeToken || '');
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify([{ data: { stopGeneration: { stopped: true, cancelledLocalStreams: 0 } }, path: [] }]));
        return;
      }
      if (req.url.includes('/executeSubscription')) {
        const parsed = JSON.parse(body || '{}');
        const reqObj = parsed?.variables?.input?.request || {};
        const prompt = String(reqObj?.query?.text || '');
        cloud.submits.push({ prompt, identifiers: reqObj.identifiers || {} });
        if (prompt.includes('[HANG_UNROUTED]')) {
          res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' });
          res.write('[');
          return;
        }
        if (prompt.includes('[DELAY_ROUTED_SAME]')) {
          res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' });
          res.write('[');
          setTimeout(() => {
            if (!res.writableEnded && !res.destroyed) {
              res.write(JSON.stringify({
                data: { generate: { conversationId: 'c_delay_same', requestId: 'r_delay_same', resumeToken: 'rt_delay_same', phase: 'ROUTED' } },
              }) + ',');
            }
          }, 200);
          return;
        }
        if (prompt.includes('[DELAY_ROUTED]')) {
          res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' });
          res.write('[');
          const emitRouted = () => {
            if (!res.writableEnded && !res.destroyed) {
              res.write(JSON.stringify({
                data: { generate: { conversationId: 'c_delay_route_1', requestId: 'r_delay_1', resumeToken: 'rt_preroute_stop', phase: 'ROUTED' } },
              }) + ',');
            }
          };
          if (cloud.delayRouteRelease) cloud.delayRouteRelease.then(() => setTimeout(emitRouted, 200));
          else setTimeout(emitRouted, 200);
          return;
        }
        if (prompt.includes('[POLL_ERR_400]')) {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.write('[' + JSON.stringify({
            data: { generate: { conversationId: 'c_poll_err_400', requestId: 'r_poll_err_400', resumeToken: 'rt_poll_err_400', phase: 'ROUTED' } },
          }) + ',');
          return;
        }
        if (prompt.includes('[HANG_CORRUPT_ABORT]')) {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.write('[' + JSON.stringify({
            data: { generate: { conversationId: 'c_corrupt_abort', requestId: 'r_corrupt_abort', resumeToken: 'rt_corrupt_abort', phase: 'ROUTED' } },
          }) + ',');
          return;
        }
        if (prompt.includes('[HANG_ROUTED]')) {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.write('[' + JSON.stringify({
            data: { generate: { conversationId: reqObj?.identifiers?.conversationId || 'c_hang_reg', requestId: 'r_hang_reg', resumeToken: 'rt_hang_reg', phase: 'ROUTED' } },
          }) + ',');
          return;
        }
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify([{
          data: {
            generate: {
              conversationId: 'c_ok_reg',
              requestId: 'r_ok_reg',
              resumeToken: 'rt_ok_reg',
              phase: 'COMPLETED',
              turn: {
                currentTurnIdentifiers: { conversationId: 'c_ok_reg', requestId: 'r_ok_reg', responseId: 'rc_ok_reg' },
                response: { selectedResponseId: 'rc_ok_reg', modelResponses: [{ responseId: 'rc_ok_reg', markdownResponse: 'ok' }] },
              },
            },
          },
        }]));
        return;
      }
      if (req.url.includes('batchexecute')) {
        const form = new URLSearchParams(body);
        const fReq = JSON.parse(form.get('f.req'));
        const inner = JSON.parse(fReq[0][0][1]);
        const convId = inner[0];
        cloud.hnvqhbConvs.push(convId);
        if (convId === 'c_poll_err_400') {
          cloud.onPollErr400?.();
          res.writeHead(400).end('bad-hnvqhb');
          return;
        }
        res.writeHead(200, { 'content-type': 'text/plain' });
        res.end(makeBatchexecute('hNvQHb', [[]]));
        return;
      }
      res.writeHead(404).end();
    });
  });
  const httpAddr = await listen(mockHttp);

  const preload = join(tmp, 'mock-reg-preload.cjs');
  writeFileSync(preload, `
    const origFetch = globalThis.fetch;
    globalThis.fetch = (input, init) => {
      const raw = typeof input === 'string' ? input : input.url;
      if (raw.startsWith('https://gemini.google.com/') || raw.startsWith('https://push.clients6.google.com/')) {
        const u = new URL(raw);
        return origFetch(process.env.MOCK_HTTP_ORIGIN + u.pathname + u.search, init);
      }
      return origFetch(input, init);
    };
  `);

  const env = {
    ...process.env,
    HTTP_PROXY: '',
    http_proxy: '',
    HTTPS_PROXY: '',
    https_proxy: '',
    GEMINI_MCP_DATA_DIR: data,
    GEMINI_MCP_CONFIG: cfgPath,
    MOCK_HTTP_ORIGIN: `https://127.0.0.1:${httpAddr.port}`,
    NODE_EXTRA_CA_CERTS: certs.caCert,
  };
  const nodeArgs = ['--require', preload];
  const a = connectMcp({ env, nodeArgs });
  const b = connectMcp({ env, nodeArgs });

  try {
    await a.rpc('initialize', { protocolVersion: '2025-11-25' });
    await b.rpc('initialize', { protocolVersion: '2025-11-25' });

    // P2-03: gemini_wait({ sessionIds: [missing], waitMs: 30000 }) returns immediately without hanging.
    const t0 = performance.now();
    const missWait = await a.call('gemini_wait', { sessionIds: ['g_9999999999999999'], waitMs: 30_000 });
    assert.ok(performance.now() - t0 < 2000, 'missing sessionIds should return immediately');
    assert.equal(missWait.waitExpired, false);
    assert.deepEqual(missWait.items, [{ sessionId: 'g_9999999999999999', status: 'not-found' }]);

    // P1-01: two concurrent first-time resumes of the same cloud c_... serialize and never duplicate g_...
    const cloudId = 'c_concurrent_01';
    const [r1, r2] = await Promise.all([
      a.call('gemini_run', { cwd: ws, sessionId: cloudId, prompt: '[HANG_ROUTED] first', waitMs: 0 }),
      b.call('gemini_run', { cwd: ws, sessionId: cloudId, prompt: '[HANG_ROUTED] second', waitMs: 0 }),
    ]);
    const okRun = r1.ok ? r1 : r2;
    const busyRun = r1.ok ? r2 : r1;
    assert.equal(okRun.ok, true);
    assert.equal(busyRun.ok, false);
    assert.equal(busyRun.code, 'session-busy');
    assert.equal(busyRun.sessionId, okRun.sessionId);
    const mappedSessions = readdirSync(join(data, 'sessions'))
      .filter(f => /^g_[0-9a-f]{16}\.json$/.test(f))
      .map(f => JSON.parse(readFileSync(join(data, 'sessions', f), 'utf8')))
      .filter(s => s.conversationId === cloudId);
    assert.equal(mappedSessions.length, 1);
    await until(() => readRunReadOnly(data, okRun.sessionId, okRun.runId)?.resumeToken, 'cloud run routed');
    assert.equal(cloud.submits.filter(s => s.identifiers.conversationId === cloudId).length, 1);
    await a.call('gemini_cancel', { sessionIds: [okRun.sessionId] });

    // P1-04 + P1-1: store.requestAbort(meta) + same-process AND cross-process delayed routing cancel (200ms) -> 1 stopTurn each, 0 polls.
    const prevDataDir = process.env.GEMINI_MCP_DATA_DIR;
    process.env.GEMINI_MCP_DATA_DIR = data;
    const regStore = await import('./store.mjs?p104=1');
    if (prevDataDir === undefined) delete process.env.GEMINI_MCP_DATA_DIR;
    else process.env.GEMINI_MCP_DATA_DIR = prevDataDir;
    const metaAbortSid = 'g_ab00000000000001';
    const metaAbortRid = 'run_ab00000000000001';
    const createdAbort = regStore.requestAbort(metaAbortSid, metaAbortRid);
    regStore.writeStopState(metaAbortSid, metaAbortRid, { stopConfirmed: true, stopClaimPid: process.pid });
    // R3-P1-06 / R3-P2-01: subsequent unlocked requestAbort must not alter requestedAt or erase stopConfirmed.
    const secondAbort = regStore.requestAbort(metaAbortSid, metaAbortRid);
    assert.equal(secondAbort.requestedAt, createdAbort.requestedAt);
    assert.equal(regStore.readStopState(metaAbortSid, metaAbortRid)?.stopConfirmed, true);
    regStore.clearAbortRequest(metaAbortSid, metaAbortRid);
    regStore.clearStopState(metaAbortSid, metaAbortRid);
    assert.equal(regStore.readAbortRequest(metaAbortSid, metaAbortRid), null);
    assert.equal(regStore.readStopState(metaAbortSid, metaAbortRid), null);

    // Same-process immediate cancel while ROUTED is delayed 200ms.
    const delayedSame = await b.call('gemini_run', { cwd: ws, prompt: '[DELAY_ROUTED_SAME] pre-cancel-same', waitMs: 0 });
    const sameCancel = await b.call('gemini_cancel', { sessionIds: [delayedSame.sessionId] });
    assert.equal(sameCancel.items[0].status, 'cancelled');
    assert.equal(sameCancel.items[0].cloudStopped, true);
    assert.equal(cloud.stopTokens.filter(t => t === 'rt_delay_same').length, 1);
    assert.equal(cloud.hnvqhbConvs.includes('c_delay_same'), false);

    // Cross-process immediate cancel while ROUTED is delayed 200ms after abort marker lands.
    let releaseRoute;
    cloud.delayRouteRelease = new Promise(r => { releaseRoute = r; });
    const delayed = await b.call('gemini_run', { cwd: ws, prompt: '[DELAY_ROUTED] pre-cancel-cross', waitMs: 0 });
    const preCancelPromise = a.call('gemini_cancel', { sessionIds: [delayed.sessionId] });
    await until(() => {
      const m = regStore.readAbortRequest(delayed.sessionId, delayed.runId);
      return Boolean(m) && m.stopConfirmed !== true;
    }, 'pre-routing abort file');
    releaseRoute();
    cloud.delayRouteRelease = null;
    const preCancel = await preCancelPromise;
    assert.equal(preCancel.items[0].status, 'cancelled');
    assert.equal(cloud.stopTokens.filter(t => t === 'rt_preroute_stop').length, 1);
    assert.equal(cloud.hnvqhbConvs.includes('c_delay_route_1'), false);

    // Permanently hung unrouted turn still cancels within cancelWaitMs once grace timer expires.
    const hungUnrouted = await b.call('gemini_run', { cwd: ws, prompt: '[HANG_UNROUTED] pre-cancel-hang', waitMs: 0 });
    const hungCancel = await b.call('gemini_cancel', { sessionIds: [hungUnrouted.sessionId] });
    assert.equal(hungCancel.items[0].status, 'cancelled');

    // P1-2(b): dead-owner cancel where resumeToken arrives after initial snapshot still dispatches stopTurn once.
    const deadLateSid = 'g_d100000000000001';
    const deadLateRid = 'run_d100000000000001';
    publish(data, { sessionId: deadLateSid, runId: deadLateRid }, 'running', {
      ownerPid: process.pid,
      resumeToken: '',
      outputPath: join(data, 'outputs', deadLateRid + '.md'),
      startedAt: Date.now() - 1000,
    });
    const releaseDeadLate = regStore.acquireExecutionLock(deadLateSid);
    const deadLateCancelP = a.call('gemini_cancel', { sessionIds: [deadLateSid] });
    await until(() => {
      const m = regStore.readAbortRequest(deadLateSid, deadLateRid);
      return Boolean(m) && m.stopConfirmed !== true;
    }, 'dead-owner initial snapshot without token');
    publish(data, { sessionId: deadLateSid, runId: deadLateRid }, 'running', {
      ownerPid: 99999999,
      conversationId: 'c_dead_late',
      rootRequestId: 'r_dead_late',
      requestId: 'r_dead_late',
      resumeToken: 'rt_dead_late',
      outputPath: join(data, 'outputs', deadLateRid + '.md'),
      startedAt: Date.now() - 1000,
    });
    releaseDeadLate();
    const deadLateRes = await deadLateCancelP;
    assert.equal(deadLateRes.items[0].status, 'cancelled');
    assert.equal(deadLateRes.items[0].cloudStopped, true);
    assert.equal(cloud.stopTokens.filter(t => t === 'rt_dead_late').length, 1);

    // P1-2(a): early polling HTTP 400 error with pending abort marker reconciles cancel and dispatches stopTurn once.
    cloud.onPollErr400 = () => {
      const s = regStore.findSessionByConversationId('c_poll_err_400');
      if (s) regStore.requestAbort(s.sessionId, s.runId, { stopDispatched: false });
    };
    const pollErrRun = await b.call('gemini_run', { cwd: ws, prompt: '[POLL_ERR_400]', waitMs: 0 });
    const pollErrWait = await b.call('gemini_wait', { targets: [{ sessionId: pollErrRun.sessionId, runId: pollErrRun.runId }], waitMs: 5000 });
    cloud.onPollErr400 = null;
    assert.equal(pollErrWait.items[0].status, 'cancelled');
    assert.equal(cloud.stopTokens.filter(t => t === 'rt_poll_err_400').length, 1);

    // P1-3: corrupt/unreadable abort marker does not crash server or leak worker slot/lock.
    const corruptRun = await b.call('gemini_run', { cwd: ws, prompt: '[HANG_CORRUPT_ABORT]', waitMs: 0 });
    await until(() => readRunReadOnly(data, corruptRun.sessionId, corruptRun.runId)?.resumeToken === 'rt_corrupt_abort', 'corrupt-abort run routed');
    const corruptPath = regStore.abortFile(corruptRun.sessionId, corruptRun.runId);
    writeFileSync(corruptPath, '{corrupt-json', { mode: 0o600 });
    assert.equal(regStore.readAbortRequest(corruptRun.sessionId, corruptRun.runId), null);
    const corruptWait = await b.call('gemini_wait', { targets: [{ sessionId: corruptRun.sessionId, runId: corruptRun.runId }], waitMs: 5000 });
    assert.equal(corruptWait.items[0].status, 'cancelled');
    assert.equal(cloud.stopTokens.filter(t => t === 'rt_corrupt_abort').length, 1);
    assert.equal(existsSync(corruptPath), false);
    assert.deepEqual(await b.rpc('ping'), {});
    assert.equal(corruptWait.slots.active, 0);

    // P1-05: maybeTakeover with exactRunId=true never leaks a newer runId from sessions/<sid>.json.
    const exactSid = 'g_e100000000000001';
    const oldRid = 'run_e100000000000001';
    const newRid = 'run_e100000000000002';
    writeFileSync(join(data, 'outputs', newRid + '.md'), 'newer-run-output');
    publish(data, { sessionId: exactSid, runId: newRid }, 'completed', {
      conversationId: 'c_exact_conv',
      outputPath: join(data, 'outputs', newRid + '.md'),
      totalChars: 16,
      finishedAt: Date.now(),
    });
    writeFileSync(join(data, 'outputs', oldRid + '.json'), JSON.stringify({
      sessionId: exactSid,
      runId: oldRid,
      status: 'running',
      phase: 'ROUTED',
      ownerPid: 99999999,
      conversationId: 'c_exact_conv',
      rootRequestId: 'r_exact_old',
      requestId: 'r_exact_old',
      startedAt: Date.now() - 5000,
      updatedAt: Date.now() - 4000,
    }));
    const exactWait = await a.call('gemini_wait', { targets: [{ sessionId: exactSid, runId: oldRid }], waitMs: 0 });
    assert.equal(exactWait.items[0].runId, oldRid);
    assert.notEqual(exactWait.items[0].runId, newRid);
    assert.equal(exactWait.items[0].status, 'running');

    // P2-01 (a): notifications/cancelled arriving during tryRefreshAuth() aborts before saving/launching.
    const submitsBeforeAbort = cloud.submits.length;
    const sessionsBeforeAbort = readdirSync(join(data, 'sessions')).filter(f => /^g_[0-9a-f]{16}\.json$/.test(f)).length;
    const { refreshLock } = authPaths(data);
    const unlockRefresh = acquireFileLock(refreshLock);
    assert.ok(unlockRefresh);
    writeAuth(data, { ...baseAuth, authStatus: 'expired', updatedAt: baseAuth.updatedAt - 100 });
    const reqRefreshAbort = a.rpc('tools/call', { name: 'gemini_run', arguments: { cwd: ws, prompt: 'abort-after-refresh', waitMs: 0 } });
    const reqRefreshCheck = assert.rejects(reqRefreshAbort, /Request cancelled/);
    await delay(80);
    a.notify('notifications/cancelled', { requestId: reqRefreshAbort.id });
    await delay(40);
    writeAuth(data, { ...baseAuth, authStatus: 'ok', updatedAt: Date.now() + 1000 });
    unlockRefresh();
    await reqRefreshCheck;

    // P2-01 (b): notifications/cancelled during upload / before store.save aborts without saving/launching.
    const pngFile = join(ws, 'abort-test.png');
    writeFileSync(pngFile, Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x09]));
    let markStarted, releaseUpload;
    const uploadStarted = new Promise(r => { markStarted = r; });
    const uploadRelease = new Promise(r => { releaseUpload = r; });
    cloud.uploadHold = { started: markStarted, release: uploadRelease };
    const reqUploadAbort = a.rpc('tools/call', { name: 'gemini_run', arguments: { cwd: ws, files: ['abort-test.png'], prompt: 'abort-before-save', waitMs: 0 } });
    const reqUploadCheck = assert.rejects(reqUploadAbort, /Request cancelled/);
    await uploadStarted;
    a.notify('notifications/cancelled', { requestId: reqUploadAbort.id });
    await delay(40);
    releaseUpload();
    cloud.uploadHold = null;
    await reqUploadCheck;

    await delay(100);
    assert.equal(cloud.submits.length, submitsBeforeAbort, 'aborted gemini_run calls must not submit turns');
    assert.equal(
      readdirSync(join(data, 'sessions')).filter(f => /^g_[0-9a-f]{16}\.json$/.test(f)).length,
      sessionsBeforeAbort,
      'aborted gemini_run calls must not create session files',
    );
  } finally {
    await a.close();
    await b.close();
    await closeServer(mockHttp);
  }
});

test('regression Round 3 (P1-01..05, P2-01..04): pre-send cancel, split resumeToken, recoverable/atomic stop lock, obstructed marker, short cancelWaitMs, auth-lock cancel, commit-retry cancel, dead-owner abort reconcile, clean EOF', async () => {
  const data = mkdtempSync(join(tmp, 'srv-r3-'));
  const cfgPath = join(tmp, 'srv-r3-config.json');
  writeFileSync(cfgPath, JSON.stringify({
    dataDir: data,
    maxConcurrent: 2,
    defaultModel: 'neon',
    defaultReasoningEffort: 'high',
    autoRefresh: true,
    cancelWaitMs: 3000,
    timeoutMs: 30_000,
    maxWaitMs: 30_000,
  }));
  const baseAuth = {
    email: 'r3@example.com',
    gaiaId: '3',
    authuser: '0',
    cookie: '__Secure-1PSID=r3; SAPISID=sap3',
    bl: 'boq_test',
    apiKey: 'k',
    graphqlXsrf: 'xsrf-r3',
    uploadUrl: 'https://push.clients6.google.com/upload/',
    models: [
      { id: 'cccc3333dddd4444', displayName: 'Neon', modeCategory: 'MODE_CATEGORY_PRO', modeCategoryNum: 3 },
    ],
    updatedAt: Date.now(),
    authStatus: 'ok',
  };
  writeAuth(data, baseAuth);

  const cloud = {
    stopTokens: [],
    stopDelayMs: 0,
    submits: [],
    hnvqhbConvs: [],
    xsrfHold: null,
    sub400Once: false,
    sub401Mode: false,
    splitRelease: null,
    commitFailMode: false,
  };

  const mockHttp = https.createServer({ key: certs.key, cert: certs.cert }, (req, res) => {
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8');
      if (req.url.includes('/graphql/xsrfToken')) {
        const reply = () => {
          if (!res.writableEnded && !res.destroyed) {
            res.writeHead(200, { 'content-type': 'text/plain' });
            res.end('fresh-xsrf-r3');
          }
        };
        if (cloud.xsrfHold) {
          cloud.xsrfHold.started();
          cloud.xsrfHold.release.then(reply);
        } else {
          reply();
        }
        return;
      }
      if (req.url.includes('/executeQuery')) {
        const parsed = JSON.parse(body || '{}');
        const tok = parsed?.variables?.input?.resumeToken || '';
        cloud.stopTokens.push(tok);
        const finishStop = () => {
          if (!res.writableEnded && !res.destroyed) {
            res.writeHead(200, { 'content-type': 'application/json' });
            res.end(JSON.stringify([{ data: { stopGeneration: { stopped: true, cancelledLocalStreams: 0 } }, path: [] }]));
          }
        };
        if (cloud.stopDelayMs > 0) setTimeout(finishStop, cloud.stopDelayMs);
        else finishStop();
        return;
      }
      if (req.url.includes('/executeSubscription')) {
        const parsed = JSON.parse(body || '{}');
        const reqObj = parsed?.variables?.input?.request || {};
        const prompt = String(reqObj?.query?.text || '');
        cloud.submits.push({ prompt, xsrf: req.headers['x-framework-xsrf-token'] || '' });
        if (cloud.sub401Mode) {
          res.writeHead(401).end('unauthorized');
          return;
        }
        if (cloud.sub400Once) {
          cloud.sub400Once = false;
          res.writeHead(400).end('BAD_XSRF');
          return;
        }
        if (prompt.includes('[SPLIT_RT_MID]')) {
          res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' });
          res.write('[' + JSON.stringify({
            data: { generate: { conversationId: 'c_split_mid', requestId: 'r_split_mid', phase: 'ROUTED' } },
          }) + ',');
          const emitToken = () => {
            if (!res.writableEnded && !res.destroyed) {
              res.write(JSON.stringify({
                data: { generate: { conversationId: 'c_split_mid', requestId: 'r_split_mid', resumeToken: 'rt_split_mid2', phase: 'STREAMING' } },
              }) + ',');
            }
          };
          if (cloud.splitMidRelease) cloud.splitMidRelease.then(emitToken);
          else setTimeout(emitToken, 80);
          return;
        }
        if (prompt.includes('[SPLIT_RT]')) {
          res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' });
          res.write('[');
          const emitChunks = () => {
            if (!res.writableEnded && !res.destroyed) {
              res.write(JSON.stringify({
                data: { generate: { conversationId: 'c_split_rt', requestId: 'r_split_rt', phase: 'ROUTED' } },
              }) + ',');
              setTimeout(() => {
                if (!res.writableEnded && !res.destroyed) {
                  res.write(JSON.stringify({
                    data: { generate: { conversationId: 'c_split_rt', requestId: 'r_split_rt', resumeToken: 'rt_split_chunk2', phase: 'STREAMING' } },
                  }) + ',');
                }
              }, 60);
            }
          };
          if (cloud.splitRelease) cloud.splitRelease.then(emitChunks);
          else setTimeout(emitChunks, 80);
          return;
        }
        if (prompt.includes('[RT_BEFORE_IDS_ERR]')) {
          res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' });
          res.write('[' + JSON.stringify({
            data: { generate: { resumeToken: 'rt_before_ids', phase: 'STARTING' } },
          }) + ']');
          res.end();
          return;
        }
        if (prompt.includes('[HANG_UNROUTED]')) {
          res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' });
          res.write('[');
          return;
        }
        if (prompt.includes('[HANG_ROUTED:')) {
          const tag = /\[HANG_ROUTED:([^\]]+)\]/.exec(prompt)[1];
          res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' });
          res.write('[' + JSON.stringify({
            data: { generate: { conversationId: `c_${tag}`, requestId: `r_${tag}`, resumeToken: `rt_${tag}`, phase: 'ROUTED' } },
          }) + ',');
          return;
        }
        if (prompt.includes('[FAST_COMMIT_RETRY]')) {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify([{
            data: {
              generate: {
                conversationId: 'c_commit_retry',
                requestId: 'r_commit_retry',
                resumeToken: 'rt_commit_retry',
                phase: 'COMPLETED',
                turn: {
                  currentTurnIdentifiers: { conversationId: 'c_commit_retry', requestId: 'r_commit_retry', responseId: 'rc_commit_retry' },
                  response: { selectedResponseId: 'rc_commit_retry', modelResponses: [{ responseId: 'rc_commit_retry', markdownResponse: 'done-text' }] },
                },
              },
            },
          }]));
          return;
        }
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify([{
          data: {
            generate: {
              conversationId: 'c_ok_r3',
              requestId: 'r_ok_r3',
              resumeToken: 'rt_ok_r3',
              phase: 'COMPLETED',
              turn: {
                currentTurnIdentifiers: { conversationId: 'c_ok_r3', requestId: 'r_ok_r3', responseId: 'rc_ok_r3' },
                response: { selectedResponseId: 'rc_ok_r3', modelResponses: [{ responseId: 'rc_ok_r3', markdownResponse: 'ok-r3' }] },
              },
            },
          },
        }]));
        return;
      }
      if (req.url.includes('batchexecute')) {
        const form = new URLSearchParams(body);
        const fReq = JSON.parse(form.get('f.req'));
        const inner = JSON.parse(fReq[0][0][1]);
        cloud.hnvqhbConvs.push(inner[0]);
        res.writeHead(200, { 'content-type': 'text/plain' });
        res.end(makeBatchexecute('hNvQHb', [[]]));
        return;
      }
      res.writeHead(404).end();
    });
  });
  const httpAddr = await listen(mockHttp);

  const preload = join(tmp, 'mock-r3-preload.cjs');
  writeFileSync(preload, `
    const origFetch = globalThis.fetch;
    globalThis.fetch = (input, init) => {
      const raw = typeof input === 'string' ? input : input.url;
      if (raw.startsWith('https://gemini.google.com/') || raw.startsWith('https://push.clients6.google.com/')) {
        const u = new URL(raw);
        return origFetch(process.env.MOCK_HTTP_ORIGIN + u.pathname + u.search, init);
      }
      return origFetch(input, init);
    };
  `);

  const mkEnv = (dataDir, cfg) => ({
    ...process.env,
    HTTP_PROXY: '',
    http_proxy: '',
    HTTPS_PROXY: '',
    https_proxy: '',
    GEMINI_MCP_DATA_DIR: dataDir,
    GEMINI_MCP_CONFIG: cfg,
    MOCK_HTTP_ORIGIN: `https://127.0.0.1:${httpAddr.port}`,
    NODE_EXTRA_CA_CERTS: certs.caCert,
  });
  const nodeArgs = ['--require', preload];
  const env = mkEnv(data, cfgPath);
  const a = connectMcp({ env, nodeArgs });
  const b = connectMcp({ env, nodeArgs });

  const prevDataDir = process.env.GEMINI_MCP_DATA_DIR;
  const prevCfg = process.env.GEMINI_MCP_CONFIG;
  process.env.GEMINI_MCP_DATA_DIR = data;
  process.env.GEMINI_MCP_CONFIG = cfgPath;
  const r3Store = await import('./store.mjs?r3=1');
  if (prevDataDir === undefined) delete process.env.GEMINI_MCP_DATA_DIR;
  else process.env.GEMINI_MCP_DATA_DIR = prevDataDir;
  if (prevCfg === undefined) delete process.env.GEMINI_MCP_CONFIG;
  else process.env.GEMINI_MCP_CONFIG = prevCfg;

  try {
    await a.rpc('initialize', { protocolVersion: '2025-11-25' });
    await b.rpc('initialize', { protocolVersion: '2025-11-25' });

    // 1a) P1-01: cancel during initial XSRF acquisition -> 0 executeSubscription sent.
    writeAuth(data, { ...baseAuth, graphqlXsrf: '' });
    let xsrfStarted, xsrfRelease;
    const pXsrfStart1 = new Promise(r => { xsrfStarted = r; });
    const pXsrfRel1 = new Promise(r => { xsrfRelease = r; });
    cloud.xsrfHold = { started: xsrfStarted, release: pXsrfRel1 };
    const subsBefore1a = cloud.submits.length;
    const run1a = await a.call('gemini_run', { cwd: ws, prompt: 'xsrf-init-cancel', waitMs: 0 });
    await pXsrfStart1;
    const cancel1a = await a.call('gemini_cancel', { sessionIds: [run1a.sessionId] });
    xsrfRelease();
    cloud.xsrfHold = null;
    assert.equal(cancel1a.items[0].status, 'cancelled');
    assert.equal(cloud.submits.length, subsBefore1a, 'cancel during initial XSRF must not send executeSubscription');

    // 1b) P1-01: cancel during HTTP 400 XSRF retry -> 0 retry executeSubscription sent after cancel.
    writeAuth(data, { ...baseAuth, graphqlXsrf: 'stale-400-tok' });
    let xsrfStarted2, xsrfRelease2;
    const pXsrfStart2 = new Promise(r => { xsrfStarted2 = r; });
    const pXsrfRel2 = new Promise(r => { xsrfRelease2 = r; });
    cloud.xsrfHold = { started: xsrfStarted2, release: pXsrfRel2 };
    cloud.sub400Once = true;
    const subsBefore1b = cloud.submits.length;
    const run1b = await a.call('gemini_run', { cwd: ws, prompt: 'xsrf-400-retry-cancel', waitMs: 0 });
    await pXsrfStart2;
    const cancel1b = await a.call('gemini_cancel', { sessionIds: [run1b.sessionId] });
    xsrfRelease2();
    cloud.xsrfHold = null;
    assert.equal(cancel1b.items[0].status, 'cancelled');
    assert.equal(cloud.submits.length, subsBefore1b + 1, 'cancel during 400 XSRF retry must not send retry executeSubscription');
    writeAuth(data, baseAuth);

    // 2a) P1-02: split chunk delivery (routing IDs in chunk 1, resumeToken in chunk 2 60ms later) under pre-routing cancel.
    let releaseSplit;
    cloud.splitRelease = new Promise(r => { releaseSplit = r; });
    const run2a = await b.call('gemini_run', { cwd: ws, prompt: '[SPLIT_RT]', waitMs: 0 });
    const cancel2aP = b.call('gemini_cancel', { sessionIds: [run2a.sessionId] });
    await until(() => r3Store.hasAbortRequest(run2a.sessionId, run2a.runId), 'split cancel abort marker');
    releaseSplit();
    cloud.splitRelease = null;
    const cancel2a = await cancel2aP;
    assert.equal(cancel2a.items[0].status, 'cancelled');
    assert.equal(cancel2a.items[0].cloudStopped, true);
    assert.equal(cloud.stopTokens.filter(t => t === 'rt_split_chunk2').length, 1);
    assert.equal(cloud.hnvqhbConvs.includes('c_split_rt'), false);

    // 2a-mid) P1-02: cancel arriving BETWEEN chunk 1 (routing IDs) and chunk 2 (resumeToken) still captures resumeToken and stops cloud without polling.
    let releaseSplitMid;
    cloud.splitMidRelease = new Promise(r => { releaseSplitMid = r; });
    const run2aMid = await b.call('gemini_run', { cwd: ws, prompt: '[SPLIT_RT_MID]', waitMs: 0 });
    await until(() => readRunReadOnly(data, run2aMid.sessionId, run2aMid.runId)?.conversationId === 'c_split_mid', 'split_mid chunk 1 routed');
    const cancel2aMidP = a.call('gemini_cancel', { sessionIds: [run2aMid.sessionId] });
    await until(() => r3Store.hasAbortRequest(run2aMid.sessionId, run2aMid.runId), 'split_mid abort marker');
    releaseSplitMid();
    cloud.splitMidRelease = null;
    const cancel2aMid = await cancel2aMidP;
    assert.equal(cancel2aMid.items[0].status, 'cancelled');
    assert.equal(cancel2aMid.items[0].cloudStopped, true);
    assert.equal(cloud.stopTokens.filter(t => t === 'rt_split_mid2').length, 1);
    assert.equal(cloud.hnvqhbConvs.includes('c_split_mid'), false);

    // 2b) P1-02: resumeToken arriving before routing IDs is preserved on disk when stream ends early.
    const run2b = await a.call('gemini_run', { cwd: ws, prompt: '[RT_BEFORE_IDS_ERR]', waitMs: 5000 });
    assert.equal(run2b.status, 'failed');
    const disk2b = readRunReadOnly(data, run2b.sessionId, run2b.runId);
    assert.equal(disk2b.resumeToken, 'rt_before_ids');

    // 3a & 3b) P1-03: dead claimant PID (abandoned unconfirmed claim) + malformed {"stopConfirmed":"false"} in stop state still dispatch stopTurn.
    for (const [tag, stopBody] of [
      ['dead_claim', { stopClaimPid: 99999999, stopConfirmed: false }],
      ['str_false', { stopConfirmed: 'false' }],
    ]) {
      const r3x = await b.call('gemini_run', { cwd: ws, prompt: `[HANG_ROUTED:${tag}]`, waitMs: 0 });
      await until(() => readRunReadOnly(data, r3x.sessionId, r3x.runId)?.resumeToken === `rt_${tag}`, `${tag} routed`);
      writeFileSync(r3Store.stopStateFile(r3x.sessionId, r3x.runId), JSON.stringify({
        sessionId: r3x.sessionId, runId: r3x.runId, ...stopBody,
      }), { mode: 0o600 });
      const c3x = await a.call('gemini_cancel', { sessionIds: [r3x.sessionId] });
      assert.equal(c3x.items[0].status, 'cancelled');
      assert.equal(c3x.items[0].cloudStopped, true);
      assert.equal(cloud.stopTokens.filter(t => t === `rt_${tag}`).length, 1);
    }

    // 4) P2-01: two simultaneous cross-process cancellations of the same routed run -> exactly 1 cloud stopTurn across 3 trials.
    cloud.stopDelayMs = 40;
    for (let trial = 1; trial <= 3; trial++) {
      const tag = `dup_trial_${trial}`;
      const rDup = await b.call('gemini_run', { cwd: ws, prompt: `[HANG_ROUTED:${tag}]`, waitMs: 0 });
      await until(() => readRunReadOnly(data, rDup.sessionId, rDup.runId)?.resumeToken === `rt_${tag}`, `${tag} routed`);
      const [cA, cB] = await Promise.all([
        a.call('gemini_cancel', { sessionIds: [rDup.sessionId] }),
        b.call('gemini_cancel', { sessionIds: [rDup.sessionId] }),
      ]);
      assert.equal(cA.items[0].status, 'cancelled');
      assert.equal(cB.items[0].status, 'cancelled');
      assert.equal(cloud.stopTokens.filter(t => t === `rt_${tag}`).length, 1, `trial ${trial} must dispatch exactly 1 stopTurn`);
    }
    cloud.stopDelayMs = 0;

    // 5) P1-04: directory obstructing abort-marker path -> commits cancelled AND releases slot + session locks!
    const rObs = await b.call('gemini_run', { cwd: ws, prompt: '[HANG_ROUTED:obstruct_dir]', waitMs: 0 });
    await until(() => readRunReadOnly(data, rObs.sessionId, rObs.runId)?.resumeToken === 'rt_obstruct_dir', 'obstruct_dir routed');
    const obsPath = r3Store.abortFile(rObs.sessionId, rObs.runId);
    mkdirSync(obsPath);
    const obsWait = await b.call('gemini_wait', { targets: [{ sessionId: rObs.sessionId, runId: rObs.runId }], waitMs: 5000 });
    assert.equal(obsWait.items[0].status, 'cancelled');
    assert.equal(cloud.stopTokens.filter(t => t === 'rt_obstruct_dir').length, 1);
    // Verify locks are genuinely released on OS flock level!
    const sLock = r3Store.acquireSessionLock(rObs.sessionId);
    assert.ok(sLock, 'session lock must be released after obstructed abort marker');
    sLock();
    const slotLocks = [];
    for (let i = 0; i < 2; i++) {
      const sl = r3Store.acquireSlotLock();
      assert.ok(sl, `slot ${i} lock must be released`);
      slotLocks.push(sl);
    }
    slotLocks.forEach(fn => fn());
    rmSync(obsPath, { recursive: true, force: true });
    const postObs = await a.call('gemini_run', { cwd: ws, prompt: 'post-obstruct-ok', waitMs: 5000 });
    assert.equal(postObs.status, 'completed');

    // 6a) P1-05: short cancelWaitMs (1000ms) on cross-process hung unrouted run completes within budget with locks released.
    const shortData = mkdtempSync(join(tmp, 'srv-short-'));
    const shortCfg = join(tmp, 'srv-short-config.json');
    writeFileSync(shortCfg, JSON.stringify({
      dataDir: shortData, maxConcurrent: 1, defaultModel: 'neon', defaultReasoningEffort: 'high',
      autoRefresh: true, cancelWaitMs: 1000, timeoutMs: 30_000, maxWaitMs: 30_000,
    }));
    writeAuth(shortData, baseAuth);
    const shortEnv = mkEnv(shortData, shortCfg);
    const s1 = connectMcp({ env: shortEnv, nodeArgs });
    const s2 = connectMcp({ env: shortEnv, nodeArgs });
    try {
      await s1.rpc('initialize', { protocolVersion: '2025-11-25' });
      await s2.rpc('initialize', { protocolVersion: '2025-11-25' });
      const hungShort = await s1.call('gemini_run', { cwd: ws, prompt: '[HANG_UNROUTED]', waitMs: 0 });
      const tStart = performance.now();
      const shortCancel = await s2.call('gemini_cancel', { sessionIds: [hungShort.sessionId] });
      const elapsed = performance.now() - tStart;
      assert.equal(shortCancel.items[0].status, 'cancelled');
      assert.ok(elapsed < 1200, `cross-process short cancel took ${elapsed}ms (>1200ms)`);
      // Verify single slot is immediately available for a new run!
      const nextShort = await s2.call('gemini_run', { cwd: ws, prompt: 'after-short-cancel', waitMs: 5000 });
      assert.equal(nextShort.status, 'completed');

      // 6b) P1-05: cancel while worker is blocked on auth.refresh.lock aborts promptly (not 35s) and releases locks.
      const { refreshLock: shortRefLock } = authPaths(shortData);
      const holdRef = acquireFileLock(shortRefLock);
      assert.ok(holdRef);
      cloud.sub401Mode = true;
      try {
        const refBlocked = await s1.call('gemini_run', { cwd: ws, prompt: 'blocked-on-refresh-lock', waitMs: 0 });
        await delay(80);
        const tRef = performance.now();
        const refCancel = await s2.call('gemini_cancel', { sessionIds: [refBlocked.sessionId] });
        const refElapsed = performance.now() - tRef;
        assert.equal(refCancel.items[0].status, 'cancelled');
        assert.ok(refElapsed < 1500, `cancel while blocked on auth.refresh.lock took ${refElapsed}ms`);
      } finally {
        cloud.sub401Mode = false;
        holdRef();
      }
      const afterRef = await s2.call('gemini_run', { cwd: ws, prompt: 'after-refresh-cancel', waitMs: 5000 });
      assert.equal(afterRef.status, 'completed');
    } finally {
      await s1.close();
      await s2.close();
    }

    // 7) P2-02: cancellation arriving during failed terminal-commit retry reconciles as cancelled and dispatches stopTurn.
    if (process.getuid?.() !== 0) {
      const outDir = join(data, 'outputs');
      chmodSync(outDir, 0o500);
      let retryRun;
      try {
        retryRun = await b.call('gemini_run', { cwd: ws, prompt: '[FAST_COMMIT_RETRY]', waitMs: 0 });
        await delay(120);
        r3Store.requestAbort(retryRun.sessionId, retryRun.runId);
      } finally {
        chmodSync(outDir, 0o700);
      }
      const retryWait = await b.call('gemini_wait', { targets: [{ sessionId: retryRun.sessionId, runId: retryRun.runId }], waitMs: 5000 });
      assert.equal(retryWait.items[0].status, 'cancelled');
      assert.equal(cloud.stopTokens.filter(t => t === 'rt_commit_retry').length, 1);
    }

    // 8a) P2-03: dead-owner recovery with abort marker reconciles cancelled without hNvQHb poll (both routed AND partial resumeToken-only).
    for (const [sid, rid, convId, reqId, rt] of [
      ['g_da00000000000001', 'run_da00000000000001', 'c_dead_abort_routed', 'r_dead_abort_routed', 'rt_dead_abort_routed'],
      ['g_da00000000000002', 'run_da00000000000002', '', '', 'rt_dead_abort_partial'],
    ]) {
      publish(data, { sessionId: sid, runId: rid }, 'running', {
        ownerPid: 99999999,
        conversationId: convId,
        rootRequestId: reqId,
        requestId: reqId,
        resumeToken: rt,
        outputPath: join(data, 'outputs', rid + '.md'),
        startedAt: Date.now() - 2000,
      });
      r3Store.requestAbort(sid, rid);
      const deadRec = await a.call('gemini_wait', { targets: [{ sessionId: sid, runId: rid }], waitMs: 5000 });
      assert.equal(deadRec.items[0].status, 'cancelled');
      assert.equal(cloud.stopTokens.filter(t => t === rt).length, 1);
      if (convId) assert.equal(cloud.hnvqhbConvs.includes(convId), false, 'dead-owner with abort marker must not poll hNvQHb');
    }

    // 8b) P2-04: cancel() exits immediately on stdin EOF without hanging 3000ms on dangling delay timer.
    const cEof = connectMcp({ env, nodeArgs });
    await cEof.rpc('initialize', { protocolVersion: '2025-11-25' });
    const rEof = await cEof.call('gemini_run', { cwd: ws, prompt: '[HANG_ROUTED:eof_timer]', waitMs: 0 });
    await until(() => readRunReadOnly(data, rEof.sessionId, rEof.runId)?.resumeToken === 'rt_eof_timer', 'eof_timer routed');
    const cEofRes = await cEof.call('gemini_cancel', { sessionIds: [rEof.sessionId] });
    assert.equal(cEofRes.items[0].status, 'cancelled');
    assert.equal(cEofRes.items[0].cloudStopped, true);
    const tEof = performance.now();
    await cEof.close();
    assert.ok(performance.now() - tEof < 1000, `MCP exit after cancel took ${performance.now() - tEof}ms (dangling timer leak)`);
  } finally {
    await a.close();
    await b.close();
    await closeServer(mockHttp);
  }
});

test('regression Round 4 (R3-P1-01..12, R3-P2-01..06): sync durable cancel, token-wait expiry, post-route reset, immutable rootRequestId, strict stop, pendingCloudStop retry, obstructed stop lock, commit exhaustion, auth abort & ref sleep, token-only shutdown, post-shutdown guard, resolveCloudStopped, clear errorCode, waitMs=0, strict XSRF, context dedup/POSIX', async () => {
  const modelSpec = { modeCategoryNum: 3, modeCategory: 'MODE_CATEGORY_PRO', thinkingNum: 2, thinkingLevel: 'THINKING_LEVEL_EXTENDED', modeId: '' };

  // --- A. Protocol / Transport / Auth / Context unit-level Round 4 regressions ---
  // R3-P2-05: strict parseValidXsrfToken (single optional trailing \r?\n only; reject tabs/NBSP/double-LF).
  assert.equal(parseValidXsrfToken('good-tok', 'text/plain'), 'good-tok');
  assert.equal(parseValidXsrfToken('good-tok\r\n', 'text/plain'), 'good-tok');
  assert.equal(parseValidXsrfToken('good-tok\n', 'text/plain'), 'good-tok');
  for (const bad of ['\tgood-tok', 'good-tok\u00a0', 'good-tok\u000b', 'good-tok\u2002', 'good-tok\n\n', ' good-tok', 'good-tok ']) {
    assert.equal(parseValidXsrfToken(bad, 'text/plain'), '', `must reject ${JSON.stringify(bad)}`);
  }

  // R3-P2-06: deduplicate duplicate files (./dup.txt), keep POSIX a\b distinct from a/b, unique display paths across inline+uploaded+git.diff.
  {
    const ctxDir = mkdtempSync(join(tmp, 'ctx-r4-'));
    execFileSync('git', ['init', '-q'], { cwd: ctxDir });
    execFileSync('git', ['config', 'user.email', 't@t.test'], { cwd: ctxDir });
    execFileSync('git', ['config', 'user.name', 'Test'], { cwd: ctxDir });
    writeFileSync(join(ctxDir, 'dup.txt'), 'same-content');
    writeFileSync(join(ctxDir, 'git.diff'), 'user-git-diff-file');
    execFileSync('git', ['add', '.'], { cwd: ctxDir });
    execFileSync('git', ['commit', '-q', '-m', 'init'], { cwd: ctxDir });
    writeFileSync(join(ctxDir, 'dup.txt'), 'same-content-modified');
    const files = ['dup.txt', './dup.txt', 'git.diff'];
    if (sep === '/') {
      mkdirSync(join(ctxDir, 'a'), { recursive: true });
      writeFileSync(join(ctxDir, 'a', 'b'), 'slash-file');
      writeFileSync(join(ctxDir, 'a\\b'), 'backslash-file');
      files.push('a/b', 'a\\b');
    }
    const res = await prepareTurnContext({ cwd: ctxDir, files, gitDiff: 'working', maxInlineBytes: 49152 });
    assert.equal(res.stats.inlinedFiles, sep === '/' ? 5 : 3, 'duplicate ./dup.txt must be deduplicated');
    assert.equal((res.inlineText.match(/<file path="dup\.txt">/g) || []).length, 1);
    assert.ok(res.inlineText.includes('<file path="git.diff">'));
    assert.ok(res.inlineText.includes('<file path="git-diff-1.diff">'));
    if (sep === '/') {
      assert.ok(res.inlineText.includes('<file path="a/b">'));
      assert.ok(res.inlineText.includes('<file path="a\\b">'));
    }
  }

  // R3-P1-02 (token-wait expiry & takeover cancel), R3-P1-03 (post-route stream reset), R3-P1-04 (immutable rootRequestId), R3-P1-05 (strict stopped===true), R3-P1-09 (abortable fetchModels).
  {
    let scenario = '';
    let hnvqhbCalls = 0;
    let stopRaw = true;
    const tSrv = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', c => chunks.push(c));
      req.on('end', () => {
        if (req.url.startsWith('/agent')) {
          const wiz = { cfb2h: 'boq_test', FdrFJe: '123', SNlM0e: 'at-r4', oPEP7c: 'r4@example.com', S06Grb: '44', QrtxK: '0' };
          res.writeHead(200, { 'content-type': 'text/html' });
          res.end(`<html lang="en-US"><script>window.WIZ_global_data = ${JSON.stringify(wiz)};</script></html>`);
          return;
        }
        if (req.url.includes('/graphql/xsrfToken')) {
          res.writeHead(200, { 'content-type': 'text/plain' });
          res.end(scenario === 'bad-xsrf-tab' ? '\tgood-tok' : 'xsrf-r4');
          return;
        }
        if (req.url.includes('/executeQuery')) {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify([{ data: { stopGeneration: { stopped: stopRaw, cancelledLocalStreams: 0 } }, path: [] }]));
          return;
        }
        if (req.url.includes('/executeSubscription')) {
          if (scenario === 'token-wait-cancel') {
            res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' });
            res.write('[' + JSON.stringify({ data: { generate: { conversationId: 'c_twc', requestId: 'r_twc', phase: 'ROUTED' } } }) + ',');
            setTimeout(() => {
              if (!res.writableEnded && !res.destroyed) {
                res.write(JSON.stringify({ data: { generate: { conversationId: 'c_twc', requestId: 'r_twc', resumeToken: 'rt_twc_late', phase: 'STREAMING' } } }) + ',');
              }
            }, 120);
            return;
          }
          if (scenario === 'post-route-reset') {
            res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' });
            res.write('[' + JSON.stringify({ data: { generate: { conversationId: 'c_rst', requestId: 'r_rst_root', phase: 'ROUTED' } } }) + ',');
            setTimeout(() => { req.socket.destroy(); }, 30);
            return;
          }
          if (scenario === 'immutable-root') {
            res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' });
            res.write('[' + JSON.stringify({ data: { generate: { conversationId: 'c_imm', requestId: 'r_root_first', phase: 'ROUTED' } } }) + ',');
            setTimeout(() => {
              if (!res.writableEnded && !res.destroyed) {
                res.write(JSON.stringify({ data: { generate: { conversationId: 'c_imm', requestId: 'r_later_second', resumeToken: 'rt_imm', phase: 'STREAMING' } } }) + ',');
              }
            }, 30);
            return;
          }
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify([{ data: { generate: { conversationId: 'c_d', requestId: 'r_d', resumeToken: 'rt_d', phase: 'ROUTED' } } }]));
          return;
        }
        if (req.url.includes('batchexecute')) {
          if (scenario === 'hang-models') {
            return; // hang otAQ7b until signal aborts
          }
          hnvqhbCalls++;
          res.writeHead(200, { 'content-type': 'text/plain' });
          res.end(makeBatchexecute('hNvQHb', [[makeHnvqhbTurn({
            conversationId: 'c_rst', requestId: 'r_rst_root', responseId: 'rc_rst', text: 'recovered-via-hnvqhb',
          })]]));
          return;
        }
        res.writeHead(404).end();
      });
    });
    const addr = await listen(tSrv);
    const origin = `http://127.0.0.1:${addr.port}`;
    try {
      // R3-P1-05: truthy string "false" must NOT count as stopped === true.
      stopRaw = 'false';
      const stFalse = await stopTurn({ cookie: 'c=1', graphqlXsrf: 'xsrf-r4' }, 'rt_str_false', { origin });
      assert.equal(stFalse.stopped, false);
      stopRaw = true;
      const stTrue = await stopTurn({ cookie: 'c=1', graphqlXsrf: 'xsrf-r4' }, 'rt_bool_true', { origin });
      assert.equal(stTrue.stopped, true);

      // R3-P2-05: transport refreshXsrfToken rejects \tgood-tok as AuthExpiredError.
      scenario = 'bad-xsrf-tab';
      await assert.rejects(
        () => submitTurn({ cookie: 'c=tab', graphqlXsrf: '' }, { prompt: 'hi', modelSpec, origin }),
        AuthExpiredError,
      );

      // R3-P1-02a: routedTimer expiry checks checkCancelled() and stays in stream to capture resumeToken with 0 hNvQHb calls.
      scenario = 'token-wait-cancel';
      hnvqhbCalls = 0;
      let durableCancel = false;
      let detectedCancel = false;
      setTimeout(() => { durableCancel = true; }, 30);
      const rTwc = await executeTurn(
        { cookie: 'c=1', graphqlXsrf: 'xsrf-r4' },
        { prompt: 'hi', modelSpec, origin, resumeTokenWaitMs: 60, checkCancelled: () => durableCancel },
        { onCancelDetected: () => { detectedCancel = true; } },
      );
      assert.equal(detectedCancel, true);
      assert.equal(rTwc.aborted, true);
      assert.equal(rTwc.resumeToken, 'rt_twc_late');
      assert.equal(hnvqhbCalls, 0);

      // R3-P1-02b: executeTurn({ takeover: true }) with aborted cancelSignal OR checkCancelled returns aborted with 0 hNvQHb calls.
      hnvqhbCalls = 0;
      const cancelAc = new AbortController();
      cancelAc.abort('cancel');
      const rTk1 = await executeTurn(
        { cookie: 'c=1', graphqlXsrf: 'xsrf-r4' },
        { takeover: true, identifiers: { conversationId: 'c_tk', rootRequestId: 'r_tk' }, modelSpec, origin, cancelSignal: cancelAc.signal },
      );
      assert.equal(rTk1.aborted, true);
      assert.equal(hnvqhbCalls, 0);
      const rTk2 = await executeTurn(
        { cookie: 'c=1', graphqlXsrf: 'xsrf-r4' },
        { takeover: true, identifiers: { conversationId: 'c_tk', rootRequestId: 'r_tk' }, modelSpec, origin, checkCancelled: () => true },
      );
      assert.equal(rTk2.aborted, true);
      assert.equal(hnvqhbCalls, 0);

      // R3-P1-03: TCP stream reset after routing hands off cleanly to pollTurn (hNvQHb) and returns full text.
      scenario = 'post-route-reset';
      hnvqhbCalls = 0;
      const rReset = await executeTurn(
        { cookie: 'c=1', graphqlXsrf: 'xsrf-r4' },
        { prompt: 'hi', modelSpec, origin, pollIntervalMs: 20, resumeTokenWaitMs: 500 },
      );
      assert.equal(rReset.done, true);
      assert.equal(rReset.text, 'recovered-via-hnvqhb');
      assert.ok(hnvqhbCalls >= 1);

      // R3-P1-04: immutable rootRequestId preserved when chunk 2 changes requestId.
      scenario = 'immutable-root';
      const rImm = await submitTurn(
        { cookie: 'c=1', graphqlXsrf: 'xsrf-r4' },
        { prompt: 'hi', modelSpec, origin, resumeTokenWaitMs: 500 },
      );
      assert.equal(rImm.rootRequestId, 'r_root_first');
      assert.equal(rImm.requestId, 'r_later_second');
      assert.equal(rImm.resumeToken, 'rt_imm');

      // R3-P1-09: abortable fetchModels inside bootstrapFromAgent.
      scenario = 'hang-models';
      const bootAc = new AbortController();
      setTimeout(() => bootAc.abort('cancel'), 60);
      const tBoot = performance.now();
      await assert.rejects(() => bootstrapFromAgent('__Secure-1PSID=ok; SAPISID=s', { origin, timeoutMs: 5000, signal: bootAc.signal }));
      assert.ok(performance.now() - tBoot < 1000, 'bootstrapFromAgent must abort during hung otAQ7b fetchModels');

    } finally {
      await closeServer(tSrv);
    }
  }

  // R3-P1-10: standalone auth CLI / refreshAuthSingleflight sleep stays referenced (no premature exit code 13).
  {
    const cliData = mkdtempSync(join(tmp, 'auth-ref-sleep-'));
    writeAuth(cliData, { email: 'u@example.com', cookie: '__Secure-1PSID=old; SAPISID=s', authStatus: 'expired', updatedAt: 100 });
    const { refreshLock } = authPaths(cliData);
    const hold = acquireFileLock(refreshLock);
    assert.ok(hold);
    const scriptPath = join(tmp, 'check-ref-sleep.mjs');
    writeFileSync(scriptPath, `
      import { refreshAuthSingleflight } from ${JSON.stringify(new URL('./auth.mjs', import.meta.url).href)};
      const res = await refreshAuthSingleflight(${JSON.stringify(cliData)}, 100, {
        minCooldownMs: 0,
        harvestFn: async () => '__Secure-1PSID=new; SAPISID=s',
        bootstrapFn: async cookie => ({ email: 'u@example.com', cookie, authStatus: 'ok', models: [], updatedAt: Date.now() }),
      });
      if (!res.refreshed) process.exit(2);
    `);
    const child = spawn(process.execPath, [scriptPath], { stdio: 'inherit' });
    setTimeout(() => hold(), 150);
    const exitCode = await new Promise(resolve => child.once('exit', code => resolve(code)));
    assert.equal(exitCode, 0, 'standalone refreshAuthSingleflight sleep must remain referenced and exit 0');
    assert.equal(readAuth(cliData)?.authStatus, 'ok');
  }

  // --- B. Server integration Round 4 regressions ---
  const data = mkdtempSync(join(tmp, 'srv-r4-'));
  const cfgPath = join(tmp, 'srv-r4-config.json');
  writeFileSync(cfgPath, JSON.stringify({
    dataDir: data,
    maxConcurrent: 2,
    defaultModel: 'neon',
    defaultReasoningEffort: 'high',
    autoRefresh: true,
    cancelWaitMs: 2000,
    timeoutMs: 30_000,
    maxWaitMs: 30_000,
  }));
  const baseAuth = {
    email: 'r4@example.com',
    gaiaId: '4',
    authuser: '0',
    cookie: '__Secure-1PSID=r4; SAPISID=sap4',
    bl: 'boq_test',
    apiKey: 'k',
    graphqlXsrf: 'xsrf-r4',
    uploadUrl: 'https://push.clients6.google.com/upload/',
    models: [{ id: 'cccc3333dddd4444', displayName: 'Neon', modeCategory: 'MODE_CATEGORY_PRO', modeCategoryNum: 3 }],
    updatedAt: Date.now(),
    authStatus: 'ok',
  };
  writeAuth(data, baseAuth);

  const cloud = {
    stopTokens: [],
    stopDelayMs: 0,
    stopMode: 'ok', // 'ok' | 'str-false' | 'fail-once'
    submits: [],
    xsrfHold: null,
    sub400Once: false,
  };

  const mockHttp = https.createServer({ key: certs.key, cert: certs.cert }, (req, res) => {
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8');
      if (req.url.includes('/graphql/xsrfToken')) {
        const reply = () => {
          if (!res.writableEnded && !res.destroyed) {
            res.writeHead(200, { 'content-type': 'text/plain' });
            res.end('fresh-xsrf-r4');
          }
        };
        if (cloud.xsrfHold) {
          cloud.xsrfHold.started();
          cloud.xsrfHold.release.then(reply);
        } else reply();
        return;
      }
      if (req.url.includes('/executeQuery')) {
        const parsed = JSON.parse(body || '{}');
        const tok = parsed?.variables?.input?.resumeToken || '';
        cloud.stopTokens.push(tok);
        const replyStop = () => {
          if (res.writableEnded || res.destroyed) return;
          if (cloud.stopMode === 'str-false') {
            res.writeHead(200, { 'content-type': 'application/json' });
            res.end(JSON.stringify([{ data: { stopGeneration: { stopped: 'false' } }, path: [] }]));
          } else if (cloud.stopMode === 'fail-once') {
            cloud.stopMode = 'ok';
            res.writeHead(500).end('stop-err');
          } else {
            res.writeHead(200, { 'content-type': 'application/json' });
            res.end(JSON.stringify([{ data: { stopGeneration: { stopped: true, cancelledLocalStreams: 0 } }, path: [] }]));
          }
        };
        if (cloud.stopDelayMs > 0) setTimeout(replyStop, cloud.stopDelayMs);
        else replyStop();
        return;
      }
      if (req.url.includes('/executeSubscription')) {
        const parsed = JSON.parse(body || '{}');
        const prompt = String(parsed?.variables?.input?.request?.query?.text || '');
        cloud.submits.push({ prompt });
        if (cloud.sub400Once) {
          cloud.sub400Once = false;
          res.writeHead(400).end('BAD_XSRF');
          return;
        }
        if (prompt.includes('[HANG_TOKEN_ONLY]')) {
          res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' });
          res.write('[' + JSON.stringify({ data: { generate: { resumeToken: 'rt_token_only_shut', phase: 'STARTING' } } }) + ',');
          return;
        }
        if (prompt.includes('[HANG_ROUTED:')) {
          const tag = /\[HANG_ROUTED:([^\]]+)\]/.exec(prompt)[1];
          res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' });
          res.write('[' + JSON.stringify({ data: { generate: { conversationId: `c_${tag}`, requestId: `r_${tag}`, resumeToken: `rt_${tag}`, phase: 'ROUTED' } } }) + ',');
          return;
        }
        if (prompt.includes('[ERR_1167_RETRY]')) {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify([{ errors: [{ code: 1167, message: 'err-1167' }], data: { generate: { conversationId: 'c_1167', requestId: 'r_1167', resumeToken: 'rt_1167', phase: 'FAILED' } } }]));
          return;
        }
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify([{
          data: {
            generate: {
              conversationId: 'c_ok_r4', requestId: 'r_ok_r4', resumeToken: 'rt_ok_r4', phase: 'COMPLETED',
              turn: {
                currentTurnIdentifiers: { conversationId: 'c_ok_r4', requestId: 'r_ok_r4', responseId: 'rc_ok_r4' },
                response: { selectedResponseId: 'rc_ok_r4', modelResponses: [{ responseId: 'rc_ok_r4', markdownResponse: 'ok-r4' }] },
              },
            },
          },
        }]));
        return;
      }
      if (req.url.includes('batchexecute')) {
        res.writeHead(200, { 'content-type': 'text/plain' });
        res.end(makeBatchexecute('hNvQHb', [[makeHnvqhbTurn({ conversationId: 'c_ok_r4', requestId: 'r_ok_r4', responseId: 'rc_ok_r4', text: 'polled-r4' })]]));
        return;
      }
      res.writeHead(404).end();
    });
  });
  const httpAddr = await listen(mockHttp);
  const preload = join(tmp, 'mock-r4-preload.cjs');
  writeFileSync(preload, `
    const origFetch = globalThis.fetch;
    globalThis.fetch = (input, init) => {
      const raw = typeof input === 'string' ? input : input.url;
      if (raw.startsWith('https://gemini.google.com/') || raw.startsWith('https://push.clients6.google.com/')) {
        const u = new URL(raw);
        return origFetch(process.env.MOCK_HTTP_ORIGIN + u.pathname + u.search, init);
      }
      return origFetch(input, init);
    };
  `);
  const env = {
    ...process.env,
    HTTP_PROXY: '', http_proxy: '', HTTPS_PROXY: '', https_proxy: '',
    GEMINI_MCP_DATA_DIR: data,
    GEMINI_MCP_CONFIG: cfgPath,
    MOCK_HTTP_ORIGIN: `https://127.0.0.1:${httpAddr.port}`,
    NODE_EXTRA_CA_CERTS: certs.caCert,
  };
  const nodeArgs = ['--require', preload];
  const a = connectMcp({ env, nodeArgs });
  const b = connectMcp({ env, nodeArgs });

  const prevDataDir = process.env.GEMINI_MCP_DATA_DIR;
  const prevCfg = process.env.GEMINI_MCP_CONFIG;
  process.env.GEMINI_MCP_DATA_DIR = data;
  process.env.GEMINI_MCP_CONFIG = cfgPath;
  const r4Store = await import('./store.mjs?r4=1');
  if (prevDataDir === undefined) delete process.env.GEMINI_MCP_DATA_DIR;
  else process.env.GEMINI_MCP_DATA_DIR = prevDataDir;
  if (prevCfg === undefined) delete process.env.GEMINI_MCP_CONFIG;
  else process.env.GEMINI_MCP_CONFIG = prevCfg;

  try {
    await a.rpc('initialize', { protocolVersion: '2025-11-25' });
    await b.rpc('initialize', { protocolVersion: '2025-11-25' });

    // R3-P1-01: cross-process durable abort written right before XSRF resolves (faster than 100ms poll) blocks executeSubscription synchronously!
    for (const mode of ['init', 'retry400']) {
      writeAuth(data, { ...baseAuth, graphqlXsrf: mode === 'init' ? '' : 'stale-sync-400' });
      let xsrfStarted, xsrfRelease;
      const pStart = new Promise(r => { xsrfStarted = r; });
      const pRel = new Promise(r => { xsrfRelease = r; });
      cloud.xsrfHold = { started: xsrfStarted, release: pRel };
      cloud.sub400Once = mode === 'retry400';
      const subsBefore = cloud.submits.length;
      const runSync = await b.call('gemini_run', { cwd: ws, prompt: `sync-cancel-${mode}`, waitMs: 0 });
      await pStart;
      // Write abort marker directly and release XSRF immediately (0ms delay -> beats 100ms poll timer!).
      r4Store.requestAbort(runSync.sessionId, runSync.runId);
      xsrfRelease();
      cloud.xsrfHold = null;
      const wSync = await a.call('gemini_wait', { targets: [{ sessionId: runSync.sessionId, runId: runSync.runId }], waitMs: 5000 });
      assert.equal(wSync.items[0].status, 'cancelled');
      assert.equal(cloud.submits.length, subsBefore + (mode === 'retry400' ? 1 : 0), `sync checkCancelled must block ${mode} executeSubscription`);
    }
    writeAuth(data, baseAuth);

    // R3-P1-05 + R3-P1-06: stopped:"false" -> cloudStopped:false & pendingCloudStop:true; subsequent gemini_cancel reconciles cloudStopped:true!
    cloud.stopMode = 'str-false';
    const rPend = await b.call('gemini_run', { cwd: ws, prompt: '[HANG_ROUTED:pend_stop]', waitMs: 0 });
    await until(() => readRunReadOnly(data, rPend.sessionId, rPend.runId)?.resumeToken === 'rt_pend_stop', 'pend_stop routed');
    const cPend1 = await a.call('gemini_cancel', { sessionIds: [rPend.sessionId] });
    assert.equal(cPend1.items[0].status, 'cancelled');
    assert.equal(cPend1.items[0].cloudStopped, false);
    const diskPend1 = readRunReadOnly(data, rPend.sessionId, rPend.runId);
    assert.equal(diskPend1.pendingCloudStop, true);
    assert.equal(diskPend1.cloudStopped, false);
    cloud.stopMode = 'ok';
    const cPend2 = await a.call('gemini_cancel', { sessionIds: [rPend.sessionId] });
    assert.equal(cPend2.items[0].status, 'cancelled');
    assert.equal(cPend2.items[0].cloudStopped, true);
    const diskPend2 = readRunReadOnly(data, rPend.sessionId, rPend.runId);
    assert.equal(diskPend2.cloudStopped, true);
    assert.equal(diskPend2.pendingCloudStop, false);

    // R3-P1-07: directory obstructing .stop.<rid>.lock does not crash MCP server.
    const rBadLock = await b.call('gemini_run', { cwd: ws, prompt: '[HANG_ROUTED:obstruct_stop_lock]', waitMs: 0 });
    await until(() => readRunReadOnly(data, rBadLock.sessionId, rBadLock.runId)?.resumeToken === 'rt_obstruct_stop_lock', 'obstruct_stop_lock routed');
    const stopLockDir = r4Store.stopLockFile(rBadLock.sessionId, rBadLock.runId);
    mkdirSync(stopLockDir);
    const cBadLock = await a.call('gemini_cancel', { sessionIds: [rBadLock.sessionId] });
    assert.equal(cBadLock.items[0].status, 'cancelled');
    assert.equal(cBadLock.items[0].cloudStopped, false);
    assert.deepEqual(await a.rpc('ping'), {});
    assert.deepEqual(await b.rpc('ping'), {});
    rmSync(stopLockDir, { recursive: true, force: true });
    // After removing obstructing directory, subsequent gemini_cancel reconciles pendingCloudStop!
    const cBadLock2 = await a.call('gemini_cancel', { sessionIds: [rBadLock.sessionId] });
    assert.equal(cBadLock2.items[0].cloudStopped, true);

    // R3-P2-02: resolveCloudStopped prefers confirmed true from persisted stop state even if a concurrent stop attempt returned false.
    const rPref = await b.call('gemini_run', { cwd: ws, prompt: '[HANG_ROUTED:prefer_true]', waitMs: 0 });
    await until(() => readRunReadOnly(data, rPref.sessionId, rPref.runId)?.resumeToken === 'rt_prefer_true', 'prefer_true routed');
    r4Store.writeStopState(rPref.sessionId, rPref.runId, { stopConfirmed: true, stopClaimPid: process.pid });
    cloud.stopMode = 'str-false';
    const cPref = await a.call('gemini_cancel', { sessionIds: [rPref.sessionId] });
    cloud.stopMode = 'ok';
    assert.equal(cPref.items[0].status, 'cancelled');
    assert.equal(cPref.items[0].cloudStopped, true);

    // R3-P2-03: failure (errorCode 1167) superseded by cancellation during commit retry clears stale errorCode!
    if (process.getuid?.() !== 0) {
      const outDir = join(data, 'outputs');
      chmodSync(outDir, 0o500);
      let r1167;
      try {
        r1167 = await b.call('gemini_run', { cwd: ws, prompt: '[ERR_1167_RETRY]', waitMs: 0 });
        await delay(120);
        r4Store.requestAbort(r1167.sessionId, r1167.runId);
      } finally {
        chmodSync(outDir, 0o700);
      }
      const w1167 = await b.call('gemini_wait', { targets: [{ sessionId: r1167.sessionId, runId: r1167.runId }], waitMs: 5000 });
      assert.equal(w1167.items[0].status, 'cancelled');
      assert.equal(w1167.items[0].errorCode, undefined, 'cancelled item must not retain stale errorCode 1167');
      assert.equal(readRunReadOnly(data, r1167.sessionId, r1167.runId)?.errorCode || '', '');
    }

    // R3-P1-08: 5 failed commits release locks, save ownerPid:null + commitFailed:true, and allow recovery + new gemini_run!
    if (process.getuid?.() !== 0) {
      const outDir = join(data, 'outputs');
      chmodSync(outDir, 0o500);
      let rExh;
      try {
        rExh = await b.call('gemini_run', { cwd: ws, prompt: 'exhaust-commits', waitMs: 0 });
        await until(() => readRunReadOnly(data, rExh.sessionId, rExh.runId)?.commitFailed === true, 'commitFailed saved', 6000);
      } finally {
        chmodSync(outDir, 0o700);
      }
      const exhDisk = readRunReadOnly(data, rExh.sessionId, rExh.runId);
      assert.equal(exhDisk.ownerPid, null);
      assert.equal(exhDisk.commitFailed, true);
      const sLock = r4Store.acquireSessionLock(rExh.sessionId);
      assert.ok(sLock, 'session lock released after commit exhaustion');
      sLock();
      const wExh = await a.call('gemini_wait', { targets: [{ sessionId: rExh.sessionId, runId: rExh.runId }], waitMs: 5000 });
      assert.equal(wExh.items[0].status, 'completed');
      const rAfterExh = await a.call('gemini_run', { cwd: ws, prompt: 'after-exhaust-ok', waitMs: 5000 });
      assert.equal(rAfterExh.status, 'completed');

      // Also verify same-PID local orphan (ownerPid === b.child.pid with no live worker in b) is recovered cleanly!
      const orphanSid = 'g_00000000000000f1';
      const orphanRid = 'run_00000000000000f1';
      publish(data, { sessionId: orphanSid, runId: orphanRid }, 'running', {
        ownerPid: b.child.pid,
        conversationId: '',
        rootRequestId: '',
        requestId: '',
        outputPath: join(data, 'outputs', orphanRid + '.md'),
        startedAt: Date.now() - 2000,
      });
      const wOrphan = await b.call('gemini_wait', { targets: [{ sessionId: orphanSid, runId: orphanRid }], waitMs: 2000 });
      assert.equal(wOrphan.items[0].status, 'stale');
    }

    // R3-P2-04: gemini_wait(waitMs: 0) on dead-owner abort with delayed stopTurn (600ms) returns fast (<250ms) and reconciles stop asynchronously!
    cloud.stopDelayMs = 600;
    const fastSid = 'g_00000000000000f2';
    const fastRid = 'run_00000000000000f2';
    publish(data, { sessionId: fastSid, runId: fastRid }, 'running', {
      ownerPid: 99999999,
      conversationId: 'c_wait0',
      rootRequestId: 'r_wait0',
      requestId: 'r_wait0',
      resumeToken: 'rt_wait0_delayed',
      outputPath: join(data, 'outputs', fastRid + '.md'),
      startedAt: Date.now() - 2000,
    });
    r4Store.requestAbort(fastSid, fastRid);
    const tW0 = performance.now();
    const w0 = await a.call('gemini_wait', { targets: [{ sessionId: fastSid, runId: fastRid }], waitMs: 0 });
    const elapsedW0 = performance.now() - tW0;
    assert.equal(w0.items[0].status, 'cancelled');
    assert.ok(elapsedW0 < 300, `gemini_wait(waitMs:0) blocked ${elapsedW0}ms on delayed dead-owner stop`);
    await until(() => readRunReadOnly(data, fastSid, fastRid)?.cloudStopped === true, 'async stop reconciled on disk', 3000);
    assert.equal(readRunReadOnly(data, fastSid, fastRid)?.pendingCloudStop, false);
    assert.equal(cloud.stopTokens.filter(t => t === 'rt_wait0_delayed').length, 1);
    cloud.stopDelayMs = 0;

    // R3-P1-11: SIGTERM shutdown preserves token-only run with pending abort (ownerPid:null, abort retained) so next gemini_wait cancels & stops cloud!
    const cTokShut = connectMcp({ env, nodeArgs });
    await cTokShut.rpc('initialize', { protocolVersion: '2025-11-25' });
    const rTokShut = await cTokShut.call('gemini_run', { cwd: ws, prompt: '[HANG_TOKEN_ONLY]', waitMs: 0 });
    await until(() => readRunReadOnly(data, rTokShut.sessionId, rTokShut.runId)?.resumeToken === 'rt_token_only_shut', 'token-only saved');
    r4Store.requestAbort(rTokShut.sessionId, rTokShut.runId);
    cTokShut.child.kill('SIGTERM');
    await cTokShut.closed;
    await delay(100);
    const afterTokShut = readRunReadOnly(data, rTokShut.sessionId, rTokShut.runId);
    assert.equal(afterTokShut.status, 'running');
    assert.equal(afterTokShut.ownerPid, null);
    assert.equal(r4Store.hasAbortRequest(rTokShut.sessionId, rTokShut.runId), true);
    const wTokShut = await a.call('gemini_wait', { targets: [{ sessionId: rTokShut.sessionId, runId: rTokShut.runId }], waitMs: 5000 });
    assert.equal(wTokShut.items[0].status, 'cancelled');
    assert.equal(cloud.stopTokens.filter(t => t === 'rt_token_only_shut').length, 1);

    // R3-P1-12: worker sleeping in commit retry must NOT overwrite shutdown state after shutdown() releases its lock.
    if (process.getuid?.() !== 0) {
      const cShutGuard = connectMcp({ env, nodeArgs });
      await cShutGuard.rpc('initialize', { protocolVersion: '2025-11-25' });
      const outDir = join(data, 'outputs');
      chmodSync(outDir, 0o500);
      let rGuard;
      try {
        rGuard = await cShutGuard.call('gemini_run', { cwd: ws, prompt: 'shutdown-commit-guard', waitMs: 0 });
        await until(() => readRunReadOnly(data, rGuard.sessionId, rGuard.runId)?.conversationId === 'c_ok_r4', 'guard routed');
        await delay(80);
        // Send SIGTERM while worker is mid-retry; restore outputs/ immediately so a leaky worker would try to commit.
        cShutGuard.child.kill('SIGTERM');
        await cShutGuard.closed;
      } finally {
        chmodSync(outDir, 0o700);
      }
      await delay(250);
      const guardDisk = readRunReadOnly(data, rGuard.sessionId, rGuard.runId);
      assert.equal(guardDisk.status, 'running', 'shutdown state must remain running/ownerPid=null without post-release worker commit');
      assert.equal(guardDisk.ownerPid, null);
    }
  } finally {
    await a.close();
    await b.close();
    await closeServer(mockHttp);
  }
});

test('regression Round 5 (R4-P1-01..05, R4-P2-01..09): remote cancel delivery error, provisional rootRequestId, pendingCloudStop reuse, partial reconcile stop state retention, completed output preservation, EEXIST abort marker, sync onDispatch abort, handoff aborted:true, stale errorCode clear, mode any fast-path', async () => {
  const modelSpec = { modeCategoryNum: 3, modeCategory: 'MODE_CATEGORY_PRO', thinkingNum: 2, thinkingLevel: 'THINKING_LEVEL_EXTENDED', modeId: '' };

  // --- A. Unit-level Round 5 checks (R4-P2-01, R4-P2-02, R4-P2-03, R4-P2-09) ---
  // R4-P2-01: EEXIST in requestAbort must NEVER replace/overwrite an existing abort marker file.
  {
    const dir = mkdtempSync(join(tmp, 'r5-eexist-'));
    const prevD = process.env.GEMINI_MCP_DATA_DIR;
    process.env.GEMINI_MCP_DATA_DIR = dir;
    const s5 = await import('./store.mjs?r5eexist=1');
    if (prevD === undefined) delete process.env.GEMINI_MCP_DATA_DIR;
    else process.env.GEMINI_MCP_DATA_DIR = prevD;
    s5.initializeStore();
    const sid = 'g_ee00000000000001';
    const rid = 'run_ee00000000000001';
    const p = s5.abortFile(sid, rid);
    writeFileSync(p, '{"sentinel":"keep-original"}\n', { mode: 0o600 });
    const inoBefore = statSync(p).ino;
    s5.requestAbort(sid, rid);
    assert.equal(statSync(p).ino, inoBefore, 'requestAbort must not replace existing marker inode');
    assert.equal(readFileSync(p, 'utf8'), '{"sentinel":"keep-original"}\n');
  }

  // R4-P2-02 (sync abort inside onDispatch prevents fetch), R4-P2-03 (cancel at polling handoff returns aborted:true).
  {
    let fetchHits = 0;
    let pollHits = 0;
    const srv = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', c => chunks.push(c));
      req.on('end', () => {
        if (req.url.includes('/executeSubscription')) {
          fetchHits++;
          res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' });
          res.write('[' + JSON.stringify({ data: { generate: { conversationId: 'c_handoff', requestId: 'r_handoff', resumeToken: 'rt_handoff', phase: 'ROUTED' } } }) + ',');
          return;
        }
        if (req.url.includes('batchexecute')) {
          pollHits++;
          res.writeHead(200, { 'content-type': 'text/plain' });
          res.end(makeBatchexecute('hNvQHb', [[]]));
          return;
        }
        res.writeHead(404).end();
      });
    });
    const addr = await listen(srv);
    const origin = `http://127.0.0.1:${addr.port}`;
    try {
      // R4-P2-02: synchronous abort during onDispatch calls onDispatchReset and never calls fetch()!
      fetchHits = 0;
      let cancelled = false;
      let resetCalled = false;
      await assert.rejects(() => submitTurn(
        { cookie: 'c=1', graphqlXsrf: 'xsrf-r5' },
        {
          prompt: 'hi', modelSpec, origin,
          checkCancelled: () => cancelled,
          onDispatch: () => { cancelled = true; },
          onDispatchReset: () => { resetCalled = true; },
        },
      ));
      assert.equal(resetCalled, true);
      assert.equal(fetchHits, 0, 'abort during onDispatch must prevent fetch()');

      // R4-P2-03: cancellation flipping right at polling handoff returns aborted:true and 0 hNvQHb calls!
      pollHits = 0;
      let flipOnRouted = false;
      const rHandoff = await executeTurn(
        { cookie: 'c=1', graphqlXsrf: 'xsrf-r5' },
        { prompt: 'hi', modelSpec, origin, checkCancelled: () => flipOnRouted },
        { onRouted: () => { flipOnRouted = true; } },
      );
      assert.equal(rHandoff.aborted, true, 'handoff cancel must return aborted:true');
      assert.equal(pollHits, 0);
    } finally {
      await closeServer(srv);
    }
  }

  // --- B. Server integration Round 5 checks (R4-P1-01..05, R4-P2-05, R4-P2-07) ---
  const data = mkdtempSync(join(tmp, 'srv-r5-'));
  const cfgPath = join(tmp, 'srv-r5-config.json');
  writeFileSync(cfgPath, JSON.stringify({
    dataDir: data,
    maxConcurrent: 2,
    defaultModel: 'neon',
    defaultReasoningEffort: 'high',
    autoRefresh: true,
    cancelWaitMs: 2000,
    timeoutMs: 30_000,
    maxWaitMs: 30_000,
  }));
  const baseAuth = {
    email: 'r5@example.com',
    gaiaId: '5',
    authuser: '0',
    cookie: '__Secure-1PSID=r5; SAPISID=sap5',
    bl: 'boq_test',
    apiKey: 'k',
    graphqlXsrf: 'xsrf-r5',
    uploadUrl: 'https://push.clients6.google.com/upload/',
    models: [{ id: 'cccc3333dddd4444', displayName: 'Neon', modeCategory: 'MODE_CATEGORY_PRO', modeCategoryNum: 3 }],
    updatedAt: Date.now(),
    authStatus: 'ok',
  };
  writeAuth(data, baseAuth);

  const cloud = {
    stopTokens: [],
    stopDelayMs: 0,
    stopMode: 'ok',
    hnvqhbCalls: [],
    xsrfHold: null,
  };

  const mockHttp = https.createServer({ key: certs.key, cert: certs.cert }, (req, res) => {
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8');
      if (req.url.includes('/graphql/xsrfToken')) {
        const reply = () => {
          if (!res.writableEnded && !res.destroyed) {
            res.writeHead(200, { 'content-type': 'text/plain' });
            res.end('fresh-xsrf-r5');
          }
        };
        if (cloud.xsrfHold) {
          cloud.xsrfHold.started();
          cloud.xsrfHold.release.then(reply);
        } else reply();
        return;
      }
      if (req.url.includes('/executeQuery')) {
        const parsed = JSON.parse(body || '{}');
        const tok = parsed?.variables?.input?.resumeToken || '';
        cloud.stopTokens.push(tok);
        const replyStop = () => {
          if (res.writableEnded || res.destroyed) return;
          if (cloud.stopMode === 'fail') {
            res.writeHead(500).end('stop-500');
          } else {
            res.writeHead(200, { 'content-type': 'application/json' });
            res.end(JSON.stringify([{ data: { stopGeneration: { stopped: true, cancelledLocalStreams: 0 } }, path: [] }]));
          }
        };
        if (cloud.stopDelayMs > 0) setTimeout(replyStop, cloud.stopDelayMs);
        else replyStop();
        return;
      }
      if (req.url.includes('/executeSubscription')) {
        const parsed = JSON.parse(body || '{}');
        const prompt = String(parsed?.variables?.input?.request?.query?.text || '');
        if (prompt.includes('[PROVISIONAL_REQID]')) {
          // Frame 1: incomplete tuple (requestId='r_old', resumeToken='rt_test', NO conversationId)
          // Frame 2: complete tuple (conversationId='c_test01', requestId='r_actual')
          res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' });
          res.write('[' + JSON.stringify({ data: { generate: { requestId: 'r_old', resumeToken: 'rt_test', phase: 'STARTING' } } }) + ',');
          setTimeout(() => {
            if (!res.writableEnded && !res.destroyed) {
              res.write(JSON.stringify({ data: { generate: { conversationId: 'c_test01', requestId: 'r_actual', phase: 'ROUTED' } } }) + ',');
            }
          }, 30);
          return;
        }
        if (prompt.includes('[HANG_ROUTED:')) {
          const tag = /\[HANG_ROUTED:([^\]]+)\]/.exec(prompt)[1];
          res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' });
          res.write('[' + JSON.stringify({ data: { generate: { conversationId: `c_${tag}`, requestId: `r_${tag}`, resumeToken: `rt_${tag}`, phase: 'ROUTED' } } }) + ',');
          return;
        }
        if (prompt.includes('[COMPLETE_PRESERVE]')) {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify([{
            data: {
              generate: {
                conversationId: 'c_preserve', requestId: 'r_preserve', resumeToken: 'rt_preserve', phase: 'COMPLETED',
                turn: {
                  currentTurnIdentifiers: { conversationId: 'c_preserve', requestId: 'r_preserve', responseId: 'rc_preserve' },
                  response: { selectedResponseId: 'rc_preserve', modelResponses: [{ responseId: 'rc_preserve', markdownResponse: 'PRESERVED_COMPLETED_ANSWER_R5' }] },
                },
              },
            },
          }]));
          return;
        }
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify([{
          data: {
            generate: {
              conversationId: 'c_ok_r5', requestId: 'r_ok_r5', resumeToken: 'rt_ok_r5', phase: 'COMPLETED',
              turn: {
                currentTurnIdentifiers: { conversationId: 'c_ok_r5', requestId: 'r_ok_r5', responseId: 'rc_ok_r5' },
                response: { selectedResponseId: 'rc_ok_r5', modelResponses: [{ responseId: 'rc_ok_r5', markdownResponse: 'ok-r5' }] },
              },
            },
          },
        }]));
        return;
      }
      if (req.url.includes('batchexecute')) {
        const form = new URLSearchParams(body);
        const fReq = JSON.parse(form.get('f.req'));
        const inner = JSON.parse(fReq[0][0][1]);
        cloud.hnvqhbCalls.push(inner[0]);
        if (inner[0] === 'c_test01') {
          res.writeHead(200, { 'content-type': 'text/plain' });
          res.end(makeBatchexecute('hNvQHb', [[
            makeHnvqhbTurn({ conversationId: 'c_test01', requestId: 'r_old', responseId: 'rc_old', text: 'WRONG_OLD_TURN' }),
            makeHnvqhbTurn({ conversationId: 'c_test01', requestId: 'r_actual', responseId: 'rc_actual', text: 'ACTUAL_TURN_ANSWER' }),
          ]]));
          return;
        }
        if (inner[0] === 'c_stale_err') {
          res.writeHead(200, { 'content-type': 'text/plain' });
          res.end(makeBatchexecute('hNvQHb', [[
            makeHnvqhbTurn({ conversationId: 'c_stale_err', requestId: 'r_stale_err', responseId: 'rc_stale_err', text: 'TAKEOVER_OK_NO_ERR' }),
          ]]));
          return;
        }
        res.writeHead(200, { 'content-type': 'text/plain' });
        res.end(makeBatchexecute('hNvQHb', [[]]));
        return;
      }
      res.writeHead(404).end();
    });
  });
  const httpAddr = await listen(mockHttp);
  const preload = join(tmp, 'mock-r5-preload.cjs');
  writeFileSync(preload, `
    const origFetch = globalThis.fetch;
    globalThis.fetch = (input, init) => {
      const raw = typeof input === 'string' ? input : input.url;
      if (raw.startsWith('https://gemini.google.com/') || raw.startsWith('https://push.clients6.google.com/')) {
        const u = new URL(raw);
        return origFetch(process.env.MOCK_HTTP_ORIGIN + u.pathname + u.search, init);
      }
      return origFetch(input, init);
    };
  `);
  const env = {
    ...process.env,
    HTTP_PROXY: '', http_proxy: '', HTTPS_PROXY: '', https_proxy: '',
    GEMINI_MCP_DATA_DIR: data,
    GEMINI_MCP_CONFIG: cfgPath,
    MOCK_HTTP_ORIGIN: `https://127.0.0.1:${httpAddr.port}`,
    NODE_EXTRA_CA_CERTS: certs.caCert,
  };
  const nodeArgs = ['--require', preload];
  const a = connectMcp({ env, nodeArgs });
  const b = connectMcp({ env, nodeArgs });

  const prevDataDir = process.env.GEMINI_MCP_DATA_DIR;
  const prevCfg = process.env.GEMINI_MCP_CONFIG;
  process.env.GEMINI_MCP_DATA_DIR = data;
  process.env.GEMINI_MCP_CONFIG = cfgPath;
  const r5Store = await import('./store.mjs?r5=1');
  if (prevDataDir === undefined) delete process.env.GEMINI_MCP_DATA_DIR;
  else process.env.GEMINI_MCP_DATA_DIR = prevDataDir;
  if (prevCfg === undefined) delete process.env.GEMINI_MCP_CONFIG;
  else process.env.GEMINI_MCP_CONFIG = prevCfg;

  try {
    await a.rpc('initialize', { protocolVersion: '2025-11-25' });
    await b.rpc('initialize', { protocolVersion: '2025-11-25' });

    // 1) R4-P1-01: unwritable sessions/ during cross-process gemini_cancel returns explicit ok:false / cancel_failed error!
    if (process.getuid?.() !== 0) {
      writeAuth(data, { ...baseAuth, graphqlXsrf: '' });
      let xsrfStarted, xsrfRelease;
      const pStart = new Promise(r => { xsrfStarted = r; });
      const pRel = new Promise(r => { xsrfRelease = r; });
      cloud.xsrfHold = { started: xsrfStarted, release: pRel };
      const rUnw = await b.call('gemini_run', { cwd: ws, prompt: 'remote-cancel-unwritable', waitMs: 0 });
      await pStart;
      const sessionsDir = join(data, 'sessions');
      chmodSync(sessionsDir, 0o500);
      let cFail;
      try {
        cFail = await a.call('gemini_cancel', { sessionIds: [rUnw.sessionId] });
      } finally {
        chmodSync(sessionsDir, 0o700);
      }
      assert.equal(cFail.ok, false, 'unwritable sessions/ remote cancel must return ok:false');
      assert.equal(cFail.items[0].status, 'cancel_failed');
      assert.match(cFail.items[0].error || '', /Failed to persist cancellation marker/);
      // Clean up the hung run now that sessions/ is writable again.
      const cCleanup = await a.call('gemini_cancel', { sessionIds: [rUnw.sessionId] });
      xsrfRelease();
      cloud.xsrfHold = null;
      assert.equal(cCleanup.items[0].status, 'cancelled');
      writeAuth(data, baseAuth);
    }

    // 2) R4-P1-02: provisional { requestId:'r_old', resumeToken:'rt_test' } BEFORE { conversationId:'c_test01', requestId:'r_actual' } must record rootRequestId='r_actual' and resolve ACTUAL_TURN_ANSWER!
    const rProv = await b.call('gemini_run', { cwd: ws, prompt: '[PROVISIONAL_REQID]', waitMs: 5000 });
    assert.equal(rProv.status, 'completed');
    assert.equal(rProv.output, 'ACTUAL_TURN_ANSWER');
    const provDisk = readRunReadOnly(data, rProv.sessionId, rProv.runId);
    assert.equal(provDisk.rootRequestId, 'r_actual', 'provisional incomplete frame must not poison rootRequestId');

    // 3) R4-P1-03: cancelled run with unresolved pendingCloudStop cannot be silently stranded by session reuse!
    cloud.stopMode = 'fail';
    const rReuse = await b.call('gemini_run', { cwd: ws, prompt: '[HANG_ROUTED:reuse_pend]', waitMs: 0 });
    await until(() => readRunReadOnly(data, rReuse.sessionId, rReuse.runId)?.resumeToken === 'rt_reuse_pend', 'reuse_pend routed');
    const cReuse = await a.call('gemini_cancel', { sessionIds: [rReuse.sessionId] });
    assert.equal(cReuse.items[0].status, 'cancelled');
    assert.equal(cReuse.items[0].cloudStopped, false);
    // While cloud stop still fails, reusing session must refuse with pending-cloud-stop (NOT overwrite & strand!).
    const refuseReuse = await a.call('gemini_run', { cwd: ws, sessionId: rReuse.sessionId, prompt: 'should-refuse', waitMs: 0 });
    assert.equal(refuseReuse.ok, false);
    assert.equal(refuseReuse.code, 'pending-cloud-stop');
    assert.equal(readRunReadOnly(data, rReuse.sessionId, rReuse.runId)?.pendingCloudStop, true);
    // Once cloud stop works again, reusing session reconciles cloud stop cleanly and launches follow-up!
    cloud.stopMode = 'ok';
    const okReuse = await a.call('gemini_run', { cwd: ws, sessionId: rReuse.sessionId, prompt: 'reuse-after-reconcile', waitMs: 5000 });
    assert.equal(okReuse.ok, true);
    assert.equal(okReuse.status, 'completed');
    assert.equal(readRunReadOnly(data, rReuse.sessionId, rReuse.runId)?.cloudStopped, true);
    assert.equal(readRunReadOnly(data, rReuse.sessionId, rReuse.runId)?.pendingCloudStop, false);

    // 4) R4-P1-04: failed metadata write (obstructed outputs/<rid>.json) during stop reconciliation retains .stop.<rid>.json so 2nd cancel finishes with ZERO duplicate stopTurn!
    cloud.stopMode = 'fail';
    const rRetain = await b.call('gemini_run', { cwd: ws, prompt: '[HANG_ROUTED:retain_stop_state]', waitMs: 0 });
    await until(() => readRunReadOnly(data, rRetain.sessionId, rRetain.runId)?.resumeToken === 'rt_retain_stop_state', 'retain_stop_state routed');
    const cRet1 = await a.call('gemini_cancel', { sessionIds: [rRetain.sessionId] });
    assert.equal(cRet1.items[0].cloudStopped, false);
    cloud.stopMode = 'ok';
    // Obstruct outputs/<rid>.json with a directory so store.remember() fails during reconciliation!
    const histPath = join(data, 'outputs', rRetain.runId + '.json');
    rmSync(histPath, { force: true });
    mkdirSync(histPath);
    const stopsBeforeRetain = cloud.stopTokens.filter(t => t === 'rt_retain_stop_state').length;
    const cRet2 = await a.call('gemini_cancel', { sessionIds: [rRetain.sessionId] });
    assert.equal(cRet2.items[0].cloudStopped, true);
    assert.equal(cloud.stopTokens.filter(t => t === 'rt_retain_stop_state').length, stopsBeforeRetain + 1);
    // Stop state file MUST remain on disk because metadata write failed!
    assert.equal(r5Store.readStopState(rRetain.sessionId, rRetain.runId)?.stopConfirmed, true);
    assert.equal(readRunReadOnly(data, rRetain.sessionId, rRetain.runId)?.pendingCloudStop, true);
    // Remove obstruction and run gemini_cancel again -> reconciles disk with ZERO additional stopTurn calls!
    rmSync(histPath, { recursive: true, force: true });
    const cRet3 = await b.call('gemini_cancel', { sessionIds: [rRetain.sessionId] });
    assert.equal(cRet3.items[0].cloudStopped, true);
    assert.equal(cloud.stopTokens.filter(t => t === 'rt_retain_stop_state').length, stopsBeforeRetain + 1, 'must NOT send duplicate stopTurn');
    assert.equal(readRunReadOnly(data, rRetain.sessionId, rRetain.runId)?.cloudStopped, true);
    assert.equal(readRunReadOnly(data, rRetain.sessionId, rRetain.runId)?.pendingCloudStop, false);
    assert.equal(r5Store.readStopState(rRetain.sessionId, rRetain.runId), null);

    // 5) R4-P1-05: completed output already written to outputs/<rid>.md while outputs/<rid>.json obstructed across 5 retries -> recovery finishes completed with full Markdown and ZERO polling!
    const rPres = await b.call('gemini_run', { cwd: ws, prompt: '[COMPLETE_PRESERVE]', waitMs: 0 });
    // Wait until session created? rPres already returned with runId! Immediately obstruct outputs/<runId>.json BEFORE fast response commits?
    // Even more deterministic: publish a session state with commitFailed+pendingTerminal AND pre-written outputs/<rid>.md to test recovery directly, PLUS test live obstruction!
    await a.call('gemini_wait', { targets: [{ sessionId: rPres.sessionId, runId: rPres.runId }], waitMs: 5000 });
    // Live obstruction test using a delayed-or-direct completed run where outputs/<rid>.json is obstructed:
    // Actually test both: (a) live worker commit exhaustion where .md is written and .json is obstructed, via pre-created directory?
    // We don't know runId until gemini_run returns, so publish an exact post-exhaustion state matching launchWorker's fallback save AND verify ZERO hNvQHb polls!
    const presSid = 'g_00000000000000e5';
    const presRid = 'run_00000000000000e5';
    const presOutPath = join(data, 'outputs', presRid + '.md');
    writeFileSync(presOutPath, 'PRESERVED_COMPLETED_ANSWER_R5', { mode: 0o600 });
    publish(data, { sessionId: presSid, runId: presRid }, 'running', {
      ownerPid: null,
      conversationId: 'c_preserve_nodup',
      rootRequestId: 'r_preserve_nodup',
      requestId: 'r_preserve_nodup',
      outputPath: presOutPath,
      commitFailed: true,
      pendingTerminal: { status: 'completed', error: '', outputWritten: true, totalChars: 'PRESERVED_COMPLETED_ANSWER_R5'.length },
      errorCode: '1167',
      startedAt: Date.now() - 2000,
    });
    const pollsBeforePres = cloud.hnvqhbCalls.filter(cId => cId === 'c_preserve_nodup').length;
    const wPres = await a.call('gemini_wait', { targets: [{ sessionId: presSid, runId: presRid }], waitMs: 5000 });
    assert.equal(wPres.items[0].status, 'completed');
    assert.equal(wPres.items[0].output, 'PRESERVED_COMPLETED_ANSWER_R5');
    assert.equal(wPres.items[0].errorCode, undefined);
    assert.equal(cloud.hnvqhbCalls.filter(cId => cId === 'c_preserve_nodup').length, pollsBeforePres, 'must NOT re-poll hNvQHb when completed output is already published');
    const presDisk = readRunReadOnly(data, presSid, presRid);
    assert.equal(presDisk.commitFailed, undefined);
    assert.equal(presDisk.pendingTerminal, undefined);

    // 6) R4-P2-05: takeover clears stale errorCode:'1167' and commitFailed before polling & completing!
    const errSid = 'g_00000000000000e6';
    const errRid = 'run_00000000000000e6';
    publish(data, { sessionId: errSid, runId: errRid }, 'running', {
      ownerPid: 99999999,
      conversationId: 'c_stale_err',
      rootRequestId: 'r_stale_err',
      requestId: 'r_stale_err',
      outputPath: join(data, 'outputs', errRid + '.md'),
      errorCode: '1167',
      commitFailed: true,
      startedAt: Date.now() - 2000,
    });
    const wErr = await a.call('gemini_wait', { targets: [{ sessionId: errSid, runId: errRid }], waitMs: 5000 });
    assert.equal(wErr.items[0].status, 'completed');
    assert.equal(wErr.items[0].output, 'TAKEOVER_OK_NO_ERR');
    assert.equal(wErr.items[0].errorCode, undefined, 'takeover must clear stale errorCode 1167');
    assert.equal(readRunReadOnly(data, errSid, errRid)?.commitFailed, undefined);

    // 7) R4-P2-07: mode:'any' returns an already-completed target immediately (<200ms) without blocking on a 500ms dead-owner stop for another target!
    cloud.stopDelayMs = 500;
    const doneSid = 'g_00000000000000e7';
    const doneRid = 'run_00000000000000e7';
    const doneOut = join(data, 'outputs', doneRid + '.md');
    writeFileSync(doneOut, 'already-done');
    publish(data, { sessionId: doneSid, runId: doneRid }, 'completed', {
      ownerPid: null,
      outputPath: doneOut,
      finishedAt: Date.now() - 500,
      totalChars: 12,
      startedAt: Date.now() - 2000,
    });
    const slowDeadSid = 'g_00000000000000e8';
    const slowDeadRid = 'run_00000000000000e8';
    publish(data, { sessionId: slowDeadSid, runId: slowDeadRid }, 'running', {
      ownerPid: 99999999,
      conversationId: 'c_slow_dead',
      rootRequestId: 'r_slow_dead',
      requestId: 'r_slow_dead',
      resumeToken: 'rt_slow_dead_any',
      outputPath: join(data, 'outputs', slowDeadRid + '.md'),
      startedAt: Date.now() - 2000,
    });
    r5Store.requestAbort(slowDeadSid, slowDeadRid);
    const tAny = performance.now();
    const wAny = await a.call('gemini_wait', {
      targets: [
        { sessionId: doneSid, runId: doneRid },
        { sessionId: slowDeadSid, runId: slowDeadRid },
      ],
      mode: 'any',
      waitMs: 5000,
    });
    const elapsedAny = performance.now() - tAny;
    assert.ok(elapsedAny < 250, `mode:any blocked ${elapsedAny}ms on dead-owner stop despite already-completed target`);
    assert.equal(wAny.items.find(it => it.sessionId === doneSid)?.status, 'completed');
    await until(() => readRunReadOnly(data, slowDeadSid, slowDeadRid)?.cloudStopped === true, 'slow dead-owner stop completed in background', 3000);
    cloud.stopDelayMs = 0;
  } finally {
    await a.close();
    await b.close();
    await closeServer(mockHttp);
  }
});

test('regression Round 6 (R5-P1-01..07, R5-P2-01..02): dangling symlink cancel_failed, resumed+3-frame provisional rootRequestId, late stop fresh-lock safety, cross-process stop fallback, preserve published Markdown on cancel & SIGTERM, cloud STOPPED reuse, stale errorCode clear, empty-token pendingCloudStop gate', async () => {
  const modelSpec = { modeCategoryNum: 3, modeCategory: 'MODE_CATEGORY_PRO', thinkingNum: 2, thinkingLevel: 'THINKING_LEVEL_EXTENDED', modeId: '' };

  // --- A. R5-P1-02 unit-level tests: resumed 2-frame AND fresh 3-frame provisional requestId must NOT poison rootRequestId ---
  {
    let mode = '';
    const srv = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', c => chunks.push(c));
      req.on('end', () => {
        if (req.url.includes('/executeSubscription')) {
          res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' });
          if (mode === 'resumed-2frame') {
            res.write('[' + JSON.stringify({ data: { generate: { requestId: 'r_old', resumeToken: 'rt_res2', phase: 'STARTING' } } }) + ',');
            setTimeout(() => {
              if (!res.writableEnded && !res.destroyed) {
                res.write(JSON.stringify({ data: { generate: { conversationId: 'c_test01', requestId: 'r_actual', phase: 'ROUTED' } } }) + ',');
              }
            }, 25);
            return;
          }
          if (mode === 'fresh-3frame') {
            res.write('[' + JSON.stringify({ data: { generate: { requestId: 'r_old', resumeToken: 'rt_fr3', phase: 'STARTING' } } }) + ',');
            setTimeout(() => {
              if (!res.writableEnded && !res.destroyed) {
                res.write(JSON.stringify({ data: { generate: { conversationId: 'c_test01', phase: 'STARTING' } } }) + ',');
              }
            }, 20);
            setTimeout(() => {
              if (!res.writableEnded && !res.destroyed) {
                res.write(JSON.stringify({ data: { generate: { conversationId: 'c_test01', requestId: 'r_actual', phase: 'ROUTED' } } }) + ',');
              }
            }, 45);
            return;
          }
        }
        if (req.url.includes('batchexecute')) {
          res.writeHead(200, { 'content-type': 'text/plain' });
          res.end(makeBatchexecute('hNvQHb', [[
            makeHnvqhbTurn({ conversationId: 'c_test01', requestId: 'r_old', responseId: 'rc_old', text: 'WRONG_OLD_TURN' }),
            makeHnvqhbTurn({ conversationId: 'c_test01', requestId: 'r_actual', responseId: 'rc_actual', text: 'ACTUAL_TURN_ANSWER' }),
          ]]));
          return;
        }
        res.writeHead(404).end();
      });
    });
    const addr = await listen(srv);
    const origin = `http://127.0.0.1:${addr.port}`;
    try {
      // (b) Resumed c_test01 2-frame: inherited conversationId must NOT freeze r_old!
      mode = 'resumed-2frame';
      const rRes2 = await executeTurn(
        { cookie: 'c=1', graphqlXsrf: 'xsrf-r6' },
        { prompt: 'follow-up', modelSpec, identifiers: { conversationId: 'c_test01', parentRequestId: 'r_prev', parentResponseId: 'rc_prev' }, origin, pollIntervalMs: 20 },
      );
      assert.equal(rRes2.rootRequestId, 'r_actual');
      assert.equal(rRes2.text, 'ACTUAL_TURN_ANSWER');

      // (c) Fresh 3-frame: { requestId:'r_old', resumeToken }, { conversationId:'c_test01' }, { conversationId:'c_test01', requestId:'r_actual' }.
      mode = 'fresh-3frame';
      const rFr3 = await executeTurn(
        { cookie: 'c=1', graphqlXsrf: 'xsrf-r6' },
        { prompt: 'fresh-3', modelSpec, origin, pollIntervalMs: 20 },
      );
      assert.equal(rFr3.rootRequestId, 'r_actual');
      assert.equal(rFr3.text, 'ACTUAL_TURN_ANSWER');
    } finally {
      await closeServer(srv);
    }
  }

  // --- B. Server integration Round 6 tests ---
  const data = mkdtempSync(join(tmp, 'srv-r6-'));
  const cfgPath = join(tmp, 'srv-r6-config.json');
  writeFileSync(cfgPath, JSON.stringify({
    dataDir: data,
    maxConcurrent: 2,
    defaultModel: 'neon',
    defaultReasoningEffort: 'high',
    autoRefresh: true,
    cancelWaitMs: 600,
    timeoutMs: 30_000,
    maxWaitMs: 30_000,
  }));
  const baseAuth = {
    email: 'r6@example.com',
    gaiaId: '6',
    authuser: '0',
    cookie: '__Secure-1PSID=r6; SAPISID=sap6',
    bl: 'boq_test',
    apiKey: 'k',
    graphqlXsrf: 'xsrf-r6',
    uploadUrl: 'https://push.clients6.google.com/upload/',
    models: [{ id: 'cccc3333dddd4444', displayName: 'Neon', modeCategory: 'MODE_CATEGORY_PRO', modeCategoryNum: 3 }],
    updatedAt: Date.now(),
    authStatus: 'ok',
  };
  writeAuth(data, baseAuth);

  const longMd725 = 'M'.repeat(725);
  const cloud = {
    stopTokens: [],
    stopDelayMs: 0,
    stopMode: 'ok', // 'ok' | 'fail' | 'false'
    hnvqhbCalls: [],
    xsrfHold: null,
    completeHold: null,
  };

  const mockHttp = https.createServer({ key: certs.key, cert: certs.cert }, (req, res) => {
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8');
      if (req.url.includes('/graphql/xsrfToken')) {
        const reply = () => {
          if (!res.writableEnded && !res.destroyed) {
            res.writeHead(200, { 'content-type': 'text/plain' });
            res.end('fresh-xsrf-r6');
          }
        };
        if (cloud.xsrfHold) {
          cloud.xsrfHold.started();
          cloud.xsrfHold.release.then(reply);
        } else reply();
        return;
      }
      if (req.url.includes('/executeQuery')) {
        const parsed = JSON.parse(body || '{}');
        const tok = parsed?.variables?.input?.resumeToken || '';
        cloud.stopTokens.push(tok);
        const replyStop = () => {
          if (res.writableEnded || res.destroyed) return;
          if (cloud.stopMode === 'fail') {
            res.writeHead(500).end('stop-err');
          } else if (cloud.stopMode === 'false') {
            res.writeHead(200, { 'content-type': 'application/json' });
            res.end(JSON.stringify([{ data: { stopGeneration: { stopped: false } }, path: [] }]));
          } else {
            res.writeHead(200, { 'content-type': 'application/json' });
            res.end(JSON.stringify([{ data: { stopGeneration: { stopped: true, cancelledLocalStreams: 0 } }, path: [] }]));
          }
        };
        if (cloud.stopDelayMs > 0) setTimeout(replyStop, cloud.stopDelayMs);
        else replyStop();
        return;
      }
      if (req.url.includes('/executeSubscription')) {
        const parsed = JSON.parse(body || '{}');
        const prompt = String(parsed?.variables?.input?.request?.query?.text || '');
        if (prompt.includes('[HANG_ROUTED:')) {
          const tag = /\[HANG_ROUTED:([^\]]+)\]/.exec(prompt)[1];
          res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' });
          res.write('[' + JSON.stringify({ data: { generate: { conversationId: `c_${tag}`, requestId: `r_${tag}`, resumeToken: `rt_${tag}`, phase: 'ROUTED' } } }) + ',');
          return;
        }
        if (prompt.includes('[CLOUD_STOPPED]')) {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify([{ data: { generate: { conversationId: 'c_cloud_stopped', requestId: 'r_cloud_stopped', resumeToken: 'rt_cloud_stopped', phase: 'STOPPED' } } }]));
          return;
        }
        if (prompt.includes('[COMPLETE_725_HOLD]')) {
          const send725 = () => {
            if (!res.writableEnded && !res.destroyed) {
              res.writeHead(200, { 'content-type': 'application/json' });
              res.end(JSON.stringify([{
                data: {
                  generate: {
                    conversationId: 'c_sigterm_725', requestId: 'r_sigterm_725', resumeToken: 'rt_sigterm_725', phase: 'COMPLETED',
                    turn: {
                      currentTurnIdentifiers: { conversationId: 'c_sigterm_725', requestId: 'r_sigterm_725', responseId: 'rc_sigterm_725' },
                      response: { selectedResponseId: 'rc_sigterm_725', modelResponses: [{ responseId: 'rc_sigterm_725', markdownResponse: longMd725 }] },
                    },
                  },
                },
              }]));
            }
          };
          if (cloud.completeHold) {
            cloud.completeHold.started();
            cloud.completeHold.release.then(send725);
          } else send725();
          return;
        }
        if (prompt.includes('[UNROUTED_1167]')) {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify([{ errors: [{ code: 1167, message: 'err-1167-unrouted' }] }]));
          return;
        }
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify([{
          data: {
            generate: {
              conversationId: parsed?.variables?.input?.request?.identifiers?.conversationId || 'c_ok_r6',
              requestId: 'r_ok_r6', resumeToken: 'rt_ok_r6', phase: 'COMPLETED',
              turn: {
                currentTurnIdentifiers: { conversationId: parsed?.variables?.input?.request?.identifiers?.conversationId || 'c_ok_r6', requestId: 'r_ok_r6', responseId: 'rc_ok_r6' },
                response: { selectedResponseId: 'rc_ok_r6', modelResponses: [{ responseId: 'rc_ok_r6', markdownResponse: `ok:${prompt}` }] },
              },
            },
          },
        }]));
        return;
      }
      if (req.url.includes('batchexecute')) {
        const form = new URLSearchParams(body);
        const fReq = JSON.parse(form.get('f.req'));
        const inner = JSON.parse(fReq[0][0][1]);
        cloud.hnvqhbCalls.push(inner[0]);
        res.writeHead(200, { 'content-type': 'text/plain' });
        res.end(makeBatchexecute('hNvQHb', [[]]));
        return;
      }
      res.writeHead(404).end();
    });
  });
  const httpAddr = await listen(mockHttp);
  const preload = join(tmp, 'mock-r6-preload.cjs');
  writeFileSync(preload, `
    const origFetch = globalThis.fetch;
    globalThis.fetch = (input, init) => {
      const raw = typeof input === 'string' ? input : input.url;
      if (raw.startsWith('https://gemini.google.com/') || raw.startsWith('https://push.clients6.google.com/')) {
        const u = new URL(raw);
        return origFetch(process.env.MOCK_HTTP_ORIGIN + u.pathname + u.search, init);
      }
      return origFetch(input, init);
    };
  `);
  const env = {
    ...process.env,
    HTTP_PROXY: '', http_proxy: '', HTTPS_PROXY: '', https_proxy: '',
    GEMINI_MCP_DATA_DIR: data,
    GEMINI_MCP_CONFIG: cfgPath,
    MOCK_HTTP_ORIGIN: `https://127.0.0.1:${httpAddr.port}`,
    NODE_EXTRA_CA_CERTS: certs.caCert,
  };
  const nodeArgs = ['--require', preload];
  const a = connectMcp({ env, nodeArgs });
  const b = connectMcp({ env, nodeArgs });

  const prevDataDir = process.env.GEMINI_MCP_DATA_DIR;
  const prevCfg = process.env.GEMINI_MCP_CONFIG;
  process.env.GEMINI_MCP_DATA_DIR = data;
  process.env.GEMINI_MCP_CONFIG = cfgPath;
  const r6Store = await import('./store.mjs?r6=1');
  if (prevDataDir === undefined) delete process.env.GEMINI_MCP_DATA_DIR;
  else process.env.GEMINI_MCP_DATA_DIR = prevDataDir;
  if (prevCfg === undefined) delete process.env.GEMINI_MCP_CONFIG;
  else process.env.GEMINI_MCP_CONFIG = prevCfg;

  try {
    await a.rpc('initialize', { protocolVersion: '2025-11-25' });
    await b.rpc('initialize', { protocolVersion: '2025-11-25' });

    // 1) R5-P1-01: dangling symlink at abort-marker path + read-only sessions/ -> remote gemini_cancel returns cancel_failed / ok:false!
    if (process.getuid?.() !== 0) {
      writeAuth(data, { ...baseAuth, graphqlXsrf: '' });
      let xsrfStarted, xsrfRelease;
      const pStart = new Promise(r => { xsrfStarted = r; });
      const pRel = new Promise(r => { xsrfRelease = r; });
      cloud.xsrfHold = { started: xsrfStarted, release: pRel };
      const rSym = await b.call('gemini_run', { cwd: ws, prompt: 'dangling-symlink-cancel', waitMs: 0 });
      await pStart;
      const abortPath = r6Store.abortFile(rSym.sessionId, rSym.runId);
      symlinkSync(join(data, 'nonexistent-dangling-target'), abortPath);
      const sessionsDir = join(data, 'sessions');
      chmodSync(sessionsDir, 0o500);
      let cSym;
      try {
        cSym = await a.call('gemini_cancel', { sessionIds: [rSym.sessionId] });
      } finally {
        chmodSync(sessionsDir, 0o700);
        rmSync(abortPath, { force: true });
      }
      assert.equal(cSym.ok, false, 'dangling symlink abort marker must fail remote cancel');
      assert.equal(cSym.code, 'cancel-delivery-failed');
      assert.equal(cSym.items[0].status, 'cancel_failed');
      const cSymClean = await a.call('gemini_cancel', { sessionIds: [rSym.sessionId] });
      xsrfRelease();
      cloud.xsrfHold = null;
      assert.equal(cSymClean.items[0].status, 'cancelled');
      writeAuth(data, baseAuth);
    }

    // 2) R5-P1-03: session reuse hitting pending-cloud-stop timeout while delayed stopTurn finishes AFTER process B completes a new run -> B's new run is NEVER overwritten!
    cloud.stopMode = 'fail';
    const rLate = await b.call('gemini_run', { cwd: ws, prompt: '[HANG_ROUTED:late_stop]', waitMs: 0 });
    await until(() => readRunReadOnly(data, rLate.sessionId, rLate.runId)?.resumeToken === 'rt_late_stop', 'late_stop routed');
    const cLate = await a.call('gemini_cancel', { sessionIds: [rLate.sessionId] });
    assert.equal(cLate.items[0].cloudStopped, false);
    cloud.stopMode = 'ok';
    cloud.stopDelayMs = 850; // longer than cancelWaitMs=600 so process A times out while stopTurn stays in flight!
    const aReuseTimeout = await a.call('gemini_run', { cwd: ws, sessionId: rLate.sessionId, prompt: 'a-timeout-reuse', waitMs: 0 });
    assert.equal(aReuseTimeout.ok, false);
    assert.equal(aReuseTimeout.code, 'pending-cloud-stop');
    // Immediately let process B reuse the session: B waits for A's in-flight stopTurn (~250ms left), reconciles, and completes a brand-new run rNew!
    const bNewRun = await b.call('gemini_run', { cwd: ws, sessionId: rLate.sessionId, prompt: 'b-new-turn-wins', waitMs: 5000 });
    assert.equal(bNewRun.ok, true);
    assert.equal(bNewRun.status, 'completed');
    assert.equal(bNewRun.output, 'ok:b-new-turn-wins');
    await delay(200);
    // Verify sessions/<sid>.json STILL holds bNewRun (never clobbered by A's late reconciliation!) AND archived rLate has cloudStopped:true!
    const liveSess = r6Store.session(rLate.sessionId);
    assert.equal(liveSess.runId, bNewRun.runId, 'late stop reconciliation must NEVER overwrite newer run in sessions/<sid>.json');
    assert.equal(liveSess.status, 'completed');
    const archOld = readRunReadOnly(data, rLate.sessionId, rLate.runId);
    assert.equal(archOld.cloudStopped, true);
    assert.equal(archOld.pendingCloudStop, false);
    cloud.stopDelayMs = 0;

    // 3) R5-P1-04: obstructed .stop.<rid>.json directory across TWO processes -> cross-process fallback marker guarantees strictly 1 stopTurn and clean reconciliation!
    cloud.stopMode = 'fail';
    const rFall = await b.call('gemini_run', { cwd: ws, prompt: '[HANG_ROUTED:fallback_stop]', waitMs: 0 });
    await until(() => readRunReadOnly(data, rFall.sessionId, rFall.runId)?.resumeToken === 'rt_fallback_stop', 'fallback_stop routed');
    await a.call('gemini_cancel', { sessionIds: [rFall.sessionId] });
    cloud.stopMode = 'ok';
    const stopJsonDir = r6Store.stopStateFile(rFall.sessionId, rFall.runId);
    rmSync(stopJsonDir, { force: true });
    mkdirSync(stopJsonDir);
    // Also obstruct outputs/<rid>.json during A's cancel so metadata write fails and ONLY fallback marker in outputs/<rid>.stopped carries cross-process confirmation to B!
    const histDir = join(data, 'outputs', rFall.runId + '.json');
    rmSync(histDir, { force: true });
    mkdirSync(histDir);
    const stopsBeforeFall = cloud.stopTokens.filter(t => t === 'rt_fallback_stop').length;
    const cFallA = await a.call('gemini_cancel', { sessionIds: [rFall.sessionId] });
    assert.equal(cFallA.items[0].cloudStopped, true);
    assert.equal(cloud.stopTokens.filter(t => t === 'rt_fallback_stop').length, stopsBeforeFall + 1);
    assert.equal(r6Store.hasStopConfirmFallback(rFall.runId), true, 'cross-process fallback file must exist when .stop.<rid>.json is obstructed');
    // Unblock history metadata and call gemini_cancel from DIFFERENT process B -> must see fallback marker, reconcile cleanly, and send 0 duplicate stopTurn!
    rmSync(histDir, { recursive: true, force: true });
    const cFallB = await b.call('gemini_cancel', { sessionIds: [rFall.sessionId] });
    assert.equal(cFallB.items[0].cloudStopped, true);
    assert.equal(cloud.stopTokens.filter(t => t === 'rt_fallback_stop').length, stopsBeforeFall + 1, 'process B must NOT send duplicate stopTurn when fallback confirmation exists');
    assert.equal(readRunReadOnly(data, rFall.sessionId, rFall.runId)?.cloudStopped, true);
    assert.equal(readRunReadOnly(data, rFall.sessionId, rFall.runId)?.pendingCloudStop, false);
    assert.equal(r6Store.hasStopConfirmFallback(rFall.runId), false, 'fallback file cleaned up once metadata reconciled');
    rmSync(stopJsonDir, { recursive: true, force: true });

    // 4) R5-P1-05: commit exhaustion after completed 725-byte Markdown publication -> NEITHER gemini_cancel NOR abort-marker+gemini_wait erases Markdown!
    for (const [idx, trigger] of [[1, 'cancel'], [2, 'abort-wait']]) {
      const pSid = `g_000000000000060${idx}`;
      const pRid = `run_000000000000060${idx}`;
      const pOut = join(data, 'outputs', pRid + '.md');
      writeFileSync(pOut, longMd725, { mode: 0o600 });
      publish(data, { sessionId: pSid, runId: pRid }, 'running', {
        ownerPid: null,
        conversationId: `c_keep725_${idx}`,
        rootRequestId: `r_keep725_${idx}`,
        requestId: `r_keep725_${idx}`,
        resumeToken: `rt_keep725_${idx}`,
        outputPath: pOut,
        commitFailed: true,
        pendingTerminal: { status: 'completed', error: '', outputWritten: true, totalChars: longMd725.length },
        startedAt: Date.now() - 2000,
      });
      if (trigger === 'cancel') {
        const cKeep = await a.call('gemini_cancel', { sessionIds: [pSid] });
        assert.equal(cKeep.items[0].status, 'already-terminal');
      } else {
        r6Store.requestAbort(pSid, pRid);
        const wKeep = await a.call('gemini_wait', { targets: [{ sessionId: pSid, runId: pRid }], waitMs: 5000 });
        assert.equal(wKeep.items[0].status, 'completed');
        assert.equal(wKeep.items[0].output, longMd725);
      }
      assert.equal(readFileSync(pOut, 'utf8').length, 725, `${trigger} must NEVER erase published 725-byte Markdown`);
      assert.equal(readRunReadOnly(data, pSid, pRid)?.status, 'completed');
    }

    // 5) R5-P1-06: SIGTERM during commit retry backoff after completed 725-byte Markdown publication -> recovery commits completed preserving full Markdown with 0 polls!
    {
      const cSig = connectMcp({ env, nodeArgs });
      await cSig.rpc('initialize', { protocolVersion: '2025-11-25' });
      let holdStarted, holdRelease;
      const pHoldStart = new Promise(r => { holdStarted = r; });
      const pHoldRel = new Promise(r => { holdRelease = r; });
      cloud.completeHold = { started: holdStarted, release: pHoldRel };
      const rSig = await cSig.call('gemini_run', { cwd: ws, prompt: '[COMPLETE_725_HOLD]', waitMs: 0 });
      await pHoldStart;
      // Obstruct outputs/<runId>.json BEFORE releasing the COMPLETED response so .md IS written and remember() fails on attempt 0!
      const sigHistDir = join(data, 'outputs', rSig.runId + '.json');
      mkdirSync(sigHistDir);
      holdRelease();
      cloud.completeHold = null;
      await until(() => readRunReadOnly(data, rSig.sessionId, rSig.runId)?.pendingTerminal?.outputWritten === true, 'pendingTerminal persisted on first retry failure');
      // Send SIGTERM while worker is sleeping in retry backoff!
      cSig.child.kill('SIGTERM');
      await cSig.closed;
      rmSync(sigHistDir, { recursive: true, force: true });
      const pollsBeforeSig = cloud.hnvqhbCalls.filter(cId => cId === 'c_sigterm_725').length;
      const wSig = await a.call('gemini_wait', { targets: [{ sessionId: rSig.sessionId, runId: rSig.runId }], waitMs: 5000 });
      assert.equal(wSig.items[0].status, 'completed');
      assert.equal(wSig.items[0].output, longMd725);
      assert.equal(cloud.hnvqhbCalls.filter(cId => cId === 'c_sigterm_725').length, pollsBeforeSig, 'SIGTERM post-MD recovery must do 0 hNvQHb polls');
    }

    // 6) R5-P1-07: cloud-confirmed STOPPED turn (no user cancel, stopGeneration returning false) records cloudStopped:true, pendingCloudStop:false and allows immediate session reuse!
    cloud.stopMode = 'false';
    const rCloudStop = await b.call('gemini_run', { cwd: ws, prompt: '[CLOUD_STOPPED]', waitMs: 5000 });
    assert.equal(rCloudStop.status, 'cancelled');
    const diskCloudStop = readRunReadOnly(data, rCloudStop.sessionId, rCloudStop.runId);
    assert.equal(diskCloudStop.cloudStopped, true);
    assert.equal(diskCloudStop.pendingCloudStop, false);
    const rReuseCloudStop = await a.call('gemini_run', { cwd: ws, sessionId: rCloudStop.sessionId, prompt: 'after-cloud-stopped', waitMs: 5000 });
    assert.equal(rReuseCloudStop.ok, true);
    assert.equal(rReuseCloudStop.status, 'completed');
    cloud.stopMode = 'ok';

    // 7) R5-P2-01: unrouted error 1167 -> commit exhaustion -> recovery stale clears stale errorCode!
    if (process.getuid?.() !== 0) {
      const outDir = join(data, 'outputs');
      chmodSync(outDir, 0o500);
      let rStale;
      try {
        rStale = await b.call('gemini_run', { cwd: ws, prompt: '[UNROUTED_1167]', waitMs: 0 });
        await until(() => readRunReadOnly(data, rStale.sessionId, rStale.runId)?.commitFailed === true, 'unrouted 1167 commitFailed', 6000);
      } finally {
        chmodSync(outDir, 0o700);
      }
      const wStale = await a.call('gemini_wait', { targets: [{ sessionId: rStale.sessionId, runId: rStale.runId }], waitMs: 5000 });
      assert.equal(wStale.items[0].status, 'stale');
      assert.equal(wStale.items[0].errorCode, undefined, 'stale recovery must clear prior errorCode 1167');
      assert.equal(readRunReadOnly(data, rStale.sessionId, rStale.runId)?.errorCode, undefined);
    }

    // 8) R5-P2-02: pendingCloudStop:true with empty resumeToken still gates session reuse with pending-cloud-stop!
    const emptyTokSid = 'g_0000000000000609';
    const emptyTokRid = 'run_0000000000000609';
    publish(data, { sessionId: emptyTokSid, runId: emptyTokRid }, 'cancelled', {
      ownerPid: null,
      conversationId: 'c_empty_tok_pend',
      resumeToken: '',
      cloudStopped: false,
      pendingCloudStop: true,
      finishedAt: Date.now() - 500,
      startedAt: Date.now() - 2000,
    });
    const rGateEmpty = await a.call('gemini_run', { cwd: ws, sessionId: emptyTokSid, prompt: 'should-block-empty-tok', waitMs: 0 });
    assert.equal(rGateEmpty.ok, false);
    assert.equal(rGateEmpty.code, 'pending-cloud-stop');
  } finally {
    await a.close();
    await b.close();
    await closeServer(mockHttp);
  }
});

test('R6-P1-01: provisional response ID cannot select the previous turn', async t => {
  const conversationId = 'c_followup';
  let polls = 0;
  t.mock.method(globalThis, 'fetch', async url => {
    if (url.includes('executeSubscription')) return Response.json([
      { data: { generate: { requestId: 'r_old', turn: { responseId: 'rc_old' } } } },
      { data: { generate: { conversationId, requestId: 'r_actual', phase: 'ROUTED' } } },
    ]);
    const turn = ++polls === 1 ? { requestId: 'r_old', responseId: 'rc_old', text: 'OLD' }
      : { requestId: 'r_actual', responseId: 'rc_actual', text: 'NEW' };
    return new Response(makeBatchexecute('hNvQHb', [[makeHnvqhbTurn({ conversationId, ...turn })]]));
  });
  const result = await executeTurn({ cookie: 'test', graphqlXsrf: 'token' },
    { prompt: 'next', identifiers: { conversationId }, pollIntervalMs: 1, timeoutMs: 1000 });
  assert.equal(result.text, 'NEW');
  assert.equal(polls, 2);
});

test('R7-P1-01, R8-P1-01: provisional Markdown and repeated response IDs cannot answer a follow-up', async t => {
  const conversationId = 'c_followup';
  const old = { requestId: 'r_old', turn: { responseId: 'rc_old', modelResponses: [{ markdownResponse: 'OLD' }] } };
  const route = { conversationId, requestId: 'r_new', phase: 'ROUTED' };
  const repeated = { ...route, turn: { responseId: 'rc_old' } };
  let subscription, polls;
  t.mock.method(globalThis, 'fetch', async url => {
    if (url.includes('executeSubscription')) return Response.json(subscription);
    const id = ++polls === 1 ? 'old' : 'new';
    return new Response(makeBatchexecute('hNvQHb', [[makeHnvqhbTurn({
      conversationId, requestId: 'r_' + id, responseId: 'rc_' + id, text: id.toUpperCase(),
    })]]));
  });
  for (const { frames, ...parent } of [
    { frames: [old, route, { phase: 'COMPLETED', turn: { responseId: 'rc_new' } }] },
    { frames: [old, repeated] },
    { frames: [repeated], parentRequestId: 'r_old', parentResponseId: 'rc_old' },
  ]) {
    subscription = frames.map(generate => ({ data: { generate } }));
    polls = 0;
    const result = await executeTurn({ cookie: 'test', graphqlXsrf: 'token' },
      { prompt: 'next', identifiers: { conversationId, ...parent }, pollIntervalMs: 1, timeoutMs: 1000 },
      { onRouted: r => assert.equal(r.responseId, '') });
    assert.equal(result.text, 'NEW');
    assert.equal(polls, 2);
  }

  // First cloud resume: no known parent IDs and no earlier frame identifying rc_old.
  subscription = [{ data: { generate: repeated } }];
  polls = 0;
  const result = await executeTurn({ cookie: 'test', graphqlXsrf: 'token' },
    { prompt: 'next', identifiers: { conversationId }, pollIntervalMs: 1, timeoutMs: 1000 });
  assert.equal(result.text, 'NEW');
  assert.equal(polls, 2);
});

test('R6 worker recovery and cancellation, R7-P1-02..06, R8-P1-02..04', async t => {
  const dir = mkdtempSync(join(tmp, 'r6-worker-'));
  const file = name => join(dir, name);
  const auth = { cookie: 'test', graphqlXsrf: 'token', authStatus: 'ok', updatedAt: 1 };
  writeAuth(dir, auth);
  writeFileSync(file('config.json'), JSON.stringify({ cancelWaitMs: 1500 }));
  // Each fetch announces itself before waiting for its fixture. The parent controls publication order.
  writeFileSync(file('fixture.cjs'), `
    const fs = require('node:fs'), { join, basename, dirname } = require('node:path');
    const file = name => join(process.env.GEMINI_MCP_DATA_DIR, name);
    const write = fs.writeFileSync, rename = fs.renameSync;
    fs.renameSync = (src, dst) => {
      rename(src, dst);
      if (process.env.CRASH && dirname(dst) === file('outputs') && dst.endsWith(process.env.CRASH))
        process.kill(process.pid, 'SIGKILL');
    };
    fs.writeFileSync = (path, ...args) => {
      write(path, ...args);
      if (process.env.WAIT_CONSUMED && basename(path).includes('.abort.')) {
        const until = Date.now() + 3000;
        while (fs.existsSync(path) && Date.now() < until)
          Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5);
        if (!fs.existsSync(path)) write(file('consumed'), '');
      }
    };
    require('node:module').syncBuiltinESMExports();
    global.fetch = async (url, { body, signal }) => {
      const key = url.includes('batchexecute') ? 'poll' : url.includes('executeQuery') ? 'stop'
        : JSON.parse(body).variables.input.request.query.text;
      if (url.includes('executeSubscription')) write(file(key + '.request'), body);
      fs.appendFileSync(file(key + '.calls'), '1');
      while (!fs.existsSync(file(key))) await require('node:timers/promises').setTimeout(5, null, { signal });
      const data = fs.readFileSync(file(key));
      if (key === 'token-first') return new Response(new ReadableStream({
        start(c) {
          c.enqueue(data);
          signal.addEventListener('abort', () => c.close(), { once: true });
        },
      }));
      if (key === 'poll' && data.toString().startsWith('HTTP ')) {
        return new Response(null, { status: Number(data.toString().slice(5)) });
      }
      return new Response(data);
    };
  `);
  const client = extra => connectMcp({ nodeArgs: ['--require', file('fixture.cjs')], env: {
    ...process.env, HTTP_PROXY: '', http_proxy: '', HTTPS_PROXY: '', https_proxy: '',
    GEMINI_MCP_DATA_DIR: dir, GEMINI_MCP_CONFIG: file('config.json'), ...extra,
  } });
  const a = client(), b = client();
  const calls = key => existsSync(file(key + '.calls')) ? statSync(file(key + '.calls')).size : 0;
  const disk = r => readRunReadOnly(dir, r.sessionId, r.runId);
  const history = r => file('outputs/' + r.runId + '.json');
  const marker = r => file('sessions/' + r.sessionId + '.abort.' + r.runId);
  const ids = r => ({ sessionIds: [r.sessionId] });
  const wait = async (r, waitMs = 3000) => (await b.call('gemini_wait', { ...ids(r), waitMs })).items[0];
  const start = async (prompt, owner = a) => {
    const run = await owner.call('gemini_run', { prompt });
    assert.equal(run.ok, true, run.error);
    await until(() => calls(prompt), prompt);
    return run;
  };
  const reply = (key, body) => {
    writeFileSync(file(key + '.tmp'), body);
    renameSync(file(key + '.tmp'), file(key));
  };
  const respond = (key, patch = {}, errors = []) => reply(key, JSON.stringify([
    { data: { generate: { conversationId: 'c_fixture', requestId: 'r_test', resumeToken: 'rt_test',
      phase: 'COMPLETED', turn: { modelResponses: [{ markdownResponse: 'published ' + key }] }, ...patch } } },
    ...errors,
  ]));
  const poll = (...turns) => reply('poll', makeBatchexecute('hNvQHb', [
    turns.map(patch => makeHnvqhbTurn({ conversationId: 'c_fixture', requestId: 'r_test', ...patch })),
  ]));
  const running = { phase: 'ROUTED', turn: null };
  const stopped = { phase: 'STOPPED' };
  writeFileSync(file('stop'), JSON.stringify({ data: { stopGeneration: { stopped: false } } }));

  await t.test('R6-P1-02: route and auth error in one chunk refresh into polling', async () => {
    const r = await start('refresh');
    writeAuth(dir, { ...auth, updatedAt: 2 });
    poll({ text: 'refreshed' });
    respond('refresh', { ...running, resumeToken: '' }, [{ errors: [{ code: 1061 }] }]);
    assert.equal((await wait(r)).output, 'refreshed');
    assert.equal(calls('refresh'), 1);
  });

  await t.test('R7-P1-02: routing data and auth error in the same object refresh into polling', async () => {
    const r = await start('partial');
    writeAuth(dir, { ...auth, updatedAt: 3 });
    poll({ text: 'from poll' });
    reply('partial', JSON.stringify({ data: { generate: { ...running, conversationId: 'c_fixture', requestId: 'r_test' } },
      errors: [{ code: 1061 }] }));
    assert.equal((await wait(r)).output, 'from poll');
    assert.equal(calls('partial'), 1);
  });

  await t.test('R7-P1-03: SIGKILL after Markdown rename preserves the result on cancel', async () => {
    const victim = client({ CRASH: '.md' });
    const r = await start('markdown', victim);
    respond('markdown');
    assert.equal((await victim.closed).signal, 'SIGKILL');
    const pending = file('outputs/' + r.runId + '.pending');
    assert.ok(existsSync(pending));
    assert.equal(existsSync(history(r)), false);
    assert.equal((await b.call('gemini_cancel', ids(r))).items[0].status, 'already-terminal');
    assert.equal((await wait(r)).output, 'published markdown');
    assert.equal(JSON.parse(readFileSync(history(r))).status, 'completed');
    assert.equal(existsSync(pending), false);
  });

  await t.test('R6-P1-03: SIGKILL after history rename preserves the result on cancel', async () => {
    const victim = client({ CRASH: '.json' });
    const r = await start('crash', victim);
    respond('crash');
    assert.equal((await victim.closed).signal, 'SIGKILL');
    assert.equal(disk(r).status, 'running');
    const terminal = JSON.parse(readFileSync(history(r)));
    assert.equal((await b.call('gemini_cancel', ids(r))).items[0].status, 'already-terminal');
    assert.deepEqual(disk(r), terminal);
    assert.equal((await wait(r)).output, 'published crash');
  });

  for (const status of ['needs_input', 'cancelled']) {
    await t.test('R6-P1-04: SIGTERM restores published ' + status, async () => {
      const victim = client(), r = await start(status, victim);
      mkdirSync(history(r));
      respond(status, status === 'cancelled' ? stopped : { turn: {
        modelResponses: [{ markdownResponse: 'published needs_input', 154: [null, 'Confirm', 'Proceed?'] }],
      } });
      await until(() => disk(r).pendingTerminal?.outputWritten, 'publication');
      victim.child.kill('SIGTERM');
      await victim.closed;
      rmSync(history(r), { recursive: true });
      const n = calls('poll'), item = await wait(r);
      assert.equal(item.status, status);
      assert.equal(item.output, 'published ' + status);
      if (status === 'cancelled') assert.equal(disk(r).cloudStopped, true);
      else assert.equal(item.blockingCard.title, 'Confirm');
      assert.equal(calls('poll'), n);
    });
  }

  await t.test('R6-P1-05: STOPPED and published completion win over cancellation', async () => {
    const first = await start('dispatch');
    const cancel = b.call('gemini_cancel', ids(first));
    await until(() => existsSync(marker(first)), 'cancel during dispatch');
    respond('dispatch', stopped);
    assert.equal((await cancel).items[0].cloudStopped, true);
    assert.equal(disk(first).pendingCloudStop, false);
    const r = await start('retry');
    mkdirSync(history(r));
    respond('retry');
    await until(() => disk(r).pendingTerminal?.outputWritten, 'commit backoff');
    const late = b.call('gemini_cancel', ids(r));
    await b.rpc('ping');
    writeFileSync(marker(r), '{}');
    rmSync(history(r), { recursive: true });
    assert.equal((await late).items[0].status, 'already-terminal');
    assert.equal((await wait(r)).output, 'published retry');
    assert.equal(calls('stop'), 0);
  });

  await t.test('R6-P1-06: live PID after session commit exhaustion', { skip: process.getuid?.() === 0 }, async () => {
    const r = await start('exhaust');
    const lock = file('sessions/' + r.sessionId + '.run.lock');
    assert.equal(acquireFileLock(lock), null);
    const release = acquireFileLock(file('sessions/' + r.sessionId + '.lock'));
    assert.ok(release);
    release();
    assert.equal((await wait(r, 0)).status, 'running');
    chmodSync(file('sessions'), 0o500);
    try {
      respond('exhaust');
      const releaseAfter = await until(() => existsSync(history(r)) && acquireFileLock(lock), 'worker exit');
      releaseAfter();
    } finally { chmodSync(file('sessions'), 0o700); }
    await a.rpc('ping');
    assert.equal(disk(r).ownerPid, a.child.pid);
    assert.equal((await wait(r)).output, 'published exhaust');
    assert.equal(disk(r).ownerPid, null);
  });

  await t.test('R6-P1-06: an active takeover retains exclusive execution', async () => {
    const r = { sessionId: 'g_0000000000000706', runId: 'run_0000000000000706' };
    const n = calls('poll');
    rmSync(file('poll'), { force: true });
    publish(dir, r, 'running', { ownerPid: a.child.pid, startedAt: Date.now(),
      conversationId: 'c_fixture', rootRequestId: 'r_test' });
    assert.equal((await wait(r, 0)).status, 'running');
    await until(() => calls('poll') > n, 'takeover polling');
    await a.call('gemini_wait', { ...ids(r), waitMs: 0 });
    assert.equal(disk(r).ownerPid, b.child.pid);
    poll({ text: 'taken over' });
    assert.equal((await wait(r)).output, 'taken over');
    assert.equal(calls('poll'), n + 1);
  });

  await t.test('R6-P1-07: tokenless cancellation gates reuse until a terminal poll', async () => {
    const r = await start('tokenless'), n = calls('poll');
    poll({ completeFlag: false, candStatus: 1 });
    respond('tokenless', { ...running, resumeToken: '' });
    await until(() => calls('poll') > n, 'tokenless poll');
    assert.equal((await b.call('gemini_cancel', ids(r))).items[0].cloudStopped, false);
    assert.equal(disk(r).pendingCloudStop, true);
    const next = { sessionId: r.sessionId, prompt: 'reuse', waitMs: 3000 };
    assert.equal((await b.call('gemini_run', next)).code, 'pending-cloud-stop');
    assert.equal(calls('reuse'), 0);
    poll({ text: 'finished' });
    respond('reuse');
    assert.equal((await b.call('gemini_run', next)).status, 'completed');
    assert.equal(disk(r).pendingCloudStop, false);
    assert.equal(calls('stop'), 0);
  });

  await t.test('R7-P1-04: tokenless verification waits for synthesis after subagents finish', async () => {
    const r = { sessionId: 'g_0000000000000804', runId: 'run_0000000000000804' };
    publish(dir, r, 'cancelled', { conversationId: 'c_fixture', rootRequestId: 'r_test', pendingCloudStop: true });
    const parent = { subcards: [{ status: GOAL_STATUS.DONE, isComplete: true }] };
    const child = { requestId: 'r_child', parentRequestId: 'r_test', userPrompts: [] };
    const next = { sessionId: r.sessionId, prompt: 'handoff' };
    poll(parent);
    assert.equal((await b.call('gemini_run', next)).code, 'pending-cloud-stop');
    poll({ ...child, completeFlag: false, candStatus: 1 }, parent);
    assert.equal((await b.call('gemini_run', next)).code, 'pending-cloud-stop');
    assert.equal(calls('handoff'), 0);
    poll(child, parent);
    assert.equal((await b.call('gemini_cancel', ids(r))).items[0].cloudStopped, true);
  });

  await t.test('R7-P1-05: stopGeneration false after natural completion allows reuse', async () => {
    const r = await start('race'), n = calls('poll'), stops = calls('stop');
    const cancel = b.call('gemini_cancel', ids(r));
    await until(() => existsSync(marker(r)), 'cancel before completion');
    poll({ text: 'finished' });
    respond('race');
    assert.equal((await cancel).items[0].cloudStopped, true);
    assert.equal(calls('stop'), stops + 1);
    assert.equal(calls('poll'), n + 1);
    assert.equal(disk(r).pendingCloudStop, false);
    respond('after-race');
    assert.equal((await b.call('gemini_run', { sessionId: r.sessionId, prompt: 'after-race', waitMs: 3000 })).status, 'completed');
  });

  await t.test('R7-P1-04/05: a stable parent can clear the gate after grace across workers', async () => {
    const r = { sessionId: 'g_0000000000000805', runId: 'run_0000000000000805' };
    publish(dir, r, 'failed', { errorCode: 'timeout', conversationId: 'c_fixture', rootRequestId: 'r_test',
      resumeToken: 'rt_test', pendingCloudStop: true });
    poll({ subcards: [{ status: GOAL_STATUS.DONE, isComplete: true }] });
    assert.equal((await a.call('gemini_cancel', ids(r))).items[0].cloudStopped, false);
    const path = file('sessions/' + r.sessionId + '.stop.' + r.runId + '.json');
    const claim = JSON.parse(readFileSync(path));
    claim.handoff.since -= 30_000;
    writeFileSync(path, JSON.stringify(claim));
    respond('after-grace');
    const next = await b.call('gemini_run', { sessionId: r.sessionId, prompt: 'after-grace', waitMs: 3000 });
    assert.equal(next.status, 'completed');
    assert.equal(disk(r).pendingCloudStop, false);
  });

  await t.test('R7-P1-06: timeout attempts a stop, gates reuse and allows cancellation to reconcile', async () => {
    const n = calls('stop');
    poll({ completeFlag: false, candStatus: 1 });
    respond('timeout', running);
    const r = await a.call('gemini_run', { prompt: 'timeout', timeoutMs: 1, waitMs: 3000 });
    assert.equal(r.errorCode, 'timeout');
    assert.equal(calls('stop'), n + 1);
    assert.equal(disk(r).cloudStopped, false);
    assert.equal(disk(r).pendingCloudStop, true);
    const next = { sessionId: r.sessionId, prompt: 'after-timeout' };
    assert.equal((await b.call('gemini_run', next)).code, 'pending-cloud-stop');
    assert.equal(calls(next.prompt), 0);
    poll({ text: 'finally done' });
    assert.equal((await b.call('gemini_cancel', ids(r))).items[0].cloudStopped, true);
    assert.equal(calls('stop'), n + 3);
    assert.equal(disk(r).pendingCloudStop, false);
    assert.equal(disk(r).errorCode, 'timeout');
    respond(next.prompt);
    assert.equal((await b.call('gemini_run', { ...next, waitMs: 3000 })).status, 'completed');
  });

  await t.test('R8-P1-02: token-first cancellation verifies the client turn before reuse', async () => {
    const conversationId = 'c_fixture_token';
    respond('token-first', { phase: 'STARTING', conversationId, requestId: '', turn: null });
    const r = await a.call('gemini_run', { sessionId: conversationId, prompt: 'token-first' });
    const clientTurnId = await until(() => disk(r).clientTurnId, 'token before routing');
    assert.equal(disk(r).requestId, '');
    poll({ conversationId, requestId: 'r_natural', responseId: 'rc_natural', clientTurnId },
      { conversationId, requestId: 'r_other' });
    assert.equal((await b.call('gemini_cancel', ids(r))).items[0].cloudStopped, true);
    assert.equal(disk(r).pendingCloudStop, false);
    assert.equal(disk(r).requestId, 'r_natural');
    respond('after-token', { conversationId });
    const next = await b.call('gemini_run', { sessionId: r.sessionId, prompt: 'after-token', waitMs: 3000 });
    assert.equal(next.status, 'completed');
    assert.equal(disk(next).parentResponseId, 'rc_natural');
  });

  for (const status of [401, 404]) {
    await t.test('R8-P1-03: fatal poll HTTP ' + status + ' protects the session until cancellation reconciles', async () => {
      const prompt = 'failure-' + status, n = calls('stop');
      reply('poll', 'HTTP ' + status);
      respond(prompt, running);
      const r = await a.call('gemini_run', { prompt, waitMs: 3000 });
      assert.equal(r.status, 'failed');
      if (status === 401) assert.equal(r.errorCode, 'auth_expired');
      assert.equal(calls('stop'), n + 1);
      assert.equal(disk(r).cloudStopped, false);
      assert.equal(disk(r).pendingCloudStop, true);
      const next = { sessionId: r.sessionId, prompt: 'after-' + prompt };
      assert.equal((await b.call('gemini_run', next)).code, 'pending-cloud-stop');
      assert.equal(calls(next.prompt), 0);
      poll({ text: 'finished' });
      assert.equal((await b.call('gemini_cancel', ids(r))).items[0].cloudStopped, true);
      assert.equal(disk(r).pendingCloudStop, false);
      assert.equal(disk(r).status, 'failed');
    });
  }

  await t.test('R8-P1-03: an explicit cloud failure needs no stop', async () => {
    const n = calls('stop');
    respond('cloud-failed', { phase: 'FAILED', turn: null });
    const r = await a.call('gemini_run', { prompt: 'cloud-failed', waitMs: 3000 });
    assert.equal(r.status, 'failed');
    assert.equal(calls('stop'), n);
    assert.equal(disk(r).pendingCloudStop, false);
  });

  await t.test('R8-P1-04: verified replacement becomes the next parent after continuation eviction', async () => {
    const r = { sessionId: 'g_0000000000000904', runId: 'run_0000000000000904' };
    publish(dir, r, 'timeout', { conversationId: 'c_fixture', rootRequestId: 'r_test',
      requestId: 'r_t1', responseId: 'rc_t1', pendingCloudStop: true });
    poll({ requestId: 'r_t2', responseId: 'rc_t2', parentRequestId: 'r_test', userPrompts: [] }, {});
    respond('after-eviction');
    const next = await b.call('gemini_run', { sessionId: r.sessionId, prompt: 'after-eviction', waitMs: 3000 });
    assert.equal(next.status, 'completed');
    assert.equal(disk(r).requestId, 'r_t2');
    assert.equal(disk(r).responseId, 'rc_t2');
    const { identifiers } = JSON.parse(readFileSync(file('after-eviction.request'))).variables.input.request;
    assert.deepEqual(identifiers, { conversationId: 'c_fixture', parentRequestId: 'r_t2', parentResponseId: 'rc_t2' });
  });

  await t.test('R6-P2-02: owner consumes marker before requestAbort returns', async () => {
    const remote = client({ WAIT_CONSUMED: '1' });
    const r = await start('consume'), n = calls('poll');
    poll({ completeFlag: false, candStatus: 1 });
    writeFileSync(file('stop'), JSON.stringify({ data: { stopGeneration: { stopped: true } } }));
    respond('consume', running);
    await until(() => calls('poll') > n, 'poll before abort');
    const result = await remote.call('gemini_cancel', ids(r));
    assert.ok(existsSync(file('consumed')));
    assert.equal(result.ok, true);
    assert.equal(result.items[0].status, 'cancelled');
    assert.equal(result.items[0].cloudStopped, true);
  });
});
