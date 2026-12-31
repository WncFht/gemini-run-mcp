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
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { DatabaseSync } from 'node:sqlite';
import { setTimeout as delay } from 'node:timers/promises';
import { after, test } from 'node:test';
import {
  acquireFileLock,
  bootstrapFromAgent,
  canonicalCookie,
  decryptChromiumCookieValue,
  extractBrowserCookiesFromDb,
  filterGoogleCookies,
  parseSyncTarget,
  portableAuthPayload,
  probeAuthusers,
  pushAuthToTargets,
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

after(async () => {
  await Promise.all([...liveClients].map(c => c.close()));
  try { configureProxy(''); } catch { /* ignore */ }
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

test('protocol: frontier-turn subcards, attachment/null continuations, client image-only follow-up, HANDED_OFF non-terminal', async () => {
  // 1) Root turn with literal sc[2]===null placeholder subcard + completed continuation (14543 chars) -> hasOpenSubcards===false (rss-08).
  const nullSubItem = [];
  nullSubItem[12] = [];
  nullSubItem[12][10] = [['placeholder', 'c_null', null]];
  const rootWithNullSc = makeHnvqhbTurn({
    conversationId: 'c_rss08',
    requestId: 'r_root',
    responseId: 'rc_root',
    text: '正在调研...',
    completeFlag: true,
    candStatus: 2,
  });
  rootWithNullSc[3][4] = [nullSubItem];
  const doneCont = makeHnvqhbTurn({
    conversationId: 'c_rss08',
    requestId: 'r_done',
    responseId: 'rc_done',
    parentRequestId: 'r_root',
    userPrompts: [],
    text: 'x'.repeat(14543),
    completeFlag: true,
    candStatus: 2,
  });
  const rss08 = parseHnvqhbResponse(makeBatchexecute('hNvQHb', [[doneCont, rootWithNullSc]]), { rootReqId: 'r_root' }).turn;
  assert.equal(rss08.requestId, 'r_done');
  assert.equal(rss08.text.length, 14543);
  assert.equal(rss08.hasSubcards, true);
  assert.equal(rss08.curHasSubcards, false);
  assert.equal(rss08.hasOpenSubcards, false);

  // 1b) Empty subcard-less intermediate wakeup continuation inherits open ancestor subcards (prevents premature empty_response while sibling subagents run),
  //     whereas once all ancestor subcards are DONE, an empty continuation reports hasOpenSubcards===false.
  const emptyWakeup = makeHnvqhbTurn({
    conversationId: 'c_wake',
    requestId: 'r_wake',
    responseId: 'rc_wake',
    parentRequestId: 'r_root',
    userPrompts: [],
    text: '',
    completeFlag: true,
    candStatus: 2,
  });
  const rootStillRunning = makeHnvqhbTurn({
    conversationId: 'c_wake',
    requestId: 'r_root',
    text: '正在并行调研...',
    completeFlag: true,
    candStatus: 2,
    subcards: [
      { cid: 'c_a', status: GOAL_STATUS.DONE, isComplete: true },
      { cid: 'c_b', status: GOAL_STATUS.RUNNING, isComplete: false },
    ],
  });
  const waking = parseHnvqhbResponse(makeBatchexecute('hNvQHb', [[emptyWakeup, rootStillRunning]]), { rootReqId: 'r_root' }).turn;
  assert.equal(waking.requestId, 'r_wake');
  assert.equal(waking.hasOpenSubcards, true);

  const rootAllDone = makeHnvqhbTurn({
    conversationId: 'c_wake',
    requestId: 'r_root',
    text: '正在并行调研...',
    completeFlag: true,
    candStatus: 2,
    subcards: [
      { cid: 'c_a', status: GOAL_STATUS.DONE, isComplete: true },
      { cid: 'c_b', status: GOAL_STATUS.DONE, isComplete: true },
    ],
  });
  const doneEmpty = parseHnvqhbResponse(makeBatchexecute('hNvQHb', [[emptyWakeup, rootAllDone]]), { rootReqId: 'r_root' }).turn;
  assert.equal(doneEmpty.requestId, 'r_wake');
  assert.equal(doneEmpty.hasOpenSubcards, false);

  // 2) Root turn with BLOCKED subcard + continuation turn (cur.subcards=[]) -> hasBlocked===false.
  const rootBlocked = makeHnvqhbTurn({
    conversationId: 'c_blk_hist',
    requestId: 'r_root',
    text: '等待确认',
    completeFlag: true,
    candStatus: 2,
    subcards: [{ cid: 'c_s_blk', status: GOAL_STATUS.BLOCKED, isComplete: false }],
  });
  const contClean = makeHnvqhbTurn({
    conversationId: 'c_blk_hist',
    requestId: 'r_cont',
    parentRequestId: 'r_root',
    userPrompts: [],
    text: 'continued-ok',
    completeFlag: true,
    candStatus: 2,
  });
  const unblocked = parseHnvqhbResponse(makeBatchexecute('hNvQHb', [[contClean, rootBlocked]]), { rootReqId: 'r_root' }).turn;
  assert.equal(unblocked.requestId, 'r_cont');
  assert.equal(unblocked.hasBlocked, false);

  // 3) System continuation carrying attachments in t[2][0][4] without t[15] (atlas-judge-10), plus t[2]=null and t[2]=[].
  const rootAtlas = makeHnvqhbTurn({ conversationId: 'c_atlas', requestId: 'r_root', text: 'start', timestamp: [100, 0] });
  const attachCont = makeHnvqhbTurn({
    conversationId: 'c_atlas',
    requestId: 'r_attach',
    parentRequestId: 'r_root',
    text: 'atlas-final',
    timestamp: [110, 0],
  });
  attachCont[2] = [[null, null, null, null, [[null, 3, 'context-bundle.txt']]]];
  const nullT2Cont = makeHnvqhbTurn({
    conversationId: 'c_atlas',
    requestId: 'r_null_t2',
    parentRequestId: 'r_attach',
    text: 'after-null',
    timestamp: [120, 0],
  });
  nullT2Cont[2] = null;
  const emptyT2Cont = makeHnvqhbTurn({
    conversationId: 'c_atlas',
    requestId: 'r_empty_t2',
    parentRequestId: 'r_null_t2',
    text: 'after-empty',
    timestamp: [130, 0],
  });
  emptyT2Cont[2] = [];
  // Client image-only follow-up carries UUID t[15] and MUST stop the continuation walk.
  const imgFollowUp = makeHnvqhbTurn({
    conversationId: 'c_atlas',
    requestId: 'r_user_img',
    parentRequestId: 'r_empty_t2',
    clientTurnId: '11111111-2222-3333-4444-555555555555',
    text: 'user-image-reply',
    timestamp: [140, 0],
  });
  imgFollowUp[2] = [[null, null, null, null, [['img-ref']]]];
  const atlas = parseHnvqhbResponse(
    makeBatchexecute('hNvQHb', [[imgFollowUp, emptyT2Cont, nullT2Cont, attachCont, rootAtlas]]),
    { rootReqId: 'r_root' },
  ).turn;
  assert.equal(atlas.requestId, 'r_empty_t2');
  assert.equal(atlas.text, 'after-empty');

  const attachOnly = parseHnvqhbResponse(
    makeBatchexecute('hNvQHb', [[attachCont, rootAtlas]]),
    { rootReqId: 'r_root' },
  ).turn;
  assert.equal(attachOnly.requestId, 'r_attach');
  assert.equal(attachOnly.text, 'atlas-final');

  // 4) HANDED_OFF phase with intro text is NOT terminal in submitTurn; executeTurn delegates to pollTurn.
  let pollCalls = 0;
  const srv = http.createServer((req, res) => {
    req.resume();
    req.on('end', () => {
      if (req.url.includes('/executeSubscription')) {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify([{
          data: {
            generate: {
              phase: 'HANDED_OFF',
              conversationId: 'c_handoff',
              requestId: 'r_handoff',
              resumeToken: 'rt_handoff',
              turn: {
                response: {
                  selectedResponseId: 'rc_handoff',
                  modelResponses: [{ responseId: 'rc_handoff', markdownResponse: '已移交后台子代理处理...' }],
                },
              },
            },
          },
        }]));
        return;
      }
      if (req.url.includes('/batchexecute')) {
        pollCalls++;
        res.writeHead(200, { 'content-type': 'text/plain' });
        if (pollCalls === 1) {
          // No subcards mounted yet right after HANDED_OFF: must wait graceMs instead of returning intro text!
          res.end(makeBatchexecute('hNvQHb', [[
            makeHnvqhbTurn({
              conversationId: 'c_handoff',
              requestId: 'r_handoff',
              responseId: 'rc_handoff',
              text: '已移交后台子代理处理...',
              completeFlag: true,
              candStatus: 2,
            }),
          ]]));
          return;
        }
        res.end(makeBatchexecute('hNvQHb', [[
          makeHnvqhbTurn({
            conversationId: 'c_handoff',
            requestId: 'r_handoff_done',
            responseId: 'rc_handoff_done',
            parentRequestId: 'r_handoff',
            userPrompts: [],
            text: '后台子代理最终报告',
            completeFlag: true,
            candStatus: 2,
          }),
          makeHnvqhbTurn({
            conversationId: 'c_handoff',
            requestId: 'r_handoff',
            responseId: 'rc_handoff',
            text: '已移交后台子代理处理...',
            completeFlag: true,
            candStatus: 2,
          }),
        ]]));
        return;
      }
      res.writeHead(404).end();
    });
  });
  const addr = await listen(srv);
  const origin = `http://127.0.0.1:${addr.port}`;
  const auth = { cookie: '__Secure-1PSID=ok', authuser: '0', bl: 'boq', graphqlXsrf: 'xsrf-1' };
  try {
    const sub = await submitTurn(auth, { prompt: 'deep research', origin, resumeTokenWaitMs: 0 });
    assert.equal(sub.done, false);
    assert.equal(sub.phase, 'HANDED_OFF');
    assert.equal(pollCalls, 0);

    const full = await executeTurn(auth, { prompt: 'deep research', origin, resumeTokenWaitMs: 0, graceMs: 500, pollIntervalMs: 25 });
    assert.equal(full.done, true);
    assert.equal(full.requestId, 'r_handoff_done');
    assert.equal(full.text, '后台子代理最终报告');
    assert.equal(pollCalls, 2);
  } finally {
    await closeServer(srv);
  }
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
      if (k in prev) process.env[k] = prev[k];
      else delete process.env[k];
    }
    configureProxy('');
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

test('context: magic sniffing, exclusions, NUL reject, symlink/glob escape, gitDiff flag guard, encoded byte routing', async () => {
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
  await assert.rejects(() => prepareTurnContext({ cwd: cdir, files: ['../*.txt'] }), /escapes cwd/);
  await assert.rejects(() => prepareTurnContext({ cwd: cdir, gitDiff: '-p' }), /Invalid gitDiff/);
  await assert.rejects(() => prepareTurnContext({ cwd: cdir, gitDiff: { mode: 'ref', ref: '--output=/tmp/x' } }), /Invalid gitDiff/);

  // Raw bytes (60) < maxInlineBytes (120) < URL-encoded bytes (>180) => packs text into 1 context-bundle.txt + 1 PNG.
  const uploaded = [];
  const ctxUp = await prepareTurnContext({
    cwd: cdir,
    files: ['cjk.txt', 'img.png'],
    maxInlineBytes: 120,
    uploadFn: async item => { uploaded.push(item.filename); return 'blob-' + item.filename; },
  });
  assert.equal(ctxUp.inlineText, '');
  assert.equal(ctxUp.stats.mode, 'bundle');
  assert.equal(ctxUp.stats.sentFiles, 1);
  assert.equal(ctxUp.stats.inlinedFiles, 0);
  assert.equal(ctxUp.stats.uploadedFiles, 2);
  assert.deepEqual(uploaded.sort(), ['context-bundle.txt', 'img.png']);

  // Above encoded threshold => text inlined with line numbers, PNG uploaded.
  const ctxIn = await prepareTurnContext({
    cwd: cdir,
    files: ['cjk.txt', 'img.png'],
    maxInlineBytes: 2000,
    uploadFn: async item => 'blob-' + item.filename,
  });
  assert.equal(ctxIn.stats.mode, 'inline');
  assert.ok(ctxIn.inlineText.includes('=== FILE: cjk.txt (1 lines) ==='));
  assert.ok(ctxIn.inlineText.includes('1| 中'));
  assert.equal(ctxIn.stats.inlinedFiles, 1);
  assert.equal(ctxIn.stats.uploadedFiles, 1);
  assert.equal(ctxIn.attachments[0].blob.fileType, 'FILE_TYPE_IMAGE');
});

test('context: dirs, globs, !exclude, order preservation, .gitignore, single bundle, maxBundleBytes top-5, syncedFiles dedup, repo map', async () => {
  const repo = mkdtempSync(join(tmp, 'ctx-repo-'));
  const git = args => execFileSync('git', args, { cwd: repo, stdio: 'ignore' });
  git(['init', '-q']);
  git(['config', 'user.email', 'test@example.com']);
  git(['config', 'user.name', 'Test']);

  mkdirSync(join(repo, 'src/core'), { recursive: true });
  mkdirSync(join(repo, 'src/extra'), { recursive: true });
  mkdirSync(join(repo, 'tests'), { recursive: true });
  mkdirSync(join(repo, 'ignored_dir'), { recursive: true });

  writeFileSync(join(repo, '.gitignore'), 'ignored_dir/\n');
  writeFileSync(join(repo, 'src/core/target.py'), 'def main():\n    return 1\n');
  writeFileSync(join(repo, 'src/core/helper.py'), 'def helper():\n    return 2\n');
  writeFileSync(join(repo, 'src/core/sibling_unsent.py'), 'def sib():\n    return 3\n');
  writeFileSync(join(repo, 'src/extra/mod.py'), 'X = 10\n');
  writeFileSync(join(repo, 'src/extra/uv.lock'), 'lockdata');
  writeFileSync(join(repo, 'src/extra/img.png'), Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00]));
  writeFileSync(join(repo, 'tests/test_main.py'), 'assert True\n');
  writeFileSync(join(repo, 'ignored_dir/secret.py'), 'SECRET = 1\n');
  git(['add', '.']);
  git(['commit', '-q', '-m', 'init']);

  // Order preservation: target.py explicitly first, then src/extra dir + helper glob, !exclude tests & sibling.
  const bundles = [];
  const turn1 = await prepareTurnContext({
    cwd: repo,
    files: ['src/core/target.py', 'src/extra/', 'src/**/*.py', '!**/sibling_unsent.py', '!tests/**'],
    maxInlineBytes: 10, // force single-bundle upload
    uploadFn: async item => { bundles.push(item); return 'blob-1'; },
  });
  assert.equal(bundles.length, 1);
  assert.equal(bundles[0].filename, 'context-bundle.txt');
  const txt1 = bundles[0].data.toString('utf8');
  assert.equal(turn1.stats.mode, 'bundle');
  assert.equal(turn1.stats.sentFiles, 3);
  assert.equal(turn1.stats.unchangedFiles, 0);
  // target.py MUST appear before src/extra/mod.py and src/core/helper.py; ignored/lock/png/tests excluded.
  assert.ok(txt1.indexOf('=== FILE: src/core/target.py') < txt1.indexOf('=== FILE: src/extra/mod.py'));
  assert.ok(txt1.indexOf('=== FILE: src/extra/mod.py') < txt1.indexOf('=== FILE: src/core/helper.py'));
  assert.ok(!txt1.includes('secret.py') && !txt1.includes('uv.lock') && !txt1.includes('test_main.py'));
  // Compact repo map includes unsent sibling file on base turn.
  assert.ok(txt1.includes('=== REPO MAP ==='));
  assert.ok(txt1.includes('src/core/sibling_unsent.py'));
  assert.ok(txt1.includes('1| def main():\n2|     return 1'));

  // Turn 2: edit ONLY src/core/target.py, re-pass the exact same files[] + prev syncedFiles.
  writeFileSync(join(repo, 'src/core/target.py'), 'def main():\n    return 42\n');
  const turn2 = await prepareTurnContext({
    cwd: repo,
    files: ['src/core/target.py', 'src/extra/', 'src/**/*.py', '!**/sibling_unsent.py', '!tests/**'],
    syncedFiles: turn1.sentHashes,
    maxInlineBytes: 49152,
  });
  assert.equal(turn2.stats.mode, 'inline');
  assert.equal(turn2.stats.sentFiles, 1);
  assert.equal(turn2.stats.unchangedFiles, 2);
  assert.ok(turn2.inlineText.includes('2|     return 42'));
  assert.ok(turn2.inlineText.includes('Unchanged since earlier turn in this session (2 files skipped)'));
  assert.ok(!turn2.inlineText.includes('=== FILE: src/extra/mod.py'));
  assert.ok(!turn2.inlineText.includes('=== REPO MAP ==='));

  // maxBundleBytes guard fails fast with largest dirs & files breakdown.
  await assert.rejects(
    () => prepareTurnContext({ cwd: repo, files: ['src/core/target.py', 'src/extra/'], maxBundleBytes: 120 }),
    /exceeds maxBundleBytes[\s\S]*Largest directories:[\s\S]*Largest files:[\s\S]*!pattern/,
  );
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
    assert.equal(new Set(cloud.stopTokens).size, 2);
    assert.ok(cloud.stopTokens.every(t => t.startsWith('rt_hang_')));

    const cAlready = await a.call('gemini_cancel', { sessionIds: [h1.sessionId] });
    assert.equal(cAlready.items[0].status, 'already-terminal');
    assert.ok(!('cloudStopped' in cAlready.items[0]));

    // 4) Paired parent coordinate inheritance across an unrouted failure + verbatim prompt (no injection).
    const t1 = await a.call('gemini_run', { cwd: ws, prompt: 'turn1', waitMs: 5000 });
    assert.equal(t1.status, 'completed');
    const t1Disk = readRunReadOnly(data, t1.sessionId, t1.runId);
    assert.ok(t1Disk.requestId && t1Disk.responseId);

    const t2 = await a.call('gemini_run', { cwd: ws, sessionId: t1.sessionId, prompt: '[FAIL_UNROUTED] turn2', waitMs: 5000 });
    assert.equal(t2.status, 'failed');
    const t3 = await a.call('gemini_run', { cwd: ws, sessionId: t1.sessionId, prompt: 'turn3', waitMs: 5000 });
    assert.equal(t3.status, 'completed');
    const t3Req = cloud.capturedRequests.find(r => r.prompt === 'turn3');
    assert.ok(t3Req, 'prompt must be sent verbatim without injected notes');
    assert.deepEqual(t3Req.identifiers, {
      conversationId: t1Disk.conversationId,
      parentRequestId: t1Disk.requestId,
      parentResponseId: t1Disk.responseId,
    });

    // 4b) Explicit short timeout on routed turn calls stopTurn and exposes cloudStopped=true.
    const stopsBeforeTo = cloud.stopTokens.length;
    const timedOut = await a.call('gemini_run', { cwd: ws, prompt: '[HANG_ROUTED] short-timeout', timeoutMs: 250, waitMs: 5000 });
    assert.equal(timedOut.status, 'timeout');
    assert.equal(timedOut.cloudStopped, true);
    assert.equal(cloud.stopTokens.length, stopsBeforeTo + 1);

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

test('invariants: protocol/auth transient error classification, strict anchor matching, and abort-safe refresh', async () => {
  // 1) parseValidXsrfToken rejects HTML, embedded newlines, empty, accepts valid token with optional trailing LF.
  assert.equal(parseValidXsrfToken('tok_abc-123\n', 'text/plain'), 'tok_abc-123');
  assert.equal(parseValidXsrfToken('<html>login</html>', 'text/html'), '');
  assert.equal(parseValidXsrfToken('<html>', ''), '');
  assert.equal(parseValidXsrfToken('line1\nline2', 'text/plain'), '');
  assert.equal(parseValidXsrfToken('tok_ok', 'application/xhtml+xml'), '');

  // 2) ['er', ...] with non-auth code is rpcError, NOT authExpired; auth code IS authExpired.
  const erNonAuth = parseHnvqhbResponse(`)]}'\n\n${JSON.stringify([['er', 'hNvQHb', 503]])}`, { rootReqId: 'r_1' });
  assert.equal(erNonAuth.authExpired, false);
  assert.equal(erNonAuth.rpcError, true);
  assert.equal(erNonAuth.errorCode, '503');
  const erAuth = parseHnvqhbResponse(`)]}'\n\n${JSON.stringify([['er', 'hNvQHb', 1061]])}`, { rootReqId: 'r_1' });
  assert.equal(erAuth.authExpired, true);

  // 3) parseHnvqhbResponse with anchorReqId must NOT fall back to an older turn's targetRespId.
  const oldTurn = makeHnvqhbTurn({ conversationId: 'c_1', requestId: 'r_old', responseId: 'rc_old', text: 'stale-old-turn', completeFlag: true });
  const anchored = parseHnvqhbResponse(makeBatchexecute('hNvQHb', [[oldTurn]]), {
    rootReqId: 'r_new',
    targetRespId: 'rc_old',
  });
  assert.equal(anchored.turn, null, 'must not match previous turn by targetRespId when anchorReqId is known');

  // 4) bootstrapFromAgent: transient 500 on xsrfUrl throws instead of returning authStatus=expired.
  const wiz = JSON.stringify({ cfb2h: 'bl', FdrFJe: 'fsid', SNlM0e: 'snlm', oPEP7c: 'u@example.com', S06Grb: '1', QrtxK: '0', eptZe: '/_/BardChatUi' });
  const srv = http.createServer((req, res) => {
    if (req.url.includes('/graphql/xsrfToken')) {
      res.writeHead(500).end('upstream-500');
      return;
    }
    res.writeHead(200, { 'content-type': 'text/html' }).end(`<html><script>window.WIZ_global_data = ${wiz};</script></html>`);
  });
  const addr = await listen(srv);
  try {
    await assert.rejects(
      () => bootstrapFromAgent('__Secure-1PSID=real', { origin: `http://127.0.0.1:${addr.port}` }),
      /HTTP 500/,
    );
  } finally {
    await closeServer(srv);
  }

  // 5) refreshAuthSingleflight + probeAuthusers: aborting mid-probe throws and NEVER marks auth.json expired.
  const dir = mkdtempSync(join(tmp, 'auth-abort-'));
  writeAuth(dir, { cookie: 'c=1', authStatus: 'ok', updatedAt: 1000, authuser: '0', email: 'pin@example.com' });
  const ac = new AbortController();
  await assert.rejects(
    () => refreshAuthSingleflight(dir, 1000, {
      signal: ac.signal,
      harvestFn: async () => '__Secure-1PSID=fresh',
      bootstrapFn: async (_cookie, { authuser, signal }) => {
        if (authuser === '0') return { authStatus: 'ok', authuser: '0', email: 'other@example.com', gaiaId: '1', models: [] };
        ac.abort(new Error('user-aborted'));
        if (signal?.aborted) throw signal.reason;
        return null;
      },
    }),
    /user-aborted/,
  );
  assert.equal(readAuth(dir).authStatus, 'ok', 'abort must never overwrite authStatus to expired');
  assert.equal(existsSync(join(dir, 'auth.refresh.meta')), false, 'abort must never write refreshMeta cooldown marker');
});

test('invariants: transport provisional echo isolation, co-located routing+authErr, post-route reset, strict stopTurn, stopped+openSubcards', async () => {
  let mode = '';
  let postCount = 0;
  let hnvqhbPayload = () => makeBatchexecute('hNvQHb', [[]]);

  const srv = http.createServer((req, res) => {
    let body = '';
    req.on('data', c => { body += c; });
    req.on('end', () => {
      if (req.url.includes('/graphql/xsrfToken')) {
        res.writeHead(200, { 'content-type': 'text/plain' }).end('xsrf-2');
        return;
      }
      if (req.url.includes('/executeQuery')) {
        res.writeHead(200, { 'content-type': 'application/json' });
        // String "false" must NOT be coerced to true!
        res.end(JSON.stringify([{ data: { stopGeneration: { stopped: 'false' } } }]));
        return;
      }
      if (req.url.includes('/executeSubscription')) {
        postCount++;
        if (mode === 'provisional-then-auth') {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify([
            // Provisional frame before routing (temp responseId + stale text + fake req without conversationId)
            { data: { generate: { requestId: 'r_fake_no_cid', phase: 'STREAMING', turn: { response: { selectedResponseId: 'rc_temp', modelResponses: [{ responseId: 'rc_temp', markdownResponse: 'PROVISIONAL_JUNK' }] } } } } },
            // Real routing frame + co-located 1061 auth error in same chunk
            { data: { generate: { conversationId: 'c_real', requestId: 'r_real', resumeToken: 'rt_real', phase: 'ROUTED' } } },
            { errors: [{ code: 1061, message: 'token expired mid-stream' }] },
          ]));
          return;
        }
        if (mode === 'reset-after-route') {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.write('[' + JSON.stringify({ data: { generate: { conversationId: 'c_rst', requestId: 'r_rst', phase: 'ROUTED' } } }) + ',');
          setTimeout(() => res.destroy(), 20);
          return;
        }
        if (mode === '400-cancel') {
          res.writeHead(400).end('BAD_XSRF');
          return;
        }
      }
      if (req.url.includes('/batchexecute')) {
        res.writeHead(200, { 'content-type': 'text/plain' }).end(hnvqhbPayload());
        return;
      }
      res.writeHead(404).end();
    });
  });
  const addr = await listen(srv);
  const origin = `http://127.0.0.1:${addr.port}`;
  const auth = { cookie: '__Secure-1PSID=t', graphqlXsrf: 'xsrf-1', bl: 'boq', fSid: '1', snlm0e: 's', authuser: '0' };

  try {
    // 1) strict stopTurn === true
    const st = await stopTurn(auth, 'rt_x', { origin });
    assert.equal(st.stopped, false, 'string "false" must not count as stopped:true');

    // 2) Provisional echo ignored + co-located routing & auth error triggers onRouted before throwing AuthExpiredError.
    mode = 'provisional-then-auth';
    const routedCalls = [];
    await assert.rejects(
      () => submitTurn(auth, {
        prompt: 'follow-up',
        identifiers: { conversationId: 'c_real', parentRequestId: 'r_prev', parentResponseId: 'rc_prev' },
        origin,
        onRouted: c => routedCalls.push(c),
      }),
      err => err instanceof AuthExpiredError,
    );
    assert.equal(routedCalls.length, 1);
    assert.equal(routedCalls[0].conversationId, 'c_real');
    assert.equal(routedCalls[0].rootRequestId, 'r_real');
    assert.equal(routedCalls[0].responseId, '', 'provisional rc_temp must be filtered out');

    // 3) Stream reset after routing hands off cleanly to pollTurn instead of failing.
    mode = 'reset-after-route';
    hnvqhbPayload = () => makeBatchexecute('hNvQHb', [[makeHnvqhbTurn({ conversationId: 'c_rst', requestId: 'r_rst', responseId: 'rc_rst', text: 'polled-after-reset', completeFlag: true })]]);
    const handoff = await executeTurn(auth, { prompt: 'hi', origin, pollIntervalMs: 20, resumeTokenWaitMs: 500 });
    assert.equal(handoff.done, true);
    assert.equal(handoff.text, 'polled-after-reset');

    // 4) Empirical regression (proto_exp2b): stoppedFlag=true WITH open subcards must finish immediately (never hang 2h).
    const stoppedWithOpenSubcard = makeHnvqhbTurn({
      conversationId: 'c_sub',
      requestId: 'r_sub',
      responseId: 'rc_sub',
      text: '',
      completeFlag: true,
      stoppedFlag: true,
      subcards: [{ cid: 'sc_1', status: GOAL_STATUS.RUNNING, isComplete: false }],
    });
    hnvqhbPayload = () => makeBatchexecute('hNvQHb', [[stoppedWithOpenSubcard]]);
    const t0 = Date.now();
    const stoppedRes = await pollTurn(auth, {
      conversationId: 'c_sub',
      rootRequestId: 'r_sub',
      origin,
      timeoutMs: 10_000,
      pollIntervalMs: 20,
    });
    assert.equal(stoppedRes.done, true);
    assert.equal(stoppedRes.stopped, true);
    assert.ok(Date.now() - t0 < 2000, 'stopped turn with lingering open subcards must finish immediately');

    // 5) cancelSignal during HTTP 400 XSRF retry aborts before second POST.
    mode = '400-cancel';
    postCount = 0;
    const cancelAc = new AbortController();
    await assert.rejects(
      () => submitTurn(auth, {
        prompt: 'cancel-400',
        origin,
        cancelSignal: cancelAc.signal,
        onDispatchReset: () => cancelAc.abort(new Error('cancelled-on-400')),
      }),
      /cancelled-on-400/,
    );
    assert.equal(postCount, 1, 'must not issue second POST after cancel on 400 reset');
  } finally {
    await closeServer(srv);
  }
});

test('invariants: store lock-based ownership and two-phase pendingTerminal output protection + context duplicate binary disambiguation', async () => {
  // 1) Duplicate explicit binary basenames + context-bundle.txt binary collision disambiguated.
  const binDir = mkdtempSync(join(tmp, 'ctx-bin-'));
  mkdirSync(join(binDir, 'a'), { recursive: true });
  mkdirSync(join(binDir, 'b'), { recursive: true });
  const png = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00]);
  writeFileSync(join(binDir, 'a', 'fig.png'), png);
  writeFileSync(join(binDir, 'b', 'fig.png'), png);
  writeFileSync(join(binDir, 'context-bundle.txt'), png);
  const uploadedNames = [];
  await prepareTurnContext({
    cwd: binDir,
    files: ['a/fig.png', 'b/fig.png', 'context-bundle.txt'],
    uploadFn: async ({ filename }) => { uploadedNames.push(filename); return 'blob-' + filename; },
  });
  assert.deepEqual(uploadedNames, ['a__fig.png', 'b__fig.png', '1__context-bundle.txt']);

  // 2) Two-phase pendingTerminal inside outputs/<rid>.json protects published .md from stale/cancelled overwrite.
  const sid = 'g_beef000000000001';
  const rid = 'run_beef000000000001';
  const outPath = store.outputFile(rid);
  const runningState = {
    sessionId: sid, runId: rid, conversationId: 'c_beef', rootRequestId: 'r_beef', requestId: 'r_beef',
    status: 'running', phase: 'POLLING', ownerPid: process.pid, // live PID simulation!
    outputPath: outPath, preview: '', startedAt: Date.now() - 1000, updatedAt: Date.now() - 1000,
  };
  store.save(runningState);
  writeFileSync(outPath, 'FULL_PUBLISHED_MARKDOWN_50KB', 'utf8');
  store.remember({
    ...runningState,
    pendingTerminal: { status: 'completed', error: '', errorCode: '', finishedAt: Date.now(), durationMs: 1000 },
  });
  store.requestAbort(sid, rid);

  // Even with live ownerPid and abortFile on disk, recover() and finish('cancelled') both promote to completed and preserve .md!
  const recovered = store.recover(runningState);
  assert.equal(recovered.status, 'completed');
  assert.equal(readFileSync(outPath, 'utf8'), 'FULL_PUBLISHED_MARKDOWN_50KB');
  const afterCancel = store.finish(runningState, 'cancelled', 'late cancel', '');
  assert.equal(afterCancel.status, 'completed');
  assert.equal(readFileSync(outPath, 'utf8'), 'FULL_PUBLISHED_MARKDOWN_50KB');

  // 3) Unrouted running state with LIVE ownerPid (PID reuse simulation) still recovers to stale when lock is held.
  const sid2 = 'g_beef000000000002';
  const rid2 = 'run_beef000000000002';
  const reusedPidState = {
    sessionId: sid2, runId: rid2, conversationId: '', rootRequestId: '', requestId: '',
    status: 'running', phase: 'starting', ownerPid: process.pid,
    outputPath: store.outputFile(rid2), preview: '', startedAt: Date.now() - 1000, updatedAt: Date.now() - 1000,
  };
  store.save(reusedPidState);
  const rec2 = store.recover(reusedPidState);
  assert.equal(rec2.status, 'stale');
});

test('invariants: server concurrent c_... lock, live-PID takeover, fast not-found wait, pending-cloud-stop reconcile, cancel grace', async () => {
  const data = mkdtempSync(join(tmp, 'srv-inv-'));
  const cfgPath = join(tmp, 'srv-inv-config.json');
  writeFileSync(cfgPath, JSON.stringify({
    dataDir: data,
    maxConcurrent: 3,
    defaultModel: 'neon',
    defaultReasoningEffort: 'high',
    autoRefresh: false,
    cancelWaitMs: 2000,
    timeoutMs: 30_000,
    maxWaitMs: 30_000,
  }));
  writeAuth(data, {
    email: 'inv@example.com',
    gaiaId: '1',
    authuser: '0',
    cookie: '__Secure-1PSID=test; SAPISID=sap',
    bl: 'boq_test',
    apiKey: 'k',
    graphqlXsrf: 'xsrf-inv',
    uploadUrl: 'https://push.clients6.google.com/upload/',
    models: [{ id: 'cccc3333dddd4444', displayName: 'Neon', modeCategory: 'MODE_CATEGORY_PRO', modeCategoryNum: 3 }],
    updatedAt: Date.now(),
    authStatus: 'ok',
  });

  const state = {
    stopResults: new Map(), // token -> boolean
    stopsCalled: [],
    hnvqhbMap: new Map(), // reqId -> turn
    delayedFrame0: null,
    subCount: 0,
  };

  const mockSrv = https.createServer({ key: certs.key, cert: certs.cert }, (req, res) => {
    let body = '';
    req.on('data', c => { body += c; });
    req.on('end', () => {
      if (req.url.includes('/graphql/xsrfToken')) {
        res.writeHead(200, { 'content-type': 'text/plain' }).end('xsrf-inv');
        return;
      }
      if (req.url.includes('/executeQuery')) {
        const tok = JSON.parse(body || '{}')?.variables?.input?.resumeToken || '';
        state.stopsCalled.push(tok);
        const ok = state.stopResults.has(tok) ? state.stopResults.get(tok) : true;
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify([{ data: { stopGeneration: { stopped: ok } } }]));
        return;
      }
      if (req.url.includes('/executeSubscription')) {
        const parsed = JSON.parse(body || '{}');
        const reqObj = parsed?.variables?.input?.request || {};
        const prompt = String(reqObj?.query?.text || '');
        const n = ++state.subCount;
        if (prompt.includes('[DELAY_FRAME0]')) {
          res.writeHead(200, { 'content-type': 'application/json' });
          state.delayedFrame0 = () => {
            if (!res.destroyed) {
              res.write('[' + JSON.stringify({ data: { generate: { conversationId: 'c_grace', requestId: 'r_grace', resumeToken: 'rt_grace', phase: 'ROUTED' } } }) + ',');
            }
          };
          return;
        }
        if (prompt.includes('[HOLD_CLOUD]')) {
          const cid = reqObj?.identifiers?.conversationId || `c_hold_${n}`;
          res.writeHead(200, { 'content-type': 'application/json' });
          res.write('[' + JSON.stringify({ data: { generate: { conversationId: cid, requestId: `r_hold_${n}`, resumeToken: `rt_hold_${n}`, phase: 'ROUTED' } } }) + ',');
          return;
        }
        const cid = reqObj?.identifiers?.conversationId || `c_ok_${n}`;
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify([{
          data: {
            generate: {
              conversationId: cid,
              requestId: `r_ok_${n}`,
              resumeToken: `rt_ok_${n}`,
              phase: 'COMPLETED',
              turn: {
                currentTurnIdentifiers: { conversationId: cid, requestId: `r_ok_${n}`, responseId: `rc_ok_${n}` },
                response: {
                  selectedResponseId: `rc_ok_${n}`,
                  finalResponse: true,
                  modelResponses: [{ responseId: `rc_ok_${n}`, markdownResponse: `ok-${n}:${prompt}` }],
                },
              },
            },
          },
        }]));
        return;
      }
      if (req.url.includes('/batchexecute')) {
        const turns = [...state.hnvqhbMap.values()];
        res.writeHead(200, { 'content-type': 'text/plain' }).end(makeBatchexecute('hNvQHb', [turns]));
        return;
      }
      res.writeHead(404).end();
    });
  });

  const addr = await listen(mockSrv);
  const preload = join(tmp, 'mock-preload-inv.cjs');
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
    GEMINI_MCP_DATA_DIR: data,
    GEMINI_MCP_CONFIG: cfgPath,
    MOCK_HTTP_ORIGIN: `https://127.0.0.1:${addr.port}`,
    NODE_EXTRA_CA_CERTS: certs.caCert,
  };
  const nodeArgs = ['--require', preload];
  const a = connectMcp({ env, nodeArgs });
  const b = connectMcp({ env, nodeArgs });
  try {
    await a.rpc('initialize', { protocolVersion: '2025-11-25' });
    await b.rpc('initialize', { protocolVersion: '2025-11-25' });

    // 1) Missing sessionId in gemini_wait returns immediately (never hangs waitMs).
    const tMiss = Date.now();
    const miss = await a.call('gemini_wait', { sessionIds: ['g_0000000000000000'], waitMs: 5000 });
    assert.equal(miss.waitExpired, false);
    assert.equal(miss.items[0].status, 'not-found');
    assert.ok(Date.now() - tMiss < 1000, 'missing sessionId must return immediately');

    // 2) Concurrent gemini_run({ sessionId: 'c_race_123456' }) creates only ONE local g_... session.
    const [r1, r2] = await Promise.all([
      a.call('gemini_run', { cwd: ws, sessionId: 'c_race_123456', prompt: '[HOLD_CLOUD] one', waitMs: 0 }),
      b.call('gemini_run', { cwd: ws, sessionId: 'c_race_123456', prompt: '[HOLD_CLOUD] two', waitMs: 0 }),
    ]);
    const okCount = [r1, r2].filter(r => r.ok).length;
    const busyCount = [r1, r2].filter(r => r.code === 'session-busy').length;
    assert.equal(okCount, 1);
    assert.equal(busyCount, 1);
    const winner = r1.ok ? r1 : r2;
    const sessFiles = readdirSync(join(data, 'sessions')).filter(f => /^g_[0-9a-f]{16}\.json$/.test(f));
    assert.equal(sessFiles.length, 1);
    await a.call('gemini_cancel', { sessionIds: [winner.sessionId] });

    // 3) Live-PID dead-worker takeover (PID reuse): unlocked session.lock takes over even when ownerPid === process.pid.
    const liveDead = { sessionId: 'g_1111000000000001', runId: 'run_1111000000000001' };
    state.hnvqhbMap.set('r_livedead', makeHnvqhbTurn({ conversationId: 'c_livedead', requestId: 'r_livedead', responseId: 'rc_livedead', text: 'taken-over-live-pid', completeFlag: true }));
    publish(data, liveDead, 'running', {
      ownerPid: process.pid,
      conversationId: 'c_livedead',
      rootRequestId: 'r_livedead',
      requestId: 'r_livedead',
      responseId: '',
      model: 'neon', modeCategoryNum: 3, thinkingNum: 2, reasoningEffort: 'high', timeoutMs: 10_000,
      outputPath: join(data, 'outputs', liveDead.runId + '.md'),
      startedAt: Date.now() - 2000,
    });
    const taken = await a.call('gemini_wait', { targets: [liveDead], waitMs: 5000 });
    assert.equal(taken.items[0].status, 'completed');
    assert.equal(taken.items[0].output, 'taken-over-live-pid');

    // 4) pending-cloud-stop reconcile: failed routed turn with cloudStopped=false blocks reuse while running,
    //    and unblocks + updates continuation coords once hNvQHb confirms terminal; cancel keeps already-terminal status.
    const unstopped = { sessionId: 'g_2222000000000002', runId: 'run_2222000000000002' };
    state.stopResults.set('rt_fail_unstopped', false);
    state.hnvqhbMap.set('r_unstopped', makeHnvqhbTurn({ conversationId: 'c_unstopped', requestId: 'r_unstopped', responseId: 'rc_unstopped', text: '', completeFlag: false, candStatus: 1 }));
    publish(data, unstopped, 'failed', {
      conversationId: 'c_unstopped',
      rootRequestId: 'r_unstopped',
      requestId: 'r_unstopped',
      responseId: 'rc_unstopped',
      resumeToken: 'rt_fail_unstopped',
      cloudStopped: false,
      resumable: true,
      cwd: ws,
      model: 'neon', modeCategoryNum: 3, thinkingNum: 2, reasoningEffort: 'high',
      outputPath: join(data, 'outputs', unstopped.runId + '.md'),
      startedAt: Date.now() - 3000, finishedAt: Date.now() - 1000,
    });
    const blocked = await a.call('gemini_run', { cwd: ws, sessionId: unstopped.sessionId, prompt: 'reuse-while-active', waitMs: 0 });
    assert.equal(blocked.code, 'pending-cloud-stop');

    // Now cloud finishes with continuation turn r_cont / rc_cont; gemini_cancel reconciles WITHOUT lying 'cancelled'.
    state.hnvqhbMap.set('r_unstopped', makeHnvqhbTurn({ conversationId: 'c_unstopped', requestId: 'r_unstopped', responseId: 'rc_unstopped', text: 'root', completeFlag: true }));
    state.hnvqhbMap.set('r_cont', makeHnvqhbTurn({ conversationId: 'c_unstopped', requestId: 'r_cont', responseId: 'rc_cont', parentRequestId: 'r_unstopped', userPrompts: [], text: 'cont-done', completeFlag: true }));
    const recCancel = await a.call('gemini_cancel', { sessionIds: [unstopped.sessionId] });
    assert.equal(recCancel.items[0].status, 'already-terminal');
    assert.equal(recCancel.items[0].cloudStopped, true);

    const resumed = await a.call('gemini_run', { cwd: ws, sessionId: unstopped.sessionId, prompt: 'after-reconcile', waitMs: 5000 });
    assert.equal(resumed.status, 'completed');
    const updatedDisk = readRunReadOnly(data, unstopped.sessionId, resumed.runId);
    assert.equal(updatedDisk.parentRequestId, 'r_cont');
    assert.equal(updatedDisk.parentResponseId, 'rc_cont');

    // 5) Cancel grace window after POST waits for delayed Frame 0 resumeToken and stops cloud.
    const graceRun = await a.call('gemini_run', { cwd: ws, prompt: '[DELAY_FRAME0] grace-test', waitMs: 0 });
    await until(() => Boolean(state.delayedFrame0), 'subscription dispatched');
    const cancelP = a.call('gemini_cancel', { sessionIds: [graceRun.sessionId] });
    await delay(100);
    state.delayedFrame0();
    const cancelRes = await cancelP;
    assert.equal(cancelRes.items[0].status, 'cancelled');
    assert.ok(state.stopsCalled.includes('rt_grace'), 'grace window must capture Frame 0 resumeToken and stop cloud');
  } finally {
    await a.close();
    await b.close();
    await closeServer(mockSrv);
  }
});

test('auth sync: canonicalCookie, parseSyncTarget, portableAuthPayload, partial failure retry, monotonic updatedAt, and autoRefresh=false hot-reload', async () => {
  // 1) canonicalCookie ignores lastAccess insertion ordering.
  assert.equal(
    canonicalCookie('SID=a; __Secure-1PSIDTS=ts1; SAPISID=b'),
    canonicalCookie('SAPISID=b; SID=a; __Secure-1PSIDTS=ts1'),
  );

  // 2) parseSyncTarget accepts valid host, IPv6, ~/, and /abs paths; rejects flags/injection/relative paths.
  assert.deepEqual(parseSyncTarget('archbox'), {
    host: 'archbox',
    remoteDir: '~/.local/state/gemini-run-mcp',
    key: 'archbox:~/.local/state/gemini-run-mcp',
  });
  assert.deepEqual(parseSyncTarget('bsud-fht2:/mnt/data/gemini'), {
    host: 'bsud-fht2',
    remoteDir: '/mnt/data/gemini',
    key: 'bsud-fht2:/mnt/data/gemini',
  });
  assert.deepEqual(parseSyncTarget('[::1]:~/custom'), {
    host: '[::1]',
    remoteDir: '~/custom',
    key: '[::1]:~/custom',
  });
  for (const bad of ['', '-oProxyCommand=evil', 'host:relative/dir', 'host with space:/tmp', 'host:/tmp\nbad']) {
    assert.throws(() => parseSyncTarget(bad), `should reject ${bad}`);
  }

  // 3) portableAuthPayload strips source and syncedTargets.
  const payload = JSON.parse(portableAuthPayload({
    email: 'u@example.com',
    cookie: 'SID=1',
    updatedAt: 5000,
    source: { browser: 'chrome', profile: 'Default' },
    syncedTargets: { 'archbox:~/.local/state/gemini-run-mcp': 5000 },
  }).toString('utf8'));
  assert.equal(payload.email, 'u@example.com');
  assert.ok(!('source' in payload));
  assert.ok(!('syncedTargets' in payload));

  // 4) pushAuthToTargets records succeeded targets, retries only failed target next run, and never clobbers newer auth.json.
  const syncDir = mkdtempSync(join(tmp, 'auth-sync-'));
  const authV1 = { email: 'u@example.com', cookie: 'SID=1', authStatus: 'ok', updatedAt: 10_000, source: { browser: 'chrome', profile: 'Default' } };
  writeAuth(syncDir, authV1);
  const calls = [];
  let failBsud = true;
  const pushFn = async (target) => {
    calls.push(target.host);
    if (target.host === 'bsud-fht2' && failBsud) throw new Error('network down');
  };
  const targets = ['archbox', 'bsud-fht2:/mnt/data/gemini'];
  const r1 = await pushAuthToTargets(syncDir, authV1, targets, { quiet: true, pushFn });
  assert.equal(r1.ok, false);
  assert.deepEqual(r1.pushed, ['archbox:~/.local/state/gemini-run-mcp']);
  assert.equal(r1.failed.length, 1);

  // Second run with same updatedAt only retries bsud-fht2!
  failBsud = false;
  calls.length = 0;
  const diskAfterR1 = readAuth(syncDir);
  const r2 = await pushAuthToTargets(syncDir, diskAfterR1, targets, { quiet: true, pushFn });
  assert.equal(r2.ok, true);
  assert.deepEqual(calls, ['bsud-fht2']);
  assert.equal(readAuth(syncDir).syncedTargets['bsud-fht2:/mnt/data/gemini'], 10_000);

  // Third run with both already synced does 0 pushes!
  calls.length = 0;
  const r3 = await pushAuthToTargets(syncDir, readAuth(syncDir), targets, { quiet: true, pushFn });
  assert.equal(r3.ok, true);
  assert.deepEqual(calls, []);

  // Guard: if a newer auth.json (updatedAt=20_000) landed while v1 push was in flight, v1 must NOT overwrite disk!
  const authV2 = { ...authV1, cookie: 'SID=2', updatedAt: 20_000 };
  writeAuth(syncDir, authV2);
  await pushAuthToTargets(syncDir, authV1, ['archbox'], { force: true, quiet: true, pushFn });
  assert.equal(readAuth(syncDir).updatedAt, 20_000);
  assert.equal(readAuth(syncDir).cookie, 'SID=2');

  // 5) Remote autoRefresh=false hot-reloads pushed auth.json (disk.updatedAt > prevUpdatedAt) without calling harvestFn or writing refreshMeta.
  const remoteDir = mkdtempSync(join(tmp, 'auth-remote-'));
  writeAuth(remoteDir, { email: 'u@example.com', cookie: 'SID=new', authStatus: 'ok', updatedAt: 5000 });
  let harvested = 0;
  const reloaded = await refreshAuthSingleflight(remoteDir, 4000, {
    autoRefresh: false,
    harvestFn: async () => { harvested++; return 'SID=unused'; },
  });
  assert.equal(reloaded.refreshed, true);
  assert.equal(reloaded.reused, true);
  assert.equal(reloaded.auth.cookie, 'SID=new');
  assert.equal(harvested, 0);
  assert.equal(existsSync(join(remoteDir, 'auth.refresh.meta')), false);
});

test('transport: turnAdvanced resets lastText/backoff, pollTurn survives 3 rotations, routed auth err avoids double-POST, 403 halts', async () => {
  const intro178 = '开'.repeat(178);
  let mode = '';
  let polls = 0;
  let submits = 0;
  const pollTimes = [];
  const srv = http.createServer((req, res) => {
    let body = '';
    req.on('data', c => { body += c; });
    req.on('end', () => {
      if (req.url.includes('/executeSubscription')) {
        submits++;
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify([
          { data: { generate: { conversationId: 'c_dup', requestId: 'r_dup', resumeToken: 'rt_dup', phase: 'ROUTED' } } },
          { errors: [{ code: 1061, message: 'rotated mid-chunk' }] },
        ]));
        return;
      }
      if (req.url.includes('/batchexecute')) {
        polls++;
        pollTimes.push(Date.now());
        if (mode === 'turn-advance') {
          if (polls === 1) {
            res.writeHead(200, { 'content-type': 'text/plain' });
            res.end(makeBatchexecute('hNvQHb', [[
              makeHnvqhbTurn({ conversationId: 'c_adv', requestId: 'r_root', text: intro178, completeFlag: false, candStatus: 1 }),
            ]]));
            return;
          }
          res.writeHead(200, { 'content-type': 'text/plain' });
          res.end(makeBatchexecute('hNvQHb', [[
            makeHnvqhbTurn({ conversationId: 'c_adv', requestId: 'r_2738', parentRequestId: 'r_root', userPrompts: [], text: '', completeFlag: true, candStatus: 2 }),
            makeHnvqhbTurn({ conversationId: 'c_adv', requestId: 'r_root', text: intro178, completeFlag: true, candStatus: 2 }),
          ]]));
          return;
        }
        if (mode === 'rotations') {
          const cookie = req.headers.cookie || '';
          if (cookie.includes('tok=v0')) {
            res.writeHead(401).end('expired-v0');
            return;
          }
          if (cookie.includes('tok=v1')) {
            res.writeHead(200, { 'content-type': 'text/plain' });
            res.end(makeWrbError('hNvQHb', [1061]));
            return;
          }
          if (cookie.includes('tok=v2')) {
            res.writeHead(200, { 'content-type': 'text/html' });
            res.end('<html>Sign in</html>');
            return;
          }
          res.writeHead(200, { 'content-type': 'text/plain' });
          res.end(makeBatchexecute('hNvQHb', [[
            makeHnvqhbTurn({ conversationId: 'c_rot', requestId: 'r_rot', responseId: 'rc_rot', text: 'survived-3-rotations', completeFlag: true, candStatus: 2 }),
          ]]));
          return;
        }
        if (mode === 'routed-auth') {
          const cookie = req.headers.cookie || '';
          if (!cookie.includes('tok=fresh')) {
            res.writeHead(401).end('stale');
            return;
          }
          res.writeHead(200, { 'content-type': 'text/plain' });
          res.end(makeBatchexecute('hNvQHb', [[
            makeHnvqhbTurn({ conversationId: 'c_dup', requestId: 'r_dup', responseId: 'rc_dup', text: 'polled-without-repost', completeFlag: true, candStatus: 2 }),
          ]]));
          return;
        }
        if (mode === 'perm-403') {
          res.writeHead(403).end('PERMISSION_DENIED');
          return;
        }
      }
      res.writeHead(404).end();
    });
  });
  const addr = await listen(srv);
  const origin = `http://127.0.0.1:${addr.port}`;
  try {
    // 1) turnAdvanced resets lastText to '' and resets backoff from 4000ms back to minBackoff (2000ms).
    mode = 'turn-advance'; polls = 0; pollTimes.length = 0;
    const adv = await pollTurn(
      { cookie: 'tok=ok', authuser: '0' },
      { conversationId: 'c_adv', rootRequestId: 'r_root', origin, timeoutMs: 10_000, graceMs: 50 },
    );
    assert.equal(adv.done, true);
    assert.equal(adv.emptyResponse, true);
    assert.equal(adv.requestId, 'r_2738');
    assert.equal(adv.text, '');
    assert.equal(polls, 3);
    assert.ok(pollTimes[2] - pollTimes[1] < 3200, `expected backoff reset near 2000ms, got ${pollTimes[2] - pollTimes[1]}ms`);

    // 2) pollTurn survives 3 consecutive AuthExpiredErrors via callWithAuth.
    mode = 'rotations'; polls = 0;
    let ver = 0;
    let recoveries = 0;
    const rotSource = {
      get: () => ({ cookie: `tok=v${ver}`, authuser: '0' }),
      recover: async () => {
        recoveries++;
        ver++;
        return { cookie: `tok=v${ver}`, authuser: '0' };
      },
    };
    const rot = await pollTurn(rotSource, { conversationId: 'c_rot', rootRequestId: 'r_rot', origin, pollIntervalMs: 10 });
    assert.equal(rot.done, true);
    assert.equal(rot.text, 'survived-3-rotations');
    assert.equal(recoveries, 3);
    assert.equal(polls, 4);

    // 3) executeTurn: co-located routing + AuthExpiredError recovers and slides into pollTurn with exactly 1 POST.
    mode = 'routed-auth'; submits = 0; polls = 0;
    let cur = { cookie: 'tok=stale', authuser: '0', graphqlXsrf: 'x1' };
    const dupSource = {
      get: () => cur,
      recover: async () => {
        cur = { cookie: 'tok=fresh', authuser: '0', graphqlXsrf: 'x2' };
        return cur;
      },
    };
    const noDup = await executeTurn(dupSource, { prompt: 'once', origin, pollIntervalMs: 10 });
    assert.equal(noDup.done, true);
    assert.equal(noDup.text, 'polled-without-repost');
    assert.equal(submits, 1);
    assert.equal(polls, 1);

    // 4) Permanent 403 halts strictly (no infinite loop) both when recover returns null and when it retries once.
    mode = 'perm-403'; polls = 0;
    let retryOnce = false;
    const deadSource = {
      get: () => ({ cookie: 'tok=dead', authuser: '0' }),
      recover: async () => {
        if (!retryOnce) { retryOnce = true; return { cookie: 'tok=still-dead', authuser: '0' }; }
        return null;
      },
    };
    await assert.rejects(
      () => pollTurn(deadSource, { conversationId: 'c_403', rootRequestId: 'r_403', origin, pollIntervalMs: 10 }),
      AuthExpiredError,
    );
    assert.equal(polls, 2);
  } finally {
    await closeServer(srv);
  }
});

test('review regressions: stopTurn HTTP-200 auth errors, same-cookie cross-RPC recovery, oscillation guard, stale replica monotonicity', async () => {
  let mode = '';
  let polls = 0;
  let stopCalls = 0;
  const srv = http.createServer((req, res) => {
    let body = '';
    req.on('data', c => { body += c; });
    req.on('end', () => {
      const cookie = req.headers.cookie || '';
      if (req.url.includes('/executeQuery')) {
        stopCalls++;
        if (mode === 'stop-gql-1061' && cookie.includes('tok=stale')) {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify([{ errors: [{ code: 1061, message: 'session expired' }] }]));
          return;
        }
        if (mode === 'stop-html' && cookie.includes('tok=stale')) {
          res.writeHead(200, { 'content-type': 'text/html' });
          res.end('<html>Sign in</html>');
          return;
        }
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify([{ data: { stopGeneration: { stopped: true } } }]));
        return;
      }
      if (req.url.includes('/batchexecute')) {
        polls++;
        if (mode === 'same-cookie') {
          if (polls % 2 === 1) {
            res.writeHead(401).end('stale-snlm0e');
            return;
          }
          res.writeHead(200, { 'content-type': 'text/plain' });
          res.end(makeBatchexecute('hNvQHb', [[
            makeHnvqhbTurn({ conversationId: 'c_same', requestId: 'r_same', text: `ok-${polls}`, completeFlag: true, candStatus: 2 }),
          ]]));
          return;
        }
        if (mode === 'oscillate') {
          res.writeHead(401).end('nope');
          return;
        }
        if (mode === 'stale-replica') {
          if (polls === 1) {
            res.writeHead(200, { 'content-type': 'text/plain' });
            res.end(makeBatchexecute('hNvQHb', [[
              makeHnvqhbTurn({ conversationId: 'c_rep', requestId: 'r_c1', parentRequestId: 'r_root', userPrompts: [], text: 'child-progress', completeFlag: false, candStatus: 1 }),
              makeHnvqhbTurn({ conversationId: 'c_rep', requestId: 'r_root', text: 'root-intro', completeFlag: true, candStatus: 2 }),
            ]]));
            return;
          }
          if (polls === 2) {
            // Lagging replica temporarily drops r_c1 and only returns r_root (terminal with intro text).
            res.writeHead(200, { 'content-type': 'text/plain' });
            res.end(makeBatchexecute('hNvQHb', [[
              makeHnvqhbTurn({ conversationId: 'c_rep', requestId: 'r_root', text: 'root-intro', completeFlag: true, candStatus: 2 }),
            ]]));
            return;
          }
          if (polls === 3) {
            // Transient empty text on r_c1 must preserve lastText via onProgress.
            res.writeHead(200, { 'content-type': 'text/plain' });
            res.end(makeBatchexecute('hNvQHb', [[
              makeHnvqhbTurn({ conversationId: 'c_rep', requestId: 'r_c1', parentRequestId: 'r_root', userPrompts: [], text: '', completeFlag: false, candStatus: 1 }),
              makeHnvqhbTurn({ conversationId: 'c_rep', requestId: 'r_root', text: 'root-intro', completeFlag: true, candStatus: 2 }),
            ]]));
            return;
          }
          res.writeHead(200, { 'content-type': 'text/plain' });
          res.end(makeBatchexecute('hNvQHb', [[
            makeHnvqhbTurn({ conversationId: 'c_rep', requestId: 'r_c1', parentRequestId: 'r_root', userPrompts: [], text: 'child-final', completeFlag: true, candStatus: 2 }),
            makeHnvqhbTurn({ conversationId: 'c_rep', requestId: 'r_root', text: 'root-intro', completeFlag: true, candStatus: 2 }),
          ]]));
          return;
        }
      }
      res.writeHead(404).end();
    });
  });
  const addr = await listen(srv);
  const origin = `http://127.0.0.1:${addr.port}`;
  try {
    // 1) stopTurn recovers from both HTTP 200 GraphQL 1061 and HTTP 200 HTML login page.
    for (const m of ['stop-gql-1061', 'stop-html']) {
      mode = m; stopCalls = 0;
      let cur = { cookie: 'tok=stale', authuser: '0', graphqlXsrf: 'x1' };
      const src = {
        get: () => cur,
        recover: async () => { cur = { cookie: 'tok=fresh', authuser: '0', graphqlXsrf: 'x2' }; return cur; },
      };
      const st = await stopTurn(src, 'rt_1', { origin });
      assert.equal(st.stopped, true);
      assert.equal(stopCalls, 2);
    }

    // 2) Same cookie recovers across two separate RPC calls (no global deadFps poisoning).
    mode = 'same-cookie'; polls = 0;
    let ver = 1;
    const sameSrc = {
      get: () => ({ cookie: 'tok=same', authuser: '0', updatedAt: ver }),
      recover: async () => ({ cookie: 'tok=same', authuser: '0', updatedAt: ++ver }),
    };
    const r1 = await pollTurn(sameSrc, { conversationId: 'c_same', rootRequestId: 'r_same', origin, pollIntervalMs: 10 });
    const r2 = await pollTurn(sameSrc, { conversationId: 'c_same', rootRequestId: 'r_same', origin, pollIntervalMs: 10 });
    assert.equal(r1.text, 'ok-2');
    assert.equal(r2.text, 'ok-4');

    // 3) Oscillation A -> B -> A halts strictly in callWithAuth.
    mode = 'oscillate'; polls = 0;
    const seq = [
      { cookie: 'tok=A', authuser: '0', updatedAt: 1 },
      { cookie: 'tok=B', authuser: '0', updatedAt: 2 },
      { cookie: 'tok=A', authuser: '0', updatedAt: 3 },
    ];
    let idx = 0;
    const oscSrc = { get: () => seq[0], recover: async () => seq[++idx] || null };
    await assert.rejects(
      () => pollTurn(oscSrc, { conversationId: 'c_osc', rootRequestId: 'r_osc', origin, pollIntervalMs: 10 }),
      AuthExpiredError,
    );
    assert.equal(polls, 2);

    // 4) Stale replica reverting r_c1 -> r_root is ignored; transient empty on r_c1 keeps lastText in onProgress.
    mode = 'stale-replica'; polls = 0;
    const progress = [];
    const rep = await pollTurn(
      { cookie: 'tok=ok', authuser: '0' },
      { conversationId: 'c_rep', rootRequestId: 'r_root', origin, pollIntervalMs: 10 },
      { onProgress: p => progress.push(p) },
    );
    assert.equal(rep.done, true);
    assert.equal(rep.requestId, 'r_c1');
    assert.equal(rep.text, 'child-final');
    assert.deepEqual(progress.map(p => p.textPreview), ['child-progress', 'child-progress', 'child-final']);
  } finally {
    await closeServer(srv);
  }
});

test('auth import: updatedAt increases monotonically beyond existing auth.json', async () => {
  const dir = mkdtempSync(join(tmp, 'auth-import-'));
  const futureTs = Date.now() + 60_000;
  writeAuth(dir, { cookie: 'old=1', authStatus: 'ok', updatedAt: futureTs, authuser: '0' });
  const cookieFile = join(dir, 'cookie.txt');
  writeFileSync(cookieFile, '__Secure-1PSID=imp; SAPISID=sap');
  const wiz = JSON.stringify({ cfb2h: 'boq', FdrFJe: '1', SNlM0e: 'snlm', oPEP7c: 'imp@example.com', S06Grb: '9', QrtxK: '0' });
  const srv = https.createServer({ key: certs.key, cert: certs.cert }, (req, res) => {
    if (req.url.includes('/graphql/xsrfToken')) {
      res.writeHead(200, { 'content-type': 'text/plain' }).end('xsrf-imp');
      return;
    }
    if (req.url.includes('/data/batchexecute')) {
      res.writeHead(200, { 'content-type': 'text/plain' }).end(makeBatchexecute('otAQ7b', []));
      return;
    }
    res.writeHead(200, { 'content-type': 'text/html' }).end(`<html><script>window.WIZ_global_data = ${wiz};</script></html>`);
  });
  const addr = await listen(srv);
  const preload = join(tmp, 'import-preload.cjs');
  writeFileSync(preload, `
    const origFetch = globalThis.fetch;
    globalThis.fetch = async (input, init) => {
      const raw = typeof input === 'string' ? input : input.url;
      if (raw.startsWith('https://gemini.google.com/')) {
        const u = new URL(raw);
        const res = await origFetch(process.env.MOCK_HTTP_ORIGIN + u.pathname + u.search, init);
        Object.defineProperty(res, 'url', { value: raw });
        return res;
      }
      return origFetch(input, init);
    };
  `);
  const impCfg = join(dir, 'config.json');
  writeFileSync(impCfg, JSON.stringify({ dataDir: dir, autoRefresh: false }));
  try {
    const out = await new Promise((resolve, reject) => {
      const child = spawn(process.execPath, ['--require', preload, join(selfDir, 'server.mjs'), 'auth', 'import', '--cookie', cookieFile], {
        env: {
          ...process.env,
          GEMINI_MCP_DATA_DIR: dir,
          GEMINI_MCP_CONFIG: impCfg,
          MOCK_HTTP_ORIGIN: `https://127.0.0.1:${addr.port}`,
          NODE_EXTRA_CA_CERTS: certs.caCert,
        },
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      let stdout = '', stderr = '';
      child.stdout.on('data', d => { stdout += d; });
      child.stderr.on('data', d => { stderr += d; });
      child.on('error', reject);
      child.on('close', code => resolve({ code, stdout, stderr }));
    });
    assert.equal(out.code, 0, out.stderr);
    const saved = readAuth(dir);
    assert.equal(saved.email, 'imp@example.com');
    assert.equal(saved.updatedAt, futureTs + 1);
  } finally {
    await closeServer(srv);
  }
});

test('server authSource: autoRefresh=false hot-swap mid-poll, expired-cookie cancel stopTurn, 403 halt, reconcile auth_expired', async () => {
  const data = mkdtempSync(join(tmp, 'srv-auth-'));
  const cfgPath = join(tmp, 'srv-auth-config.json');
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
  const makeAuth = (cookie, updatedAt) => ({
    email: 'auth@example.com',
    gaiaId: '1',
    authuser: '0',
    cookie,
    bl: 'boq_test',
    apiKey: 'k',
    graphqlXsrf: 'xsrf-srv',
    uploadUrl: 'https://push.clients6.google.com/upload/',
    models: [{ id: 'cccc3333dddd4444', displayName: 'Neon', modeCategory: 'MODE_CATEGORY_PRO', modeCategoryNum: 3 }],
    updatedAt,
    authStatus: 'ok',
  });
  let seqTs = Date.now();
  writeAuth(data, makeAuth('__Secure-1PSID=v1; SAPISID=s', seqTs));

  const counts = { polls: {}, stops: [] };
  const srv = https.createServer({ key: certs.key, cert: certs.cert }, (req, res) => {
    let body = '';
    req.on('data', c => { body += c; });
    req.on('end', () => {
      const cookie = req.headers.cookie || '';
      if (req.url.includes('/graphql/xsrfToken')) {
        res.writeHead(200, { 'content-type': 'text/plain' }).end('xsrf-srv');
        return;
      }
      if (req.url.includes('/executeQuery')) {
        counts.stops.push(cookie);
        if (cookie.includes('=v2')) {
          writeAuth(data, makeAuth('__Secure-1PSID=v3; SAPISID=s', ++seqTs));
          res.writeHead(401).end('expired-v2');
          return;
        }
        const tok = JSON.parse(body || '{}')?.variables?.input?.resumeToken || '';
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify([{ data: { stopGeneration: { stopped: tok !== 'rt_unstopped' } } }]));
        return;
      }
      if (req.url.includes('/executeSubscription')) {
        const prompt = String(JSON.parse(body || '{}')?.variables?.input?.request?.query?.text || '');
        const tag = prompt.includes('[HOT_POLL]') ? 'hot' : (prompt.includes('[STOP_ROT]') ? 'stop' : (prompt.includes('[HEALTHY]') ? 'healthy' : 'p403'));
        res.writeHead(200, { 'content-type': 'application/json' });
        res.write('[' + JSON.stringify({
          data: { generate: { conversationId: `c_${tag}`, requestId: `r_${tag}`, resumeToken: `rt_${tag}`, phase: 'ROUTED' } },
        }) + ',');
        return;
      }
      if (req.url.includes('/batchexecute')) {
        const form = new URLSearchParams(body);
        const convId = JSON.parse(JSON.parse(form.get('f.req'))[0][0][1])[0];
        counts.polls[convId] = (counts.polls[convId] || 0) + 1;
        if (convId === 'c_hot') {
          if (cookie.includes('=v1')) {
            writeAuth(data, makeAuth('__Secure-1PSID=v2; SAPISID=s', ++seqTs));
            res.writeHead(401).end('expired-v1');
            return;
          }
          res.writeHead(200, { 'content-type': 'text/plain' });
          res.end(makeBatchexecute('hNvQHb', [[
            makeHnvqhbTurn({ conversationId: 'c_hot', requestId: 'r_hot', responseId: 'rc_hot', text: 'hot-swapped-ok', completeFlag: true, candStatus: 2 }),
          ]]));
          return;
        }
        if (convId === 'c_stop') {
          res.writeHead(200, { 'content-type': 'text/plain' });
          res.end(makeBatchexecute('hNvQHb', [[
            makeHnvqhbTurn({ conversationId: 'c_stop', requestId: 'r_stop', text: 'working', completeFlag: false, candStatus: 1 }),
          ]]));
          return;
        }
        if (convId === 'c_healthy') {
          res.writeHead(200, { 'content-type': 'text/plain' });
          res.end(makeBatchexecute('hNvQHb', [[
            makeHnvqhbTurn({ conversationId: 'c_healthy', requestId: 'r_healthy', text: 'healthy-after-403', completeFlag: true, candStatus: 2 }),
          ]]));
          return;
        }
        res.writeHead(403).end('PERMISSION_DENIED');
        return;
      }
      res.writeHead(404).end();
    });
  });
  const addr = await listen(srv);
  const preload = join(tmp, 'mock-preload-auth.cjs');
  writeFileSync(preload, `
    const origFetch = globalThis.fetch;
    globalThis.fetch = (input, init) => {
      const raw = typeof input === 'string' ? input : input.url;
      if (raw.startsWith('https://gemini.google.com/')) {
        const u = new URL(raw);
        return origFetch(process.env.MOCK_HTTP_ORIGIN + u.pathname + u.search, init);
      }
      return origFetch(input, init);
    };
  `);
  const client = connectMcp({
    env: {
      ...process.env,
      GEMINI_MCP_DATA_DIR: data,
      GEMINI_MCP_CONFIG: cfgPath,
      MOCK_HTTP_ORIGIN: `https://127.0.0.1:${addr.port}`,
      NODE_EXTRA_CA_CERTS: certs.caCert,
    },
    nodeArgs: ['--require', preload],
  });
  try {
    await client.rpc('initialize', { protocolVersion: '2025-11-25' });

    // 1) Mid-poll atomic auth.json swap under autoRefresh=false hot-switches seamlessly via authSource.
    const hot = await client.call('gemini_run', { cwd: ws, prompt: '[HOT_POLL]', waitMs: 5000 });
    assert.equal(hot.status, 'completed');
    assert.equal(hot.output, 'hot-swapped-ok');
    assert.equal(counts.polls.c_hot, 2);

    // 2) Cancel while in-memory auth is expired (v2 -> 401 -> atomic disk v3 -> retry stopTurn succeeds).
    const stopRun = await client.call('gemini_run', { cwd: ws, prompt: '[STOP_ROT]', waitMs: 0 });
    await until(() => readRunReadOnly(data, stopRun.sessionId, stopRun.runId)?.resumeToken === 'rt_stop', 'stopRun routed');
    const cancelled = await client.call('gemini_cancel', { sessionIds: [stopRun.sessionId] });
    assert.equal(cancelled.items[0].status, 'cancelled');
    assert.equal(cancelled.items[0].cloudStopped, true);
    assert.ok(counts.stops.some(c => c.includes('=v2')) && counts.stops.some(c => c.includes('=v3')));

    // 3) Permanent 403 on hNvQHb halts immediately with errorCode=auth_expired without poisoning other sessions.
    const p403 = await client.call('gemini_run', { cwd: ws, prompt: '[PERM_403]', waitMs: 5000 });
    assert.equal(p403.status, 'failed');
    assert.equal(p403.errorCode, 'auth_expired');
    assert.equal(counts.polls.c_p403, 1);

    const healthy = await client.call('gemini_run', { cwd: ws, prompt: '[HEALTHY]', waitMs: 5000 });
    assert.equal(healthy.status, 'completed');
    assert.equal(healthy.output, 'healthy-after-403');

    // 4) reconcileCloudStop encountering permanent 403 surfaces auth_expired instead of pending-cloud-stop.
    const stuck = { sessionId: 'g_3333000000000003', runId: 'run_3333000000000003' };
    publish(data, stuck, 'failed', {
      conversationId: 'c_reconcile_403',
      rootRequestId: 'r_rec_403',
      requestId: 'r_rec_403',
      resumeToken: 'rt_unstopped',
      cloudStopped: false,
      resumable: true,
      cwd: ws,
      model: 'neon', modeCategoryNum: 3, thinkingNum: 2, reasoningEffort: 'high',
      outputPath: join(data, 'outputs', stuck.runId + '.md'),
      startedAt: Date.now() - 2000, finishedAt: Date.now() - 1000,
    });
    const recErr = await client.call('gemini_run', { cwd: ws, sessionId: stuck.sessionId, prompt: 'retry', waitMs: 0 });
    assert.equal(recErr.code, 'auth_expired');
  } finally {
    await client.close();
    await closeServer(srv);
  }
});
