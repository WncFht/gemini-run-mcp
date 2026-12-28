import assert from 'node:assert/strict';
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
import http2 from 'node:http2';
import https from 'node:https';
import net from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { setTimeout as delay } from 'node:timers/promises';
import { after, test } from 'node:test';
import { pathToFileURL } from 'node:url';
import {
  acquireFileLock,
  bootstrapFromAgent,
  filterGoogleCookies,
  refreshAuthSingleflight,
  runAuthCli,
  writeAuth,
} from './auth.mjs';
import { prepareTurnContext, sniffBinaryMime } from './context.mjs';
import {
  AUTH_ERROR_CODES,
  MODE_CATEGORY,
  THINKING_LEVEL,
  THINKING_LEVEL_ENUM_TO_INT,
  buildWebChannelPayloads,
  buildWebUrl,
  computeActualAttribution,
  createWebChannelFrameParser,
  detectBlockingCard,
  extractFrameSnapshot,
  parseHnvqhbResponse,
  parseWebChannelHandshake,
  resolveModelAndEffort,
} from './protocol.mjs';
import { readRunReadOnly } from './run-reader.mjs';
import * as store from './store.mjs';
import {
  AuthExpiredError,
  H2Pool,
  clearScottyCache,
  configureProxy,
  executeTurn,
  scottyUpload,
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
  userPrompts = ['user prompt'],
  text = 'ok',
  completeFlag = true,
  candStatus = 2,
  modelAttributionName = 'Gemini Test',
  modeCatNum = 3,
  thinkingNum = 2,
  slug = 'test-slug',
  thoughtText = '',
  blockingCard = null,
} = {}) {
  const cand = [];
  cand[0] = responseId;
  cand[1] = [text];
  cand[8] = candStatus === null ? null : [candStatus];
  if (blockingCard) cand[12] = blockingCard;
  if (thoughtText) cand[37] = [[thoughtText]];
  const t3 = [];
  t3[0] = [cand];
  t3[9] = completeFlag;
  t3[21] = modelAttributionName;
  t3[24] = modeCatNum;
  t3[25] = thinkingNum;
  t3[31] = slug;
  const turn = [];
  turn[0] = [conversationId, requestId];
  turn[1] = parentRequestId ? [conversationId, parentRequestId, parentResponseId] : null;
  turn[2] = [userPrompts];
  turn[3] = t3;
  return turn;
}

function frameChunk(entries) {
  const json = JSON.stringify(entries);
  return `${json.length}\n${json}\n`;
}

function eventEntry(aid, payloadObj) {
  return [aid, [{ event: { payloadJson: JSON.stringify(payloadObj) } }]];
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

const transportUrl = pathToFileURL(join(selfDir, 'transport.mjs')).href;

function runTlsSubprocess(script, extraEnv = {}) {
  const file = join(tmp, `tls-sub-${Date.now()}-${Math.random().toString(16).slice(2)}.mjs`);
  writeFileSync(file, script.replaceAll("'./transport.mjs'", JSON.stringify(transportUrl)));
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [file], {
      cwd: selfDir,
      env: { ...process.env, NODE_EXTRA_CA_CERTS: certs.caCert, ...extraEnv },
      stdio: ['ignore', 'pipe', 'pipe'],
      timeout: 30000,
    });
    let stdout = '', stderr = '';
    child.stdout.setEncoding('utf8').on('data', d => { stdout += d; });
    child.stderr.setEncoding('utf8').on('data', d => { stderr += d; });
    child.once('error', reject);
    child.once('close', code => {
      rmSync(file, { force: true });
      if (code === 0) resolve({ stdout, stderr });
      else reject(new Error(`Subprocess exited ${code}\nSTDOUT:\n${stdout}\nSTDERR:\n${stderr}`));
    });
  });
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

test('protocol: WebChannel frame parser handles split UTF-8/emoji, bad JSON, maxFrameBytes, frame kinds, canned prefix', () => {
  const parser = createWebChannelFrameParser({ maxFrameBytes: 4096 });
  const text = '你好世界🦊🚀';
  const raw = Buffer.from(frameChunk([
    [1, ['noop']],
    [2, ['c', 'sid-xyz']],
    eventEntry(3, { data: { generate: { phase: 'STREAMING', turn: { response: { modelResponses: [{ markdownResponse: text }] } } } } }),
    [4, [{ sessionResponse: { reconnect: {} } }]],
    [5, ['stop']],
    [6, ['close']],
    [7, [{ complete: {} }]],
    [8, [{ sessionResponse: { disconnectConfirmed: true } }]],
  ]), 'utf8');
  const zhPos = raw.indexOf(Buffer.from('界'));
  const emojiPos = raw.indexOf(Buffer.from('🦊'));
  // Split right inside both the 3-byte CJK character and the 4-byte emoji.
  const chunks = [
    raw.subarray(0, zhPos + 1),
    raw.subarray(zhPos + 1, zhPos + 2),
    raw.subarray(zhPos + 2, emojiPos + 2),
    raw.subarray(emojiPos + 2, emojiPos + 3),
    raw.subarray(emojiPos + 3),
  ];
  const parsed = chunks.flatMap(c => parser.push(c)).concat(parser.end());
  assert.deepEqual(parsed.map(f => f.kind), ['noop', 'session', 'event', 'reconnect', 'stop', 'close', 'complete', 'complete']);
  assert.equal(parsed[1].sid, 'sid-xyz');
  assert.equal(extractFrameSnapshot(parsed[2].event).text, text);

  // Malformed JSON line followed by valid frame, plus maxFrameBytes overflow recovery.
  const p2 = createWebChannelFrameParser({ maxFrameBytes: 120 });
  const mixed = [
    '[1, broken json\n',
    frameChunk([eventEntry(10, { data: { generate: { phase: 'STREAMING', turn: { response: { modelResponses: [{ markdownResponse: 'x'.repeat(200) }] } } } } })]),
    frameChunk([[11, ['noop']]]),
    '[' + 'a'.repeat(160) + '\n',
    frameChunk([[12, [{ complete: {} }]]]),
  ].join('');
  const out2 = p2.push(Buffer.from(mixed)).concat(p2.end());
  assert.deepEqual(out2.map(f => [f.kind, f.aid]), [['noop', 11], ['complete', 12]]);

  // Canned prefix stripping (mid-stream hides canned-only; final preserves if nothing else).
  const canned = "I'm having a hard time fulfilling your request. Can I help you with something else instead? Real answer.";
  assert.equal(
    extractFrameSnapshot({ data: { generate: { phase: 'STREAMING', turn: { response: { modelResponses: [{ markdownResponse: canned }] } } } } }).text,
    'Real answer.',
  );
  const cannedOnly = "I seem to be encountering an error. Can I try something else for you?";
  assert.equal(
    extractFrameSnapshot({ data: { generate: { phase: 'STREAMING', turn: { response: { modelResponses: [{ markdownResponse: cannedOnly }] } } } } }).text,
    '',
  );
  assert.equal(
    extractFrameSnapshot({ data: { generate: { phase: 'COMPLETED', turn: { response: { finalResponse: true, modelResponses: [{ markdownResponse: cannedOnly }] } } } } }).text,
    cannedOnly,
  );

  // Handshake parser extracts sid and server-negotiated heartbeatMs; remyModelThoughtSummary.text populates thoughtHeaders.
  assert.deepEqual(parseWebChannelHandshake('51\n[[0,["c","sid-hb","",8,15,30000]]]\n'), { sid: 'sid-hb', heartbeatMs: 30000 });
  assert.deepEqual(parseWebChannelHandshake('20\n[[0,["c","sid-only"]]]\n'), { sid: 'sid-only', heartbeatMs: null });
  const thSnap = extractFrameSnapshot({
    data: { generate: { phase: 'STREAMING', turn: { response: { statusUpdateResponses: [{ remyProcessingState: { remyModelThoughtSummary: { text: 'Planning table comparison' } } }] } } } },
  });
  assert.deepEqual(thSnap.thoughtHeaders, ['Planning table comparison']);
  const pld = buildWebChannelPayloads({ prompt: 'hi', auth: { cookie: '', authuser: '0', apiKey: 'k' }, modelSpec: { modeCategoryNum: 3, modeCategory: 'MODE_CATEGORY_PRO', thinkingNum: 2, thinkingLevel: 'THINKING_LEVEL_EXTENDED', modeId: '' } });
  const req0 = JSON.parse(new URLSearchParams(pld.forwardBody).get('req0___data__'));
  assert.deepEqual(req0.sessionRequest.initialRequest.sessionStart.bard.requestTemplate.clientCapabilities, ['MULTI_MODE_PICKER']);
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
  const chained = parseHnvqhbResponse(chainResp, { targetReqId: 'r_user' }).turn;
  assert.equal(chained.requestId, 'r_sys2');
  assert.equal(chained.responseId, 'rc_sys2');
  assert.equal(chained.text, 'final-synthesis');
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
    errs.length = 0;
    assert.equal(await runAuthCli(['refresh', '--authuser', '2'], { dataDir: dir }), 1);
    assert.match(errs.join('\n'), /No CDP profile/);
  } finally {
    console.error = origErr;
  }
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
    assert.equal(proxyHits, 1, 'http.get should route through global proxy');

    const off = configureProxy('');
    assert.equal(off.proxy, '');
    const r2 = await httpGetRaw(`http://127.0.0.1:${tAddr.port}/`);
    assert.equal(r2, 'direct-ok');
    assert.equal(proxyHits, 1, 'reset should restore direct connection');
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

test('transport: CONNECT proxy auth, H2Pool GOAWAY drain, closeAll force, pre-abort, NO_PROXY IPv6', async () => {
  const script = String.raw`
import assert from 'node:assert/strict';
import http from 'node:http';
import http2 from 'node:http2';
import net from 'node:net';
import { readFileSync } from 'node:fs';
import { configureProxy, H2Pool } from './transport.mjs';

const key = readFileSync(process.env.TEST_KEY);
const cert = readFileSync(process.env.TEST_CERT);

let h2Reqs = 0;
let proxyAuthHeaders = [];
let proxyHits = 0;

const h2 = http2.createSecureServer({ key, cert });
const seenSessions = new Set();
h2.on('stream', (stream, hdrs) => {
  seenSessions.add(stream.session);
  const idx = ++h2Reqs;
  if (hdrs[':path'] === '/goaway') {
    stream.respond({ ':status': 200 });
    setTimeout(() => stream.session.goaway(0), 20);
    setTimeout(() => stream.end('drained-' + idx), 80);
  } else {
    stream.respond({ ':status': 200 });
    stream.end('ok-' + idx);
  }
});
await new Promise(r => h2.listen(0, '127.0.0.1', r));
const h2Port = h2.address().port;

const proxy = http.createServer();
proxy.on('connect', (req, clientSock, head) => {
  proxyHits++;
  proxyAuthHeaders.push(req.headers['proxy-authorization'] || '');
  const expected = 'Basic ' + Buffer.from('alice:s3cr3t').toString('base64');
  if (req.headers['proxy-authorization'] !== expected) {
    clientSock.end('HTTP/1.1 407 Proxy Authentication Required\r\n\r\n');
    return;
  }
  const [host, port] = req.url.split(':');
  const upstream = net.connect(Number(port), host, () => {
    clientSock.write('HTTP/1.1 200 Connection Established\r\n\r\n');
    if (head?.length) upstream.write(head);
    upstream.pipe(clientSock);
    clientSock.pipe(upstream);
  });
  upstream.on('error', () => clientSock.destroy());
  clientSock.on('error', () => upstream.destroy());
});
await new Promise(r => proxy.listen(0, '127.0.0.1', r));
const proxyPort = proxy.address().port;

const pool = new H2Pool();
try {
  // 1) Proxy CONNECT with Basic auth + GOAWAY draining: in-flight finishes, next request uses new session.
  configureProxy('http://alice:s3cr3t@127.0.0.1:' + proxyPort);
  const origin = 'https://127.0.0.1:' + h2Port;
  const a1 = await pool.acquire(origin);
  const p1 = new Promise((resolve, reject) => {
    const r = a1.session.request({ ':path': '/goaway' });
    let d = '';
    r.on('data', c => d += c);
    r.on('end', () => resolve(d));
    r.on('error', reject);
    r.end();
  });
  await new Promise(r => setTimeout(r, 45));
  const a2 = await pool.acquire(origin);
  assert.notEqual(a2.session, a1.session, 'new acquire after GOAWAY should open a fresh session');
  const p2 = new Promise((resolve, reject) => {
    const r = a2.session.request({ ':path': '/fresh' });
    let d = '';
    r.on('data', c => d += c);
    r.on('end', () => resolve(d));
    r.on('error', reject);
    r.end();
  });
  assert.equal(await p1, 'drained-1');
  assert.equal(await p2, 'ok-2');
  a1.release();
  a2.release();
  assert.equal(proxyHits, 2);
  assert.equal(proxyAuthHeaders[0], 'Basic ' + Buffer.from('alice:s3cr3t').toString('base64'));

  // 2) NO_PROXY with IPv6 [::1]:8080 bypasses an unreachable proxy.
  let v6Port = 0;
  const h2v6 = http2.createSecureServer({ key, cert });
  h2v6.on('stream', s => { s.respond({ ':status': 200 }); s.end('v6'); });
  try {
    await new Promise((res, rej) => { h2v6.once('error', rej); h2v6.listen(0, '::1', res); });
    v6Port = h2v6.address().port;
  } catch { /* IPv6 unavailable */ }
  if (v6Port) {
    process.env.NO_PROXY = '[::1]:8080';
    configureProxy('http://127.0.0.1:1');
    const a6 = await pool.acquire('https://[::1]:' + v6Port);
    const v6Body = await new Promise((resolve, reject) => {
      const r = a6.session.request({ ':path': '/' });
      let d = '';
      r.on('data', c => d += c);
      r.on('end', () => resolve(d));
      r.on('error', reject);
      r.end();
    });
    a6.release();
    assert.equal(v6Body, 'v6');
  }
  h2v6.close();

  // 3) closeAll({ force: true }) destroys active sessions and blocks future acquires.
  pool.closeAll({ force: true });
  await assert.rejects(() => pool.acquire(origin), /closed/);
} finally {
  configureProxy('');
  h2.close();
  proxy.close();
}
`;
  const keyPath = join(tmp, 'certs', 'server.key');
  const certPath = join(tmp, 'certs', 'server.pem');
  await runTlsSubprocess(script, { TEST_KEY: keyPath, TEST_CERT: certPath });
});

test('transport: executeTurn push + protocol-heartbeat reconcile, stalled stream recovery, reconnects, 1061, terminate policy', async () => {
  const script = String.raw`
import assert from 'node:assert/strict';
import http from 'node:http';
import http2 from 'node:http2';
import { readFileSync } from 'node:fs';
import { AuthExpiredError, H2Pool, executeTurn } from './transport.mjs';

const key = readFileSync(process.env.TEST_KEY);
const cert = readFileSync(process.env.TEST_CERT);

const frame = entries => { const j = JSON.stringify(entries); return j.length + '\n' + j + '\n'; };
const ev = (aid, obj) => [aid, [{ event: { payloadJson: JSON.stringify(obj) } }]];
const makeBatch = (rpcId, payload) => {
  const f = JSON.stringify([['wrb.fr', rpcId, JSON.stringify(payload), null, null, null, 'generic']]);
  return ")]}'\n\n" + f.length + '\n' + f + '\n';
};
const makeTurn = ({ conversationId = 'c_1', requestId = 'r_1', responseId = 'rc_1', parentRequestId = '', userPrompts = ['p'], text = '', completeFlag = false, candStatus = 1 } = {}) => {
  const t3 = new Array(32).fill(null);
  const cand = new Array(38).fill(null);
  cand[0] = responseId; cand[1] = [text]; cand[8] = [candStatus];
  t3[0] = [cand]; t3[9] = completeFlag; t3[24] = 3; t3[25] = 2;
  return [[conversationId, requestId], parentRequestId ? [conversationId, parentRequestId] : [], [userPrompts], t3];
};

let scenario = '';
let stats = {};
let hnvqhbReply = () => makeBatch('hNvQHb', [[]]);

const httpSrv = http.createServer((req, res) => {
  req.resume();
  req.on('end', () => {
    stats.hnvqhbCalls = (stats.hnvqhbCalls || 0) + 1;
    res.writeHead(200, { 'content-type': 'text/plain' });
    res.end(hnvqhbReply(stats.hnvqhbCalls));
  });
});
await new Promise(r => httpSrv.listen(0, '127.0.0.1', r));
const origin = 'http://127.0.0.1:' + httpSrv.address().port;

const server = http2.createSecureServer({ key, cert });
server.on('stream', (stream, hdrs) => {
  const url = new URL(hdrs[':path'], 'https://localhost');
  const method = hdrs[':method'];
  let body = '';
  stream.on('data', c => { body += c; });
  stream.on('end', () => {
    if (url.searchParams.get('TYPE') === 'terminate') {
      stats.terminates = (stats.terminates || 0) + 1;
      stream.respond({ ':status': 200 });
      stream.end('ok');
      return;
    }
    if (method === 'POST' && url.searchParams.get('RID') !== null && !url.searchParams.get('SID')) {
      stats.handshakes = (stats.handshakes || 0) + 1;
      stream.respond({ ':status': 200, 'x-http-session-id': 'gs-1' });
      // Negotiate 120ms heartbeat for fast stall-reconciliation scenarios, 30000ms otherwise.
      const hb = (scenario === 'stall-done' || scenario === 'stall-ahead') ? 120 : 30000;
      stream.end(frame([[0, ['c', 'sid-1', '', 8, 15, hb]]]));
      return;
    }
    if (method === 'GET' && url.searchParams.get('RID') === 'rpc') {
      const attempt = Number(url.searchParams.get('t'));
      stats.backAttempts = (stats.backAttempts || 0) + 1;
      if (scenario === 'back-500') {
        stream.respond({ ':status': 500 });
        stream.end('boom');
        return;
      }
      if (scenario === 'fwd-500') {
        stream.respond({ ':status': 200 });
        stream.on('close', () => { stats.backClosedOnFwd500 = true; });
        return;
      }
      if (scenario === 'reconnect-10') {
        stream.respond({ ':status': 200 });
        if (attempt <= 10) {
          stream.write(frame([
            ev(attempt * 2 - 1, { data: { generate: { conversationId: 'c_rc', requestId: 'r_rc', phase: 'STREAMING' } } }),
            [attempt * 2, [{ sessionResponse: { reconnect: {} } }]],
          ]));
          stream.end();
        } else {
          stream.end(frame([
            ev(21, { data: { generate: { conversationId: 'c_rc', requestId: 'r_rc', phase: 'COMPLETED', turn: { response: { modelResponses: [{ markdownResponse: 'after-10' }] } } } } }),
            [22, [{ complete: {} }]],
          ]));
        }
        return;
      }
      if (scenario === 'reconnect-only') {
        stream.respond({ ':status': 200 });
        if (attempt === 1) {
          stream.end(frame([
            ev(1, { data: { generate: { conversationId: 'c_ro', requestId: 'r_ro', phase: 'STREAMING' } } }),
            [2, [{ sessionResponse: { reconnect: {} } }]],
          ]));
        } else {
          stream.end();
        }
        return;
      }
      if (scenario === 'err-1061') {
        stream.respond({ ':status': 200 });
        stream.end(frame([
          ev(1, { errors: [{ code: 1061, message: 'unauth' }], data: { generate: { conversationId: 'c_x', requestId: 'r_x', phase: 'FAILED' } } }),
        ]));
        return;
      }
      if (scenario === 'empty-failed' || scenario === 'empty-stopped') {
        const phase = scenario === 'empty-failed' ? 'FAILED' : 'STOPPED';
        stream.respond({ ':status': 200 });
        stream.end(frame([
          ev(1, { data: { generate: { conversationId: 'c_term', requestId: 'r_term', phase } } }),
        ]));
        return;
      }
      if (scenario === 'hang-cancel' || scenario === 'hang-shutdown') {
        stream.respond({ ':status': 200 });
        stream.write(frame([ev(1, { data: { generate: { conversationId: 'c_h', requestId: 'r_h', phase: 'STREAMING' } } })]));
        return;
      }
      if (scenario === 'stall-done' || scenario === 'stall-ahead') {
        // Emit partial text then stall with periodic noop heartbeats (never sends terminal frame).
        stream.respond({ ':status': 200 });
        stream.write(frame([
          ev(1, { data: { generate: { conversationId: 'c_st', requestId: 'r_st', phase: 'STREAMING', turn: { response: { modelResponses: [{ markdownResponse: 'partial-2k' }] } } } } }),
        ]));
        const iv = setInterval(() => {
          if (stream.closed || stream.destroyed) return clearInterval(iv);
          try { stream.write(frame([[2, ['noop']]])); } catch { clearInterval(iv); }
        }, 40);
        stream.on('close', () => { clearInterval(iv); stats.stalledStreamClosed = true; });
        return;
      }
      return;
    }
    if (method === 'POST' && url.searchParams.get('SID')) {
      stats.forwards = (stats.forwards || 0) + 1;
      if (scenario === 'fwd-500') {
        stream.respond({ ':status': 500 });
        stream.end('forward failed');
        return;
      }
      stream.respond({ ':status': 200 });
      stream.end('ok');
      return;
    }
    stream.respond({ ':status': 404 }).end();
  });
});
await new Promise(r => server.listen(0, '127.0.0.1', r));
const paHost = 'https://127.0.0.1:' + server.address().port;
const auth = { cookie: '__Secure-1PSID=test; SAPISID=sap', authuser: '0', apiKey: 'k', bl: 'boq_test', paHost };
const modelSpec = { modeCategoryNum: 3, modeCategory: 'MODE_CATEGORY_PRO', thinkingNum: 2, thinkingLevel: 'THINKING_LEVEL_EXTENDED', modeId: '' };
const pool = new H2Pool();

try {
  // 0) Pre-aborted signal makes zero requests.
  stats = {};
  const pre = new AbortController();
  pre.abort('cancel');
  await assert.rejects(() => executeTurn(pool, auth, { prompt: 'hi', modelSpec, origin, signal: pre.signal }));
  assert.equal(stats.handshakes || 0, 0);

  // 1) Backchannel non-200 prevents forward POST.
  scenario = 'back-500'; stats = {};
  await assert.rejects(() => executeTurn(pool, auth, { prompt: 'hi', modelSpec, origin }), /backchannel HTTP 500/);
  assert.equal(stats.forwards || 0, 0);

  // 2) Forward 500 immediately aborts backchannel.
  scenario = 'fwd-500'; stats = {};
  await assert.rejects(() => executeTurn(pool, auth, { prompt: 'hi', modelSpec, origin }), /forward HTTP 500/);
  for (let i = 0; i < 20 && !stats.backClosedOnFwd500; i++) await new Promise(r => setTimeout(r, 10));
  assert.equal(stats.backClosedOnFwd500, true);

  // 3) >8 reconnects (10 reconnects) complete cleanly with zero hNvQHb calls.
  scenario = 'reconnect-10'; stats = {};
  const rc10 = await executeTurn(pool, auth, { prompt: 'hi', modelSpec, origin });
  assert.equal(stats.backAttempts, 11);
  assert.equal(rc10.text, 'after-10');
  assert.equal(rc10.done, true);
  assert.equal(stats.hnvqhbCalls || 0, 0);
  assert.equal(stats.terminates || 0, 0);

  // 4) reconnect + consecutive empty EOFs seamlessly reconcile via hNvQHb.
  scenario = 'reconnect-only'; stats = {};
  hnvqhbReply = () => makeBatch('hNvQHb', [[makeTurn({ conversationId: 'c_ro', requestId: 'r_ro', responseId: 'rc_ro', text: 'reconciled-after-eof', completeFlag: true, candStatus: 2 })]]);
  const ro = await executeTurn(pool, auth, { prompt: 'hi', modelSpec, origin });
  assert.equal(ro.done, true);
  assert.equal(ro.text, 'reconciled-after-eof');
  assert.equal(stats.backAttempts, 3);
  assert.equal(stats.hnvqhbCalls, 1);

  // 5) code=1061 in same frame as conversationId/requestId throws AuthExpiredError and does NOT call onRouted.
  scenario = 'err-1061'; stats = {};
  let routedCalled = false;
  await assert.rejects(
    () => executeTurn(pool, auth, { prompt: 'hi', modelSpec, origin }, { onRouted: () => { routedCalled = true; } }),
    AuthExpiredError,
  );
  assert.equal(routedCalled, false);

  // 6) abort('shutdown') must NOT send TYPE=terminate; abort('cancel') MUST send TYPE=terminate.
  scenario = 'hang-shutdown'; stats = {};
  const acShut = new AbortController();
  const rShut = await executeTurn(pool, auth, { prompt: 'hi', modelSpec, origin, signal: acShut.signal }, {
    onRouted: () => acShut.abort('shutdown'),
  });
  assert.equal(rShut.aborted, true);
  assert.equal(stats.terminates || 0, 0);

  scenario = 'hang-cancel'; stats = {};
  const acCan = new AbortController();
  const rCan = await executeTurn(pool, auth, { prompt: 'hi', modelSpec, origin, signal: acCan.signal }, {
    onRouted: () => acCan.abort('cancel'),
  });
  assert.equal(rCan.aborted, true);
  assert.equal(stats.terminates, 1);

  // 7) Explicit FAILED / STOPPED with empty text must NOT reconcile via hNvQHb.
  for (const [sc, phase] of [['empty-failed', 'FAILED'], ['empty-stopped', 'STOPPED']]) {
    scenario = sc; stats = {};
    const res = await executeTurn(pool, auth, { prompt: 'hi', modelSpec, origin });
    assert.equal(res.phase, phase);
    assert.equal(res.text, '');
    assert.equal(stats.hnvqhbCalls || 0, 0);
  }

  // 8) Mid-stream silent hang (noop only after partial text) reconciles at handshake-negotiated heartbeat (120ms),
  //    recovers full cloud answer without waiting for timeoutMs and without sending TYPE=terminate.
  scenario = 'stall-done'; stats = {};
  hnvqhbReply = () => makeBatch('hNvQHb', [[makeTurn({ conversationId: 'c_st', requestId: 'r_st', responseId: 'rc_st', text: 'full-18k-answer', completeFlag: true, candStatus: 2 })]]);
  const t0 = Date.now();
  const rStall = await executeTurn(pool, auth, { prompt: 'hi', modelSpec, origin, timeoutMs: 30_000 });
  assert.equal(rStall.done, true);
  assert.equal(rStall.timedOut, false);
  assert.equal(rStall.text, 'full-18k-answer');
  assert.ok(Date.now() - t0 < 3000, 'should recover at heartbeat, not wait for 30s timeout');
  assert.equal(stats.terminates || 0, 0);
  for (let i = 0; i < 20 && !stats.stalledStreamClosed; i++) await new Promise(r => setTimeout(r, 10));
  assert.equal(stats.stalledStreamClosed, true);

  // 9) Mid-stream stale WebChannel where cloud is already ahead on a system continuation turn drops wedged stream
  //    and completes via reconcile loop without TYPE=terminate.
  scenario = 'stall-ahead'; stats = {};
  hnvqhbReply = n => n === 1
    ? makeBatch('hNvQHb', [[
        makeTurn({ conversationId: 'c_st', requestId: 'r_sys', responseId: 'rc_sys', parentRequestId: 'r_st', userPrompts: [], text: 'partial-2k-plus-more', completeFlag: false, candStatus: 1 }),
        makeTurn({ conversationId: 'c_st', requestId: 'r_st', responseId: 'rc_st', text: '', completeFlag: true, candStatus: 2 }),
      ]])
    : makeBatch('hNvQHb', [[
        makeTurn({ conversationId: 'c_st', requestId: 'r_sys', responseId: 'rc_sys', parentRequestId: 'r_st', userPrompts: [], text: 'complete-from-continuation', completeFlag: true, candStatus: 2 }),
        makeTurn({ conversationId: 'c_st', requestId: 'r_st', responseId: 'rc_st', text: '', completeFlag: true, candStatus: 2 }),
      ]]);
  const rAhead = await executeTurn(pool, auth, { prompt: 'hi', modelSpec, origin, timeoutMs: 30_000 });
  assert.equal(rAhead.done, true);
  assert.equal(rAhead.requestId, 'r_sys');
  assert.equal(rAhead.text, 'complete-from-continuation');
  assert.equal(stats.terminates || 0, 0);
  for (let i = 0; i < 20 && !stats.stalledStreamClosed; i++) await new Promise(r => setTimeout(r, 10));
  assert.equal(stats.stalledStreamClosed, true);
} finally {
  pool.closeAll({ force: true });
  server.close();
  httpSrv.close();
}
`;
  await runTlsSubprocess(script, {
    TEST_KEY: join(tmp, 'certs', 'server.key'),
    TEST_CERT: join(tmp, 'certs', 'server.pem'),
  });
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
  const pool = new H2Pool();
  try {
    const done = await executeTurn(pool, auth, {
      takeover: true,
      identifiers: { conversationId: 'c_1234567890abcdef', requestId: 'r_target' },
      modelSpec: { modeCategoryNum: 3, thinkingNum: 2 },
      timeoutMs: 15_000,
      heartbeatMs: 100,
      origin,
    });
    assert.equal(done.done, true);
    assert.equal(done.text, 'done-answer');
    assert.deepEqual(seenLimits, [10, 10]);
    assert.equal(done.actual.downgraded, false);

    mode = 'http-401';
    await assert.rejects(
      () => executeTurn(pool, auth, { takeover: true, identifiers: { conversationId: 'c_1', requestId: 'r_1' }, timeoutMs: 5000, heartbeatMs: 100, origin }),
      AuthExpiredError,
    );
    mode = 'wrb-7';
    await assert.rejects(
      () => executeTurn(pool, auth, { takeover: true, identifiers: { conversationId: 'c_1', requestId: 'r_1' }, timeoutMs: 5000, heartbeatMs: 100, origin }),
      AuthExpiredError,
    );

    // Empty terminal parent waits one heartbeatMs for a delayed system continuation child,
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
    const recovered = await executeTurn(pool, auth, {
      takeover: true,
      identifiers: { conversationId: 'c_grace', requestId: 'r_p' },
      timeoutMs: 10_000,
      heartbeatMs: 500,
      origin,
    });
    assert.equal(recovered.done, true);
    assert.equal(recovered.emptyResponse, false);
    assert.equal(recovered.requestId, 'r_sys');
    assert.equal(recovered.text, 'recovered-from-system-turn');

    mode = 'grace-empty';
    const emptyDone = await executeTurn(pool, auth, {
      takeover: true,
      identifiers: { conversationId: 'c_empty', requestId: 'r_empty' },
      timeoutMs: 10_000,
      heartbeatMs: 80,
      origin,
    });
    assert.equal(emptyDone.done, true);
    assert.equal(emptyDone.emptyResponse, true);
    assert.equal(emptyDone.text, '');
  } finally {
    pool.closeAll({ force: true });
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

test('server integration: MCP stdio, aliases, full-slot hNvQHb takeover, cancel (local + cross-window), parent coord inheritance, SIGTERM', async () => {
  const data = mkdtempSync(join(tmp, 'srv-data-'));
  const cfgPath = join(tmp, 'srv-config.json');
  writeFileSync(cfgPath, JSON.stringify({
    dataDir: data,
    maxConcurrent: 2,
    defaultModel: 'neon',
    defaultReasoningEffort: 'high',
    featureMode: 'remy',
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
    paHost: 'https://geminiweb-pa.clients6.google.com',
    uploadUrl: 'https://push.clients6.google.com/upload/',
    models: [
      { id: 'cccc3333dddd4444', displayName: 'Neon', modeCategory: 'MODE_CATEGORY_PRO', modeCategoryNum: 3 },
      { id: 'eeee5555ffff6666', displayName: 'Helium', modeCategory: 'MODE_CATEGORY_FAST', modeCategoryNum: 1 },
    ],
    updatedAt: Date.now(),
    authStatus: 'ok',
  });

  // Shared mock cloud state over HTTPS + HTTP/2.
  const cloud = {
    terminates: [],
    capturedRequests: [],
    hnvqhbTexts: new Map(), // requestId -> text
    turnCounter: 0,
  };
  const frame = entries => { const j = JSON.stringify(entries); return `${j.length}\n${j}\n`; };
  const ev = (aid, obj) => [aid, [{ event: { payloadJson: JSON.stringify(obj) } }]];

  const mockH2 = http2.createSecureServer({ key: certs.key, cert: certs.cert });
  const sidToBehavior = new Map();
  mockH2.on('stream', (stream, hdrs) => {
    const url = new URL(hdrs[':path'], 'https://localhost');
    const method = hdrs[':method'];
    let body = '';
    stream.on('data', c => { body += c; });
    stream.on('end', () => {
      if (url.searchParams.get('TYPE') === 'terminate') {
        cloud.terminates.push(url.searchParams.get('SID'));
        stream.respond({ ':status': 200 });
        stream.end('ok');
        return;
      }
      if (method === 'POST' && url.searchParams.get('RID') !== null && !url.searchParams.get('SID')) {
        const sid = `sid-${++cloud.turnCounter}`;
        stream.respond({ ':status': 200, 'x-http-session-id': `gs-${sid}` });
        stream.end(frame([[0, ['c', sid]]]));
        return;
      }
      if (method === 'POST' && url.searchParams.get('SID')) {
        const sid = url.searchParams.get('SID');
        const form = new URLSearchParams(body);
        const req1 = JSON.parse(form.get('req1___data__') || '{}');
        const vars = JSON.parse(req1?.start?.variablesJson || '{}');
        const reqObj = vars?.input?.request || {};
        const prompt = String(reqObj?.query?.text || '');
        cloud.capturedRequests.push({ sid, prompt, identifiers: reqObj.identifiers || {} });
        const b = sidToBehavior.get(sid);
        if (b) b.onForward(reqObj);
        stream.respond({ ':status': 200 });
        stream.end('ok');
        return;
      }
      if (method === 'GET' && url.searchParams.get('RID') === 'rpc') {
        const sid = url.searchParams.get('SID');
        stream.respond({ ':status': 200 });
        let reqObj = null;
        const respondReady = () => {
          const prompt = String(reqObj?.query?.text || '');
          const n = cloud.capturedRequests.length;
          if (prompt.includes('[HANG_UNROUTED]')) {
            // Keep open without sending conversationId/requestId.
            stream.write(frame([[1, ['noop']]]));
            return;
          }
          if (prompt.includes('[FAIL_UNROUTED]')) {
            stream.end(frame([ev(1, { errors: [{ code: 500, message: 'boom-before-route' }] })]));
            return;
          }
          if (prompt.includes('[HANG_ROUTED]')) {
            stream.write(frame([
              ev(1, { data: { generate: { conversationId: `c_hang_${sid}`, requestId: `r_hang_${sid}`, phase: 'STREAMING' } } }),
            ]));
            return;
          }
          const convId = reqObj?.identifiers?.conversationId || 'c_conv_inherit_1';
          const reqId = `r_turn_${sid}`;
          const respId = `rc_turn_${sid}`;
          stream.end(frame([
            ev(1, {
              data: {
                generate: {
                  conversationId: convId,
                  requestId: reqId,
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
            }),
            [2, [{ complete: {} }]],
          ]));
        };
        sidToBehavior.set(sid, { onForward: r => { reqObj = r; respondReady(); } });
        return;
      }
      stream.respond({ ':status': 404 }).end();
    });
  });
  const h2Addr = await listen(mockH2);

  const mockHttp = https.createServer({ key: certs.key, cert: certs.cert }, (req, res) => {
    let body = '';
    req.on('data', c => { body += c; });
    req.on('end', () => {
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
    const http2 = require('node:http2');
    const origConnect = http2.connect.bind(http2);
    http2.connect = (authority, opts, listener) => {
      const s = String(authority);
      if (s.includes('geminiweb-pa.clients6.google.com')) {
        return origConnect(process.env.MOCK_H2_ORIGIN, opts, listener);
      }
      return origConnect(authority, opts, listener);
    };
    require('node:module').syncBuiltinESMExports();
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
    MOCK_H2_ORIGIN: `https://127.0.0.1:${h2Addr.port}`,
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
      return s1?.requestId && s2?.requestId;
    }, 'both slots routed');
    const denied = await a.call('gemini_run', { cwd: ws, prompt: 'overflow', waitMs: 0 });
    assert.equal(denied.code, 'capacity-full');

    const deadTarget = { sessionId: 'g_dead000000000001', runId: 'run_dead000000000001' };
    cloud.hnvqhbTexts.set('r_dead_takeover', 'recovered-at-full-capacity');
    publish(data, deadTarget, 'running', {
      ownerPid: 99999999,
      conversationId: 'c_dead_conv',
      requestId: 'r_dead_takeover',
      responseId: '',
      model: 'neon',
      modeCategoryNum: 3,
      thinkingNum: 2,
      reasoningEffort: 'high',
      featureMode: 'remy',
      timeoutMs: 10_000,
      outputPath: join(data, 'outputs', deadTarget.runId + '.md'),
      startedAt: Date.now() - 500,
    });
    const taken = await a.call('gemini_wait', { targets: [deadTarget], waitMs: 5000 });
    assert.equal(taken.waitExpired, false);
    assert.equal(taken.items[0].status, 'completed');
    assert.equal(taken.items[0].output, 'recovered-at-full-capacity');

    // 3) gemini_cancel: local cancel + cross-window abort file + already-terminal without remy note.
    const cLocal = await a.call('gemini_cancel', { sessionIds: [h1.sessionId] });
    assert.equal(cLocal.items[0].status, 'cancelled');
    assert.ok(cLocal.items[0].note);
    await until(() => cloud.terminates.length >= 1, 'TYPE=terminate sent');

    const cCross = await a.call('gemini_cancel', { sessionIds: [h2.sessionId] });
    assert.equal(cCross.items[0].status, 'cancelled');
    assert.ok(cCross.items[0].note);
    assert.equal(cloud.terminates.length, 2);

    const cAlready = await a.call('gemini_cancel', { sessionIds: [h1.sessionId] });
    assert.equal(cAlready.items[0].status, 'already-terminal');
    assert.ok(!('note' in cAlready.items[0]), 'already-terminal must NOT include remy note');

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

    // 5) SIGTERM graceful shutdown: unrouted -> failed; routed -> stays running + coords + ownerPid:null, no TYPE=terminate.
    const cShut = connectMcp({ env, nodeArgs });
    await cShut.rpc('initialize', { protocolVersion: '2025-11-25' });
    const termsBefore = cloud.terminates.length;
    const unrouted = await cShut.call('gemini_run', { cwd: ws, prompt: '[HANG_UNROUTED]', waitMs: 0 });
    const routed = await cShut.call('gemini_run', { cwd: ws, prompt: '[HANG_ROUTED]', waitMs: 0 });
    await until(() => readRunReadOnly(data, routed.sessionId, routed.runId)?.requestId, 'routed before SIGTERM');
    cShut.child.kill('SIGTERM');
    await cShut.closed;
    await delay(150);

    const uAfter = readRunReadOnly(data, unrouted.sessionId, unrouted.runId);
    const rAfter = readRunReadOnly(data, routed.sessionId, routed.runId);
    assert.equal(uAfter.status, 'failed');
    assert.equal(uAfter.errorCode, 'shutdown');
    assert.equal(rAfter.status, 'running');
    assert.equal(rAfter.ownerPid, null);
    assert.ok(rAfter.conversationId && rAfter.requestId);
    assert.equal(cloud.terminates.length, termsBefore, 'SIGTERM must NOT send TYPE=terminate');
  } finally {
    await a.close();
    await b.close();
    await closeServer(mockH2);
    await closeServer(mockHttp);
  }
});
