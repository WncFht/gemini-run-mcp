import { randomBytes } from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';
import {
  closeSync,
  existsSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  rmSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import http from 'node:http';
import { homedir } from 'node:os';
import { delimiter, join, resolve } from 'node:path';
import {
  MODE_CATEGORY_INT_TO_ENUM,
  PROTO,
  batchexecutePost,
  buildAgentPageUrl,
  buildRpcEndpoints,
  normalizeRpcPrefix,
} from './protocol.mjs';

const GOOGLE_COOKIE_WHITELIST = new Set([
  '__Secure-1PSID', '__Secure-3PSID', '__Secure-1PSIDTS', '__Secure-3PSIDTS',
  '__Secure-1PSIDRTS', '__Secure-3PSIDRTS', '__Secure-1PSIDCC', '__Secure-3PSIDCC',
  '__Secure-1PAPISID', '__Secure-3PAPISID', 'SAPISID', 'APISID',
  'SSID', 'HSID', 'SID', 'SIDCC', 'OSID', '__Secure-OSID', 'NID', 'AEC', 'SEARCH_SAMESITE',
]);
const CORE_COOKIE_KEYS = ['__Secure-1PSID', 'SAPISID'];
const CDP_COOKIE_URLS = [
  'https://gemini.google.com/',
  'https://accounts.google.com/',
  'https://www.google.com/',
];
const MAC_BROWSERS = [
  ['chrome', 'Google Chrome.app/Contents/MacOS/Google Chrome'],
  ['brave', 'Brave Browser.app/Contents/MacOS/Brave Browser'],
  ['edge', 'Microsoft Edge.app/Contents/MacOS/Microsoft Edge'],
  ['chromium', 'Chromium.app/Contents/MacOS/Chromium'],
  ['arc', 'Arc.app/Contents/MacOS/Arc'],
];
const LINUX_BINS = [
  'google-chrome', 'google-chrome-stable', 'chromium', 'chromium-browser', 'brave-browser', 'microsoft-edge',
];

const perlLock =
  'use Fcntl ":flock"; use Errno; open(my $f, "<&=", 3) or exit 2; exit(flock($f, LOCK_EX()|LOCK_NB()) ? 0 : ($!{EWOULDBLOCK} || $!{EAGAIN} ? 1 : 2));';

export function acquireFileLock(lockPath) {
  const fd = openSync(lockPath, 'a+', 0o600);
  const r = process.platform === 'linux'
    ? spawnSync('flock', ['-n', '3'], { stdio: ['ignore', 'ignore', 'pipe', fd] })
    : spawnSync('/usr/bin/perl', ['-e', perlLock], { stdio: ['ignore', 'ignore', 'pipe', fd] });
  if (r.status === 0) {
    let released = false;
    return () => {
      if (released) return;
      released = true;
      closeSync(fd);
    };
  }
  closeSync(fd);
  if (r.status === 1) return null;
  throw r.error || new Error(`flock failed: ${r.stderr}`);
}

export function authPaths(dataDir) {
  const dir = resolve(dataDir);
  return {
    dataDir: dir,
    authFile: join(dir, 'auth.json'),
    profileDir: join(dir, 'cdp-profile'),
    refreshLock: join(dir, 'auth.refresh.lock'),
    refreshMeta: join(dir, 'auth.refresh.meta'),
  };
}

export function atomicWriteJson(path, data, mode = 0o600) {
  const tmp = `${path}.${randomBytes(6).toString('hex')}.tmp`;
  try {
    writeFileSync(tmp, JSON.stringify(data, null, 2) + '\n', { flag: 'wx', mode });
    renameSync(tmp, path);
  } finally {
    rmSync(tmp, { force: true });
  }
}

export function readAuth(dataDir) {
  const { authFile } = authPaths(dataDir);
  try {
    return JSON.parse(readFileSync(authFile, 'utf8'));
  } catch (err) {
    if (err.code === 'ENOENT') return null;
    throw err;
  }
}

export function writeAuth(dataDir, auth) {
  const p = authPaths(dataDir);
  mkdirSync(p.dataDir, { recursive: true, mode: 0o700 });
  atomicWriteJson(p.authFile, auth, 0o600);
  return auth;
}

function parseWizGlobalData(html) {
  const m = /window\.WIZ_global_data\s*=\s*/.exec(html);
  if (!m) throw new Error('Missing window.WIZ_global_data in /agent HTML.');
  const start = m.index + m[0].length;
  let depth = 0;
  let inStr = false;
  let esc = false;
  for (let i = start; i < html.length; i++) {
    const ch = html[i];
    if (inStr) {
      if (esc) esc = false;
      else if (ch === '\\') esc = true;
      else if (ch === '"') inStr = false;
      continue;
    }
    if (ch === '"') inStr = true;
    else if (ch === '{') depth++;
    else if (ch === '}' && --depth === 0) {
      const obj = JSON.parse(html.slice(start, i + 1));
      if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
        throw new Error('WIZ_global_data is not a JSON object.');
      }
      return obj;
    }
  }
  throw new Error('Unterminated window.WIZ_global_data JSON.');
}

async function fetchModels(cookie, { bl, fSid, snlm0e, rpcPrefix, authuser, origin, timeoutMs }) {
  const { res, entries } = await batchexecutePost(
    'otAQ7b',
    '[]',
    { cookie, bl, fSid, snlm0e, rpcPrefix, authuser },
    { origin, timeoutMs },
  );
  if (!res.ok) return [];
  const models = [];
  for (const entry of entries) {
    if (entry[0] !== 'wrb.fr' || entry[1] !== 'otAQ7b' || !entry[2]) continue;
    try {
      const data = JSON.parse(entry[2]);
      const list = Array.isArray(data?.[15]) ? data[15] : [];
      for (const item of list) {
        if (!Array.isArray(item) || !item[0]) continue;
        const id = String(item[0]).trim();
        const title = String(item[1] || '').trim();
        const description = String(item[2] || '').trim();
        const modeCategoryNum = typeof item[17] === 'number' ? item[17] : 0;
        const displayName =
          description && description.length <= 24 && !description.includes('.') && title && description.toLowerCase().includes(title.toLowerCase())
            ? description
            : (title || description || id);
        models.push({
          id,
          displayName,
          modeCategory: MODE_CATEGORY_INT_TO_ENUM[modeCategoryNum] || '',
          modeCategoryNum,
        });
      }
      break;
    } catch {
      // Ignore malformed otAQ7b entry.
    }
  }
  return models;
}

export async function bootstrapFromAgent(
  cookie,
  { authuser = '0', timeoutMs = 25000, origin = PROTO.origin } = {},
) {
  const cleanCookie = String(cookie || '').trim().replace(/^cookie:\s*/i, '');
  const effOrigin = String(origin || PROTO.origin).replace(/\/+$/, '');
  const expectedHost = new URL(effOrigin).host.toLowerCase();
  const pageUrl = buildAgentPageUrl(authuser, '/agent', effOrigin);
  const res = await fetch(pageUrl, {
    headers: { Cookie: cleanCookie, 'User-Agent': PROTO.userAgent },
    redirect: 'follow',
    signal: AbortSignal.timeout(timeoutMs),
  });
  const finalHost = new URL(res.url || pageUrl).host.toLowerCase();
  if (finalHost && finalHost !== expectedHost) {
    throw new Error(`Bootstrap redirected to ${finalHost} (cookie expired or login required).`);
  }
  if (!res.ok) throw new Error(`GET ${pageUrl} failed with HTTP ${res.status}.`);
  const html = await res.text();
  const wiz = parseWizGlobalData(html);

  const bl = String(wiz.cfb2h || PROTO.defaultBl);
  const fSid = String(wiz.FdrFJe || '');
  const snlm0e = String(wiz.SNlM0e || '');
  const apiKey = String(wiz.d2zJAe || '');
  const serverToken = String(wiz.PI9WOb || '');
  const email = String(wiz.oPEP7c || '');
  const gaiaId = String(wiz.S06Grb || '');
  const resolvedAuthuser =
    (wiz.QrtxK !== undefined && wiz.QrtxK !== null && wiz.QrtxK !== '' ? String(wiz.QrtxK) : String(authuser || '0')).trim() || '0';
  const rpcPrefix = normalizeRpcPrefix(wiz.eptZe || wiz.Im6cmf || PROTO.rpcPrefix);
  const langMatch = /<html[^>]*\blang=["']([A-Za-z0-9_-]{2,16})["']/i.exec(html);
  const locale = String(wiz.TuX5cc || langMatch?.[1] || 'en-US').trim();

  const { xsrfUrl } = buildRpcEndpoints(rpcPrefix, effOrigin);
  let xsrfValid = false;
  let graphqlXsrf = '';
  try {
    const xr = await fetch(xsrfUrl, {
      headers: { Accept: 'text/plain', Cookie: cleanCookie, 'User-Agent': PROTO.userAgent },
      signal: AbortSignal.timeout(timeoutMs),
    });
    const tok = (await xr.text()).trim();
    if (xr.status === 200 && tok && !tok.startsWith('<') && !/[\r\n]/.test(tok) && tok.length <= 512) {
      xsrfValid = true;
      graphqlXsrf = tok;
    }
  } catch {
    xsrfValid = false;
  }

  // Expired cookies can still return HTTP 200 anonymous /agent HTML with 1 Auto model.
  const loggedIn = Boolean(snlm0e && (email || gaiaId) && xsrfValid);
  const models = loggedIn
    ? await fetchModels(cleanCookie, {
        bl, fSid, snlm0e, rpcPrefix, authuser: resolvedAuthuser, origin: effOrigin, timeoutMs,
      }).catch(() => [])
    : [];

  return {
    email,
    gaiaId,
    authuser: resolvedAuthuser,
    cookie: cleanCookie,
    bl,
    apiKey,
    serverToken,
    fSid,
    snlm0e,
    rpcPrefix,
    uploadUrl: String(wiz.h1eoVe || PROTO.uploadUrl).trim(),
    uploadFeed: String(wiz.qKIAYe || PROTO.uploadFeed).trim(),
    uploadPctx: String(wiz.Ylro7b || PROTO.uploadPctx).trim(),
    gqlSignature: PROTO.gqlSignature,
    graphqlXsrf,
    xsrfValid,
    locale,
    models,
    updatedAt: Date.now(),
    authStatus: loggedIn ? 'ok' : 'expired',
  };
}

export function findChromiumBinary(hint = '') {
  const raw = String(hint || '').trim();
  if (raw && (raw.includes('/') || raw.includes('\\'))) {
    const p = resolve(raw.replace(/^~(?=\/|$)/, homedir()));
    if (!existsSync(p)) throw new Error(`Browser binary not found: ${raw}`);
    return p;
  }
  const want = raw.toLowerCase();
  if (process.platform === 'darwin') {
    const roots = ['/Applications', join(homedir(), 'Applications')];
    for (const [name, rel] of MAC_BROWSERS) {
      if (want && want !== 'auto' && want !== name) continue;
      for (const root of roots) {
        const cand = join(root, rel);
        if (existsSync(cand)) return cand;
      }
    }
  }
  const bins = want && want !== 'auto' ? [want] : LINUX_BINS;
  const pathDirs = String(process.env.PATH || '').split(delimiter).filter(Boolean);
  for (const bin of bins) {
    for (const dir of pathDirs) {
      const cand = join(dir, bin);
      if (existsSync(cand)) return cand;
    }
  }
  throw new Error(`No Chromium-based browser found (${raw || 'auto'}).`);
}

export function hasCdpProfile(profileDir) {
  return existsSync(join(profileDir, 'Local State')) || existsSync(join(profileDir, 'Default'));
}

const sleep = ms => new Promise(r => setTimeout(r, ms));

function httpGetLoopbackJson(port, path) {
  return new Promise((resolvePromise, reject) => {
    const req = http.get({ hostname: '127.0.0.1', port, path, agent: false, timeout: 2500 }, res => {
      let body = '';
      res.setEncoding('utf8');
      res.on('data', chunk => { body += chunk; });
      res.on('end', () => {
        try { resolvePromise(JSON.parse(body)); } catch (e) { reject(e); }
      });
    });
    req.on('timeout', () => req.destroy(new Error('loopback timeout')));
    req.on('error', reject);
  });
}

export function filterGoogleCookies(rawCookies) {
  const nowSec = Date.now() / 1000;
  const kept = [];
  for (const item of Array.isArray(rawCookies) ? rawCookies : []) {
    const name = String(item?.name || '').trim();
    const value = String(item?.value || '').trim();
    const domain = String(item?.domain || '').trim().toLowerCase();
    const cleanDom = domain.replace(/^\.+/, '');
    if (!GOOGLE_COOKIE_WHITELIST.has(name) || !value || /[;\r\n\0]/.test(value)) continue;
    if (cleanDom !== 'google.com' && !cleanDom.endsWith('.google.com')) continue;
    const expires = Number(item?.expires || 0);
    if (expires > 0 && expires <= nowSec) continue;
    // Precedence: .google.com (0) < other *.google.com subdomains (1/2) < gemini.google.com (3).
    const rank = cleanDom === 'gemini.google.com'
      ? 3
      : (domain === '.google.com' || cleanDom === 'google.com')
        ? 0
        : (domain.startsWith('.') ? 1 : 2);
    kept.push({ name, value, rank, expires });
  }
  kept.sort((a, b) => (a.rank - b.rank) || (a.expires - b.expires));
  const jar = {};
  for (const c of kept) jar[c.name] = c.value;
  return jar;
}

class CdpClient {
  constructor(wsUrl, expectedPort) {
    const u = new URL(wsUrl);
    if (u.protocol !== 'ws:' || u.hostname !== '127.0.0.1' || Number(u.port) !== expectedPort) {
      throw new Error(`Rejected unexpected CDP WebSocket URL: ${wsUrl}`);
    }
    this.nextId = 1;
    this.pending = new Map();
    this.ws = new globalThis.WebSocket(wsUrl);
    let settledReady = false;
    this.ready = new Promise((res, rej) => {
      const done = fn => arg => {
        if (settledReady) return;
        settledReady = true;
        fn(arg);
      };
      this.ws.addEventListener('open', done(res), { once: true });
      this.ws.addEventListener('error', done(() => rej(new Error('CDP WebSocket error'))), { once: true });
      this.ws.addEventListener('close', done(() => rej(new Error('CDP WebSocket closed before open'))), { once: true });
    });
    this.ready.catch(() => {});
    this.ws.addEventListener('message', ev => {
      let msg;
      try { msg = JSON.parse(String(ev.data)); } catch { return; }
      const p = this.pending.get(msg?.id);
      if (!p) return;
      this.pending.delete(msg.id);
      clearTimeout(p.timer);
      if (msg.error) p.reject(new Error(`CDP ${p.method}: ${JSON.stringify(msg.error)}`));
      else p.resolve(msg.result || {});
    });
    this.ws.addEventListener('close', () => {
      for (const p of this.pending.values()) {
        clearTimeout(p.timer);
        p.reject(new Error('CDP WebSocket closed'));
      }
      this.pending.clear();
    });
  }
  async call(method, params = {}, timeoutMs = 8000) {
    const id = this.nextId++;
    return new Promise((res, rej) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        rej(new Error(`CDP timeout: ${method}`));
      }, timeoutMs);
      this.pending.set(id, { method, resolve: res, reject: rej, timer });
      this.ready.then(() => {
        if (!this.pending.has(id)) return;
        try {
          this.ws.send(JSON.stringify({ id, method, params }));
        } catch (err) {
          this.pending.delete(id);
          clearTimeout(timer);
          rej(err);
        }
      }, err => {
        if (!this.pending.has(id)) return;
        this.pending.delete(id);
        clearTimeout(timer);
        rej(err);
      });
    });
  }
  close() {
    try { this.ws.close(); } catch { /* ignore */ }
  }
}

async function waitForDevToolsPort(proc, profileDir, deadlineMs, getSpawnErr) {
  const portFile = join(profileDir, 'DevToolsActivePort');
  while (Date.now() < deadlineMs) {
    const err = getSpawnErr();
    if (err) throw new Error(`Failed to launch browser: ${err.message}`);
    if (proc.exitCode !== null) {
      throw new Error(`Browser exited early (code=${proc.exitCode}); profile may be in use.`);
    }
    if (existsSync(portFile)) {
      const lines = readFileSync(portFile, 'utf8').split(/\r?\n/).map(s => s.trim()).filter(Boolean);
      const port = Number(lines[0]);
      if (lines.length >= 2 && Number.isInteger(port) && port >= 1 && port <= 65535 && lines[1].startsWith('/')) {
        return port;
      }
    }
    await sleep(60);
  }
  throw new Error('Timed out waiting for DevToolsActivePort.');
}

async function killProcessGroup(proc) {
  if (!proc || !proc.pid || proc.exitCode !== null) return;
  const sig = s => {
    try { process.kill(-proc.pid, s); } catch { /* already gone */ }
  };
  sig('SIGTERM');
  const end = Date.now() + 2000;
  while (proc.exitCode === null && Date.now() < end) await sleep(50);
  if (proc.exitCode === null) sig('SIGKILL');
}

async function launchInteractiveLogin(profileDir, { browser = '', authuser = '0' } = {}) {
  const binary = findChromiumBinary(browser);
  mkdirSync(profileDir, { recursive: true, mode: 0o700 });
  // Launch a normal browser without --remote-debugging-port so accounts.google.com
  // never rejects sign-in as an insecure/automated browser.
  const args = [
    `--user-data-dir=${profileDir}`,
    '--no-first-run',
    '--no-default-browser-check',
  ];
  if (process.platform === 'linux' && typeof process.getuid === 'function' && process.getuid() === 0) {
    args.push('--no-sandbox');
  }
  args.push(buildAgentPageUrl(authuser, '/agent', PROTO.origin));
  const proc = spawn(binary, args, { detached: true, stdio: 'ignore' });
  console.log('Opened a clean browser window. Sign in to Gemini, then quit the browser (Cmd+Q) or press Enter here to finish.');
  await new Promise((resolvePromise, reject) => {
    let settled = false;
    const done = fn => arg => {
      if (settled) return;
      settled = true;
      if (process.stdin.isTTY) {
        process.stdin.off('data', onEnter);
        process.stdin.pause();
      }
      fn(arg);
    };
    const onEnter = () => { done(resolvePromise)(); };
    if (process.stdin.isTTY) {
      process.stdin.resume();
      process.stdin.once('data', onEnter);
    }
    proc.once('error', done(err => reject(new Error(`Failed to launch browser: ${err.message}`))));
    proc.once('close', done(() => resolvePromise()));
  });
  await killProcessGroup(proc);
}

export async function harvestCdpCookies(
  profileDir,
  { headless = true, browser = '', authuser = '0', timeoutMs = 35000, onAuthuser } = {},
) {
  const binary = findChromiumBinary(browser);
  mkdirSync(profileDir, { recursive: true, mode: 0o700 });
  const portFile = join(profileDir, 'DevToolsActivePort');
  try { unlinkSync(portFile); } catch { /* ignore */ }
  const args = [
    '--remote-debugging-port=0',
    '--remote-debugging-address=127.0.0.1',
    `--user-data-dir=${profileDir}`,
    '--no-first-run',
    '--no-default-browser-check',
  ];
  if (headless) {
    args.push('--headless=new', '--disable-gpu');
    if (process.platform === 'linux') args.push('--disable-dev-shm-usage');
  }
  if (process.platform === 'linux' && typeof process.getuid === 'function' && process.getuid() === 0) {
    args.push('--no-sandbox');
  }
  args.push(buildAgentPageUrl(authuser, '/agent', PROTO.origin));

  let spawnErr = null;
  const proc = spawn(binary, args, { detached: true, stdio: 'ignore' });
  proc.once('error', err => { spawnErr = err; });
  const deadline = Date.now() + timeoutMs;
  let cdp = null;
  try {
    const port = await waitForDevToolsPort(
      proc,
      profileDir,
      Math.min(deadline, Date.now() + 20000),
      () => spawnErr,
    );
    let wsUrl = '';
    while (!wsUrl && Date.now() < deadline) {
      if (spawnErr) throw new Error(`Failed to launch browser: ${spawnErr.message}`);
      if (proc.exitCode !== null) throw new Error('Browser closed before CDP page target ready.');
      const targets = await httpGetLoopbackJson(port, '/json/list').catch(() => []);
      const pages = (Array.isArray(targets) ? targets : []).filter(
        t => t?.type === 'page' && t.webSocketDebuggerUrl,
      );
      pages.sort((a, b) =>
        (/gemini\.google\.com|accounts\.google\.com/i.test(b.url || '') ? 1 : 0) -
        (/gemini\.google\.com|accounts\.google\.com/i.test(a.url || '') ? 1 : 0),
      );
      wsUrl = pages[0]?.webSocketDebuggerUrl || '';
      if (!wsUrl) await sleep(100);
    }
    if (!wsUrl) throw new Error('Failed to discover CDP page WebSocket URL.');
    cdp = new CdpClient(wsUrl, port);
    while (Date.now() < deadline) {
      if (proc.exitCode !== null) throw new Error('Browser window closed during CDP login.');
      let pageState;
      try {
        pageState = (await cdp.call('Runtime.evaluate', {
          expression: '(() => { const q = window.WIZ_global_data && window.WIZ_global_data.QrtxK; const m = /^\\/u\\/(\\d+)(?:\\/|$)/.exec(location.pathname); const au = q !== undefined && q !== null && q !== "" ? String(q) : (m ? m[1] : ""); return { host: location.hostname, ready: document.readyState, loggedIn: Boolean(window.WIZ_global_data && window.WIZ_global_data.SNlM0e), authuser: au }; })()',
          returnByValue: true,
        })).result?.value;
      } catch (err) {
        const msg = String(err?.message || err);
        const transient = /context was destroyed|Cannot find .*context|navigated or closed|Frame (?:has been|was) detached|Target closed|CDP timeout: Runtime\.evaluate/i.test(msg);
        if (!transient || proc.exitCode !== null || Date.now() >= deadline) throw err;
        await sleep(headless ? 250 : 500);
        continue;
      }
      if (pageState?.host === 'gemini.google.com' && pageState?.ready === 'complete' && pageState?.loggedIn) {
        const res = await cdp.call('Network.getCookies', { urls: CDP_COOKIE_URLS });
        const jar = filterGoogleCookies(res.cookies);
        if (CORE_COOKIE_KEYS.every(k => jar[k])) {
          const detectedAuthuser = isValidAuthuser(String(pageState.authuser ?? '')) ? String(pageState.authuser) : '';
          if (detectedAuthuser) onAuthuser?.(detectedAuthuser);
          if (headless) {
            await sleep(600);
            const res2 = await cdp.call('Network.getCookies', { urls: CDP_COOKIE_URLS }).catch(() => null);
            const jar2 = res2 ? filterGoogleCookies(res2.cookies) : jar;
            const finalJar = CORE_COOKIE_KEYS.every(k => jar2[k]) ? jar2 : jar;
            return Object.entries(finalJar).map(([k, v]) => `${k}=${v}`).join('; ');
          }
          return Object.entries(jar).map(([k, v]) => `${k}=${v}`).join('; ');
        }
      }
      await sleep(headless ? 250 : 500);
    }
    throw new Error('Timed out waiting for logged-in Gemini session.');
  } finally {
    if (cdp) {
      await cdp.call('Browser.close', {}, 1500).catch(() => {});
      cdp.close();
      const flushEnd = Date.now() + 1200;
      while (proc.exitCode === null && Date.now() < flushEnd) await sleep(30);
    }
    await killProcessGroup(proc);
  }
}

export async function refreshAuthSingleflight(
  dataDir,
  prevUpdatedAt = 0,
  {
    browser = '',
    timeoutMs = 35000,
    autoRefresh = true,
    minCooldownMs = 10_000,
    harvestFn = null,
    bootstrapFn = bootstrapFromAgent,
  } = {},
) {
  const p = authPaths(dataDir);
  mkdirSync(p.dataDir, { recursive: true, mode: 0o700 });
  const deadline = Date.now() + timeoutMs;
  let unlock = acquireFileLock(p.refreshLock);
  while (!unlock && Date.now() < deadline) {
    await sleep(150);
    unlock = acquireFileLock(p.refreshLock);
  }
  if (!unlock) return { refreshed: false, reason: 'lock_timeout', auth: readAuth(dataDir) };

  try {
    const disk = readAuth(dataDir);
    if (prevUpdatedAt > 0 && disk?.authStatus === 'ok' && disk.updatedAt > prevUpdatedAt) {
      return { refreshed: true, reused: true, auth: disk };
    }
    const lastAttempt = existsSync(p.refreshMeta) ? Number(readFileSync(p.refreshMeta, 'utf8').trim()) || 0 : 0;
    if (lastAttempt && Date.now() - lastAttempt < minCooldownMs) {
      return { refreshed: false, reason: 'cooldown', auth: disk };
    }
    if (!autoRefresh) return { refreshed: false, reason: 'disabled', auth: disk };
    if (!harvestFn && !hasCdpProfile(p.profileDir)) {
      return { refreshed: false, reason: 'no_profile', auth: disk };
    }
    writeFileSync(p.refreshMeta, String(Date.now()), { mode: 0o600 });
    const cookie = harvestFn
      ? await harvestFn(p.profileDir)
      : await harvestCdpCookies(p.profileDir, { headless: true, browser, authuser: disk?.authuser || '0', timeoutMs });
    const next = await bootstrapFn(cookie, { authuser: disk?.authuser || '0' });
    if (next.authStatus === 'ok') {
      writeAuth(dataDir, next);
      return { refreshed: true, reused: false, auth: next };
    }
    if (disk) writeAuth(dataDir, { ...disk, authStatus: 'expired' });
    return { refreshed: false, reason: 'expired', auth: next };
  } finally {
    unlock();
  }
}

const AUTH_LOGIN_USAGE = 'Usage: gemini-run-mcp auth login [--authuser <n>]';
const AUTH_REFRESH_USAGE = 'Usage: gemini-run-mcp auth refresh [--authuser <n>]';
const AUTH_IMPORT_USAGE = 'Usage: gemini-run-mcp auth import --cookie <path|-> | --from-agx [account] [--authuser <n>]';

function isValidAuthuser(v) {
  return typeof v === 'string' && /^\d+$/.test(v);
}

function parseAuthuserFlag(args, i, usage) {
  const arg = args[i];
  const hasEq = arg.startsWith('--authuser=');
  const val = hasEq ? arg.slice('--authuser='.length) : args[i + 1];
  if (!isValidAuthuser(val)) {
    console.error(`Invalid --authuser value: ${val ?? '(missing)'}\n${usage}`);
    return { ok: false };
  }
  return { ok: true, value: val, nextIndex: hasEq ? i : i + 1 };
}

export async function runAuthCli(argv, config = {}) {
  const [sub = 'status', ...rest] = argv;
  const dataDir = config.dataDir;
  const p = authPaths(dataDir);
  if (sub === 'status') {
    const a = readAuth(dataDir);
    if (!a) {
      console.log('Not authenticated. Run `gemini-run-mcp auth login` or `auth import`.');
      return 1;
    }
    console.log(`Email: ${a.email || '(unknown)'} (authuser=${a.authuser || '0'})`);
    console.log(`Status: ${a.authStatus}`);
    console.log(`Updated: ${a.updatedAt ? new Date(a.updatedAt).toISOString() : '-'}`);
    console.log(`Models (${a.models?.length || 0}):`);
    for (const m of a.models || []) {
      console.log(`  - ${m.displayName} [${m.id}] (${m.modeCategory || '-'})`);
    }
    return a.authStatus === 'ok' ? 0 : 1;
  }
  if (sub === 'login' || sub === 'refresh') {
    const headless = sub === 'refresh';
    const usage = headless ? AUTH_REFRESH_USAGE : AUTH_LOGIN_USAGE;
    let explicitAuthuser = null;
    for (let i = 0; i < rest.length; i++) {
      const arg = rest[i];
      if (arg === '--authuser' || arg.startsWith('--authuser=')) {
        const parsed = parseAuthuserFlag(rest, i, usage);
        if (!parsed.ok) return 1;
        explicitAuthuser = parsed.value;
        i = parsed.nextIndex;
      } else {
        console.error(`Unknown argument: ${arg}\n${usage}`);
        return 1;
      }
    }
    if (headless && !hasCdpProfile(p.profileDir)) {
      console.error('No CDP profile found. Run `gemini-run-mcp auth login` first.');
      return 1;
    }
    const prev = readAuth(dataDir);
    const initialAuthuser = explicitAuthuser ?? (headless ? (prev?.authuser || '0') : (hasCdpProfile(p.profileDir) ? (prev?.authuser || '0') : '0'));
    if (!headless) {
      await launchInteractiveLogin(p.profileDir, { browser: config.browser || '', authuser: initialAuthuser });
    }
    let detectedAuthuser = '';
    const cookie = await harvestCdpCookies(p.profileDir, {
      headless: true,
      browser: config.browser || '',
      authuser: initialAuthuser,
      timeoutMs: 35000,
      onAuthuser: explicitAuthuser === null ? au => { detectedAuthuser = au; } : undefined,
    });
    const resolvedAuthuser = explicitAuthuser ?? (detectedAuthuser || initialAuthuser);
    const next = await bootstrapFromAgent(cookie, { authuser: resolvedAuthuser });
    if (next.authStatus !== 'ok') {
      if (headless && prev) writeAuth(dataDir, { ...prev, authStatus: 'expired' });
      console.error('Bootstrap failed: session is not logged in (missing SNlM0e/email/XSRF).');
      return 1;
    }
    writeAuth(dataDir, next);
    console.log(`Authenticated as ${next.email} (${next.models.length} models).`);
    return 0;
  }
  if (sub === 'import') {
    let cookiePath = '';
    let explicitAuthuser = null;
    for (let i = 0; i < rest.length; i++) {
      const arg = rest[i];
      if (arg === '--cookie') {
        if (!rest[i + 1]) {
          console.error(`Missing value for --cookie\n${AUTH_IMPORT_USAGE}`);
          return 1;
        }
        cookiePath = rest[++i];
      } else if (arg === '--from-agx') {
        const nextArg = rest[i + 1] && !rest[i + 1].startsWith('-') ? rest[++i] : '';
        if (nextArg && (nextArg.includes('/') || nextArg.includes('\\') || nextArg.includes('..') || nextArg.includes('\0'))) {
          console.error(`Invalid --from-agx account name: ${nextArg}`);
          return 1;
        }
        cookiePath = nextArg
          ? join(homedir(), '.config', 'agx', 'accounts', nextArg, 'cookie.txt')
          : join(homedir(), '.config', 'agx', 'cookie.txt');
      } else if (arg === '--authuser' || arg.startsWith('--authuser=')) {
        const parsed = parseAuthuserFlag(rest, i, AUTH_IMPORT_USAGE);
        if (!parsed.ok) return 1;
        explicitAuthuser = parsed.value;
        i = parsed.nextIndex;
      } else {
        console.error(`Unknown argument: ${arg}\n${AUTH_IMPORT_USAGE}`);
        return 1;
      }
    }
    if (!cookiePath) {
      console.error(AUTH_IMPORT_USAGE);
      return 1;
    }
    const authuser = explicitAuthuser ?? '0';
    const rawCookie = cookiePath === '-' ? readFileSync(0, 'utf8') : readFileSync(resolve(cookiePath), 'utf8');
    const next = await bootstrapFromAgent(rawCookie, { authuser });
    if (next.authStatus !== 'ok') {
      console.error('Imported cookie failed bootstrap liveness check (SNlM0e + email/gaiaId + xsrfValid).');
      return 1;
    }
    writeAuth(dataDir, next);
    console.log(`Imported ${next.email} (${next.models.length} models) into ${p.authFile}`);
    return 0;
  }
  console.error(`Unknown auth subcommand: ${sub}. Use: login | refresh | status | import`);
  return 1;
}
