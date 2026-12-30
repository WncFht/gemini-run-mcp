import { createDecipheriv, createHash, pbkdf2Sync, randomBytes } from 'node:crypto';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import {
  chmodSync,
  closeSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { createInterface } from 'node:readline/promises';
import { DatabaseSync } from 'node:sqlite';
import {
  MODE_CATEGORY_INT_TO_ENUM,
  PROTO,
  batchexecutePost,
  buildAgentPageUrl,
  buildRpcEndpoints,
  normalizeRpcPrefix,
  parseValidXsrfToken,
} from './protocol.mjs';

const GOOGLE_COOKIE_WHITELIST = new Set([
  '__Secure-1PSID', '__Secure-3PSID', '__Secure-1PSIDTS', '__Secure-3PSIDTS',
  '__Secure-1PSIDRTS', '__Secure-3PSIDRTS', '__Secure-1PSIDCC', '__Secure-3PSIDCC',
  '__Secure-1PAPISID', '__Secure-3PAPISID', 'SAPISID', 'APISID',
  'SSID', 'HSID', 'SID', 'SIDCC', 'OSID', '__Secure-OSID', 'NID', 'AEC', 'SEARCH_SAMESITE',
]);
const ALLOWED_GOOGLE_HOSTS = ['.google.com', 'google.com', 'gemini.google.com', '.gemini.google.com'];
const CORE_COOKIE_KEYS = ['__Secure-1PSID', 'SAPISID'];

// Chromium browser cookie store locations and OS keyring identifiers.
const MACOS_BROWSERS = {
  chrome: { dir: 'Library/Application Support/Google/Chrome', service: 'Chrome Safe Storage', account: 'Chrome' },
  canary: { dir: 'Library/Application Support/Google/Chrome Canary', service: 'Chrome Safe Storage', account: 'Chrome' },
  chromium: { dir: 'Library/Application Support/Chromium', service: 'Chromium Safe Storage', account: 'Chromium' },
  brave: { dir: 'Library/Application Support/BraveSoftware/Brave-Browser', service: 'Brave Safe Storage', account: 'Brave' },
  edge: { dir: 'Library/Application Support/Microsoft Edge', service: 'Microsoft Edge Safe Storage', account: 'Microsoft Edge' },
  arc: { dir: 'Library/Application Support/Arc/User Data', service: 'Arc Safe Storage', account: 'Arc' },
};
const LINUX_BROWSERS = {
  chrome: { dir: '.config/google-chrome', app: 'chrome' },
  chromium: { dir: '.config/chromium', app: 'chromium' },
  brave: { dir: '.config/BraveSoftware/Brave-Browser', app: 'brave' },
  edge: { dir: '.config/microsoft-edge', app: 'microsoft-edge' },
};

const WEBKIT_EPOCH_OFFSET_US = 11644473600000000n;
const AES_CBC_IV = Buffer.alloc(16, 0x20);
const sleep = ms => new Promise(r => setTimeout(r, ms));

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

export async function commitAuthMonotonic(dataDir, next) {
  const p = authPaths(dataDir);
  mkdirSync(p.dataDir, { recursive: true, mode: 0o700 });
  const deadline = Date.now() + 3000;
  let unlock = acquireFileLock(p.refreshLock);
  while (!unlock && Date.now() < deadline) {
    await sleep(50);
    unlock = acquireFileLock(p.refreshLock);
  }
  if (!unlock) throw new Error(`Timed out acquiring auth lock (${p.refreshLock}).`);
  try {
    const latest = readAuth(dataDir);
    const updatedAt = Math.max(next.updatedAt || Date.now(), (latest?.updatedAt || 0) + 1);
    const saved = { ...next, updatedAt };
    writeAuth(dataDir, saved);
    return saved;
  } finally {
    unlock();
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

async function fetchModels(cookie, { bl, fSid, snlm0e, rpcPrefix, authuser, origin, timeoutMs, signal }) {
  const { res, entries } = await batchexecutePost(
    'otAQ7b',
    '[]',
    { cookie, bl, fSid, snlm0e, rpcPrefix, authuser },
    { origin, timeoutMs, signal },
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
  { authuser = '0', timeoutMs = 25000, origin = PROTO.origin, signal } = {},
) {
  const cleanCookie = String(cookie || '').trim().replace(/^cookie:\s*/i, '');
  const effOrigin = String(origin || PROTO.origin).replace(/\/+$/, '');
  const expectedHost = new URL(effOrigin).host.toLowerCase();
  const pageUrl = buildAgentPageUrl(authuser, '/agent', effOrigin);
  const reqSignal = () => (signal ? AbortSignal.any([signal, AbortSignal.timeout(timeoutMs)]) : AbortSignal.timeout(timeoutMs));
  const res = await fetch(pageUrl, {
    headers: { Cookie: cleanCookie, 'User-Agent': PROTO.userAgent },
    redirect: 'follow',
    signal: reqSignal(),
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
  const xr = await fetch(xsrfUrl, {
    headers: { Accept: 'text/plain', Cookie: cleanCookie, 'User-Agent': PROTO.userAgent },
    signal: reqSignal(),
  });
  if (xr.status === 401 || xr.status === 403) {
    try { await xr.body?.cancel(); } catch { /* ignore */ }
  } else if (xr.status !== 200) {
    try { await xr.body?.cancel(); } catch { /* ignore */ }
    throw new Error(`GET ${xsrfUrl} failed with HTTP ${xr.status}.`);
  } else {
    graphqlXsrf = parseValidXsrfToken(await xr.text(), xr.headers.get('content-type') || '');
    xsrfValid = Boolean(graphqlXsrf);
  }

  // Expired cookies can still return HTTP 200 anonymous /agent HTML with 1 Auto model.
  const loggedIn = Boolean(snlm0e && (email || gaiaId) && xsrfValid);
  const models = loggedIn
    ? await fetchModels(cleanCookie, {
        bl, fSid, snlm0e, rpcPrefix, authuser: resolvedAuthuser, origin: effOrigin, timeoutMs, signal,
      }).catch(err => {
        if (signal?.aborted) throw err;
        return [];
      })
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
    kept.push({ name, value, rank, lastAccess: Number(item?.lastAccess || 0), expires });
  }
  kept.sort((a, b) => (a.rank - b.rank) || (a.lastAccess - b.lastAccess) || (a.expires - b.expires));
  const jar = {};
  for (const c of kept) jar[c.name] = c.value;
  return jar;
}

export function decryptChromiumCookieValue(encBuf, keys, hostKey, metaVer = 0) {
  if (!encBuf || encBuf.length <= 3) return '';
  const buf = Buffer.isBuffer(encBuf) ? encBuf : Buffer.from(encBuf);
  const prefix = buf.subarray(0, 3).toString('ascii');
  const key = keys?.[prefix];
  const ct = buf.subarray(3);
  if (!key || ct.length === 0 || ct.length % 16 !== 0) return '';
  let pt;
  try {
    const d = createDecipheriv('aes-128-cbc', key, AES_CBC_IV);
    pt = Buffer.concat([d.update(ct), d.final()]);
  } catch {
    return '';
  }
  // Chromium Cookie DB v24+ prepends a 32-byte SHA-256(host_key) digest to plaintext values.
  const hostHash = createHash('sha256').update(String(hostKey || ''), 'utf8').digest();
  if (pt.length >= 32 && pt.subarray(0, 32).equals(hostHash)) {
    pt = pt.subarray(32);
  } else if (metaVer >= 24 && pt.length > 32) {
    const head = pt.subarray(0, 32);
    const tail = pt.subarray(32);
    const headBinary = head.some(b => b < 0x20 || b > 0x7e);
    const tailPrintable = tail.every(b => b >= 0x20 && b <= 0x7e);
    if (headBinary && tailPrintable) pt = tail;
  }
  return pt.toString('utf8').trim();
}

function browserRegistry() {
  if (process.platform === 'darwin') return MACOS_BROWSERS;
  if (process.platform === 'linux') return LINUX_BROWSERS;
  throw new Error('Direct browser cookie reading is supported on macOS and Linux. Use `auth import --cookie` on this OS.');
}

function readMacKeychainSecret(service, account) {
  let lastErr = '';
  for (const args of [
    ['find-generic-password', '-w', '-s', service, '-a', account],
    ['find-generic-password', '-w', '-s', service],
  ]) {
    try {
      const out = execFileSync('security', args, { encoding: 'utf8', timeout: 45000, stdio: ['ignore', 'pipe', 'pipe'] }).trim();
      if (out) return out;
    } catch (err) {
      lastErr = String(err.stderr || err.message || '').trim();
      if (/user canceled|interaction is not allowed/i.test(lastErr)) break;
    }
  }
  throw new Error(
    `Failed to read macOS Keychain item "${service}" (${lastErr || 'denied or unavailable'}). ` +
    'Click "Always Allow" on the Keychain prompt, or use `gemini-run-mcp auth import --cookie <path|->`.',
  );
}

function deriveBrowserKeys(browser) {
  const reg = browserRegistry();
  const spec = reg[browser];
  if (!spec) throw new Error(`Unsupported browser: ${browser} (allowed: ${Object.keys(reg).join(', ')})`);
  if (process.platform === 'darwin') {
    const pw = readMacKeychainSecret(spec.service, spec.account);
    return { v10: pbkdf2Sync(Buffer.from(pw, 'utf8'), 'saltysalt', 1003, 16, 'sha1') };
  }
  const keys = { v10: pbkdf2Sync('peanuts', 'saltysalt', 1, 16, 'sha1') };
  try {
    const pw = execFileSync('secret-tool', ['lookup', 'application', spec.app], {
      encoding: 'utf8', timeout: 5000, stdio: ['ignore', 'pipe', 'pipe'],
    }).trim();
    if (pw) keys.v11 = pbkdf2Sync(Buffer.from(pw, 'utf8'), 'saltysalt', 1, 16, 'sha1');
  } catch {
    // Fall back to v10 default key when libsecret is unavailable.
  }
  return keys;
}

function withCookieDbSnapshot(dbPath, fn) {
  const td = mkdtempSync(join(tmpdir(), 'grm-cdb-'));
  try {
    chmodSync(td, 0o700);
    const dst = join(td, 'Cookies');
    copyFileSync(dbPath, dst);
    for (const suffix of ['-wal', '-shm', '-journal']) {
      const side = dbPath + suffix;
      if (existsSync(side)) {
        try { copyFileSync(side, dst + suffix); } catch { /* ignore transient sidecar race */ }
      }
    }
    const db = new DatabaseSync(dst, { readOnly: true, readBigInts: true });
    try { return fn(db); }
    finally { db.close(); }
  } finally {
    rmSync(td, { recursive: true, force: true });
  }
}

function hasCoreGoogleCookies(dbPath) {
  const hostPh = ALLOWED_GOOGLE_HOSTS.map(() => '?').join(',');
  const keyPh = CORE_COOKIE_KEYS.map(() => '?').join(',');
  try {
    return withCookieDbSnapshot(dbPath, db => {
      const row = db
        .prepare(`SELECT COUNT(DISTINCT name) AS n FROM cookies WHERE host_key IN (${hostPh}) AND name IN (${keyPh})`)
        .get(...ALLOWED_GOOGLE_HOSTS, ...CORE_COOKIE_KEYS);
      return Number(row?.n || 0n) >= CORE_COOKIE_KEYS.length;
    });
  } catch {
    return false;
  }
}

export function extractBrowserCookiesFromDb(dbPath, keys) {
  const whitelist = [...GOOGLE_COOKIE_WHITELIST];
  const hostPh = ALLOWED_GOOGLE_HOSTS.map(() => '?').join(',');
  const namePh = whitelist.map(() => '?').join(',');
  const { metaVer, rows } = withCookieDbSnapshot(dbPath, db => {
    let ver = 0;
    try {
      ver = Number(db.prepare("SELECT value FROM meta WHERE key = 'version'").get()?.value || 0);
    } catch { /* ignore */ }
    const list = db
      .prepare(
        `SELECT host_key, name, value, encrypted_value, expires_utc, last_access_utc ` +
        `FROM cookies WHERE host_key IN (${hostPh}) AND name IN (${namePh})`,
      )
      .all(...ALLOWED_GOOGLE_HOSTS, ...whitelist);
    return { metaVer: ver, rows: list };
  });

  const raw = [];
  for (const r of rows) {
    let value = String(r.value || '').trim();
    if (!value && r.encrypted_value?.length) {
      value = decryptChromiumCookieValue(r.encrypted_value, keys, r.host_key, metaVer);
    }
    if (!value) continue;
    const expiresUs = typeof r.expires_utc === 'bigint' ? r.expires_utc : BigInt(r.expires_utc || 0);
    const expiresSec = expiresUs > WEBKIT_EPOCH_OFFSET_US ? Number((expiresUs - WEBKIT_EPOCH_OFFSET_US) / 1000000n) : 0;
    const lastAccessUs = typeof r.last_access_utc === 'bigint' ? r.last_access_utc : BigInt(r.last_access_utc || 0);
    raw.push({
      name: String(r.name),
      value,
      domain: String(r.host_key),
      expires: expiresSec,
      lastAccess: Number(lastAccessUs / 1000000n),
    });
  }
  const jar = filterGoogleCookies(raw);
  return {
    jar,
    cookie: Object.entries(jar).map(([k, v]) => `${k}=${v}`).join('; '),
    hasCore: CORE_COOKIE_KEYS.every(k => Boolean(jar[k])),
  };
}

function discoverBrowserProfiles(browser) {
  const reg = browserRegistry();
  const spec = reg[browser];
  if (!spec) return [];
  const root = join(homedir(), spec.dir);
  if (!existsSync(root)) return [];

  let infoCache = {};
  const lsPath = join(root, 'Local State');
  if (existsSync(lsPath)) {
    try { infoCache = JSON.parse(readFileSync(lsPath, 'utf8'))?.profile?.info_cache || {}; } catch { /* ignore */ }
  }

  const dirs = [];
  for (const entry of readdirSync(root, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue;
    if (entry.name === 'Default' || /^Profile \d+$/.test(entry.name)) dirs.push(entry.name);
  }

  const profiles = [];
  for (const profileId of dirs) {
    const pDir = join(root, profileId);
    const netDb = join(pDir, 'Network', 'Cookies');
    const legacyDb = join(pDir, 'Cookies');
    const dbPath = existsSync(netDb) ? netDb : (existsSync(legacyDb) ? legacyDb : '');
    if (!dbPath) continue;
    const wal = dbPath + '-wal';
    const mtime = Math.max(statSync(dbPath).mtimeMs, existsSync(wal) ? statSync(wal).mtimeMs : 0);
    const meta = infoCache[profileId] || {};
    profiles.push({
      browser,
      profile: profileId,
      displayName: String(meta.name || profileId),
      userName: String(meta.user_name || ''),
      dbPath,
      mtime,
    });
  }
  profiles.sort((a, b) => b.mtime - a.mtime);
  return profiles;
}

export function extractBrowserCookies({ browser = '', profile = '' } = {}) {
  const reg = browserRegistry();
  const req = String(browser || '').trim().toLowerCase();
  let candidates;
  if (!req || req === 'auto') {
    candidates = Object.keys(reg);
  } else if (reg[req]) {
    candidates = [req];
  } else {
    throw new Error(`Unsupported browser "${browser}". Allowed: auto, ${Object.keys(reg).join(', ')}`);
  }

  const wantProfile = String(profile || '').trim().toLowerCase();
  let sawAnyDb = false;
  let matchedAnyProfile = false;
  const results = [];

  for (const b of candidates) {
    let profs = discoverBrowserProfiles(b);
    if (!profs.length) continue;
    sawAnyDb = true;
    if (wantProfile) {
      profs = profs.filter(p =>
        p.profile.toLowerCase() === wantProfile ||
        p.displayName.toLowerCase() === wantProfile ||
        (p.userName && p.userName.toLowerCase().includes(wantProfile)),
      );
      if (!profs.length) continue;
    }
    matchedAnyProfile = true;

    // Pre-check SQLite before reading OS keyring so unused browsers never trigger a Keychain prompt.
    const eligible = profs.filter(p => hasCoreGoogleCookies(p.dbPath));
    if (!eligible.length) continue;

    let keys;
    try {
      keys = deriveBrowserKeys(b);
    } catch (err) {
      if (candidates.length === 1) throw err;
      continue;
    }

    for (const p of eligible) {
      try {
        const res = extractBrowserCookiesFromDb(p.dbPath, keys);
        if (!res.hasCore) continue;
        results.push({
          browser: b,
          profile: p.profile,
          displayName: p.displayName,
          userName: p.userName,
          cookie: res.cookie,
          keyCount: Object.keys(res.jar).length,
          hasTs: Boolean(res.jar['__Secure-1PSIDTS'] || res.jar['__Secure-3PSIDTS']),
          mtime: p.mtime,
        });
      } catch { /* try next profile */ }
    }
    if (results.length) break;
  }

  if (!sawAnyDb) {
    throw new Error(`No Chromium browser Cookies database found (${req || 'auto'}). Sign in to gemini.google.com in Chrome, or use \`auth import --cookie\`.`);
  }
  if (wantProfile && !matchedAnyProfile) {
    throw new Error(`No browser profile matched "${profile}".`);
  }
  if (!results.length) {
    throw new Error('No logged-in Google session found in local browser cookies. Open https://gemini.google.com in Chrome and sign in first.');
  }
  results.sort((a, b) => (Number(b.hasTs) - Number(a.hasTs)) || (b.keyCount - a.keyCount) || (b.mtime - a.mtime));
  return results[0];
}

export async function probeAuthusers(
  cookie,
  { maxSlots = 10, origin = PROTO.origin, timeoutMs = 20000, bootstrapFn = bootstrapFromAgent, signal } = {},
) {
  const first = await bootstrapFn(cookie, { authuser: '0', origin, timeoutMs, signal }).catch(err => {
    if (signal?.aborted) throw err;
    return null;
  });
  if (!first || first.authStatus !== 'ok') return [];
  const found = [first];
  const seenAu = new Set([first.authuser]);
  const seenIdent = new Set();
  if (first.email || first.gaiaId) seenIdent.add(`${first.email.toLowerCase()}|${first.gaiaId}`);

  const limit = Math.max(1, Math.min(maxSlots, 20));
  for (let start = 1; start < limit; start += 4) {
    if (signal?.aborted) throw (signal.reason instanceof Error ? signal.reason : new Error('aborted'));
    const batch = [];
    for (let i = start; i < Math.min(limit, start + 4); i++) batch.push(String(i));
    const settled = await Promise.all(
      batch.map(au => bootstrapFn(cookie, { authuser: au, origin, timeoutMs, signal }).catch(err => {
        if (signal?.aborted) throw err;
        return null;
      })),
    );
    let hitBoundary = false;
    for (const rec of settled) {
      if (!rec || rec.authStatus !== 'ok' || seenAu.has(rec.authuser)) {
        hitBoundary = true;
        break;
      }
      seenAu.add(rec.authuser);
      const ident = `${rec.email.toLowerCase()}|${rec.gaiaId}`;
      if ((rec.email || rec.gaiaId) && seenIdent.has(ident)) continue;
      if (rec.email || rec.gaiaId) seenIdent.add(ident);
      found.push(rec);
    }
    if (hitBoundary) break;
  }
  found.sort((a, b) => (Number(a.authuser) || 0) - (Number(b.authuser) || 0));
  return found;
}

async function bootstrapWithEmailPin(cookie, disk, bootstrapFn, { signal } = {}) {
  const targetAu = disk?.authuser || '0';
  const primary = await bootstrapFn(cookie, { authuser: targetAu, signal });
  const wantEmail = String(disk?.email || '').trim().toLowerCase();
  if (primary.authStatus === 'ok' && (!wantEmail || primary.email.toLowerCase() === wantEmail)) {
    return primary;
  }
  // If Google multi-login slot order shifted in Chrome, re-locate the pinned email across /u/0..9.
  if (wantEmail) {
    const accounts = await probeAuthusers(cookie, { maxSlots: 10, bootstrapFn, signal });
    const matched = accounts.find(a => a.email.toLowerCase() === wantEmail);
    if (matched) return matched;
  }
  return primary;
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
    signal,
  } = {},
) {
  const checkAborted = () => {
    if (signal?.aborted) throw (signal.reason instanceof Error ? signal.reason : new Error('aborted'));
  };
  checkAborted();
  const p = authPaths(dataDir);
  mkdirSync(p.dataDir, { recursive: true, mode: 0o700 });
  const deadline = Date.now() + timeoutMs;
  let unlock = acquireFileLock(p.refreshLock);
  while (!unlock && Date.now() < deadline && !signal?.aborted) {
    await sleep(150);
    unlock = acquireFileLock(p.refreshLock);
  }
  if (signal?.aborted) {
    unlock?.();
    checkAborted();
  }
  if (!unlock) return { refreshed: false, reason: 'lock_timeout', auth: readAuth(dataDir) };

  try {
    checkAborted();
    const disk = readAuth(dataDir);
    if (prevUpdatedAt > 0 && disk?.authStatus === 'ok' && disk.updatedAt > prevUpdatedAt) {
      return { refreshed: true, reused: true, auth: disk };
    }
    const lastAttempt = existsSync(p.refreshMeta) ? Number(readFileSync(p.refreshMeta, 'utf8').trim()) || 0 : 0;
    if (lastAttempt && Date.now() - lastAttempt < minCooldownMs) {
      return { refreshed: false, reason: 'cooldown', auth: disk };
    }
    if (!autoRefresh) return { refreshed: false, reason: 'disabled', auth: disk };
    checkAborted();

    let cookie;
    let source = disk?.source || null;
    try {
      if (harvestFn) {
        cookie = await harvestFn(p.dataDir, { signal });
      } else {
        const extracted = extractBrowserCookies({
          browser: disk?.source?.browser || browser,
          profile: disk?.source?.profile || '',
        });
        cookie = extracted.cookie;
        source = { browser: extracted.browser, profile: extracted.profile };
      }
      checkAborted();
      const next = await bootstrapWithEmailPin(cookie, disk, bootstrapFn, { signal });
      checkAborted();
      writeFileSync(p.refreshMeta, String(Date.now()), { mode: 0o600 });
      const wantEmail = String(disk?.email || '').trim().toLowerCase();
      if (next.authStatus === 'ok') {
        if (wantEmail && next.email && next.email.toLowerCase() !== wantEmail) {
          return { refreshed: false, reason: 'email_mismatch', auth: disk };
        }
        const updatedAt = Math.max(next.updatedAt || Date.now(), (disk?.updatedAt || 0) + 1);
        const saved = { ...next, updatedAt, ...(source ? { source } : {}) };
        writeAuth(dataDir, saved);
        return { refreshed: true, reused: false, auth: saved };
      }
      if (disk) writeAuth(dataDir, { ...disk, authStatus: 'expired' });
      return { refreshed: false, reason: 'expired', auth: next };
    } catch (err) {
      if (!signal?.aborted) writeFileSync(p.refreshMeta, String(Date.now()), { mode: 0o600 });
      throw err;
    }
  } finally {
    unlock();
  }
}

const AUTH_LOGIN_USAGE = 'Usage: gemini-run-mcp auth login [--browser <name>] [--profile <name>] [--authuser <n>]';
const AUTH_REFRESH_USAGE = 'Usage: gemini-run-mcp auth refresh [--browser <name>] [--profile <name>] [--authuser <n>]';
const AUTH_IMPORT_USAGE = 'Usage: gemini-run-mcp auth import --cookie <path|-> | --from-agx [account] [--authuser <n>]';
const AUTH_SYNC_USAGE = 'Usage: gemini-run-mcp auth sync [host[:remoteDir] ...] [--force] [--quiet]';
const DEFAULT_REMOTE_DATA_DIR = '~/.local/state/gemini-run-mcp';

export function canonicalCookie(cookie) {
  return String(cookie || '')
    .split(';')
    .map(part => part.trim())
    .filter(Boolean)
    .sort()
    .join('; ');
}

export function parseSyncTarget(raw) {
  const s = String(raw || '').trim();
  const m = /^(\[[^\]]+\]|[^:]+)(?::(.+))?$/.exec(s);
  if (!m) throw new Error(`Invalid sync target: ${raw}`);
  const host = m[1];
  const remoteDir = (m[2] ?? DEFAULT_REMOTE_DATA_DIR).trim();
  if (!host || host.startsWith('-') || /[\s\x00-\x1f\x7f]/.test(host)) {
    throw new Error(`Invalid sync target host: ${raw}`);
  }
  if (!remoteDir || /[\0\r\n]/.test(remoteDir) || !(remoteDir === '~' || remoteDir.startsWith('~/') || remoteDir.startsWith('/'))) {
    throw new Error(`Invalid sync target remoteDir (must start with "/", "~/", or be "~"): ${raw}`);
  }
  return { host, remoteDir, key: `${host}:${remoteDir}` };
}

function shellQuote(str) {
  return `'${String(str).replace(/'/g, `'\\''`)}'`;
}

export function portableAuthPayload(auth) {
  const { source: _s, syncedTargets: _st, ...clean } = auth || {};
  return Buffer.from(JSON.stringify(clean, null, 2) + '\n', 'utf8');
}

function pushAuthToTarget(target, payloadBuf, { timeoutMs = 25_000, spawnFn = spawn } = {}) {
  return new Promise((resolvePromise, reject) => {
    const tmpName = `.auth.tmp.${randomBytes(6).toString('hex')}`;
    const remoteSh =
      `sh -c 'umask 077; d=$1; case "$d" in "~") d="$HOME";; "~/"*) d="$HOME/\${d#~/}";; esac; ` +
      `mkdir -p "$d" || exit 1; t="$d/${tmpName}"; ` +
      `cat > "$t" && [ "$(wc -c < "$t")" -eq "$2" ] && mv -f "$t" "$d/auth.json" || { rm -f "$t"; exit 1; }' _ ` +
      `${shellQuote(target.remoteDir)} ${payloadBuf.byteLength}`;
    const args = [
      '-o', 'PermitLocalCommand=no',
      '-o', 'BatchMode=yes',
      '-o', 'ClearAllForwardings=yes',
      '-o', 'ConnectTimeout=15',
      '-o', 'ServerAliveInterval=5',
      '-o', 'ServerAliveCountMax=2',
      '-T', '--', target.host, remoteSh,
    ];
    const child = spawnFn('ssh', args, { stdio: ['pipe', 'ignore', 'pipe'] });
    let stderr = '';
    let settled = false;
    const finish = err => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (err) reject(err);
      else resolvePromise();
    };
    const timer = setTimeout(() => {
      try { child.kill('SIGKILL'); } catch { /* exited */ }
      finish(new Error(`ssh sync timed out after ${timeoutMs}ms`));
    }, timeoutMs);
    timer.unref?.();
    child.stderr?.on('data', chunk => {
      if (stderr.length < 1024) stderr += chunk.toString('utf8');
    });
    child.stdin?.on('error', () => { /* handle EPIPE via close/error */ });
    child.on('error', err => finish(err));
    child.on('close', code => {
      if (code === 0) finish(null);
      else finish(new Error(`ssh exited ${code}${stderr.trim() ? `: ${stderr.trim()}` : ''}`));
    });
    child.stdin?.end(payloadBuf);
  });
}

export async function pushAuthToTargets(
  dataDir,
  auth,
  rawTargets,
  { force = false, quiet = false, pushFn = pushAuthToTarget } = {},
) {
  const seen = new Set();
  const parsed = [];
  for (const raw of rawTargets || []) {
    const t = parseSyncTarget(raw);
    if (!seen.has(t.key)) {
      seen.add(t.key);
      parsed.push(t);
    }
  }
  const pending = force
    ? parsed
    : parsed.filter(t => auth?.syncedTargets?.[t.key] !== auth?.updatedAt);
  if (!pending.length) {
    return { ok: true, pushed: [], failed: [], skipped: parsed.map(t => t.key) };
  }

  const payloadBuf = portableAuthPayload(auth);
  const settled = await Promise.allSettled(pending.map(t => pushFn(t, payloadBuf)));
  const pushed = [];
  const failed = [];
  for (let i = 0; i < pending.length; i++) {
    const r = settled[i];
    if (r.status === 'fulfilled') {
      pushed.push(pending[i].key);
    } else {
      const msg = r.reason?.message || String(r.reason);
      failed.push({ key: pending[i].key, error: msg });
      console.error(`auth sync failed for ${pending[i].key}: ${msg}`);
    }
  }

  if (pushed.length && dataDir && auth?.updatedAt) {
    const p = authPaths(dataDir);
    mkdirSync(p.dataDir, { recursive: true, mode: 0o700 });
    const deadline = Date.now() + 3000;
    let unlock = acquireFileLock(p.refreshLock);
    while (!unlock && Date.now() < deadline) {
      await sleep(100);
      unlock = acquireFileLock(p.refreshLock);
    }
    if (unlock) {
      try {
        const latest = readAuth(dataDir);
        if (latest && latest.updatedAt === auth.updatedAt) {
          const nextMap = {};
          for (const [k, ts] of Object.entries(latest.syncedTargets || {})) {
            if (ts === auth.updatedAt) nextMap[k] = ts;
          }
          for (const k of pushed) nextMap[k] = auth.updatedAt;
          writeAuth(dataDir, { ...latest, syncedTargets: nextMap });
        }
      } finally {
        unlock();
      }
    }
  }

  if (!quiet && pushed.length) {
    console.log(`Synced auth (${auth.email || 'unknown'}) to ${pushed.join(', ')}`);
  }
  return {
    ok: failed.length === 0,
    pushed,
    failed,
    skipped: parsed.filter(t => !pending.includes(t)).map(t => t.key),
  };
}

function isValidAuthuser(v) {
  return typeof v === 'string' && /^\d+$/.test(v);
}

function parseFlagValue(args, i, flag, usage) {
  const arg = args[i];
  const prefix = `${flag}=`;
  const hasEq = arg.startsWith(prefix);
  const val = hasEq ? arg.slice(prefix.length) : args[i + 1];
  if (!val || (!hasEq && val.startsWith('-'))) {
    console.error(`Missing value for ${flag}\n${usage}`);
    return { ok: false };
  }
  return { ok: true, value: val, nextIndex: hasEq ? i : i + 1 };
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

function pickDefaultAccount(accounts, prev) {
  if (prev?.email) {
    const byEmail = accounts.find(a => a.email.toLowerCase() === prev.email.toLowerCase());
    if (byEmail) return byEmail;
  }
  if (prev?.authuser) {
    const byAu = accounts.find(a => a.authuser === prev.authuser);
    if (byAu) return byAu;
  }
  return [...accounts].sort((a, b) => (b.models.length - a.models.length) || (Number(a.authuser) - Number(b.authuser)))[0];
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
    const src = a.source ? ` via ${a.source.browser} (${a.source.profile})` : '';
    console.log(`Email: ${a.email || '(unknown)'} (authuser=${a.authuser || '0'}${src})`);
    console.log(`Status: ${a.authStatus}`);
    console.log(`Updated: ${a.updatedAt ? new Date(a.updatedAt).toISOString() : '-'}`);
    console.log(`Models (${a.models?.length || 0}):`);
    for (const m of a.models || []) {
      console.log(`  - ${m.displayName} [${m.id}] (${m.modeCategory || '-'})`);
    }
    return a.authStatus === 'ok' ? 0 : 1;
  }
  if (sub === 'login' || sub === 'refresh') {
    const isRefresh = sub === 'refresh';
    const usage = isRefresh ? AUTH_REFRESH_USAGE : AUTH_LOGIN_USAGE;
    let explicitAuthuser = null;
    let browser = '';
    let profile = '';
    for (let i = 0; i < rest.length; i++) {
      const arg = rest[i];
      if (arg === '--authuser' || arg.startsWith('--authuser=')) {
        const parsed = parseAuthuserFlag(rest, i, usage);
        if (!parsed.ok) return 1;
        explicitAuthuser = parsed.value;
        i = parsed.nextIndex;
      } else if (arg === '--browser' || arg.startsWith('--browser=')) {
        const parsed = parseFlagValue(rest, i, '--browser', usage);
        if (!parsed.ok) return 1;
        browser = parsed.value;
        i = parsed.nextIndex;
      } else if (arg === '--profile' || arg.startsWith('--profile=')) {
        const parsed = parseFlagValue(rest, i, '--profile', usage);
        if (!parsed.ok) return 1;
        profile = parsed.value;
        i = parsed.nextIndex;
      } else {
        console.error(`Unknown argument: ${arg}\n${usage}`);
        return 1;
      }
    }

    const prev = readAuth(dataDir);
    const extracted = extractBrowserCookies({
      browser: browser || (isRefresh ? prev?.source?.browser : '') || config.browser || '',
      profile: profile || (isRefresh ? prev?.source?.profile : '') || '',
    });
    const source = { browser: extracted.browser, profile: extracted.profile };

    let next;
    if (explicitAuthuser !== null) {
      next = await bootstrapFromAgent(extracted.cookie, { authuser: explicitAuthuser });
    } else if (isRefresh && prev) {
      next = await bootstrapWithEmailPin(extracted.cookie, prev, bootstrapFromAgent);
    } else {
      const accounts = await probeAuthusers(extracted.cookie);
      if (!accounts.length) {
        console.error(`No active Gemini session found in ${source.browser} (${source.profile}). Sign in at https://gemini.google.com first.`);
        return 1;
      }
      if (accounts.length === 1) {
        next = accounts[0];
      } else {
        const def = pickDefaultAccount(accounts, prev);
        console.log(`Found ${accounts.length} Gemini accounts in ${source.browser} (${source.profile}):`);
        for (const a of accounts) {
          const mark = a.authuser === def.authuser ? '*' : ' ';
          const list = a.models.map(m => m.displayName).join(', ') || 'none';
          console.log(` ${mark} [${a.authuser}] ${a.email} (${list})`);
        }
        if (process.stdin.isTTY) {
          const rl = createInterface({ input: process.stdin, output: process.stdout });
          try {
            const ans = (await rl.question(`Select authuser [${def.authuser}]: `)).trim();
            next = ans ? accounts.find(a => a.authuser === ans) : def;
            if (!next) {
              console.error(`Invalid authuser "${ans}". Available: ${accounts.map(a => a.authuser).join(', ')}`);
              return 1;
            }
          } finally {
            rl.close();
          }
        } else {
          next = def;
          console.log(`Selected [${next.authuser}] ${next.email} (pass --authuser <n> to choose another).`);
        }
      }
    }

    if (next.authStatus !== 'ok') {
      if (isRefresh && prev) writeAuth(dataDir, { ...prev, authStatus: 'expired' });
      console.error('Bootstrap failed: session is not logged in (missing SNlM0e/email/XSRF).');
      return 1;
    }
    const saved = await commitAuthMonotonic(dataDir, { ...next, source });
    console.log(`Authenticated as ${saved.email} (authuser=${saved.authuser}, ${saved.models.length} models) from ${source.browser} (${source.profile}).`);
    if (config.syncTargets?.length) {
      await pushAuthToTargets(dataDir, saved, config.syncTargets, { force: true }).catch(err => {
        console.error(`auth sync fan-out error: ${err.message}`);
      });
    }
    return 0;
  }
  if (sub === 'sync') {
    let force = false;
    let quiet = false;
    const cliTargets = [];
    for (const arg of rest) {
      if (arg === '--force') force = true;
      else if (arg === '--quiet') quiet = true;
      else if (arg.startsWith('-')) {
        console.error(`Unknown argument: ${arg}\n${AUTH_SYNC_USAGE}`);
        return 1;
      } else {
        cliTargets.push(arg);
      }
    }
    const rawTargets = cliTargets.length ? cliTargets : (config.syncTargets || []);
    if (!rawTargets.length) {
      console.error(`No sync targets configured. Pass host[:remoteDir] or set syncTargets in config.json.\n${AUTH_SYNC_USAGE}`);
      return 1;
    }

    const disk = readAuth(dataDir);
    let currentAuth = disk;
    let needsRefresh = force || !disk || disk.authStatus !== 'ok';
    if (!needsRefresh) {
      const extracted = extractBrowserCookies({
        browser: disk?.source?.browser || config.browser || '',
        profile: disk?.source?.profile || '',
      });
      if (canonicalCookie(disk.cookie) !== canonicalCookie(extracted.cookie)) {
        needsRefresh = true;
      }
    }
    if (needsRefresh) {
      const r = await refreshAuthSingleflight(dataDir, force ? 0 : (disk?.updatedAt || 0), {
        browser: disk?.source?.browser || config.browser || '',
        minCooldownMs: 0,
        autoRefresh: true,
      });
      if (!r?.refreshed || !r.auth || r.auth.authStatus !== 'ok') {
        console.error(`auth sync refresh failed (${r?.reason || 'unknown'}).`);
        return 1;
      }
      currentAuth = r.auth;
    }
    const res = await pushAuthToTargets(dataDir, currentAuth, rawTargets, { force, quiet });
    return res.ok ? 0 : 1;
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
    await commitAuthMonotonic(dataDir, next);
    console.log(`Imported ${next.email} (${next.models.length} models) into ${p.authFile}`);
    return 0;
  }
  console.error(`Unknown auth subcommand: ${sub}. Use: login | refresh | status | import | sync`);
  return 1;
}
