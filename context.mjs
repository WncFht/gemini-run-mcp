import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, readdirSync, readFileSync, realpathSync, statSync } from 'node:fs';
import { basename, dirname, extname, matchesGlob, relative, resolve, sep } from 'node:path';

export const DEFAULT_MAX_BUNDLE_BYTES = 2_621_440; // 2.5 MB (safely below Gemini Web's ~3.33 MB truncation cliff)

const SKIP_DIRS = new Set([
  '.git', 'node_modules', '__pycache__', '.venv', 'venv', '.tox', '.mypy_cache',
  '.pytest_cache', '.ruff_cache', 'dist', 'build', 'target', '.next', '.nuxt',
  '.cache', 'wandb', 'swanlog', '.eggs',
]);
const LOCK_FILES = new Set([
  'package-lock.json', 'pnpm-lock.yaml', 'yarn.lock', 'bun.lock', 'bun.lockb',
  'uv.lock', 'poetry.lock', 'Pipfile.lock', 'Cargo.lock', 'composer.lock',
  'Gemfile.lock', 'go.sum', 'flake.lock',
]);
const SKIP_EXTS = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.svg', '.ico', '.bmp', '.tiff', '.avif',
  '.pdf', '.mp3', '.mp4', '.wav', '.mov', '.avi', '.mkv', '.flac', '.ogg', '.webm',
  '.zip', '.tar', '.gz', '.bz2', '.xz', '.7z', '.rar', '.whl', '.egg', '.deb', '.rpm',
  '.pyc', '.pyo', '.so', '.dylib', '.dll', '.exe', '.o', '.a', '.class', '.jar', '.wasm',
  '.pt', '.pth', '.ckpt', '.safetensors', '.bin', '.onnx', '.pb', '.tflite',
  '.parquet', '.arrow', '.feather', '.npy', '.npz', '.h5', '.hdf5', '.pkl', '.pickle',
  '.db', '.sqlite', '.sqlite3', '.ttf', '.otf', '.woff', '.woff2', '.eot',
  '.csv', '.tsv', '.jsonl', '.log', '.map', '.DS_Store',
]);

export function sniffBinaryMime(buf) {
  if (!buf || buf.length < 4) return '';
  if (buf.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) return 'image/png';
  if (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return 'image/jpeg';
  if (buf.subarray(0, 6).toString('ascii') === 'GIF87a' || buf.subarray(0, 6).toString('ascii') === 'GIF89a') return 'image/gif';
  if (buf.length >= 12 && buf.subarray(0, 4).toString('ascii') === 'RIFF') {
    const tag = buf.subarray(8, 12).toString('ascii');
    if (tag === 'WEBP') return 'image/webp';
    if (tag === 'WAVE') return 'audio/wav';
  }
  if (buf.subarray(0, 5).toString('ascii') === '%PDF-') return 'application/pdf';
  if (buf.subarray(0, 3).toString('ascii') === 'ID3') return 'audio/mpeg';
  // Exclude UTF-16LE BOM (0xFF 0xFE) and verify legal MPEG audio frame header bits.
  if (
    buf[0] === 0xff &&
    buf[1] !== 0xfe &&
    (buf[1] & 0xe0) === 0xe0 &&
    (buf[1] & 0x18) !== 0x08 &&
    (buf[1] & 0x06) !== 0x00 &&
    (buf[2] & 0xf0) !== 0xf0 &&
    (buf[2] & 0xf0) !== 0x00 &&
    (buf[2] & 0x0c) !== 0x0c
  ) {
    return 'audio/mpeg';
  }
  if (buf.length >= 12 && buf.subarray(4, 8).toString('ascii') === 'ftyp') {
    const brand = buf.subarray(8, 12).toString('ascii').toLowerCase();
    if (/^(isom|iso2|mp41|mp42|avc1|m4v |qt  )$/.test(brand)) return 'video/mp4';
  }
  return '';
}

function fileTypeForMime(mime) {
  if (mime.startsWith('image/')) return 'FILE_TYPE_IMAGE';
  if (mime === 'application/pdf') return 'FILE_TYPE_PDF';
  if (mime.startsWith('audio/')) return 'FILE_TYPE_AUDIO';
  if (mime.startsWith('video/')) return 'FILE_TYPE_VIDEO';
  if (mime.startsWith('text/')) return 'FILE_TYPE_TEXT';
  return 'FILE_TYPE_UNKNOWN';
}

function isExcludedOnExpand(relPath) {
  const parts = relPath.split('/');
  for (let i = 0; i < parts.length - 1; i++) {
    if (SKIP_DIRS.has(parts[i])) return true;
  }
  const base = parts[parts.length - 1];
  if (LOCK_FILES.has(base) || base === '.DS_Store') return true;
  if (/\.min\.(?:js|css)$/i.test(base)) return true;
  const ext = extname(base).toLowerCase();
  return ext ? SKIP_EXTS.has(ext) : false;
}

function isGitRepo(realCwd) {
  try {
    execFileSync('git', ['rev-parse', '--is-inside-work-tree'], { cwd: realCwd, stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
}

function walkDirFiles(realCwd, subDir) {
  const start = subDir === '.' ? realCwd : resolve(realCwd, subDir);
  if (!existsSync(start)) return [];
  const out = [];
  const stack = [start];
  while (stack.length) {
    const cur = stack.pop();
    let entries;
    try { entries = readdirSync(cur, { withFileTypes: true }); } catch { continue; }
    for (const e of entries) {
      if (e.isDirectory()) {
        if (!SKIP_DIRS.has(e.name)) stack.push(resolve(cur, e.name));
      } else if (e.isFile() || e.isSymbolicLink()) {
        const rel = relative(realCwd, resolve(cur, e.name)).replace(/\\/g, '/');
        if (rel && !rel.startsWith('..')) out.push(rel);
      }
    }
  }
  return out.sort();
}

function enumerateSubtree(realCwd, prefix, inGit) {
  const clean = !prefix || prefix === '.' ? '.' : prefix.replace(/^\.\/+/, '').replace(/\/+$/, '');
  if (inGit) {
    try {
      const args = ['ls-files', '-z', '--cached', '--others', '--exclude-standard'];
      if (clean !== '.') args.push('--', clean);
      const raw = execFileSync('git', args, { cwd: realCwd, maxBuffer: 32 * 1024 * 1024 });
      return raw.toString('utf8').split('\0').filter(Boolean).sort();
    } catch {
      // Fall through to filesystem walk.
    }
  }
  return walkDirFiles(realCwd, clean);
}

function hasGlobMagic(s) {
  return /[*?[\]{}]/.test(s);
}

function staticGlobPrefix(pattern) {
  const parts = pattern.split('/');
  const out = [];
  for (const p of parts) {
    if (hasGlobMagic(p)) break;
    out.push(p);
  }
  return out.length ? out.join('/') : '.';
}

function assertSafeRelativePattern(raw, norm) {
  if (norm.startsWith('/') || norm.split('/').includes('..')) {
    throw new Error(`File pattern escapes cwd boundary: ${raw}`);
  }
}

function assertWithinCwd(realCwd, realTarget, label) {
  const prefix = realCwd.endsWith(sep) ? realCwd : realCwd + sep;
  if (realTarget !== realCwd && !realTarget.startsWith(prefix)) {
    throw new Error(`File escapes cwd boundary: ${label}`);
  }
}

function matchesNegation(relPath, negPat) {
  if (matchesGlob(relPath, negPat)) return true;
  if (!hasGlobMagic(negPat)) {
    const dir = negPat.replace(/\/+$/, '');
    if (relPath === dir || relPath.startsWith(dir + '/')) return true;
  }
  return false;
}

function resolveFileEntries(realCwd, rawFiles, inGit) {
  let ordered = [];
  const byRel = new Map();
  const addEntry = entry => {
    if (byRel.has(entry.relPath)) return;
    byRel.set(entry.relPath, entry);
    ordered.push(entry);
  };

  for (const rawItem of Array.isArray(rawFiles) ? rawFiles : []) {
    const raw = String(rawItem || '').trim();
    if (!raw) continue;

    if (raw.startsWith('!')) {
      const neg = raw.slice(1).trim().replace(/^\.\/+/, '').replace(/\\/g, '/');
      if (!neg) continue;
      const negGlob = neg.endsWith('/') ? `${neg}**` : neg;
      ordered = ordered.filter(e => !matchesNegation(e.relPath, negGlob));
      byRel.clear();
      for (const e of ordered) byRel.set(e.relPath, e);
      continue;
    }

    const norm = raw.replace(/\\/g, '/').replace(/^\.\/+/, '');
    if (hasGlobMagic(norm)) {
      assertSafeRelativePattern(raw, norm);
      const prefix = staticGlobPrefix(norm);
      const candidates = enumerateSubtree(realCwd, prefix, inGit);
      for (const rel of candidates) {
        if (isExcludedOnExpand(rel) || !matchesGlob(rel, norm)) continue;
        let realTarget;
        try { realTarget = realpathSync(resolve(realCwd, rel)); } catch { continue; }
        try { assertWithinCwd(realCwd, realTarget, rel); } catch { continue; }
        try { if (!statSync(realTarget).isFile()) continue; } catch { continue; }
        addEntry({ relPath: rel, realPath: realTarget, explicit: false });
      }
      continue;
    }

    const target = resolve(realCwd, raw);
    let realTarget;
    try { realTarget = realpathSync(target); } catch {
      throw new Error(`File not found or unreadable: ${raw}`);
    }
    assertWithinCwd(realCwd, realTarget, raw);
    const st = statSync(realTarget);
    if (st.isFile()) {
      const relPath = relative(realCwd, realTarget).replace(/\\/g, '/');
      addEntry({ relPath, realPath: realTarget, explicit: true });
    } else if (st.isDirectory()) {
      const relDir = relative(realCwd, realTarget).replace(/\\/g, '/') || '.';
      const candidates = enumerateSubtree(realCwd, relDir, inGit);
      for (const rel of candidates) {
        if (isExcludedOnExpand(rel)) continue;
        let rt;
        try { rt = realpathSync(resolve(realCwd, rel)); } catch { continue; }
        try { assertWithinCwd(realCwd, rt, rel); } catch { continue; }
        try { if (!statSync(rt).isFile()) continue; } catch { continue; }
        addEntry({ relPath: rel, realPath: rt, explicit: false });
      }
    } else {
      throw new Error(`Path is not a regular file or directory: ${raw}`);
    }
  }
  return ordered;
}

function buildCompactRepoMap(realCwd, sentSet, inGit) {
  if (!inGit || sentSet.size === 0) return '';
  let tracked;
  try {
    tracked = execFileSync('git', ['ls-files', '-z'], { cwd: realCwd, maxBuffer: 32 * 1024 * 1024 })
      .toString('utf8')
      .split('\0')
      .filter(p => p && !isExcludedOnExpand(p));
  } catch {
    return '';
  }
  if (!tracked.length) return '';

  const sentDirs = new Set([...sentSet].map(p => dirname(p)));
  const siblings = [];
  const dirCounts = new Map();
  for (const p of tracked) {
    if (!sentSet.has(p) && sentDirs.has(dirname(p)) && siblings.length < 40) {
      siblings.push(p);
    }
    const parts = p.split('/');
    const key = parts.length >= 3 ? `${parts[0]}/${parts[1]}` : parts[0];
    dirCounts.set(key, (dirCounts.get(key) || 0) + 1);
  }

  const lines = [];
  if (siblings.length) {
    lines.push('Sibling files not included in this turn:');
    for (const s of siblings) lines.push(`  - ${s}`);
  }
  const topDirs = [...dirCounts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 30);
  if (topDirs.length > 1) {
    lines.push('Repository code directories (pass via files[] on next turn if needed):');
    for (const [d, n] of topDirs) lines.push(`  - ${d}/ (${n} files)`);
  }
  const out = lines.join('\n');
  return out.length > 4096 ? out.slice(0, 4096) + '\n…' : out;
}

function numberLines(text) {
  if (!text) return '';
  const lines = text.split(/\r?\n/);
  if (lines.length && lines[lines.length - 1] === '') lines.pop();
  return lines.map((line, i) => `${i + 1}| ${line}`).join('\n');
}

function formatBudgetExceededError(bundleBytes, maxBundleBytes, texts, diffBytes) {
  const dirTotals = new Map();
  for (const t of texts) {
    const parts = t.relPath.split('/');
    const key = parts.length >= 3 ? `${parts[0]}/${parts[1]}` : (parts.length === 2 ? parts[0] : '.');
    dirTotals.set(key, (dirTotals.get(key) || 0) + t.rawBytes);
  }
  const topDirs = [...dirTotals.entries()].sort((a, b) => b[1] - a[1]).slice(0, 5);
  const topFiles = [...texts].sort((a, b) => b.rawBytes - a.rawBytes).slice(0, 5);
  const fmtMb = b => `${(b / 1048576).toFixed(2)} MB`;
  const fmtKb = b => `${(b / 1024).toFixed(1)} KB`;
  const lines = [
    `Context bundle is ${fmtMb(bundleBytes)} (exceeds maxBundleBytes ${fmtMb(maxBundleBytes)}; Gemini Web truncates >3.3 MB).`,
  ];
  if (diffBytes) lines.push(`  gitDiff: ${fmtKb(diffBytes)}`);
  if (topDirs.length) {
    lines.push('Largest directories:');
    for (const [d, b] of topDirs) lines.push(`  - ${d}: ${fmtKb(b)}`);
  }
  if (topFiles.length) {
    lines.push('Largest files:');
    for (const f of topFiles) lines.push(`  - ${f.relPath}: ${fmtKb(f.rawBytes)}`);
  }
  lines.push('Exclude bulky paths with !pattern (e.g. "!**/docs/**", "!**/tests/**") or split across parallel gemini_run calls.');
  return new Error(lines.join('\n'));
}

function runGitDiff(realCwd, gitDiff) {
  let args;
  if (typeof gitDiff === 'string') {
    const s = gitDiff.trim();
    if (!s) return '';
    if (s === 'working') args = [];
    else if (s === 'staged') args = ['--cached'];
    else {
      if (s.startsWith('-')) throw new Error(`Invalid gitDiff ref "${s}".`);
      args = [s];
    }
  } else if (gitDiff && typeof gitDiff === 'object') {
    if (gitDiff.mode === 'working' || !gitDiff.mode) args = [];
    else if (gitDiff.mode === 'staged') args = ['--cached'];
    else if (gitDiff.mode === 'ref') {
      const ref = String(gitDiff.ref || '').trim();
      if (!ref || ref.startsWith('-')) throw new Error(`Invalid gitDiff.ref "${ref}".`);
      args = [ref];
    } else {
      throw new Error(`Unsupported gitDiff.mode "${gitDiff.mode}". Use: working, staged, ref.`);
    }
  } else {
    return '';
  }
  return execFileSync('git', ['diff', '--no-ext-diff', '--no-textconv', ...args, '--'], {
    cwd: realCwd,
    encoding: 'utf8',
    maxBuffer: 16 * 1024 * 1024,
  });
}

export async function prepareTurnContext({
  cwd = process.cwd(),
  files = [],
  gitDiff = null,
  syncedFiles = null,
  maxInlineBytes = 49152,
  maxBundleBytes = DEFAULT_MAX_BUNDLE_BYTES,
  uploadFn,
  signal,
} = {}) {
  const realCwd = realpathSync(resolve(cwd));
  if (!statSync(realCwd).isDirectory()) throw new Error(`cwd is not a directory: ${cwd}`);

  const hasFiles = Array.isArray(files) && files.some(f => String(f || '').trim());
  const inGit = hasFiles ? isGitRepo(realCwd) : false;
  const entries = hasFiles ? resolveFileEntries(realCwd, files, inGit) : [];

  const binaries = [];
  const sentTexts = [];
  const unchangedPaths = [];
  const sentHashes = {};
  let skippedBinary = 0;

  for (const entry of entries) {
    const buf = readFileSync(entry.realPath);
    const binaryMime = sniffBinaryMime(buf);
    if (binaryMime) {
      if (entry.explicit) {
        binaries.push({ name: basename(entry.realPath), relPath: entry.relPath, mimeType: binaryMime, data: buf });
      } else {
        skippedBinary++;
      }
      continue;
    }
    if (buf.subarray(0, 8192).includes(0)) {
      if (entry.explicit) {
        throw new Error(`Unsupported binary file (contains NUL bytes): ${entry.relPath}`);
      }
      skippedBinary++;
      continue;
    }
    const sha = createHash('sha256').update(buf).digest('hex').slice(0, 16);
    if (syncedFiles && syncedFiles[entry.relPath] === sha) {
      unchangedPaths.push(entry.relPath);
      continue;
    }
    const text = buf.toString('utf8');
    const numbered = numberLines(text);
    const lineCount = text ? (text.endsWith('\n') ? text.split(/\r?\n/).length - 1 : text.split(/\r?\n/).length) : 0;
    sentHashes[entry.relPath] = sha;
    sentTexts.push({
      relPath: entry.relPath,
      lineCount,
      rawBytes: buf.length,
      numbered,
    });
  }

  const diff = gitDiff ? runGitDiff(realCwd, gitDiff) : '';
  const hasDiff = Boolean(diff.trim());

  const parts = [];
  if (hasDiff) {
    parts.push(`=== GIT DIFF ===\n${diff.trimEnd()}\n`);
  }
  if (sentTexts.length || unchangedPaths.length) {
    const manifest = ['=== CONTEXT MANIFEST ==='];
    if (sentTexts.length) {
      manifest.push(`Sent files (${sentTexts.length}):`);
      for (const t of sentTexts) manifest.push(`- ${t.relPath} (${t.lineCount} lines, ${t.rawBytes} bytes)`);
    }
    if (unchangedPaths.length) {
      const sample = unchangedPaths.slice(0, 20).join(', ');
      const more = unchangedPaths.length > 20 ? `, ... (+${unchangedPaths.length - 20} more)` : '';
      manifest.push(`Unchanged since earlier turn in this session (${unchangedPaths.length} files skipped): ${sample}${more}`);
    }
    parts.push(manifest.join('\n') + '\n');
  }

  // Attach a compact repo map on base turns so Gemini can flag missing cross-module files.
  const isBaseTurn = !syncedFiles || Object.keys(syncedFiles).length === 0;
  if (isBaseTurn && sentTexts.length) {
    const repoMap = buildCompactRepoMap(realCwd, new Set(sentTexts.map(t => t.relPath)), inGit);
    if (repoMap) parts.push(`=== REPO MAP ===\n${repoMap}\n`);
  }

  for (const t of sentTexts) {
    parts.push(`=== FILE: ${t.relPath} (${t.lineCount} lines) ===\n${t.numbered}\n`);
  }

  const bundleText = parts.join('\n');
  const bundleBytes = bundleText ? Buffer.byteLength(bundleText, 'utf8') : 0;
  if (maxBundleBytes > 0 && bundleBytes > maxBundleBytes) {
    throw formatBudgetExceededError(bundleBytes, maxBundleBytes, sentTexts, hasDiff ? Buffer.byteLength(diff, 'utf8') : 0);
  }

  const encodedBytes = bundleText ? encodeURIComponent(bundleText).length : 0;
  const shouldInline = Boolean(bundleText) && encodedBytes <= maxInlineBytes;

  const binaryNameCounts = new Map();
  for (const b of binaries) binaryNameCounts.set(b.name, (binaryNameCounts.get(b.name) || 0) + 1);
  const usedNames = new Set(['context-bundle.txt']);
  const toUpload = binaries.map(b => {
    let base = binaryNameCounts.get(b.name) > 1 || usedNames.has(b.name)
      ? b.relPath.replaceAll('/', '__')
      : b.name;
    let name = base;
    for (let i = 1; usedNames.has(name); i++) name = `${i}__${base}`;
    usedNames.add(name);
    return { ...b, name };
  });
  if (bundleText && !shouldInline) {
    toUpload.push({
      name: 'context-bundle.txt',
      mimeType: 'text/plain',
      data: Buffer.from(bundleText, 'utf8'),
    });
  }
  if (toUpload.length && typeof uploadFn !== 'function') {
    throw new Error('uploadFn is required when binary or oversized text files must be uploaded.');
  }

  const attachments = await Promise.all(
    toUpload.map(async item => {
      const blobId = await uploadFn({
        data: item.data,
        mimeType: item.mimeType,
        filename: item.name,
        signal,
      });
      return {
        name: item.name,
        blob: {
          fileType: fileTypeForMime(item.mimeType),
          mimeType: item.mimeType,
          blobId,
        },
      };
    }),
  );

  return {
    inlineText: shouldInline ? bundleText : '',
    attachments,
    sentHashes,
    stats: {
      mode: !bundleText ? (binaries.length ? 'media' : 'none') : (shouldInline ? 'inline' : 'bundle'),
      sentFiles: sentTexts.length,
      unchangedFiles: unchangedPaths.length,
      ...(skippedBinary ? { skippedBinary } : {}),
      bundleBytes,
      inlineEncodedBytes: shouldInline ? encodedBytes : 0,
      inlinedFiles: shouldInline ? sentTexts.length : 0,
      uploadedFiles: attachments.length,
    },
  };
}
