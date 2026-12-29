import { execFileSync } from 'node:child_process';
import { readFileSync, realpathSync, statSync } from 'node:fs';
import { basename, extname, relative, resolve, sep } from 'node:path';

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
  maxInlineBytes = 49152,
  uploadFn,
  signal,
} = {}) {
  const realCwd = realpathSync(resolve(cwd));
  if (!statSync(realCwd).isDirectory()) throw new Error(`cwd is not a directory: ${cwd}`);

  const binaries = [];
  const texts = [];
  const seenRealTargets = new Set();

  for (const rawFile of Array.isArray(files) ? files : []) {
    const target = resolve(realCwd, String(rawFile));
    let realTarget;
    try {
      realTarget = realpathSync(target);
    } catch {
      throw new Error(`File not found or unreadable: ${rawFile}`);
    }
    const cwdPrefix = realCwd.endsWith(sep) ? realCwd : realCwd + sep;
    if (realTarget !== realCwd && !realTarget.startsWith(cwdPrefix)) {
      throw new Error(`File escapes cwd boundary: ${rawFile}`);
    }
    if (!statSync(realTarget).isFile()) {
      throw new Error(`Path is not a regular file: ${rawFile}`);
    }
    if (seenRealTargets.has(realTarget)) continue;
    seenRealTargets.add(realTarget);
    const buf = readFileSync(realTarget);
    const rawRel = relative(realCwd, realTarget);
    const relPath = sep === '\\' ? rawRel.replace(/\\/g, '/') : rawRel;
    const binaryMime = sniffBinaryMime(buf);
    if (binaryMime) {
      binaries.push({ relPath, name: basename(realTarget), mimeType: binaryMime, data: buf });
    } else {
      if (buf.subarray(0, 8192).includes(0)) {
        throw new Error(`Unsupported binary file (contains NUL bytes): ${rawFile}`);
      }
      const ext = extname(realTarget).toLowerCase();
      const mimeType = ext === '.md' || ext === '.markdown' ? 'text/markdown' : 'text/plain';
      texts.push({ relPath, name: basename(realTarget), mimeType, text: buf.toString('utf8'), data: buf });
    }
  }

  if (gitDiff) {
    const diff = runGitDiff(realCwd, gitDiff);
    if (diff.trim()) {
      const takenPaths = new Set([...binaries, ...texts].map(x => x.relPath));
      let diffPath = 'git.diff';
      for (let n = 1; takenPaths.has(diffPath); n++) {
        diffPath = `git-diff-${n}.diff`;
      }
      texts.push({
        relPath: diffPath,
        name: diffPath,
        mimeType: 'text/plain',
        text: diff,
        data: Buffer.from(diff, 'utf8'),
      });
    }
  }

  // Allocate unique display paths across ALL items before formatting inline files or uploading.
  const usedDisplayPaths = new Set();
  for (const item of [...texts, ...binaries]) {
    let displayPath = item.relPath || item.name;
    if (usedDisplayPaths.has(displayPath)) {
      let n = 2;
      while (usedDisplayPaths.has(`${displayPath}#${n}`)) n++;
      displayPath = `${displayPath}#${n}`;
    }
    usedDisplayPaths.add(displayPath);
    item.displayPath = displayPath;
  }

  const formatInlineFile = t => (t.data.length === 0
    ? `<file path="${t.displayPath}"></file>`
    : `<file path="${t.displayPath}">\n${t.text}\n</file>`);
  const allInlineBlock = texts.length ? texts.map(formatInlineFile).join('\n\n') : '';
  const allEncodedBytes = allInlineBlock ? encodeURIComponent(allInlineBlock).length : 0;
  const shouldInline = texts.length > 0 && allEncodedBytes <= maxInlineBytes;

  const inlinedTexts = shouldInline ? texts : texts.filter(t => t.data.length === 0);
  const uploadedTexts = shouldInline ? [] : texts.filter(t => t.data.length > 0);
  const inlineText = shouldInline
    ? allInlineBlock
    : (inlinedTexts.length ? inlinedTexts.map(formatInlineFile).join('\n\n') : '');
  const inlineEncodedBytes = inlineText ? encodeURIComponent(inlineText).length : 0;

  const toUpload = [...binaries, ...uploadedTexts];
  if (toUpload.length && typeof uploadFn !== 'function') {
    throw new Error('uploadFn is required when binary or oversized text files must be uploaded.');
  }
  const nameCounts = new Map();
  for (const item of [...inlinedTexts, ...toUpload]) nameCounts.set(item.name, (nameCounts.get(item.name) || 0) + 1);
  const usedNames = new Set(inlinedTexts.map(t => t.displayPath));
  const uploadItems = toUpload.map(item => {
    let uploadName = nameCounts.get(item.name) > 1 ? item.displayPath : item.name;
    if (usedNames.has(uploadName)) {
      let n = 2;
      while (usedNames.has(`${uploadName}#${n}`)) n++;
      uploadName = `${uploadName}#${n}`;
    }
    usedNames.add(uploadName);
    return { ...item, uploadName };
  });
  const attachments = await Promise.all(
    uploadItems.map(async item => {
      const blobId = await uploadFn({
        data: item.data,
        mimeType: item.mimeType,
        filename: item.uploadName,
        signal,
      });
      return {
        name: item.uploadName,
        blob: {
          fileType: fileTypeForMime(item.mimeType),
          mimeType: item.mimeType,
          blobId,
        },
      };
    }),
  );

  return {
    inlineText,
    attachments,
    stats: {
      inlineEncodedBytes,
      inlinedFiles: inlinedTexts.length,
      uploadedFiles: attachments.length,
    },
  };
}
