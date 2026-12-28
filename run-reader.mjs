import { accessSync, constants, readFileSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';

export const defaultDataDir = join(process.env.XDG_STATE_HOME || join(homedir(), '.local', 'state'), 'gemini-run-mcp');
export const sessionIdPattern = /^g_[0-9a-f]{16}$/;
export const cloudSessionPattern = /^c_[A-Za-z0-9_-]{6,128}$/;
export const runIdPattern = /^run_[0-9a-f]{16}$/;
export const TERMINAL_STATUSES = new Set(['completed', 'failed', 'cancelled', 'stale', 'timeout', 'needs_input']);

export function readJsonIfExists(path) {
  try { return JSON.parse(readFileSync(path, 'utf8')); }
  catch (err) { if (err.code !== 'ENOENT') throw err; return null; }
}

export function assertReadableSessionsDir(dataDir) {
  const dir = join(dataDir, 'sessions');
  if (!statSync(dir).isDirectory()) throw new Error(dir + ' must be a directory');
  accessSync(dir, constants.R_OK | constants.X_OK);
  return dir;
}

export function isPidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try { process.kill(pid, 0); return true; }
  catch (err) { return err?.code === 'EPERM'; }
}

export const isOwnerDead = state =>
  state?.status === 'running' && (!state.ownerPid || !isPidAlive(state.ownerPid));

export const isRouted = state =>
  Boolean(state?.conversationId && (state.rootRequestId || state.requestId));

export function readRunReadOnly(dataDir, sessionId, runId) {
  const dir = assertReadableSessionsDir(dataDir);
  if (!sessionIdPattern.test(sessionId) || !runIdPattern.test(runId)) throw new Error('Invalid sessionId or runId');
  const current = readJsonIfExists(join(dir, sessionId + '.json'));
  if (current?.runId === runId) return current;
  const archived = readJsonIfExists(join(dataDir, 'outputs', runId + '.json'));
  return archived?.sessionId === sessionId && archived.runId === runId ? archived : null;
}

export const sinceUpdateSec = updatedAt =>
  updatedAt ? Math.max(0, Math.floor((Date.now() - updatedAt) / 1000)) : 0;
