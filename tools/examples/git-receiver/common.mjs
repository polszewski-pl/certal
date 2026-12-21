import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export const main = 'refs/heads/main';
export const digest = data => createHash('sha256').update(data).digest('hex');
export const text = s => typeof s === 'string' && s.length > 0;
export const sha256 = s => text(s) && /^[a-f0-9]{64}$/.test(s);
export class Refusal extends Error {}

export function check(condition, reason) {
  if (!condition) throw new Refusal(reason);
}

export function failure(error) {
  if (error instanceof Refusal) {
    console.error(error.message);
    process.exitCode = 2;
  } else {
    console.error('GIT_REVIEW_UNAVAILABLE');
    process.exitCode = 1;
  }
}

function executable(file) {
  try {
    if (text(file) && path.isAbsolute(file)) {
      const binary = fs.realpathSync(file);
      fs.accessSync(binary, fs.constants.X_OK);
      if (fs.statSync(binary).isFile() && (process.platform !== 'win32' || /\.exe$/i.test(binary))) return binary;
    }
  } catch {
    // Keep host paths out of the protocol.
  }
  throw new Refusal('INVALID_GIT_EXECUTABLE');
}

function checkPolicy(repo, git) {
  // Inspect the repository's own keys without following any configuration includes.
  const keys = git(['config', '--local', '--no-includes', '--null', '--name-only', '--list']).split('\0');
  check(!keys.some(k => /^(?:hook\.|include(?:if)?\.|core\.(?:hookspath|fsmonitor)$|extensions\.worktreeconfig$)/i.test(k)),
    'UNSUPPORTED_GIT_POLICY');
  const hooks = path.join(repo, 'hooks');
  const info = fs.lstatSync(hooks, { throwIfNoEntry: false });
  if (info) {
    check(info.isDirectory() && fs.readdirSync(hooks, { withFileTypes: true })
      .every(entry => entry.isFile() && entry.name.endsWith('.sample')), 'UNSUPPORTED_GIT_POLICY');
  }
  check(git(['symbolic-ref', '--quiet', main], '', true) === null, 'UNSUPPORTED_GIT_POLICY');
}

// Paths and policy come from the operator, never from the proposal.
export function configuration([bare, scopeId, reviews, policyVersion, gitFile, ...rest]) {
  check(!rest.length && text(scopeId) && text(policyVersion) && text(bare) && text(reviews)
    && path.isAbsolute(bare) && path.isAbsolute(reviews), 'INVALID_CONFIGURATION');
  const binary = executable(gitFile);
  const repo = fs.realpathSync(bare);
  const reviewDir = fs.realpathSync(reviews);
  const env = {
    PATH: path.dirname(binary),
    GIT_CONFIG_GLOBAL: '', GIT_CONFIG_NOSYSTEM: '1', GIT_NO_LAZY_FETCH: '1', GIT_ALLOW_PROTOCOL: '',
    GIT_TERMINAL_PROMPT: '0', LC_ALL: 'C',
  };
  if (process.platform === 'win32') {
    const root = process.env.SystemRoot;
    check(text(root) && path.isAbsolute(root), 'INVALID_CONFIGURATION');
    env.SystemRoot = root;
    env.PATH += path.delimiter + path.join(root, 'System32');
  }

  function git(args, input = '', optional = false) {
    const result = spawnSync(binary, ['--no-replace-objects', '--git-dir', repo,
      '-c', 'core.hooksPath=/dev/null', '-c', 'hook.reference-transaction.enabled=false', ...args], {
      cwd: repo, input, env, windowsHide: true, timeout: 10_000, maxBuffer: 16 * 1024 * 1024,
    });
    if (result.error) throw result.error;
    if (optional && result.status === 1) return null;
    if (result.status !== 0) throw new Error('Git unavailable');
    return new TextDecoder('utf-8', { fatal: true }).decode(result.stdout).replace(/\r?\n$/, '');
  }

  check(git(['rev-parse', '--is-bare-repository']) === 'true', 'BARE_REPOSITORY_REQUIRED');
  checkPolicy(repo, git);
  const length = git(['rev-parse', '--show-object-format']) === 'sha256' ? 64 : 40;
  const oid = s => text(s) && s.length === length && /^[a-f0-9]+$/.test(s);
  const head = () => git(['rev-parse', '--verify', main]);
  const ancestor = (old, next) => git(['merge-base', '--is-ancestor', old, next], '', true) !== null;
  function verify(base, target) {
    check(oid(base) && oid(target) && base !== target, 'INVALID_RANGE');
    check(git(['cat-file', '-t', base]) === 'commit' && git(['cat-file', '-t', target]) === 'commit', 'INVALID_COMMIT');
    check(ancestor(base, target), 'NOT_FAST_FORWARD');
    return git(['rev-parse', '--verify', target + '^{tree}']);
  }
  return { binding: { repo, scopeId, policyVersion }, reviewDir, git, head, oid, ancestor, verify };
}

// Stopbar digests the index entries in byte order. A Git tree id uses a different encoding.
export function snapshot(git, tree) {
  const hash = createHash('sha256');
  const listing = git(['ls-tree', '-rz', '--full-tree', tree]);
  for (const entry of listing.split('\0')) {
    if (!entry) continue;
    const match = /^([0-7]+) (?:blob|commit) ([a-f0-9]+)\t(.+)$/s.exec(entry);
    check(match, 'INVALID_TREE');
    hash.update(match[1].replace(/^0+/, '') + ' ' + match[2] + ' ' + match[3] + '\0');
  }
  return hash.digest('hex');
}
