import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { ManifestScope } from './manifest.ts';

/**
 * Optional watcher that turns a manual file save into a human edit.
 *
 * The slot of a file is `(scope, class, relative path, "sha256")` and holds the hash of the file
 * content. An agent declares the new hash in its batch before it writes the file, so a write that
 * matches the slot is the agent's own. Any other change is reported as a human edit, which raises
 * the scope epoch and evicts a colliding agent lease. A deleted file is reported with the value null.
 *
 * Limit: the watcher cannot tell who wrote a file. A process that writes a file without a batch
 * is treated as the human. Use the watcher only where agents write through the gate.
 */

export const FILE_FIELD = 'sha256';

/** Longest object id that the gate reads. */
export const MAX_OBJECT_ID_LENGTH = 1024;

/** Matches one path segment against a segment pattern with `*` and `?`. Linear in practice, never exponential. */
function matchSegment(pattern: string, text: string): boolean {
  let p = 0;
  let t = 0;
  let star = -1;
  let mark = 0;
  while (t < text.length) {
    if (p < pattern.length && (pattern[p] === '?' || pattern[p] === text[t])) { p += 1; t += 1; }
    else if (p < pattern.length && pattern[p] === '*') { star = p; mark = t; p += 1; }
    else if (star >= 0) { p = star + 1; mark += 1; t = mark; }
    else return false;
  }
  while (p < pattern.length && pattern[p] === '*') p += 1;
  return p === pattern.length;
}

/**
 * Tells whether a `/`-separated path matches a glob pattern. `*` and `?` stay inside one segment,
 * and a segment `**` stands for any number of segments, also none. A pattern without a wildcard
 * names a file or a directory with everything below it.
 *
 * The match ignores letter case on every platform, so `Policies/x.sql` and `policies/x.sql`, which
 * are one file on Windows and macOS, always belong to the same scope. It uses no regular expression:
 * the time grows with the product of the two lengths, so no input can stall it.
 */
export function matchGlob(pattern: string, relativePath: string): boolean {
  const glob = pattern.toLowerCase();
  const text = relativePath.toLowerCase();
  if (!/[*?]/.test(glob)) return text === glob || text.startsWith(`${glob}/`);
  const segments = text.split('/');
  // `reach[i]` is true when the pattern read so far matches the first `i` segments of the path.
  let reach = new Array<boolean>(segments.length + 1).fill(false);
  reach[0] = true;
  for (const part of glob.split('/')) {
    const next = new Array<boolean>(segments.length + 1).fill(false);
    if (part === '**') {
      let open = false;
      for (let i = 0; i <= segments.length; i += 1) {
        open = open || reach[i] === true;
        next[i] = open;
      }
    } else {
      const segmentPattern = part.replace(/\*+/g, '*');
      for (let i = 0; i < segments.length; i += 1) {
        if (reach[i] === true && matchSegment(segmentPattern, segments[i] as string)) next[i + 1] = true;
      }
    }
    reach = next;
  }
  return reach[segments.length] === true;
}

/** The reason why a text cannot be a path pattern of a scope, or null. */
export function patternProblem(pattern: string): string | null {
  if (pattern === '') return 'is empty';
  if (/[{}[\]]/.test(pattern)) return 'uses "{", "}", "[" or "]", which the matcher does not have; write one pattern per alternative';
  if (pattern.includes('\\')) return 'uses "\\"; write "/" between directories';
  if (pattern.startsWith('/') || /^[A-Za-z]:/.test(pattern)) return 'is absolute; write it relative to the manifest';
  if (pattern.endsWith('/')) return `ends with "/"; write "${pattern}**" for everything in the directory`;
  if (pattern.split('/').some((segment) => segment === '..' || segment === '.' || segment === '')) return 'has an empty, "." or ".." segment';
  return null;
}

/** True for a control character and for a mark that changes the direction of the text around it. */
function hasUnsafeCharacter(text: string): boolean {
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (code <= 0x1f || (code >= 0x7f && code <= 0x9f)) return true;
    if (code === 0x200e || code === 0x200f || (code >= 0x202a && code <= 0x202e) || (code >= 0x2066 && code <= 0x2069)) return true;
  }
  return false;
}

/**
 * One spelling for an object id that may be a path: `/` as the separator, no leading `./`, no empty
 * segments, Unicode form NFC. Returns null for an absolute path, for a path with a `..` segment, for
 * an id longer than 1024 characters and for an id with a control or text-direction character, so two
 * spellings can never name the same file, no id can leave the project directory, and an id reads in
 * a log the way it is stored.
 */
export function normalizeObjectPath(input: string): string | null {
  if (typeof input !== 'string' || input === '' || input.length > MAX_OBJECT_ID_LENGTH) return null;
  if (hasUnsafeCharacter(input)) return null;
  const slashed = input.normalize('NFC').replace(/\\/g, '/');
  if (slashed.startsWith('/') || /^[A-Za-z]:(\/|$)/.test(slashed)) return null;
  const parts = slashed.split('/').filter((segment) => segment !== '' && segment !== '.');
  if (parts.length === 0 || parts.includes('..')) return null;
  return parts.join('/');
}

/** The directory of a whole-directory pattern: `''` for `**`, `'src/'` for `src/**`. Null for any other pattern. */
function wholeDirectory(pattern: string): string | null {
  if (pattern === '**') return '';
  // A pattern without a wildcard covers that path and everything below it.
  if (!/[*?]/.test(pattern)) return `${pattern.toLowerCase()}/`;
  if (!pattern.endsWith('/**')) return null;
  const dir = pattern.slice(0, -2);
  return /[*?]/.test(dir) ? null : dir.toLowerCase();
}

/** The text of a pattern before its first wildcard. */
function literalPrefix(pattern: string): string {
  const at = pattern.search(/[*?]/);
  return (at < 0 ? pattern : pattern.slice(0, at)).toLowerCase();
}

/**
 * The scopes that claim a path. The order of the scopes in the manifest does not matter.
 *
 * A whole-directory pattern (`dir/**` or `**`) is a fallback. It gives way to a pattern of another
 * scope that lies inside that directory: a deeper whole-directory pattern, or any other pattern
 * that starts there. So `**` gives way to `policies/**`, and `src/**` gives way to `src/db/**`
 * and to `src/*.sql`.
 *
 * Every other overlap is left as it is: `src/**` and a pattern like `**` + `/*.secret` both claim
 * `src/a.secret`, and the result has two scopes. A caller must treat such a path as owned by nobody.
 */
export function claimantsOfPath(scopes: readonly ManifestScope[], relativePath: string): ManifestScope[] {
  const normalized = normalizeObjectPath(relativePath);
  if (normalized === null) return [];
  const matches = scopes
    .map((scope) => ({ scope, patterns: scope.paths.filter((pattern) => matchGlob(pattern, normalized)) }))
    .filter((entry) => entry.patterns.length > 0);
  const givesWay = (wide: (typeof matches)[number], narrow: (typeof matches)[number]): boolean =>
    wide.patterns.every((pattern) => {
      const dir = wholeDirectory(pattern);
      if (dir === null) return false;
      return narrow.patterns.some((other) => {
        const otherDir = wholeDirectory(other);
        return literalPrefix(other).startsWith(dir) && (otherDir === null || otherDir.length > dir.length);
      });
    });
  return matches
    .filter((entry) => !matches.some((other) => other !== entry && givesWay(entry, other)))
    .map((entry) => entry.scope);
}

/** The one scope that owns the path, or null when no scope or more than one scope claims it. */
export function scopeOfPath(scopes: readonly ManifestScope[], relativePath: string): ManifestScope | null {
  const claimants = claimantsOfPath(scopes, relativePath);
  return claimants.length === 1 ? (claimants[0] as ManifestScope) : null;
}

/**
 * Checks where a write to an object of a file scope would really land. Returns the reason for a
 * refusal, or null.
 *
 * A symbolic link, also one in a parent directory, can lead the write into another scope or out of
 * the project: the real path must belong to the leased scope. A file with a second hard link has
 * another name that this check cannot see, so it is refused.
 */
export function linkProblem(baseDir: string, scopes: readonly ManifestScope[], scopeId: string, objectId: string): 'OBJECT_OUT_OF_SCOPE' | 'OBJECT_HARD_LINKED' | null {
  const parts = objectId.split('/');
  let existing = parts.length;
  // The deepest part of the path that exists. A link below it cannot exist.
  while (existing > 0 && fs.lstatSync(path.join(baseDir, ...parts.slice(0, existing)), { throwIfNoEntry: false }) === undefined) existing -= 1;
  if (existing === 0) return null;
  let real: string;
  let realBase: string;
  try {
    realBase = fs.realpathSync.native(baseDir);
    real = fs.realpathSync.native(path.join(baseDir, ...parts.slice(0, existing)));
  } catch {
    // A link that leads nowhere, or a path that cannot be read.
    return 'OBJECT_OUT_OF_SCOPE';
  }
  const relative = path.relative(realBase, path.join(real, ...parts.slice(existing)));
  if (relative === '' || relative.startsWith('..') || path.isAbsolute(relative)) return 'OBJECT_OUT_OF_SCOPE';
  const claimants = claimantsOfPath(scopes, relative.split(path.sep).join('/'));
  if (claimants.length !== 1 || claimants[0]?.id !== scopeId) return 'OBJECT_OUT_OF_SCOPE';
  if (existing === parts.length) {
    const stat = fs.statSync(real, { throwIfNoEntry: false });
    if (stat?.isFile() && stat.nlink > 1) return 'OBJECT_HARD_LINKED';
  }
  return null;
}

export function hashFile(file: string): string | null {
  try {
    return createHash('sha256').update(fs.readFileSync(file)).digest('hex');
  } catch {
    return null;
  }
}

export interface FileEditSink {
  /** Current value of the slot of a file, or undefined when the slot does not exist. */
  currentHash(scope: ManifestScope, relativePath: string): unknown;
  /** `hash` is null when the file was deleted. */
  humanEdit(scope: ManifestScope, relativePath: string, hash: string | null): Promise<void>;
}

export class HumanFileWatcher {
  private readonly baseDir: string;
  private readonly scopes: readonly ManifestScope[];
  private readonly sink: FileEditSink;
  private readonly ignore: readonly string[];
  private readonly debounceMs: number;
  private readonly timers = new Map<string, NodeJS.Timeout>();
  private watcher: fs.FSWatcher | null = null;
  private chain: Promise<void> = Promise.resolve();

  constructor(options: { readonly baseDir: string; readonly scopes: readonly ManifestScope[]; readonly sink: FileEditSink; readonly ignore?: readonly string[]; readonly debounceMs?: number }) {
    this.baseDir = options.baseDir;
    this.scopes = options.scopes;
    this.sink = options.sink;
    this.ignore = options.ignore ?? ['.git', 'node_modules', '.certal'];
    this.debounceMs = options.debounceMs ?? 50;
  }

  start(): void {
    if (this.watcher) return;
    this.watcher = fs.watch(this.baseDir, { recursive: true }, (_event, filename) => {
      if (typeof filename !== 'string') return;
      const relativePath = filename.split(path.sep).join('/');
      if (this.ignore.some((dir) => relativePath === dir || relativePath.startsWith(`${dir}/`))) return;
      const pending = this.timers.get(relativePath);
      if (pending) clearTimeout(pending);
      this.timers.set(relativePath, setTimeout(() => {
        this.timers.delete(relativePath);
        this.chain = this.chain.then(() => this.inspect(relativePath)).catch(() => {});
      }, this.debounceMs));
    });
  }

  /** Compares one file with its slot and reports a human edit when they differ. */
  async inspect(relativePath: string): Promise<void> {
    const file = path.join(this.baseDir, relativePath);
    const hash = hashFile(file);
    // A file that several scopes claim is reported to each of them: the human edit wins everywhere.
    for (const scope of claimantsOfPath(this.scopes, relativePath)) {
      const known = this.sink.currentHash(scope, relativePath);
      if (hash === null) {
        // A directory or an unreadable file is not a change. A file that is gone is one, when its slot holds a hash.
        if (fs.existsSync(file) || known === undefined || known === null) continue;
        await this.sink.humanEdit(scope, relativePath, null);
        continue;
      }
      if (known === hash) continue;
      await this.sink.humanEdit(scope, relativePath, hash);
    }
  }

  /** Resolves when every change seen so far has been handled. */
  async settled(): Promise<void> {
    while (this.timers.size > 0) await new Promise((resolve) => setTimeout(resolve, this.debounceMs));
    await this.chain;
  }

  stop(): void {
    this.watcher?.close();
    this.watcher = null;
    for (const timer of this.timers.values()) clearTimeout(timer);
    this.timers.clear();
  }
}
