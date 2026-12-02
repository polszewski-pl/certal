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

/**
 * Converts a glob pattern with `**`, `*` and `?` to a regular expression over `/`-separated paths.
 * The match ignores letter case on every platform, so `Policies/x.sql` and `policies/x.sql`, which are
 * one file on Windows and macOS, always belong to the same scope.
 */
export function globToRegExp(glob: string): RegExp {
  let out = '';
  for (let i = 0; i < glob.length; i += 1) {
    const ch = glob[i] as string;
    if (ch === '*') {
      if (glob[i + 1] === '*') {
        i += 1;
        if (glob[i + 1] === '/') { i += 1; out += '(?:.*/)?'; } else out += '.*';
      } else out += '[^/]*';
    } else if (ch === '?') out += '[^/]';
    else out += ch.replace(/[.+^${}()|[\]\\]/g, '\\$&');
  }
  return new RegExp(`^${out}$`, 'i');
}

/**
 * One spelling for an object id that may be a path: `/` as the separator, no leading `./`, no empty
 * segments. Returns null for an absolute path and for a path with a `..` segment, so two spellings
 * can never name the same file and no id can leave the project directory.
 */
export function normalizeObjectPath(input: string): string | null {
  if (typeof input !== 'string' || input === '') return null;
  const slashed = input.replace(/\\/g, '/');
  if (slashed.startsWith('/') || /^[A-Za-z]:(\/|$)/.test(slashed)) return null;
  const parts = slashed.split('/').filter((segment) => segment !== '' && segment !== '.');
  if (parts.length === 0 || parts.includes('..')) return null;
  return parts.join('/');
}

/** The directory of a whole-directory pattern: `''` for `**`, `'src/'` for `src/**`. Null for any other pattern. */
function wholeDirectory(pattern: string): string | null {
  if (pattern === '**') return '';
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
    .map((scope) => ({ scope, patterns: scope.paths.filter((pattern) => globToRegExp(pattern).test(normalized)) }))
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
