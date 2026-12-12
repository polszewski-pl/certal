import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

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

/** What the path rules need to know about a scope. A manifest declares scopes of this shape. */
export interface ScopePaths {
  readonly id: string;
  readonly classId: string;
  /** Glob patterns, relative to the manifest directory, of the files that belong to the scope. */
  readonly paths: readonly string[];
}

/** Longest object id that the gate reads. */
export const MAX_OBJECT_ID_LENGTH = 1024;

/**
 * One form for comparing a pattern with a path: compatibility characters are replaced by their plain
 * letters (the long s, the Kelvin sign and full-width letters read as `s`, `k` and ASCII), and letter
 * case is dropped. Two texts that a case-insensitive file system could take for the same name fold to
 * the same text. The fold is used for matching only. An object id is stored as it was written, in NFC.
 */
function fold(text: string): string {
  return text.normalize('NFKC').toLowerCase().normalize('NFKC');
}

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
 * The match ignores letter case and the Unicode form on every platform, so `Policies/x.sql` and
 * `policies/x.sql`, which are one file on Windows and macOS, always belong to the same scope. On a
 * case-sensitive file system this also puts `SRC/a` in the scope of `src/**`: a scope can only get
 * wider by it, never lose a file. It uses no regular expression:
 * the time grows with the product of the two lengths, so no input can stall it.
 */
export function matchGlob(pattern: string, relativePath: string): boolean {
  const glob = fold(pattern);
  const text = fold(relativePath);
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
  if (pattern.split('/').some((segment) => segment.includes('**') && segment !== '**')) {
    return 'has "**" joined to other text; "**" must be a whole segment, as in "**/*.sql" for files in every directory';
  }
  return null;
}

/** Characters that do not show, or that change how the text around them shows. */
const UNSAFE_RANGES: readonly (readonly [number, number])[] = [
  [0x0000, 0x001f], // C0 controls
  [0x007f, 0x009f], // DEL and C1 controls
  [0x00ad, 0x00ad], // soft hyphen
  [0x061c, 0x061c], // Arabic letter mark
  [0x115f, 0x1160], // Hangul fillers
  [0x200b, 0x200f], // zero-width characters and direction marks
  [0x2028, 0x202e], // line and paragraph separators, direction embeddings and overrides
  [0x2060, 0x206f], // word joiner, invisible operators, direction isolates
  [0x3164, 0x3164], // Hangul filler
  [0xfeff, 0xfeff], // byte order mark
  [0xffa0, 0xffa0], // half-width Hangul filler
];

function hasUnsafeCharacter(text: string): boolean {
  if (/\p{Default_Ignorable_Code_Point}/u.test(text)) return true;
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (UNSAFE_RANGES.some(([from, to]) => code >= from && code <= to)) return true;
  }
  return false;
}

/**
 * One spelling for an object id that may be a path: `/` as the separator, no leading `./`, no empty
 * segments, Unicode form NFC. Returns null for an absolute path, for a path with a `..` segment, for
 * an id longer than 1024 characters in its stored form and for an id with a control, invisible or
 * text-direction character, so two spellings can never name the same file, no id can leave the
 * project directory, and an id reads in a log the way it is stored.
 */
export function normalizeObjectPath(input: string): string | null {
  // A combining sequence shrinks in NFC, so the first limit is loose and the exact one comes after.
  if (typeof input !== 'string' || input === '' || input.length > MAX_OBJECT_ID_LENGTH * 4) return null;
  if (hasUnsafeCharacter(input)) return null;
  const slashed = input.normalize('NFC').replace(/\\/g, '/');
  if (slashed.length > MAX_OBJECT_ID_LENGTH) return null;
  if (slashed.startsWith('/') || /^[A-Za-z]:(\/|$)/.test(slashed)) return null;
  const parts = slashed.split('/').filter((segment) => segment !== '' && segment !== '.');
  if (parts.length === 0 || parts.includes('..')) return null;
  return parts.join('/');
}

/** The directory of a whole-directory pattern: `''` for `**`, `'src/'` for `src/**`. Null for any other pattern. */
function wholeDirectory(pattern: string): string | null {
  if (pattern === '**') return '';
  // A pattern without a wildcard covers that path and everything below it.
  if (!/[*?]/.test(pattern)) return `${fold(pattern)}/`;
  if (!pattern.endsWith('/**')) return null;
  const dir = pattern.slice(0, -2);
  return /[*?]/.test(dir) ? null : fold(dir);
}

/** The text of a pattern before its first wildcard. */
function literalPrefix(pattern: string): string {
  const at = pattern.search(/[*?]/);
  return fold(at < 0 ? pattern : pattern.slice(0, at));
}

const NO_PINS: ReadonlySet<string> = new Set();

/**
 * The scopes that claim a path. The order of the scopes in the manifest does not matter.
 *
 * 1. A pinned scope wins. When a scope with a pin matches the path, only pinned scopes claim it:
 *    a scope without a pin never takes a file that a pin covers, whatever the patterns look like.
 *    Two pinned scopes that match the same path both claim it.
 * 2. Among scopes without a pin, a whole-directory pattern (`dir/**`, `**` or a pattern without a
 *    wildcard) is a fallback. It gives way to a pattern of another scope that starts inside that
 *    directory. This rule looks at the text of the patterns. It only orders scopes that no pin
 *    covers, so a wrong guess moves a file between two unprotected scopes and nothing more.
 *
 * A result with more than one scope means that nobody owns the path. A caller must refuse it.
 */
export function claimantsOfPath(scopes: readonly ScopePaths[], relativePath: string, pinned: ReadonlySet<string> = NO_PINS): ScopePaths[] {
  const normalized = normalizeObjectPath(relativePath);
  if (normalized === null) return [];
  const matches = scopes
    .map((scope) => ({ scope, patterns: scope.paths.filter((pattern) => matchGlob(pattern, normalized)) }))
    .filter((entry) => entry.patterns.length > 0);
  const pinnedMatches = matches.filter((entry) => pinned.has(entry.scope.id));
  if (pinnedMatches.length > 0) return pinnedMatches.map((entry) => entry.scope);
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
export function scopeOfPath(scopes: readonly ScopePaths[], relativePath: string, pinned: ReadonlySet<string> = NO_PINS): ScopePaths | null {
  const claimants = claimantsOfPath(scopes, relativePath, pinned);
  return claimants.length === 1 ? (claimants[0] as ScopePaths) : null;
}

export interface LinkProblem {
  readonly reason: 'OBJECT_OUT_OF_SCOPE' | 'OBJECT_HARD_LINKED';
  /** One sentence for the agent and the operator. */
  readonly detail: string;
}

/**
 * Checks where a write to an object of a file scope would really land. Returns the reason for a
 * refusal, or null.
 *
 * A symbolic link, also one in a parent directory, can lead the write into another scope or out of
 * the project: the real path must belong to the leased scope. A file with a second hard link has
 * another name that this check cannot find without reading the whole disk. The other name may be in
 * a pinned scope or outside the project, so the file is refused, also when the second name is a
 * harmless backup.
 */
export function linkProblem(baseDir: string, scopes: readonly ScopePaths[], scopeId: string, objectId: string, pinned: ReadonlySet<string> = NO_PINS): LinkProblem | null {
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
    return { reason: 'OBJECT_OUT_OF_SCOPE', detail: `${objectId} is behind a link that leads nowhere or cannot be read` };
  }
  const relative = path.relative(realBase, path.join(real, ...parts.slice(existing)));
  if (relative === '' || relative.startsWith('..') || path.isAbsolute(relative)) {
    return { reason: 'OBJECT_OUT_OF_SCOPE', detail: `${objectId} is behind a link that leads out of the project` };
  }
  const realId = relative.split(path.sep).join('/');
  const claimants = claimantsOfPath(scopes, realId, pinned);
  if (claimants.length !== 1 || claimants[0]?.id !== scopeId) {
    return { reason: 'OBJECT_OUT_OF_SCOPE', detail: `${objectId} is a link to ${realId}, which does not belong to the scope ${scopeId}` };
  }
  if (existing === parts.length) {
    const stat = fs.statSync(real, { throwIfNoEntry: false });
    if (stat?.isFile() && stat.nlink > 1) {
      return {
        reason: 'OBJECT_HARD_LINKED',
        detail: `${objectId} has ${stat.nlink} names (hard links), and the other names cannot be found from here. Replace it with a copy that has one name, or remove the other names`,
      };
    }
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
  currentHash(scope: ScopePaths, relativePath: string): unknown;
  /** `hash` is null when the file was deleted. */
  humanEdit(scope: ScopePaths, relativePath: string, hash: string | null): Promise<void>;
}

export class HumanFileWatcher {
  private readonly baseDir: string;
  private readonly scopes: readonly ScopePaths[];
  private readonly pinned: ReadonlySet<string>;
  private readonly sink: FileEditSink;
  private readonly ignore: readonly string[];
  private readonly debounceMs: number;
  private readonly timers = new Map<string, NodeJS.Timeout>();
  private watcher: fs.FSWatcher | null = null;
  private chain: Promise<void> = Promise.resolve();

  constructor(options: { readonly baseDir: string; readonly scopes: readonly ScopePaths[]; readonly pinned?: ReadonlySet<string>; readonly sink: FileEditSink; readonly ignore?: readonly string[]; readonly debounceMs?: number }) {
    this.baseDir = options.baseDir;
    this.scopes = options.scopes;
    this.pinned = options.pinned ?? NO_PINS;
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
  async inspect(input: string): Promise<void> {
    const relativePath = normalizeObjectPath(input);
    if (!relativePath) return;
    const file = path.join(this.baseDir, relativePath);
    const hash = hashFile(file);
    // A file that several scopes claim is reported to each of them: the human edit wins everywhere.
    for (const scope of claimantsOfPath(this.scopes, relativePath, this.pinned)) {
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
