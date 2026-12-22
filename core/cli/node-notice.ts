// Node 26 before 26.15.1: malformed JSON can corrupt memory in JSON.parse (CVE-2026-143945). The server parses
// the messages of agents. Line 24 does not have the affected code.
// https://nodejs.org/en/blog/vulnerability/december-2026-json-parse-vulnerability
const FIXED = [26, 15, 1] as const;
const VERSION = /^v(\d{1,4})\.(\d{1,4})\.(\d{1,4})(-[\w.-]{1,64})?$/;

/** The version of a server comes from a file in the project, so it is checked before anyone prints it. */
export const isNodeVersion = (value: unknown): value is string => typeof value === 'string' && VERSION.test(value);

/** What to do about this Node version, if anything. A pre-release of the fixed version counts as older than it. */
export function nodeNotice(version: string): string | undefined {
  const match = VERSION.exec(version);
  if (!match || Number(match[1]) !== FIXED[0]) return undefined;
  const minor = Number(match[2]) - FIXED[1];
  const patch = Number(match[3]) - FIXED[2];
  const older = minor < 0 || (minor === 0 && (patch < 0 || (patch === 0 && match[4] !== undefined)));
  if (!older) return undefined;
  return `WARNING: Node ${version} has a critical JSON.parse vulnerability (CVE-2026-143945). Upgrade to ${FIXED.join('.')} or later.`;
}
