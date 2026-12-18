import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { promisify } from 'node:util';

export const worker = path.join(import.meta.dirname, 'windows', 'WitnessJob.py');
// Update only after reviewing the source change. Also used by prepack and CI.
const expected = '1e3932136c88212e93e414e1e60ea8e0c812bfae25c4321e78440e37eba52ae8';
export function verifyWorker(file: string): void {
  if (!fs.lstatSync(file).isFile() || createHash('sha256').update(fs.readFileSync(file)).digest('hex') !== expected) {
    throw new Error('Windows worker integrity check failed');
  }
}

function absolute(file: string): boolean {
  return /^[a-z]:[\\/]/i.test(file) && !/[:"]/.test(file.slice(2));
}

// No PATH search, store alias or project-local virtual environment. An
// operator-supplied path is authoritative, even if it is missing or invalid.
function locate(): string | undefined {
  if (process.env.CERTAL_WINDOWS_PYTHON !== undefined) return process.env.CERTAL_WINDOWS_PYTHON;
  const { ProgramFiles, LOCALAPPDATA, pythonLocation } = process.env;
  return [
    ProgramFiles && path.join(ProgramFiles, 'Python314', 'python.exe'),
    LOCALAPPDATA && path.join(LOCALAPPDATA, 'Programs', 'Python', 'Python314', 'python.exe'),
    pythonLocation && path.join(pythonLocation, 'python.exe'),
  ].find((file): file is string => !!file && absolute(file) && fs.existsSync(file));
}

const trustScript = [
  "$ErrorActionPreference = 'Stop'",
  "foreach ($file in @($env:CERTAL_EXE, $env:CERTAL_DLL)) {",
  '  $s = Get-AuthenticodeSignature -LiteralPath $file',
  "  if ($s.Status -ne 'Valid' -or $s.SignerCertificate.GetNameInfo('SimpleName',$false) -cne 'Python Software Foundation') { exit 1 }",
  '}',
  "[Console]::Write('verified')",
].join('\n');

function identity(file: string): string {
  const stat = fs.lstatSync(file, { bigint: true });
  if (!stat.isFile() || fs.realpathSync.native(file).toLowerCase() !== file.toLowerCase()) throw new Error('Invalid local file');
  return [file, stat.dev, stat.ino, stat.size, stat.ctimeNs, stat.mtimeNs].join('|');
}

const verify = promisify(execFile);
let verified: string | undefined;

type Selection = { launcher: string; identity: string; stillValid(): boolean } | { error: string };
export async function selectPython(cwd: string, remainingMs: number, signal?: AbortSignal): Promise<Selection> {
  const raw = locate();
  if (raw === undefined) return { error: 'Windows Python unavailable' };
  if (!absolute(raw) || path.basename(raw).toLowerCase() !== 'python.exe') return { error: 'Invalid CERTAL_WINDOWS_PYTHON' };
  const launcher = path.normalize(raw);
  const dll = path.join(path.dirname(launcher), 'python314.dll');
  const root = process.env.SystemRoot;
  if (!root || !absolute(root) || !fs.existsSync(launcher) || !fs.existsSync(dll)) return { error: 'Windows Python unavailable' };
  try {
    const base = fs.realpathSync.native(cwd);
    const relative = path.relative(base, launcher);
    if (!path.isAbsolute(relative) && !relative.startsWith('..\\')) return { error: 'Windows Python trust check failed' };
    const fingerprint = () => [identity(launcher), identity(dll)].join('|');
    const before = fingerprint();
    if (verified !== before) {
      // Fixed system tool, no profile, user modules, witness input or interpolated script.
      const ps = path.join(root, 'System32/WindowsPowerShell/v1.0');
      const result = await verify(path.join(ps, 'powershell.exe'), ['-NoLogo', '-NoProfile', '-NonInteractive', '-Command', trustScript], {
        cwd: ps, windowsHide: true, timeout: Math.max(1, Math.ceil(remainingMs)), signal,
        env: { SystemRoot: root, WINDIR: root, PSModulePath: path.join(ps, 'Modules'), CERTAL_EXE: launcher, CERTAL_DLL: dll },
      });
      if (result.stdout !== 'verified' || fingerprint() !== before) throw new Error('Verification failed');
      verified = before;
    }
    return {
      launcher, identity: before,
      stillValid() {
        try {
          verifyWorker(worker);
          return fingerprint() === before;
        } catch { return false; }
      },
    };
  } catch {
    return { error: 'Windows Python trust check failed' };
  }
}
