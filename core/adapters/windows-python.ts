import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import { userInfo } from 'node:os';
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

/** Advisory only. A path can indicate risk, never prove the agent lacks write access.
 * The launcher check below remains authoritative for signatures and worker selection. */
export function pythonLocationNotice(): string | undefined {
  const file = locate();
  if (!file || !absolute(file)) return;
  const inside = (parent: string | undefined) => {
    if (!parent || !absolute(parent)) return false;
    const rel = path.win32.relative(parent, file);
    return !path.win32.isAbsolute(rel) && rel !== '..' && !rel.startsWith('..\\');
  };
  const personal = [process.env.LOCALAPPDATA, process.env.USERPROFILE, userInfo().homedir].some(inside);
  const location = personal ? 'WARNING: per-user Python may be writable by the agent.'
    : inside(process.env.ProgramFiles) ? 'NOTE: verify Python directory permissions for the agent account.'
    : 'WARNING: custom Python location may be writable by the agent.';
  return location + ' Signatures do not cover the standard library. Directory ACLs were not checked.' +
    ' Use a PSF CPython 3.14 installation for all users, deny the agent write access to the whole installation,' +
    ' and set CERTAL_WINDOWS_PYTHON to the protected interpreter (for example %ProgramFiles%\\Python314\\python.exe).';
}

const trustScript = [
  "$ErrorActionPreference = 'Stop'",
  "[Console]::Write('S')",
  'Import-Module -Name "$PSHOME\\Modules\\Microsoft.PowerShell.Security\\Microsoft.PowerShell.Security.psd1"',
  "[Console]::Write('M')",
  "foreach ($file in @($env:CERTAL_EXE, $env:CERTAL_DLL)) {",
  '  $s = Microsoft.PowerShell.Security\\Get-AuthenticodeSignature -LiteralPath $file',
  "  if ($s.Status -ne 'Valid' -or $s.SignerCertificate.GetNameInfo('SimpleName',$false) -cne 'Python Software Foundation') { exit 1 }",
  "  [Console]::Write('V')",
  '}',
].join('\n');

// Use OS account folders for Windows caches, never project or caller search paths.
function verifierEnv(root: string, ps: string, launcher: string, dll: string): NodeJS.ProcessEnv {
  const system = path.join(root, 'System32');
  const home = userInfo().homedir;
  if (!absolute(home)) throw new Error('Invalid Windows profile');
  const local = path.join(home, 'AppData', 'Local');
  const temp = path.join(local, 'Temp');
  return {
    SystemRoot: root, WINDIR: root, PATH: [system, root, ps].join(';'), ComSpec: path.join(system, 'cmd.exe'),
    USERPROFILE: home, LOCALAPPDATA: local, APPDATA: path.join(home, 'AppData', 'Roaming'), TEMP: temp, TMP: temp,
    PSModulePath: path.join(ps, 'Modules'), CERTAL_EXE: launcher, CERTAL_DLL: dll,
  };
}

export type TrustStage = 'selection' | 'starting' | 'module' | 'interpreter' | 'runtime' | 'exit' | 'verified' | 'cached';

function identity(file: string): string {
  const stat = fs.lstatSync(file, { bigint: true });
  if (!stat.isFile() || fs.realpathSync.native(file).toLowerCase() !== file.toLowerCase()) throw new Error('Invalid local file');
  return [file, stat.dev, stat.ino, stat.size, stat.ctimeNs, stat.mtimeNs].join('|');
}

/** The limit of one signature check. It is separate from the deadline of the command that waits for the check. */
export const TRUST_LIMIT_MS = 30_000;

const verify = promisify(execFile);
let verified: string | undefined;

type Selection = { launcher: string; identity: string; stillValid(): boolean } | { error: string };
export async function selectPython(cwd: string, remainingMs: number, signal?: AbortSignal, progress?: (stage: TrustStage) => void): Promise<Selection> {
  const started = performance.now();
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
      const env = verifierEnv(root, ps, launcher, dll);
      const budget = remainingMs - (performance.now() - started);
      if (budget <= 0 || signal?.aborted) return { error: 'Windows Python trust check failed' };
      progress?.('starting');
      const pending = verify(path.join(ps, 'powershell.exe'), ['-NoLogo', '-NoProfile', '-NonInteractive', '-Command', trustScript], {
        cwd: ps, windowsHide: true, timeout: Math.ceil(budget), signal, env,
      });
      pending.child.stdin?.end();
      if (progress) {
        let marks = '';
        pending.child.stdout?.on('data', chunk => {
          marks += String(chunk);
          if (marks === 'S') progress('module');
          if (marks === 'SM') progress('interpreter');
          if (marks === 'SMV') progress('runtime');
          if (marks === 'SMVV') progress('exit');
        });
      }
      const result = await pending;
      if (result.stdout !== 'SMVV' || fingerprint() !== before) throw new Error('Verification failed');
      verified = before;
      progress?.('verified');
    } else progress?.('cached');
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
