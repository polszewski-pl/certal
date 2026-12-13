// Build only in a checkout, never during command execution or npm installation.
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const sourceDir = path.join(root, 'core/adapters/windows');
const outputDir = path.join(root, 'dist/adapters/windows');
const source = path.join(sourceDir, 'WitnessJob.cs');
const binary = 'WitnessJob.exe';
const exe = path.join(sourceDir, binary);
const record = path.join(sourceDir, 'WitnessJob.build.json');
const digest = file => createHash('sha256').update(fs.readFileSync(file)).digest('hex');

function compile() {
  if (process.platform !== 'win32') throw new Error('Build WitnessJob on Windows with .NET Framework 4.x.');
  const compiler = path.join(process.env.SystemRoot ?? 'C:\\Windows', 'Microsoft.NET/Framework/v4.0.30319/csc.exe');
  execFileSync(compiler, ['/nologo', '/target:exe', '/platform:anycpu', '/optimize+', '/warnaserror+', `/out:${exe}`, source],
    { cwd: sourceDir, stdio: 'inherit', windowsHide: true });
  fs.writeFileSync(record, JSON.stringify({ source: digest(source), sha256: digest(exe) }));
}

function verify() {
  const metadata = JSON.parse(fs.readFileSync(record, 'utf8'));
  const sha256 = digest(exe);
  if (metadata.source !== digest(source) || metadata.sha256 !== sha256 ||
      (process.env.EXPECTED_HELPER_SHA256 !== undefined && process.env.EXPECTED_HELPER_SHA256 !== sha256)) {
    throw new Error('Windows helper failed source or executable digest verification.');
  }
  return sha256;
}

const mode = process.argv[2];
if (mode === 'build') {
  compile();
  const sha256 = verify();
  console.log(`Built ${binary} SHA-256 ${sha256}`);
  if (process.env.GITHUB_OUTPUT) fs.appendFileSync(process.env.GITHUB_OUTPUT, `sha256=${sha256}\n`);
} else if (mode === 'verify') {
  if (!process.env.EXPECTED_HELPER_SHA256) throw new Error('Missing Windows build digest.');
  console.log(`Verified ${binary} SHA-256 ${verify()}`);
} else if (mode === 'stage') {
  if (process.platform === 'win32' && process.env.EXPECTED_HELPER_SHA256 === undefined) compile();
  if (fs.existsSync(exe) || fs.existsSync(record) || process.env.EXPECTED_HELPER_SHA256 !== undefined) {
    const expected = verify();
    fs.mkdirSync(outputDir, { recursive: true });
    const target = path.join(outputDir, binary);
    fs.copyFileSync(exe, target);
    if (digest(target) !== expected) throw new Error('Windows helper changed during build.');
  }
} else if (mode === 'check-package') {
  if (!fs.existsSync(record) || !fs.existsSync(exe)) throw new Error('Packaging requires the Windows build artifact. See CONTRIBUTING.md.');
  if (digest(path.join(outputDir, binary)) !== verify()) throw new Error('Windows helper missing or changed in dist.');
} else {
  throw new Error('Expected build, verify, stage or check-package.');
}
