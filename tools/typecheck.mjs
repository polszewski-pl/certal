import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');

function findTscJs() {
  const candidates = [
    process.env.CERTAL_TSC,
    path.join(root, 'node_modules', 'typescript', 'bin', 'tsc'),
  ].filter(Boolean);

  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }
  return null;
}

function findNodeTypesRoot() {
  const candidates = [
    path.join(root, 'node_modules', '@types'),
  ];
  for (const candidate of candidates) {
    if (fs.existsSync(path.join(candidate, 'node'))) {
      return candidate;
    }
  }
  return null;
}

const tscJs = findTscJs();
const typesRoot = findNodeTypesRoot();
const args = ['-p', path.join(root, 'tsconfig.json'), '--noEmit'];
if (typesRoot && !fs.existsSync(path.join(root, 'node_modules', '@types', 'node'))) {
  args.push('--typeRoots', typesRoot);
}

if (tscJs) {
  execFileSync(process.execPath, [tscJs, ...args], { stdio: 'inherit', cwd: root });
} else {
  const bin = process.platform === 'win32' ? 'tsc.cmd' : 'tsc';
  execFileSync(bin, args, { stdio: 'inherit', cwd: root, shell: process.platform === 'win32' });
}
