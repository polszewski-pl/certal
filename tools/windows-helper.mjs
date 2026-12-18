// Check the source pin before staging and verify the actual installed bytes in CI.
import fs from 'node:fs';
import path from 'node:path';
import { verifyWorker, worker } from '../core/adapters/windows-python.ts';

const mode = process.argv[2];
const external = process.argv[3];
const root = external ? path.resolve(external) : path.resolve(import.meta.dirname, '..');
const dist = path.join(root, 'dist');
const target = path.join(dist, 'adapters/windows/WitnessJob.py');

if (mode === 'stage' && !external) {
  verifyWorker(worker);
  fs.mkdirSync(path.dirname(target), { recursive: true });
  fs.copyFileSync(worker, target);
} else if (mode !== 'check-package') {
  throw new Error('Expected stage or check-package [installed directory].');
}
verifyWorker(target);
for (const dir of external ? [root] : [dist, path.join(root, 'bin'), path.dirname(worker)]) {
  for (const name of fs.readdirSync(dir, { recursive: true })) {
    if (/\.(exe|dll|node|pyd|pyc|cs|so|dylib|com|msi)$/i.test(name) || /WitnessJob\.build\.json$/i.test(name)) {
      throw new Error('Unexpected native or generated file: ' + name);
    }
  }
}
