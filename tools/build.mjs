// Builds the npm package: compiles the layers of core/ except tests to dist/ (JavaScript and type declarations).
// Node.js does not strip types from files under node_modules, so the package ships compiled code, not .ts sources.
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const tsc = process.env.CERTAL_TSC ?? path.join(root, 'node_modules', 'typescript', 'bin', 'tsc');
if (!fs.existsSync(tsc)) {
  console.error('TypeScript compiler not found. Run `npm install`.');
  process.exit(1);
}
fs.rmSync(path.join(root, 'dist'), { recursive: true, force: true });
execFileSync(process.execPath, [tsc, '-p', path.join(root, 'tsconfig.build.json')], { stdio: 'inherit', cwd: root });
for (const layer of ['kernel', 'runtime', 'adapters', 'mcp', 'cli']) {
  if (!fs.existsSync(path.join(root, 'dist', layer, 'index.js'))) {
    console.error(`The build did not create dist/${layer}/index.js`);
    process.exit(1);
  }
}
execFileSync(process.execPath, [path.join(root, 'tools/windows-helper.mjs'), 'stage'], { stdio: 'inherit', cwd: root });
console.log('Built dist/ (kernel, runtime, adapters, mcp, cli)');
