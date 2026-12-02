// Checks that the repository still has the structure described in docs/DESIGN.md:
// the top-level layout, the one-way import direction between layers, kernel purity,
// the Lean module set, and the triangular shape of the design matrices.
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const errors = [];
const fail = (message) => errors.push(message);

// Top level. Every entry maps to a design parameter in docs/DESIGN.md.
const TOP_LEVEL = new Set([
  '.gitattributes', '.github', '.gitignore', 'LICENSE', 'README.md',
  'CHANGELOG.md', 'CONTRIBUTING.md', 'SECURITY.md', 'biome.json',
  '.claude-plugin', 'bin', 'core', 'docs', 'formal', 'presets', 'skills', 'tools', 'certal.schema.json',
  'package.json', 'package-lock.json', 'tsconfig.json', 'tsconfig.build.json',
]);
// Local, untracked entries: build output and dependencies.
const LOCAL_ONLY = new Set(['.git', '.tmp-formal', 'dist', 'node_modules']);

for (const entry of fs.readdirSync(root)) {
  if (!TOP_LEVEL.has(entry) && !LOCAL_ONLY.has(entry)) fail(`unexpected top-level entry: ${entry}`);
}
for (const entry of TOP_LEVEL) {
  if (!fs.existsSync(path.join(root, entry))) fail(`missing top-level entry: ${entry}`);
}

// Layers and their allowed imports. A layer may import itself and the layers before it.
const LAYERS = ['kernel', 'runtime', 'adapters', 'mcp', 'cli', 'tests'];
const coreEntries = fs.readdirSync(path.join(root, 'core')).sort();
const expectedCore = [...LAYERS, 'README.md'].sort();
if (coreEntries.join() !== expectedCore.join()) fail(`core/ must contain exactly: ${expectedCore.join(', ')}`);

const IMPORT = /(?:from|import)\s+['"]([^'"]+)['"]/g;
const stripComments = (source) => source.replace(/\/\/[^\n]*|\/\*[\s\S]*?\*\//g, '');
let modules = 0;
for (const [index, layer] of LAYERS.entries()) {
  const dir = path.join(root, 'core', layer);
  if (!fs.existsSync(dir)) continue;
  const allowed = LAYERS.slice(0, index).map((earlier) => `../${earlier}/`);
  for (const file of fs.readdirSync(dir).filter((name) => name.endsWith('.ts')).sort()) {
    const code = stripComments(fs.readFileSync(path.join(dir, file), 'utf8'));
    for (const [, spec] of code.matchAll(IMPORT)) {
      const ok =
        spec.startsWith('./') ||
        allowed.some((prefix) => spec.startsWith(prefix)) ||
        (layer === 'kernel' ? spec === 'node:crypto' : spec.startsWith('node:'));
      if (!ok) fail(`core/${layer}/${file}: import not allowed: ${spec}`);
    }
    if (layer === 'kernel') {
      for (const banned of ['Date.now(', 'Math.random(', 'process.', 'setTimeout(']) {
        if (code.includes(banned)) fail(`core/kernel/${file}: the kernel must stay pure, found ${banned}`);
      }
    }
    modules += 1;
  }
}

// Formal model: one Lean module per kernel concern, all proofs listed in the axiom audit.
const formal = path.join(root, 'formal');
const LEAN_LIBRARY = ['Types', 'Oracle', 'Common', 'Validation', 'Leases', 'Witness', 'Effects', 'Undo', 'Step', 'Challenge', 'Proofs', 'Inductive'];
const LEAN_EXTRA = ['PrintAxioms', 'ConformanceMain'];
for (const name of ['lakefile.toml', 'lean-toolchain', 'CertalKernel.lean', 'README.md']) {
  if (!fs.existsSync(path.join(formal, name))) fail(`missing formal/${name}`);
}
const leanFiles = fs.readdirSync(path.join(formal, 'CertalKernel')).filter((n) => n.endsWith('.lean')).map((n) => n.slice(0, -5)).sort();
const expectedLean = [...LEAN_LIBRARY, ...LEAN_EXTRA].sort();
if (leanFiles.join() !== expectedLean.join()) fail(`formal/CertalKernel/ must contain exactly: ${expectedLean.join(', ')}`);
const rootImports = new Set([...fs.readFileSync(path.join(formal, 'CertalKernel.lean'), 'utf8').matchAll(/^import CertalKernel\.(\w+)/gm)].map((m) => m[1]));
for (const name of LEAN_LIBRARY) {
  if (!rootImports.has(name)) fail(`formal/CertalKernel.lean does not import ${name}`);
}
const stated = new Set(['Challenge', 'Inductive'].flatMap((name) => [...fs.readFileSync(path.join(formal, 'CertalKernel', `${name}.lean`), 'utf8').matchAll(/^abbrev ([TRIV]\d\d)_stmt/gm)].map((m) => m[1])));
const audited = new Set([...fs.readFileSync(path.join(formal, 'CertalKernel', 'PrintAxioms.lean'), 'utf8').matchAll(/^#print axioms CertalKernel\.([TRIV]\d\d)/gm)].map((m) => m[1]));
for (const name of stated) if (!audited.has(name)) fail(`theorem ${name} is stated but missing from the axiom audit`);
for (const name of audited) if (!stated.has(name)) fail(`theorem ${name} is audited but has no statement in Challenge.lean or Inductive.lean`);

// Design matrices in docs/DESIGN.md: square, X on the diagonal, 0 above it.
const design = fs.readFileSync(path.join(root, 'docs', 'DESIGN.md'), 'utf8');
let matrices = 0;
for (const block of design.split(/\n(?=\| FR \\ DP)/).slice(1)) {
  const lines = block.split('\n');
  const end = lines.findIndex((line) => !line.startsWith('|'));
  const table = end === -1 ? lines : lines.slice(0, end);
  const rows = table.slice(2).map((line) => line.split('|').slice(2, -1).map((cell) => cell.trim()));
  matrices += 1;
  rows.forEach((cells, i) => {
    if (cells.length !== rows.length) fail(`design matrix ${matrices}: row ${i + 1} has ${cells.length} cells, expected ${rows.length}`);
    cells.forEach((cell, j) => {
      if (cell !== 'X' && cell !== '0') fail(`design matrix ${matrices}: cell (${i + 1}, ${j + 1}) must be X or 0`);
      if (j === i && cell !== 'X') fail(`design matrix ${matrices}: diagonal cell (${i + 1}, ${j + 1}) must be X`);
      if (j > i && cell !== '0') fail(`design matrix ${matrices}: coupling above the diagonal at (${i + 1}, ${j + 1})`);
    });
  });
}
if (matrices === 0) fail('docs/DESIGN.md contains no design matrix');

if (errors.length > 0) {
  console.error(`Structure check failed:\n${errors.map((e) => `  - ${e}`).join('\n')}`);
  process.exit(1);
}
console.log(`Structure check passed: ${modules} modules in ${LAYERS.length} layers, ${leanFiles.length} Lean modules, ${stated.size} theorems, ${matrices} design matrices`);
