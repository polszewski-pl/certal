// Prints the section of one version from CHANGELOG.md, without its heading.
// The release workflow uses the text as the notes of the GitHub Release.
//   node tools/release-notes.mjs 0.3.0      (a tag name such as v0.3.0 is accepted too)
import fs from 'node:fs';
import path from 'node:path';

const version = (process.argv[2] ?? '').replace(/^v/, '');
if (!/^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/.test(version)) {
  console.error('usage: node tools/release-notes.mjs <version>');
  process.exit(1);
}
const changelog = fs.readFileSync(path.resolve(import.meta.dirname, '..', 'CHANGELOG.md'), 'utf8').replace(/\r\n/g, '\n');
const lines = changelog.split('\n');
const start = lines.indexOf(`## ${version}`);
if (start === -1) {
  console.error(`CHANGELOG.md has no section "## ${version}"`);
  process.exit(1);
}
const next = lines.findIndex((line, index) => index > start && line.startsWith('## '));
const notes = lines.slice(start + 1, next === -1 ? lines.length : next).join('\n').trim();
if (notes === '') {
  console.error(`The section "## ${version}" of CHANGELOG.md is empty`);
  process.exit(1);
}
process.stdout.write(`${notes}\n`);
