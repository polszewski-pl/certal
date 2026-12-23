import fs from 'node:fs';
import path from 'node:path';

const SETTINGS = ['version', 'copy', 'staged', 'files', 'checks', 'tests', 'required', 'minPassed', 'knownBad', 'evidence'];

/** Why a check gave no answer. The message is the reason that the witness reports. */
export class Inconclusive extends Error {}
export const need = (condition, reason) => { if (!condition) throw new Inconclusive(reason); };

export const isBelow = (file, dir) => file === dir || file.startsWith(`${dir}/`);

/** A relative path with forward slashes that stays in the project. */
const isInside = (file) => typeof file === 'string' && file !== '' && !path.isAbsolute(file) && !/[\\:]/.test(file) &&
  file.split('/').every((part) => part !== '' && part !== '.' && part !== '..');
const isList = (list, valid) => Array.isArray(list) && list.length > 0 && list.every(valid);

export function readConfig(file) {
  const config = JSON.parse(fs.readFileSync(file, 'utf8'));
  const { copy, staged, files, checks, tests, required, minPassed, knownBad, evidence } = config;
  need(Object.keys(config).every((name) => SETTINGS.includes(name)), 'INVALID_CONFIG');
  need(config.version === 1 && isInside(file) && isList(copy, isInside) && isList(files, isInside) && isList(tests, isInside) && isInside(staged) && isInside(checks), 'INVALID_CONFIG');
  need(isList(required, (name) => typeof name === 'string' && name !== ''), 'INVALID_CONFIG');
  need(minPassed === undefined || (Number.isInteger(minPassed) && minPassed > 0), 'INVALID_CONFIG');
  need(knownBad === undefined || isInside(knownBad), 'INVALID_CONFIG');
  need(tests.every((test) => isBelow(test, checks)) && !files.some((changed) => isBelow(changed, checks)), 'INVALID_CONFIG');
  // Two names that differ only in case can be the same directory.
  const overlaps = (a, b) => isBelow(a.toLowerCase(), b.toLowerCase()) || isBelow(b.toLowerCase(), a.toLowerCase());
  const read = [...copy, staged, checks, ...(knownBad === undefined ? [] : [knownBad])];
  need(evidence === undefined || (isInside(evidence) && !read.some((dir) => overlaps(evidence, dir))), 'INVALID_CONFIG');
  return config;
}
