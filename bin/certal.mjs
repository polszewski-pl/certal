#!/usr/bin/env node
// Entry point of the `certal` command. A checkout runs the TypeScript sources directly,
// an installed package runs the compiled files in dist/.
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const root = path.resolve(import.meta.dirname, '..');
const source = path.join(root, 'core', 'cli', 'main.ts');
const entry = fs.existsSync(source) ? source : path.join(root, 'dist', 'cli', 'main.js');
const { main } = await import(pathToFileURL(entry).href);
process.exitCode = await main(process.argv.slice(2));
