// Checks kept evidence. It writes nothing and runs no test.
import { parseArgs } from 'node:util';
import { readConfig } from './config.mjs';
import { describeFiles, describeNode, verifyEvidence } from './evidence.mjs';

const EXIT = { VERIFIED: 0, REJECTED: 1, INCOMPLETE: 2 };

function parseCommand() {
  const { values, positionals: [dir, ...digests] } = parseArgs({ allowPositionals: true, options: { attempt: { type: 'string' }, current: { type: 'string' } } });
  if (digests.length < 1 || digests.length > 2 || !digests.every((digest) => /^[a-f0-9]{64}$/.test(digest))) throw new Error('one or two digests are required');
  return { dir, digests, attemptId: values.attempt, configFile: values.current };
}

try {
  const { dir, digests, attemptId, configFile } = parseCommand();
  const current = configFile === undefined ? undefined : { files: describeFiles(configFile, readConfig(configFile)), node: describeNode() };
  const answer = verifyEvidence(dir, digests, { attemptId, current });
  process.stdout.write(`${JSON.stringify(answer)}\n`);
  process.exitCode = EXIT[answer.status];
} catch (error) {
  process.stderr.write(`usage: node verify.mjs <evidence directory> <main digest> [<probe digest>] [--attempt <id>] [--current <config.json>]\n${error.message}\n`);
  process.exitCode = 3;
}
