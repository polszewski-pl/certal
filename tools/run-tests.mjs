import { spawnSync } from 'node:child_process';

// Windows commands include startup and process-tree cleanup in their deadlines.
// Match Windows CI without changing deadlines or parallelism on other platforms.
const flags = process.platform === 'win32' ? ['--test-concurrency=1'] : [];
const result = spawnSync(process.execPath, ['--test', ...flags, ...process.argv.slice(2)], {
  stdio: 'inherit',
  windowsHide: true,
});
if (result.error) throw result.error;
process.exitCode = result.status ?? 1;
