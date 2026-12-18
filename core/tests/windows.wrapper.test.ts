import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';

if (process.platform === 'win32') {
  for (const shell of ['powershell.exe', 'pwsh.exe']) {
    test('Windows wrapper restores the calling environment across status and exceptions in ' + shell, async () => {
      const cwd = fs.mkdtempSync(path.join(os.tmpdir(), 'certal ps-'));
      try {
        fs.writeFileSync(path.join(cwd, 'certal.json'), JSON.stringify({
          version: 1, profile: 'custom',
          policy: { enforceAutonomyLadder: false, requiredWitnessStages: ['L0'] },
          scopes: [{ id: 'items', classId: 'item', paths: ['items/**'] }],
          tools: { edit: { reversibility: 'REVERSIBLE', supportsCas: false } },
          witness: { L0: { builtin: 'accept', budgetCpuMs: 1000, requireNearMiss: false } },
        }));
        const probe = path.join(import.meta.dirname, 'windows.wrapper.ps1');
        const wrapper = path.resolve(import.meta.dirname, '../../tools/certal-windows.ps1');
        // Let each child resolve its own system modules. PowerShell 5.1 cannot
        // import the Security module shipped by some PowerShell 7 hosts.
        const env: NodeJS.ProcessEnv = { ...process.env, CERTAL_HOME: path.join(cwd, 'home') };
        for (const key of Object.keys(env)) {
          if (key.toLowerCase() === 'psmodulepath') delete env[key];
        }
        const result = spawnSync(shell, ['-NoLogo', '-NoProfile', '-NonInteractive', '-File', probe, wrapper], {
          cwd, windowsHide: true, encoding: 'utf8', timeout: 30000, env,
        });
        assert.ifError(result.error);
        assert.equal(result.status, 0, result.stderr);
        assert.deepEqual(result.stdout.trim().split(/\r?\n/), [
          'absent:1', 'absent:2', 'absent:exception', 'configured:1', 'configured:2', 'configured:exception',
        ]);
      } finally {
        await fs.promises.rm(cwd, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
      }
    });
  }
}
