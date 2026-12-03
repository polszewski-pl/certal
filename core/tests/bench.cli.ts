// Measures two start-up costs of the command line layer:
// the wall time of a cold `certal status --agent` process, and the round trip of one MCP call
// against a running HTTP server. Prints one JSON report.
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { ensureOperatorKey } from '../adapters/operator-auth.ts';

const repoRoot = path.resolve(import.meta.dirname, '..', '..');
const CLI = path.join(repoRoot, 'bin', 'certal.mjs');
const STATUS_RUNS = 20;
const CALL_RUNS = 200;

function percentile(sorted: readonly number[], p: number): number {
  return Number((sorted[Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1)] as number).toFixed(2));
}

function summary(samples: number[]): { readonly samples: number; readonly p50Ms: number; readonly p95Ms: number; readonly maxMs: number } {
  const sorted = [...samples].sort((a, b) => a - b);
  return { samples: sorted.length, p50Ms: percentile(sorted, 50), p95Ms: percentile(sorted, 95), maxMs: Number((sorted[sorted.length - 1] as number).toFixed(2)) };
}

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'certal-bench-'));
const home = path.join(dir, 'operator-home');
const env = { ...process.env, CERTAL_HOME: home };
const { key } = ensureOperatorKey(path.join(home, 'operator.key'));
fs.writeFileSync(path.join(dir, 'certal.json'), JSON.stringify({
  version: 1,
  profile: 'custom',
  operator: { humanId: 'operator', publicKeys: { [key.keyId]: key.publicKeyPem } },
  policy: { enforceAutonomyLadder: false, requiredWitnessStages: ['L0'], maxAttempts: 100_000 },
  scopes: [{ id: 'bench', classId: 'file', paths: ['**'] }],
  tools: { edit: { reversibility: 'REVERSIBLE', supportsCas: false } },
  witness: { L0: { builtin: 'accept', budgetCpuMs: 1000, requireNearMiss: false } },
}));

const server = spawn(process.execPath, [CLI, 'mcp', '--transport', 'http', '--listen', '127.0.0.1:0', '--agents', 'bench', '--cwd', dir], { env });
try {
  // The server prints its address and the directory of the agent tokens, which is in the operator home.
  const started = await new Promise<{ readonly url: string; readonly tokenDir: string }>((resolve, reject) => {
    let seen = '';
    const timer = setTimeout(() => reject(new Error(`the server did not start:\n${seen}`)), 20_000);
    server.stderr.on('data', (chunk: Buffer) => {
      seen += chunk.toString('utf8');
      const match = /certal mcp: (http:\/\/\S+)[\s\S]*agent tokens are in (.+) \(bench\)/.exec(seen);
      if (match) { clearTimeout(timer); resolve({ url: match[1] as string, tokenDir: match[2] as string }); }
    });
  });
  const url = started.url;
  const token = fs.readFileSync(path.join(started.tokenDir, 'bench.token'), 'utf8');
  let id = 0;
  const nextId = (): number => {
    id += 1;
    return id;
  };
  const call = async (name: string, args: unknown): Promise<Record<string, unknown>> => {
    const res = await fetch(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
      body: JSON.stringify({ jsonrpc: '2.0', id: nextId(), method: 'tools/call', params: { name, arguments: args } }),
    });
    const body = (await res.json()) as { result: { content: { text: string }[] } };
    return JSON.parse(body.result.content[0]?.text ?? '{}') as Record<string, unknown>;
  };

  // One MCP call that reads, and one full write cycle (lease, propose with a witness stage, finalize).
  await call('certal_status', {});
  const statusCalls: number[] = [];
  for (let i = 0; i < CALL_RUNS; i += 1) {
    const t0 = performance.now();
    await call('certal_status', {});
    statusCalls.push(performance.now() - t0);
  }
  const leaseCalls: number[] = [];
  const cycles: number[] = [];
  for (let i = 0; i < CALL_RUNS; i += 1) {
    const t0 = performance.now();
    const lease = await call('certal_lease_acquire', { scopeId: 'bench' });
    leaseCalls.push(performance.now() - t0);
    if (lease.decision !== 'ALLOW') throw new Error(`lease refused: ${JSON.stringify(lease)}`);
    await call('certal_propose_batch', { attemptId: lease.attemptId, toolId: 'edit', ops: [{ objectId: `file-${i}`, field: 'sha256', value: String(i) }] });
    const done = await call('certal_finalize_batch', { attemptId: lease.attemptId });
    if (done.decision !== 'ALLOW') throw new Error(`finalize refused: ${JSON.stringify(done)}`);
    cycles.push(performance.now() - t0);
  }

  // Cold start of `certal status --agent` against the log that the cycles above wrote.
  const coldStarts: number[] = [];
  let answerBytes = 0;
  let logEntries = 0;
  for (let i = 0; i < STATUS_RUNS; i += 1) {
    const t0 = performance.now();
    const res = spawnSync(process.execPath, [CLI, 'status', '--agent', '--cwd', dir], { env, encoding: 'utf8' });
    coldStarts.push(performance.now() - t0);
    if (res.status !== 0) throw new Error(`status failed: ${res.stderr}`);
    answerBytes = res.stdout.trim().length;
  }
  logEntries = Number(((await call('certal_status', {})) as { serverSeq: number }).serverSeq);

  console.log(JSON.stringify({
    platform: process.platform,
    nodeVersion: process.version,
    cpus: os.cpus().length,
    logEntries,
    statusAgentColdStart: { ...summary(coldStarts), answerBytes },
    mcpCallStatus: summary(statusCalls),
    mcpCallLeaseAcquire: summary(leaseCalls),
    mcpWriteCycle: summary(cycles),
  }, null, 2));
} finally {
  spawnSync(process.execPath, [CLI, 'stop', '--cwd', dir], { env });
  server.kill();
  await new Promise((resolve) => (server.exitCode !== null ? resolve(null) : server.on('exit', resolve)));
  fs.rmSync(dir, { recursive: true, force: true });
}
