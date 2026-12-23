import { randomBytes } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createKeyringSignatureVerifier } from '../kernel/index.ts';
import type { CompensationPolicy, UndoReport, WitnessStage } from '../kernel/index.ts';
import { SQLiteStore, replayFromStore } from '../runtime/index.ts';
import { runCommand, witnessInput } from '../adapters/commands.ts';
import { pythonLocationNotice } from '../adapters/windows-python.ts';
import { MANIFEST_FILE, ManifestError, changedSections, manifestFingerprint } from '../adapters/manifest.ts';
import { agentTokenDir, ensureOperatorKey, loadOperatorKey, operatorKeyPath, signApprovalToken, signOperatorCommand } from '../adapters/operator-auth.ts';
import { CertalHost, DB_FILE, projectManifest as loadManifest, readManifestPin, readRuntimeInfo, readStatus, withProjectState, readStoredOperatorKeys, writeManifestPin } from '../mcp/host.ts';
import type { HostStatus, OperatorReply, RuntimeInfo } from '../mcp/host.ts';
import { EvidenceError, LogError, exportEvidence, verifyEvidence, withAuditedLog } from '../mcp/evidence.ts';
import type { EvidenceReport } from '../mcp/evidence.ts';
import { AGENT_ID_PATTERN, McpGateway, checkAgentOps, packageVersion, recoverReceipt, serveHttp, serveStdio, toStateOps } from '../mcp/server.ts';
import { isNodeVersion, nodeNotice } from './node-notice.ts';

/**
 * The `certal` command line. Operator commands (`approve`, `undo`, `halt`, `reset`, `resume`)
 * go to the running server as requests signed with the operator key, or run in this process
 * when no server owns the state directory. With `--agent` every command prints one JSON line.
 * `witness-input` is a dry run: it reads the manifest and a file, and it prints a document.
 */

const PRESETS: Readonly<Record<string, string>> = { sdk: 'sdk.json', exchange: 'exchange-firewall.json', vibeops: 'vibeops.json', solver: 'solver.json' };
const UNDO_POLICIES: Readonly<Record<string, CompensationPolicy>> = { abort: 'ABORT_ON_CONFLICT', 'all-reverted': 'COMPENSATE_ONLY_IF_ALL_REVERTED', force: 'FORCE_COMPENSATE' };

const HELP = `certal ${packageVersion()}

  certal init [--preset sdk|exchange|vibeops|solver] [--force]
  certal mcp [--transport stdio] [--agent-id <id>] [--watch]
  certal mcp --transport http [--listen 127.0.0.1:7391] [--agents a,b] [--watch]
  certal status [--attempt <id> --agent-id <id> [--input-hash <hash>]]
  certal doctor
  certal approve <attemptId> [--ttl 300s]
  certal undo <batchId> [--policy abort|all-reverted|force] [--reason "..."]
  certal halt <scopeId> --reason "..."
  certal reset <scopeId> --reason "..."
  certal resume <scopeId>
  certal unpin <pinId> [--reason "..."]
  certal stop
  certal accept-manifest
  certal verify --offline <dbPath>
  certal evidence export --attempt <id> --out <dir> [--artifacts <dir>]
  certal evidence verify <dir>
  certal witness-input --tool <id> --scope <id> --ops <file.json> [--stage L0]

Options for every command: --agent (one JSON line per answer), --cwd <dir>, --help

witness-input prints the JSON document that a witness command would read on stdin for a batch.
It is a dry run: it starts no command, writes nothing and needs no server. The file holds the
"ops" list of certal_propose_batch. A batch that the gate would refuse is refused here with the
same reason. Three fields exist only in a live attempt and hold the text "dry-run": verifyId,
attemptId and the three hashes of binding. The state is not read, so every operation has
beforeValue null and expectedBeforeRev 0, as for a new slot. budgetCpuMs and requireNearMiss
come from the manifest; a live run can give a stage less time.`;

interface Parsed {
  readonly command: string;
  readonly positional: readonly string[];
  readonly flags: Readonly<Record<string, string | true>>;
}

const BOOLEAN_FLAGS = new Set(['agent', 'force', 'watch', 'help']);

function parseArgs(argv: readonly string[]): Parsed {
  const positional: string[] = [];
  const flags: Record<string, string | true> = {};
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i] as string;
    if (!arg.startsWith('--')) { positional.push(arg); continue; }
    const eq = arg.indexOf('=');
    const name = eq > 0 ? arg.slice(2, eq) : arg.slice(2);
    if (eq > 0) flags[name] = arg.slice(eq + 1);
    else if (BOOLEAN_FLAGS.has(name) || i + 1 >= argv.length) flags[name] = true;
    else { flags[name] = argv[i + 1] as string; i += 1; }
  }
  return { command: positional[0] ?? '', positional: positional.slice(1), flags };
}

class UsageError extends Error {}

function parseDuration(text: string): number {
  const match = /^(\d+)(ms|s|m|h)?$/.exec(text);
  if (!match) throw new UsageError(`bad duration: ${text} (use 300s, 5m, 1h or milliseconds)`);
  const unit = { ms: 1, s: 1000, m: 60_000, h: 3_600_000 }[match[2] ?? 's'] as number;
  return Number(match[1]) * unit;
}

interface Output {
  readonly agent: boolean;
  line(text: string): void;
  json(value: unknown): void;
}

/** Sends one operator command: signed to the running server, or in this process when none runs. */
async function operatorCall(cwd: string, command: string, args: Record<string, unknown>): Promise<OperatorReply> {
  const manifest = loadManifest(cwd);
  let live = readRuntimeInfo(manifest.stateDir);
  // Port 0 means that the owner has no operator endpoint yet: a server that is starting, or another CLI command.
  for (let waited = 0; live && live.operatorPort === 0 && waited < 50; waited += 1) {
    await new Promise((resolve) => setTimeout(resolve, 100));
    live = readRuntimeInfo(manifest.stateDir);
  }
  if (live && live.operatorPort === 0) throw new UsageError(`another certal process (pid ${live.pid}) holds the state directory. Try again.`);
  if (!live) {
    const host = await CertalHost.open({ cwd, serveOperator: false, watch: false });
    try {
      return await host.operatorCommand(command, args);
    } finally {
      host.close();
    }
  }
  const key = loadOperatorKey();
  if (!key) throw new UsageError(`no operator key at ${operatorKeyPath()}. Run \`certal init\` as the operator.`);
  const response = await fetch(`http://127.0.0.1:${live.operatorPort}/operator`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(signOperatorCommand(key, command, args, Date.now())),
  });
  return (await response.json()) as OperatorReply;
}

function agentLine(reply: OperatorReply, scopeId: string, scopeEpoch: number, onAllow: string): Record<string, unknown> {
  const decision = reply.decision ?? (reply.ok ? 'ALLOW' : 'REJECT');
  return {
    decision,
    reason: reply.reason ?? (reply.ok ? 'OK' : 'FAILED'),
    scopeId,
    scopeEpoch,
    nextLegalAction: decision === 'ALLOW' ? onAllow : decision === 'PAUSE' ? 'wait_for_operator' : 'stop',
    retryable: decision === 'PAUSE',
  };
}

function printReply(out: Output, reply: OperatorReply, cwd: string, scopeId: string, onAllow: string, extra: Record<string, unknown> = {}): number {
  if (out.agent) {
    const epochs = readStatus(cwd).status.scopeEpochs;
    out.json({ ...agentLine(reply, scopeId, epochs[scopeId] ?? 0, onAllow), ...extra });
  } else {
    out.line(`${reply.decision ?? (reply.ok ? 'OK' : 'FAILED')}${reply.reason ? `: ${reply.reason}` : ''}`);
    for (const [key, value] of Object.entries(extra)) out.line(`${key}: ${typeof value === 'string' ? value : JSON.stringify(value)}`);
  }
  return reply.ok ? 0 : 1;
}

/** Adds the state directory to `.gitignore`, once. The log and the tokens of a run do not belong in a repository. */
function ignoreStateDir(cwd: string): boolean {
  const file = path.join(cwd, '.gitignore');
  const text = fs.existsSync(file) ? fs.readFileSync(file, 'utf8') : '';
  if (text.split(/\r?\n/).some((line) => /^\/?\.certal\/?$/.test(line.trim()))) return false;
  fs.writeFileSync(file, `${text}${text === '' || text.endsWith('\n') ? '' : '\n'}.certal/\n`);
  return true;
}

/**
 * Records the current manifest as the accepted one. Only the operator can do it: the command needs
 * the operator key of this machine, and the key must be one that the manifest names.
 */
function cmdAcceptManifest(cwd: string, out: Output): number {
  const key = loadOperatorKey();
  if (!key) throw new UsageError(`no operator key at ${operatorKeyPath()}. Only the operator accepts a manifest.`);
  const manifest = loadManifest(cwd);
  if (manifest.operator?.publicKeys[key.keyId] !== key.publicKeyPem) {
    throw new UsageError(`the operator key ${key.keyId} of this machine is not named in the manifest. Only an operator of the project accepts its manifest.`);
  }
  const current = manifestFingerprint(manifest);
  const accepted = readManifestPin(manifest.baseDir);
  const changed = accepted ? changedSections(accepted, current) : [];
  writeManifestPin(manifest.baseDir, current);
  const live = readRuntimeInfo(manifest.stateDir) !== null;
  if (out.agent) out.json({ decision: 'ALLOW', reason: 'MANIFEST_ACCEPTED', changed, manifestHash: current.hash, serverRunning: live });
  else {
    out.line(accepted === null ? 'Recorded the manifest.' : changed.length === 0 ? 'The manifest is the accepted one. Nothing changed.' : `Accepted the manifest. Changed: ${changed.join(', ')}.`);
    if (live) out.line('A server is running with the earlier manifest. Stop it and start it again.');
  }
  return 0;
}

function cmdInit(cwd: string, flags: Parsed['flags'], out: Output): number {
  const preset = typeof flags.preset === 'string' ? flags.preset : 'sdk';
  const presetFile = PRESETS[preset];
  if (!presetFile) throw new UsageError(`unknown preset: ${preset} (use ${Object.keys(PRESETS).join(', ')})`);
  const target = path.join(cwd, MANIFEST_FILE);
  if (fs.existsSync(target) && flags.force !== true) throw new UsageError(`${MANIFEST_FILE} already exists. Use --force to replace it.`);
  const packageRoot = path.join(import.meta.dirname, '..', '..');
  const manifest = JSON.parse(fs.readFileSync(path.join(packageRoot, 'presets', presetFile), 'utf8')) as Record<string, unknown>;
  const { key, created } = ensureOperatorKey();
  manifest.operator = { humanId: os.userInfo().username || 'operator', publicKeys: { [key.keyId]: key.publicKeyPem } };
  fs.writeFileSync(target, `${JSON.stringify({ $schema: 'https://raw.githubusercontent.com/polszewski-pl/certal/main/certal.schema.json', ...manifest }, null, 2)}\n`);
  const mcpFile = path.join(cwd, '.mcp.json');
  const wroteMcp = !fs.existsSync(mcpFile);
  if (wroteMcp) fs.writeFileSync(mcpFile, `${JSON.stringify({ mcpServers: { certal: { command: 'npx', args: ['--no-install', 'certal', 'mcp'] } } }, null, 2)}\n`);
  const ignored = ignoreStateDir(cwd);
  if (out.agent) out.json({ decision: 'ALLOW', reason: 'INITIALISED', preset, operatorKeyId: key.keyId, keyCreated: created, mcpConfigWritten: wroteMcp, gitignoreUpdated: ignored });
  else {
    out.line(`Wrote ${MANIFEST_FILE} (preset ${preset}).`);
    out.line(created ? `Created the operator key ${key.keyId} at ${operatorKeyPath()}. Keep this file out of every repository.` : `Using the operator key ${key.keyId}.`);
    out.line(wroteMcp ? 'Wrote .mcp.json.' : '.mcp.json exists and was left as it is.');
    out.line(ignored ? 'Added .certal/ to .gitignore.' : '.gitignore already lists .certal/.');
    out.line('Commands in the preset are templates: point them at your own checks.');
    if (preset === 'sdk') out.line('The sdk preset accepts every batch at stage L0 without a check. Declare a witness command before you rely on it.');
  }
  return 0;
}

/** Reads `--listen`. Only a loopback address with a real port is accepted. */
function parseListen(text: string): { readonly host: string; readonly port: number } {
  const split = text.lastIndexOf(':');
  const host = split > 0 ? text.slice(0, split) : '';
  const portText = split > 0 ? text.slice(split + 1) : '';
  const port = /^\d{1,5}$/.test(portText) ? Number(portText) : -1;
  if (host === '' || port < 0 || port > 65535) throw new UsageError('--listen must look like 127.0.0.1:7391, with a port from 0 to 65535');
  if (host !== '127.0.0.1' && host !== 'localhost' && host !== '::1') throw new UsageError('--listen accepts a loopback address only');
  return { host, port };
}

function warnAboutNode(version: string): void {
  const notice = nodeNotice(version);
  if (notice) process.stderr.write(`${notice}\n`);
}

async function cmdMcp(cwd: string, flags: Parsed['flags']): Promise<number> {
  // Every flag is checked before the host opens, so a bad flag cannot leave a claimed state directory behind.
  const transport = typeof flags.transport === 'string' ? flags.transport : 'stdio';
  if (transport !== 'stdio' && transport !== 'http') throw new UsageError('--transport must be stdio or http');
  const agentId = typeof flags['agent-id'] === 'string' ? flags['agent-id'] : `agent-${process.pid}`;
  if (!AGENT_ID_PATTERN.test(agentId)) throw new UsageError('--agent-id may hold letters, digits, dot, dash and underscore (64 at most)');
  const agents = (typeof flags.agents === 'string' ? flags.agents : 'agent-1').split(',').map((name) => name.trim());
  if (transport === 'http' && (agents.some((name) => !AGENT_ID_PATTERN.test(name)) || new Set(agents).size !== agents.length)) {
    throw new UsageError('--agents is a comma-separated list of different agent ids (letters, digits, dot, dash and underscore)');
  }
  const listen = transport === 'http' ? parseListen(typeof flags.listen === 'string' ? flags.listen : '127.0.0.1:7391') : null;

  warnAboutNode(process.version);
  const host = await CertalHost.open({ cwd, ...(flags.watch === true ? { watch: true } : {}) });
  const gateway = new McpGateway(host);
  const log = (text: string): void => void process.stderr.write(`${text}\n`);

  if (listen === null) {
    const stop = (): void => { host.close(); process.exit(0); };
    host.onShutdown = stop;
    process.on('SIGINT', stop);
    process.on('SIGTERM', stop);
    log(`certal mcp: stdio, agent ${agentId}, state ${host.manifest.stateDir}`);
    await serveStdio(gateway, agentId, process.stdin, process.stdout);
    host.close();
    return 0;
  }

  const tokenDir = agentTokenDir(host.manifest.baseDir);
  let served: Awaited<ReturnType<typeof serveHttp>>;
  try {
    served = await serveHttp(gateway, listen.host, listen.port, agents);
    fs.rmSync(tokenDir, { recursive: true, force: true });
    fs.mkdirSync(tokenDir, { recursive: true, mode: 0o700 });
    for (const [name, token] of Object.entries(served.tokens)) fs.writeFileSync(path.join(tokenDir, `${name}.token`), token, { mode: 0o600 });
  } catch (err) {
    // A port that is taken, or a token directory that cannot be written: give the state directory back.
    host.close();
    log(`certal mcp: cannot serve on ${listen.host}:${listen.port}: ${String((err as Error).message ?? err)}`);
    return 1;
  }
  log(`certal mcp: http://${listen.host}:${served.port}/mcp`);
  log(`certal mcp: agent tokens are in ${tokenDir} (${agents.join(', ')})`);
  await new Promise<void>((resolve) => {
    const stop = (): void => {
      served.server.close();
      served.server.closeAllConnections();
      fs.rmSync(path.dirname(tokenDir), { recursive: true, force: true });
      host.close();
      resolve();
    };
    host.onShutdown = stop;
    process.on('SIGINT', stop);
    process.on('SIGTERM', stop);
  });
  return 0;
}

function cmdStatus(cwd: string, out: Output, flags: Parsed['flags']): number {
  if ('attempt' in flags || 'input-hash' in flags) {
    const agent = flags['agent-id'];
    if (typeof agent !== 'string' || !AGENT_ID_PATTERN.test(agent) || typeof flags.attempt !== 'string') {
      throw new UsageError('receipt lookup requires --attempt and --agent-id');
    }
    const args = { attemptId: flags.attempt, ...('input-hash' in flags ? { inputHash: flags['input-hash'] } : {}) };
    const receipt = withProjectState(cwd, (state, store) => recoverReceipt(state, store, agent, args));
    out.json(receipt);
    return receipt.decision === 'REJECT' ? 1 : 0;
  }
  const { status, server } = readStatus(cwd);
  if (out.agent) {
    const decision = status.taskStatus === 'ACTIVE' ? 'ALLOW' : status.taskStatus === 'PAUSED' ? 'PAUSE' : 'HALT';
    out.json({
      decision,
      reason: status.pauseReason ?? status.haltReason ?? 'ACTIVE',
      scopeId: '*',
      scopeEpoch: status.scopeEpochs['*'] ?? 0,
      nextLegalAction: decision === 'ALLOW' ? 'certal_lease_acquire' : decision === 'PAUSE' ? 'wait_for_operator' : 'stop',
      retryable: decision === 'PAUSE',
      scopeEpochs: status.scopeEpochs,
      leases: status.leases.map((l) => `${l.scopeId}/${l.classId}:${l.ownerId}`),
      pendingApprovals: status.pendingApprovals.map((p) => p.attemptId),
      pins: status.pins.map((p) => ({ pinId: p.pinId, kind: p.kind, scopeId: p.scopeId, declared: p.declared, expiresInMs: p.expiresInMs })),
    });
    return 0;
  }
  printStatus(status, server, out);
  if (isNodeVersion(server?.node)) warnAboutNode(server.node);
  return 0;
}

function printStatus(status: HostStatus, server: RuntimeInfo | null, out: Output): void {
  out.line(`task        ${status.taskStatus}${status.pauseReason ? ` (${status.pauseReason})` : ''}${status.haltReason ? ` (${status.haltReason})` : ''}`);
  const node = isNodeVersion(server?.node) ? ` on Node ${server.node}` : '';
  out.line(`server      ${server ? `running${node}` : 'not running'}, log entries ${status.serverSeq}`);
  const epochs = Object.entries(status.scopeEpochs);
  out.line(`epochs      ${epochs.length === 0 ? 'none yet' : epochs.map(([scope, n]) => `${scope}=${n}`).join('  ')}`);
  out.line(`leases      ${status.leases.length === 0 ? 'none' : ''}`);
  for (const l of status.leases) out.line(`  ${l.scopeId}/${l.classId}  owner ${l.ownerId}  attempt ${l.attemptId}  epoch ${l.leaseEpoch}  expires in ${Math.ceil(l.expiresInMs / 1000)} s`);
  out.line(`autonomy    ${status.autonomy.length === 0 ? 'no tools' : ''}`);
  for (const a of status.autonomy) out.line(`  ${a.toolId}  ${a.tier}  to APPROVAL ${a.toApproval}  to AUTO ${a.toAuto}  violations ${a.violations}`);
  out.line(`pins        ${status.pins.length === 0 ? 'none' : ''}`);
  for (const p of status.pins) out.line(`  ${p.pinId}  ${p.kind}  ${p.scopeId}/${p.classId}  ${p.declared ? 'declared in the manifest' : p.expiresInMs === null ? 'no end' : `ends in ${Math.ceil(p.expiresInMs / 1000)} s`}`);
  out.line(`approvals   ${status.pendingApprovals.length === 0 ? 'none waiting' : ''}`);
  for (const p of status.pendingApprovals) out.line(`  ${p.attemptId}  scope ${p.scopeId}  tool ${p.toolId}  ${p.reason ?? 'APPROVAL_REQUIRED'}  [${p.diffSummary.join(', ')}]`);
}

async function cmdApprove(cwd: string, parsed: Parsed, out: Output): Promise<number> {
  const attemptId = parsed.positional[0];
  if (!attemptId) throw new UsageError('usage: certal approve <attemptId> [--ttl 300s]');
  const ttlMs = parseDuration(typeof parsed.flags.ttl === 'string' ? parsed.flags.ttl : '300s');
  const key = loadOperatorKey();
  if (!key) throw new UsageError(`no operator key at ${operatorKeyPath()}. Run \`certal init\` as the operator.`);
  const manifest = loadManifest(cwd);
  const state = await operatorCall(cwd, 'status', {});
  if (!state.ok || !state.data) return printReply(out, { ok: false, decision: 'REJECT', reason: state.reason ?? 'STATUS_UNAVAILABLE' }, cwd, '*', '');
  const pending = (state.data as HostStatus).pendingApprovals.find((p) => p.attemptId === attemptId);
  if (!pending) return printReply(out, { ok: false, decision: 'REJECT', reason: 'NO_PENDING_APPROVAL' }, cwd, '*', '');
  const token = signApprovalToken(key, {
    approvalId: `appr-${attemptId}-${randomBytes(4).toString('hex')}`,
    humanId: manifest.operator?.humanId ?? 'operator',
    attemptId,
    binding: pending.binding,
    expiresAtMs: Date.now() + ttlMs,
  });
  const reply = await operatorCall(cwd, 'grant', { token });
  return printReply(out, reply, cwd, pending.scopeId, 'certal_finalize_batch', { attemptId, approvalId: token.approvalId });
}

async function cmdUndo(cwd: string, parsed: Parsed, out: Output): Promise<number> {
  const batchId = parsed.positional[0];
  if (!batchId) throw new UsageError('usage: certal undo <batchId> [--policy abort|all-reverted|force]');
  const policyName = typeof parsed.flags.policy === 'string' ? parsed.flags.policy : 'all-reverted';
  const compensationPolicy = UNDO_POLICIES[policyName];
  if (!compensationPolicy) throw new UsageError(`unknown undo policy: ${policyName} (use ${Object.keys(UNDO_POLICIES).join(', ')})`);
  const reply = await operatorCall(cwd, 'undo', { batchId, compensationPolicy, reason: typeof parsed.flags.reason === 'string' ? parsed.flags.reason : '' });
  const report = (reply.data ?? null) as UndoReport | null;
  return printReply(out, reply, cwd, '*', 'done', report
    ? { appliedFields: report.appliedFields.map((f) => `${f.objectId}.${f.field}`), skippedConflicts: report.skippedConflicts, compensationMode: report.compensationMode }
    : {});
}

async function cmdScope(cwd: string, command: 'halt' | 'reset' | 'resume', parsed: Parsed, out: Output): Promise<number> {
  const scopeId = parsed.positional[0];
  const reason = typeof parsed.flags.reason === 'string' ? parsed.flags.reason : '';
  if (!scopeId || (command !== 'resume' && !reason)) throw new UsageError(`usage: certal ${command} <scopeId>${command === 'resume' ? '' : ' --reason "..."'}`);
  return printReply(out, await operatorCall(cwd, command, { scopeId, reason }), cwd, scopeId, 'done');
}

/** Ends a pin before its time. Meant for the pin that a manual edit sets: `certal status` lists it. */
async function cmdUnpin(cwd: string, parsed: Parsed, out: Output): Promise<number> {
  const pinId = parsed.positional[0];
  if (!pinId) throw new UsageError('usage: certal unpin <pinId> [--reason "..."]');
  const reply = await operatorCall(cwd, 'unpin', { pinId, reason: typeof parsed.flags.reason === 'string' ? parsed.flags.reason : '' });
  return printReply(out, reply, cwd, '*', 'done', { pinId });
}

/**
 * Audits a database file on its own: the hash chain of the log and a full replay from the first
 * entry. It reads a private copy, so the audited file is not touched, and it needs no manifest:
 * the operator public keys come from the database.
 */
function cmdVerify(parsed: Parsed, out: Output): number {
  const dbPath = typeof parsed.flags.offline === 'string' ? parsed.flags.offline : parsed.positional[0];
  if (!dbPath) throw new UsageError('usage: certal verify --offline <dbPath>');
  if (!fs.existsSync(dbPath)) throw new UsageError(`no such file: ${dbPath}`);
  try {
    return withAuditedLog(dbPath, ({ replayedEntries, lastEntryHash, stateHash, state, operatorKeys }) => {
      const report = { entries: replayedEntries, lastEntryHash, stateHash, taskStatus: state.taskStatus, operatorKeys };
      if (out.agent) out.json({ decision: 'ALLOW', reason: 'LOG_VERIFIED', ...report });
      else {
        out.line(`OK: ${report.entries} log entries, hash chain intact, replay matches every entry, every checkpoint and both indexes.`);
        out.line(`last entry hash  ${report.lastEntryHash}`);
        out.line(`state hash       ${report.stateHash}`);
        out.line(`task status      ${report.taskStatus}`);
        out.line(`operator keys    ${report.operatorKeys.join(', ') || 'none'}`);
        out.line('Compare the last entry hash and the key ids with values you hold elsewhere: a file rewritten from scratch is consistent with itself.');
      }
      return 0;
    });
  } catch (err) {
    if (!(err instanceof LogError)) throw err;
    const reason = err.message;
    if (out.agent) out.json({ decision: 'REJECT', reason: reason.split(/[ :]/)[0], detail: reason });
    else out.line(`FAILED: ${reason}`);
    return 1;
  }
}

function printReport({ attempt, result, trajectory, coverage, delivery }: EvidenceReport, lastEntryHash: string | null, out: Output): void {
  out.line(`attempt          ${attempt.attemptId} (${attempt.agentId}, ${attempt.toolId}, ${attempt.scopeId})`);
  out.line(`result           ${result.outcome}: ${result.reason}`);
  out.line(`trajectory       ${trajectory.status}: ${trajectory.refusals.length} refusals, ${trajectory.outsideChanges.length} changes from outside, log entries ${trajectory.fromSeq} to ${trajectory.toSeq}`);
  out.line(`coverage         ${coverage.status}${coverage.gaps.length > 0 ? `: gaps ${coverage.gaps.join(', ')}` : ''}`);
  out.line(`delivery         ${delivery.status}: ${delivery.effects.length} effects`);
  out.line(`last entry hash  ${lastEntryHash ?? 'none'}`);
  out.line('Compare the last entry hash with a value you hold elsewhere: a log rewritten from scratch is consistent with itself.');
}

function cmdEvidence(cwd: string, parsed: Parsed, out: Output): number {
  const [action, dir] = parsed.positional;
  const { attempt, out: target, artifacts } = parsed.flags;
  if (action === 'verify' && dir !== undefined) {
    const { status, problems, report, lastEntryHash } = verifyEvidence(path.resolve(cwd, dir));
    const ok = status === 'VERIFIED';
    if (out.agent) out.json({ decision: ok ? 'ALLOW' : 'REJECT', reason: `EVIDENCE_${status}`, problems, lastEntryHash, report });
    else {
      out.line(ok ? 'OK: the files are unchanged, and the report follows from them.' : `FAILED: ${problems.join(', ')}`);
      if (ok && report) printReport(report, lastEntryHash, out);
    }
    return ok ? 0 : 1;
  }
  if (action !== 'export' || typeof attempt !== 'string' || typeof target !== 'string') {
    throw new UsageError('usage: certal evidence export --attempt <id> --out <dir> [--artifacts <dir>]\n       certal evidence verify <dir>');
  }
  const dbPath = path.join(loadManifest(cwd).stateDir, DB_FILE);
  if (!fs.existsSync(dbPath)) throw new UsageError(`no such file: ${dbPath}`);
  try {
    const { report, lastEntryHash } = exportEvidence(dbPath, attempt, typeof artifacts === 'string' ? path.resolve(cwd, artifacts) : null, path.resolve(cwd, target));
    if (out.agent) out.json({ decision: 'ALLOW', reason: 'EVIDENCE_EXPORTED', lastEntryHash, report });
    else printReport(report, lastEntryHash, out);
    return 0;
  } catch (err) {
    if (err instanceof EvidenceError) throw new UsageError(err.message);
    throw err;
  }
}

/** What a dry run puts in a field that only a live attempt has. */
const DRY_RUN = 'dry-run';

/**
 * Prints the stdin document of a witness command for a batch that is not proposed. The operations
 * pass the check and the mapping of the agent gate, and `witnessInput` builds the document, as for
 * a live attempt. Nothing is written and no command starts.
 */
function cmdWitnessInput(cwd: string, flags: Parsed['flags'], out: Output): number {
  const toolId = typeof flags.tool === 'string' ? flags.tool : '';
  const scopeId = typeof flags.scope === 'string' ? flags.scope : '';
  const opsFile = typeof flags.ops === 'string' ? flags.ops : '';
  if (!toolId || !scopeId || !opsFile) throw new UsageError('usage: certal witness-input --tool <id> --scope <id> --ops <file.json> [--stage L0]');
  if (!fs.existsSync(opsFile)) throw new UsageError(`no such file: ${opsFile}`);
  let rawOps: unknown;
  try {
    rawOps = JSON.parse(fs.readFileSync(opsFile, 'utf8'));
  } catch {
    throw new UsageError(`${opsFile} is not a JSON file. It must hold the "ops" list of certal_propose_batch.`);
  }
  const manifest = loadManifest(cwd);
  const stage = (typeof flags.stage === 'string' ? flags.stage : (manifest.policy.requiredWitnessStages?.[0] ?? 'L0')) as WitnessStage;
  const declared = manifest.witness[stage];
  if (declared === undefined) throw new UsageError(`the manifest declares no witness stage ${stage}`);

  const refuse = (reason: string, detail?: string): number => {
    if (out.agent) out.json({ decision: 'REJECT', reason, scopeId, scopeEpoch: 0, nextLegalAction: 'stop', retryable: false, ...(detail !== undefined ? { detail } : {}) });
    else process.stderr.write(`The gate refuses this batch: ${reason}${detail !== undefined ? ` (${detail})` : ''}\n`);
    return 1;
  };
  // The order of the gate: the scope of the lease, the tool, then the operations.
  const scope = manifest.scopes.find((s) => s.id === scopeId);
  if (manifest.scopes.length > 0 && !scope) return refuse('SCOPE_UNDECLARED');
  const tool = manifest.tools[toolId];
  if (!tool) return refuse('UNKNOWN_TOOL');
  const checked = checkAgentOps(manifest, scopeId, rawOps);
  if (!checked.ok) return refuse(checked.reason, checked.detail);

  const classId = scope?.classId ?? 'default';
  // The state is not read: every slot counts as new.
  const ops = toStateOps(rawOps as Record<string, unknown>[], checked.objectIds, classId, toolId, tool, () => undefined);
  const input = witnessInput(
    {
      verifyId: DRY_RUN,
      attemptId: DRY_RUN,
      stage,
      binding: { diffHash: DRY_RUN, scopeHash: DRY_RUN, inputSnapshotHash: DRY_RUN },
      scopeId,
      classId,
      toolId,
      ops,
      budgetCpuMs: declared.budgetCpuMs,
      requireNearMiss: declared.requireNearMiss,
    },
    declared.budgetCpuMs,
  );
  const document = declared.resultMode === 'json-v1' ? { ...(input as object), resultVersion: 1, phase: 'main', applicability: 'REQUIRED' } : input;
  if (out.agent) out.json(document);
  else out.line(JSON.stringify(document, null, 2));
  return 0;
}

export async function main(argv: readonly string[]): Promise<number> {
  const parsed = parseArgs(argv);
  const agent = parsed.flags.agent === true;
  const out: Output = {
    agent,
    line: (text) => void process.stdout.write(`${text}\n`),
    json: (value) => void process.stdout.write(`${JSON.stringify(value)}\n`),
  };
  const cwd = path.resolve(typeof parsed.flags.cwd === 'string' ? parsed.flags.cwd : process.cwd());
  try {
    if (parsed.flags.help === true || parsed.command === '' || parsed.command === 'help') { out.line(HELP); return 0; }
    switch (parsed.command) {
      case 'doctor': {
        warnAboutNode(process.version);
        if (process.platform === 'win32') {
          const notice = pythonLocationNotice();
          if (notice) process.stderr.write(notice + '\n');
        }
        const label = process.platform === 'win32' ? 'Windows Job Object' : 'POSIX process group';
        const check = await runCommand([process.execPath, '-e', "process.stdout.write('ready')"], {}, os.tmpdir(), 5000);
        if (check.exitCode !== 0 || check.stdout !== 'ready') {
          process.stderr.write(`${label}: ${check.timedOut ? 'timeout' : check.stderr || 'probe failed'}\n`);
          return 1;
        }
        out.line(`${label}: OK`);
        return 0;
      }
      case 'init': return cmdInit(cwd, parsed.flags, out);
      case 'mcp': return await cmdMcp(cwd, parsed.flags);
      case 'status': return cmdStatus(cwd, out, parsed.flags);
      case 'approve': return await cmdApprove(cwd, parsed, out);
      case 'undo': return await cmdUndo(cwd, parsed, out);
      case 'halt': case 'reset': case 'resume': return await cmdScope(cwd, parsed.command, parsed, out);
      case 'unpin': return await cmdUnpin(cwd, parsed, out);
      case 'stop': return printReply(out, await operatorCall(cwd, 'shutdown', {}), cwd, '*', 'done');
      case 'accept-manifest': return cmdAcceptManifest(cwd, out);
      case 'verify': return cmdVerify(parsed, out);
      case 'evidence': return cmdEvidence(cwd, parsed, out);
      case 'witness-input': return cmdWitnessInput(cwd, parsed.flags, out);
      default: throw new UsageError(`unknown command: ${parsed.command}\n\n${HELP}`);
    }
  } catch (err) {
    const message = err instanceof UsageError || err instanceof ManifestError ? err.message : String((err as Error).stack ?? err);
    if (agent) out.json({ decision: 'REJECT', reason: err instanceof ManifestError ? 'MANIFEST_INVALID' : err instanceof UsageError ? 'USAGE' : 'ERROR', scopeId: '*', scopeEpoch: 0, nextLegalAction: 'stop', retryable: false, detail: message.split('\n')[0], ...(err instanceof ManifestError ? { errors: err.problems } : {}) });
    else process.stderr.write(`${message}\n`);
    return 1;
  }
}
