import { createHash } from 'node:crypto';
import fs from 'node:fs';
import { matchGlob, normalizeObjectPath, patternProblem } from './file-watcher.ts';
import type { ScopePaths } from './file-watcher.ts';
import path from 'node:path';
import { DEFAULT_POLICY, validatePolicyBounds } from '../kernel/index.ts';
import type { PinKind, PolicyConfig, Reversibility, WitnessStage } from '../kernel/index.ts';

/**
 * The declarative manifest `certal.json`.
 *
 * A manifest is plain JSON. Manifests found on the way from the working directory up to the
 * filesystem root are merged, outermost first. A manifest in a subdirectory may only tighten
 * what its parents declare: it may add pins and lower budgets, and it may never remove a pin
 * or relax a limit. A merge that would relax anything fails with the list of violations.
 */

export const MANIFEST_FILE = 'certal.json';

export type ManifestProfile = 'sdk' | 'exchange' | 'vibeops' | 'solver' | 'custom';
export type Command = readonly string[];

/** A declared scope. The path rules in `file-watcher.ts` own the shape, so they do not depend on the manifest. */
export type ManifestScope = ScopePaths;

export interface ManifestPin {
  readonly id: string;
  readonly kind: PinKind;
  readonly scopeId: string;
  readonly classId: string;
  readonly rule: string;
  readonly costPenaltyMicroUnits?: number;
}

export interface ManifestTool {
  readonly reversibility: Reversibility;
  readonly supportsCas: boolean;
  readonly preflightCommand?: Command;
  readonly deliverCommand?: Command;
  readonly reconcileCommand?: Command;
  readonly compensateCommand?: Command;
}

export interface ManifestWitnessStage {
  /** The check to run. Exit code 0 is PASS, 1 is FAIL, anything else is UNKNOWN. */
  readonly command?: Command;
  /** `accept` passes the stage without a check. Use it only where no check exists yet. */
  readonly builtin?: 'accept';
  readonly budgetCpuMs: number;
  readonly requireNearMiss: boolean;
  readonly nearMissProbeCommand?: Command;
  readonly resultMode?: 'exit-code' | 'json-v1';
  readonly whenPathsMatch?: readonly string[];
}

/** Only complete evidence for the proposed objects can mark a stage as inapplicable. */
export function witnessApplies(patterns: readonly string[], paths: readonly string[], proposed: readonly string[]): boolean {
  if (!paths.length || !patterns.length || !proposed.length) return true;
  if (patterns.some((p) => patternProblem(p) !== null)) return true;
  const actual = new Set(paths.map(normalizeObjectPath));
  const expected = new Set(proposed.map(normalizeObjectPath));
  if (actual.has(null) || expected.has(null) || expected.size !== actual.size) return true;
  for (const p of expected) if (!p || !actual.has(p) || patterns.some((pattern) => matchGlob(pattern, p))) return true;
  return false;
}

export interface ManifestOperator {
  readonly humanId: string;
  /** Ed25519 public keys in PEM format, by key id. */
  readonly publicKeys: Readonly<Record<string, string>>;
}

export interface ManifestApprovals {
  readonly channel: 'local-cli' | 'webhook';
  readonly url?: string;
}

export interface CertalManifest {
  readonly version: 1;
  readonly profile: ManifestProfile;
  readonly stateDir?: string;
  readonly operator?: ManifestOperator;
  readonly policy?: Partial<PolicyConfig>;
  readonly scopes?: readonly ManifestScope[];
  readonly pins?: readonly ManifestPin[];
  readonly tools?: Readonly<Record<string, ManifestTool>>;
  readonly witness?: Partial<Readonly<Record<WitnessStage, ManifestWitnessStage>>>;
  readonly approvals?: ManifestApprovals;
  readonly watch?: boolean;
  /** Set in the outermost manifest to let subdirectories declare tools of their own. Default: false. */
  readonly allowSubdirectoryTools?: boolean;
}

export interface ResolvedManifest {
  readonly profile: ManifestProfile;
  /** Directory of the innermost manifest. Commands run here and the state directory lives here. */
  readonly baseDir: string;
  readonly stateDir: string;
  /** Manifest files that were merged, outermost first. */
  readonly sources: readonly string[];
  readonly operator: ManifestOperator | null;
  readonly policy: Partial<PolicyConfig>;
  readonly scopes: readonly ManifestScope[];
  readonly pins: readonly ManifestPin[];
  readonly tools: Readonly<Record<string, ManifestTool>>;
  readonly witness: Partial<Readonly<Record<WitnessStage, ManifestWitnessStage>>>;
  readonly approvals: ManifestApprovals;
  readonly watch: boolean;
  readonly allowSubdirectoryTools: boolean;
}

export class ManifestError extends Error {
  readonly problems: readonly string[];
  constructor(problems: readonly string[]) {
    super(`Invalid manifest:\n- ${problems.join('\n- ')}`);
    this.name = 'ManifestError';
    this.problems = problems;
  }
}

const PROFILES: readonly ManifestProfile[] = ['sdk', 'exchange', 'vibeops', 'solver', 'custom'];
const STAGES: readonly WitnessStage[] = ['L0', 'L1', 'L2', 'L3'];
const REVERSIBILITY_RANK: Readonly<Record<Reversibility, number>> = { REVERSIBLE: 0, COMPENSABLE: 1, IRREVERSIBLE: 2 };
const TOP_LEVEL_KEYS = ['$schema', 'version', 'profile', 'stateDir', 'operator', 'policy', 'scopes', 'pins', 'tools', 'witness', 'approvals', 'watch', 'allowSubdirectoryTools'];

/** Policy fields by the direction in which a subdirectory may change them. */
const LOWER_ONLY = ['maxAttempts', 'maxFailStreak', 'maxConflictStreak', 'maxCpuMs', 'maxCostMicroUnits', 'maxReconcileAttempts', 'defaultLeaseTtlMs', 'maxConcurrentPerScope', 'maxEventBytes'] as const;
const RAISE_ONLY = ['minImprovementMicroUnits', 'autoPinTtlMs'] as const;
const ENABLE_ONLY = ['escalatePartialToC2', 'denyPartial', 'escalateSoftPinToC2', 'enforceApprovalSignature', 'enforceAutonomyLadder'] as const;
const FIXED = ['undoWindowTtlMs'] as const;
const POOL_KEYS = ['inferenceSlots', 'witnessSlots', 'mutationSlots'] as const;
const POLICY_KEYS: readonly string[] = [...LOWER_ONLY, ...RAISE_ONLY, ...ENABLE_ONLY, ...FIXED, 'resourcePoolCapacity', 'requiredWitnessStages'];

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const isText = (v: unknown): v is string => typeof v === 'string' && v.length > 0;
const isCount = (v: unknown): v is number => typeof v === 'number' && Number.isSafeInteger(v) && v >= 0;
const isCommand = (v: unknown): v is Command => Array.isArray(v) && v.length > 0 && v.every(isText);
const same = (a: unknown, b: unknown): boolean => JSON.stringify(a) === JSON.stringify(b);

/** Checks the shape of one manifest. Returns the list of problems, empty when the manifest is valid. */
export function validateManifest(raw: unknown, label = MANIFEST_FILE): string[] {
  const problems: string[] = [];
  const bad = (message: string): void => void problems.push(`${label}: ${message}`);
  if (!isRecord(raw)) return [`${label}: the manifest must be a JSON object`];
  for (const key of Object.keys(raw)) if (!TOP_LEVEL_KEYS.includes(key)) bad(`unknown key "${key}"`);
  if (raw.version !== 1) bad('"version" must be 1');
  if (!PROFILES.includes(raw.profile as ManifestProfile)) bad(`"profile" must be one of: ${PROFILES.join(', ')}`);
  if (raw.stateDir !== undefined && !isText(raw.stateDir)) bad('"stateDir" must be a non-empty string');
  if (raw.watch !== undefined && typeof raw.watch !== 'boolean') bad('"watch" must be a boolean');
  if (raw.allowSubdirectoryTools !== undefined && typeof raw.allowSubdirectoryTools !== 'boolean') bad('"allowSubdirectoryTools" must be a boolean');

  if (raw.operator !== undefined) {
    const op = raw.operator;
    if (!isRecord(op) || !isText(op.humanId) || !isRecord(op.publicKeys) || !Object.values(op.publicKeys).every(isText)) {
      bad('"operator" needs "humanId" and "publicKeys" (key id to PEM text)');
    }
  }

  if (raw.policy !== undefined) {
    if (!isRecord(raw.policy)) bad('"policy" must be an object');
    else {
      const p = raw.policy;
      for (const key of Object.keys(p)) if (!POLICY_KEYS.includes(key)) bad(`policy: unknown key "${key}"`);
      for (const key of [...LOWER_ONLY, ...RAISE_ONLY, ...FIXED]) if (p[key] !== undefined && !isCount(p[key])) bad(`policy.${key} must be a non-negative integer`);
      for (const key of ENABLE_ONLY) if (p[key] !== undefined && typeof p[key] !== 'boolean') bad(`policy.${key} must be a boolean`);
      if (p.resourcePoolCapacity !== undefined) {
        const pool = p.resourcePoolCapacity;
        if (!isRecord(pool) || Object.keys(pool).some((k) => !(POOL_KEYS as readonly string[]).includes(k)) || !Object.values(pool).every(isCount)) {
          bad(`policy.resourcePoolCapacity may hold only ${POOL_KEYS.join(', ')} as non-negative integers`);
        }
      }
      if (p.requiredWitnessStages !== undefined) {
        const stages = p.requiredWitnessStages;
        if (!Array.isArray(stages) || stages.length === 0 || !stages.every((s) => STAGES.includes(s as WitnessStage))) {
          bad(`policy.requiredWitnessStages must be a non-empty list of: ${STAGES.join(', ')}`);
        }
      }
      // The kernel has lower bounds of its own (most limits are at least 1). Report them here, before a log starts.
      if (problems.length === 0 && validatePolicyBounds(p) !== null) {
        bad('policy: a value is below the bound that the kernel accepts (limits and TTLs are at least 1, maxEventBytes at least 1024)');
      }
    }
  }

  const scopeIds = new Set<string>();
  if (raw.scopes !== undefined) {
    if (!Array.isArray(raw.scopes)) bad('"scopes" must be a list');
    else {
      for (const [i, s] of raw.scopes.entries()) {
        if (!isRecord(s) || !isText(s.id) || !isText(s.classId) || !Array.isArray(s.paths) || !s.paths.every(isText)) {
          bad(`scopes[${i}] needs "id", "classId" and "paths" (a list of glob patterns)`);
        } else if (scopeIds.has(s.id)) bad(`scopes[${i}]: duplicate id "${s.id}"`);
        else {
          scopeIds.add(s.id);
          for (const pattern of s.paths as string[]) {
            const problem = patternProblem(pattern);
            if (problem) bad(`scope "${s.id}": the pattern "${pattern}" ${problem}`);
          }
        }
      }
    }
  }

  if (raw.pins !== undefined) {
    if (!Array.isArray(raw.pins)) bad('"pins" must be a list');
    else {
      const ids = new Set<string>();
      for (const [i, p] of raw.pins.entries()) {
        if (!isRecord(p) || !isText(p.id) || !['H', 'T', 'N'].includes(p.kind as string) || !isText(p.scopeId) || !isText(p.classId) || !isText(p.rule)) {
          bad(`pins[${i}] needs "id", "kind" (H, T or N), "scopeId", "classId" and "rule"`);
          continue;
        }
        if (p.kind === 'T') bad(`pins[${i}]: a timed pin has an expiry and cannot be declared in a manifest`);
        if (p.costPenaltyMicroUnits !== undefined && !isCount(p.costPenaltyMicroUnits)) bad(`pins[${i}].costPenaltyMicroUnits must be a non-negative integer`);
        if (ids.has(p.id)) bad(`pins[${i}]: duplicate id "${p.id}"`);
        ids.add(p.id);
      }
    }
  }

  if (raw.tools !== undefined) {
    if (!isRecord(raw.tools)) bad('"tools" must be an object');
    else {
      for (const [id, t] of Object.entries(raw.tools)) {
        if (!isRecord(t) || !(String(t.reversibility) in REVERSIBILITY_RANK) || typeof t.supportsCas !== 'boolean') {
          bad(`tools.${id} needs "reversibility" and "supportsCas"`);
          continue;
        }
        for (const key of ['preflightCommand', 'deliverCommand', 'reconcileCommand', 'compensateCommand']) {
          if (t[key] !== undefined && !isCommand(t[key])) bad(`tools.${id}.${key} must be a non-empty list of strings`);
        }
        // `supportsCas` tells the kernel that an undo may queue a compensation. Without a command that
        // compensation can only end as an unknown outcome, and repeated unknown outcomes halt the task.
        if (t.supportsCas === true && t.compensateCommand === undefined) {
          bad(`tools.${id}: "supportsCas": true needs a "compensateCommand". Declare the command that takes the effect back, or set "supportsCas": false to hand such an effect to the operator`);
        }
      }
    }
  }

  if (raw.witness !== undefined) {
    if (!isRecord(raw.witness)) bad('"witness" must be an object');
    else {
      for (const [stage, w] of Object.entries(raw.witness)) {
        if (!STAGES.includes(stage as WitnessStage)) { bad(`witness: unknown stage "${stage}"`); continue; }
        if (!isRecord(w) || !isCount(w.budgetCpuMs) || typeof w.requireNearMiss !== 'boolean') {
          bad(`witness.${stage} needs "budgetCpuMs" and "requireNearMiss"`);
          continue;
        }
        const hasCommand = w.command !== undefined;
        if (hasCommand === (w.builtin !== undefined)) bad(`witness.${stage} needs exactly one of "command" and "builtin"`);
        if (hasCommand && !isCommand(w.command)) bad(`witness.${stage}.command must be a non-empty list of strings`);
        if (w.builtin !== undefined && w.builtin !== 'accept') bad(`witness.${stage}.builtin must be "accept"`);
        if (w.nearMissProbeCommand !== undefined && !isCommand(w.nearMissProbeCommand)) bad(`witness.${stage}.nearMissProbeCommand must be a non-empty list of strings`);
        if (w.resultMode !== undefined && w.resultMode !== 'exit-code' && w.resultMode !== 'json-v1') bad(`witness.${stage}.resultMode must be "exit-code" or "json-v1"`);
        if (w.resultMode !== undefined && !hasCommand) bad(`witness.${stage}.resultMode needs a command`);
        if (w.whenPathsMatch !== undefined) {
          if (w.resultMode !== 'json-v1') bad(`witness.${stage}.whenPathsMatch needs json-v1`);
          if (!Array.isArray(w.whenPathsMatch) || w.whenPathsMatch.length === 0 || !w.whenPathsMatch.every((p) => isText(p) && patternProblem(p) === null)) {
            bad(`witness.${stage}.whenPathsMatch needs a non-empty list of relative path patterns`);
          }
        }
      }
    }
  }

  if (raw.approvals !== undefined) {
    const a = raw.approvals;
    if (!isRecord(a) || (a.channel !== 'local-cli' && a.channel !== 'webhook')) bad('"approvals.channel" must be "local-cli" or "webhook"');
    else if (a.channel === 'webhook' && !isText(a.url)) bad('"approvals.url" is required for the webhook channel');
    else if (a.channel === 'webhook') {
      const problem = webhookUrlProblem(a.url as string);
      if (problem) bad(`"approvals.url" ${problem}`);
    }
  }
  return problems;
}

type Layer = Omit<ResolvedManifest, 'baseDir' | 'stateDir' | 'sources'> & { readonly stateDirRaw: string | null };

function emptyLayer(): Layer {
  return { profile: 'custom', stateDirRaw: null, operator: null, policy: {}, scopes: [], pins: [], tools: {}, witness: {}, approvals: { channel: 'local-cli' }, watch: false, allowSubdirectoryTools: false };
}

/**
 * Merges a child manifest into the result of its parents. Appends to `violations` every place
 * where the child would relax the parents.
 */
function mergeLayer(parent: Layer, child: CertalManifest, label: string, violations: string[], isOutermost: boolean): Layer {
  const no = (message: string): void => void violations.push(`${label}: ${message}`);
  const effective = (key: string): unknown =>
    (parent.policy as Record<string, unknown>)[key] ?? (DEFAULT_POLICY as unknown as Record<string, unknown>)[key];

  const policy: Record<string, unknown> = { ...parent.policy };
  const childPolicy = (child.policy ?? {}) as Record<string, unknown>;
  for (const key of LOWER_ONLY) {
    const v = childPolicy[key];
    if (v === undefined) continue;
    if (!isOutermost && (v as number) > (effective(key) as number)) no(`policy.${key} = ${String(v)} raises the parent limit ${String(effective(key))}`);
    else policy[key] = v;
  }
  for (const key of RAISE_ONLY) {
    const v = childPolicy[key];
    if (v === undefined) continue;
    if (!isOutermost && (v as number) < (effective(key) as number)) no(`policy.${key} = ${String(v)} lowers the parent threshold ${String(effective(key))}`);
    else policy[key] = v;
  }
  for (const key of ENABLE_ONLY) {
    const v = childPolicy[key];
    if (v === undefined) continue;
    if (!isOutermost && v === false && effective(key) === true) no(`policy.${key} = false switches off a check that the parent keeps on`);
    else policy[key] = v;
  }
  for (const key of FIXED) {
    const v = childPolicy[key];
    if (v === undefined) continue;
    if (!isOutermost && v !== effective(key)) no(`policy.${key} cannot change in a subdirectory`);
    else policy[key] = v;
  }
  if (childPolicy.resourcePoolCapacity !== undefined) {
    const parentPool = { ...DEFAULT_POLICY.resourcePoolCapacity, ...(parent.policy.resourcePoolCapacity ?? {}) };
    const childPool = childPolicy.resourcePoolCapacity as Record<string, number>;
    const pool: Record<string, number> = { ...parentPool };
    for (const key of POOL_KEYS) {
      const v = childPool[key];
      if (v === undefined) continue;
      if (!isOutermost && v > parentPool[key]) no(`policy.resourcePoolCapacity.${key} = ${v} raises the parent limit ${parentPool[key]}`);
      else pool[key] = v;
    }
    policy.resourcePoolCapacity = pool;
  }
  if (childPolicy.requiredWitnessStages !== undefined) {
    const parentStages = effective('requiredWitnessStages') as readonly WitnessStage[];
    const childStages = childPolicy.requiredWitnessStages as readonly WitnessStage[];
    const missing = parentStages.filter((s) => !childStages.includes(s));
    if (!isOutermost && missing.length > 0) no(`policy.requiredWitnessStages drops the stage ${missing.join(', ')} that the parent requires`);
    else policy.requiredWitnessStages = STAGES.filter((s) => childStages.includes(s));
  }

  const scopes = [...parent.scopes];
  for (const scope of child.scopes ?? []) {
    const existing = scopes.find((s) => s.id === scope.id);
    if (!existing) scopes.push(scope);
    else if (!same(existing, scope)) no(`scope "${scope.id}" is declared by a parent and cannot change`);
  }

  const pins = [...parent.pins];
  for (const pin of child.pins ?? []) {
    const existing = pins.find((p) => p.id === pin.id);
    if (!existing) pins.push(pin);
    else if (!same(existing, pin)) no(`pin "${pin.id}" is declared by a parent and cannot change`);
  }

  const tools: Record<string, ManifestTool> = { ...parent.tools };
  for (const [id, tool] of Object.entries(child.tools ?? {})) {
    const existing = tools[id];
    if (!existing) {
      // A new tool brings commands of its own, so a subdirectory needs the outermost manifest's consent.
      if (!isOutermost && !parent.allowSubdirectoryTools) no(`tool "${id}" is new in a subdirectory. Declare it in the outermost manifest or set "allowSubdirectoryTools" there`);
      else tools[id] = tool;
      continue;
    }
    const { reversibility: parentRev, ...parentRest } = existing;
    const { reversibility: childRev, ...childRest } = tool;
    if (!same(parentRest, childRest)) no(`tool "${id}" is declared by a parent and only its reversibility may become stricter`);
    else if (REVERSIBILITY_RANK[childRev] < REVERSIBILITY_RANK[parentRev]) no(`tool "${id}": ${childRev} is weaker than the parent ${parentRev}`);
    else tools[id] = tool;
  }

  const witness: Partial<Record<WitnessStage, ManifestWitnessStage>> = { ...parent.witness };
  for (const [stage, cfg] of Object.entries(child.witness ?? {}) as [WitnessStage, ManifestWitnessStage][]) {
    const existing = witness[stage];
    if (!existing) { witness[stage] = cfg; continue; }
    if (!same(existing.command ?? null, cfg.command ?? null) || !same(existing.builtin ?? null, cfg.builtin ?? null) || !same(existing.nearMissProbeCommand ?? null, cfg.nearMissProbeCommand ?? null)) {
      no(`witness.${stage} is declared by a parent and its commands cannot change`);
    } else if (cfg.budgetCpuMs > existing.budgetCpuMs) no(`witness.${stage}.budgetCpuMs = ${cfg.budgetCpuMs} raises the parent budget ${existing.budgetCpuMs}`);
    else if (existing.requireNearMiss && !cfg.requireNearMiss) no(`witness.${stage}.requireNearMiss cannot be switched off in a subdirectory`);
    else if ((existing.resultMode ?? 'exit-code') !== (cfg.resultMode ?? 'exit-code')) no(`witness.${stage}.resultMode cannot change in a subdirectory`);
    else if (cfg.whenPathsMatch !== undefined && !same(existing.whenPathsMatch, cfg.whenPathsMatch)) no(`witness.${stage}.whenPathsMatch cannot narrow an inherited stage`);
    else witness[stage] = cfg;
  }

  let operator = parent.operator;
  if (child.operator !== undefined) {
    if (operator === null) operator = child.operator;
    else if (!same(operator, child.operator)) no('"operator" is declared by a parent and cannot change: a subdirectory cannot add an approver');
  }

  if (!isOutermost && child.allowSubdirectoryTools !== undefined && child.allowSubdirectoryTools !== parent.allowSubdirectoryTools) {
    no('"allowSubdirectoryTools" is decided by the outermost manifest');
  }

  let approvals = parent.approvals;
  if (child.approvals !== undefined) {
    if (isOutermost || same(approvals, child.approvals)) approvals = child.approvals;
    else no('"approvals" is declared by a parent and cannot change');
  }

  return {
    profile: child.profile,
    stateDirRaw: isOutermost ? child.stateDir ?? null : parent.stateDirRaw,
    operator,
    policy: policy as Partial<PolicyConfig>,
    scopes,
    pins,
    tools,
    witness,
    approvals,
    watch: parent.watch || child.watch === true,
    allowSubdirectoryTools: isOutermost ? child.allowSubdirectoryTools === true : parent.allowSubdirectoryTools,
  };
}

/** Manifest files from `startDir` up to the filesystem root, outermost first. */
export function findManifestFiles(startDir: string): string[] {
  const found: string[] = [];
  let dir = path.resolve(startDir);
  for (;;) {
    const candidate = path.join(dir, MANIFEST_FILE);
    if (fs.existsSync(candidate)) found.unshift(candidate);
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return found;
}

/**
 * Loads and merges the manifests that apply to `startDir`.
 * Throws ManifestError when a file is invalid, when a subdirectory relaxes a parent,
 * or when a required witness stage has no declaration.
 */
export function loadManifest(startDir: string): ResolvedManifest {
  const files = findManifestFiles(startDir);
  if (files.length === 0) throw new ManifestError([`no ${MANIFEST_FILE} found in ${path.resolve(startDir)} or above it. Run \`certal init\`.`]);
  const problems: string[] = [];
  let layer = emptyLayer();
  // A file that could not be read leaves holes. The checks of the whole would then report what is not wrong.
  let unread = false;
  for (const [index, file] of files.entries()) {
    let raw: unknown;
    try {
      raw = JSON.parse(fs.readFileSync(file, 'utf8'));
    } catch (err) {
      problems.push(`${file}: not valid JSON (${(err as Error).message})`);
      unread = true;
      continue;
    }
    const shape = validateManifest(raw, file);
    if (shape.length > 0) { problems.push(...shape); unread = true; continue; }
    layer = mergeLayer(layer, raw as CertalManifest, file, problems, index === 0);
  }
  if (unread) throw new ManifestError(problems);
  const required = (layer.policy.requiredWitnessStages ?? DEFAULT_POLICY.requiredWitnessStages) as readonly WitnessStage[];
  for (const stage of required) {
    if (layer.witness[stage] === undefined) problems.push(`witness.${stage} is required by the policy and has no declaration`);
  }
  const scopeIds = new Set(layer.scopes.map((s) => s.id));
  for (const pin of layer.pins) {
    const pinned = layer.scopes.find((s) => s.id === pin.scopeId);
    if (pin.scopeId !== '*' && !scopeIds.has(pin.scopeId)) problems.push(`pin "${pin.id}" names the unknown scope "${pin.scopeId}"`);
    // A lease on a declared scope always has the class of that scope, so a pin on another class would never apply.
    else if (pinned && pin.classId !== '*' && pin.classId !== pinned.classId) {
      problems.push(`pin "${pin.id}" names the class "${pin.classId}", but the scope "${pin.scopeId}" has the class "${pinned.classId}": the pin would never apply. Use "*" or give those objects a scope of their own`);
    } else if (pin.scopeId === '*' && pin.classId !== '*' && layer.scopes.length > 0 && !layer.scopes.some((s) => s.classId === pin.classId)) {
      problems.push(`pin "${pin.id}" names the class "${pin.classId}", which no declared scope has: the pin would never apply`);
    }
  }
  // The same pattern in two scopes gives every matching file two owners, and such a file is refused.
  const patternOwner = new Map<string, string>();
  for (const scope of layer.scopes) {
    for (const pattern of scope.paths) {
      const key = pattern.toLowerCase();
      const other = patternOwner.get(key);
      if (other !== undefined && other !== scope.id) problems.push(`scopes "${other}" and "${scope.id}" both list the pattern "${pattern}"`);
      else patternOwner.set(key, scope.id);
    }
  }
  if (problems.length > 0) throw new ManifestError(problems);
  const baseDir = path.dirname(files[files.length - 1] as string);
  const { stateDirRaw, ...rest } = layer;
  return { ...rest, baseDir, stateDir: path.resolve(path.dirname(files[0] as string), stateDirRaw ?? '.certal'), sources: files };
}

/**
 * Lists the places where `next` would relax the policy `current`. Used when a manifest changes
 * after the log has started: a tighter policy is applied, a looser one is refused.
 */
export function policyRelaxations(current: PolicyConfig, next: Partial<PolicyConfig>): string[] {
  const out: string[] = [];
  const cur = current as unknown as Record<string, unknown>;
  const nxt = next as Record<string, unknown>;
  for (const key of LOWER_ONLY) if (nxt[key] !== undefined && (nxt[key] as number) > (cur[key] as number)) out.push(`policy.${key}: ${String(cur[key])} -> ${String(nxt[key])}`);
  for (const key of RAISE_ONLY) if (nxt[key] !== undefined && (nxt[key] as number) < (cur[key] as number)) out.push(`policy.${key}: ${String(cur[key])} -> ${String(nxt[key])}`);
  for (const key of ENABLE_ONLY) if (nxt[key] === false && cur[key] === true) out.push(`policy.${key}: true -> false`);
  for (const key of FIXED) if (nxt[key] !== undefined && nxt[key] !== cur[key]) out.push(`policy.${key}: ${String(cur[key])} -> ${String(nxt[key])}`);
  if (next.resourcePoolCapacity !== undefined) {
    for (const key of POOL_KEYS) {
      const v = next.resourcePoolCapacity[key];
      if (v !== undefined && v > current.resourcePoolCapacity[key]) out.push(`policy.resourcePoolCapacity.${key}: ${current.resourcePoolCapacity[key]} -> ${v}`);
    }
  }
  if (next.requiredWitnessStages !== undefined) {
    const dropped = current.requiredWitnessStages.filter((s) => !next.requiredWitnessStages?.includes(s));
    if (dropped.length > 0) out.push(`policy.requiredWitnessStages drops ${dropped.join(', ')}`);
  }
  return out;
}

/** The part of `next` that differs from `current`. Empty when the manifest policy is already in force. */
export function policyDifference(current: PolicyConfig, next: Partial<PolicyConfig>): Partial<PolicyConfig> {
  const diff: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(next)) {
    const now = (current as unknown as Record<string, unknown>)[key];
    const merged = key === 'resourcePoolCapacity' ? { ...(now as object), ...(value as object) } : value;
    if (!same(now, merged)) diff[key] = merged;
  }
  return diff as Partial<PolicyConfig>;
}

/**
 * The ids of the scopes that a pin of the manifest covers. A pin on the scope `*` covers every
 * scope. Such a scope wins every overlap with a scope without a pin.
 */
export function pinnedScopeIds(manifest: { readonly scopes: readonly ManifestScope[]; readonly pins: readonly ManifestPin[] }): ReadonlySet<string> {
  if (manifest.pins.some((pin) => pin.scopeId === '*')) return new Set(manifest.scopes.map((s) => s.id));
  return new Set(manifest.pins.map((pin) => pin.scopeId));
}

/**
 * An approval request carries a summary of the change, so it must not travel in clear text over a
 * network. `https` is accepted for any host, `http` only for this machine.
 */
function webhookUrlProblem(text: string): string | null {
  let url: URL;
  try {
    url = new URL(text);
  } catch {
    return 'is not a URL';
  }
  if (url.username !== '' || url.password !== '') return 'must not carry a user name or a password';
  if (url.protocol === 'https:') return null;
  if (url.protocol === 'http:' && ['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname)) return null;
  return 'must be an https URL, or an http URL of this machine (127.0.0.1, localhost or [::1])';
}

/** Canonical text of a JSON value: object keys in order, no layout. */
function canonical(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (value !== null && typeof value === 'object') {
    const record = value as Record<string, unknown>;
    return `{${Object.keys(record).filter((k) => record[k] !== undefined).sort().map((k) => `${JSON.stringify(k)}:${canonical(record[k])}`).join(',')}}`;
  }
  return JSON.stringify(value) ?? 'null';
}

export interface ManifestFingerprint {
  /** Hash of everything the manifest declares. */
  readonly hash: string;
  /** One hash per top-level section, to tell which part changed. */
  readonly sections: Readonly<Record<string, string>>;
}

/**
 * A fingerprint of what a resolved manifest declares: policy, scopes, pins, tools with their
 * commands, witness stages, the approval channel, the operator and the rest. The layout of the
 * file and the place of the project on the disk do not count.
 */
export function manifestFingerprint(manifest: ResolvedManifest): ManifestFingerprint {
  const sections: Record<string, string> = {};
  for (const [name, value] of Object.entries(manifest)) {
    if (name === 'baseDir' || name === 'stateDir' || name === 'sources') continue;
    sections[name] = createHash('sha256').update(canonical(value)).digest('hex');
  }
  return { hash: createHash('sha256').update(canonical(sections)).digest('hex'), sections };
}

/** The names of the sections in which two fingerprints differ. */
export function changedSections(before: ManifestFingerprint, after: ManifestFingerprint): string[] {
  return [...new Set([...Object.keys(before.sections), ...Object.keys(after.sections)])].filter((name) => before.sections[name] !== after.sections[name]).sort();
}
