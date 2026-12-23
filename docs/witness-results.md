# Structured witness protocol v1

The default mode reads the exit code. For a required stage, opt into structured evidence in the stage declaration. The order and list in `policy.requiredWitnessStages` stay unchanged.

```json
{
  "policy": { "requiredWitnessStages": ["L0"] },
  "witness": {
    "L0": {
      "command": ["node", "checks/stage.mjs"],
      "budgetCpuMs": 15000,
      "requireNearMiss": false,
      "resultMode": "json-v1",
      "whenPathsMatch": ["src/**"]
    }
  }
}
```

## Input and result

The command receives the normal witness document plus `resultVersion: 1`, `phase` and `applicability`. It writes one JSON object of at most 64 KiB on stdout and exits with code zero. Send diagnostics to stderr. The following serializer takes the actual finding and the evidence bytes produced by a check.

```js
import { createHash } from 'node:crypto'

export function report(input, verdict, evidenceBytes) {
  const { attemptId, verifyId, stage, phase, applicability, binding } = input
  const evidenceDigest = createHash('sha256').update(evidenceBytes).digest('hex')
  const result = {
    version: 1, attemptId, verifyId, stage, phase, applicability,
    sha: binding.inputSnapshotHash, scopeHash: binding.scopeHash,
    diffHash: binding.diffHash, verdict, evidenceDigest
  }
  process.stdout.write(JSON.stringify(result))
}
```

The `sha` field identifies the input snapshot. A Git commit identifier may only appear there if it is the snapshot identifier. The verdict must be `PASS`, `FAIL` or `UNKNOWN`. Optional `metrics` and `thresholds` map nonempty names to finite numbers. The witness evaluates its thresholds. The adapter checks the result shape, binding and lowercase SHA-256 digest format. It cannot verify the underlying evidence bytes without the witness's artifact store.

Phase `main` and phase `probe` require separate results. Invalid JSON, absent or stale fields, invalid digest syntax, timeout, cancellation and nonzero process exit all give `UNKNOWN` in this mode. The execution result exposes `evidenceDigest`, optional `probeEvidenceDigest` and `applicability`.

## Keep the evidence

Certal records the digest and does not read or keep the evidence itself. A witness that wants a reviewer to see it writes the bytes to a file named `<digest>.json`. If the evidence is a JSON object that depends on further files, it lists their digests in a top-level `attachments` array, and each of them has a file with the same kind of name.

`certal evidence export --artifacts <dir>` collects these files into an [evidence bundle](evidence-bundle.md), and names the ones it cannot find. The [reference test witness](../tools/examples/test-witness/README.md) keeps its evidence this way.

## Applicability and replay

A host can pass a third argument to `runStage(context, signal, pathEvidence)`. It supplies `attemptId`, `verifyId`, `binding` and a list of relative `paths` for the whole proposed file change. Only supply paths from an independently checked scope. This describes the proposal. It does not assert that a separate working tree contains no other changes.

A missing, invalid, stale or incomplete list keeps the stage `REQUIRED`. The same applies if a pattern matches any changed path. Otherwise the adapter sends `NOT_APPLICABLE`. The configured witness must still acknowledge it with a valid bound result. It can omit the expensive domain-specific check and retain evidence of why. A required probe must also answer. No adapter fabricates a passing verdict.

A nested manifest can remove a path condition to require the stage everywhere. It cannot introduce or change a condition inherited from a parent or alter its result protocol. The kernel still receives a verdict for every required stage. Replay consumes the recorded verdict and does not resolve current paths, read manifests or launch commands. The Lean stage transition rules are unchanged. The adapter's input validation and process handling are covered by tests, outside the formal model.

Run `node --test core/tests/witness.structured.test.ts core/tests/manifest.federation.test.ts` from the source checkout.
