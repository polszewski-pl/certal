# formal

Lean 4 model of the decision kernel in [`core/kernel/`](../core/kernel/index.ts), with proofs and a conformance check against the TypeScript code. The project uses Lean `4.34.0` and does not depend on Mathlib.

## Files

| File | Contents |
|---|---|
| [Types.lean](CertalKernel/Types.lean) | State, events, intents and the step result. Mirrors `types.ts`. |
| [Oracle.lean](CertalKernel/Oracle.lean) | `KernelOracle`: hashes, identifiers and hooks that the model does not compute itself |
| [Common.lean](CertalKernel/Common.lean), [Validation.lean](CertalKernel/Validation.lean), [Leases.lean](CertalKernel/Leases.lean), [Witness.lean](CertalKernel/Witness.lean), [Effects.lean](CertalKernel/Effects.lean), [Undo.lean](CertalKernel/Undo.lean) | Counterparts of the kernel modules with the same names |
| [Step.lean](CertalKernel/Step.lean) | Transition function `step state envelope oracle` |
| [Challenge.lean](CertalKernel/Challenge.lean) | Statements of `T01`–`T24`, `R01` and `V01`–`V04`. Read this file to see exactly what is proven. |
| [Proofs.lean](CertalKernel/Proofs.lean) | Proofs of all 29 statements |
| [PrintAxioms.lean](CertalKernel/PrintAxioms.lean) | Axiom audit of every theorem |
| [ConformanceMain.lean](CertalKernel/ConformanceMain.lean) | `certal_conformance`: reads JSONL vectors and compares the model's `step` with the TypeScript result |

## What is proven

Every theorem depends only on `propext`, `Classical.choice` and `Quot.sound`. The sources contain no `sorry`.

| Theorem | Statement (short form) |
|---|---|
| `T01` | Only a human `HumanReset` leaves `HALTED`. Every other event keeps it. |
| `T02` | A clock that goes back gives `REJECT` with `CLOCK_REGRESSION`. Slots, task status, epoch, batches and effects stay unchanged. |
| `T03` | A repeated `opId` with the same payload hash is an idempotent replay: no log entry, no intents, no state change. |
| `T04` | The same `opId` with another payload ends in `REJECT` or `HALT`, with `applied = false`. |
| `T05` | An allowed `FinalizeBatch` implies a verified attempt, a fresh scope epoch, a matching scope hash, operations inside the leased class and consistent base revisions. |
| `T06` | A verdict that does not match the pending verification is rejected as `ORPHAN_VERDICT`. |
| `T16` | An accepted human edit is allowed, raises the global epoch by one, and leaves no lease that matches the edited scope and class. |
| `T23`, `T24` | An accepted human edit does not change the epoch of another scope and raises the epoch of its own scope by one. |
| `R01` | `HALTED` holds along any sequence of events without a human `HumanReset`. |
| `V01`–`V04` | Non-vacuity: the assumptions of the theorems can be satisfied. |

The remaining theorems (`T07`–`T15`, `T17`–`T22`) are stated in [Challenge.lean](CertalKernel/Challenge.lean).

## Limits of the model

These limits decide what the proofs and the conformance check actually cover.

1. Hashes come from an oracle. The model does not compute SHA-256 or JCS. Scope, diff, payload, policy and entry hashes, effect and verification identifiers, and the result of a signature check all come from `KernelOracle`. The theorems hold for any oracle. The TypeScript tests check the hashes themselves.
2. Data values are text. Fields typed `unknown` in TypeScript (`value`, `beforeValue`, `afterValue`, effect payloads) are `String` in the model. The exporter writes them as JSON with sorted keys.
3. Envelope shape is a flag. The model cannot see a type error such as a number in place of a string. The flags `hasValidEnvelopeShape`, `hasFloatInPayload` and the `hasValidShape` field of a policy patch stand in for it. The model checks empty required fields itself.
4. Natural numbers. `Nat` fields cannot be negative. The kernel rejects a negative `extraAttempts`, `extraCpuMs`, `extraCostMicroUnits`, `budgetCpuMs` or `costEstimateMicroUnits` as `SCHEMA_INVALID`, and a vector with such a value carries `hasValidEnvelopeShape = false`.
5. Records and lists. `slots`, `scopeEpochs` and `toolClusterStats` are records in TypeScript and lists of pairs in Lean. The conformance check compares them after sorting by key. Every other list is compared in order.
6. One constant differs. `EMPTY_SNAPSHOT_HASH` is the string `empty_snapshot_v1` in Lean and a SHA-256 hash in TypeScript. The exporter substitutes this one value in `logEntry.inputSnapshotHash`.
7. One step at a time. All theorems except `R01` describe a single step. There is no proof of invariants over arbitrary traces, such as monotonic `serverSeq`.
8. No theorem covers the undo conflict rule (compensation goes to the operator when a field was skipped). Tests and conformance vectors check it.

## Conformance check

[export.conformance.ts](../core/tests/export.conformance.ts) runs the real TypeScript `step()` and writes, for each step, the input state, the envelope, the oracle answers and the expected result. `certal_conformance` runs the same step in Lean and compares the decision, the intents, the log entry, the undo report and all 26 state fields.

The vector set is deterministic and has four parts.

| Part | Contents |
|---|---|
| Edge cases | Envelope shape, empty fields for every event kind, policy bounds, `opId` deduplication, clock regression, and each of the 20 event kinds in `ACTIVE`, `PAUSED` and `HALTED` |
| Scripted flows | 45 scenarios from lease to undo: approvals and signatures, external effects with reconciliation and compensation, optimization, the autonomy ladder, human edits in other scopes, undo with field conflicts |
| Retention | 5 states with 128 batches and 256 effects, where finalizing one more batch exceeds the limits |
| Random walk | 650 steps in 6 episodes, `mulberry32` seeded with `0x5A0D2026` |

Agreement on vectors is a test, not a proof that the model and the code are equivalent.

## Running the gate

From the repository root:

```bash
npm run check:formal
```

The script uses a local `lake` when it finds one. Otherwise it runs Docker with `--network none` and the image named in `CERTAL_LEAN_IMAGE` (default `certal-lean:4.34.0`). Any image with Lean `4.34.0` and `lake` on the path works. `CERTAL_LEAN_RUNNER` forces `local` or `docker`.

| Step | What it checks | It fails when |
|---|---|---|
| 1 | Forbidden tokens in `.lean` files, after comments and strings are removed: `sorry`, `admit`, `sorryAx`, `native_decide`, `axiom`, `unsafe`, `partial`, `implemented_by`, `extern`, `opaque` | Any token is found |
| 2 | `lake clean` and `lake build`, timed | The build does not succeed |
| 3 | `PrintAxioms.lean` for 29 theorems | A theorem is missing, or it uses an axiom outside the three allowed |
| 4 | Vector export and `certal_conformance` | `failed` is not 0, there are fewer than 550 vectors, or an event kind has no vector |
| 5 | A vector with a deliberately changed expected `failStreak` | The binary does not report exactly one mismatch |
| 6 | Three model mutations in a working copy: another reason for a clock regression, `PAUSED` in place of `HALTED` in `recordFailStreak`, and a human edit that does not raise its scope epoch | The proofs still build |

The script removes its working directory `.tmp-formal/` at the end, also after a failure.

Single steps, run from `formal/`:

```bash
lake build
lake env lean CertalKernel/PrintAxioms.lean
.lake/build/bin/certal_conformance ../.tmp-formal/vectors.jsonl
```

`npm run conformance:export` writes the vectors for the last command.

## Rules for changes

- Change `core/kernel/` and the model together. If the model does not need a change, write down why.
- Do not weaken a statement in `Challenge.lean` to make a proof pass. A statement changes only when the kernel rule it describes changes.
- A new event kind or state field needs a decoder in `ConformanceMain.lean` and an encoder in the exporter.
