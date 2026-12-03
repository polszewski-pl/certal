# formal

Lean 4 model of the decision kernel in [`core/kernel/`](../core/kernel/index.ts), with proofs and a conformance check against the TypeScript code. The project uses Lean `4.34.0` and does not depend on Mathlib.

## Files

| File | Contents |
|---|---|
| [Types.lean](CertalKernel/Types.lean) | State, events, intents and the step result. Mirrors `types.ts`. |
| [Oracle.lean](CertalKernel/Oracle.lean) | `KernelOracle`: hashes, identifiers and hooks that the model does not compute itself |
| [Common.lean](CertalKernel/Common.lean), [Validation.lean](CertalKernel/Validation.lean), [Leases.lean](CertalKernel/Leases.lean), [Witness.lean](CertalKernel/Witness.lean), [Effects.lean](CertalKernel/Effects.lean), [Undo.lean](CertalKernel/Undo.lean) | Counterparts of the kernel modules with the same names |
| [Step.lean](CertalKernel/Step.lean) | Transition function `step state envelope oracle` |
| [Challenge.lean](CertalKernel/Challenge.lean) | Statements of `T01`–`T27`, `R01` and `V01`–`V04`. Read this file to see exactly what is proven. |
| [Proofs.lean](CertalKernel/Proofs.lean) | Proofs of the 29 statements in `Challenge.lean` |
| [Inductive.lean](CertalKernel/Inductive.lean) | `Reachable`, `ghostTrace` and the trace theorems `I01`–`I05` with their proofs |
| [PrintAxioms.lean](CertalKernel/PrintAxioms.lean) | Axiom audit of every theorem |
| [ConformanceMain.lean](CertalKernel/ConformanceMain.lean) | `certal_conformance`: reads JSONL vectors and compares the model's `step` with the TypeScript result |

## What is proven

Every theorem depends only on `propext`, `Classical.choice` and `Quot.sound`. The sources contain no `sorry`.

| Theorem | Statement (short form) |
|---|---|
| `T01` | Only a human `HumanReset` leaves `HALTED`. Every other event keeps it. |
| `T02` | A clock that goes back gives `REJECT` with `CLOCK_REGRESSION`. Slots, task status, epoch, batches and effects stay unchanged. |
| `T03` | A repeated `opId` with the same payload hash is an idempotent replay: no log entry, no intents, and the state after the step is the state before it, in every field. |
| `T04` | The same `opId` with another payload ends in `REJECT` or `HALT`, with `applied = false`. |
| `T05` | An allowed `FinalizeBatch` implies a verified attempt, a fresh scope epoch, a matching scope hash, operations inside the leased class and consistent base revisions. |
| `T06` | A verdict that does not match the pending verification is rejected as `ORPHAN_VERDICT`. |
| `T16` | An accepted human edit is allowed, raises the global epoch by one, and leaves no lease that matches the edited scope and class. |
| `T23`, `T24` | An accepted human edit does not change the epoch of another scope and raises the epoch of its own scope by one. |
| `T25` | A `FinalizeBatch` of an attempt with an operation whose effect key the state already holds for the same recipient is not allowed. The held effect may be in any state. A compensation has a key of its own and does not count. |
| `T26` | After an accepted human edit the state holds a timed pin on the edited scope and class whose end is the time of the event plus `autoPinTtlMs` of the event or, without it, of the policy. |
| `T27` | An applied `OriginUndo` of a batch that has a delivered, non-compensating effect returns an undo report whose compensation mode is not `NONE`, whatever reversibility the batch declared. |
| `R01` | `HALTED` holds along any sequence of events without a human `HumanReset`. |
| `I01` | Every finalize that a trace allows had a verified attempt, opened in the current epoch of its scope and bound to the current scope hash. |
| `I02` | Every allowed finalize with an irreversible operation had a valid, unspent approval and recorded it as spent. The approval does not pass again in the next step. At a later step it does not pass while it is in the kernel window or the oracle reports it as spent. With the autonomy ladder on, a finalize in tier `SHADOW` or `APPROVAL` without an approval does not pass. |
| `I03` | In a trace that starts in `HALTED` and holds no human `HumanReset`, every state is `HALTED`. Every lease, attempt, batch and pin event, and a policy update from a non-human, is logged as not applied, emits no intent and changes no slot. An `EffectTransition` emits no `Deliver`. |
| `I04` | No `EffectTransition` in a trace emits a `Deliver` intent, so an effect in `UNKNOWN` is not delivered again on that path. |
| `I05` | No applied `OriginUndo` in a trace changes a slot that the undone batch does not own. A slot written by a human edit carries no batch id, so it stays. |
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
7. Traces use one oracle. `T01`–`T27` describe a single step. `R01` and `I01`–`I05` hold along traces of any length, but the oracle is one fixed value for the whole trace. The kernel keeps a bounded window of spent approvals, so `I02` needs the oracle to report older approvals as spent. `I04` covers `EffectTransition` only: `FinalizeBatch` and `OriginUndo` emit `Deliver` for effect ids that the oracle issues, and the model does not prove that these ids are new. `I03` leaves out the events that the kernel still processes in `HALTED` from a human or the system: `HumanReset`, `OriginUndo`, `ExpireUndoWindow`, `EffectTransition` and a human `PolicyUpdated`. There is no proof of monotonic `serverSeq`.
8. No theorem covers the undo conflict rule (compensation goes to the operator when a field was skipped). Tests and conformance vectors check it.
9. `T25` speaks about an effect that the state holds. The state keeps a bounded list of effects, and beyond it the kernel asks the index of the store, which the model sees as the oracle (`lookupEffectKey`). `T25` covers `FinalizeBatch`. The same check at `SubmitBatch`, the comparison of payloads and the refusal of a key used twice in one batch are covered by tests and conformance vectors.
10. The envelope hash of a log entry comes from the oracle (`envelopeHash`). That the hash covers every field of the stored envelope is a property of the TypeScript code and of its tests.

## Conformance check

[export.conformance.ts](../core/tests/export.conformance.ts) runs the real TypeScript `step()` and writes, for each step, the input state, the envelope, the oracle answers and the expected result. `certal_conformance` runs the same step in Lean and compares the decision, the intents, the log entry, the undo report and all 26 state fields.

The vector set is deterministic and has five parts.

| Part | Contents |
|---|---|
| Edge cases | Envelope shape, empty fields for every event kind, policy bounds, `opId` deduplication, clock regression, and each of the 20 event kinds in `ACTIVE`, `PAUSED` and `HALTED` |
| Scripted flows | Scenarios from lease to undo: approvals and signatures, external effects with reconciliation and compensation, optimization, the autonomy ladder, human edits in other scopes, undo with field conflicts |
| Retention | 5 states with 128 batches and 256 effects, where finalizing one more batch exceeds the limits, and 4 states above the limits, up to 150 batches and 300 effects |
| Time boundaries | One millisecond before, at and after an expiry for leases, timed pins, approvals and the undo window, and the largest safe integer in compared fields |
| Random walk | 3,790 steps in 14 episodes over two or three scopes, `mulberry32` seeded with `0x5A0D2026` |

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
| 3 | `PrintAxioms.lean` for 37 theorems | A theorem is missing, or it uses an axiom outside the three allowed |
| 4 | Vector export and `certal_conformance` | `failed` is not 0, there are fewer than 5,000 vectors, or an event kind has no vector |
| 5 | A vector with a deliberately changed expected `failStreak` | The binary does not report exactly one mismatch |
| 6 | Six model mutations in a working copy: another reason for a clock regression, `PAUSED` in place of `HALTED` in `recordFailStreak`, a human edit that does not raise its scope epoch, a repeated request that changes the state, a pin of a human edit without an end, and an effect key that is not looked up | The proofs still build |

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
