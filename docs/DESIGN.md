# Design

Certal is structured with axiomatic design (Nam P. Suh, MIT). Each functional requirement (FR) is satisfied by one design parameter (DP), and each design parameter is one directory or one module. The design matrices below are lower triangular, so the design is decoupled: a part depends only on the parts before it.

`npm run check:structure` reads this file and the source tree. It fails when a matrix gains a coupling above the diagonal, when a layer imports a later layer, or when a file appears outside the layout described here.

## How to read a matrix

A row is a functional requirement. A column is a design parameter. `X` in a cell means that a change of this design parameter can change how the requirement is met. `0` means that it cannot.

Two rules follow from Suh's axioms.

1. Independence. Keep the matrix triangular. Then the requirements can be met one after another, in row order, without going back.
2. Information. Among designs that keep independence, prefer the one that needs the least information to succeed. In practice: fewer states, fewer options, narrower interfaces.

## Level 0

| | |
|---|---|
| Customer need | A human and several agents change the same state. The human's edits must survive, and nobody should trust a result that was not checked on current data. |
| FR0 | Decide every change so that human decisions are kept and each agent result is verified before it becomes binding. |
| DP0 | A deterministic decision kernel with a durable log, behind narrow ports. |

Constraints apply to every part of the design.

| Constraint | Meaning |
|---|---|
| CN-pure | The kernel has no I/O, no system clock and no randomness. Time and lookups come in as arguments. |
| CN-deps | No runtime dependencies. Only `node:*` built-ins on Node.js 24. |
| CN-hash | One canonical form (RFC 8785) and one hash (`sha256-jcs-v1`) with domain separation. Floats are rejected. |
| CN-human | A human action never waits for an agent, a lease or a witness. |
| CN-closed | Missing or unknown input blocks a change that could raise risk. |
| CN-derived | The state is a function of the log. A step that writes no log entry changes nothing, and a log entry binds the whole envelope that produced it. |

## Level 1: repository

| | Functional requirement | Design parameter |
|---|---|---|
| 1 | Decide every event deterministically | `core/kernel/` |
| 2 | Order, persist and replay decisions, and deliver external effects | `core/runtime/` |
| 3 | Connect the domain, the agent, the witness and the operator | `core/adapters/` |
| 4 | Give agents one narrow gate to a running runtime | `core/mcp/` |
| 5 | Give the operator one command line and a declarative setup | `core/cli/`, `bin/`, `presets/`, `skills/`, `.claude-plugin/`, `certal.schema.json` |
| 6 | Show on running code that the kernel laws hold | `core/tests/` |
| 7 | Prove the kernel laws and check that the model matches the code | `formal/` |
| 8 | Stop a change that breaks any of the above | `tools/`, `.github/`, `biome.json` |
| 9 | Explain the design and its evidence, and how to report and contribute | `docs/`, `README.md` files, `CHANGELOG.md`, `CONTRIBUTING.md`, `SECURITY.md` |

| FR \ DP | kernel | runtime | adapters | mcp | cli | tests | formal | tools | docs |
|---|---|---|---|---|---|---|---|---|---|
| 1 Decide | X | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 2 Persist and deliver | X | X | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 3 Connect | X | X | X | 0 | 0 | 0 | 0 | 0 | 0 |
| 4 Agent gate | X | X | X | X | 0 | 0 | 0 | 0 | 0 |
| 5 Operate | X | X | X | X | X | 0 | 0 | 0 | 0 |
| 6 Demonstrate | X | X | X | X | X | X | 0 | 0 | 0 |
| 7 Prove | X | 0 | 0 | 0 | 0 | X | X | 0 | 0 |
| 8 Gate | X | X | X | X | X | X | X | X | 0 |
| 9 Explain | X | X | X | X | X | X | X | X | X |

Row 7 has zeros under `runtime`, `adapters`, `mcp` and `cli`. The Lean model mirrors only the kernel, and the conformance vectors call only the kernel. A change in storage, in the SDK or in the command line cannot invalidate a proof.

The agent gate and the command line add no decision of their own. They translate a manifest and a call into kernel events, and every refusal that an agent sees is a kernel decision or a check that the kernel would repeat.

Each zero is a claim that a test can refute.

| Zero | Change that would refute it |
|---|---|
| 1 / runtime | The kernel needs to know which store is in use, or reads the clock itself. |
| 1 / adapters | A kernel decision depends on which agent or witness implementation produced the input. |
| 2 / adapters | The log format or replay changes when a domain adapter is replaced. |
| 4 / cli | The MCP server needs a CLI command to answer an agent. |
| 7 / runtime | A theorem or a conformance vector needs SQLite or the outbox to be stated. |
| 8 / docs | A gate passes or fails because of prose, apart from the matrices in this file. |

## Level 2: kernel

The kernel is one function, `step(state, envelope, hooks)`. Its modules are ordered the same way.

| | Functional requirement | Design parameter |
|---|---|---|
| 1 | Give every value one canonical form and one hash | `jcs.ts`, `crypto.ts` |
| 2 | Describe state, events and results | `types.ts`, `common.ts` |
| 3 | Reject a malformed or unauthenticated envelope before it gets a sequence number | `validation.ts` |
| 4 | Give one agent exclusive work on a scope and class | `leases.ts` |
| 5 | Accept a verdict only for the content it was issued for | `witness.ts` |
| 6 | Track an external effect from intent to a confirmed outcome | `effects.ts` |
| 7 | Undo an agent's batch and keep later human work | `undo.ts` |
| 8 | Route an event to its rule and commit one log entry | `step.ts` |

| FR \ DP | hash | types | validation | leases | witness | effects | undo | step |
|---|---|---|---|---|---|---|---|---|
| 1 Canonical form | X | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 2 State and events | X | X | 0 | 0 | 0 | 0 | 0 | 0 |
| 3 Envelope shape | X | X | X | 0 | 0 | 0 | 0 | 0 |
| 4 Exclusive work | X | X | 0 | X | 0 | 0 | 0 | 0 |
| 5 Verdict | X | X | 0 | 0 | X | 0 | 0 | 0 |
| 6 External effect | X | X | 0 | 0 | 0 | X | 0 | 0 |
| 7 Undo | X | X | 0 | 0 | 0 | X | X | 0 |
| 8 Transition | X | X | X | X | X | X | X | X |

An effect key is part of FR6: `effects.ts` decides that one key of one recipient is delivered once, `step.ts` asks it at the submit and at the finalize, and the runtime only keeps the index that answers for effects the state has dropped (`lookupEffectKey`, next to `lookupOpId`). The outbox takes no decision of its own about a key.

The Lean model in `formal/CertalKernel/` has one module per row: `Common`, `Types`, `Validation`, `Leases`, `Witness`, `Effects`, `Undo`, `Step`. Hashing is not modelled. It enters through `Oracle`.

## Kernel laws

The laws are the acceptance criteria of FR0. Tests, mutants and theorems refer to them by these names.

| Law | Statement |
|---|---|
| C1 | A batch closes only with a `PASS` verdict on the current scope hash and input snapshot. |
| C2 | An approval binds one diff, one scope hash and one input snapshot. It is single-use and it expires. |
| C3 | A hard pin and an active timed pin block a colliding agent change. The timed pin of a human edit always has an end. |
| C4 | Budgets pause the task, a fail streak halts it, and only a human reset leaves `HALTED`. |
| C5 | Only the witness decides a verdict, and a verdict that does not match the pending verification is rejected. |
| C6 | The actor of an attempt and the owner of a lease do not change. |
| C7 | An attempt changes only the scope and class it holds a lease for. |
| CN1 | A human action skips agent leases and invalidates agent work prepared before it in the same scope. |
| CN3 | Input of unknown quality blocks a change that could raise risk. |

Where each law is checked:

| Evidence | Location |
|---|---|
| Executable tests | `core/tests/*.test.ts` |
| Mutants, each mapped to the laws it attacks | `core/tests/probe.mutations.ts` |
| Theorems and their limits | [`formal/README.md`](../formal/README.md) |
| Model and code agreement | `core/tests/export.conformance.ts`, `formal/CertalKernel/ConformanceMain.lean` |

## Level 2: runtime and adapters

| | Functional requirement | Design parameter |
|---|---|---|
| 1 | Store the log, the indexes and the blobs, and replay from them alone | `runtime/store.ts` |
| 2 | Keep secrets and oversized payloads out of the log | `runtime/dp1.ts` |
| 3 | Deliver each effect once and recover after a crash | `runtime/outbox.ts` |
| 4 | Serialize writes and serve humans first | `runtime/engine.ts` |
| 5 | Name the contracts a domain must implement | `adapters/contracts.ts` |
| 6 | Provide a reference domain for tests | `adapters/in-memory.ts` |
| 7 | Give the agent, the witness and the operator separate entry points | `adapters/tool-sdk.ts` |

| FR \ DP | store | dp1 | outbox | engine | contracts | in-memory | tool-sdk |
|---|---|---|---|---|---|---|---|
| 1 Storage | X | 0 | 0 | 0 | 0 | 0 | 0 |
| 2 Ingress | X | X | 0 | 0 | 0 | 0 | 0 |
| 3 Delivery | X | X | X | 0 | 0 | 0 | 0 |
| 4 Write loop | X | X | 0 | X | 0 | 0 | 0 |
| 5 Contracts | 0 | 0 | X | 0 | X | 0 | 0 |
| 6 Reference domain | 0 | 0 | X | 0 | X | X | 0 |
| 7 Entry points | X | 0 | X | X | X | X | X |

The import statements in `core/runtime/` and `core/adapters/` follow this order. For example, `store.ts` imports nothing from the other runtime modules, and `dp1.ts` imports only types from `store.ts`.

## Changing the design

1. Find the functional requirement the change belongs to. If there is none, add a row and a column first.
2. Change the design parameter of that row. Then review every later row that has an `X` in its column.
3. A change in `core/kernel/` needs the same change in `formal/CertalKernel/`, or a written reason why the model does not need it. Run `npm run check:all`.
4. A change of what the state, a log entry or a checkpoint holds raises `SCHEMA_VERSION` in `core/kernel/common.ts`, once for a release. A store refuses a database of another schema, so the release notes say what an operator does with an existing state directory.
5. If the change needs a coupling above the diagonal, stop. Reorder the parts or split one of them until the matrix is triangular again.
