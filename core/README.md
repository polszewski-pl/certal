# core

TypeScript sources of Certal. Node.js 24 runs them directly, without a build step. `npm run build` compiles every layer except the tests to `dist/` for the npm package.

## Layers

Imports go one way. A layer may import itself and the layers above it in this table. `npm run check:structure` enforces that.

| Layer | Directory | Responsibility | May import |
|---|---|---|---|
| Kernel | `kernel/` | Pure decision function `step(state, envelope, hooks)` | `./*`, `node:crypto` |
| Runtime | `runtime/` | Write loop, storage, ingress filter, outbox | kernel, `node:*` |
| Adapters | `adapters/` | Domain contracts, reference adapter, SDK, manifest, declared commands, operator key, approval channels, file watcher | kernel, runtime, `node:*` |
| MCP | `mcp/` | Host of one state directory and the MCP server | kernel, runtime, adapters, `node:*` |
| CLI | `cli/` | The `certal` command | everything above, `node:*` |
| Tests | `tests/` | Law tests, interleavings, replay, mutants, benchmark, conformance export | everything above |

The reasons for this split and the dependency matrices are in [docs/DESIGN.md](../docs/DESIGN.md). Every module below has a column in one of those matrices, and `npm run check:structure` fails when a module imports another one where its matrix has `0`.

## Kernel

| Module | Contents |
|---|---|
| [jcs.ts](kernel/jcs.ts) | RFC 8785 canonical JSON, `hashCanonical` with the `certal:v1:` domain prefix, `HASH_ALG = 'sha256-jcs-v1'` |
| [crypto.ts](kernel/crypto.ts) | Approval signatures: HMAC-SHA256 and Ed25519 |
| [types.ts](kernel/types.ts) | State, events, intents, results |
| [common.ts](kernel/common.ts) | Default policy, scope hash, scope epoch, log entry commit, streak counters |
| [validation.ts](kernel/validation.ts) | Envelope shape, origin, policy bounds |
| [leases.ts](kernel/leases.ts) | Leases on `(scopeId, classId)` with epoch fencing and owner checks |
| [witness.ts](kernel/witness.ts) | Verdict handling, witness stages, autonomy ladder `SHADOW / APPROVAL / AUTO` |
| [effects.ts](kernel/effects.ts) | External effect state machine, reconciliation, prefix compensation |
| [undo.ts](kernel/undo.ts) | Undo by origin |
| [step.ts](kernel/step.ts) | Transition function and the remaining event rules |

The kernel takes time from `envelope.nowMs` and reaches storage only through `DeterministicHooks`. It never mutates its input. The tests freeze every state they pass in.

## Runtime

| Module | Contents |
|---|---|
| [store.ts](runtime/store.ts) | `InMemoryStore` and `SQLiteStore` (WAL): log, `op_index`, spent approvals, cluster index, outbox table, checkpoints, blobs. Replay with hash verification, from the store alone. |
| [dp1.ts](runtime/dp1.ts) | Ingress filter: secret redaction, event size limit, offload of large fields to the blob store |
| [outbox.ts](runtime/outbox.ts) | `OutboxWorker`: write-ahead delivery in the order of a batch, checks before send, recovery after a crash |
| [engine.ts](runtime/engine.ts) | `CertalRuntime`: single writer, human priority lane, monotonic clock, origin-restricted ports. Policy overrides given at the first start become log entry 1. |

## Adapters

| Module | Contents |
|---|---|
| [contracts.ts](adapters/contracts.ts) | Interfaces a domain implements: input snapshot, witness stages, delivery, reconciliation |
| [in-memory.ts](adapters/in-memory.ts) | Reference adapter used by the tests |
| [tool-sdk.ts](adapters/tool-sdk.ts) | `AgentGateway`, `WitnessService`, `OperatorConsole`, and `EmbeddedToolSdk`, which wires the three in one process |
| [manifest.ts](adapters/manifest.ts) | `certal.json`: validation, and the merge of parent directories that only lets a subdirectory tighten |
| [commands.ts](adapters/commands.ts) | Witness stages and tool steps as child processes with a hard time limit |
| [operator-auth.ts](adapters/operator-auth.ts) | Operator Ed25519 key, signed approval tokens, signed operator commands |
| [approval-channel.ts](adapters/approval-channel.ts) | `LocalCliApprovalChannel` and `WebhookApprovalChannel` |
| [file-watcher.ts](adapters/file-watcher.ts) | Path rules (`ScopePaths`, which scope owns a path, links) and `HumanFileWatcher`: a manual file save becomes a human edit |

## MCP and CLI

| Module | Contents |
|---|---|
| [mcp/host.ts](mcp/host.ts) | `CertalHost`: manifest, SQLite log, runtime, outbox, checkpoints, the signed operator endpoint, status |
| [mcp/server.ts](mcp/server.ts) | `McpGateway` with the five agent tools, JSON-RPC, stdio and HTTP transports. `checkAgentOps` and `toStateOps`: the check and the mapping of proposed operations, shared with the dry run of the command line. |
| [mcp/evidence.ts](mcp/evidence.ts) | Replay of a private copy of the log, the report of one attempt, export and check of an evidence bundle |
| [cli/main.ts](cli/main.ts) | `init`, `mcp`, `status`, `approve`, `undo`, `halt`, `reset`, `resume`, `unpin`, `stop`, `accept-manifest`, `verify --offline`, `evidence`, `witness-input` (a dry run of the stdin document of a witness command), and the `--agent` output |
| [cli/node-notice.ts](cli/node-notice.ts) | The warning about Node 26 before 26.15.1, shown by `mcp`, `status` and `doctor` |

## Tests

| File | What it covers |
|---|---|
| [kernel.laws.test.ts](tests/kernel.laws.test.ts) | Kernel laws C1–C7, CN1, CN3, one scenario group per law |
| [interleavings.bfs.test.ts](tests/interleavings.bfs.test.ts) | All orderings of verdict, human edit and finalize, plus a breadth-first state explorer |
| [sqlite.replay.test.ts](tests/sqlite.replay.test.ts) | Restart, replay from a checkpoint, crash window between outbox and kernel, the live state against the replayed one after repeated requests, the effect key index |
| [e2e.sdk.test.ts](tests/e2e.sdk.test.ts) | Full flows through the SDK, including the trust boundary, and the mapping of an agent's operations to the witness document |
| [manifest.federation.test.ts](tests/manifest.federation.test.ts) | Manifest shape, presets against the schema, the compensate command of a tool with `supportsCas`, and the rule that a subdirectory cannot relax its parents |
| [integrity.hardening.test.ts](tests/integrity.hardening.test.ts) | A changed field of a stored envelope, a database of an earlier schema, a retry with a used effect key across an unknown outcome and a restart, undo of a delivered effect, the end and the release of the pin of a manual edit, the stdin document of a witness command and its dry run with `certal witness-input`, the field tables of the README against that document, the release notes cut from the changelog |
| [startup.hardening.test.ts](tests/startup.hardening.test.ts) | A changed manifest is refused until the operator accepts it, command text is not stored, the webhook address, `.gitignore` at init |
| [ownership.hardening.test.ts](tests/ownership.hardening.test.ts) | A pinned scope wins every overlap, also in 1,500 random manifests; glued `**`, Unicode forms, invisible characters, index columns of the log, manifest messages |
| [adversarial.hardening.test.ts](tests/adversarial.hardening.test.ts) | Overlapping scopes, pattern syntax, hostile object ids, symbolic and hard links, a changed log entry, a forged checkpoint, HTTP content type |
| [gate.hardening.test.ts](tests/gate.hardening.test.ts) | Which scope owns a path, letter case, pins that no lease can reach, the presets, background processes of a command, the HTTP size limit |
| [audit.hardening.test.ts](tests/audit.hardening.test.ts) | Scope and path checks of the MCP gate, per-agent tokens, process-tree timeouts, the stdio size limit, protocol negotiation, CLI error paths |
| [host.hardening.test.ts](tests/host.hardening.test.ts) | Host start in a halted task, operation ids, the directory owner, pinned operator keys, witness budgets, the asynchronous preflight, file deletion |
| [e2e.cli-mcp.test.ts](tests/e2e.cli-mcp.test.ts) | The `certal` processes end to end: MCP over HTTP and stdio, a human cut-in, a signed approval, undo, the offline audit, the webhook channel |
| [delivery.order.test.ts](tests/delivery.order.test.ts) | The order of the effects in a batch in both stores: refusal, unknown outcome, exhausted lookups, crash during a delivery |
| [mcp.receipt.test.ts](tests/mcp.receipt.test.ts) | The receipt of a batch with reversed effects |
| [mcp.consumer.test.ts](tests/mcp.consumer.test.ts) | The reference MCP client over stdio and HTTP, with lost replies and a server that ends during a delivery |
| [witness.reference.test.ts](tests/witness.reference.test.ts) | The reference test witness: what gives `PASS`, `FAIL` and `UNKNOWN` |
| [witness.evidence.test.ts](tests/witness.evidence.test.ts) | The evidence that the reference test witness keeps, and every change that its check finds |
| [evidence.bundle.test.ts](tests/evidence.bundle.test.ts) | The report of an attempt, the export and the check of an evidence bundle, and the commands for them |
| [probe.mutations.ts](tests/probe.mutations.ts) | Mutants. Each one breaks a rule in a copy of the sources, and the test suite must fail. |
| [bench.human-lane.ts](tests/bench.human-lane.ts) | Latency of human edits under agent load |
| [bench.cli.ts](tests/bench.cli.ts) | Cold start of `certal status --agent` and round trips of MCP calls |
| [export.conformance.ts](tests/export.conformance.ts) | Vectors for the Lean conformance check |

## Commands

Run them from the repository root.

```bash
npm run check:structure   # layout, import direction, kernel purity
npm run typecheck
npm test
npm run test:mutations
npm run test:bench
npm run test:bench:cli
npm run build
```

A change in `kernel/` needs the same change in [`formal/CertalKernel/`](../formal/README.md), followed by `npm run check:all`.
