# Certal

**Recover a lost tool result before an agent repeats the action.**

[![CI](https://github.com/polszewski-pl/certal/actions/workflows/ci.yml/badge.svg)](https://github.com/polszewski-pl/certal/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/certal)](https://www.npmjs.com/package/certal)
[Try it](#try-a-lost-reply) · [Connect an MCP client](#connect-an-mcp-client) · [MCP client example](tools/examples/mcp-consumer/README.md) · [Test witness example](tools/examples/test-witness/README.md) · [Git example](tools/examples/git-receiver/README.md) · [Releases](https://github.com/polszewski-pl/certal/releases)

A coding agent asks a service to advance `main`. Git accepts the update, but the reply never arrives. Did the change land? Checking the branch tip alone cannot tell you who moved it.

Certal records an agent's proposed changes and manages delivery through a TypeScript SDK or a Model Context Protocol (MCP) server. When the result is uncertain, it asks the receiver for evidence. The [reference Git receiver](tools/examples/git-receiver/README.md) updates the branch and writes a receipt in one transaction.

| If this happens | What Certal does |
| --- | --- |
| The receiver times out | Records `UNKNOWN` and schedules a lookup instead of a second delivery. |
| The agent loses the final reply | Lets the original agent recover the receipt with the saved attempt ID. |
| A human edits the same record | Invalidates stale work in that scope. An undo preserves later human edits. |
| A proposed change differs from the approved one | Checks approval against the diff, scope and input snapshot before proceeding. |

Use Certal when you control the path to the tool. A process with direct access to the target can bypass it. If the receiver cannot prove what happened, the outcome can remain unknown and need operator review.

**Run the agent under a separate operating system account.** The operator key is a file in the operator's profile. An agent on the same account can read it and sign its own approval, so a signature alone does not prove that a human decided. See the [security scope](SECURITY.md#scope).

**Requirements.** Node.js 24 or newer. On Node 26 use 26.15.1 or later, because earlier releases have a [critical JSON.parse vulnerability](https://nodejs.org/en/blog/vulnerability/december-2026-json-parse-vulnerability). On Windows, commands declared in the manifest also need CPython 3.14 signed by the Python Software Foundation. Other Python versions are refused. The demo below needs no Python.

## Try a lost reply

Use Node.js 24 or newer and Bash or Git Bash. Stop if a setup step fails. This example runs in memory with a simulated booking service. It makes no external booking, uses no API key and writes no project configuration.

```bash
work=$(mktemp -d) && mkdir "$work/certal-demo" && cd "$work/certal-demo"
npm init -y
npm install certal@0.7.0
```

The receiver reserves seat 7 and drops the reply. You should see **one delivery and one lookup**.

<details>
<summary>Show the demo code and save it as <code>demo.mjs</code></summary>

The demo uses a controlled clock and relaxes the approval policy for this simulation only.

```js
import { CertalRuntime, InMemoryStore } from 'certal/runtime';
import { EmbeddedToolSdk, InMemoryReferenceAdapter } from 'certal/adapters';

const tool = new InMemoryReferenceAdapter();
tool.setRecipientBehavior('booking', { dropResponseTimes: 1, appliedOnTimeout: true });

let now = 50000;
const runtime = new CertalRuntime({
  store: new InMemoryStore(),
  hooks: tool.hooks,
  clock: () => (now += 100),
  policyOverrides: { enforceAutonomyLadder: false, requiredWitnessStages: ['L0'] },
});

const sdk = new EmbeddedToolSdk(runtime, tool);
const result = await sdk.agent.executeToolCall({
  opId: 'call-1', attemptId: 'try-1', taskId: 'trip', executorId: 'agent-a',
  toolId: 'reserve', domainObjectId: 'seat-7', scopeId: 'train', classId: 'seat',
  rawInputs: {}, confidence: 'exact',
  ops: [{
    opIndex: 0, objectId: 'seat-7', classId: 'seat', field: 'status',
    expectedBeforeRev: 0, beforeValue: null, afterValue: 'reserved',
    reversibility: 'COMPENSABLE',
    externalEffect: {
      recipientId: 'booking', effectKey: 'reserve-seat-7', supportsCas: true,
      actionPayload: { reserve: 7 }, inversePayload: { release: 7 },
    },
  }],
});

console.log(result.reason, runtime.getState().effects[0]?.status);
console.log('Deliveries', tool.deliverCalls, 'Lookups', tool.reconcileCalls);
runtime.close();
```

</details>

Run `node demo.mjs`. Expect two lines.

```text
BATCH_FINALIZED APPLIED
Deliveries 1 Lookups 1
```

One delivery made the reservation. One lookup confirmed it. `BATCH_FINALIZED` tells you Certal accepted the batch. Only `APPLIED` confirms the effect. The [SQLite restart test](core/tests/mcp.recovery.test.ts) exercises recovery after a lost reply with persistent storage.

## Connect an MCP client

In a fresh test project with Certal installed, run `npx certal init --preset sdk` as the operator. This creates a manifest, an operator key and `.mcp.json`. The sample `L0` check accepts every input. Replace it with a real check before using the verdict.

**Windows.** Manifest commands require CPython 3.14 signed by the Python Software Foundation. Run `npx certal doctor` before starting an agent. See [Windows setup](docs/witness-processes.md#windows-setup) for interpreter selection and trust checks. Linux and macOS require no Python installation.

For [Codex CLI](https://developers.openai.com/codex/mcp/), configure a stdio server with the project as its working directory. Start it with `npx --no-install certal mcp --agent-id builder`. Use a stable, distinct ID for each agent. Run one host per state directory. For several agents, use the [authenticated HTTP transport](docs/reference.md#command-line-and-mcp-gate).

Try this read-only request in the connected client first.

> Call `certal_status` with `{}`. Report `taskStatus` and the tier of the `edit` tool. Stop there.

In a fresh SDK project, expect `ACTIVE` and `SHADOW`. To submit a change later, follow the protocol.

1. Call `certal_lease_acquire` with `{"scopeId":"workspace"}`. Save `attemptId`. A lease reserves the scope. It does not approve the change.
2. Call `certal_propose_batch` and save `inputHash`. Follow `nextLegalAction`. In `SHADOW`, every batch needs signed approval and external effects are blocked.
3. When permitted, call `certal_finalize_batch` with `attemptId` and `inputHash`. If the reply is lost, query `certal_status` with the same identity, `attemptId` and `inputHash`. Never issue a new effect key to resolve an uncertain delivery.

[Receipt recovery and error codes](docs/recovery.md) · [Human approval and undo](docs/reference.md#command-line-and-mcp-gate) · [SDK example with a human edit](docs/reference.md#quick-start)

### Write a check for your own tool

A witness is a command that checks a proposed change. Return `0` for `PASS` or `1` for `FAIL`. Certal treats other exit codes and timeouts as `UNKNOWN`. See [how to test a witness](docs/reference.md#command-line-and-mcp-gate).

<details>
<summary>Inspect the JSON input and a sample file change</summary>

**What a command reads.** Certal sends one JSON document to the witness on stdin. The near-miss probe receives the same document.

| Field | Meaning |
|---|---|
| `verifyId`, `attemptId` | The verification and the attempt it belongs to |
| `stage` | `L0`, `L1`, `L2` or `L3` |
| `scopeId`, `classId`, `toolId` | Where the batch applies and which tool proposed it |
| `binding` | `diffHash`, `scopeHash` and `inputSnapshotHash` tie the verdict to the proposed change, scope and inputs |
| `budgetCpuMs` | The time that is left for this command, in milliseconds |
| `requireNearMiss` | True when the kernel itself asks for a near-miss proof at this stage |
| `ops` | The proposed operations, in the order of the batch |

Each entry in `ops` describes one change.

| Field | Meaning |
|---|---|
| `opIndex` | Position in the batch, from 0 |
| `objectId`, `classId`, `field` | The slot that the operation writes. In file mode `objectId` is the relative path and `field` is `sha256`. |
| `value` | The proposed value, as the agent sent it in `certal_propose_batch`. In file mode it is the declared SHA-256 hash of the new content. |
| `afterValue` | The same value under the name that the kernel uses |
| `beforeValue`, `expectedBeforeRev` | The value and the revision of the slot when the batch was proposed. `null` and `0` for a new slot. |
| `reversibility` | `REVERSIBLE`, `COMPENSABLE` or `IRREVERSIBLE`, from the tool |
| `effect` | Present only for an operation with an effect. Includes `key`, `payload` and, when given, `inversePayload`, as the agent sent them |
| `externalEffect` | The same effect under the names the kernel uses. Includes `effectKey`, `recipientId`, `supportsCas`, `actionPayload`, `inversePayload` |

Here is an example for one new file. Hashes are abbreviated.

```json
{
  "verifyId": "…", "attemptId": "agent-1-12-3-a1b2c3", "stage": "L0",
  "scopeId": "frontend", "classId": "file", "toolId": "edit",
  "binding": { "diffHash": "…", "scopeHash": "…", "inputSnapshotHash": "…" },
  "budgetCpuMs": 5000, "requireNearMiss": false,
  "ops": [
    { "opIndex": 0, "objectId": "src/app.ts", "classId": "file", "field": "sha256",
      "value": "9f86d081…", "afterValue": "9f86d081…",
      "beforeValue": null, "expectedBeforeRev": 0, "reversibility": "REVERSIBLE" }
  ]
}
```

Use `certal witness-input --tool <id> --scope <id> --ops <file.json>` to preview a document. The preview uses `"dry-run"` for both IDs and the three binding hashes. It does not read live state or run the check.

**What an agent reads.** The agent receives a decision and a next step. For a committed batch, inspect the [receipt](docs/recovery.md) before reporting success.

</details>

## What a maintainer can verify

| Question | Evidence |
| --- | --- |
| Can two writers both advance the same base? | [Git concurrency tests](core/tests/git-receiver.test.ts) and [restart and scope tests](core/tests/git-receiver-e2e.test.ts) |
| What if a human changes a field before undo? | [SDK scenarios](core/tests/e2e.sdk.test.ts) and [operator policy](docs/reference.md#guarantees) |
| Which rules have machine-checked proofs? | [Lean model and limits](formal/README.md) and [TypeScript kernel](core/kernel/index.ts) |
| What passed before release? | [Checks of each release tag](https://github.com/polszewski-pl/certal/actions/workflows/release.yml) and [three fresh Windows runners for each release branch](https://github.com/polszewski-pl/certal/actions/workflows/stability.yml) |

The Lean model covers kernel decisions. Tests cover transports, process ownership and the reference receiver. Each external service must implement its own durable receipt or lookup contract. Keep agent access separate from operator approval and verification. [Trust boundary](docs/reference.md#trust-boundary) · [Security policy](SECURITY.md)

## Help improve Certal

The [cold launch regression](core/tests/launcher.cold.test.ts) checks that the Windows host verifies the interpreter before the worker starts. The [lifecycle tests](core/tests/witness.lifecycle.test.ts) check process cleanup.

[Report a reproducible case](https://github.com/polszewski-pl/certal/issues/new) with a minimal sequence of events, expected outcome and observed `recoveryStatus`. Replace real payloads and identifiers with examples. For sensitive reports, follow the [private reporting instructions](SECURITY.md#reporting).

[Contributing](CONTRIBUTING.md) · [Architecture](docs/DESIGN.md) · [CLI and SDK reference](docs/reference.md) · [Changelog](CHANGELOG.md) · [MIT license](LICENSE)

If your only question is whether an agent ran the build and tests on the current code, start with [Stopbar](https://github.com/polszewski-pl/stopbar). Certal can [check its evidence](docs/stopbar.md) when a workflow also needs controlled delivery.
