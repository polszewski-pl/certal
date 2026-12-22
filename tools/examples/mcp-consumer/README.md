# Read a delivery receipt as an MCP client

A successful call or an `ALLOW` decision means that Certal accepted a batch. It does not mean that the effect took place. This example finalizes a batch once, recovers a lost reply by status and reports a delivery only when the receipt confirms it.

[receipt.mjs](receipt.mjs) reads one reply. [client.mjs](client.mjs) connects over stdio or HTTP and asks again while the outcome is open. They need Node 24 or newer and no packages. Copy both files into your client.

```js
import { checkStatus, connectStdio, finalizeOnce } from './client.mjs';

const server = ['node_modules/certal/bin/certal.mjs', 'mcp', '--agent-id', 'builder'];
const connect = () => connectStdio(process.execPath, server);

// Save these before the finalize: `attemptId` from the lease, `inputHash` from the proposal and the number of
// operations with an effect. Once a result names a `batchId`, save it in `batch` too.
const batch = { attemptId, inputHash, effects: 1 };
const result = await finalizeOnce(connect, batch, { checks: 10, intervalMs: 500 });
console.log(result.outcome, result.delivered, result.next);

// After a restart of your client. This never finalizes.
const later = await checkStatus(connect, batch);
```

One server owns the state directory of a project. `connectStdio` starts its own server, so close the connection that made the proposal first. If another program keeps `certal mcp` running for the project, a second server refuses to start and the outcome stays `UNKNOWN`. Share one server over HTTP in that case.

Over HTTP, use `connectHttp('http://127.0.0.1:7391/mcp', token)` in `connect`.

A delivery can take longer than `timeoutMs`, which is 30 seconds by default. The client then closes the connection and asks for the status. Over stdio it lets the old server finish and never kills it.

## Outcomes

| outcome | delivered | Meaning |
| --- | --- | --- |
| `APPLIED` | true | Every effect of this batch was applied |
| `NOT_REQUESTED` | false | The batch is committed and had no effect to deliver |
| `PENDING` | false | Not finalized yet, waiting for approval or still in delivery |
| `UNKNOWN` | false | No reply, no conclusive evidence or a receipt that does not match |
| `REFUSED` | false | The attempt was aborted or at least one effect failed. Read `effects`, because others may have been applied. |
| `REVERSED` | false | An undo or a compensation reversed a change |

Follow `next`.

- `done`: finish.
- `check_status`: the checks ran out. Call `checkStatus` later. If `reason` is still `NO_REPLY`, read `detail`: the token may be wrong, or another server may own the project. Never propose the same work again to settle an open outcome.
- `wait_for_approval`: the operator must approve first. After the approval, call `finalizeOnce` again with the same batch.
- `ask_operator`: stop. For a failed lookup or a receipt that does not fit, `reason` names the cause, such as `ATTEMPT_NOT_FOUND`, `OTHER_BATCH` or `INVALID_RECEIPT`. For a committed batch, read `effects`.

If the finalize request never reached the server, the attempt stays open and the outcome stays `PENDING` without a `batchId`. Ask the operator before you finalize it again.

## What the example checks

The receipt must carry the saved `attemptId` and `inputHash`, the same `batchId` in every reply and one applied entry for each expected effect. The text and the structured result must agree. When the reply has evidence, its batch, attempt, input hash and outcome must agree too. The example does not recompute `evidenceDigest`. It trusts the server that it connects to.

From the Certal checkout, run the scenarios over both transports, with lost replies, altered receipts and a killed server.

```sh
node --test core/tests/mcp.consumer.test.ts
```
