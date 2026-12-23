# Recover a finalization reply

Keep a stable agent identity across restarts. For stdio, set `certal mcp --agent-id builder` explicitly. The default name includes a process ID. For HTTP, use the credential issued for that agent by the running server. The operator controls which principals receive that identity on restart.

1. Save the `attemptId` from `certal_lease_acquire`.
2. Save the `inputHash` from `certal_propose_batch`. It covers the kernel's normalized batch operations, including effect payloads. Treat it as opaque. It differs from the witness snapshot hash and the Stopbar tree digest.
3. Pass both fields to `certal_finalize_batch`. The hash is optional for older clients. A mismatch returns `INPUT_HASH_CONFLICT` before finalization.
4. If the reply is lost, use `certal_status` with the saved pair. If you have the batch ID, you can substitute `batchId` for `attemptId`. Supplying both identifiers is invalid.

```json
{
  "jsonrpc": "2.0",
  "id": 4,
  "method": "tools/call",
  "params": {
    "name": "certal_status",
    "arguments": { "attemptId": "builder-12-1-abcdef" }
  }
}
```

All five tools declare an `outputSchema`. The result's `structuredContent` and the JSON in `content[0].text` describe the same object. Read `isError` first. Missing and inaccessible receipts both return `ATTEMPT_NOT_FOUND`. Stop and check the identity and project with the operator. Absence does not prove that delivery failed.

The [reference MCP client](../tools/examples/mcp-consumer/README.md) follows these steps over stdio and HTTP.

## Interpret the result

| recoveryStatus | Meaning | Action |
| --- | --- | --- |
| PENDING | Attempt still open or delivery in progress | Check status. A read cannot finalize an attempt or grant approval. |
| UNKNOWN | Delivery or compensation lacks conclusive evidence | Allow reconciliation to run. Follow `nextLegalAction` if operator review is required. |
| APPLIED | All effects succeeded or the local batch committed without effects | Finish only if `nextLegalAction` is `done`. |
| REFUSED | Attempt aborted or at least one effect failed definitively | Inspect each effect. The ones before it may have been applied, and a compensation may still be running. Since 0.6.5 the ones after it are not sent. |
| REVERSED | An undo or compensation reversed a change | Ask the operator before starting new work. |

A committed batch retains `decision: ALLOW` even when the recipient refused delivery. The earlier `deliveryStatus` and evidence v1 fields remain available. An unresolved lookup can report `deliveryStatus: PENDING` and `recoveryStatus: UNKNOWN` together. The evidence digest describes the current receipt and can change after reconciliation.

A receipt grants a read (`canCheckStatus`). It never grants redelivery (`canRedeliver` is false). Repeating finalization for an already committed attempt returns the current receipt without queuing an effect. Use status for recovery because finalizing an active attempt can still change state. Without arguments, status shows task health, the caller's leases and their pending approvals.

## Inspect a local project

```sh
certal status --agent --agent-id builder --attempt "$ATTEMPT" --input-hash "$HASH"
```

The CLI replays the local database without starting an outbox worker. A successful read exits 0 even for a committed batch with a refused delivery. A rejected lookup exits 1. Local filesystem access is trusted. The agent ID selects the executor for inspection. Use authenticated HTTP for isolation between remote clients.

Committed ownership comes from the authenticated finalization log. A pruned, uncommitted attempt may be unavailable. Keep the project database and log together across restarts.
