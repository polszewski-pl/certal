---
name: certal
description: Use when the project has a certal.json manifest or the certal MCP tools are available. Explains how to change files and call external tools through the Certal gate (lease, propose, finalize) and what to do on PAUSE, REJECT and HALT.
---

# Working through the Certal gate

This project runs behind Certal. Every change goes through four MCP tools. The gate decides, you follow the answer.

## The loop

1. `certal_lease_acquire { scopeId }`. Take a lease on the scope you want to change. Keep the `attemptId` from the answer.
2. `certal_propose_batch { attemptId, toolId, ops }`. Describe the change before you make it. One op is one field of one object: `{ objectId, field, value }`. For a file, use the relative path as `objectId`, `sha256` as `field` and the SHA-256 hash of the new content as `value`.
3. `certal_finalize_batch { attemptId }`. Close the batch.
4. Make the change (write the file) only after the finalize answers `ALLOW`.

An op that calls an external system carries `effect: { key, payload }`. Certal sends it through its outbox. Do not call that system yourself.

## Reading an answer

Every answer has the same six fields:

```json
{ "decision": "ALLOW", "reason": "BATCH_FINALIZED", "scopeId": "frontend", "scopeEpoch": 4, "nextLegalAction": "done", "retryable": false }
```

Do what `nextLegalAction` says.

| decision | What it means | What you do |
|---|---|---|
| `ALLOW` | The step passed. | Go to `nextLegalAction`. |
| `PAUSE` with `wait_for_operator_approval` | A human must approve this batch. | Tell the user the `attemptId`. They run `certal approve <attemptId>`. Then call `certal_finalize_batch` again. |
| `PAUSE` with `stop_and_ask_operator` | A budget ran out or the operator paused the task. | Stop and report. |
| `REJECT` with `certal_lease_acquire` | Your view of the scope is stale. A human or another agent changed it. | Read the current content again, take a new lease and propose again. |
| `REJECT` with `stop` | A pin or a rule forbids the change. | Stop and report the `reason`. Do not look for another way in. |
| `HALT` | The task is halted. Only a human reset clears it. | Stop. |

## Rules

- Never write a file in a declared scope before the finalize answers `ALLOW`. A write outside a batch is recorded as a human edit and invalidates your own lease.
- Never retry when `retryable` is `false`.
- You have no tool to approve, reset, undo or change pins. Those belong to the operator. If you need one, ask the user.
- A human edit always wins. When a scope epoch rises under you, your attempt is stale: start again from the current state.
- `certal_status` shows scope epochs, leases, autonomy tiers and attempts that wait for approval. Call it when you are unsure where you stand.
