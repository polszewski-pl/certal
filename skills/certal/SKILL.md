---
name: certal
description: Use when the project has a certal.json manifest or the certal MCP tools are available. Explains how to change files and call external tools through the Certal gate (lease, propose, finalize) and what to do on PAUSE, REJECT and HALT.
---

# Working through the Certal gate

This project runs behind Certal. Every change goes through the Certal MCP tools. The gate decides, you follow the answer.

## The loop

1. `certal_lease_acquire { scopeId }`. Take a lease on a scope that the manifest declares. Keep the `attemptId` from the answer.
2. `certal_propose_batch { attemptId, toolId, ops }`. Describe the change before anything happens. One op is one field of one object: `{ objectId, field, value }`. Every object must belong to the leased scope.
3. `certal_finalize_batch { attemptId }`. Close the batch.

What happens next depends on the tool. Read `certal.json` to see which case you are in.

**The tool has a `deliverCommand` (effect mode).** Put the call in the op as `effect: { key, payload }`. Certal checks the proposal and sends the effect through its outbox after the finalize answers `ALLOW`. You never call that system or write that target yourself. The `key` names this one delivery for good: choose a key that is unique for the action, such as the order number with the step. A key that was used before is refused with `EFFECT_KEY_ALREADY_USED` (same payload) or `EFFECT_KEY_CONFLICT` (another payload).

**The scope has `paths` (file mode).** For each file, use the relative path as `objectId`, `sha256` as `field` and the SHA-256 hash of the new content as `value`. Write the file only after the finalize answers `ALLOW`, with exactly the content you declared. The checks in step 2 see your declaration, not the file, because the file is not written yet.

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
| `REJECT` with `wait_for_pin_expiry` | A human edited this scope a moment ago and it is held for them. | Wait, or ask the user to run `certal unpin <pinId>` (`certal status` lists the pin). Then take a new lease. |
| `REJECT` with `stop` | A pin or a rule forbids the change, or the scope or object is not yours to change. | Stop and report the `reason`. Do not look for another way in. |
| `HALT` | The task is halted. Only a human reset clears it. | Stop. |

## Rules

- In file mode, never write a file in a declared scope before the finalize answers `ALLOW`, and never write content other than you declared. Such a write is recorded as a human edit and invalidates your own lease.
- In effect mode, never touch the target yourself. Certal delivers the effect.
- Use plain relative paths. An absolute path, a `..` segment or an object of another scope is refused with `OBJECT_OUT_OF_SCOPE`. A file that two scopes claim is refused with `OBJECT_SCOPE_AMBIGUOUS`: report it, the operator must fix the manifest. A file with a second hard link is refused with `OBJECT_HARD_LINKED`: report it and do not copy the file to get around it. When an answer has a `detail` field, pass it to the user as it is.
- After `EFFECT_KEY_ALREADY_USED`, do not send the effect again under another key. The first delivery exists and Certal follows it up, also when its outcome is not known yet. Report it. Use a new key only for a new action, or when the user confirms that the first delivery failed.
- Never retry when `retryable` is `false`.
- You have no tool to approve, reset, undo or change pins. Those belong to the operator. If you need one, ask the user.
- A human edit always wins. When a scope epoch rises under you, your attempt is stale: start again from the current state.
- `certal_status` shows scope epochs, leases, autonomy tiers and attempts that wait for approval. Call it when you are unsure where you stand.
