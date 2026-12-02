# Changelog

## 0.1.0

First release.

### Kernel

- Pure decision function `step(state, envelope, hooks)` with 20 event kinds.
- Leases on scope and class, fresh proof before a batch closes, single-use signed approvals (HMAC-SHA256 and Ed25519), hard, timed and soft pins, budgets, an autonomy ladder, per-scope epochs.
- Undo by origin with a compensation policy: abort on conflict, compensate only when every field was reverted, or compensate anyway.

### Runtime

- Single writer with a human priority lane, `SQLiteStore` (WAL) and `InMemoryStore`.
- Hash-chained log. The starting policy is the first entry, so a replay needs only the log.
- Write-ahead outbox with reconciliation, compensation and an asynchronous preflight check.

### Command line and MCP gate

- `certal.json` manifest with a JSON schema. Manifests in parent directories are merged, and a subdirectory may only tighten them.
- `certal init`, `mcp`, `status`, `approve`, `undo`, `halt`, `reset`, `resume`, `stop`, `verify --offline`, and one-line JSON output with `--agent`.
- MCP server over stdio and local HTTP with five agent tools. Over HTTP every agent has a bearer token of its own.
- An object of a batch must belong to the leased scope. Paths are normalized, and absolute paths and `..` segments are refused.
- Operator commands and approval tokens are signed with an Ed25519 key. The operator keys are fixed by the first start of a log.
- Witness stages and tool steps run as child processes. A timeout kills the whole process tree.
- Approval channels (local and webhook), an optional file watcher, four presets, a plugin manifest and a skill for agents.

### Formal model

- Lean 4.34.0 model of the kernel without Mathlib: 34 theorems, including five over event traces of any length.
- Differential conformance of the model and the TypeScript kernel on 5,005 deterministic vectors.
