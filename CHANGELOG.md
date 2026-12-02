# Changelog

## 0.1.5

### Fixed

- The HTTP transport sent `413` while the client was still sending the body and then closed the connection. On Windows the client could see a reset connection instead of the status. The body is now read and dropped first, up to 32 MiB, and the answer follows.

## 0.1.4

### Fixed

- `certal verify --offline` reported `CHECKPOINT_STATE_MISMATCH` for an untouched database after a repeated request, for example an approval that was sent twice. The kernel counts a repeated request in the state and writes no log entry for it, so the checkpoint and the replayed state differed in that counter. Since 0.1.1 the audit compared them in full. It now leaves out the two counters that the log cannot give back. Any other difference is still an error.

## 0.1.3

Fixes from an audit of 0.1.2. The kernel and the Lean model are unchanged.

### Security

- A start checked the policy and the operator keys of a changed manifest and nothing else, so an edited manifest could bring a new deliver command that ran after a restart. The first start now records a fingerprint of the whole manifest in the operator home, and a start with another manifest is refused until the operator runs `certal accept-manifest`.
- The text that a deliver or preflight command printed on a refusal was written to the log. An error message of an external system could carry an API key there. Only a reason code in capitals is kept.
- The approval webhook must be `https`, or `http` on this machine.

### Changed

- `certal init` adds `.certal/` to `.gitignore`.
- New command `certal accept-manifest`.

### Upgrade

- A project that ran on an earlier version records its current manifest at the first start on 0.1.3. Check `certal.json` before that start.
- A deliver or preflight command that explained a refusal in a sentence on stderr now gives `REFUSED_BY_COMMAND` or `PREFLIGHT_EXIT_<code>`. Start stderr with a word in capitals to name the reason.

## 0.1.2

Fixes from an audit of 0.1.1. The kernel and the Lean model are unchanged.

### Security

- A pinned scope could still lose a file. The rule that let a whole-directory pattern give way compared the text of two patterns, not the files they match, so a pinned `policies/**` gave `policies/a.md` to a scope with `policies/*.md`, `policies/*` or `policies/**/**`. A pinned scope now wins every overlap with a scope without a pin. The text rule only orders scopes that no pin covers.
- `**.sql` was read as `*.sql` and covered the top directory only. A `**` joined to other text is now refused when the manifest is loaded.
- Patterns and paths are compared in one Unicode form. An id with a long s or a full-width letter, or a pattern typed with a combining accent, no longer falls outside the scope of the plain spelling.
- Object ids may not hold zero-width characters, line and paragraph separators, the Arabic letter mark, the byte order mark or Hangul fillers. The limit of 1,024 characters is counted in the stored form.
- `certal verify --offline` compares the index columns of the log with the stored entries.

### Changed

- The `destructive-migrations` scope of the `vibeops` preset covers every `migrations` directory. Its pin says that it reads the file name.
- A refusal for a link carries a `detail` sentence.
- A manifest with a mistake in one field no longer reports missing witness stages that are declared.

## 0.1.1

Fixes from two audits of 0.1.0. The kernel and the Lean model are unchanged.

### Security

- The order of the scopes in a manifest no longer decides who owns a path. A catch-all scope such as `**` placed before a pinned scope took the files of that scope, and the pin did not apply. A whole-directory pattern now gives way to a pattern inside that directory, and a file that two scopes claim in any other way is refused with `OBJECT_SCOPE_AMBIGUOUS`.
- Path patterns ignore letter case on every platform, so `Policies/x.sql` cannot pass as an object of another scope.
- A scope without paths takes plain ids only. An id with a `/`, such as `.git/hooks/pre-commit`, is refused there.
- A pattern with braces, brackets, a backslash or a trailing `/` matched nothing without a warning. Such a manifest is now refused. A pattern without a wildcard covers a directory with everything below it.
- In a scope that lists paths, a symbolic link into another scope or out of the project and a file with a second hard link are refused, at the proposal and at the finalize.
- Paths are matched without regular expressions. A long object id could stall the server for more than a minute. Object ids are limited to 1,024 characters, may not hold control or text-direction characters and are stored in Unicode form NFC.
- `certal verify --offline` compares every stored entry with the replayed one in full, every checkpoint with the replayed state, and both indexes with the log. A changed `applied` field and a forged checkpoint passed before.
- A pin that names a class other than the class of its scope never applied. Such a manifest is now refused when it is loaded.
- The per-agent tokens of the HTTP transport moved from `.certal/agents/` in the project to the operator home.
- A command that ends no longer leaves its background processes running on Linux and macOS, and open pipes of such a process no longer hold the caller.

### Changed

- Presets: `vibeops` has a pinned scope for migration files with `drop` or `truncate` in the name, `exchange-firewall` has a pinned `withdrawals` scope and `solver` a pinned `constraints` scope. Their old class pins never applied.
- The HTTP transport answers a request above 4 MiB with `413` and a JSON-RPC error, and a request that is not `application/json` with `415`. A `tools/call` without an id is not run.
- `npm run check` runs the linter.
- Releases are published from CI with npm trusted publishing and carry a provenance attestation.

## 0.1.0

First release. Published by hand, without a provenance attestation.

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
