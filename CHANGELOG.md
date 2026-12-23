# Changelog

## 0.7.0

- A new [reference MCP client](tools/examples/mcp-consumer/README.md) finalizes a batch once, recovers a lost reply by status and confirms a delivery only from a complete receipt for the same batch.
- A new [reference test witness](tools/examples/test-witness/README.md) passes a change only when the declared tests ran and passed on the proposed bytes. A skipped or missing test, a file without tests, an early exit and a report of another run give `UNKNOWN`.
- The reference test witness can keep its evidence. `verify.mjs` checks it later without running a test, and finds a changed report, script, input or Node executable.
- New commands `certal evidence export` and `certal evidence verify`. A [bundle](docs/evidence-bundle.md) shows what Certal decided about an attempt, what happened on the way, how much of it is recorded and what became of its effects. It can be checked without the project or the server.
- `certal witness-input` now prints `resultVersion`, `phase` and `applicability` for a stage with `"resultMode": "json-v1"`, as a live run does.
- CI checks the published pair of Stopbar 1.6.1 and Certal 0.6.5 on Windows and Ubuntu.

### Upgrade

The database, the manifest, the kernel and the MCP tools stay the same. Copy a reference client or witness into your project before you use it: the package does not run them.

## 0.6.5

- Certal sends the effects of a batch in the order of its operations. Earlier releases sorted them by an internal hash, so the second effect could leave first.
- After a refused effect, nothing more of that batch is sent. Earlier releases still sent the other effects, and an effect that went out after the refusal was not compensated. The rest of the batch also stops when an effect is rejected before it is sent or stays unknown after the last lookup. See [order within a batch](docs/reference.md#command-line-and-mcp-gate).
- An effect waits until the one before it is applied, also while a lookup is due.
- After an undo that reversed every effect of a batch, the receipt answers `REVERSED`, as [the documentation](docs/recovery.md#interpret-the-result) says. It answered `UNKNOWN` and asked the agent to check the status again without end. A batch with a refused and a compensated effect now answers `REFUSED`.
- An event during a preflight command, or a human event that overtakes the outbox in the queue, no longer leaves an effect without a final state. The kernel refused its next step as a clock regression.
- The approval and the scope are checked again after the preflight command. An effect whose scope changed in the meantime is not sent. That includes a batch that another agent committed in the same scope and class.
- A halted task starts no new delivery until the operator resets it. The reset sends the held effects that still pass their checks. Earlier releases did not look at the halt before a delivery.
- `executeToolCall` of the SDK finishes a batch in which many effects need a lookup. It stopped after ten rounds.
- CI checks the published pair of Stopbar 1.6.1 and Certal 0.6.4 on Windows and Ubuntu.

### Upgrade

The database, the manifest and the kernel stay the same. Effects that were committed before the upgrade and not sent yet follow the new order. If an earlier release already recorded a failure in such a batch, the effects that it has not sent stay unsent. If it already applied a later effect, a failure of an earlier one does not reverse it. An effect with an unknown outcome is still looked up, and it is not reversed when it turns out to be applied. Agents can inspect their batches with `certal_status` and the `batchId`. If your tools rely on independent delivery within one batch, propose one batch for each effect. The key of an effect that was not sent stays used, so a new attempt needs a new key.

## 0.6.4

- `certal mcp` and `certal doctor` warn on stderr when they run on Node 26 before 26.15.1. These releases have a critical `JSON.parse` vulnerability ([CVE-2026-143945](https://nodejs.org/en/blog/vulnerability/december-2026-json-parse-vulnerability)). Node 24 is not affected.
- `certal status` without `--agent` shows the Node version of the running server and gives the same warning about it. An MCP client can start the server on another Node than the one in your terminal.
- CI checks the published pair of Stopbar 1.6.1 and Certal 0.6.3 on Windows and Ubuntu.
- The limit of the Windows signature check has a test. The three trials on fresh Windows runners report the time of the check separately.

### Upgrade

The database and the manifest stay the same. On Node 26 before 26.15.1, upgrade Node and restart the server. The warnings do not change an exit code or a reply to an agent. A script that reads the `server` line of `certal status` should allow for `running on Node v…`. The version appears after the server restarts on 0.6.4.

## 0.6.3

- The signature check of the Windows interpreter no longer uses up the deadline of the command that waits for it. The check has its own limit of 30 seconds. The deadline of the command starts after it. Before, a slow first check on a busy machine ended a valid command as a timeout, and a witness stage as `UNKNOWN`.
- A witness budget is not charged for the check. A near-miss probe keeps the time that the main command left.
- On Windows a command result can carry `checkMs`, the part of `wallMs` that went to the check.

The check itself is unchanged. No command starts before both signatures are valid. This release includes all changes of 0.6.2, which was tagged but not published to npm.

### Upgrade

No action is needed. On Windows the first command of a server can take up to 30 seconds longer than its deadline to answer. Allow for that in a client with a short request timeout. Linux and macOS do not change.

## 0.6.2

Tagged but not published to npm. Use 0.6.3.

- An unexpected failure no longer returns its message to the caller. MCP requests, the HTTP transport and the operator endpoint answer `internal error (ref …)`. The detail goes to stderr of the server under the same reference. Refusals keep their reason codes.
- The HTTP transport answers 500 when a reply cannot be serialized. Before, the request got no complete answer.
- `certal doctor` on Windows warns about a Python interpreter in a user profile or another custom location. An agent on the same account may be able to change it.
- The README states two limits earlier: the operator key needs a separate operating system account, and Windows manifest commands need CPython 3.14.
- CI checks the published pair of Stopbar 1.5.2 and Certal 0.6.1 on Windows and Ubuntu.

### Upgrade

The database and the manifest stay the same. A client that matched the text of error `-32603` or of an HTTP 500 body should match the code or the status instead.

## 0.6.1

- **Windows compatibility change.** Manifest commands now require a trusted Python Software Foundation CPython 3.14 installation. Certal ships one Python Job Object worker and no native helper. The host checks both interpreter signatures and the worker digest. Direct `.cmd` and `.bat` commands are refused. Run `certal doctor` to check the host. The PowerShell wrapper restores the previous environment after success or failure.
- Both MCP transports now reject malformed UTF-8 before dispatching a tool. A parse error returns JSON-RPC code `-32700` (HTTP 400). Valid Unicode, including an encoded replacement character, is preserved.
- The reference Git receiver requires an operator-selected Git executable and rejects unsupported hook and configuration policies before updating the branch or recording a receipt.
- MCP limits top-level scope, class, attempt, batch, tool and task identifiers to 4096 Unicode code points. Lease acquisition reserves 41 code points for the generated attempt suffix. Oversized identifiers return `IDENTIFIER_TOO_LONG` without echoing or truncating the identifier. Existing clients with longer identifiers should recover outstanding receipts before upgrading.
- Test successful and refused calls against the output schemas of all five MCP tools, including recovery after a repeated finalize.

### Upgrade

On Windows follow [Windows setup](docs/witness-processes.md#windows-setup) before upgrading. Set `CERTAL_WINDOWS_PYTHON` for a nonstandard installation. Replace batch command entries with executable paths and arguments. First-use signature checks count against the existing deadline.

Pass the absolute path to the trusted Git executable after the policy version in the reference receiver's witness, preflight, deliver and reconcile commands. For `seal.mjs`, insert the same argument before the base and target commit IDs. See the [receiver example](tools/examples/git-receiver/README.md).

If a finalize reply is lost, use the same executor identity and repeat `certal_finalize_batch` with the original `attemptId` and proposal `inputHash`. For a committed batch this reads its receipt. For example, an `ALLOW` result with `recoveryStatus: UNKNOWN` and `nextLegalAction: certal_status` requires a status lookup. Do not start a second delivery. Use `certal_status` directly when a read-only query is required.

## 0.6.0

- Ship a prebuilt Windows Job Object helper. Cold launches keep the original deadline and no longer start PowerShell or compile C#.
- Recover a lost finalization reply through `certal_status` by attempt or batch. Check the original executor and optionally the proposed operations hash. Repeating a committed finalize reads the current receipt.
- Add MCP output schemas and structured results alongside JSON text. Distinguish pending, unknown, applied, refused and reversed outcomes. Limit visible leases, approvals and receipts to the calling agent.
- Add `certal status --attempt <id> --agent-id <id>` for local receipt inspection without starting a delivery worker.
- Ship a reference receiver for fast-forward updates to a bare Git repository. Bind Stopbar evidence to the commit tree and record the receipt in the same ref transaction.

### Upgrade

Keep the existing database and manifest. Assign a stable agent ID for recovery across restarts. Clients reading another agent's batch must switch to the operator channel. Missing and inaccessible receipts now return an `ATTEMPT_NOT_FOUND` error. Existing clients can keep parsing the text field. The Git receiver is optional and requires a separate bare repository and a trusted review directory. On Windows use .NET Framework 4.x. Run `npm run build` in a source checkout before testing.

## 0.5.1

- Test delayed receipt lookup on both sides of the retry deadline using an injected clock. Verify recovery across restart and a single delivery in each case.
- Reuse a Windows launcher only after its Job Object has no remaining descendants. Report launcher timings on request without extending command deadlines.
- Detect missing bare executable names before a cold Windows launch when all search directories give a conclusive answer.
- Run local Windows test files sequentially as in CI. Await fixture cleanup after process cancellation with the existing retry budget.

### Upgrade

Existing projects keep their manifest and SQLite schema. Windows command timings are disabled by default. Adapter callers can pass `{ timings: true }` to `runCommand` to inspect completed launcher phases.

## 0.5.0

- Add versioned JSON witness results, checked path applicability, and versioned batch evidence.
- Read checkpoint indexes on demand. Full offline audits still replay the entire log.
- Verify the same archive throughout the release workflow and include formal checks on the tag.

### Upgrade

Existing exit-code witnesses still run. Opt into the structured protocol per stage. See docs/witness-results.md. The runtime keeps the existing log schema.

## 0.4.0

- Resume pending reconciliation from SQLite after the retry delay, including after a restart. The MCP client can poll the batch receipt.
- Cancel witnesses on halt or close. Use process groups on POSIX and Job Objects on Windows.

### Upgrade

Check the Windows PowerShell requirements in docs/witness-processes.md before deploying. Allow for startup in witness time limits.

## 0.3.1

- Report delivery and task outcomes separately from batch finalization. Retrieve a receipt with `certal_status` and `batchId`.
- Restore large payloads consistently for preflight, delivery and reconciliation.
- Keep one project log across nested manifests and state directory edits. Normalize watcher names and reject ambiguous paths. Approval notifications stay at their configured destination.

### Upgrade

Check the outer manifest's state directory before first start. Keep one operator home per project. Read the receipt before treating a finalized batch as delivered.

## 0.3.0

The kernel and the Lean model are unchanged.

### Added

- `certal witness-input --tool <id> --scope <id> --ops <file.json>` prints the JSON document that a witness command would read on stdin for a batch, without a batch. The file holds the `ops` list of `certal_propose_batch`. The command is a dry run: it starts no check, writes nothing to the log or to the state directory, and needs no server. With `--agent` the document is one line, so it can be piped into the check. `--stage` selects a stage other than the first required one.
- The dry run uses the check and the mapping of operations of the agent gate, and the function that builds the document for a live attempt. A batch that the gate would refuse is refused with the same reason and exit code 1.
- Fields that only a live attempt has hold the text `"dry-run"`: `verifyId`, `attemptId` and the three hashes of `binding`. The state is not read, so `beforeValue` is `null` and `expectedBeforeRev` is `0` in every operation. The README lists these differences.

### Changed

- A test compares the field tables of the README part "What a command reads" with the document that the code builds. The two cannot differ without a failed test.
- A version tag now also creates the GitHub Release. Its notes are the section of this file for that version.

### Upgrade

- Nothing to change. No command, no answer and no stdin document of 0.2.2 is different.

## 0.2.2

The kernel and the Lean model are unchanged.

### Fixed

- A witness command and a near-miss probe got each operation with the names of the kernel only: the proposed value as `afterValue` and the effect as `externalEffect`. An agent sends them as `value` and `effect` in `certal_propose_batch`, and the README did not list the fields. A check written from the tool schema read `value`, found nothing and failed every batch, which also counted against the tool on the autonomy ladder. A check that took a missing field for "nothing to check" passed every batch. An operation on stdin now has both sets of names: `value` next to `afterValue`, and `effect` (`key`, `payload`, `inversePayload`) next to `externalEffect`.
- Since 0.2.0 a second process that opened the database while the server held it could fail at once with `database is locked`, for example `certal status` during a write. The store asked one question about its tables before it set the busy timeout. The timeout is set first again, also where the host reads the operator keys.
- The README lists every field of the stdin document of a witness command and of a tool command, with an example for a batch in file mode and the meaning of the exit codes.

### Upgrade

- Nothing to change. A witness command that reads `afterValue` or `externalEffect` works as before. A command that rejects unknown fields must accept `value` and `effect` in an operation.
- Check a witness command that reads `value` and passed on 0.2.1 or earlier: it did not see the proposal.

## 0.2.1

The kernel and the Lean model are unchanged.

### Fixed

- A manifest could declare a tool with `"supportsCas": true` and no `compensateCommand`. An undo of a delivered effect of such a tool queued a compensation that no command could run. It ended as an unknown outcome, and after the reconcile limit the task went to `HALTED`. Since 0.2.0 an undo queues a compensation for every tool with `supportsCas`, so the gap was easier to reach. A manifest with `"supportsCas": true` and no `compensateCommand` is now refused at the start, and the JSON schema states the same rule.
- The `exchange-firewall` preset declared `cancel-order` that way. It now has `"supportsCas": false`: a cancelled order cannot be taken back by a command, so an undo hands it to the operator.
- `npm run test:bench:cli` looked for the agent token in the project directory, where it has not been since 0.1.1. It reads the directory that the server prints.

### Upgrade

- A project whose manifest has a tool with `"supportsCas": true` and no `compensateCommand` does not start. Add the command that takes the effect back, or set `"supportsCas": false`. Then run `certal accept-manifest`, because the manifest changed.

## 0.2.0

The first release since 0.1.0 that changes the kernel and the Lean model. It changes the schema of the state and of the log once, for all three changes below. Read "Upgrade" before you install it over a project that has a state directory.

### Changed

- **An effect key is delivered once.** The key of an effect (`effect.key`) did not link two attempts: a retry after an unknown outcome made a new effect with the same key and sent it again. Now one key of one tool names one delivery, for good. A later batch with the same key is refused with `EFFECT_KEY_ALREADY_USED` when the payload is the same and with `EFFECT_KEY_CONFLICT` when it differs. The same key twice in one batch gives `DUPLICATE_EFFECT_KEY`. The kernel checks the key at the proposal and at the finalize, and the store keeps an index of every key, so the rule holds after a restart and for effects that the state no longer holds.
- **A command gets the effect key.** The deliver, reconcile, compensate and preflight commands read `effectKey` on stdin, next to `effectId`. A command can pass it to the recipient as an idempotency key. A compensation has the key of its effect with the suffix `/undo` or `/comp`.
- **An undo does not pass over a delivered effect.** An undo of a batch from a tool declared `REVERSIBLE` restored the fields and answered `ORIGIN_UNDO_APPLIED`, while the recipient kept the effect. A delivered effect is now handled the same way for every tool: its compensation is queued when the tool has `supportsCas`, and otherwise the effect is marked `MANUAL_COMPENSATION_REQUIRED` and the task pauses for the operator.
- **The pin of a manual edit ends.** The file watcher set a timed pin without an end, so one manual save, or a `git checkout`, blocked agents in that scope until someone removed the pin by hand, and there was no command for that. The pin of a human edit now always has an end. The time comes from the new policy value `autoPinTtlMs`, 600000 ms (10 minutes) by default, and an event may name its own. `certal status` lists the pins in force, and the new command `certal unpin <pinId>` ends one at once.
- **The state is a function of the log.** A repeated request (the same operation id) raised two counters in the state without a log entry, so a running server and a replay of its log disagreed. A repeated request now leaves the state as it is. The count of repeated requests moved from the state to the metrics of the runtime (`getMetrics().idempotentReplays`), where it starts at zero with each process.
- **A log entry binds its whole envelope.** The entry hash covered the event and the origin, not the roles, the auth method or any other field of the stored envelope, so `certal verify` did not notice a change there. An entry now holds `envelopeHash`, the hash of the envelope as it is stored, and the entry hash covers it. A float anywhere in an envelope is refused with `FLOAT_NOT_ALLOWED`, as it was inside the event.
- `certal verify --offline` compares a checkpoint with the replayed state in full. The exception for two counters from 0.1.4 is gone. The audit also compares the effect key index with the log.
- The answer to an agent maps `EFFECT_KEY_ALREADY_USED` to `stop` and the other two key reasons to `fix_request`.

### Verification

- Lean: 37 theorems (34 before). `T03` now states that an idempotent replay returns the state unchanged in every field. New: `T25` (a used effect key is not finalized), `T26` (the pin of a human edit has an end), `T27` (an applied undo of a batch with a delivered effect does not report that nothing was needed). The formal gate runs six model mutations (three before).
- 94 tests (80 before), 60 mutants (47 before), 5,354 conformance vectors (5,005 before).

### Upgrade

- **A state directory of 0.1.x cannot be opened.** The log and the state have schema 2. An entry of schema 1 hashes differently and was decided by other rules, so a replay under this version would not give the state that was live. A start, `certal status` and `certal verify` stop with `STORE_SCHEMA_UNSUPPORTED`. Before you upgrade:
  1. Finish or cancel open work and stop the server (`certal stop`).
  2. Audit the old database with the old version: `npx certal@0.1.5 verify --offline .certal/certal.db`. Keep the last entry hash that it prints.
  3. Move the state directory away, for example to `.certal-0.1`, and keep it as the record of that period.
  4. Install 0.2.0 and start. The first start makes a new log from the manifest.
- **What does not carry over.** The new log starts empty: the undo window of earlier batches, spent approvals and the history that raises a tool on the autonomy ladder begin again. A tool starts in `SHADOW` when the ladder is on. In file mode the slots are empty until agents declare files again, and pins come from the manifest as before. An empty database of 0.1.x, one without a log entry, is taken over as it is.
- **Effect keys.** A workflow that reused one key for several deliveries, or sent again with the same key after a refusal, now gets `EFFECT_KEY_ALREADY_USED`. Give every delivery a key of its own.
- **Undo of a `REVERSIBLE` tool with a deliver command.** After an applied effect such an undo now queues the compensate command (with `supportsCas`) or pauses the task with `MANUAL_COMPENSATION_REQUIRED`. Declare a `compensateCommand`, or expect to resolve the effect by hand and run `certal resume`.
- **Commands.** The stdin document of a tool command has the new field `effectKey`. A command that rejects unknown fields must accept it.
- **Embedders of the kernel.** `KernelState.metrics.idempotentReplays` is gone. `LogEntry` has `envelopeHash`, `PolicyConfig` has `autoPinTtlMs`, the `Deliver` and `Compensate` intents and `OutboxRecord` have `effectKey`, and `DeterministicHooks` has `lookupEffectKey`. An `EventStore` of your own implements `lookupEffectKey` and `readEffectKeysUpTo`. A `HumanEdit` without `autoPinTtlMs` no longer sets a pin without an end.
- **Policy.** To keep agents out of a scope for longer after a manual edit, raise `policy.autoPinTtlMs` in the manifest. A subdirectory manifest may raise it, not lower it.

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
