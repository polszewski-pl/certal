# Witness processes

A stage and its near-miss probe share the smaller of the manifest and kernel budgets. The clock includes startup. Exit 1 rejects a check. A timeout, an unavailable program or cancellation gives `UNKNOWN`. A probe must complete successfully before `nearMissPassed` can be true. The same timeout on delivery leaves the result unknown. The outbox resolves it by querying the recipient.

Use `runStage(context, signal)` to cancel one attempt. Call `CommandWitness.cancelAll()` before closing a host. Cancellation applies to checks already in progress.

## Ownership

On POSIX a command leads a process group. Certal stops the group on completion, deadline or cancellation. A process that creates a separate session can leave this group.

On Windows the launcher needs Windows PowerShell with Add-Type and support for nested jobs. Its fixed script joins a [Job Object](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects) before it starts the command. The only job handle belongs to the launcher. Windows closes that handle when the launcher exits, terminating descendants still in the job. The launcher passes arguments as data and forwards the JSON input as UTF-8. If it cannot establish ownership, the command does not start. Launcher startup counts against the configured timeout. A command should reserve exit code 250 for launcher errors.

## Work delegated to another service

A detached service, container engine or cloud queue owns its own work. The integration must give that service a unique operation identifier, set a deadline there, retain the identifier until completion and implement cancellation and status lookup by identifier. On a lost response the integration queries status before proceeding. A local process exit alone cannot confirm remote cleanup.

Run `node --test core/tests/witness.lifecycle.test.ts` from the source checkout. The tests cover startup failure, Unicode arguments, delivery timeout, probe outcomes and a three-generation process tree.
