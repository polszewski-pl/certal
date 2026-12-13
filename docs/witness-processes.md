# Witness processes

A stage and its near-miss probe share the smaller of the manifest and kernel budgets. The clock includes startup. Exit 1 rejects a check. A timeout, an unavailable program or cancellation gives `UNKNOWN`. A probe must complete successfully before `nearMissPassed` can be true. The same timeout on delivery leaves the result unknown. The outbox resolves it by querying the recipient.

Use `runStage(context, signal)` to cancel one attempt. Call `CommandWitness.cancelAll()` before closing a host. Cancellation applies to checks already in progress.

## Ownership

On POSIX a command leads a process group. Certal stops the group on completion, deadline or cancellation. A process that creates a separate session can leave this group.

On Windows, Certal starts the packaged `WitnessJob.exe` directly. It requires .NET Framework 4.x and support for nested jobs. The helper joins a [Job Object](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects) before it starts the command. The only job handle belongs to the launcher. Windows closes that handle when the launcher exits, terminating descendants still in the job. The launcher passes arguments as data and forwards the JSON input as UTF-8. If it cannot establish ownership, the command does not start. Launcher startup counts against the configured timeout. A command should reserve exit code 250 for launcher errors.

Windows application control may deny the packaged executable. Check the system's application control event log if the helper is unavailable. Certal does not retry through a shell or run a command outside its job. A synchronous OS launch can return after the deadline. In that case the launcher receives no command.

Each running command has exclusive use of its launcher. Certal can keep one idle launcher for up to 10 seconds within a Node process. Reuse requires an unchanged environment, completion on both output streams and a Windows job accounting report that only the launcher remains. On timeout, cancellation, a surviving descendant or unavailable accounting, the launcher exits. The next call starts a fresh helper. If the helper is missing or cannot start, Certal reports the command as unavailable. There is no shell or compiler fallback.

For simple executable names a cold call checks the [Windows search directories](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessw) for absence. A conclusive miss returns an unavailable result. On uncertainty Windows performs the lookup. The check never chooses a path to execute.

Pass `{ timings: true }` to `runCommand` for diagnostics. A lookup-only response reports `lookupMs`. A fresh helper reports the time to its ready signal as `launcherMs`. The compatibility field `compileMs` is zero because compilation takes place during the build. On reuse, `reused` is true and `launcherMs` is zero. Missing phases did not report completion. The first launch can still exceed a short deadline on a busy machine.

Windows can report a completed child as active briefly after its exit. The launcher checks the count again at 1 ms sleep intervals while less than 25 ms has elapsed. This stays within the command deadline. `accountingRechecks` counts these extra queries. The command runs only once. If other processes remain, the launcher exits to close the job.

## Work delegated to another service

A detached service, container engine or cloud queue owns its own work. The integration must give that service a unique operation identifier, set a deadline there, retain the identifier until completion and implement cancellation and status lookup by identifier. On a lost response the integration queries status before proceeding. A local process exit alone cannot confirm remote cleanup.

Run `node --test core/tests/witness.lifecycle.test.ts` from the source checkout. The tests cover startup failure, Unicode arguments, delivery timeout, probe outcomes and a three-generation process tree.
