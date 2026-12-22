# Witness processes

A stage and its near-miss probe share the smaller of the manifest and kernel budgets. The clock includes startup. Exit 1 rejects a check. A timeout, an unavailable program or cancellation gives `UNKNOWN`. A probe must complete successfully before `nearMissPassed` can be true. The same timeout on delivery leaves the result unknown. The outbox resolves it by querying the recipient.

Use `runStage(context, signal)` to cancel one attempt. Call `CommandWitness.cancelAll()` before closing a host. Cancellation applies to checks already in progress.

## Ownership

On POSIX a command leads a process group. Certal stops the group on completion, deadline or cancellation. A process that creates a separate session can leave this group.

### Windows setup

Since 0.6.1 Certal requires a standard CPython 3.14 installation for Windows manifest commands. Use an installation signed by the Python Software Foundation in a directory that agents cannot change. Windows PowerShell 5.1 and support for nested jobs are required. No pip packages or compiler are needed. Linux and macOS do not use Python.

The CLI, SDK and MCP host use the same selection logic. Set `CERTAL_WINDOWS_PYTHON` in the operator's process environment to an absolute, local path to `python.exe`. An explicit empty or invalid setting stops selection. With the variable absent, Certal checks these directories in order.

1. `%ProgramFiles%\Python314`
2. `%LOCALAPPDATA%\Programs\Python\Python314`
3. The absolute directory in `pythonLocation`, if supplied by the host.

Certal ignores PATH for interpreter selection. Do not source the host environment from a project or manifest. Protect the whole Python installation, its standard library and the Certal package. The trust check covers the interpreter, its runtime DLL and the packaged worker script. It does not authenticate every library in the installation.

`certal doctor` warns on stderr before probing a per-user or custom Python installation. A successful `Windows Job Object: OK` confirms process management only. A program running as the same user may be able to replace files under `%LOCALAPPDATA%`, including the standard library. The location check cannot establish Windows ACLs or the rights of a different agent account.

For a protected host, have an administrator install signed PSF CPython 3.14 for all users, for example under `%ProgramFiles%\Python314`. Use an unprivileged agent account. Verify that it cannot write, rename or replace the installation or any of its parents, libraries or DLLs. Set `CERTAL_WINDOWS_PYTHON` to the absolute path of that `python.exe` in the trusted host environment. Check permissions before running the probe. The warning does not disable a per-user installation or relax any signature checks.

Run this check from the project directory after installing Certal. It exercises a fixed local command without reading a project manifest.

```powershell
node .\node_modules\certal\bin\certal.mjs doctor
```

For one invocation, the optional wrapper verifies the selected installation and restores the previous environment even on error.

```powershell
& .\node_modules\certal\tools\certal-windows.ps1 status
```

### Windows execution

The first command in a Node process verifies the Authenticode signatures and publisher of `python.exe` and `python314.dll` with the system PowerShell. A change to the path or file identity requires fresh verification. The worker's SHA-256 is checked before each use. Verification has its own limit of 30 seconds. The command deadline starts after it and includes startup and execution. A witness budget is not charged for verification. The first command can still take longer to answer, because it waits for the check. No command starts before the check succeeds. A failed check yields an unavailable command and an unknown witness result. Certal does not retry with another interpreter.

The worker starts with `-I -S -B` and joins a [Job Object](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects) before it launches the command. Only the worker owns the job handle. Closing the handle terminates remaining descendants. The worker passes arguments as data and forwards JSON on stdin as UTF-8. Exit code 250 is reserved for worker failure. Use absolute paths to trusted programs in the manifest. Direct `.bat` and `.cmd` commands are refused. For a Node CLI, specify the Node executable and the CLI's JavaScript entry point.

A Job Object controls process lifetime. It does not isolate files or network access.

### Worker lifecycle

Each running command has exclusive use of its launcher. Certal can keep one idle launcher for up to 10 seconds within a Node process. Reuse requires an unchanged environment, completion on both output streams and a Windows job accounting report that only the launcher remains. On timeout, cancellation, a surviving descendant or unavailable accounting, the launcher exits. The next call starts a fresh helper. If the helper is missing or cannot start, Certal reports the command as unavailable. There is no shell or compiler fallback.

For simple executable names a cold call checks the [Windows search directories](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessw) for absence. A conclusive miss returns an unavailable result. On uncertainty Windows performs the lookup. The check never chooses a path to execute.

On Windows a result can carry `checkMs`, the part of `wallMs` that went to verification. Pass `{ timings: true }` to `runCommand` for diagnostics. A lookup-only response reports `lookupMs`. A fresh helper reports the time to its ready signal as `launcherMs`. The compatibility field `compileMs` is zero because the worker requires no compiler. On reuse, `reused` is true and `launcherMs` is zero. Missing phases did not report completion. The first launch can still exceed a short deadline on a busy machine.

Windows can report a completed child as active briefly after its exit. The launcher checks the count again at 1 ms sleep intervals while less than 25 ms has elapsed. This stays within the command deadline. `accountingRechecks` counts these extra queries. The command runs only once. If other processes remain, the launcher exits to close the job.

## Work delegated to another service

A detached service, container engine or cloud queue owns its own work. The integration must give that service a unique operation identifier, set a deadline there, retain the identifier until completion and implement cancellation and status lookup by identifier. On a lost response the integration queries status before proceeding. A local process exit alone cannot confirm remote cleanup.

Run `node --test core/tests/witness.lifecycle.test.ts` from the source checkout. The tests cover startup failure, Unicode arguments, delivery timeout, probe outcomes and a three-generation process tree.
