# Evidence bundle

A bundle lets a reviewer check one attempt without the project, the server or the witness. It is a directory with the log of Certal, the files that the witnesses kept, and a report. The report follows from the other files, so nobody has to trust it.

```sh
certal evidence export --attempt <id> --artifacts evidence --out bundle
certal evidence verify bundle
```

Run the export in the project directory, also while the server runs. `--artifacts` names the directory where a witness keeps its evidence, such as the one of the [reference test witness](../tools/examples/test-witness/README.md). Without it the report shows the missing files as gaps.

> A bundle contains the complete log: every scope, agent and proposed value of the project, not only the chosen attempt. Read it before you share it.

## Four findings

A single "passed" would hide too much. The report keeps four findings apart, and none of them changes another.

| Field | Question | Values |
| --- | --- | --- |
| `result.outcome` | What did Certal decide? | `ACCEPTED`, `PARTLY_UNDONE`, `UNDONE`, `REFUSED`, `OPEN` |
| `trajectory.status` | What happened to the same objects on the way there? | `CLEAN`, `REFUSALS`, `OUTSIDE_CHANGE` |
| `coverage.status` | Which checks of the attempt can the bundle show? | `COMPLETE`, `PARTIAL`, `NONE` |
| `delivery.status` | What became of the effects? | `NOT_COMMITTED`, `NOT_REQUESTED`, `PENDING`, `APPLIED`, `REFUSED`, `REVERSED`, `UNKNOWN` |

- **Result.** `UNDONE` means that an undo restored every field of the batch, and `PARTLY_UNDONE` that it left a field that somebody had changed since. `REFUSED` means that Certal stopped the last step, or that the attempt was cancelled. `OPEN` means that nobody has accepted or stopped the attempt. It can wait for an approval, or the agent has given it up. A halt by the operator does not end an attempt: it stays `OPEN` until its next step is refused.
- **Trajectory.** It covers this attempt and what other attempts did to the same objects after the last accepted version, up to the decision. An undone batch does not count as accepted. `fromSeq` and `toSeq` are the first and the last log entry.
  - `refusals` lists the steps that Certal stopped. An accepted retry does not remove a refusal. An attempt that waits for its own approval is not refused. While it waits, the task is paused, and a stopped step of another attempt is a refusal. An agent that was stopped before it proposed anything has no objects in the log, so that refusal counts for its next attempts until a batch is accepted in the scope.
  - `outsideChanges` lists changes without a batch: reported edits and undos in the scope since the first of these attempts, and every edit or undo of the same objects since their last accepted version. For an object that no batch has changed yet, that is every edit in the log.
- **Coverage.** `gaps` names what is missing for the checks of this attempt. Export an earlier attempt to see the evidence of its checks.
- **Delivery.** It has the status and the effects of the original receipt. Compare `effects` and `attempt.inputHash` with the reply of `certal_status` that the agent received. The export starts no delivery.

| Gap | Meaning |
| --- | --- |
| `L0:NO_VERDICT` | The policy requires the stage, and the attempt has no verdict for it |
| `L0:NO_DIGEST` | The stage uses the default result mode, which records no evidence, or the command gave no valid result |
| `L0:probe:NO_DIGEST` | The verdict is `UNKNOWN`, and the probe did not run or gave no valid result |
| `L0:main:FILE_MISSING` | The log has a digest, and the bundle does not have the file |
| `L0:main:attachment:FILE_MISSING` | The same for a file that the evidence names in `attachments` |

## What the check does

`verify` exits with 0 for `VERIFIED` and 1 for `REJECTED`, and names every problem. It writes nothing to the bundle and starts no command.

1. Every file must be listed, present and unchanged. A file that is not listed is a problem too.
2. The log is replayed from its first entry, as `certal verify --offline` does.
3. The report is derived again and must equal the stored one.

`VERIFIED` says that the bundle is consistent. It does not say that the change is good: read the four findings. Two things need a look outside the bundle:

- **Origin.** Somebody who controls the machine can write a new consistent log. Compare the last entry hash with a value that you hold elsewhere.
- **Meaning of the evidence.** Certal compares the digests of the witness files and does not interpret them. The files keep their names, so the witness can check them in place: `node witness/verify.mjs bundle/evidence <main digest> <probe digest>`.

The log does not hold requests that the gate refused before they became an event, such as a path outside every scope. In file mode Certal does not write the files, and it sees outside changes only while it watches them.

## Format

`bundle.json` has these fields. The other files are `certal.db` and `evidence/<SHA-256>.json`.

| Field | Content |
| --- | --- |
| `format` | `certal-evidence` |
| `version` | `1` |
| `createdBy` | The version of Certal that made the bundle |
| `lastEntryHash` | The hash of the last log entry |
| `files` | The SHA-256 of every other file, by its path |
| `report` | `attempt`, `result`, `trajectory`, `coverage` and `delivery` |

`report.attempt` identifies the attempt, the agent, the tool and the scope. It also holds the hashes of the proposed operations, of the binding and of the policy changes up to the decision.

A witness that keeps files names each one after the SHA-256 of its bytes, with the extension `.json`. A JSON file can list the digests of further files in a top-level `attachments` array.

After the last delivery has ended, only an undo changes the report of an accepted batch. Other later work in the project does not.

**Compatibility.** A change of the fields, of their values or of the way they are derived gets a new `version`. A reader must refuse a version that it does not know. Later versions of Certal keep checking version 1.
