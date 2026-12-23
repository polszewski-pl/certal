# Require a test that really ran

An exit code of 0 does not show that a test ran. `node --test` answers 0 for a file without tests, for a skipped test and for code that ends the process early. This witness reads a report of the run and passes a change only when every declared test ran and passed.

| Verdict | When |
| --- | --- |
| `PASS` | Every required test ran and passed, and nothing else in the run failed |
| `FAIL` | An assertion failed |
| `UNKNOWN` | A required test is missing, skipped, `todo` or ambiguous, a test broke without a failed assertion, the time ran out, or the report is absent, cut, inconsistent or from another run |

Certal accepts only `PASS`. `FAIL` means that a test showed a wrong answer. `UNKNOWN` means that nothing was shown, also when the change itself throws a `TypeError`. Both reject the batch and count toward the failures in a row that halt a task.

## Set it up

It needs Node 24 or newer and no packages. Copy the `.mjs` files of this example into one directory, here `witness/`. The operator owns that directory, the configuration, the checks, the known bad version and the evidence. Keep them out of every scope that an agent may write.

`witness.json`:

```json
{
  "version": 1,
  "copy": ["src", "package.json"],
  "staged": "staged",
  "files": ["src/price.mjs"],
  "checks": "checks",
  "tests": ["checks/price.test.mjs"],
  "required": ["cents > rounds 0.29 to 29"],
  "knownBad": "known-bad",
  "evidence": "evidence"
}
```

| Field | Meaning |
| --- | --- |
| `copy` | Files and directories of the project that the tests need |
| `staged` | Where the agent puts the new version of a file, under the same relative path |
| `files` | The files that a batch may change |
| `checks` | The directory with the tests and their helpers |
| `tests` | The test files to run, below `checks` |
| `required` | Tests that must run and pass. Join the names of suites and tests with ` > `. |
| `minPassed` | Optional. The smallest number of passed tests. The default is the number of required tests. |
| `knownBad` | A version of the files with the defect that the tests must find, under the same relative paths |
| `evidence` | Optional. The directory that keeps the evidence. It must lie outside all other paths of this file. |

All paths are relative to the directory of `certal.json` and use forward slashes.

`certal.json`:

```json
{
  "version": 1,
  "profile": "custom",
  "policy": { "requiredWitnessStages": ["L0"] },
  "scopes": [{ "id": "source", "classId": "file", "paths": ["src/**"] }],
  "tools": { "edit": { "reversibility": "REVERSIBLE", "supportsCas": false } },
  "witness": {
    "L0": {
      "command": ["node", "witness/witness.mjs", "witness.json"],
      "nearMissProbeCommand": ["node", "witness/witness.mjs", "witness.json"],
      "resultMode": "json-v1",
      "budgetCpuMs": 60000,
      "requireNearMiss": true
    }
  }
}
```

`resultMode` must be `json-v1`. In the default mode the witness refuses to answer, because Certal would read its exit code. Do not use `whenPathsMatch` with it.

With the default policy a new tool starts in SHADOW, so a batch that passes still waits for the approval of the operator.

## What one check does

1. The agent writes the new version to `staged/src/price.mjs` and proposes its SHA-256 for `src/price.mjs`.
2. The witness makes a private copy of the project, adds the staged bytes if their hash is the proposed one, and copies the checks last. The change cannot replace a test.
3. It runs the tests with a small environment and a time limit, and judges the report.
4. The probe repeats this with the known bad version. The same tests must find a failed assertion there. If they do not, the batch gets `UNKNOWN`, because the tests cannot see the defect.

The witness writes the reason of each verdict to stderr, such as `REQUIRED_TEST_NOT_RUN`.

## Keep and check the evidence

`evidenceDigest` is the SHA-256 of a record. The record names the attempt, the proposal, the verdict with its reason, the digest of the test report, and the digests of everything that decided the verdict: `certal.json`, the configuration, the scripts of the witness, the checks, the known bad version, the tested files and the Node executable. Certal writes the digests of both phases to its audit log, in the operation id of the witness entry.

With `evidence` set, the witness keeps each record and report in a file named after its digest. If it cannot write them, the verdict is `UNKNOWN`. Check them later, also on another machine:

```sh
node witness/verify.mjs evidence <main digest> <probe digest> --attempt <attempt id>
```

The check runs no test and writes nothing. It compares the digests, judges the report again and requires both phases to describe the same attempt and setup.

| Exit code | `status` | Meaning |
| --- | --- | --- |
| 0 | `VERIFIED` | The evidence is complete and supports the recorded verdicts. The verdict itself can be `UNKNOWN`. |
| 1 | `REJECTED` | Something was changed, belongs to another attempt or does not support the verdict. `problems` says what. |
| 2 | `INCOMPLETE` | A record or a report is missing |

Add `--current witness.json` in the project to ask if the evidence still describes it. Any changed file of the setup, another Node executable or a project that differs from the tested files gives `NOT_CURRENT` with the name, also when the command in `certal.json` stays the same. Do not reuse such evidence.

A report contains the names of your tests. To share a result without them, send only the record. Its check is then `INCOMPLETE`, and the digest still identifies the full report.

## Limits

- The tests load the change in their own process. They find mistakes. Code that wants to deceive can forge test results or read files of the same user. Run untrusted code in a container or under another account.
- The witness deletes nothing in your project and does not check the files listed in `copy`. Other uncommitted work in them takes part in the run.
- The evidence is as trustworthy as the digest you compare it with. Take the digest from the audit log, not from the evidence directory.
- It checks new content for a file. A proposal to delete a file gets `UNKNOWN`.
- Packages from `node_modules` are available only when `copy` lists that directory.

From the Certal checkout, run the scenarios with real test files.

```sh
node --test core/tests/witness.reference.test.ts core/tests/witness.evidence.test.ts
```
