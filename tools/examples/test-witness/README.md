# Require a test that really ran

An exit code of 0 does not show that a test ran. `node --test` answers 0 for a file without tests, for a skipped test and for code that ends the process early. This witness reads a report of the run and passes a change only when every declared test ran and passed.

| Verdict | When |
| --- | --- |
| `PASS` | Every required test ran and passed, and nothing else in the run failed |
| `FAIL` | An assertion failed |
| `UNKNOWN` | A required test is missing, skipped, `todo` or ambiguous, a test broke without a failed assertion, the time ran out, or the report is absent, cut, inconsistent or from another run |

Certal accepts only `PASS`. `FAIL` means that a test showed a wrong answer. `UNKNOWN` means that nothing was shown, also when the change itself throws a `TypeError`. Both reject the batch and count toward the failures in a row that halt a task.

## Set it up

It needs Node 24 or newer and no packages. Copy [witness.mjs](witness.mjs), [judge.mjs](judge.mjs) and [report.mjs](report.mjs) into one directory, here `witness/`. The operator owns that directory, the configuration, the checks and the known bad version. Keep them out of every scope that an agent may write.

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
  "knownBad": "known-bad"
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

The reason of each verdict is the first word on stderr, such as `REQUIRED_TEST_NOT_RUN`. `evidenceDigest` is the SHA-256 of the report. The witness does not keep the report.

## Limits

- The tests load the change in their own process. They find mistakes. Code that wants to deceive can forge test results or read files of the same user. Run untrusted code in a container or under another account.
- The witness deletes nothing in your project and does not check the files listed in `copy`. Other uncommitted work in them takes part in the run.
- It checks new content for a file. A proposal to delete a file gets `UNKNOWN`.
- Packages from `node_modules` are available only when `copy` lists that directory.

From the Certal checkout, run the scenarios with real test files.

```sh
node --test core/tests/witness.reference.test.ts
```
