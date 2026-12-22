# A Stopbar receipt as a Certal witness

The published pair is **Stopbar 1.6.1** and **Certal 0.6.4**. The packages remain independent. Stopbar reports whether the build and full test suite passed on the current checkout. Certal can record a review of that exact snapshot without sending an external effect.

[CI](../.github/workflows/ci.yml) checks the released pair and the current Certal build against the same published Stopbar on Windows and Ubuntu. The [pair test](../tools/check-stopbar-pair.mjs) verifies package hashes, runs both gates in a temporary Git repository, finalizes a review and recovers its receipt after restart. It then rejects an unrelated hash and an edit made after the last test. The original batch remains the only committed review.

## Evidence v1

| Field | Stopbar attest | Certal batch status |
|---|---|---|
| version | 1 | 1 |
| tool and toolVersion | Stopbar CLI producing the report | Certal runtime reporting the receipt |
| operationId | Journal and observed tree identifier | Batch ID |
| inputHash | Observed tree snapshot | Domain-separated canonical hash of committed operations |
| decision | Commit eligibility now | Original batch acceptance |
| outcome | PASS, FAIL or UNKNOWN | NONE, PENDING, APPLIED, FAILED or REVERSED |
| scope | Gate outcomes, observed HEAD, counted snapshot and revision | Scope ID, attempt and committed sequence |
| evidenceDigest | SHA-256 of journal bytes | Canonical hash of the receipt, scope and input hash |

Treat the tool name and version as part of the contract. A digest identifies evidence. It does not authenticate the issuing process. Stopbar's snapshot and the Certal witness input snapshot represent different data.

## Running a check

Install both CLIs locally. Start Certal at the root of the Stopbar checkout. Configure the witness before running the build and test gates. Keep runtime state and reports outside the measured tree or ignored by Git. In particular, if Certal stores state under `.certal/`, ignore that directory before the first gate. Otherwise opening Certal can change the snapshot. Merge these declarations into the manifest for a dedicated review tool.

```json
{
  "policy": {"requiredWitnessStages":["L0"]},
  "scopes": [{"id":"review","classId":"snapshot","paths":[]}],
  "tools": {"review":{"reversibility":"REVERSIBLE","supportsCas":false}},
  "witness": {
    "L0": {
      "command":["node","node_modules/certal/tools/stopbar-witness.mjs","node_modules/stopbar/bin/stopbar.mjs"],
      "resultMode":"json-v1",
      "budgetCpuMs":15000,
      "requireNearMiss":false
    }
  }
}
```

1. Run `stopbar run build` and `stopbar run test`. Read `evidence.inputHash` from `stopbar attest --format json`.
2. Acquire the review scope. Propose a single operation through the review tool with `objectId` set to `checkout`, field `snapshot` and the hash as its value. Do not attach an external effect.
3. Certal executes the local CLI again. The witness requires a consistent report, both gates passing, a permitted commit and agreement between the proposed, counted and observed snapshots. A stale report fails. A failed command gives UNKNOWN.
4. Follow the normal approval process. On finalization, retain the compact reply and batch ID. Query `certal_status` with that ID for the full evidence, including after a restart. A review without external delivery reports NONE.

The log records the structured stage result in the witness operation ID after the stage name as `v1:<applicability>:<digest>:<probe-digest>`. A dash means no digest was supplied. The external report digest covers the exact CLI output. Replay uses the logged verdict. It never reruns Stopbar.

This example measures an existing checkout. It neither writes files nor authorizes a later commit on a different tree. Keep the Git hooks installed. A deployment must check its own target revision at the time of application.

## Reproduce the pair check offline

From a trusted Certal source checkout with its locked development dependencies, place these unmodified npm archives in one directory. Keep it outside the checkout.

- [stopbar-1.6.1.tgz](https://registry.npmjs.org/stopbar/-/stopbar-1.6.1.tgz)
- [certal-0.6.4.tgz](https://registry.npmjs.org/certal/-/certal-0.6.4.tgz)
- [gdp-wired-0.60.0.tgz](https://registry.npmjs.org/gdp-wired/-/gdp-wired-0.60.0.tgz)

Set `CERTAL_PAIR_ARCHIVES` to that directory. Use a current Node 24 patch, Git and tar. On Windows, select a trusted CPython 3.14 installation as described in [witness processes](witness-processes.md).

```sh
npm run build
node --test tools/check-stopbar-pair.mjs
```

The check compares each archive with its pinned SHA-256 before extraction and runs no package install scripts. Expect both tests to pass. The test disables the autonomy ladder only in its disposable review fixture, which has no external effect. Keep normal approvals in your own project.
