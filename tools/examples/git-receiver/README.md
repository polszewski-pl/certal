# Promote one reviewed commit in a local bare Git repository

The receiver advances only refs/heads/main. A reviewer seals a Stopbar report for one base commit, target commit, target tree, repository, scope and policy version. Certal can then propose that exact change, require approval and send the effect through its outbox.

## Run the example tests

From the Certal checkout with Node 24 and Git installed, run the following command. The fixtures use Git's files backend for ref locks and reflogs.

~~~sh
node --test core/tests/git-receiver-policy.test.ts core/tests/git-receiver.test.ts core/tests/git-receiver-e2e.test.ts
~~~

The tests build temporary local Git histories and use synthetic Stopbar reports. They cover competing writers, stale or mismatched reviews and failed ref transactions. The SDK test drops the reply after Git accepts a change. It closes the runtime, reopens SQLite and checks that the worker only reads the receipt. A separate caller then repeats the original request. The test checks the Git reflog for a second update. These tests run without Stopbar or an MCP session.

## Prepare a review

**Upgrade from 0.6.0.** Supply the absolute path to the operator's Git executable after the policy version in
the seal command and all four manifest commands. Use the same binary for every phase. On Windows, an example
is `C:/Program Files/Git/cmd/git.exe`. The service operator must control the executable, its directory,
the manifest and the repository configuration. Never take the executable from a proposal. Drain outstanding
deliveries with their original receiver before switching versions.

The receiver refuses custom hooks paths, configured hooks, configuration includes, per-worktree configuration,
file system monitors, symbolic main refs and non-sample entries in the hooks directory. Only regular
`.sample` files may remain there. Use a fresh dedicated bare repository if your normal repository needs
these settings. The receiver restricts the child environment and disables transaction hooks per invocation.
It does not change the operator's Git settings. Missing or invalid executable paths return
`INVALID_GIT_EXECUTABLE`. An unsupported repository policy returns `UNSUPPORTED_GIT_POLICY`.

Use a dedicated bare repository with a direct main ref, complete local objects, standard Git configuration and no hooks. Load the base and candidate commits in advance. Use a separate, operator-controlled reviews directory outside both repositories. The reviewer writes there. Give the receiver read access and keep the agent away from both the directory and the bare repository. Run the receiver as a trusted service identity with permission to update refs. The example itself does not provision isolation.

1. In a separate Stopbar checkout at the target commit, run the configured build and full tests through Stopbar. Produce a fresh **stopbar attest --format json** report after both succeed.
2. Run the following command as the reviewer, with the full report on standard input. Supply full lowercase Git object IDs. Substitute absolute paths for the example paths throughout. On Windows, use paths such as C:/pilot/main.git in JSON. Use a byte-preserving pipeline or a UTF-8 file.

~~~sh
node /opt/certal/tools/examples/git-receiver/seal.mjs /srv/main.git project /srv/reviews v1 /usr/bin/git "$BASE" "$TARGET" < report.json
~~~

The command checks the Stopbar decision, journal status, build and test results, HEAD and tree. It rebuilds the Stopbar snapshot hash from the target's recursive index entries in Git order. Each entry contributes its octal mode, a space, object ID, another space, UTF-8 path and NUL. The target must descend from the current base. A successful command creates one review file and prints a JSON object with **base**, **target**, **tree** and **review**. The final field is SHA-256 of the review file bytes.

A digest identifies bytes. The reviewer must control the Stopbar process, report source, project configuration and command versions. A fabricated report supplied by an agent is insufficient evidence. Record the report separately for auditing. Bump v1 in both the manifest and seal command whenever the authorization policy changes. Old reviews remain valid under their original policy while main still points to their base.

## Wire Certal

Use a dedicated project's manifest. Supply absolute paths to Node and the installed scripts. On Windows use the full node.exe path. The scope has no paths because main is a logical object. The receiver accepts one operation for that branch.

The default autonomy policy starts a new tool in SHADOW and blocks external effects. For a live promotion use a tool that has reached APPROVAL or AUTO. The isolated SDK test uses the quickstart policy with the autonomy ladder off. It still requires a signed approval for each irreversible change.

~~~json
{
  "version":1,
  "profile":"custom",
  "policy": {"requiredWitnessStages":["L0"]},
  "scopes": [{"id":"project","classId":"branch","paths":[]}],
  "tools": {
    "promote": {
      "reversibility":"IRREVERSIBLE",
      "supportsCas":false,
      "preflightCommand":["/usr/bin/node","/opt/certal/tools/examples/git-receiver/receiver.mjs","preflight","/srv/main.git","project","/srv/reviews","v1","/usr/bin/git"],
      "deliverCommand":["/usr/bin/node","/opt/certal/tools/examples/git-receiver/receiver.mjs","deliver","/srv/main.git","project","/srv/reviews","v1","/usr/bin/git"],
      "reconcileCommand":["/usr/bin/node","/opt/certal/tools/examples/git-receiver/receiver.mjs","reconcile","/srv/main.git","project","/srv/reviews","v1","/usr/bin/git"]
    }
  },
  "witness": {
    "L0": {
      "command":["/usr/bin/node","/opt/certal/tools/examples/git-receiver/receiver.mjs","witness","/srv/main.git","project","/srv/reviews","v1","/usr/bin/git"],
      "resultMode":"json-v1",
      "budgetCpuMs":15000,
      "requireNearMiss":false
    }
  }
}
~~~

In Certal, **supportsCas** declares support for automatic compensation. Leave it false because the receiver cannot undo a promotion. Git still applies the expected-old-SHA check on every forward write.

Acquire the project scope and use the promote tool. In **certal_propose_batch**, supply one entry in ops. Replace TARGET with the target SHA and replace the entire payload with the output of seal.mjs. Use a unique effect key per promotion.

~~~json
{
  "objectId":"main",
  "field":"head",
  "value":"TARGET",
  "effect":{
    "key":"promotion-001",
    "payload":{"base":"BASE","target":"TARGET","tree":"TREE","review":"REVIEW"}
  }
}
~~~

The first operation may initialize an empty Certal slot. Later operations must start at its recorded head. The witness checks both the operation and its effect and returns a structured verdict bound to Certal's verification attempt. Certal's input snapshot describes its own state. The separate Stopbar digest measures checkout contents. A successful witness still requires operator approval for this irreversible action.

## Interpret results

Before a new write, the witness, preflight and delivery each check the review, scope, policy and current branch. They recompute the Stopbar snapshot from the target tree. One Git transaction advances main from the expected old SHA and creates a receipt under refs/certal/receipts/. Its name is SHA-256 of the effect key. Git stores the receipt as a blob. Keep these refs, the reviewed objects and the original receiver configuration throughout recovery.

| Observation | Result |
| --- | --- |
| The transaction succeeds or the exact receipt exists and its target is in main's history | APPLIED, exit 0 |
| Scope or review mismatch, stale base before the send, or key bound to a different delivery | REFUSED, exit 2 with a reason code |
| Missing proof during reconciliation, lock contention without proof, unreadable state or a timeout | UNKNOWN, exit 1 or a transport timeout |

After a lost reply, reconcile the original record. Reconciliation only reads Git. A matching branch tip alone cannot prove delivery. A later fast-forward retains proof. A rewritten branch, discarded receipt or interrupted update can require manual investigation. Do not retry an uncertain effect with a new key.

Git ref locks guard the compare-and-swap, but readers can see a transaction in progress. Git and Certal commit separately. The receiver cannot roll back automatically or push to a remote. Another privileged writer could reset main to the same SHA.
