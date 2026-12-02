# Security

## Supported versions

The latest release on npm gets security fixes. There are no maintenance branches for older versions.

## Scope

In scope:

- The kernel accepts an event that breaks one of its laws (see [docs/DESIGN.md](docs/DESIGN.md), "Kernel laws").
- An agent that talks to the MCP gate does something that belongs to the operator: approves, undoes, halts, resets, changes a pin, or acts as another agent.
- An agent with a lease on one scope changes an object of another scope.
- A subdirectory manifest relaxes what a parent manifest declares.
- A forged or replayed approval token or operator command is accepted.
- `certal verify --offline` passes a log whose entries were changed.
- A declared command outlives its time limit, or a path in a manifest or a request leaves the project directory.

Out of scope, because the design does not claim it:

- A process that runs as the operator's own user and reads the operator key or the state directory. Certal separates objects and ports, not operating system users.
- The file watcher treats a file written without a batch as a human edit. This is a documented limit of the watcher.
- A log that was rewritten from the first entry. The audit shows that a database is consistent with itself. Compare the last entry hash with a value kept elsewhere.
- The commands that a manifest declares. Certal runs them as written.

## Reporting

Report a vulnerability privately through GitHub: open the **Security** tab of the repository and choose **Report a vulnerability**. Do not open a public issue for it.

Include the version, a minimal manifest or event sequence that shows the problem, and what you expected instead.

## What to expect

- An answer within 7 days that says whether the report is accepted.
- A fix or a documented limit within 90 days of an accepted report, sooner for an issue that lets an agent bypass a pin, an approval or the trust boundary.
- Credit in the changelog, unless you ask not to be named.
