# Contributing

## Before you open a pull request

```bash
npm ci
npm run build
npm run check:all
```

`check:all` runs the structure check, the linter, the type check, the tests, the mutants and the formal gate. The formal gate needs Lean 4.34.0, either from `elan` (`CERTAL_LEAN_RUNNER=local`) or from a local Docker image named by `CERTAL_LEAN_IMAGE`. Without Lean, run `npm run check` and say so in the pull request. CI runs the formal gate on every pull request.

### Windows helper

Run `npm run build` before testing a Windows checkout and after changing `core/adapters/windows/WitnessJob.cs`. The build calls the .NET Framework 4.x C# compiler on Windows. To build just the helper use `npm run build:windows`. The generated executable and its build record stay out of Git. An installed package needs no build step.

CI compiles the helper on a separate machine before the first Windows command. The Windows tests and Ubuntu packaging job in CI use the same artifact ID and check its SHA-256 against the compiler job output. The stability workflow builds its own artifact and checks it on three fresh Windows runners.

A POSIX checkout can build and test the JavaScript without the helper. To produce a complete npm archive on POSIX, place the trusted Windows build's `WitnessJob.exe` and `WitnessJob.build.json` in `core/adapters/windows/`, set `EXPECTED_HELPER_SHA256` to the executable digest from that build, then run `npm pack`. The prepack check requires the helper and verifies both source and binary digests.

## Rules

1. **The kernel and the model change together.** Every file in `core/kernel/` has a counterpart in `formal/CertalKernel/`. A change in kernel behaviour needs the same change in the Lean model, and the conformance vectors must still agree on every vector.
2. **A fix starts with a failing test.** Add the test that shows the problem, see it fail, then change the code.
3. **A new rule gets a mutant.** When a test protects a rule, add a mutant to `core/tests/probe.mutations.ts` that breaks the rule, and name the test that must fail.
4. **Imports go one way:** `kernel → runtime → adapters → mcp → cli → tests`. The kernel has no I/O, no clock and no randomness.
5. **No runtime dependencies.** Only `node:*` built-ins.
6. **A new file at the top level** goes into `TOP_LEVEL` in `tools/check-structure.mjs` and into `docs/DESIGN.md`.
7. **A new module in `core/`** gets a row and a column in a level 2 matrix of `docs/DESIGN.md` and an entry in `MODULE_MATRICES` in `tools/check-structure.mjs`. A module may import another one only where its matrix has `X`, below the diagonal.
8. **State the limits.** When a change cannot guarantee something, say so in the README section that covers it.

## Layout

[docs/DESIGN.md](docs/DESIGN.md) describes the structure and why it has this shape. [core/README.md](core/README.md) and [formal/README.md](formal/README.md) list the modules.

## Security issues

Do not open a public issue for a vulnerability. See [SECURITY.md](SECURITY.md).
