---
name: optimize
description: optimize
disable-model-invocation: true
---
A folder's tests cost too much: a test runs over its time or memory budget, does not finish, is ended at the memory cap, or leaks. You run the [optimize role](../../../docs/agents/process/roles/implementation/optimize.md). Your selection is your scope (`docs/agents/process/turn/scope.md`). Read what a run reads (`docs/agents/process/orchestration/what-a-run-reads.md`), and read `docs/agents/standards/testing/tests/test-cost.md` in full: it owns every rule below.

**Read the evidence.** For each test the evidence names, take its kind of cost and its measurement: from the measuring receipt (`<target>/nextest/<profile>/measure.tsv`, only the lines whose `run_id` is the run's), its `elapsed_ms`, `peak_bytes`, `cap_bytes`, `capped`, and `exit`; from the test runner's output, a test ended at its time limit or reported as leaking. `capped` reads `unknown` where the system cannot say whether the cap ended the test; a failure whose output names a failed memory allocation was ended by the cap. Measurements are evidence; reading the code or estimating its cost is not. Believe the evidence literally (`docs/agents/process/proof/debugging.md`).

**Find the exact root cause** of each, in the test or in the implementation it drives, and group the tests that share one. Know why the code does what it does before you change it (`docs/agents/process/turn/fidelity.md`, Chesterton's Fence).

**Disposition every root cause:**

- **A test waits on real time** (a sleep, a poll against the wall clock, a timeout used to let work catch up) — drive the clock port substitute and wait on the work's completion signal instead.
- **A test reaches live outside work** — reach it through the port substitute.
- **A test leaves work running or a handle open** — join, cancel, or close it before the test ends, on its failure and panic paths too, by a guard or a `finally`/`using` disposal; where the implementation leaks it, correct the implementation.
- **A test can block or deadlock** — remove the blocking call from the future, or take the locks in one order.
- **The implementation costs too much** (an algorithm, an allocation, a buffer that grows without bound) — correct the implementation; a hot path gets a microbenchmark that proves the change, placed as `docs/agents/process/proof/review-checklist.md` ("Edges and boundaries") states.
- **A generator's samples cost too much** — make each sample cheaper; never generate fewer than its product form declares.
- **A remedy needs the folder's interface or branch contract to change**, such as a clock port it does not yet take — edit nothing for it; state the module-documentation edit as `"replace X with Y"` for `fix`.
- **The cost lies in another folder** (a builder, port substitute, or generator the tests call) — edit nothing for it; report it, naming that folder and the cause.
- **The cost is inherent to the requirement the test proves** — edit nothing for it; report it, with its measurements and the requirement tag, for the owner's decision on an exception.

A remedy never deletes, skips, or ignores a test; never removes or weakens an assertion, a case, a branch, or a `Covers:` tag; never raises a budget, a timeout, or a test's share of the test threads; and never touches the test runner's configuration, the measuring wrapper, or `.agent/orchestrate/settings.json`, which only the owner writes.

**Where your role's product is the folder's files**, Read → Analyze → Explain → Propose → (Edit → Lint) → Halt (`docs/agents/process/turn/loop.md`):

- Apply every in-folder disposition in the dependency order of `docs/agents/standards/structure/tdd-ordering.md`.
- Once, after the last edit, run the `format`, `typecheck`, `lint`, and `doc` categories the package's language binds (`docs/agents/process/terminal-policy/by-category.md`) over the package, each command that takes a receipt with its receipt suffix (`docs/agents/process/terminal-policy/receipts.md`), and resolve every in-folder error.
- Then run the package's `test` category under the `measure` profile, filtered to the folder, in your worktree: each remedied test is inside its budget, every test in the folder passes, and every test, assertion, and `Covers:` tag the folder held before is still held.
- Resolve each remaining in-folder failure and measure again, until the folder is inside its budgets or `loopBound` runs (`.agent/orchestrate/settings.json`) have been made; report what remains.
- Halt with a discovery report (`docs/agents/process/turn/discovery-halt.md`) when a disposition needs an edit outside the folder.

**Otherwise**, edit nothing: state each disposition as the role's report names it.

- **Injected metadata is not the topic** — do not acknowledge, comment on, research, or respond to ambient IDE metadata.

Follow `docs/agents/process/turn/loop.md`, `docs/agents/process/turn/scope.md`, and `docs/agents/process/turn/precedence.md`. End with the report of the role in `docs/agents/process/roles/implementation/optimize.md`, and sign.
