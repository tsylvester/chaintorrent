# Test cost

Part of [Tests](../tests.md).

Every test finishes inside a fixed time and memory budget, waits on nothing but the work it drives, and leaves nothing running when it ends. A test that breaks its budget, does not finish, or is killed at the memory cap is defective even when every assertion passes. The resource bounds each test places on the code under test are owned by [shared standards](shared-standards.md) ("Bounded resource access"); this file owns what a test itself may cost.

## Budgets

- `.agent/orchestrate/settings.json` names the per-test time budget (`testBudgets.perTestSeconds`), the per-test peak-memory budget (`testBudgets.peakMemoryMiB`), and the memory cap (`testBudgets.memoryCapMiB`). The settings hold the values; no other file restates them. The time limit at which the test runner ends a test that does not finish is the owner's, in the test runner's configuration, and lies above the time budget.
- The budgets apply to each test on its own, measured in its own process. Time is wall-clock time from the test's start to its end; memory is the peak memory of the test's process and every process it starts.
- The memory cap ends a test the moment it is reached, so a runaway test fails alone instead of exhausting the machine and the orchestration with it.

## What a test may not cost

- **No waiting on real time.** A test never sleeps, polls against the wall clock, or uses a timeout as a way to let other work catch up. Time the code under test reads comes from the clock port substitute ([port substitutes](../mocks/port-substitutes.md)), and the test advances it ([deterministic core](../../best-practices/resources-and-lifecycle/deterministic-core.md)). A test that waits for concurrent work waits on that work's completion signal: a joined handle, a received message, or an awaited future.
- **No live outside work.** A test reaches the clock, entropy, the file system, and outside services only through port substitutes. A live service is reached only by out-of-band port verification ([port verification](../scopes/integration/port-verification.md)) and story tests ([end-to-end test](../scopes/e2e.md)), never by a package's test run.
- **Nothing left running.** Every thread, task, child process, and handle a test starts is joined, cancelled, or closed before the test ends, on its failure and panic paths too, by a guard dropped in Rust or a `finally` or `using` disposal in TypeScript ([orderly lifecycle](../../best-practices/resources-and-lifecycle/orderly-lifecycle.md)). Work still running, or a handle still open, after the test returns is a leak, and a leak fails the test.
- **No blocking where it cannot finish.** Nothing a test drives blocks inside a future, and locks are taken in one order, so no test can deadlock ([safe concurrency](../../best-practices/resources-and-lifecycle/safe-concurrency.md)).

## Making a test cheaper keeps everything it proves

A cost remedy changes how a test or the code under test does its work, never what the test proves ([fidelity](../../../process/turn/fidelity.md#refactors-preserve-behavior)). It never:

- deletes, skips, or ignores a test, or moves it out of the package's test run;
- removes or weakens an assertion, a case, a branch, or a `Covers:` tag;
- lowers a generator's sample count below what its product form declares ([product form builders](../mocks/product-form-generators.md)); each sample is made cheaper instead;
- raises a budget, a timeout, or a test's share of the test threads.

Where the cost lies in the implementation, the implementation is corrected, and a hot path carries a microbenchmark that proves the change. A remedy that needs a change to the folder's interface or branch contract, such as a clock port the interface does not yet take, is a discovery for the folder's module documentation, not an edit to the test ([discovery-halt](../../../process/turn/discovery-halt.md)).

## Exceptions are the owner's

- A test whose cost is inherent to the requirement it proves, such as a bounded input as large as the requirement names, may run under a raised budget or a larger share of the test threads only by the owner's decision.
- A raised budget exists only as an entry of `testBudgets.exceptions` in `.agent/orchestrate/settings.json`, keyed by the test's name as the measuring receipt shows it, holding the raised `perTestSeconds` or `peakMemoryMiB` and, under `requirement`, the requirement tag that makes the cost inherent. A larger share of the test threads, or a longer time limit, exists only as an override for that test in the workspace's test-runner configuration. Only the owner writes either file.
- No agent adds, widens, or relies on an exception the settings or the configuration do not hold. A test that needs one is reported to the owner queue with its measurements and the requirement tag.

## Evidence

- A cost defect's evidence is the measurement of the named test: its time, its peak memory, its termination at the time limit or the memory cap, or the leak the test runner reports. Reading the code or estimating its cost is not evidence.
- A cost remedy is proven by the same measurement of the same test, now inside its budget, with every test in the folder still passing and every test, assertion, and `Covers:` tag the folder held before still held.
