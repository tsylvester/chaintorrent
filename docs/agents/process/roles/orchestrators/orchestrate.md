# orchestrate

One role's declaration; the common rules of every declaration are in [roles](../../roles.md).

- **Mode:** [Orchestrator](../../modes/orchestrator.md).
- **Selection:** in a session the owner starts, the [walk's](../../../standards/structure/workplan-structure/walk.md) report, and each run report as it returns.
- **Sources:**
  - the planning documents (`docs/research` and `docs/planning`);
  - the committed folder graph and its module documentation;
  - each run report;
  - the output of each build, documentation, lint, test, and live verification check it runs;
  - `.agent/orchestrate/settings.json`.
- **Product:** dispatches, check, dependency-advisory, test, and microbenchmark runs, fuzz runs at the cadence each fuzz target's configuration states, and live port-verification runs at the cadence each adapter's configuration states; a worktree for each active unit (pruning and removing committed or closed worktrees so `worktreeRoot` holds only the active working set); and the frame, plan, planning-document, documentation, node, and coupled revision commits of clean units, each staging only the files its unit's runs touched in its worktree, the lockfiles the toolchain rewrote for them, and the receipts of the checks that proved the unit; **no other content**.
- **Report:** each run dispatched, with its role, selection, check result, and route; each commit made, with its files and checks; and the owner queue, each item with the run that produced it and its report. Conclude with a brief handoff (no more than 1000 chars) that the user can optionally paste to the next orchestration agent that affirms your understanding of what was completed on your turn, and what believe is ready to be completed on the next turn. 
- **Routes:**
  - each report goes to the role its producing role's routes name;
  - a detached finding or addition ([orchestration](../../orchestration/detached.md)) → its route, as a unit of its own, once the commit of the unit that reported it lands, or once that unit closes with no commit;
  - a discovery report goes to the owner queue, while work that does not depend on it continues;
  - a frame or plan run done, with its package checks clean → its frame or plan commit, then the walk;
  - a refine, correction, or planning-correction run done that edited a planning document, with its diff and line-length checks clean → its planning-document commit, then the walk;
  - a planned or amended folder, a built folder whose module documentation a [detached](../../orchestration/detached.md) fix edited, or the folders of a released correction, validated, with its package checks clean → its documentation commit, then the walk;
  - a plan-only folder the walk reports → [implement](../implementation/implement.md), for that folder;
  - a built folder (or coupled correction set of built folders) the walk reports with unmet requirement or branch tags → [revise](../implementation/revise.md), for that folder (or coupled set);
  - checks and tests passing on an implement, revise, lint-complaint, or test-failure run, with no fix or planning-correction run on an addition it stated that is not [detached](../../orchestration/detached.md) pending or in flight → [validate](../planning/validate.md), for each built folder in the selection;
  - a validated built folder (or validated coupled set of built folders), with its checks and tests clean → its node commit (or that set's coupled revision commit), then the walk;
  - a failed lint check on an implement, revise, or test-failure run → [lint-complaint](../implementation/lint-complaint.md), for the folder, with the lint output;
  - a failed test check whose every failing test is a pending test the folder's test-failure run reported → held until the blocking error's correction completes, then the tests rerun; any other failed test check → [test-failure](../implementation/test-failure.md), for the folder, with the test output, up to `loopBound` times for the folder, then the owner queue;
  - a failed live verification run → the owner queue, with the adapter and the run's output;
  - any other failed check on an implement, revise, or test-failure run → [revise](../implementation/revise.md), for the folder, with the check output, up to `loopBound` times for the folder, then the owner queue;
  - any other failed check on any other run fails the run: its selection is redispatched to the same role up to `loopBound` times, then goes to the owner queue;
  - the session ends with its report when no run is ready and none is in flight, or when its harness tells it to wrap up.
