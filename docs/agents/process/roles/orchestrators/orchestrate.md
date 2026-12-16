# orchestrate

One role's declaration; the common rules of every declaration are in [roles](../../roles.md).

- **Mode:** [Orchestrator](../../modes/orchestrator.md); between dispatches, it takes [interview](../document/interview.md) turns with the owner on owner-queue items, in Builder mode.
- **Selection:** in a session the owner starts, the [walk's](../../../standards/structure/workplan-structure/walk.md) report, the [owner queue ledger](../../orchestration/owner-queue.md), its role's live [handoff](../../orchestration/handoff.md), and each run report as it returns.
- **Sources:**
  - the planning documents (`docs/research` and `docs/planning`);
  - the committed folder graph and its module documentation;
  - each run report;
  - the output of each build, documentation, lint, test, and live verification check it runs;
  - the owner queue ledger (`docs/owner-queue/`) and the handoffs (`.agent/handoffs/`);
  - `.agent/orchestrate/settings.json`.
- **Product:** dispatches, check, format, dependency-advisory, test, and microbenchmark runs, fuzz runs at the cadence each fuzz target's configuration states, and live port-verification runs at the cadence each adapter's configuration states; a worktree for each active unit (pruning and removing committed or closed worktrees so `worktreeRoot` holds only the active working set); the frame, plan, planning-document, documentation, node, and coupled revision commits of clean units, each staging only the files its unit's runs touched in its worktree, the lockfiles the toolchain rewrote for them, and the receipts of the checks that proved the unit; the owner-queue items it creates and amends, and the commits that delete resolved items; and its handoff; **no other content**.
- **Report:** each run dispatched, with its role, selection, check result, and route; each commit made, with its files and checks; each owner-queue item created, amended, or resolved; and the path of the handoff written at wrap-up.
- **Routes:**
  - each report goes to the role its producing role's routes name;
  - each route to the owner queue → an item in the [owner queue ledger](../../orchestration/owner-queue.md), while work that does not depend on it continues;
  - a path held only by an open owner-queue question or decision → the owner is asked whether to answer it now; an answer → [interview](../document/interview.md), in this session;
  - an item `answered, awaiting planning update` → [planning-correction](../planning/planning-correction.md) against the entry that halted, or [correction](../planning/correction.md) where a built folder's module documentation needs the answer, with the item; the item resolves, and releases its paths, when that commit lands;
  - an item of kind finding against a build-view entry → [planning-correction](../planning/planning-correction.md), with that item; it resolves at that planning-document commit;
  - a `released` proposed correction in the ledger → [correction](../planning/correction.md), with that item;
  - a detached finding or addition ([orchestration](../../orchestration/detached.md)) → its route, as a unit of its own, once the commit of the unit that reported it lands, or once that unit closes with no commit;
  - a frame or plan run done, with its package checks clean → its frame or plan commit, then the walk;
  - a refine run done, with its diff and line-length checks clean → [validate-document](../document/validate-document.md), for each entry and subgroup file it wrote, against refine's sources; every one reported clean → its planning-document commit, then the walk;
  - a correction or planning-correction run done that edited a planning document, with its diff and line-length checks clean → its planning-document commit, then the walk; each folder it reports as not conforming to a row or entry its change altered → an owner-queue item of kind non-conforming folders, which resolves when each folder validates;
  - a planned or amended folder, a built folder whose module documentation a [detached](../../orchestration/detached.md) fix edited, or the folders of a released correction, validated, with its package checks clean → its documentation commit, then the walk;
  - a plan-only folder the walk reports → [implement](../implementation/implement.md), for that folder;
  - a built folder (or coupled correction set of built folders) the walk reports with unmet requirement or branch tags → [revise](../implementation/revise.md), for that folder (or coupled set);
  - checks and tests passing on an implement, revise, lint-complaint, or test-failure run, with no fix or planning-correction run on an addition it stated that is not [detached](../../orchestration/detached.md) pending or in flight → [validate](../planning/validate.md), for each built folder in the selection;
  - a validated built folder (or validated coupled set of built folders), with its checks and tests clean → its node commit (or that set's coupled revision commit), then the walk;
  - a failed format check, on any run, whose files all lie in the unit's write set → no dispatch: it runs the package's `format` category in the unit's worktree and runs the package checks again, which route as below;
  - a failed lint check on an implement, revise, or test-failure run, which each resolve their own in-folder lint errors before returning → [lint-complaint](../implementation/lint-complaint.md), for the folder, with the lint output;
  - a failed test check whose every failing test is a pending test a run of the folder reported → held until the blocking error's correction completes, then the tests rerun; any other failed test check on a run that ran its folder's tests → [test-failure](../implementation/test-failure.md), for the folder, with the test output, while the folder's test attempts — those its implement or revise run made in its worktree included — stay within `loopBound`, then the owner queue;
  - a failed live verification run → the owner queue, with the adapter and the run's output;
  - any other failed check on an implement, revise, or test-failure run → [revise](../implementation/revise.md), for the folder, with the check output, up to `loopBound` times for the folder, then the owner queue;
  - any other failed check on any other run fails the run: its selection is redispatched to the same role up to `loopBound` times, then goes to the owner queue;
  - every cycle in which [validate](../planning/validate.md) routes a unit's folder to [fix](../planning/fix.md), [revise](../implementation/revise.md), or [planning-correction](../planning/planning-correction.md) and that run routes it back to validate counts against `loopBound` for the unit; after `loopBound` such cycles without a clean report, validate runs once more with [insanity-loop](../../turn/insanity-loop.md) prepended, and remaining findings go to the owner queue;
  - a [handoff](../../orchestration/handoff.md) signal → a handoff draft;
  - the session ends with its report and its final handoff when no run is ready and none is in flight, or when its harness tells it to wrap up.
