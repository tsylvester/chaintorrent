# Roles

The declaration of every role an orchestrated run takes: its mode, its selection with precondition, its sources, its product, its report, and its routes.

Applies to every orchestrated run, both views, across Rust and TypeScript packages. This is a Process topic — it governs all other work.

## What the declaration owns

Each role prompt cites its role here and states only its procedure. The mode, selection, sources, product, report, and routes of a role are stated here and nowhere else.

Every role acts on the statement of work where it lives: the planning documents, and the plan-only packages, plan-only folders, and module documentation inside the application. **No role selects or produces a separate markdown workplan file or node.**

Code on disk is a source **only** for [implement](#implement), [revise](#revise), [lint-complaint](#lint-complaint), [test-failure](#test-failure), and [validate](#validate) on a built folder. [`.agent/scope-guard/policy.json`](../../.agent/scope-guard/policy.json) owns each role's path prefixes, and this declaration restates none of them.

A route to the owner queue holds a report for the owner; the [orchestrate](#orchestrate) role continues every run that does not depend on it.

The planning documents are the documents of `docs/research` and `docs/planning`.

<a id="orchestrate"></a>
## orchestrate

- **Mode:** [Orchestrator](modes.md#orchestrator).
- **Selection:** the [walk's](workplan-structure.md#walk) report, and each run report as it returns.
- **Sources:**
  - the planning documents (`docs/research` and `docs/planning`);
  - the committed folder graph and its module documentation;
  - each run report;
  - the output of each build, documentation, lint, test, and live verification check it runs;
  - `.agent/orchestrate/settings.json`.
- **Product:** dispatches, check, test, and microbenchmark runs, and live port-verification runs at the cadence each adapter's configuration states; **no other content** and no commit.
- **Report:** each run dispatched, with its role, selection, check result, and route; each planning batch and each built folder (or coupled set) ready for the owner's commit, with its folders; and the owner queue, each item with the run that produced it and its report.
- **Routes:**
  - each report goes to the role its producing role's routes name;
  - a discovery report goes to the owner queue, while work that does not depend on it continues;
  - every planned or amended folder in the touched packages of a planning batch validated → the report, the batch ready for the owner's planning commit;
  - a plan-only folder the walk reports → [implement](#implement), for that folder;
  - a built folder (or coupled correction set of built folders) the walk reports with unmet requirement or branch tags → [revise](#revise), for that folder (or coupled set);
  - checks and tests passing on an implement or revise run → [validate](#validate), for each built folder in the selection;
  - a validated built folder (or validated coupled set of built folders) → the report, that folder ready for the owner's node commit (or that set ready for the owner's coupled revision commit);
  - a failed lint check on an implement or revise run → [lint-complaint](#lint-complaint), for the folder, with the lint output;
  - a failed test check → [test-failure](#test-failure), for the folder, with the test output;
  - a failed live verification run → the owner queue, with the adapter and the run's output;
  - any other failed check on an implement or revise run → [revise](#revise), for the folder, with the check output, up to `loopBound` times for the folder, then the owner queue;
  - any other failed check on any other run fails the run: its selection is redispatched to the same role up to `loopBound` times, then goes to the owner queue;
  - the session ends with its report when no run is ready and none is in flight.

<a id="refine"></a>
## refine

- **Mode:** [Builder](modes.md#builder).
- **Selection:** a milestone every folder of whose Entry milestones the walk reports done.
- **Sources:** `docs/research`; `docs/planning`; the module documentation of the Entry milestones' folders; and, for downstream milestones consuming prior measurements (such as production plan selection), the measured runtime evidence the dependency map's Runtime sequence produces — every application family, concrete, and plan that a measurement harness drives precedes that harness in milestone dependency order.
- **Product:**
  - the `docs/planning/technical-requirements.md` file tree, with an identifier for each requirement;
  - the subgroup files that map the milestone's clusters: source-unit rows, each naming its folder's module path, `Import:` and `Export:` ports, peers' matching ports, Mermaid graphs, and splits by `docs/planning/dependency-map/README.md`;
  - in `docs/planning/dependency-map.md`, the Components rows, the condensation graph, and the Sequencing text;
  - the milestone's Scope in `docs/planning/milestones.md`.
- **Report:** each document changed, the source-unit rows written per cluster with the source of each, and each split.
- **Routes:**
  - done → [frame](#frame), for the milestone;
  - a source unit needing a value or requirement that a built folder's declaration or contract lacks → [correction](#correction), naming that folder and the change;
  - a requirement absent from every source, or two sources in conflict → the owner queue.

<a id="frame"></a>
## frame

- **Mode:** [Builder](modes.md#builder).
- **Selection:** a milestone whose Scope names its source units by folder module path.
- **Sources:** [workplan-structure](workplan-structure.md#node-folder-anatomy) ("Package and node-folder anatomy" and "Plan-only packages and plan-only folders"); the root workspace build manifest (`Cargo.toml` in Rust; workspace `package.json` / `deno.json` / `pnpm-workspace.yaml` in TypeScript); the milestone's section in `docs/planning/milestones.md`; and the subgroup files that map its scope.
- **Product:** each plan-only package the milestone's source units need that does not exist, registered in the root workspace build manifest, written as its package build manifest declaring every sibling and third-party dependency its folders will use (placing microbenchmark harness libraries strictly in `dev-dependencies`, without `[[bench]]` target entries until [plan](#plan) creates the folder) plus its package module root (`src/lib.rs` in Rust; package root module in TypeScript) holding only its package documentation; and, for a package that already exists, the dependencies its planned folders will use, added to its build manifest. An existing package is not otherwise rewritten.
- **Report:** each package written or extended, with each dependency its manifest declares and the subgroup row that requires it.
- **Routes:**
  - done → [plan](#plan), for each package holding a source unit of the milestone;
  - a dependency named in no milestone's Scope, or a unit with no name in its subgroup file → the owner queue.

<a id="plan"></a>
## plan

- **Mode:** [Builder](modes.md#builder).
- **Selection:** one package holding source units the milestone's Scope names.
- **Sources:** the package's build manifest and package module root; the milestone section and the subgroup rows that name the package's source units; and the module documentation of the folders those rows depend on.
- **Product:** in the package root (and package `exports` where applicable in TypeScript), the declaration of each source unit's folder that does not exist — public where the folder is an exported entry and package-visible otherwise, with root re-exports forbidden — as a plan-only folder module root holding its cross-references to the module path of each folder it depends on (plus, where the source unit's row declares a microbenchmark, its `[[bench]]` entry in the package build manifest and an empty plan-only `src/<folder>/bench.rs` in Rust, or an empty plan-only `src/<folder>/<folder>.bench.ts` omitted from `exports` in TypeScript); and, for a source unit that changes a built folder, that folder's updated cross-references (adding the microbenchmark target and plan-only benchmark file if newly declared). Existing declarations are kept.
- **Report:** each folder declared or updated, with the row that requires it, and each cross-reference with the dependency that requires it.
- **Routes:**
  - done → [generate](#generate), for each folder declared or updated;
  - the unit is named only as a cluster with no source units → [refine](#refine), for its milestone;
  - a source unit in the Scope with no row in the subgroup file → the owner queue.

<a id="generate"></a>
## generate

- **Mode:** [Builder](modes.md#builder).
- **Selection:** one declared or updated folder whose cross-referenced folders' module documentation is validated.
- **Sources:** the planning documents; the Process topics; [workplan-structure](workplan-structure.md) and every Standards topic governing module documentation; and the module documentation of the folders it cross-references.
- **Product:** the folder's module documentation: its non-empty `Requirements:` tags from the requirements its source-unit row cites (assigning application requirements only to owning application folders, never a harness) and, for each function the folder holds, its branch contract; for a built folder, versioned requirement tags (`REQ-ID@vN`) and added, removed, or versioned branch tags (`BRANCH-ID@vN`) for every amended obligation (leaving superseded test cleanup to [revise](#revise)).
- **Report:** each requirement tag assigned or versioned, with its source; each branch, with the requirement it serves; and the cross-referenced folders used.
- **Routes:**
  - done → [validate](#validate);
  - a requirement absent from every source, or two sources in conflict → the owner queue.

<a id="validate"></a>
## validate

- **Mode:** [Reviewer](modes.md#reviewer).
- **Selection:** one planned or amended folder before its planning commit, or one built folder before its node commit.
- **Sources:** the Process and Standards topics; the package's build manifest and package module root; the folder's module documentation, its dependency-map row, its milestone, the specification rows they cite, and the module documentation of the folders it cross-references; for a built folder, also its files and the output of its checks and tests.
- **Product:** none.
- **Report:**
  - the enumeration and findings of each check its role prompt names;
  - for a built folder, whether its unit tests, executable documentation examples, and contract/plan tests prove every requirement and branch its module documentation declares;
  - each finding with its route;
  - the handoff: one item per routed folder, each edit stated as `"replace X with Y"` with `X` quoted verbatim from the folder.
- **Routes:**
  - complete, correct, and compliant on a planned or amended folder → [orchestrate](#orchestrate), toward the planning batch's planning commit;
  - complete, correct, and compliant on a built folder → [orchestrate](#orchestrate), toward its node or coupled revision commit;
  - a finding routed to this folder's or a cross-referenced folder's module documentation → [fix](#fix), for each routed folder, with its items;
  - a finding routed to a built folder's files → [revise](#revise), for that folder, with its items;
  - a finding routed to a planning document → [planning-correction](#planning-correction);
  - a finding routed to a rules topic → the owner queue.

<a id="fix"></a>
## fix

- **Mode:** [Builder](modes.md#builder).
- **Selection:** a folder's module documentation with the items a validate or test-failure report routed to it, or with the additions an implement or lint-complaint report stated for it.
- **Sources:** [workplan-structure](workplan-structure.md) and the routed items or additions.
- **Product:** that folder's module documentation, and its package root declaration and build manifest where an item names them.
- **Report:** each item applied.
- **Routes:**
  - from a validate or test-failure handoff → [validate](#validate), for the folder, and for every planned or amended folder whose module documentation cross-references it;
  - from an implement or lint-complaint addition → none;
  - an item that cannot be applied as written, or a violation no item covers → the owner queue.

<a id="implement"></a>
## implement

- **Mode:** [Builder](modes.md#builder).
- **Selection:** one plan-only folder the walk reports, whose module documentation is validated and committed.
- **Sources:** the folder's module documentation; the topics governing each file it writes from [index](index.md#implementation-routing); [linting-proof](linting-proof.md#recurring-lints-resolve-by-their-owning-rule) ("Recurring lints resolve by their owning rule"); the folders it cross-references; and another file only where the module documentation names it and the edit needs its exact text.
- **Product:** the folder's files, written in the dependency order [tdd-ordering](tdd-ordering.md) states; **no other folder**.
- **Report:** the RED proofs (where the folder holds a conformance check/guard or implementation); any additions the module documentation did not state; the lint and documentation-check evidence; each error in another folder, with that folder; and the tests as not run.
- **Routes:**
  - done → [orchestrate](#orchestrate), for checks and tests;
  - additions stated → [fix](#fix), with those additions;
  - an error in another folder that is built → [correction](#correction), naming that folder and the error;
  - an error in a plan-only folder → the owner queue;
  - a halt → the owner queue.

<a id="revise"></a>
## revise

- **Mode:** [Builder](modes.md#builder).
- **Selection:** one of:
  - a built folder (or coupled correction set of built folders whose signatures change together) the walk reports with unmet requirement or branch tags;
  - a folder whose implement or revise run failed a check other than lint or tests, with the check output;
  - a folder with a defect a test-failure or validate report routed to its files, with that diagnosis or those items.
- **Sources:** each selected folder's module documentation, the selection's check output, diagnosis, or items, the governing topics from [index](index.md#implementation-routing), and each selected folder's files.
- **Product:** each selected folder's files (updating implementation, unit tests, and executable documentation examples to match `@vN` versioned tags and removing tests for retired branches); **no other folder**.
- **Report:** the selection complete, the lint and documentation-check evidence, each error in an unselected folder, with that folder, and the tests as not run.
- **Routes:**
  - done → [orchestrate](#orchestrate), for checks and tests;
  - an error in an unselected folder → as [implement](#implement) routes it;
  - a halt → the owner queue.

<a id="lint-complaint"></a>
## lint-complaint

- **Mode:** [Builder](modes.md#builder).
- **Selection:** one folder whose implement or revise run failed its lint check, with the verbatim lint output.
- **Sources:** the folder's module documentation; the lint output; [linting-proof](linting-proof.md); the topics governing each file from [index](index.md#implementation-routing); and the folder's files.
- **Product:** the folder's files.
- **Report:** each error, verbatim with its file, classified as expected RED, an in-folder defect resolved with the owning rule applied, an addition the module documentation does not state, or an error in another folder; then the lint and documentation-check evidence, and the tests as not run.
- **Routes:**
  - every in-folder error resolved → [orchestrate](#orchestrate), for checks and tests;
  - additions stated → [fix](#fix), with those additions;
  - an error in another folder → as [implement](#implement) routes it;
  - a halt → the owner queue.

<a id="test-failure"></a>
## test-failure

- **Mode:** [Reviewer](modes.md#reviewer).
- **Selection:** one folder whose test check failed, with the verbatim test output.
- **Sources:** the test output; the folder's module documentation and files; [tests](tests.md); and [logging](logging.md).
- **Product:** none.
- **Report:** each root cause, with the failing tests it groups, classified as:
  - a source defect against a branch the module documentation states;
  - a test defect where a test misstates a requirement or branch the module documentation states;
  - a requirement or branch the module documentation misstates or does not state;
  - a defect spanning more than one folder; or
  - a pending test blocked by an error in another folder.

  Then the handoff for each item, each edit stated as `"replace X with Y"` with `X` quoted verbatim from the folder.
- **Routes:**
  - a source defect or a test defect → [revise](#revise), for the folder, with the diagnosis;
  - a requirement or branch misstated or not stated → [fix](#fix), for the folder's module documentation, with its items;
  - a defect spanning more than one folder → the owner queue;
  - a pending test → held until the blocking error's correction completes, then [orchestrate](#orchestrate) reruns the tests.

<a id="correction"></a>
## correction

- **Mode:** [Builder](modes.md#builder).
- **Selection:** a discovery report naming one or more built folders and the change they need, or a correction the owner has released.
- **Sources:** `docs/research`, `docs/planning`, and the module documentation, package roots, and build manifests of the folders named.
- **Product:**
  - for a discovery report: the planning update the named folders need, stated in the report and **written nowhere**;
  - for a released correction: that planning update applied to the named folders' module documentation (`REQ-ID@vN`, `BRANCH-ID@vN`, cross-references), package roots, and build manifests as [workplan-structure](workplan-structure.md#edges) ("Planning updates") states, or the named planning document edited as the correction states (updating `docs/research` before `docs/planning`, and each document after every document it cites).
- **Report:** the proposed planning update; or the update applied, with each requirement and branch tag added or versioned and whether the folders form a coupled revision set.
- **Routes:**
  - a proposed update → the owner queue, for review;
  - an update applied to one or more folders → [validate](#validate), for each updated folder toward the batch's planning commit;
  - a planning-document edit applied → [validate](#validate), for every folder whose source-unit row or milestone section the change altered;
  - a problem neither the rules nor the planning documents resolve → the owner queue.

<a id="planning-correction"></a>
## planning-correction

- **Mode:** [Builder](modes.md#builder).
- **Selection:** a routed validate finding against a planning document, or a reported instance with the original finding it repeats.
- **Sources:** `docs/research` and `docs/planning`.
- **Product:** the named planning document (edited after every document it cites).
- **Report:** each change, with the finding it answers; and each instance of the same defect found in another planning document, with its location and the original finding it repeats.
- **Routes:**
  - done → [validate](#validate), for the folder the finding came from, and for every folder whose source-unit row or milestone section the change altered;
  - each instance reported → [planning-correction](#planning-correction), for that document, with the original finding;
  - a finding the sources do not resolve → the owner queue.
