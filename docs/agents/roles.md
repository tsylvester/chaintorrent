# Roles

The declaration of every role an orchestrated run takes: its mode, its selection with precondition, its sources, its product, its report, and its routes.

Applies to every orchestrated run, both views, across Rust and TypeScript packages. This is a Process topic — it governs all other work.

## What the declaration owns

Each role prompt cites its role here and states only its procedure. The mode, selection, sources, product, report, and routes of a role are stated here and nowhere else. A dispatched run reads its own declaration and what [orchestration](orchestration.md#what-a-run-reads) names, and reports as [orchestration](orchestration.md#reports-are-the-output) states.

Every role acts on the statement of work where it lives: the planning documents, and the plan-only packages, plan-only folders, and module documentation inside the application. **No role selects or produces a separate markdown workplan file or node.**

Implementation and test files on disk are a source **only** for [implement](#implement), [revise](#revise), [lint-complaint](#lint-complaint), [test-failure](#test-failure), and [validate](#validate) on a built folder. [`.agent/scope-guard/policy.json`](../../.agent/scope-guard/policy.json) owns each role's path prefixes, and this declaration restates none of them.

A route to the owner queue holds a report for the owner; the [orchestrate](#orchestrate) or [orchestrate-planning](#orchestrate-planning) role continues every run that does not depend on it.

The planning documents are the documents of `docs/research` and `docs/planning`.

<a id="orchestrate"></a>
## orchestrate

- **Mode:** [Orchestrator](modes.md#orchestrator).
- **Selection:** in a session the owner starts, the [walk's](workplan-structure.md#walk) report, and each run report as it returns.
- **Sources:**
  - the planning documents (`docs/research` and `docs/planning`);
  - the committed folder graph and its module documentation;
  - each run report;
  - the output of each build, documentation, lint, test, and live verification check it runs;
  - `.agent/orchestrate/settings.json`.
- **Product:** dispatches, check, test, and microbenchmark runs, and live port-verification runs at the cadence each adapter's configuration states; a worktree for each unit; and the frame, plan, planning-document, documentation, node, and coupled revision commits of clean units, each staging only the files its unit's runs touched in its worktree, the lockfiles the toolchain rewrote for them, and the receipts of the checks that proved the unit; **no other content**.
- **Report:** each run dispatched, with its role, selection, check result, and route; each commit made, with its files and checks; and the owner queue, each item with the run that produced it and its report. Conclude with a brief handoff (no more than 1000 chars) that the user can optionally paste to the next orchestration agent that affirms your understanding of what was completed on your turn, and what believe is ready to be completed on the next turn. 
- **Routes:**
  - each report goes to the role its producing role's routes name;
  - a discovery report goes to the owner queue, while work that does not depend on it continues;
  - a frame or plan run done, with its package checks clean → its frame or plan commit, then the walk;
  - a refine, correction, or planning-correction run done that edited a planning document, with its diff and line-length checks clean → its planning-document commit, then the walk;
  - a planned or amended folder (or the folders of a released correction) validated, with its package checks clean → its documentation commit, then the walk;
  - a plan-only folder the walk reports → [implement](#implement), for that folder;
  - a built folder (or coupled correction set of built folders) the walk reports with unmet requirement or branch tags → [revise](#revise), for that folder (or coupled set);
  - checks and tests passing on an implement or revise run → [validate](#validate), for each built folder in the selection;
  - a validated built folder (or validated coupled set of built folders), with its checks and tests clean → its node commit (or that set's coupled revision commit), then the walk;
  - a failed lint check on an implement or revise run → [lint-complaint](#lint-complaint), for the folder, with the lint output;
  - a failed test check → [test-failure](#test-failure), for the folder, with the test output;
  - a failed live verification run → the owner queue, with the adapter and the run's output;
  - any other failed check on an implement or revise run → [revise](#revise), for the folder, with the check output, up to `loopBound` times for the folder, then the owner queue;
  - any other failed check on any other run fails the run: its selection is redispatched to the same role up to `loopBound` times, then goes to the owner queue;
  - the session ends with its report when no run is ready and none is in flight, or when its harness tells it to wrap up.

<a id="refine"></a>
## refine

- **Mode:** [Builder](modes.md#builder).
- **Selection:** a milestone every folder of whose Entry milestones has committed module documentation, and, where the milestone consumes measured runtime evidence, every folder producing that evidence is done.
- **Sources:** [families](families.md); [boundaries](boundaries.md); [workplan-structure](workplan-structure.md); `docs/planning/dependency-map/README.md`; the milestone's section in `docs/planning/milestones.md`, the subgroup files that map its clusters, and every document those cite for the milestone's scope; the module documentation of the Entry milestones' folders; and, for downstream milestones consuming prior measurements (such as production plan selection), the measured runtime evidence the dependency map's Runtime sequence produces — every application family, concrete, and plan that a measurement harness drives precedes that harness in milestone dependency order.
- **Product:**
  - the `docs/planning/technical-requirements.md` file tree, with an identifier for each requirement;
  - the subgroup files that map the milestone's clusters: source-unit rows, each naming its folder's module path, `Import:` and `Export:` ports, peers' matching ports, Mermaid graphs, and splits by `docs/planning/dependency-map/README.md`;
  - in `docs/planning/dependency-map.md`, the Components rows, the condensation graph, and the Sequencing text;
  - the milestone's Scope in `docs/planning/milestones.md`.
- **Report:** done, or the discovery report.
- **Routes:**
  - done → [frame](#frame), for each package the milestone's source units need, with the milestone;
  - a source unit needing a value or requirement that a built folder's declaration or contract lacks → [correction](#correction), naming that folder and the change;
  - a requirement absent from every source, or two sources in conflict → the owner queue.

<a id="frame"></a>
## frame

- **Mode:** [Builder](modes.md#builder).
- **Selection:** one package a milestone's source units need, with that milestone, whose Scope names its source units by folder module path.
- **Sources:** [workplan-structure](workplan-structure.md#node-folder-anatomy) ("Package and node-folder anatomy" and "Plan-only packages and plan-only folders"); [boundaries](boundaries.md); the root workspace build manifest (`Cargo.toml` in Rust; workspace `package.json` / `deno.json` / `pnpm-workspace.yaml` in TypeScript); the milestone's section in `docs/planning/milestones.md`; and the subgroup files under `docs/planning/dependency-map/` that map its scope.
- **Product:** the package, where it does not exist: registered in the root workspace build manifest, written as its package build manifest declaring every sibling and third-party dependency its folders will use (placing microbenchmark harness libraries strictly in `dev-dependencies`, without `[[bench]]` target entries until [plan](#plan) creates the folder) plus its package module root (`src/lib.rs` in Rust; package root module in TypeScript) holding only its package documentation; and, where the package exists, the dependencies its planned folders will use, added to its build manifest. An existing package is not otherwise rewritten.
- **Report:** done, or the discovery report.
- **Routes:**
  - done → [plan](#plan), for the package, with the milestone;
  - a dependency named in no milestone's Scope, or a unit with no name in its subgroup file → the owner queue.

<a id="plan"></a>
## plan

- **Mode:** [Builder](modes.md#builder).
- **Selection:** one package holding source units a milestone's Scope names, with that milestone.
- **Sources:** [workplan-structure](workplan-structure.md); [tdd-ordering](tdd-ordering.md); [boundaries](boundaries.md); the package's build manifest and package module root; the milestone's section in `docs/planning/milestones.md` and the subgroup rows, in the subgroup files under `docs/planning/dependency-map/`, that name the package's source units; and the module documentation of the folders those rows depend on.
- **Product:** in the package root (and package `exports` where applicable in TypeScript), the declaration of each source unit's folder that does not exist — public where the folder is an exported entry and package-visible otherwise, with root re-exports forbidden — as a plan-only folder module root holding its cross-references to the module path of each folder it depends on (plus, where the source unit's row declares a microbenchmark, its `[[bench]]` entry in the package build manifest and an empty plan-only `src/<folder>/bench.rs` in Rust, or an empty plan-only `src/<folder>/<folder>.bench.ts` omitted from `exports` in TypeScript); and, for a source unit that changes a built folder, that folder's updated cross-references (adding the microbenchmark target and plan-only benchmark file if newly declared). Existing declarations are kept.
- **Report:** done, or the discovery report.
- **Routes:**
  - done → [generate](#generate), for each folder declared or updated;
  - the unit is named only as a cluster with no source units → [refine](#refine), for its milestone;
  - a source unit in the Scope with no row in the subgroup file → the owner queue.

<a id="generate"></a>
## generate

- **Mode:** [Builder](modes.md#builder).
- **Selection:** one folder whose declaration or update is committed and whose cross-referenced folders' module documentation is committed.
- **Sources:** the folder's module root; its source-unit row, in the subgroup file under `docs/planning/dependency-map/` whose row names the folder's module path; its milestone's section, the section of `docs/planning/milestones.md` whose Scope names that module path; the technical and research requirements the row and section cite; [workplan-structure](workplan-structure.md) ("Tautological, stateless, and unnumbered", [edges](workplan-structure.md#edges), and [executable spec](workplan-structure.md#executable-spec)); [errors-and-returns](errors-and-returns.md#a-familys-errors) ("A family's errors" and "Orchestrator error, single-use recovery, and pre-run refusals"); [families](families.md); and the module documentation of the folders it cross-references.
- **Product:** the folder's module documentation: its non-empty `Requirements:` tags from the requirements its source-unit row cites (assigning application requirements only to owning application folders, never a harness) and, for each function the folder holds, its branch contract; for a built folder, versioned requirement tags (`REQ-ID@vN`) and added, removed, or versioned branch tags (`BRANCH-ID@vN`) for every amended obligation (leaving superseded test cleanup to [revise](#revise)).
- **Report:** done, or the discovery report.
- **Routes:**
  - done → [validate](#validate);
  - a requirement absent from every source, or two sources in conflict → the owner queue.

<a id="validate"></a>
## validate

- **Mode:** [Reviewer](modes.md#reviewer).
- **Selection:** one planned or amended folder before its documentation commit, or one built folder before its node commit.
- **Sources:** the topics its role prompt's checks name; for a built folder, also the topics governing each of its files and its package's role from [index](index.md#implementation-routing); the package's build manifest and package module root; the folder's module documentation; its source-unit row, in the subgroup file under `docs/planning/dependency-map/` whose row names the folder's module path; its milestone's section, the section of `docs/planning/milestones.md` whose Scope names that module path; the technical and research requirements the row and section cite; the module documentation of the folders it cross-references; and, for a built folder, its files and the output of its checks and tests.
- **Product:** none.
- **Report:** that the folder is complete, correct, and compliant; or each finding with its route, and the handoff: one item per routed folder, each edit stated as `"replace X with Y"` with `X` quoted verbatim from the folder.
- **Routes:**
  - complete, correct, and compliant on a planned or amended folder → [orchestrate](#orchestrate), toward its documentation commit;
  - complete, correct, and compliant on a built folder → [orchestrate](#orchestrate), toward its node or coupled revision commit;
  - a finding routed to this folder's or a cross-referenced folder's module documentation → [fix](#fix), for each routed folder, with its items;
  - a finding routed to a built folder's files → [revise](#revise), for that folder, with its items;
  - a finding routed to a planning document → [planning-correction](#planning-correction);
  - a finding routed to a rules topic → the owner queue.

<a id="fix"></a>
## fix

- **Mode:** [Builder](modes.md#builder).
- **Selection:** a folder's module documentation with the items a validate or test-failure report routed to it, or with the additions an implement or lint-complaint report stated for it.
- **Sources:** [workplan-structure](workplan-structure.md); [boundaries](boundaries.md); the routed items or additions; and the folder's module documentation, with its package root and build manifest where an item names them.
- **Product:** that folder's module documentation, and its package root declaration and build manifest where an item names them.
- **Report:** done, or the discovery report naming each item not applied.
- **Routes:**
  - from a validate or test-failure handoff → [validate](#validate), for the folder, and for every planned or amended folder whose module documentation cross-references it;
  - from an implement or lint-complaint addition → none;
  - an item that cannot be applied as written, or a violation no item covers → the owner queue.

<a id="implement"></a>
## implement

- **Mode:** [Builder](modes.md#builder).
- **Selection:** one plan-only folder the walk reports, whose module documentation is committed and every folder it cross-references done.
- **Sources:** the folder's module documentation; [tdd-ordering](tdd-ordering.md); [workplan-structure](workplan-structure.md#element-files-by-language) ("Element files by language"); the topics governing each file it writes and its package's role from [index](index.md#implementation-routing); [linting-proof](linting-proof.md#recurring-lints-resolve-by-their-owning-rule) ("Recurring lints resolve by their owning rule"); the folders it cross-references; and another file only where the module documentation names it and the edit needs its exact text.
- **Product:** the folder's files, written in the dependency order [tdd-ordering](tdd-ordering.md) states; **no other folder**.
- **Report:** the RED proof's error lines (where the folder holds a conformance check/guard or implementation); each addition the module documentation did not state; each error in another folder, with that folder; or the discovery report.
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
- **Sources:** each selected folder's module documentation, the selection's check output, diagnosis, or items, [tdd-ordering](tdd-ordering.md), [workplan-structure](workplan-structure.md#element-files-by-language) ("Element files by language"), the topics governing each file and its package's role from [index](index.md#implementation-routing), and each selected folder's files.
- **Product:** each selected folder's files (updating implementation, unit tests, and executable documentation examples to match `@vN` versioned tags and removing tests for retired branches); **no other folder**.
- **Report:** done, with each error in an unselected folder, with that folder; or the discovery report.
- **Routes:**
  - done → [orchestrate](#orchestrate), for checks and tests;
  - an error in an unselected folder → as [implement](#implement) routes it;
  - a halt → the owner queue.

<a id="lint-complaint"></a>
## lint-complaint

- **Mode:** [Builder](modes.md#builder).
- **Selection:** one folder whose implement or revise run failed its lint check, with the verbatim lint output.
- **Sources:** the folder's module documentation; the lint output; [linting-proof](linting-proof.md); [workplan-structure](workplan-structure.md#element-files-by-language) ("Element files by language"); the topics governing each file from [index](index.md#implementation-routing); and the folder's files.
- **Product:** the folder's files.
- **Report:** done, with each addition the module documentation does not state and each error in another folder, with that folder; or the discovery report.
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
- **Sources:** [workplan-structure](workplan-structure.md) ([edges](workplan-structure.md#edges) and [executable spec](workplan-structure.md#executable-spec)); [boundaries](boundaries.md); [families](families.md); the discovery report or released correction; the `docs/research` and `docs/planning` documents it names; and the module documentation, package roots, and build manifests of the folders named.
- **Product:**
  - for a discovery report: the planning update the named folders need, stated in the report and **written nowhere**;
  - for a released correction: that planning update applied to the named folders' module documentation (`REQ-ID@vN`, `BRANCH-ID@vN`, cross-references), package roots, and build manifests as [workplan-structure](workplan-structure.md#edges) ("Planning updates") states, or the named planning document edited as the correction states (updating `docs/research` before `docs/planning`, and each document after every document it cites).
- **Report:** the proposed planning update; or, for the update applied, whether the folders form a coupled revision set; or the discovery report.
- **Routes:**
  - a proposed update → the owner queue, for review;
  - an update applied to one or more folders → [validate](#validate), for each updated folder toward the correction's documentation commit;
  - a planning-document edit applied → [validate](#validate), for every folder whose source-unit row or milestone section the change altered;
  - a problem neither the rules nor the planning documents resolve → the owner queue.

<a id="planning-correction"></a>
## planning-correction

- **Mode:** [Builder](modes.md#builder).
- **Selection:** a routed [validate](#validate) or [validate-document](#validate-document) finding against a planning document, or a reported instance with the original finding it repeats.
- **Sources:** [workplan-structure](workplan-structure.md); [families](families.md); [planning-documents](planning-documents.md); the finding; the planning document it names and every document that document cites for the finding's subject; and the other planning documents, searched for instances of the same defect.
- **Product:** the named planning document (edited after every document it cites).
- **Report:** each instance of the same defect found in another planning document, with its location and the original finding it repeats; each folder whose source-unit row or milestone section the change altered; whether the named document is a chain document or a research conclusion; or the discovery report.
- **Routes:**
  - done on a validate finding → [validate](#validate), for the folder the finding came from, and for every folder whose source-unit row or milestone section the change altered;
  - done on a chain document or a research conclusion → [orchestrate-planning](#orchestrate-planning), as an upstream change;
  - each instance reported → [planning-correction](#planning-correction), for that document, with the original finding;
  - a finding the sources do not resolve → the owner queue.

<a id="orchestrate-planning"></a>
## orchestrate-planning

- **Mode:** [Orchestrator](modes.md#orchestrator).
- **Selection:** the [document walk's](planning-documents.md#the-document-walk) report, each research area's state, the owner queue, and each run report as it returns.
- **Sources:**
  - the planning documents (`docs/research` and `docs/planning`), the owner records, and the research areas;
  - `docs/templates/Document descriptors.md` and the templates;
  - each run report;
  - `.agent/orchestrate/settings.json`.
- **Product:** dispatches and checks; **no other content** and no commit.
- **Report:** each run dispatched, with its role, selection, check result, and route; each chain document ready for the owner's document commit; the chain complete; and the owner queue, each item with the run that produced it and its report.
- **Routes:**
  - each report goes to the role its producing role's routes name;
  - no concept record, or an owner-queue item that is a question or decision for the owner → [interview](#interview), in this session;
  - a research requirements file with no notebook → [research-frame](#research-frame), for that area;
  - a research queue question with no scratchpad → [research-question](#research-question), for that question;
  - a research area [research-walk's](#research-walk) selection describes → [research-walk](#research-walk), for that area;
  - a ready chain document → [author-document](#author-document), for that document and each author or pair its stage runs for;
  - an upstream change → [author-document](#author-document) in amend mode, for each later chain document in chain order, each after the one before it is done;
  - the chain complete → the report, and the session ends; only the owner starts [orchestrate](#orchestrate) ([the line between planning and building](orchestration.md#the-line-between-planning-and-building));
  - any failed check fails the run: its selection is redispatched to the same role up to `loopBound` times, then goes to the owner queue;
  - the session ends with its report when no run is ready and none is in flight, or when its harness tells it to wrap up.

<a id="interview"></a>
## interview

- **Mode:** [Builder](modes.md#builder), in the root session with the owner: on its own, or as a turn of the [orchestrate-planning](#orchestrate-planning) session.
- **Selection:** one of:
  - a concept, where no concept record exists;
  - a feature the owner names;
  - an owner-queue item that is a question or decision for the owner.
- **Sources:** the owner's answers; the owner records; the planning document or research area the item names; [planning-documents](planning-documents.md); and [research](research.md).
- **Product:** the concept record or a feature record, holding the owner's statements and answers; and, for each outcome the owner seeks without a known method, or each requirement, reading, or concession the owner states for one, that research area's requirements file.
- **Report:** each statement recorded, with the file and entry it went to; each research area opened or amended, with its gated document; and each item the owner left open.
- **Routes:**
  - done → [orchestrate-planning](#orchestrate-planning), each owner record and research requirements file changed as an upstream change;
  - an item the owner left open → the owner queue.

<a id="author-document"></a>
## author-document

- **Mode:** [Builder](modes.md#builder).
- **Selection:** one chain document the document walk reports ready, with its author (and, for a review-stage document, the proposal author it reviews); in amend mode, also the upstream change that drives it.
- **Sources:** [planning-documents](planning-documents.md); the document's template; the owner records; every earlier chain document the document reads (for a review-stage document, the proposal set it reviews); the conclusion and deferred requirements of every concluded research area ([research](research.md#a-research-area)); and, in amend mode, the document as it stands and the upstream change.
- **Product:** the document at its output; **no other file**.
- **Report:** done, with each open question, as a question for the owner or an outcome that needs research.
- **Routes:**
  - done → [validate-document](#validate-document), for the document;
  - an open question → the owner queue.

<a id="validate-document"></a>
## validate-document

- **Mode:** [Reviewer](modes.md#reviewer).
- **Selection:** one written chain document.
- **Sources:** [planning-documents](planning-documents.md); the document; its template; the owner records; every earlier chain document it reads (for a review-stage document, the proposal set it reviews); and the conclusion and deferred requirements of every concluded research area ([research](research.md#a-research-area)).
- **Product:** none.
- **Report:** that the document is complete, correct, and compliant; or each finding with its route — a section missing, an element no source supports, a conflict with an owner record, an earlier chain document, or a research conclusion, or a requirement omitted — and the handoff: one item per routed document, each edit stated as `"replace X with Y"` with `X` quoted verbatim from the document.
- **Routes:**
  - complete, correct, and compliant → [orchestrate-planning](#orchestrate-planning), toward the document commit;
  - a finding routed to this or another planning document → [planning-correction](#planning-correction), for that document;
  - a finding routed to an owner record or a rules topic → the owner queue.

<a id="research-frame"></a>
## research-frame

- **Mode:** [Builder](modes.md#builder).
- **Selection:** one research area whose requirements file exists and whose notebook does not.
- **Sources:** the area's requirements file; the owner records ([planning-documents](planning-documents.md#owner-records)); the conclusions of the concluded research areas; [research](research.md); and the notebook and critical-path templates.
- **Product:** the area's notebook, holding its purpose and authority, its backward chain, and its research queue; and its critical path, holding the chain walk with each step's status.
- **Report:** done, or the discovery report.
- **Routes:**
  - done → [orchestrate-planning](#orchestrate-planning);
  - a requirement absent from the requirements file, or two requirements in conflict → the owner queue.

<a id="research-question"></a>
## research-question

- **Mode:** [Builder](modes.md#builder).
- **Selection:** one research queue question of one area.
- **Sources:** the area's requirements file, notebook, and critical path; [research](research.md); and the primary sources it fetches.
- **Product:** the question's scratchpad, and a captured text in `docs/research/papers/` for each primary source it captures.
- **Report:** the scratchpad's path; or the discovery report.
- **Routes:**
  - done → [research-integrate](#research-integrate), for the scratchpad;
  - a question only the owner can answer → the owner queue.

<a id="research-integrate"></a>
## research-integrate

- **Mode:** [Builder](modes.md#builder).
- **Selection:** one returned research-question run's scratchpad.
- **Sources:** the scratchpad; the area's requirements file, notebook, and notebook template; and [research](research.md).
- **Product:** the area's notebook: the question's answer section and its entries, with the question removed from the research queue.
- **Report:** done, with each proposed entry that conflicts with a settled or excluded entry, both quoted.
- **Routes:**
  - done → [orchestrate-planning](#orchestrate-planning);
  - an entry that conflicts with a settled or excluded entry → [research-walk](#research-walk), for the area.

<a id="research-walk"></a>
## research-walk

- **Mode:** [Builder](modes.md#builder).
- **Selection:** one research area with no research queue question and no run of a research role in flight for it, whose conclusion does not exist; or a concluded area whose requirements file the owner amended.
- **Sources:** the area's requirements file, notebook, critical path, re-derivation where one exists, captured texts, and notebook and critical-path templates; and [research](research.md).
- **Product:** the area's critical path; and, in its notebook, each new queue question, settled entry, excluded entry, and candidate entry, and the evidence entry of a current re-derivation it reconciles.
- **Report:** whether the walk changed anything; whether every step is closed or an accepted residual; each question added; each step met only under a limit the requirements file does not concede, and each open step no question can bridge; and, where a re-derivation exists, whether the walk reconciled it or found it out of date.
- **Routes:**
  - questions added → [orchestrate-planning](#orchestrate-planning);
  - a step met only under a limit the requirements file does not concede, or an open step no question can bridge → the owner queue;
  - a stable walk with every step closed or an accepted residual, and no current re-derivation → [research-rederive](#research-rederive), for the area;
  - a stable walk with every step closed or an accepted residual that reconciled the area's current re-derivation → [research-conclude](#research-conclude), for the area.

<a id="research-rederive"></a>
## research-rederive

- **Mode:** [Builder](modes.md#builder).
- **Selection:** one research area whose walk is stable with every step closed or an accepted residual and which has no current re-derivation, with its requirements file and the conclusions of every other concluded research area handed whole.
- **Sources:** the handed requirements file and conclusions; the owner records ([planning-documents](planning-documents.md#owner-records)); [research](research.md); the re-derivation template; the captured texts in `docs/research/papers/` it relies on; and the primary sources it fetches. Never the area's notebook, critical path, scratchpads, or conclusion, nor any other planning document.
- **Product:** the area's re-derivation, and a captured text in `docs/research/papers/` for each primary source it captures.
- **Report:** the re-derivation's path; or the discovery report.
- **Routes:**
  - done → [research-walk](#research-walk), for the area;
  - a requirement that cannot be read without the owner, or two requirements in conflict → the owner queue.

<a id="research-conclude"></a>
## research-conclude

- **Mode:** [Builder](modes.md#builder).
- **Selection:** one research area whose walk is stable with every step closed or an accepted residual, and reconciled the area's current re-derivation.
- **Sources:** the area's requirements file, notebook, critical path, and re-derivation; and [research](research.md).
- **Product:** the area's conclusion and deferred requirements.
- **Report:** the gated document; or the discovery report.
- **Routes:**
  - done → [orchestrate-planning](#orchestrate-planning), the conclusion as an upstream change where its gated document is done.
