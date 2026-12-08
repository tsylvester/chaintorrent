# Roles

The declaration of every role an orchestrated run takes: its mode, its selection with precondition, its sources, its product, its report, and its routes.

Applies to every orchestrated run, both views. This is a Process topic — it governs all other work.

## What the declaration owns

Each role prompt cites its role here and states only its procedure. The mode, selection, sources, product, report, and routes of a role are stated here and nowhere else.

Code on disk is not a source for any role except implement, revise, lint-complaint, and test-failure. [`.agent/scope-guard/policy.json`](../../.agent/scope-guard/policy.json) owns each role's path prefixes, and this declaration restates none of them.

A route to the owner queue holds a report for the owner; the [orchestrate](#orchestrate) role continues every run that does not depend on it.

The planning documents are the documents of `docs/research` and `docs/project-planning`.

## orchestrate

- **Mode:** [Orchestrator](modes.md#orchestrator).
- **Selection:** the planning documents, the workplan files, and each run report as it returns.
- **Sources:**
  - `docs/project-planning/dependency-map.md` and its subgroup files;
  - `docs/project-planning/milestones.md`;
  - every workplan file under `docs/workplans`;
  - each run report;
  - the output of each check it runs;
  - `.agent/orchestrate/settings.json`.
- **Product:** dispatches, test runs, commits, and the checkbox of each Commit line it commits; no other document, node, or file content.
- **Report:** each run dispatched, with its role, selection, check result, and route; each commit, with its files; and the owner queue, each item with the run that produced it and its report.
- **Routes:**
  - each report goes to the role its producing role's routes name;
  - a discovery report goes to the owner queue, while work that does not depend on it continues;
  - a failed lint check on an implement or revise run → [lint-complaint](#lint-complaint), for the node, with the lint output;
  - a failed test check → [test-failure](#test-failure), for the node, with the test output;
  - any other failed check on an implement or revise run → [revise](#revise), for the node, with the check output, up to `loopBound` times for the node, then the owner queue;
  - any other failed check on any other run fails the run: the node is redispatched to the same role up to `loopBound` times, then goes to the owner queue;
  - the session ends with its report when no run is ready and none is in flight.

## refine

- **Mode:** [Builder](modes.md#builder).
- **Selection:** a milestone every one of whose Entry milestones is implemented.
- **Sources:** `docs/research`; `docs/project-planning`; the workplan nodes of the Entry milestones; and the measured runtime evidence the dependency map's Runtime sequence produces.
- **Product:**
  - the `docs/project-planning/technical-requirements.md` file tree;
  - the subgroup files that map the milestone's clusters: source-unit rows, `Import:` and `Export:` ports, peers' matching ports, Mermaid graphs, and splits by `docs/project-planning/dependency-map/README.md`;
  - in `docs/project-planning/dependency-map.md`, the Components rows, the condensation graph, and the Sequencing text;
  - the milestone's Scope in `docs/project-planning/milestones.md`.
- **Report:** each document changed, the source-unit rows written per cluster with the source of each, and each split.
- **Routes:**
  - done → [frame](#frame), for the milestone;
  - a source unit needing a value or requirement that an implemented node's declaration or contract lacks → [correction](#correction), naming that node and the correction;
  - a requirement absent from every source, or two sources in conflict → the owner queue.

## frame

- **Mode:** [Builder](modes.md#builder).
- **Selection:** a milestone whose Scope names its source units by `[path]/[function]`.
- **Sources:** [workplan-structure](workplan-structure.md#workplan-files), "Workplan files"; the milestone's section in `docs/project-planning/milestones.md`; and the subgroup files that map its scope.
- **Product:** `docs/workplans/<milestone>/<unit>.md` for each unit, holding:
  - the legend lines;
  - the milestone link and the unit link;
  - one upstream link per workplan file that holds a dependency from the subgroup file's `Depends on` column.

  A file that already exists is not rewritten.
- **Report:** each file written; each upstream link with the dependency that requires it; and each header difference in a file that already existed.
- **Routes:**
  - done → [plan](#plan), for each file written;
  - a dependency named in no milestone's Scope, or a unit with no name in its subgroup file → the owner queue.

## plan

- **Mode:** [Builder](modes.md#builder).
- **Selection:** one framed workplan file.
- **Sources:** the file's header; the milestone section and the subgroup rows it links; [tdd-ordering](tdd-ordering.md); and [families](families.md#a-further-concrete-extends-its-family), "A further concrete extends its family".
- **Product:** in that file, one placeholder per source unit of the unit that the milestone's Scope names, in subgroup dependency order, and one per family-location increment after the concrete it adds. Existing placeholders and nodes are kept in place.
- **Report:** each placeholder written, in order, with the row that requires it.
- **Routes:**
  - done → [generate](#generate), for each placeholder;
  - the unit is named only as a cluster with no source units → [refine](#refine), for its milestone;
  - a source unit in the Scope with no row in the subgroup file → the owner queue.

## generate

- **Mode:** [Builder](modes.md#builder).
- **Selection:** one placeholder whose direct-dependency nodes, and whose nodes owning each type or construction its dependency-map row names, are validated.
- **Sources:**
  - the planning documents;
  - the Process topics;
  - [workplan-structure](workplan-structure.md) and every topic it cites per element;
  - the direct-dependency nodes and type-owner nodes, each found by ticket in its workplan file or in a file that file's header links as upstream.
- **Product:** the node, written into that placeholder. Its Commit line's text holds no terminal composition metacharacter.
- **Report:** the upstream items used, with their owning nodes; and the items declared, with the source requiring each.
- **Routes:**
  - done → [validate](#validate);
  - a requirement absent from every source, or two sources in conflict → the owner queue.

## validate

- **Mode:** [Reviewer](modes.md#reviewer).
- **Selection:** one authored or reopened node.
- **Sources:** the node, its dependency-map row, its milestone, the specification rows they cite, and the direct-dependency nodes.
- **Product:** none.
- **Report:**
  - the enumeration and findings of each check: Grounding, Reuse, Types, Form, Mocks, Branches, Internal integration, External surface, Families;
  - each finding with its route;
  - the handoff: one item per routed node, in the Workplan-layer form of `docs/workplans/correction-template.md`, each edit stated as "replace X with Y" with X quoted from the node.
- **Routes:**
  - complete, correct, and compliant on an authored node → [implement](#implement);
  - complete, correct, and compliant on a reopened node → [revise](#revise);
  - a finding routed to this node or to an upstream node → [fix](#fix), for each routed node, with its items;
  - a finding routed to a planning document → [planning-correction](#planning-correction);
  - a finding routed to a rules topic → the owner queue.

## fix

- **Mode:** [Builder](modes.md#builder).
- **Selection:** one of:
  - a node with the items a validate or test-failure report routed to it;
  - a node with the additions an implement or lint-complaint report stated for it.
- **Sources:** [workplan-structure](workplan-structure.md), and the Correction Procedure of `docs/workplans/correction-template.md`.
- **Product:** that node.
  - An implement or lint-complaint addition is written into the line of the element that holds it, and keeps its status.
  - Every other added or revised line reopens, per [workplan-structure](workplan-structure.md#handling-the-workplan), "Handling the workplan".
- **Report:** each item applied, and each line reopened.
- **Routes:**
  - from a validate or test-failure handoff → [validate](#validate), for the node; and every authored descendant of a node with reopened lines → [validate](#validate);
  - from an implement or lint-complaint addition → none; the node keeps its state;
  - an item that cannot be applied as written, or a violation no item covers → the owner queue.

## implement

- **Mode:** [Builder](modes.md#builder).
- **Selection:** one validated authored node.
- **Sources:** the node; the topics of each element's row in the routing matrix of [index](index.md#implementation-routing); [linting-proof](linting-proof.md#recurring-lints-resolve-by-their-owning-rule), "Recurring lints resolve by their owning rule"; the files the node names; and another file only where a line names it and the edit needs its exact text.
- **Product:** the files the node's elements name, and the node's checkboxes. The Commit line is left to [orchestrate](#orchestrate).
- **Report:** the RED proofs; the additions no line stated, by element and symbol; the lint evidence; each error in a file the node does not name, with that file; and the tests as not run.
- **Routes:**
  - done → [orchestrate](#orchestrate), for checks, tests, and the Commit step;
  - additions stated → [fix](#fix), with those additions;
  - an error in a file the node does not name, whose node is implemented → [correction](#correction), naming that node and the error; whose node is not implemented → the owner queue;
  - a halt → the owner queue.

## revise

- **Mode:** [Builder](modes.md#builder).
- **Selection:** one of:
  - a reopened node with a clean validate report;
  - a node whose implement or revise run failed a check other than lint or tests, with the check output;
  - a node with a source defect a test-failure report routed to it, with that diagnosis.
- **Sources:** the node, the selection's check output or diagnosis, and the files the node names.
- **Product:** the files the node's elements name, and the node's checkboxes.
- **Report:** the node complete, the lint evidence, each error in a file the node does not name, with that file, and the tests as not run.
- **Routes:**
  - done → [orchestrate](#orchestrate), for checks, tests, and the Commit step;
  - an error in a file the node does not name → as [implement](#implement) routes it;
  - a halt → the owner queue.

## lint-complaint

- **Mode:** [Builder](modes.md#builder).
- **Selection:** one node whose implement or revise run failed its lint check, with the verbatim lint output.
- **Sources:** the node; the lint output; [linting-proof](linting-proof.md); the topics of each element's row in the routing matrix of [index](index.md#implementation-routing); and the files the node names.
- **Product:** the files the node's elements name. The node's checkboxes keep their status.
- **Report:** each error, verbatim with its file, classified as one of:
  - expected RED;
  - an in-node defect resolved, with the owning rule applied;
  - an addition the node's lines do not state;
  - an error in a file the node does not name.

  Then the lint evidence, and the tests as not run.
- **Routes:**
  - every in-node error resolved → [orchestrate](#orchestrate), for checks, tests, and the Commit step;
  - additions stated → [fix](#fix), with those additions;
  - an error in a file the node does not name → as [implement](#implement) routes it;
  - a halt → the owner queue.

## test-failure

- **Mode:** [Reviewer](modes.md#reviewer).
- **Selection:** one node whose test check failed, with the verbatim test output.
- **Sources:** the test output; the node; the test files and source files the node names; [tests](tests.md); and [logging](logging.md).
- **Product:** none.
- **Report:** each root cause, with the failing tests it groups, classified as one of:
  - a source defect against a line that states the behavior;
  - a test defect where the node's test element misstates the requirement;
  - a requirement no line of the node states;
  - a defect spanning more than one node;
  - a pending test blocked by an error in a file the node does not name.

  Then the handoff for each fix item, in the Workplan-layer form of `docs/workplans/correction-template.md`.
- **Routes:**
  - a source defect → [revise](#revise), for the node, with the diagnosis;
  - a test defect, or a requirement no line states → [fix](#fix), for the node, with its items;
  - a defect spanning more than one node → the owner queue;
  - a pending test → held until the blocking error's correction completes; then [orchestrate](#orchestrate) reruns the tests.

## correction

- **Mode:** [Builder](modes.md#builder).
- **Selection:** one of:
  - a discovery report naming an implemented node and the correction it needs;
  - one item of a correction file the owner has released;
  - a correction file whose items are all applied, for its Completion check.
- **Sources:** `docs/research`, `docs/project-planning`, and `docs/workplans`.
- **Product:** one of:
  - a correction file in `docs/workplans/current`, in the form of `docs/workplans/correction-template.md`;
  - the node or document the item names, edited as the item states;
  - the Completion check's proofs, each marked by its result.

  A correction file is a workplan document, not a run-to-run handoff.
- **Report:** the correction file written; or the item applied, with each line reopened; or each proof with its result.
- **Routes:**
  - correction file written → the owner queue, for review; once released, [correction](#correction) for each of its items;
  - a workplan-layer item applied → [validate](#validate), for the node it names;
  - a `docs/research` or `docs/project-planning` item applied → [validate](#validate), for every authored node whose dependency-map row or milestone section the change altered;
  - every proof passes → none;
  - a failed proof, or a problem neither the rules nor the planning documents resolve → the owner queue.

## planning-correction

- **Mode:** [Builder](modes.md#builder).
- **Selection:** a routed validate finding against a planning document, or a reported instance with the original finding it repeats.
- **Sources:** `docs/research` and `docs/project-planning`.
- **Product:** the named planning document.
- **Report:** each change, with the finding it answers; and each instance of the same defect found in another planning document, with its location and the original finding it repeats.
- **Routes:**
  - done → [validate](#validate), for the node the finding came from, and for every authored node whose dependency-map row or milestone section the change altered;
  - each instance reported → [planning-correction](#planning-correction), for that document, with the original finding;
  - a finding the sources do not resolve → the owner queue.
