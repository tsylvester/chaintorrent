# Workplan Structure

A workplan is an ordered set of nodes. Each node is the complete unit of work for **one source file**. This topic owns node anatomy, how the agent handles the workplan, and the correct/incorrect node constructions. [tdd-ordering](tdd-ordering.md) owns the RED→GREEN cycle and element order the node carries; this topic owns the container.

The node is this repo's unit of scope, so every rule below is an application of [scope](scope.md): the node is where a boundary is drawn, and the author drawing it decides what falls inside so the implementer never has to.

Cited by: construction view (the workplan author builds nodes) and, for handling rules, every turn. Governed by all Process topics.

## Idemopotent, bounded, and tautological

- The workplan node must be written tautologically and idempotently so that it is correct regardless of the state of the implementation.
- The workplan node must be descriptive and directive, saying what must be true for the node to be correctly implemented. 
- The workplan is transformed into files by a low-reasoning agent. 
- The low-reasoning agent is explicitly instructed not to try to solve any undescribed code challenges. 
- The workplan nodes are revised in place if a change is required. 
- If a node is written conditionally or statefully, the implementation agent is forced to reason about the conditions or states. That is an undescribed coding challenge, which the agent is forbidden to solve. 
- The workplan node cannot contain a statement that will be invalidated by progress in the implementation, which is both conditional and stateful, for example "nothing else", "carries exactly", or ordinals that count contents of files.
- What a node "is" is bounded, exact, and specific, what a node "is not" is infinite, unbounded, and impossible to specify. 
- Negative statements, when required, must describe exactly what is to be changed or removed, not ambiguous blanket statements.  
- Test your work: Reread it after writing and ask if the statement is tautological; or if it is conditional and stateful. If the statement is always true, it is valid. If it is conditionally or statefully true, rewrite it to be tautological. 

## Node anatomy

- A top-level node addresses exactly **one source file** and its entire support system — its interface, interface test, mock, guard test, guard, tests, provides, and integration tests, to the extent the work requires them. This is inviolate.
- One source file per node. You cannot add a second source file "for one small edit." `function1.ts` and `function2.ts` are different nodes.
- All changes to a source file and its support live in **that file's one node**. Do not split a single source file across multiple nodes, and do not create multiple sequential nodes that edit the same set of files, except a family location's increment (see [families](families.md#a-further-concrete-extends-its-family)).
- Files that have no types and no tests (e.g. a database migration) are the only ones exempt from the full support-file structure.

A node names **elements**, not the symbols inside them. That is not an omission to be corrected by longer nodes — the symbols are a fact on disk, read from the interface's export surface, and a node that tries to enumerate them dates the moment the interface changes. What the node owes is the boundary; what the standards owe is completeness within it (see [scope](scope.md)).

## New packages vs. existing files

- A **new** package's node adheres to the entire node template — omit no element — so new work is born aligned to current standards.
- When editing an **existing** file or package, the node includes only the elements the work requires. Do not retrofit an existing file to the full template unless the user explicitly directs it — that would rework otherwise-functional components for no reason.

## Planning sections and conditional omission

Some node elements are **planning sections**, not files: intent and position, dependencies and injection, interaction semantics (`interaction.spec`), construction, directionality, and completion criteria. The node reasons through them; it does not create a file for them.

An element — file or planning section — is included whenever the work touches its concern, and omitted **only** when the work's nature removes that concern (for example, a minor edit to an existing, well-constructed file that changes no interaction pattern and touches nothing about construction). This is conditional, not discretionary: the context decides whether an element applies, never the author's preference or convenience. When in doubt, include it.

## The interaction spec is a branch contract

The implementation body is the one element no template can capture — its logic is the variable. The `interaction.spec` fills that gap: it specifies the body as a **branch contract** so the implementer assembles it rather than inventing it.

For each branch the function takes, the spec states:

- **Condition** — the input state or check that selects this branch.
- **Decision** — the guard or comparison applied (see [guards](guards.md)).
- **Dependency call** — which injected dependency is invoked, if any.
- **Outcome** — the exact success flavor returned, or the error propagated or raised (see [errors-and-returns](errors-and-returns.md)).

Every branch ends in a member of the return union; none falls through untyped. With the branch contract complete, the implementation is assembly — guard the payload on entry, then realize each branch exactly as specified. A branch contract stops at the contract; it is not pseudocode for the whole function body.

## The interaction spec carries the integration elements

In Rust, the `interaction.spec.md` also declares the node's integration elements. This is how an integration obligation travels from a producer to its consumers while every node stays stateless: each element is written from this node and the nodes beneath it, never about a consumer, and the consumer that comes after reads it and answers it.

- **Own entries** — cross-module properties no unit test of this node can prove. An entry states, in this node's own terms, the condition and outcome, the input variation that separates a pass from a fail, and the failure or edge that must survive composition.
- **Callee dispositions** — every entry of every direct dependency is dispositioned. *Absorbed*: this node's private integration test proves it, and the disposition cites that test element. *Carried*: the property survives this node's boundary; the disposition cites the callee entry by name and restates it only where this node transforms it, in this node's terms.
- **Route** — a carried entry states the chain of real functions it passes through, by name, ending at this node, and the outer-edge collaborators that chain reaches. The author reads the callee's route and extends it with this node, so the node that hosts a public test is self-contained.
- **Private surface** — the entries proven inside the crate: the chain of real functions, the outer-edge collaborators that are mocked, and the observable result.
- **Public surface** — present only when the node's boundary is a public entry (see [boundaries](boundaries.md#public-entries)): what an outside caller invokes, what it observes, and the entries, own and carried, that the public integration test proves.

Entries are addressed by name and cited, never numbered and never copied. An entry references only its own node and the node's dependencies; it never refers to a consumer, a later node, or what a consumer will do. The nodes of the direct dependencies are the only other nodes an author reads for this, and an entry is dispositioned in the consuming node, never deferred to the node that hosts the public test.

### What the integration flow edits in a node

Authoring the integration elements of a node touches exactly these parts of that node, and every one is written in the node that owns it, so the carry-forward needs no other edit:

- the spec's own entries, callee dispositions, routes, and private surface;
- the spec's public surface, when the node's boundary is a public entry;
- the private integration test element, when the node completes an in-crate chain;
- the public integration test element, when the node's boundary is a public entry.

The private integration test element is `integration_test.rs`, never a unit test file; the unit test element holds no integration block (see [integrationTest](integrationTest.md#integration-private)).

**Disposition canary.** A node whose spec leaves undispositioned a direct dependency's entry that passes through one of its functions or ends at one of its tests, cites an entry that does not exist, marks an entry absorbed without citing the private integration test element that proves it, or states a carried entry without its route is malformed and discarded (see [traceability](traceability.md)). An entry for an arm no input reaches is outside this canary.

## What is never its own node

- **Types and interfaces are never independent nodes.** A type is only ever edited so a source file can consume it, so the type edit lives in the node for the first source file that requires it — together with that type's interface test, guards, and guard tests.
- **Guards and guard tests are never separated** from the interface that uses them; they are steps in the consuming source file's node.
- **A commit is never its own node.** The commit step is the last step of the last node in a completed set of work (see Handling → Commits).

A single node **may** edit several interfaces and guards to provide for its one implementation file. Many producers, one implementation, per node.

## Identity and ordering

- **Nodes are not numbered.** They use relational references to other files only. Relational references survive insertion and reordering; numbering is brittle and forces a ripple edit of every later node on any change.
- **Nothing else is numbered either.** The prohibition is not specific to nodes — it covers sprints, epics, phases, workstreams, milestones, and any other container an author might invent. Numbering a group is the same brittleness one level up: insert or reorder one item and every later ordinal must be rewritten. Address every grouping by its dependency role, never an ordinal — "Sprint 2" or "Phase 3" is numbering.
- A node is addressed by its deepest unique path segment.
- Intra-node and inter-node work is dependency-ordered, producers first. The order itself is owned by [tdd-ordering](tdd-ordering.md); the author confirms nodes sit in that order and moves a dependent node after its provider if not.

## Workplan files

A workplan file holds the nodes of one milestone for one encapsulated unit. The unit is a family, which is its crate, or, for source units that belong to no family, the cluster their subgroup file of the [dependency map](../project-planning/dependency-map.md) names. A family whose source units fall in more than one milestone has one workplan file in each of those milestones.

The file lives at `docs/workplans/<milestone>/<unit>.md`. `<milestone>` is the milestone's heading in [milestones.md](../project-planning/milestones.md), and `<unit>` is the family's or cluster's name in its subgroup file, both in kebab case. A file is addressed by that path. Neither segment carries an ordinal (see [Identity and ordering](#identity-and-ordering)).

The file opens with its header, which is links and nothing else:

- the milestone's section in [milestones.md](../project-planning/milestones.md);
- the unit's anchor in its subgroup file;
- every upstream workplan file, which is each file holding a node that a node of this file depends on in the subgroup file's `Depends on` column.

The header states nothing those documents state, so a workplan carries no copy of a problem statement, objectives, or expected outcome. It names no downstream workplan file. A workplan file's consumers are found from their own headers.

Beneath the header, the file's nodes stand in the dependency order of their subgroup file, each family location's increment node after the concrete it adds.

A node not yet authored is its title line alone: the checkbox and the ticket's `crate/module` path, with no title text and no elements beneath it. Authoring the node writes its title and its elements into that line's place.

## Incrementing an existing workplan

- Preserve all existing detail when adding requirements. We increment and improve, not replace — unless the user explicitly changes an existing requirement.
- If a prior version of a node exists, copy its state and revise that state to match the new requirements; every line the revision changes reopens, as [Handling the workplan](#handling-the-workplan) states.
- Console logs and fixes derived from test output are not documented in the workplan **unless** the output shows a requirement is misstated and must be corrected.

## The workplan states what is, never what it was

A node is an instruction to the implementer, not a change log. It states the current requirement as fact. It does not litigate the file's history, and it carries no `AMENDED` / `CORRECTED` / `REVISED` / `RATIFIED` / `UPDATED` / `RESOLVED` markers, dated amendments, or "was X, now Y" narration.

When a requirement changes, revise the node **in place** so it reads as the single current instruction — the superseded wording is deleted, not annotated. What the author once thought and later corrected is irrelevant to the implementer; only what the implementer must do now belongs in the node. Tests follow the same rule (see [tests](tests.md)).

## Handling the workplan

- Do not edit the workplan without explicit instruction. When instructed, make the edit exactly as described and reopen every line it touches, as the next bullet states, unless the same assignment corrects the files too, as the bullets below state. Reopening is part of the edit, never a separate permission. Marking a line `[✅]` still requires explicit instruction.
- **An edit that leaves work for another implementer reopens what it touches.** A checkbox records whether the files on disk meet the line as it is written now: `[✅]` means they do; `[ ]` means they do not, or have not been checked since the line was written. Every line an edit adds or revises is set to `[ ]`, and so is the first line above it with a lesser indent value, up to and including the node's top-level line. Deleting a line reopens its parent the same way. Only the edited lines and the lines above them with a lesser indent value change; their siblings keep their status. A wording-only change reopens too. The editor does not judge whether the code still meets the new text; the implementer does, by diffing each `[ ]` line of the reopened node against the files on disk and doing what is unmet.
- Never leave an edited line, or any line above it, `[✅]` when the work it describes is left for another implementer. A false `[ ]` costs one diff. A false `[✅]` hides the work for good, because no implementer re-reads a node marked done.
- **Reopening hands work to another implementer; it is not done when no work is handed off.** When one assignment both revises a node and brings the files on disk to meet every revised line, the editor leaves each line's status as it was before the edit, because no unmet work remains for another implementer to pick up. The editor does not reopen the lines, does the file work, and closes them again; that round trip is a no-op. If the assignment halts before the files meet every revised line, the editor reopens each line the files do not meet and every line above it, up to the node's top-level line, before halting, as the bullet above states.
- **Status canary.** An edit that leaves an edited line, or any line above it, marked `[✅]` while the files on disk do not meet it is discarded (see [traceability](traceability.md)).
- Do not emit full workplan nodes in chat unless explicitly told to for that turn. The Read → Analyze → Explain → Propose cycle and EO&D reporting do **not** by themselves authorize emitting node content (see [output](output.md), [loop](loop.md)).
- Document every edit within the workplan. If required edits are missing from the plan, explain the discovery, propose the new node, and halt — do not improvise (see [discovery-halt](discovery-halt.md)).
- Obey the user first, then the Instructions topics, then the workplan. Never hide behind the workplan to ignore a direct user correction (see [precedence](precedence.md)). If the user tells you to work without updating the workplan, obey without complaint.
- **Commits:** a commit step belongs in the last node of a completed set of work — generally once a producer → implementation → consumer chain can be integration-tested. The integration test is an obligate inclusion in the last node of that chain; never strand integration tests or commits in a node of their own. In Rust the private integration test is hosted by the node that completes the in-crate chain, and the public integration test by each node whose boundary is a public entry. The agent never runs the commit itself (see [environment](environment.md)).

## The To-Do list — debt the workplan has not scheduled

A workplan carries a **To-Do list** alongside its nodes. It holds work that has been *found* but deliberately not *scheduled*: non-compliance an agent met while doing something else, and correctly did not stop for.

Its only supplier is the found-and-usable outcome of locate-before-create (see [tdd-ordering](tdd-ordering.md#outcomes-of-the-search)) — a resource found and usable, but non-compliant in ways that do not block the task. A builder under the wrong name, a mock in the wrong folder, a guard owned by an interface that should not own it. The work proceeds using what exists, and the defect is recorded rather than fixed in passing, because fixing legacy opportunistically in the middle of another task is how one file's work becomes several.

### It is not a way to defer a halt

**If a topic tells you to stop, you stop.** An untyped value ([types](types.md)), a missing producer, a function that needs refactoring to proceed ([dependency-injection](dependency-injection.md)), a guard that does not check what you need ([guards](guards.md)) — every one of these is a halt, and none becomes a To-Do entry because writing it down felt more productive than stopping. The To-Do list receives only what no topic required you to stop for.

An entry that would have been a halt is a halt that was skipped, and the file it was skipped in is already wrong.

### An entry is not a node

Entries are prose, not node structure. They are not dependency-ordered, carry no elements, and are never numbered ([Identity and ordering](#identity-and-ordering) applies here as everywhere). Each states:

- **What was found** — the actual symbol or file, not a category.
- **Where** — the real path.
- **What resolving it would take** — the shape of the work, not a plan for it.

When an entry is scheduled, it becomes a node and is authored through the ordinary path — by the workplan author, in the template, dependency-ordered. Nothing is implemented straight from a To-Do entry; the entry is a record that work exists, never an instruction to do it.

### The agent reports entries; it does not write them

Recording debt is not an exemption from anything. The agent does not edit the workplan without instruction (above), does not write to files it was not directed to write ([output](output.md)), and edits one file per turn ([loop](loop.md)) — and the file it is editing is not the workplan.

So the agent **reports the entry in its final response**, in the form above, ready to be placed. Recording it is the user's action, exactly as with a proposed node. An agent that appends to the workplan mid-task has edited a second file to avoid mentioning something.

## Canaries

The node template carries three canaries. An actual node **omits** two teaching-only elements the template shows — the `## (number) (type)` section headers and the `Conforms to:` lines — and **preserves the template's line breaks**. The `Conforms to:` citations are authoring guidance: the author reads each element's topics and obeys them while writing that element, but never prints the citation into the node, where it is only noise. Violating any of the three proves the structure is not being followed — if a canary trips, the node is discarded. (The canary mechanism itself is owned by [traceability](traceability.md); these are its specific applications to the node template.)

## Resolve decisions in the node, do not defer them

The author turns ambiguity into named, reusable components so the implementer instantiates rather than invents. Whenever the answer is knowable at authoring time, the node states it outright — exact paths to touch or import from, exact existing symbols to reuse (located, not assumed), the exact owning interface of every new symbol, and a copy-worthy pattern to follow (a topic's template, or a named prior node).

Resolution follows three tiers, in order:

1. **Name it.** If the author can determine the path, symbol, guard, or import, the node names it. This is the default and covers most cases.
2. **Search it.** If the node does not name it, the implementer uses the topic's deterministic search procedure — never a guess (the predicate search in [guards](guards.md), locate-before-create in [tdd-ordering](tdd-ordering.md)).
3. **Halt.** If neither the node nor a search resolves it, that is a discovery: report and halt (see [discovery-halt](discovery-halt.md)).

Guessing is never a tier. A node that tells the implementer to "infer," "determine whether," or "figure out" which symbol to use has deferred an authoring decision — the "check if / validate that" defect below. The author resolves it now.

## Node constructions — wrong vs. right

The author does the thinking so the implementer does not. Every node must be grounded, complete, and self-contained enough that the implementer can act from the node and the referenced file alone.

| Wrong construction | Correct construction |
|---|---|
| One node for the interface, one for the guards, one for the test+source | Interface tests, interfaces, guard tests, and guards go in the node for the **first source file** that consumes them |
| `function1`, then `function1-test` | The test is written **before** the implementation |
| Moving a test after the implementation it covers | The test always precedes its implementation — RED before green; the order is immutable ([tdd-ordering](tdd-ordering.md)) |
| Lumping a test and its implementation into one step | Each element is its own step in the fixed order; a test and its implementation are never merged ([tdd-ordering](tdd-ordering.md)) |
| `func1-test`, `func2-test`, `func1`, `func2` | Each source file gets **its own node** fully describing its changes and support files |
| An interface or guard edit orphaned in its own node | The type edit goes in the node for the implementation file that requires it, along with its interface test, guards, and guard tests |
| Cramming several implementation files into one node | One node hosts a single implementation file (but may edit several interfaces/guards for it) |
| A commit step at the end of every node | A commit step only where a defined set of work completes and the whole call stack is updated |
| A separate node for integration tests or commits | The integration test and commit are steps in the **last node** of the chain they prove |
| A callee's integration entry restated in the consumer, left undispositioned, or deferred to the node that hosts the public test | Every direct dependency entry is dispositioned in the consuming node — absorbed with its test cited, or carried with its route |
| A node step that says "grep for", "check if", "validate that", "determine whether" | The author greps, checks, validates, and determines **now**, before writing the node. The implementer implements; it does not verify the work is complete |
| A node step that says "no change required" | Omit it. No-op inclusions are noise |
| A node carrying `AMENDED:` / `REVISED:` / "was X, now Y" history | State the current instruction as fact; delete superseded wording rather than annotate it |
| Numbering sprints, epics, phases, or workstreams | Everything is addressed relationally by dependency — no ordinals at any level, not just on nodes |
| A mock step that bounds a type parameter by `Default`, or derives `Default` over a generic overrides struct, to default a field or an output | The field is handed, produced through the production bound, or named by the mock concrete; the output of a function mock comes from the consumer (see [mocks](mocks.md#fields-with-no-default-rust)) |
| A mock concrete's own error variant for an arm an input reaches | The family's flavor, decided from inputs by every concrete (see [errors-and-returns](errors-and-returns.md#what-reaches-the-failure-decides-where-it-is-declared)) |
| A dead error branch in a mock's no-failure path | The conversion uses `expect` naming its invariant, and the mock carries no variant for it |
| A mock step that reaches a mock concrete's constant by choosing a type for its type parameter, or that adds the parameter to a builder not generic in it | The constant is declared once on an item with no type parameter, which the impl's associated item names and the builder reads (see [composition](composition.md#type-parameters-follow-dependency-rust), [mocks](mocks.md#fields-with-no-default-rust)) |
| A test element that has each block declare the nested consumers of several families, or a mock element that omits the case runner the subject's deps require | The interface element declares the case runner's types, the mock element provides its builders, levels, and runner, and each block declares one case consumer (see [mocks](mocks.md#the-case-runner--composing-families-for-a-subject-rust)) |
| A node outside a family that names one of its concretes, builds its selection, admits its settings, or states a member's declared value | The node consumes the family through its factory, consumer surface, declaration lookup, selection admission, or composition admission, and its `deps` element names that surface (see [families](families.md)) |
| A params field, case-params field, or test value supplying a value a received type or adapter determines | The level that receives the type or adapter reads the value and hands it inward (see [composition](composition.md#nested-calls-build-their-inputs-from-what-they-receive-rust)) |
| Revising a line of a completed node and leaving it, or any line above it, `[✅]` while the work is left for another implementer | The revised line and every line above it, up to the node's top-level line, are `[ ]`, so the implementer diffs the node against the files on disk and does what is unmet |
| Reopening a node's lines, correcting the files in the same assignment, and closing the lines again | The lines keep their status through the assignment; only lines the files still do not meet when the assignment halts are reopened (see [Handling the workplan](#handling-the-workplan)) |

## Precedence

This topic outranks the workplan it describes. A node that numbers its entries, hosts two source files, orphans a type or guard edit, strands a commit or integration test, or pushes verification onto the implementer is malformed — the author corrects it before it reaches an implementer.

## Node template

The groups are numbered `## N. Title` for teaching only. An **actual node omits every `## (number) (type)` header and every `Conforms to:` line**, and preserves the bullet line breaks (the three canaries above). The `Conforms to:` citations tell the author which topics govern each element — obey them while writing, but do not copy them into the node. Supply only what is specific to this file's work, and never restate a topic's rules in a node.

```
  ## 1. Intent & Position
  * `[ ]`   `objective`
    * Conforms to: families
    * `[ ]`   Define the *problem being solved* (not the solution)
    * `[ ]`   Separate functional goals (what must happen) from non-functional constraints
    * `[ ]`   Each goal is atomic and testable
  * `[ ]`   `role`
    * `[ ]`   Declare the node's role (domain/app/port/adapter/infra) and why it is appropriate
    * `[ ]`   Identify what this node must NOT do (out-of-scope responsibilities)
  * `[ ]`   `module`
    * Conforms to: boundaries
    * `[ ]`   Define the bounded context; what concepts/data belong inside vs outside

  ## 2. Dependencies & Injection
  * Conforms to: dependency-injection, boundaries, families
  * `[ ]`   `deps`
    * `[ ]`   For each dependency: provider, layer, direction (why allowed), purpose
    * `[ ]`   Confirm no reverse dependencies and no lateral layer violations
  * `[ ]`   `context_slice`
    * `[ ]`   The minimal interface required from each dependency; injection shape (pure interface)

  ## 3. Contract Definition (Truth)
  * Conforms to: tests#interface, composition, types, errors-and-returns
  * `[ ]`   `[function].interface.test.ts`
    * `[ ]`   Prove this function's contract for this work: type membership, return-union arms and flavors, invariants

  ## 4. Structural Boundary (Shape)
  * Conforms to: composition, types, errors-and-returns, dependency-injection, families
  * `[ ]`   `[function].interface.ts`
    * `[ ]`   Declare this function's signature: deps, params, payload, and the Success | Error return union
    * `[ ]`   In Rust, where the function's deps hold the types of more than one family, declare its case runner's types

  ## 5. Interaction Semantics (Behavioral Structure)
  * Conforms to: composition, errors-and-returns, guards, tests#integration
  * `[ ]`   `[function].interaction.spec`
    * `[ ]`   Declare the branch contract — per branch: condition, decision, dependency call, and the exact return-union outcome; plus side effects and ordering. Declarative, no code
    * `[ ]`   In Rust, declare the integration elements — own entries, callee dispositions with routes, private surface, and public surface where the boundary is a public entry

  ## 6. Simulation
  * Conforms to: mocks, families
  * `[ ]`   `[function].mock.ts`
    * `[ ]`   Provide the builders, invalidators, and function mocks this interface owns (before the guard test consumes them)
    * `[ ]`   In Rust, where the function's deps hold the types of more than one family, provide its case runner: the builders of its types, one level per family, and the runner

  ## 7. Enforcement (Runtime Boundary)
  * Conforms to: tests#guard, guards
  * `[ ]`   `[function].guard.test.ts`
    * `[ ]`   Prove each owned guard: no false positives, no false negatives (the case checklist)
  * `[ ]`   `[function].guard.ts`
    * `[ ]`   Implement each owned guard

  ## 8. Behavioral Verification
  * Conforms to: tests#unit, errors-and-returns, composition
  * `[ ]`   `[function].test.ts`
    * `[ ]`   Validate transformations and branching against requirements and the interaction spec
    * `[ ]`   Do NOT re-test type shape or guard correctness
  * `[ ]`   `[function].someOther.test.ts`
    * `[ ]`   If the function has multiple test files, include every one that must be updated

  ## 9. Construction
  * Conforms to: dependency-injection, composition
  * `[ ]`   `construction`
    * `[ ]`   Factory/constructor entrypoints; required deps at creation; no partially constructed instances

  ## 10. Implementation
  * Conforms to: composition, dependency-injection, types, errors-and-returns, guards, logging, families
  * `[ ]`   `[function].ts`
    * `[ ]`   Implement the behavior from requirements and the interaction spec
    * `[ ]`   Introduce no undeclared dependencies; bypass no guards or contracts

  ## 11. Internal Edge Validation — Rust only
  * Conforms to: tests#integration-private
  * `[ ]`   `integration_test.rs`
    * `[ ]`   Prove each entry the spec's private surface lists over the real in-crate chain; mock only the outer-edge collaborators it names

  ## 12. External Boundary
  * Conforms to: boundaries, families
  * `[ ]`   `[function].provides.ts`
    * `[ ]`   Export the public surface: interfaces, guards, functions, mocks

  ## 13. Edge Validation
  * Conforms to: tests#integration
  * `[ ]`   `[function].integration.test.ts`
    * `[ ]`   Validate provider → function → consumer across the approved boundary; mock only at the outer edge

  ## 14. Directionality (Graph Constraint)
  * Conforms to: boundaries
  * `[ ]`   `directionality`
    * `[ ]`   Confirm deps inward, provides outward, no unjustified cycles

  ## 15. Completion Criteria
  * Conforms to: tdd-ordering
  * `[ ]`   `requirements`
    * `[ ]`   Binary, observable, testable acceptance criteria, each mapped to a test

  ## 16. Versioning — only at the end of a complete set of work, not on every node
  * Conforms to: workplan-structure
  * `[ ]`   **Commit** `[type] [scope] [summary]`
    * `[ ]`   List structural, behavioral, and contract changes
```

## Element files by language

The template names elements with TypeScript suffixes. Each language realizes the same elements as follows; the element, its order, and its governing topics do not change.

| Element | TypeScript | Rust | Solidity | Solidity library |
| --- | --- | --- | --- | --- |
| interface test | `[function].interface.test.ts` | — | `[Contract].interface.t.sol` in the suite's `test/` | — |
| interface | `[function].interface.ts` | `interface.rs` | `I[Contract].sol` in the suite's `src/` | — |
| interaction spec | `[function].interaction.spec` | `interaction.spec.md` | `interaction.spec.md` | `interaction.spec.md` |
| mock | `[function].mock.ts` | `mock.rs`, behind the `mocks` feature | `[Contract]Mock.sol` in the suite's `test/` | — |
| guard test | `[function].guard.test.ts` | — | `[Contract].guard.t.sol` | — |
| guard | `[function].guard.ts` | — | the contract's `require` and custom-error revert paths | — |
| unit test | `[function].test.ts` | `test.rs`, a `#[cfg(test)]` module, split by behavior as `test_*.rs` | `[Contract].t.sol` | `[Library].t.sol` in the suite's `test/`: a `forge-std` `Test` contract calling the library's internal functions directly, over fuzzed parameters and the committed vector files, its revert branches asserted with `vm.expectRevert` |
| implementation | `[function].ts` | `mod.rs` | `[Contract].sol` | `[Library].sol` in the suite's `src/`: `library [Library]`, with its custom errors, enums and structs declared in its body beside its `internal` functions |
| private integration test | — | `integration_test.rs`, a `#[cfg(test)]` module of its own in the function's module directory | — | — |
| provides | `[function].provides.ts` | `provides.rs`, the module's only `pub mod` | the contract's public ABI | the library, which consumers import by name from `[Library].sol` and reach as `[Library].<member>` |
| integration test | `[function].integration.test.ts` | `[module]_integration_test.rs` under the crate's `tests/`, the public integration test | `[Contract].integration.t.sol` against a deployed suite | — |

In Rust a function is a module directory holding these files; crate directories are hyphenated and module directories underscored, and a node is addressed as `crate/module`. An interface lives in the module it provides an interface for and is authored in the node of the first consumer that needs it. In Solidity a suite is a directory under `contracts/` holding its own `src/`, `test/`, and Foundry configuration, the EVM suite at `contracts/evm`; a contract is one node addressed as `contracts/<suite>/Contract`, its Foundry test contracts are its test elements, and its constants and vectors are generated from the Rust reference rather than authored. A library is one node, addressed as `contracts/<suite>/Library`. Its code is compiled into each contract that calls it, so its boundary is crossed by that contract's integration test.

In Rust the unit test is `test.rs`, split by behavior as `test_*.rs`, and the private integration test is `integration_test.rs`, a separate file, so integration blocks are never mixed into a unit test file. The public integration test file carries its module's name because every public entry in a crate hosts its own file under `tests/`. TypeScript and Solidity have a single integration test; the private and public tiers and the integration elements of the interaction spec are Rust forms.

Element → topic citations, clickable: `module` → [boundaries](boundaries.md); `deps` → [dependency-injection](dependency-injection.md); `interface.test` → [tests](tests.md#interface); `interface` → [composition](composition.md) + [types](types.md) + [errors-and-returns](errors-and-returns.md); `mock` → [mocks](mocks.md); `guard.test` / `guard` → [tests](tests.md#guard) + [guards](guards.md); `test` → [tests](tests.md#unit); `implementation` → [composition](composition.md) + [dependency-injection](dependency-injection.md) + [types](types.md) + [errors-and-returns](errors-and-returns.md) + [guards](guards.md) + [logging](logging.md); `provides` → [boundaries](boundaries.md); `integration.test` → [tests](tests.md#integration), and in Rust the private and public tiers → [tests](tests.md#integration-private) and [tests](tests.md#integration-public); the `interaction.spec` integration elements → [integrationTest](integrationTest.md).

## Legend

You must use the EXACT format of the node structure. Do not modify, adapt, or "improve" the bullets, square braces, ticks, nesting, or node structuring — they are mandatory and unalterable.

```
*   `[ ]` [path]/[workspace] Work step the files on disk do not yet meet as written, unstarted or reopened (see Handling the workplan). Each node is addressed by its deepest unique segment.
    *   `[ ]` [subfolder]/`filename`. Elements nest as shown; subnodes show the path/file to address that element.
        *   `[ ]` [subfolder]/[subfolder]/`filename` Nesting can be as deep as logically required.
*   `[✅]` A step the files on disk meet as written, at any depth.
```

## Component type labels

`[DB]` migration · `[RLS]` row-level security · `[BE]` backend logic · `[API]` API client library · `[STORE]` state management · `[UI]` frontend component · `[CLI]` · `[IDE]` · `[TEST-UNIT]` · `[TEST-INT]` · `[TEST-E2E]` · `[DOCS]` · `[REFACTOR]` · `[PROMPT]` · `[CONFIG]` · `[COMMIT]` · `[DEPLOY]`.


