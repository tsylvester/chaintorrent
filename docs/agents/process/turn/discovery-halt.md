# Discovery & Halt

When the work as scoped cannot be completed within the current file without crossing a boundary, the agent stops, reports, proposes, and waits. Halting with a clear report is a **successful** outcome, not a failure.

Applies to every turn, every file, both views. This is a Process topic — it governs all other work.

## What triggers a halt

Every trigger below is the same event: the work has reached the edge of its scope (see [scope](scope.md)). Stop the moment any of these appears:

- Completing the task requires touching another node folder, another package, or a file outside your assigned scope.
- A dependency is missing, or exists in the wrong owner or in a non-compliant form — a type, product form, receipt decoder, TypeScript guard, builder, port substitute, or helper that must first be built or corrected in its owning folder (see [tdd-ordering](../../standards/structure/tdd-ordering.md) for locate-before-create).
- A package cycle, folder cycle, or declaration-graph inner-selection cycle is encountered (see [boundaries](../../standards/structure/boundaries.md)).
- A function or file must be refactored to proceed — a function exceeds size/complexity limits or reads process-boundary state without an injected port (see [dependency-injection](../../standards/code/dependency-injection.md)), or a file still passes its length limit after its causes are removed (see [file-length](../proof/file-length.md)).
- The folder's module-documentation contract is underspecified, contradicts a planning document or rule, or lacks a required form property or branch, and the run's role product does not name that module documentation in words (a product of the folder's files alone does not).
- An out-of-band live service port-verification run fails, revealing drift between the live service, the port substitute, and recorded fixtures (see [integrationTest](../../standards/testing/scopes/integration/port-verification.md)).

### What is not a halt trigger

Finishing the file or node folder you were given is never one of these, however terse a prose summary was. An auxiliary builder, TypeScript guard, or checklist case required by the folder's exported interface and governing standard is inside your scope (see [scope](scope.md)). Halting there stops for permission you already have.

The line is the boundary, not the effort. Reaching past the assigned file or node folder is a halt. Doing all of the assigned unit is not.

## The discovery report

Produce a report with three parts and then halt:

- **Discovery** — what you found, grounded in the actual files and module documentation (including exact search patterns and paths searched when reporting a missing resource).
- **Impact** — the dependent folders/packages and the minimal planning updates required.
- **Proposed planning update** — the planned or amended node folder(s), build-manifest dependencies, module-documentation cross-references, requirement tags (or `@vN` revisions), and branch contracts needed (see [workplan-structure](../../standards/structure/workplan-structure.md)).

Then wait for explicit permission (or, in an orchestrated run, end the run so the orchestrator routes the report). Do not attempt the cross-folder edit, implicit refactor, or out-of-scope touch on your own.

The permission you are waiting for is **for the boundary crossing** — the other folder, the refactor, the planning update. It is never permission to follow a rule you have already read (see [scope](scope.md#infill-and-report--never-ask-permission-to-comply)).

## The report proposes compliance, never a choice between violations

A halt report names **the compliant action** and the boundary that blocks it. Where the rules and sources settle the matter, it does not present the user with options. It never, in any case, presents an option that violates a topic — not as a question, not as an alternative, not as "or I could."

**Every prohibition in this instruction set is paired with a prescription.** [guards](../../standards/code/guards.md) forbids re-authoring a foreign guard **and** gives the predicate search and the halt that follows it. [mocks](../../standards/testing/mocks.md) forbids mocking an imported symbol **and** says to locate the builder or port substitute in its home package. [types](../../standards/code/types.md) forbids minting a union inline **and** says to propose the planning update that declares it in its owning interface. [mocks](../../standards/testing/mocks.md) forbids a `Default` bound to manufacture a value **and** names the handed, produced, and independent forms that replace it. There is no rule here that only forbids.

So a prohibition is never the end of your analysis. If you have found the rule that blocks your plan and not the rule that replaces it, you have stopped reading one paragraph early — go back to the same topic and finish it.

**If every option you can see violates a topic, that is the proof you are still routing around the rule rather than reading forward from it.** The compliant action exists; you have not found it yet. Asking which violation to commit is not a discovery report — it converts your unfinished reading into a decision for the user, who then hands you back the topic you already had.

**Where the sources leave something open, the report says so and never fills it in.** When a value the work needs is in no source, when two sources conflict and no rule settles which one holds, or when more than one compliant action remains, the report names exactly what is unsettled, where you looked, and each compliant action with what it changes. That is not a choice between violations: every action it names complies. A value you chose yourself, stated as though a source held it, is the failure.

Worked example. The TypeScript guard test needs `buildFoo`; the only `buildFoo` you can find lives outside `Foo`'s owning folder.

> **Wrong** — "I'm not supposed to import a mock from anywhere but the owning folder,
> and the only one I can find is elsewhere. Should I import it anyway, or write one inline
> here?" Both options violate [mocks](../../standards/testing/mocks.md), and the report asks the user to pick one.

> **Right** — *Discovery:* `foo.mock.ts` exports no `buildFoo`; the only builder of that
> name lives in an unrelated package. *Impact:* `foo`'s folder must export the four mock
> symbols for `Foo` before this guard test can consume them. *Proposed planning update:*
> the planning update to `foo`'s folder adding those symbols.

Nothing in the right-hand version is a question. It is the prescribed action, the file that blocks it, and the node that unblocks it.

**Halt-report canary.** A report that asks which non-compliant option to take, that offers the user an option violating a topic, or that names no compliant action at all, is discarded (see [traceability](traceability.md)). All three are checkable at a glance, and all three prove the topic was read for permission rather than for instruction.

## Halting is the successful outcome

A correct halt with a complete report **is** the completed task. Producing a compiling, plausible result by working around the boundary is the failed task — even if it passes. When a topic says "report and halt," reaching that report is success, not a dead end.

## Do not ruminate on workarounds

Even *thinking about* how to get around the one-file boundary is itself the discovery. The instant you find yourself reasoning toward a workaround, stop and report — do not develop the workaround first.

If you are corrected or realize you deviated, stop, report it, and wait for direction. Do not self-remediate in a way that risks a further violation; repeated correction means halt immediately (see [precedence](precedence.md)).
