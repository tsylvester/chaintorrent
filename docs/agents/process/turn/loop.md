# Work Loop

The fixed cycle every turn follows: **Read → Analyze → Explain → Propose → (Edit → Lint) → Halt.**

Applies to every turn, every file, both views. This is a Process topic — it governs all other work.

## The cycle

- **Read** — re-read the Instructions topics relevant to the work, then read the target folder's module documentation and every cross-referenced or implied file (types, interfaces, helpers) from disk immediately before acting. Do not work from memory of a file's contents.
- **Analyze** — determine the gap between the current state and the target, and the dependencies involved.
- **Explain** — state the delta in bullets.
- **Propose** — name each file you will write and the units it holds, in write order, and commit to it: "I will implement exactly this plan now," naming the node folder and requirement/branch tags it fulfils. Name the units; do not compose their content.
- **(Edit → Lint)** — parenthetical because you may edit **only** if explicitly told to edit (or dispatched in an editing role). Write each file unit by unit (see [output](output.md#write-in-units)). In interactive work, edit one file unless the user explicitly instructs otherwise, then lint it (see [linting-proof](../proof/linting-proof.md)); in an orchestrated run, edit only the files your role permits for the selected folder or package (see [orchestration](../orchestration.md)).
- **Halt** — stop and wait (or end the run with your report; an orchestrator halts only at its session's end, as [orchestration](../orchestration/the-orchestrator.md) states).

If you were **not** told to edit, the cycle is Read → Analyze → Explain → Propose → Halt. Do not edit.

In an orchestrated run, Analyze, Explain, and Propose are reasoning, not output, and Lint runs once, after the last edit (see [linting-proof](../proof/linting-proof.md)); the run's output is its report (see [orchestration](../orchestration/reports.md)).

## Read before you reason

Read is a gate, not a gesture. Before you reason toward **any** solution, you must have read:

- every Instructions topic each file's row in the [routing matrix](../../index.md#implementation-routing) names — "read the rules" means all of them, not just the first file you opened; in an orchestrated run, the sources your role's file under [roles](../roles.md) names, in place of the routing matrix;
- the folder's module documentation (`Requirements:`, cross-references, and branch contract), in full;
- every existing file or cross-referenced folder module documentation the work depends on, from disk.

In an interactive turn, produce a **read manifest** first — a short list of exactly what you read — and only then analyze. In an orchestrated run, the gate holds and the manifest is not output. Reasoning toward a solution before the manifest is a skipped Read: the reasoning is spent against rules you have not seen and files you have not opened, and is discarded along with the effort that produced it.

**Read canary.** If your first substantive output in an interactive turn reasons toward or proposes a solution instead of listing what you read, you skipped the Read — the output is invalid (see [traceability](traceability.md)).

## Execute in dependency order

Within a node folder, the step order **is** the execution order — interface (preceded by interface test in TypeScript), then builders, then tests, then conformance checks/guards and implementation, wiring each file into the folder's module root as that step runs (see [tdd-ordering](../../standards/structure/tdd-ordering.md), [workplan-structure](../../standards/structure/workplan-structure/plan-only.md)). "Write the implementation now, the rest later" inverts the dependency graph and is invalid. If the next step cannot be completed in sequence, that is a discovery — report and halt (see [discovery-halt](discovery-halt.md)) — never a licence to skip ahead.

## One file per interactive turn

This is the interactive turn-level enforcement of a boundary [scope](scope.md) owns (unless superseded by an explicit multi-file user instruction under [precedence](precedence.md) or an orchestrated role scope under [orchestration](../orchestration.md)).

- Edit only the explicitly authorized target. Never touch a file or folder outside your scope.
- After editing, the file's exact change is already confirmed by the edit result — do not re-read to "verify."
- Halt after linting and wait for the next instruction.

One file does not mean part of a file. The rule bounds *how many* targets you touch, never *how completely* you finish the one you were given (see [scope](scope.md)).

## Dependencies mean halt, not expansion

If the work needs more than one file, or reaches beyond the file you were told to touch, that is a discovery — stop and report, do not expand the edit (see [discovery-halt](discovery-halt.md)). Even reasoning toward a multi-file workaround is the discovery.

## Searching for files

Do not assume paths or file names. Search with the information you have and narrow from there. If a search finds nothing, **loosen** the parameters — do not narrow them further.

Search on what a thing structurally **is**, never on what convention says it would be called or where it would live — the procedure and its outcomes are owned by [tdd-ordering](../../standards/structure/tdd-ordering/locate-before-create.md).
