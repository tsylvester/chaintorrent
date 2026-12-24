# validate-discovery

One role's declaration; the common rules of every declaration are in [roles](../../roles.md).

- **Mode:** [Reviewer](../../modes/reviewer.md).
- **Selection:** one [owner-queue](../../orchestration/owner-queue.md) item of kind discovery report or proposed correction, in an [orchestrate](../orchestrators/orchestrate.md) session, with each earlier item its **Source** names, and the worktree of the unit that halted where that holds unlanded work. Never an item that proposes an [adopted change](../../../standards/structure/workplan-structure/adopted.md) or answers a rejected story: the owner releases those.
- **Sources:** the item; for each folder it names, its source-unit row, each milestone entry whose Scope names it, the technical requirements they cite, and the research requirements those cite; every other planning document the item names; the topics governing each thing the item would change, from [index](../../../index.md#implementation-routing), with [workplan-structure](../../../standards/structure/workplan-structure/edges.md), [boundaries](../../../standards/structure/boundaries.md), and [locate before create](../../../standards/structure/tdd-ordering/locate-before-create.md); and, from disk, the module documentation, package root, build manifest, and files of each folder the item names and of each folder that uses what the item would change.
- **Product:** one verdict on each discovery the item holds that can be resolved apart from the others, and **no edit to any file**. It checks:
  - **the finding**: what the item says is missing, wrong, or in conflict is so on disk, and the planning documents require what it says they require;
  - **the solution**: every change it proposes meets each topic that governs it, and leaves no rule broken elsewhere;
  - **the reach**: the item names every folder, consumer, builder, generator, contract runner, and test the change would break or leave out of date, states correctly whether each folder is built or plan-only, and names each built folder that must be revised together with another as a coupled set;
  - **the grounding**: every value, name, requirement, and dependency it proposes comes from a source it cites, and none is left for the run that applies it to choose.
- **Verdicts:**
  - *validated* — all four checks pass, and nothing in it is the owner's to decide;
  - *not a discovery* — the sources already settle what the halted run reported, so that nothing outside its scope needs to change. The verdict quotes the text that settles it;
  - *defective* — a check fails, and the sources settle what the item should say instead. The verdict states each finding with its location and evidence, and never rewrites the proposal itself;
  - *owner decision* — any of these holds:
    - something it needs is in no source, or two sources conflict and neither the rules nor the planning documents settle which one holds;
    - more than one compliant solution remains, and they differ in what a user observes, what is persisted or sent, a dependency admitted, or the scope of the work;
    - it would change an owner record, a research conclusion, a rules topic, adopted code, a file no role may write, or the **Run** or **Owner sees** of an accepted story.

    The verdict states the exact question, each compliant answer, and what each one changes.
- **Report:** each verdict, with what its definition above requires; for a validated one, each folder and planning document it changes and any coupled set; and, for more than one, which part of the item each covers.
- **Routes:** each verdict → [orchestrate](../orchestrators/orchestrate.md), which routes it:
  - validated → [correction](correction.md), as a released item;
  - not a discovery → the role that halted, for the same selection, with this report;
  - defective → [correction](correction.md), with the item and this report, then a new run of this role on the revised proposal;
  - owner decision → the owner queue, as an item of kind question or decision.
