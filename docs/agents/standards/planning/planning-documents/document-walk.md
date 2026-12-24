# The document walk

Part of [Planning documents](../planning-documents.md).

The [orchestrate-planning role](../../../process/roles/orchestrators/orchestrate-planning.md) performs the whole document walk, and the [orchestrate role](../../../process/roles/orchestrators/orchestrate.md) the part [the document pass](#the-document-pass) states. It is performed directly over the planning documents, the owner records, the research areas, and the [owner queue ledger](../../../process/orchestration/owner-queue.md), with no script, marker, or checkbox, and no stored state but its [handoff's](../../../process/orchestration/handoff.md) path lines:

- What already exists comes first. No concept interview starts, and so no chain document is ready, until these are done, each where it applies:
  - where [background](background.md) exists, its register, each reading, and its proposal;
  - where the repo holds [adopted code](../../structure/workplan-structure/adopted.md), the [as-built](as-built.md) inventory, the entry of each area that holds a way in, and the proposed stories.
- Once a concept record exists, new or changed background is read and proposed in the same way, and holds nothing up. An unanswered [proposal](owner-records.md) holds nothing either.
- No chain document is ready while an entry a story or document run asked for is not done.
- A chain document is **ready** when it is not written, every chain document its [chain row](chain.md#documents) lists under **Reads** is done, and every research area whose requirements file names it as the gated document is concluded.
- A chain document is **written, not validated clean** when it is on disk and no [validate-document](../../../process/roles/document/validate-document.md) run has reported it clean since its last edit, including an edit validate-document itself applied. A link-out edit and a refined row ([authoring](authoring.md), "Move and link") are not such an edit.
- A chain document is **done** when it is written and its last validate-document run reported it clean with no edit. Once `business_case` (`business-case.md`), `business_case_critique` (`business-case-critique.md`), and `business_case_revised` (`business-case-revised.md`) exist on disk, they are preserved as-is across later revision passes and treated as done without amendment or re-validation.
- An **upstream change** is a change to an owner record, a research conclusion, or a done chain document, or a held finding against one, including each of these an owner-queue item of kind upstream change records. A document is **stale** when it is revisable and reads a changed document (its [chain row](chain.md#documents) lists it under **Reads**); for a research conclusion, its gated document and that document's readers are stale; for a held finding, its target document is stale; for a story, as the next entry states. Every pending upstream change is taken together: each stale document is amended once, in chain order, after every document it reads is done, and validated again. An amendment that alters nothing in its document writes nothing, and that document changes nothing downstream.
- A **story change** in an owner record makes stale only what it reaches, and its readers follow only where a document they read changes:
  - a story or requirement changed or retired: each revisable document that cites its identifier;
  - a story added: `feature_spec`, the first document that carries stories;
  - an owner's statement of story order: `story_book`;
  - **Accepted** filled in ([owner records](owner-records.md)): nothing, since acceptance is not an upstream change.

  Every other change to an owner record, a requirement added among them, makes each document that reads it stale.
- An **as-built change** is an upstream change that makes stale only each revisable document that cites a changed or removed observation or inventory row, and the document whose run asked for a new entry. An entry a commit made stale is surveyed again when planning next needs its area.
- A **loop pass** runs the [revision loop](chain.md#the-revision-loop). It starts when the regenerated `dependency_map` differs from its baseline: the map as last committed (`HEAD`), or, where it has not been committed since the last regeneration, the map whose content hash the [handoff](../../../process/orchestration/handoff.md) records. A held finding against an earlier loop document also starts one. Each loop document that reads a changed document is amended and validated, in chain order, then the `dependency_map` is regenerated. The loop is **settled** when a regeneration changes nothing. After `loopBound` passes without settling, the loop goes to the owner queue.
- The chain is **complete** when every chain document before the revision loop is done and the loop is settled.

In an [orchestrate-planning](../../../process/roles/orchestrators/orchestrate-planning.md) session, a done chain document is ready for the owner's document commit.

<a id="the-document-pass"></a>
## The document pass

Building changes what the written chain should say. The [orchestrate role](../../../process/roles/orchestrators/orchestrate.md) carries each such change through the chain itself, in the ordinary course of its session: it asks the owner nothing the sources settle, and waits for no orchestrate-planning session. A **document pass** is the part of this walk that takes upstream changes and settles the revision loop, run over the chain documents already written.

- **What it takes.** Every upstream change pending when it starts, together:
  - a chain document that a planning-document commit changed anywhere but in its links and refined rows;
  - a linked-out entry or refined row that a `correction` or `planning-correction` commit changed. It makes stale only each revisable document that states, outside its own entries and refined rows, the identifier, package, or dependency that changed;
  - a held finding that a run of the session reports against a revisable chain document;
  - an owner record that an owner's answer to an owner-queue item changed, other than by a story change;
  - each open [owner-queue](../../../process/orchestration/owner-queue.md) item of kind upstream change, whichever session wrote it.
- **Where a change waits.** The [handoff](../../../process/orchestration/handoff.md) holds each change until a pass takes it. None is written to the owner queue.
- **Order.** Each chain document a commit changed is validated first, as one written and not validated clean. Each stale document is then amended and validated, in chain order, after every document it reads is done. The loop then runs until it is settled, its first baseline being the map at the commit the pass started from.
- **One at a time.** A pass starts as soon as a change is pending and no pass is running. A change that arrives during one is taken by the next. `loopBound` counts the loop passes within one document pass, and the document passes in a row that take only what the pass before them reported; past it, what remains goes to the owner queue.
- **One commit for each document.** Each document is a [unit](../../../process/orchestration/units-and-worktrees.md) of its own, and lands in its own planning-document commit once it is done.
- **It holds no path of the build.** A document with uncommitted changes in the main checkout is left until they are committed, and only it and its readers wait.
- **What still goes to the owner.** An amendment writes only what the rules, a source the document reads, a released correction, or an owner's answer settles. It leaves everything else as it stands and states it as an open question. A change to a story's statement or order, or to the **Run** or **Owner sees** of an accepted story, is always such a question.
- **What it leaves to orchestrate-planning.** A chain document not yet written, a story change, a research area, and the as-built record.
