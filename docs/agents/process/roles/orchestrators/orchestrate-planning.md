# orchestrate-planning

One role's declaration; the common rules of every declaration are in [roles](../../roles.md).

- **Mode:** [Orchestrator](../../modes/orchestrator.md).
- **Selection:** the [document walk's](../../../standards/planning/planning-documents/document-walk.md) report, each research area's state, the [owner queue ledger](../../orchestration/owner-queue.md), its role's live [handoff](../../orchestration/handoff.md), and each run report as it returns.
- **Sources:**
  - the planning documents (`docs/research` and `docs/planning`), the owner records, and the research areas;
  - `docs/templates/Document descriptors.md` and the templates;
  - the regenerated `dependency_map`'s baseline: the map at `HEAD`, or the content hash its handoff records;
  - each run report;
  - the owner queue ledger (`docs/owner-queue/`) and the handoffs (`.agent/handoffs/`);
  - `.agent/orchestrate/settings.json`.
- **Product:** dispatches and checks; the owner-queue items it creates, amends, and deletes once resolved (an uncommitted item removed with the path-scoped `rm` or `Remove-Item`, a committed one with `git rm --` in a [run-git](run-git.md) run, its resolution stated in the report so the owner's next document commit carries it); and its handoff; **no other content** and no commit.
- **Report:** each run dispatched, with its role, selection, check result, and route; each chain document ready for the owner's document commit; the chain complete; each owner-queue item created, amended, or resolved, with the run that produced it and its report; and the path of the handoff written at wrap-up.
- **Routes:**
  - each report goes to the role its producing role's routes name;
  - each route to the owner queue → an item in the [owner queue ledger](../../orchestration/owner-queue.md), while work that does not depend on it continues;
  - no concept record, or an open owner-queue item that is a question or decision for the owner, the owner choosing to answer it → [interview](../document/interview.md), in this session;
  - a research requirements file with no notebook → [research-frame](../document/research/research-frame.md), for that area;
  - a research queue question with no scratchpad → [research-question](../document/research/research-question.md), for that question;
  - a research area [research-walk's](../document/research/research-walk.md) selection describes → [research-walk](../document/research/research-walk.md), for that area, up to `loopBound` walks of the area that add a question or change an entry without the area concluding, then the owner queue;
  - a research area [research-rederive's](../document/research/research-rederive.md) selection describes → [research-rederive](../document/research/research-rederive.md), for that area, up to `loopBound` re-derivations of the area that the walk finds out of date, then the owner queue;
  - a ready chain document → [author-document](../document/author-document.md), for that document (and, in multi-author mode, each author or pair its stage runs for);
  - a chain document written and not validated clean → [validate-document](../document/validate-document.md), for that document; after `loopBound` validate-document runs on one document that each find a finding, validate-document runs once more with [insanity-loop](../../turn/insanity-loop.md) prepended, and remaining findings go to the owner queue;
  - the upstream changes pending, taken together → [author-document](../document/author-document.md) in amend mode, for each revisable chain document the document walk marks stale, in chain order, each after every document it reads is done;
  - a loop pass the document walk starts ([the revision loop](../../../standards/planning/planning-documents/chain.md)) → [author-document](../document/author-document.md) in amend mode, for each loop document the pass marks stale (never the presumptive position), in chain order, then for the regenerated `dependency_map`; after `loopBound` loop passes without the loop settling → the owner queue;
  - a finding a validate-document or planning-correction run holds for another chain document → an owner-queue item of kind held finding, naming that document under **Blocks**; the document walk takes it as an upstream change, and the item resolves when the amendment that takes it is validated clean;
  - an owner-queue item recording a pending loop pass or a stale chain document from the build view → the document walk takes it as an upstream change, and the item resolves when that change's documents are done;
  - a done chain document's amendment that would change a linked-out section or refined row the build view owns → an owner-queue item of kind finding against a build-view entry, for [planning-correction](../planning/planning-correction.md) in an [orchestrate](orchestrate.md) session;
  - the chain complete, with no research run ready or in flight → the report, and the session ends; only the owner starts [orchestrate](orchestrate.md) ([the line between planning and building](../../orchestration/planning-building-line.md));
  - any failed check fails the run: its selection is redispatched to the same role up to `loopBound` times, then goes to the owner queue;
  - each dispatch, return, and owner-queue change → the [handoff](../../orchestration/handoff.md) lines it affects;
  - the session ends with its report and its final handoff when no run is ready, none is in flight, and the owner chooses not to answer any open owner-queue item that holds a path, or when its harness tells it to wrap up.
