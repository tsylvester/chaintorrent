# Authoring

Part of [Planning documents](../planning-documents.md).

A chain document reads the owner records, the [as-built record](as-built.md) where one exists, its descriptor line in `docs/templates/Document descriptors.md`, and the earlier chain documents its row of the [chain table](chain.md#documents) lists under **Reads** and no others. Of the research, it reads the conclusion and deferred requirements of each concluded research area whose gated document is this document or a document its row lists under **Reads**. In multi-author mode it reads each author's copy of each document it lists. It fills every section of its template from those sources. 

Each document is written to the stated requirements of its document descriptor, with the extent, depth, and complexity required for the extent, depth, and complexity of the concept and its requirements. A simple, straightforward project is not made overly complex and obtuse to justify longer document authorship, and a complex project is never simplified to keep a document short. 

When the source says that a given section is not required, that section is ommitted, its content is not fabricated to satisfy the template while disregarding the instruction. 

An element no source supports is an open question: either a question for the owner or an outcome that needs research. An unanswered [proposal](owner-records.md) supports nothing. Where one would answer the question, the question names it, so that the owner can settle it with a yes.

Where a product already exists, a chain document describes it as it is and plans only what the owner wants added or changed:

- A statement of what exists cites its observation or inventory row, and is worded as fact and not as a requirement.
- An existing part that no story changes is named as existing. No document plans it again, replaces it, or schedules its conversion to this structure.
- A fact about existing code that no entry holds is a request for a [survey](../../../process/roles/document/survey.md) of its area, not a question for the owner.
- A reason, market claim, or measure of success that no owner record states stays an open question, however plainly the code seems to imply it.

Amending a document changes only what the driving change alters and leaves the rest as it stands. Once written on disk, `business-case.md`, `business-case-critique.md`, and `business-case-revised.md` are preserved as-is and are never amended during later revision passes; where a later owner record, research conclusion, or rule update supersedes a statement in a preserved business-case document, downstream chain documents follow the current owner records, research conclusions, and rules without editing the business-case documents.

`business_case_revised` reads `business-case.md` and `business-case-critique.md` (in multi-author mode, its author's own business case and every reviewer's critique of it), and is written from `proposal/thesis_business_case.md`: the revision answers each point of the critique.

## Move and link

A document a later stage expands keeps its sibling entries together, the way `dependency-map.md` keeps its subgroup files:

- **Move.** Refined content moves to an entry in the parent document's sibling folder, named for the parent's stem: `milestones.md` → `milestones/<milestone>.md`, `technical-requirements.md` → `technical-requirements/<milestone>.md`. Each sibling folder holds a `README.md` that declares its entries.
- **Link.** The parent's refined section is removed and replaced by a link to its entry, in each document the refinement touches.
- **Refined rows.** A subgroup file is refined in place: a cluster row [refine](../../../process/roles/planning/refine.md) turned into source-unit rows is a **refined row** ([dependency map](dependency-map.md)).
- **Ownership.** A linked-out section belongs to its entry, and a refined row to the build view. Amend mode, a map regeneration, and [validate-document](../../../process/roles/document/validate-document.md) keep each link and each refined row as it stands and treat it as filling its section or cluster. An amendment that would change a linked-out section or a refined row changes nothing in the parent; it is stated as a finding against the entry or row, for [planning-correction](../../../process/roles/planning/planning-correction.md) in the view that owns it — at once in an [orchestrate](../../../process/roles/orchestrators/orchestrate.md) session, or, from the document view, through the [owner queue ledger](../../../process/orchestration/owner-queue.md) where the build view owns it.
- **A refined milestone is never recut.** A change to the stories or their order never renames, splits, merges, or reorders a refined milestone, whose entry records how its work was planned. The change adds a milestone or alters an unrefined one, and the story book names packages wherever they are planned. Its entries and rows take only the changes [planning-correction](../../../process/roles/planning/planning-correction.md) makes: a correction, the removal of what a retired requirement leaves without a purpose, and a changed story's new test text. Its rows also take a later milestone's widening.
- **Widening.** A milestone whose Scope names a package again, for the families, members, or settings it adds, widens that package's refined rows. It is not a recut.
  - Its [refine](../../../process/roles/planning/refine.md) run only adds to a row: dependencies, ports, and requirement identifiers, each naming the milestone that adds it. Everything the row already holds stays as it stands.
  - The new identifiers are stated in the widening milestone's own technical-requirements entry, and each earlier milestone's entries stay as they are.
  - A change to anything a row already holds is a [correction](../../../process/roles/planning/correction.md), not a widening.
  - The [walk](../../structure/workplan-structure/walk.md) states when an addition is built.
- **Shared equipment is stated by family.** A document that states a requirement on [shared equipment](../../families/further-family.md) states it for whatever is wired, or for one family or member under its own identifier, and never as a list of them.
- **Validation.** A link-out edit and a refined row do not make their parent "written, not validated clean" ([document walk](document-walk.md)).
- **Readers follow the link.** A role whose source is a parent's section reads the entry the section links to.
