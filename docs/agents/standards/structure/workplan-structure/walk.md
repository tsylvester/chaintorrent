# The walk and progress

Part of [Package, Node Folder, and Executable-Spec Structure](../workplan-structure.md).

- **The walk.** The walk is the [orchestrate role's](../../../process/roles/orchestrators/orchestrate.md) own procedure: it reads the committed folder graph, module documentation, build, documentation, and test check outputs, the runs in flight, and the owner queue ledger — **no script, command, marker, checkbox, or stored state performs it**. Its one store is the [handoff's](../../../process/orchestration/handoff.md) path lines, which carry its result for each path between events and sessions, checked against disk, in worktrees, by the read-only probe (`node .agent/orchestrate/probe.mts`) before a path is acted on. It runs over each path a returned run or a landed commit opens or releases.
- **Adopted code comes first.** Before it gives any folder a state, the walk sets apart each [adopted package](adopted.md). An adopted package takes none of the states below and counts as done for whatever depends on it.
- **Adopted changes.** The walk reads each [adopted change](adopted.md) a refined milestone entry states, by its requirement identifier:
  - with no commit that meets it and no owner-queue item for it → it is reported for `correction`, to propose;
  - with a `released` item and every new package it calls done → it is reported for `amend-adopted`;
  - with a `Covers:` line in the adopted code that names its identifier, or, for a removal, with the files it names gone → it is done.
- **Rejection rules.** Walking dependencies first, it rejects any package or folder cycle, and any function-holding folder whose committed module documentation declares `Requirements:` tags and zero branch tags.
- **Declared, documented, done, and ready.**
  - A folder is *declared* when its committed module root holds only its cross-references; it awaits `generate`. It is *documented* when its module documentation is committed with its `Requirements:` tags and branch contract. It is *done* when it is committed and meets its requirements (mechanical `Covers:` tag match including `@vN` revisions + passing build, doc, and test checks).
  - A plan-only folder has obligations and no tests, so it is not done; an amended built folder has a new or `@vN` tag with no matching `Covers:` yet, or a `Covers:` tag its module documentation no longer declares, so it is not done.
  - An *amended* folder is a built folder whose committed cross-references differ from the dependencies its source-unit row names, or whose `Requirements:` tags differ from the requirement identifiers its row cites: it awaits `generate`, read from disk with no marker.
  - A *coupled* set is the built folders whose module documentation names each other in a `Coupled:` line ([executable spec](executable-spec.md)); it is revised and committed together.
  - The walk reports every documented folder that is not done whose dependencies are all done, and every amended folder for `generate`.
- **Held additions.** An [addition](../../planning/planning-documents/authoring.md) a later milestone made to a source-unit row is *held* while any story that lists the folder's package under **Packages**, and that the Closing Order places before every story the milestone serves, is not accepted. A milestone that serves no story comes after every placed story. An addition the folder's committed module documentation already holds, in whole or in part, is never held, whatever later happens to a story's acceptance or order.
  - The walk, and every role that plans, builds, or validates a folder, reads the row without its held additions, so they make no folder amended and leave an earlier story built.
  - For each folder of the milestone that made it, and of each milestone whose Entry names that one, a folder with a held addition is not done.
  - The acceptance that ends the hold releases the addition. The walk then reports the package, with the milestone, for `frame` where its build manifest lacks a dependency the addition names, and otherwise for `plan`. The folder is amended from then on, and its `generate` follows that `plan`.
- **Unneeded.** A folder, built or plan-only, outside every [adopted package](adopted.md), is *unneeded* when no source-unit row names its module path, no committed folder has an [edge](edges.md) to it, in its code or its module documentation, and no owner record or technical requirement still states, other than as retired, a requirement its `Requirements:` tags cite. The walk reports it for removal by `revise`. Removing one can leave the folders beneath it unneeded, so consumers go first. Where the first two hold and a requirement still stands, the missing row is a defect for the owner queue, and the folder stays.
- **Stories.** The walk reads each story's state from the [story book](../../planning/planning-documents/chain.md), the milestones, the folder graph, and the owner records, for each story in the Closing Order:
  - It is *built* when all of these hold:
    - a milestone marks it `closes` under **Stories**;
    - every milestone that names it under **Stories** and covers a package it lists under **Packages**, marks it `closes`, or has Scope `none` or `adopted changes` is refined, and every folder of those packages in their Scopes (plus, for its closing milestone, its story test folder, and for one whose Scope is `none`, every folder of those packages its Entry names) is done — leaving unrelated packages that share a milestone and new folders added to a shared package by another story's milestone out of the check;
    - no addition those milestones made to a package it lists under **Packages** is held;
    - every adopted change those milestones state for the story is done;
    - no built folder of a package it lists under **Packages** is amended or has an unmet or undeclared tag, whichever milestone planned that folder.
  - It is *accepted* when its **Accepted** entry in its owner record holds a date and commit, and its **Run** and **Owner sees** have not changed in the story book since that commit, or since the story book first held the story where that is later.
  - A built story that is not accepted, with no open owner-queue item naming it, is reported for its run ([end-to-end test](../../testing/scopes/e2e.md)).
  - An accepted story is reported for another run, and stays accepted, in each of these cases:
    - a commit versions a requirement tag among its **Requirements tested**, or removes or changes wiring that a package it uses already held: once the story is built again;
    - a later story becomes built, and a milestone serving that story made an addition to a package the accepted story lists under **Packages**: once, at the commit that built the later story. The addition's own commits call for no run.

    The handoff's line for that run is its record until it passes. A walk with no handoff compares the graph with the accepted commit instead.
- **Revise waits for pending tag changes.** A built folder (or coupled set) the walk would report for `revise` is held, and reported as held with what holds it, while any of these stands, so that one `revise` meets every tag change that is already on its way:
  - the folder is amended, or a `generate`, `validate`, or `fix` run of its documentation unit is in flight or its documentation commit has not landed;
  - a returned `refine`, `correction`, or `planning-correction` run whose planning-document commit has not landed altered the folder's source-unit row, other than by a held addition, or a milestone entry whose Scope names its module path, other than that of a milestone whose additions to the folder are held;
  - a `released` proposed correction in the owner queue names the folder or a folder of its coupled set.

  Each of these ends at a commit or a dispatch, so the hold ends with it; once none stands, the walk reports the folder for `revise` with every unmet tag at once.
- **Judgment.** Whether tests genuinely prove the requirements and branches is judged in review (`validate`) before commit; the committed folder is the record of progress.
