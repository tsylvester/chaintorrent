# Research

How a research area is laid out, worked, walked, and concluded: an outcome the owner names without a method, investigated until a walked chain of bridges reaches it from the existing position.

Applies to every research area in `docs/research` and to every role that reads or writes one. This is a Standards topic — it governs the content of research documents.

## A research area

A research area holds one outcome the owner seeks and cannot say how to reach. The [interview](roles.md#interview) role opens it; the [research roles](roles.md#research-frame) work it; its conclusion gates the one planning document its requirements file names, and every later document reads it.

An area is named by a kebab-case `<area>` and holds these files, each written from its template in `docs/templates/research/`:

| File | Template | Holds |
| --- | --- | --- |
| `docs/research/<area>-requirements.md` | `research_requirements.md` | the gated document, the objective, the requirements, the preferences, concessions and non-goals, and the open interpretations |
| `docs/research/<area>-research-notebook.md` | `research_notebook.md` | the area's working memory: settled reasoning, the backward chain, candidates, answered questions, exclusions, the research queue, and the evidence register |
| `docs/research/<area>-critical-path.md` | `research_critical_path.md` | the current best statement of the chain walk and the construction |
| `docs/research/<area>-conclusion.md` | `research_conclusion.md` | the construction the gated document adopts, with every requirement's disposition |
| `docs/research/<area>-deferred-requirements.md` | `research_deferred_requirements.md` | the requirements the conclusion defers, each with the seam that protects it |
| `docs/research/rederivation/<area>.md` | `research_rederivation.md` | the area derived again from its requirements alone, blind to its working record |
| `docs/research/scratch/<area>/<question>/` | none | one question's full working record |
| `docs/research/papers/` | none | captured primary-source texts, shared by every area |

The requirements file changes only by the owner's statement, through [interview](roles.md#interview). The critical path states current belief; the notebook states how each belief is supported. Where they disagree, the critical path is authoritative for belief and the notebook for its support.

## Identifiers

Every entry carries an identifier of a type prefix and a kebab-case name: `R-` requirement, `P-` preference, concession or non-goal, `I-` open interpretation, `S-` settled reasoning, `X-` exclusion, `C-` candidate, `Q-` question, `E-` evidence, `D-` deferred requirement. An entry is cited by its identifier wherever it supports a claim.

## The backward chain

The backward chain starts from the observable target and assumes it achieved. Each step backward names the condition the step after it needs and the bridge that supplies that condition, until a step rests on the existing position. A step with no known bridge is a question in the research queue, keyed to that step. Steps are named for what they establish.

## The walk

The walk runs the chain forward from the existing position to the target and checks each step against every requirement, preference, and concession. Each step carries one status:

- **closed** — a bridge supplies the step, and the notebook records its derivation;
- **accepted residual** — the step is met only under a limit the requirements file concedes, cited;
- **open** — an obligation remains, keyed to its queue question or to the owner decision it needs.

A walk is stable when it changes no step's status, adds no question, and adds no settled, excluded, candidate, or evidence entry. An area concludes only from a stable walk in which every step is closed or an accepted residual, and that reconciled the area's current re-derivation.

## Blind re-derivation

Once a walk is stable with every step closed or an accepted residual, the area is derived again by a [research-rederive](roles.md#research-rederive) run that never sees its working record. The run is handed the area's requirements file and the conclusions of every other concluded area, reads the owner records, and reads none of the area's notebook, critical path, scratchpads, or conclusion. From those alone it states its own target, backward chain, construction, requirement dispositions, open steps, and exclusions, each claim cited from primary sources it fetches, under the evidence rules below. Its re-derivation begins with each entry of the requirements file as it read them, quoted whole.

A re-derivation is current when its requirements as read match the requirements file entry for entry; otherwise it is out of date, and the area is derived again.

The walk reconciles a current re-derivation. It records the re-derivation as an evidence entry, and each of the re-derivation's claims either agrees with a step of the walk, or is carried into the notebook as a settled, excluded, or candidate entry citing that evidence entry where its sources support it, or becomes a queue question keyed to the step it bears on.

## Evidence

- Every claim cites an evidence entry or a settled entry.
- Primary sources are fetched and read, never recalled; a captured text lives in `docs/research/papers/` and its evidence entry links it.
- Each evidence entry carries one level: **reviewed** (the relevant argument or interface was examined), **abstract** (only the abstract supports the claim), or **lead** (the full construction is unchecked for this area). A lead is not progress until its obligation is checked.
- A source's claims, the area's deductions, and proposed compositions are stated apart. Inaccessible text, abstract-only support, missing proofs, and unmeasured performance are stated plainly.

## Candidates and exclusions

- A candidate records its exact source and version, its mechanism, its assumptions, each participant with what it holds or does at each lifecycle event, its costs, and the cases examined.
- An exclusion records the exact failed instance, the requirement it fails, and the condition that reopens it. No exclusion claims impossibility for a whole family.
- A settled or excluded entry is reopened only for a changed premise, a new construction, or new evidence, named before the work begins.
- A gap no question can bridge is reported with the whole chain, the preconditions that would close it, and distinct alternatives, none presented as conforming if it fails an unchanged requirement.

## Questions and scratchpads

Each question is worked in its own scratchpad, which holds its full working record and stays as that record. Integration carries the question's answer section and its new settled, excluded, candidate, and evidence entries into the notebook, and removes the question from the research queue. The research queue lists only unanswered questions.

## Scope

A research area holds feasibility memory for its outcome. Planning documents, rules, and code are other roles' products and are not changed in an area's files.
