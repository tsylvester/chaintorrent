<!-- Template: background_proposal.md -->
<!-- The rules of this record are in docs/agents/standards/planning/planning-documents/background.md and owner-records.md ("Proposals"). -->
# What the Background Proposes

Nothing here is a requirement. Each item is a proposal until the owner answers it.

{{#section:summary}}
## In Short
<!-- One paragraph the owner can recognize or reject at a glance: the smallest product that delivers the main story, who it is for, and what the material disagrees about most. -->
{summary}
{{/section:summary}}

{{#section:main_story}}
## Main Story
<!-- The favored story first, then at most two others the material could mean. Why names the signs that point to it. Needs lists, in order, what must exist before it can happen. -->
| ID | Story | Why | Needs |
| --- | --- | --- | --- |
{main_story}
{{/section:main_story}}

{{#section:conflicts}}
## Conflicts
<!-- Only those that bear on the core. Those that decide the most other items come first. Each conflict is one entry:

### {PC-<NAME>}: {the question, in plain words}
- **One side:** the position, with its statements by identifier and their documents.
- **Other side:** the same.
- **What it changes:** what each choice means for the product, and the items below that depend on it.
- **Favored:** the side the evidence favors, and why; or `neither`. -->
{conflicts}
{{/section:conflicts}}

{{#section:proposed}}
## The Core
<!-- The favored main story and what it cannot happen without, and nothing else. One `###` per section of the concept record: Concept, Users and Problem, Use Cases, User Stories, Outcomes Sought, Requirements, Constraints, Preferences and Non-Goals. A story the product already serves is in the proposed stories of the as-built record, and is named here and not repeated. Basis is `stated`, where a statement says it, or `guessed`, with the reason. Depends on names the conflict that could remove the item. -->
| ID | Proposal | Basis | Statements | Depends on |
| --- | --- | --- | --- | --- |
{proposed}
{{/section:proposed}}

{{#section:methods_and_claims}}
## Methods and Claims
<!-- For the core only: each design kept for later weighing, and each claim an outcome depends on, with the research question it raises. -->
| ID | Method or claim | Bears on | Research question | Statements |
| --- | --- | --- | --- | --- |
{methods_and_claims}
{{/section:methods_and_claims}}

{{#section:later_ideas}}
## Later Ideas
<!-- One line per idea, however much is written about it. Shut out by names the core choice that would rule it out or make it costly to add, or `none`. -->
| ID | Idea | Builds on | Shut out by | Statements |
| --- | --- | --- | --- | --- |
{later_ideas}
{{/section:later_ideas}}

{{#section:dead_branches}}
## Dead Branches
| Idea | Why it is dead | Statements |
| --- | --- | --- |
{dead_branches}
{{/section:dead_branches}}

{{#section:set_aside}}
## Set Aside
| Statements | Why |
| --- | --- |
{set_aside}
{{/section:set_aside}}

{{#section:missing}}
## Missing
<!-- Each section of the concept record that nothing above fills, with the one question that would fill it. -->
{missing}
{{/section:missing}}
