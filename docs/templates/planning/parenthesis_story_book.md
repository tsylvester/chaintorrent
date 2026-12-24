<!-- Template: parenthesis_story_book.md -->
{{#section:index}}
# Index
{index}
{{/section:index}}

{{#section:closing_order}}
# Closing Order
<!-- One row per story in this release, in the order they close. A story is placed only when each of its needs is left behind by a story above it or comes from outside the product. Among stories that could close next, the one that tests the most defining assumptions goes first. This table is the only statement of story order, and rows may be added, moved, or removed at any time. It holds no status: acceptance is read from the owner records. Where the product already exists, the stories it already serves come first. -->
| Order | Story | Closes after | Why it comes here |
| --- | --- | --- | --- |
{closing_order}
{{/section:closing_order}}

{{#section:stories}}
# Stories
<!-- One subsection per row above, in the same order, each stating every field below. Stories that are told only together share one subsection that names each of them. -->
## {story_name}
- **Stories:** {story_ids} — each user story identifier it closes, with the owner record that holds it.
- **Needs:** {needs} — each thing that must already exist, and the earlier story or outside source that provides it.
- **Leaves behind:** {leaves_behind} — what exists afterwards that a later story can use.
- **Requirements tested:** {requirements_tested} — each product and technical requirement identifier its run puts to the test.
- **Packages:** {packages} — each package it uses, named as the dependency map or technical requirements name it, whether or not it is already planned or built; an adopted package by its area in the as-built inventory. For shared equipment (docs/agents/standards/families/further-family.md), name it with the families, members, and settings this story uses; a wiring edge the story does not use adds no package. Each package listed is used by a step of **Run**, or is reached from one that is by need edges and the wiring this story uses.
- **Run:** {run} — the starting state, then each step the owner takes, through the real interface and against real services or local instances of them.
- **Owner sees:** {owner_sees} — the result of each step, and one check that must fail when a need is missing.
- **Leaves unproven:** {leaves_unproven} — what this run doesn't show, and the later story or research area that will.
{stories}
{{/section:stories}}

{{#section:unplaced}}
# Stories Not Placed
<!-- Each story with a need nothing provides, stated as a question for the owner; and each story the owner has deferred from this release or retired. -->
| Story | Missing need, deferral, or retirement | Question for the owner |
| --- | --- | --- |
{unplaced}
{{/section:unplaced}}

{{#section:packages_without_a_story}}
# Packages Without a Story
<!-- Each package that no placed story uses, with the requirement it serves. Unbuilt ones are built after the stories, on slots the stories leave free. Built ones stay while a requirement they serve still stands, and are removed once none does. An adopted package (docs/agents/standards/structure/workplan-structure/adopted.md) is not listed here and is never removed for having no story. -->
| Package | Requirement it serves |
| --- | --- |
{packages_without_a_story}
{{/section:packages_without_a_story}}

{{#section:_not_provided}}
{{/section:_not_provided}}
