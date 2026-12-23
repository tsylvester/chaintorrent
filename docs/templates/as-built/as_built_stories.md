<!-- Template: as_built_stories.md -->
<!-- The rules of this file are in docs/agents/standards/planning/planning-documents/as-built.md ("Proposed stories") and owner-records.md ("Proposals"). -->
# Proposed Stories

**Surveyed commit:** {surveyed_commit}

Nothing here is a requirement. Each story is a proposal until the owner answers it.

{{#section:stories}}
## Stories
<!-- One `###` per kind of user, holding its stories in the order that user meets them. Each story is one entry:

### {user}

#### {PS-<NAME>}: As a <user>, I <do>, so that <outcome>.
- **Steps:** what the user does, from the way in to the result.
- **Sees:** what the user has or sees at the end.
- **Needs:** what must already exist, and the proposed story or outside source that provides it.
- **Leaves behind:** what exists afterwards, and who can use it.
- **Areas:** the areas of the inventory it passes through.
- **Shown by:** the observations, ways in, and background statements it rests on, by identifier.
- **Guessed:** each part no evidence shows, with the reason for the guess, or `none`. -->
{stories}
{{/section:stories}}

{{#section:unexplained}}
## Unexplained Ways In
<!-- Each way in that no story above uses, with what it appears to do and why no story could be drafted. -->
| Way in | Appears to do | What would explain it |
| --- | --- | --- |
{unexplained}
{{/section:unexplained}}

{{#section:broken_chains}}
## Loose Ends
<!-- Each need no story provides, and each result no story uses. Either a story is missing or a feature is unfinished or unused. -->
| Story | Need or result | What is missing |
| --- | --- | --- |
{broken_chains}
{{/section:broken_chains}}
