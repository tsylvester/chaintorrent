<!-- Template: background_register.md -->
<!-- The rules of this record are in docs/agents/standards/planning/planning-documents/background.md. -->
# Background Register

**Surveyed commit:** {surveyed_commit}
**Uncommitted files read:** {uncommitted_files}

{{#section:documents}}
## Documents
<!-- One row per document. Written by is `owner`, `agent`, `outside`, or `unclear`, with the sign that shows it. Parts names each part's heading or line range where one run cannot read the whole. -->
| Document | What it is | About | Written by | Parts |
| --- | --- | --- | --- | --- |
{documents}
{{/section:documents}}

{{#section:lineage}}
## How They Relate
<!-- Which document replaces, repeats, extends, or criticizes which, and the text or name that shows it. Name also each document they cite that is not here. -->
| Document | Relation | Other document | Shown by |
| --- | --- | --- | --- |
{lineage}
{{/section:lineage}}

{{#section:unread}}
## Unread
<!-- Each file no tool could read, with what its name suggests it holds. -->
{unread}
{{/section:unread}}
