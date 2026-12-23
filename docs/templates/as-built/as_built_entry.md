<!-- Template: as_built_entry.md -->
<!-- The rules of this record are in docs/agents/standards/planning/planning-documents/as-built.md. -->
# {area}

**Surveyed commit:** {surveyed_commit}
**Uncommitted files read:** {uncommitted_files}

{{#section:surface}}
## Public Surface
<!-- What other code or an outside caller can use: its name, inputs, results, and errors. -->
| Item | Takes | Gives | Fails with | Location | Used by |
| --- | --- | --- | --- | --- | --- |
{surface}
{{/section:surface}}

{{#section:observations}}
## Observations
<!-- One row per behavior. Known by is `tested`, naming the test; `read`; or `documented`, naming the document. -->
| ID | What the code does | Location | Known by |
| --- | --- | --- | --- |
{observations}
{{/section:observations}}

{{#section:dependencies}}
## Dependencies
| Depends on | Used for | Location |
| --- | --- | --- |
{dependencies}
{{/section:dependencies}}

{{#section:data_and_effects}}
## Stored Data and Outside Effects
<!-- Each thing it stores, with its format, and each effect outside the process, stating whether it can be undone. -->
| Data or effect | Format or target | Can it be undone | Location |
| --- | --- | --- | --- |
{data_and_effects}
{{/section:data_and_effects}}

{{#section:unknowns}}
## Unknowns
| Unknown | What would settle it |
| --- | --- |
{unknowns}
{{/section:unknowns}}
