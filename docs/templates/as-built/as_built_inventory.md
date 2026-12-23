<!-- Template: as_built_inventory.md -->
<!-- The rules of this record are in docs/agents/standards/planning/planning-documents/as-built.md. -->
# As-Built Inventory

**Surveyed commit:** {surveyed_commit}

{{#section:self_description}}
## What the Repo Says About Itself
<!-- Each statement the repo's own documents, manifests, and release notes make of its purpose, users, problem, features, limits, and plans. State what is written, not whether it is true. -->
| Subject | What it says | Document |
| --- | --- | --- |
{self_description}
{{/section:self_description}}

{{#section:areas}}
## Areas
<!-- One row per area. Paths are repo-relative; together the rows cover every adopted source file once. Appears to do is one line read from the area's entry points, build manifest, and documents. -->
| Area | Package | Paths | Language | Appears to do | Depends on |
| --- | --- | --- | --- | --- | --- |
{areas}
{{/section:areas}}

{{#section:ways_in}}
## Ways In
<!-- Each way a person or another system reaches the product: a screen, command, route, scheduled job, event, or published library. -->
| Way in | Who or what uses it | Area | Location |
| --- | --- | --- | --- |
{ways_in}
{{/section:ways_in}}

{{#section:outside_services}}
## Outside Services
<!-- Each service, database, or system the product calls. Name each setting it needs, never its value. -->
| Service | Used for | Area | Settings it needs |
| --- | --- | --- | --- |
{outside_services}
{{/section:outside_services}}

{{#section:tooling}}
## Build, Test, and Release
<!-- The commands the repo's own manifests, scripts, and pipelines define, stated as written there and not run. -->
{tooling}
{{/section:tooling}}

{{#section:unknowns}}
## Unknowns
| Unknown | What would settle it |
| --- | --- |
{unknowns}
{{/section:unknowns}}
