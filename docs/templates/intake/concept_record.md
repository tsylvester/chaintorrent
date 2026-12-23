<!-- Template: concept_record.md -->
# {concept_title}

{{#section:concept}}
## Concept
{concept}
{{/section:concept}}

{{#section:users_and_problem}}
## Users and Problem
{users_and_problem}
{{/section:users_and_problem}}

{{#section:main_story}}
## Main Story
<!-- The one story the owner most wants to see happen, by its identifier below, with the owner's statement. The rest of this record is that story and what it needs (docs/agents/standards/planning/planning-documents/owner-records.md, "The main story and the core"). -->
{main_story}
{{/section:main_story}}

{{#section:use_cases}}
## Use Cases
{use_cases}
{{/section:use_cases}}

{{#section:user_stories}}
## User Stories
| ID | User story | Use case | Needs | Leaves behind | Accepted |
| --- | --- | --- | --- | --- | --- |
{user_stories}
{{/section:user_stories}}

{{#section:existing_behavior}}
## Existing Behavior
<!-- Only where the product already exists: each observation or way in of the as-built record the owner has ruled on. Ruling is `intended`, `relied on`, or `defect`. A behavior with no row is preserved. -->
| Observation or way in | Ruling | Owner's statement |
| --- | --- | --- |
{existing_behavior}
{{/section:existing_behavior}}

{{#section:outcomes_sought}}
## Outcomes Sought
{outcomes_sought}
{{/section:outcomes_sought}}

{{#section:requirements}}
## Requirements
| ID | Requirement | Owner's statement |
| --- | --- | --- |
{requirements}
{{/section:requirements}}

{{#section:constraints}}
## Constraints
{constraints}
{{/section:constraints}}

{{#section:preferences_concessions_non_goals}}
## Preferences, Concessions and Non-Goals
| ID | Topic | Disposition | Owner's statement |
| --- | --- | --- | --- |
{preferences_concessions_non_goals}
{{/section:preferences_concessions_non_goals}}

{{#section:research_areas}}
## Research Areas
| Area | Outcome without a known method | Gated document |
| --- | --- | --- |
{research_areas}
{{/section:research_areas}}

{{#section:answers}}
## Answers to Document Questions
| Document | Question | Owner's answer |
| --- | --- | --- |
{answers}
{{/section:answers}}

{{#section:answers_to_proposals}}
## Answers to Proposals
<!-- Only where the as-built or background record holds proposals: each one the owner has answered. Answer is `accepted`, `revised`, `misread`, `unwanted`, or `defect`, or, for a conflict, the side chosen. Became names the entry of this record. A proposal with no row is still proposed. -->
| Proposal | Answer | Became | Owner's statement |
| --- | --- | --- | --- |
{answers_to_proposals}
{{/section:answers_to_proposals}}

{{#section:references}}
# References
{references}
{{/section:references}}
