<!-- Template: antithesis_dependency_map.md -->
<!-- The map is this file plus its subgroup files (docs/agents/standards/planning/planning-documents/dependency-map.md): docs/planning/dependency-map/README.md declares each subgroup file and the clusters it holds; each subgroup file holds its cluster rows with their Import: and Export: ports, a Mermaid graph, and its threshold splits. This file holds the Components rows, one per subgroup, and the condensation graph over subgroups. It holds no milestone fields: those belong to milestones.md. In the row of shared equipment, such as an orchestrator or composition root, each Import: port that is there only so that a plan can select it is marked `wiring` (docs/agents/standards/families/further-family.md). A row refine has refined into source-unit rows belongs to the build view and is kept as it stands. Where the repo holds adopted code, the subgroup `adopted` holds the packages planned work depends on, and none of them is planned. -->
# Dependency Map

{{#section:overview}}
## Overview
{overview}
{{/section:overview}}

{{#section:components}}
## Components
{components}
{{/section:components}}

{{#section:integration_points}}
## Integration Points
{integration_points}
{{/section:integration_points}}

{{#section:conflict_flags}}
## Conflict Flags
{conflict_flags}
{{/section:conflict_flags}}

{{#section:dependencies}}
## Dependencies
{dependencies}
{{/section:dependencies}}

{{#section:sequencing}}
## Sequencing
{sequencing}
{{/section:sequencing}}

{{#section:risk_mitigation}}
## Risk Mitigation
{risk_mitigation}
{{/section:risk_mitigation}}

{{#section:open_questions}}
## Open Questions
{open_questions}
{{/section:open_questions}}

{{#section:_extra_content}}
# Additional Content
{_extra_content}
{{/section:_extra_content}}


