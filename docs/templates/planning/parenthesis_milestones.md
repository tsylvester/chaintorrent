    <!-- Template: parenthesis_milestones.md -->
    {{#section:index}}
    # Index
    {index}
    {{/section:index}}

    {{#section:executive_summary}}
    # Executive Summary
    {executive_summary}
    {{/section:executive_summary}}

    {{#section:pipeline_context}}
    # Pipeline Context
    {pipeline_context}
    {{/section:pipeline_context}}

    {{#section:selection_criteria}}
    # Selection Criteria
    {selection_criteria}
    {{/section:selection_criteria}}

    {{#section:shared_infrastructure}}
    # Shared Infrastructure
    {shared_infrastructure}
    {{/section:shared_infrastructure}}

    {{#section:milestones}}
    # Milestones
    <!-- One subsection per milestone, in the story book's Closing Order and, within a story, in dependency order, each stating every field below. Each story has a milestone that closes it, however small, whose Scope holds the story's test (docs/agents/standards/testing/scopes/e2e.md); a large story may have more before it. Milestones that serve no story come last. refine reads Entry and Scope; the walk reads Entry and Stories. A refined milestone is never renamed, split, merged, or reordered: a later change adds a milestone or alters an unrefined one. Once refine refines a milestone, its subsection is replaced by a link to its entry, docs/planning/milestones/<milestone>.md, which keeps these fields (docs/agents/standards/planning/planning-documents/authoring.md, "Move and link"). -->
    <!-- Where the product already exists, one milestone comes first and closes every story it already serves: its Scope is `none`, and its Entry names each adopted package those stories use. It plans no work. An adopted package is never in any milestone's Scope. A change a story needs inside one is stated under Deliverables, by area and observation, as an adopted change for the owner to release (docs/agents/standards/structure/workplan-structure/adopted.md). A milestone whose only work is such changes has the Scope `adopted changes`, so that it is still refined. -->
    ## {milestone_name}
    - **Purpose:** {purpose} — what the milestone establishes, and why it comes at this point.
    - **Stories:** {stories_served} — each story of the story book it serves, marked `closes` where it is the story's last milestone; `none` where it serves no story.
    - **Scope:** {scope} — each package its stories need that no refined milestone covers, named with its cluster as the dependency map's subgroup files name it (`<subgroup>` / `<cluster>`: `<package>`), or the cluster alone where they need all of it. Shared equipment (docs/agents/standards/families/further-family.md) is named with the families, members, and settings its stories use. A package an earlier milestone covers is named again only for the families, members, or settings this one adds, each named. `none` where the story needs no source unit, such as a release.
    - **Entry:** {entry} — each package outside its Scope that its packages depend on, named with the milestone that holds it (`<milestone>`: `<package>`), or that milestone alone where they need all of it, and, for a package its Scope names again, only what its additions depend on; each adopted package they depend on (`adopted`: `<package>`); and each milestone whose measured runtime evidence it consumes. `none` where it has none.
    - **Exit:** {exit} — the observable condition that makes it done: every folder of its Scope done, any measurement it produces recorded, and, for a milestone that closes a story, the story's **Run** giving what its **Owner sees** states and the owner accepting it.
    - **Deliverables:** {deliverables} — the packages, folders, and measurements it produces.
    - **Owner:** {owner} — who accepts it, recorded in the owner record that holds its story.
    - **Unblocks:** {unblocks} — each milestone whose Entry names this one.
    {milestones}
    {{/section:milestones}}

    {{#section:iteration_semantics}}
    # Iteration Semantics
    {iteration_semantics}
    {{/section:iteration_semantics}}

    {{#section:features}}
    # Features Context
    {features}
    {{/section:features}}

    {{#section:feasibility_insights}}
    # Feasibility Insights
    {feasibility_insights}
    {{/section:feasibility_insights}}

    {{#section:non_functional_alignment}}
    # Non-Functional Alignment
    {non_functional_alignment}
    {{/section:non_functional_alignment}}

    {{#section:architecture_summary}}
    # Architecture Summary
    {architecture_summary}
    {{/section:architecture_summary}}

    {{#section:services}}
    # Services
    {services}
    {{/section:services}}

    {{#section:components}}
    # Components
    {components}
    {{/section:components}}

    {{#section:dependency_resolution}}
    # Dependency Resolution
    {dependency_resolution}
    {{/section:dependency_resolution}}

    {{#section:component_details}}
    # Component Details
    {component_details}
    {{/section:component_details}}

    {{#section:integration_requirements}}
    # Integration Requirements
    {integration_requirements}
    {{/section:integration_requirements}}

    {{#section:migration_context}}
    # Migration Context
    {migration_context}
    {{/section:migration_context}}

    {{#section:_not_provided}}
    {{/section:_not_provided}}