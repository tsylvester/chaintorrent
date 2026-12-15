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
    <!-- One subsection per milestone, in dependency order, each stating every field below. refine reads Entry and Scope; the walk reads Entry. Once refine refines a milestone, its subsection is replaced by a link to its entry, docs/planning/milestones/<milestone>.md, which keeps these fields (docs/agents/standards/planning/planning-documents/authoring.md, "Move and link"). -->
    ## {milestone_name}
    - **Purpose:** {purpose} — what the milestone establishes, and why it comes at this point.
    - **Scope:** {scope} — each cluster it covers, named `<subgroup>` / `<cluster>` as the dependency map's subgroup files name it.
    - **Entry:** {entry} — each milestone whose folders must hold committed module documentation before this one is refined, and each milestone whose measured runtime evidence it consumes; `none` where it has none.
    - **Exit:** {exit} — the observable condition that makes it done: every folder of its Scope done, and any measurement it produces recorded.
    - **Deliverables:** {deliverables} — the packages, folders, and measurements it produces.
    - **Owner:** {owner} — who accepts it.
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