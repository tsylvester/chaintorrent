# The chain

Part of [Planning documents](../planning-documents.md).

The chain is the order of the descriptors in `docs/templates/Document descriptors.md`, with these placements:

- `actionable_checklist`, `advisor_recommendations`, and `updated_master_plan` are human-facing outputs outside the chain.
- The comparison vector and the pairwise syntheses follow the review-stage documents; the document syntheses precede `product_requirements`.
- `dependency_map` is authored at its descriptor position as the presumptive shape, and authored again after `milestone_schema` as the map [refine](../../../process/roles/planning/refine.md) expands.

Each chain document has one template, under `docs/templates/`, and one output:

| Document | Template | Output |
| --- | --- | --- |
| `business_case` | `proposal/thesis_business_case.md` | `business-case.md` |
| `feature_spec` | `proposal/thesis_feature_spec.md` | `feature-spec.md` |
| `success_metrics` | `proposal/thesis_success_metrics.md` | `success-metrics.md` |
| `technical_approach` | `proposal/thesis_technical_approach.md` | `technical-approach.md` |
| `business_case_critique` | `review/antithesis_business_case_critique.md` | `business-case-critique.md` |
| `dependency_map`, presumptive | `review/antithesis_dependency_map.md` | `dependency-map.md` |
| `non_functional_requirements` | `review/antithesis_non_functional_requirements.md` | `non-functional-requirements.md` |
| `risk_register` | `review/antithesis_risk_register.md` | `risk-register.md` |
| `technical_feasibility_assessment` | `review/antithesis_feasibility_assessment.md` | `technical-feasibility.md` |
| comparison vector | `review/antithesis_comparison_vector.json` | `comparison-vector.json` |
| pairwise synthesis, per proposal document | `refinement/synthesis_pairwise_<document>.json` | `synthesis-pairwise-<output stem>.json` |
| document synthesis, per proposal document | `refinement/synthesis_document_<document>.json` | `synthesis/<output stem>.json` |
| `product_requirements` | `refinement/synthesis_product_requirements.md` | `product-requirements.md` |
| `system_architecture` | `refinement/synthesis_system_architecture.md` | `system-architecture.md` |
| `tech_stack` | `refinement/synthesis_tech_stack.md` | `tech-stack.md` |
| `technical_requirements` | `planning/parenthesis_technical_requirements.md` | `technical-requirements.md` |
| `master_plan` | `planning/parenthesis_master_plan.md` | `master-plan.md` |
| `milestone_schema` | `planning/parenthesis_milestone_schema.md` | `milestones.md` |
| `dependency_map`, regenerated | `review/antithesis_dependency_map.md` | `dependency-map.md` and the subgroup files `docs/planning/dependency-map/README.md` declares |
