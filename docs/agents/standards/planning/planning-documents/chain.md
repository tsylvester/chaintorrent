# The chain

Part of [Planning documents](../planning-documents.md).

The chain is the order of the descriptors in `docs/templates/Document descriptors.md`, with these placements:

- Every run, single-author and multi-author alike, writes the business-case set: `business_case` (`business-case.md`), `business_case_critique` (`business-case-critique.md`), and `business_case_revised` (`business-case-revised.md`). In multi-author mode each author writes its own business case and revised business case, and each reviewer writes a critique of each author's business case ([authors](authors.md)).
- `business_case_revised` follows the review-stage documents and precedes `product_requirements`. Its author reads `business-case.md` and `business-case-critique.md` and writes, from the business case's own template, a revision that answers each point of the critique.
- The business-case set is authored once and **preserved as-is** during all later revision passes.
- `dependency_map` is authored twice: at its descriptor position as the presumptive map, and again after `milestones` as the regenerated map that [refine](../../../process/roles/planning/refine.md) expands. Both write the same output, `dependency-map.md` with its subgroup files ([dependency map](dependency-map.md)).
- `story_book` is the only document that states the order in which stories close. `master_plan` and `milestones` follow that order and never restate it. Stories are added, changed, moved, and retired for as long as the product lives, so an amendment of it is ordinary work, and it holds no status: [the walk](../../structure/workplan-structure/walk.md) reads that.

## The revision loop

The chain runs one way, with one back-edge:

- The **revision loop** is the run of chain documents from the presumptive `dependency_map` through `milestones`, closed by the regenerated `dependency_map`. Its preserved document (`business_case_revised`) is outside it.
- The regenerated `dependency_map` is the loop's only back-edge: once it exists, every loop document that reads the dependency map reads the regenerated map, so those documents are revised by it as planning develops. That feedback is intentional. A loop pass never amends the presumptive position: the regenerated map stands in its place.
- In multi-author mode, a loop pass amends each author's or pair's copy of each stale review-stage document, and the single copies from `product_requirements` through `milestones`.
- No other document revises an earlier one. A document before the loop is changed only by its own amendment on an upstream change. A held finding against it is one, where the rules, a source it reads, a released correction, or an owner's answer settles what it should say. A later document that disagrees with it settles nothing.
- The [document walk](document-walk.md) runs the loop in passes and stops it when it settles, in either orchestrator's session.

## Documents

Each chain document has one template, under `docs/templates/`, one output, and one read set. **Reads** lists the earlier chain documents a document reads; it is the whole of "the chain documents it reads" wherever a role, the [document walk](document-walk.md), or [authoring](authoring.md) uses that phrase. Every document also reads the owner records, the [as-built record](as-built.md) where one exists, its descriptor line in `docs/templates/Document descriptors.md`, and the research its [authoring](authoring.md) rule names, which the column leaves out. "The proposal documents" are `business_case`, `feature_spec`, `success_metrics`, and `technical_approach`. In multi-author mode a document reads each author's copy of a document it lists.

| Document | Template | Output | Reads |
| --- | --- | --- | --- |
| `business_case` | `proposal/thesis_business_case.md` | `business-case.md` | — |
| `feature_spec` | `proposal/thesis_feature_spec.md` | `feature-spec.md` | `business_case` |
| `success_metrics` | `proposal/thesis_success_metrics.md` | `success-metrics.md` | `business_case`, `feature_spec` |
| `technical_approach` | `proposal/thesis_technical_approach.md` | `technical-approach.md` | `business_case`, `feature_spec` |
| `business_case_critique` | `review/antithesis_business_case_critique.md` | `business-case-critique.md` | `business_case` |
| `dependency_map`, presumptive | `review/antithesis_dependency_map.md` | `dependency-map.md` and the subgroup files `docs/planning/dependency-map/README.md` declares | `feature_spec`, `technical_approach` |
| `non_functional_requirements` | `review/antithesis_non_functional_requirements.md` | `non-functional-requirements.md` | `feature_spec`, `success_metrics`, `technical_approach` |
| `risk_register` | `review/antithesis_risk_register.md` | `risk-register.md` | the proposal documents, `dependency_map` |
| `technical_feasibility_assessment` | `review/antithesis_feasibility_assessment.md` | `technical-feasibility.md` | `feature_spec`, `technical_approach`, `dependency_map` |
| `business_case_revised` | `proposal/thesis_business_case.md` | `business-case-revised.md` | `business_case`, `business_case_critique` |
| `product_requirements` | `refinement/synthesis_product_requirements.md` | `product-requirements.md` | `business_case_revised`, `feature_spec`, `success_metrics`, `non_functional_requirements`, `risk_register`, `technical_feasibility_assessment` |
| `system_architecture` | `refinement/synthesis_system_architecture.md` | `system-architecture.md` | `product_requirements`, `technical_approach`, `dependency_map`, `non_functional_requirements`, `technical_feasibility_assessment` |
| `tech_stack` | `refinement/synthesis_tech_stack.md` | `tech-stack.md` | `system_architecture`, `technical_approach`, `non_functional_requirements`, `technical_feasibility_assessment` |
| `technical_requirements` | `planning/parenthesis_technical_requirements.md` | `technical-requirements.md` and the entries `docs/planning/technical-requirements/README.md` declares | `product_requirements`, `system_architecture`, `tech_stack`, `non_functional_requirements`, `success_metrics`, `dependency_map` |
| `story_book` | `planning/parenthesis_story_book.md` | `story-book.md` | `product_requirements`, `technical_requirements`, `dependency_map` |
| `master_plan` | `planning/parenthesis_master_plan.md` | `master-plan.md` | `product_requirements`, `technical_requirements`, `story_book`, `risk_register`, `dependency_map` |
| `milestones` | `planning/parenthesis_milestones.md` | `milestones.md` and the entries `docs/planning/milestones/README.md` declares | `story_book`, `master_plan`, `technical_requirements`, `dependency_map` |
| `dependency_map`, regenerated | `review/antithesis_dependency_map.md` | `dependency-map.md` and the subgroup files `docs/planning/dependency-map/README.md` declares | the presumptive `dependency_map`, `system_architecture`, `technical_requirements`, `master_plan`, `milestones` |

In multi-author mode `product_requirements` reads every author's `business_case_revised`.

A sibling folder (`dependency-map/`, `technical-requirements/`, `milestones/`) holds the entries its parent document links to, as [authoring](authoring.md) ("Move and link") states.
