# Planning documents

How the planning documents are laid out, authored, validated, and walked, from the owner's concept to the milestones and dependency map that [refine](roles/refine.md) and [orchestrate](roles/orchestrate.md) consume.

Applies to every planning document in `docs/planning` and to every role that reads or writes one. This is a Standards topic — it governs the content of planning documents.

## Owner records

The owner's statements live in owner records, written only by [interview](roles/interview.md), each from its template in `docs/templates/intake/`:

- **Concept record** — `docs/planning/concept.md`, from `concept_record.md`: the concept, its users and problem, its use cases and user stories, the outcomes sought, the requirements, constraints, preferences, concessions and non-goals, the research areas opened, and the owner's answers to document questions.
- **Feature record** — `docs/planning/features/<feature>.md`, from `feature_record.md`: its use cases and user stories; one section per capability, each holding its requirements, enabling capabilities and seams, and the requirement identifiers it changes; then the feature's accepted residuals, its requirement changes, and the owner's answers to document questions.

A **use case** is a brief story, told by the owner, of one person in one situation meeting the need: who they are, what they set out to do, what happens, and what it shows they need. A **user story** states one thing a user does and the outcome it serves, as "As a `<user>`, I `<do>`, so that `<outcome>`", and names the use case it comes from and, in a feature record, the capability that serves it.

An owner record states the owner's words as requirements. A requirement or user story an agent infers is a question for the owner, not an owner record entry.

## The chain

The chain is the order of the descriptors in `docs/templates/Document descriptors.md`, with these placements:

- `actionable_checklist`, `advisor_recommendations`, and `updated_master_plan` are human-facing outputs outside the chain.
- The comparison vector and the pairwise syntheses follow the review-stage documents; the document syntheses precede `product_requirements`.
- `dependency_map` is authored at its descriptor position as the presumptive shape, and authored again after `milestone_schema` as the map [refine](roles/refine.md) expands.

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

## Authors

The `authors` list of `.agent/orchestrate/settings.json` names the authors. An entry's `model`, where present, selects the model its runs are dispatched on; an entry without one runs on the harness default.

- Each author writes its own proposal-stage documents, under `docs/planning/authors/<author>/`.
- Each author reviews every author's proposal set, its own included: the review-stage documents, the comparison vector, and the pairwise syntheses of each pair live under `docs/planning/authors/<proposal author>/reviews/<reviewer>/`.
- Each document synthesis merges every pair's pairwise synthesis of its proposal document, under `docs/planning/synthesis/`.
- From `product_requirements` on, each chain document has one copy, at `docs/planning/<output>`.

## Authoring

A chain document reads the owner records, every earlier chain document, and the conclusion and deferred requirements of every concluded research area; a review-stage document reads the proposal set it reviews. It fills every section of its template from those sources and states each element's source. An element no source supports is an open question: either a question for the owner or an outcome that needs research. Amending a document changes only what the driving change alters and leaves the rest as it stands.

## The document walk

The document walk is performed directly over the planning documents, the owner records, and the research areas, with no script, stored state, marker, or checkbox:

- A chain document is **done** when it is written and its [validate-document](roles/validate-document.md) run reports it clean.
- A chain document is **ready** when every earlier chain document it reads is done and every research area whose requirements file names it as the gated document is concluded.
- An **upstream change** is any change to an owner record, a research conclusion, or a done chain document. It makes every later chain document stale: each is amended and validated again, in chain order.
- The chain is **complete** when the regenerated `dependency_map` and every document before it are done.

A validated chain document is ready for the owner's document commit.
