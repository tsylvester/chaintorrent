# Authors

Part of [Planning documents](../planning-documents.md).

The `authors` list of `.agent/orchestrate/settings.json` names the authors. An entry's `model`, where present, selects the model its runs are dispatched on; an entry without one runs on the harness default.

- Each author writes its own proposal-stage documents, under `docs/planning/authors/<author>/`.
- Each author reviews every author's proposal set, its own included: the review-stage documents, the comparison vector, and the pairwise syntheses of each pair live under `docs/planning/authors/<proposal author>/reviews/<reviewer>/`.
- Each document synthesis merges every pair's pairwise synthesis of its proposal document, under `docs/planning/synthesis/`.
- From `product_requirements` on, each chain document has one copy, at `docs/planning/<output>`.
