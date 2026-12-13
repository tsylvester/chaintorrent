# Authors

Part of [Planning documents](../planning-documents.md).

The `authors` list of `.agent/orchestrate/settings.json` names the authors. Multi-author mode is optional:

- **Single-author mode** (`authors` omitted, empty, or holding one entry): every chain document has one copy at `docs/planning/<output>` (with subgroup files under `docs/planning/dependency-map/` for the regenerated `dependency_map`), running on the entry's `model` where present and otherwise on the harness default. No `docs/planning/authors/` or `docs/planning/synthesis/` subdirectories exist, the multi-author comparison vector and pairwise/document synthesis stages are omitted, and an agent never converts a single-author project into a multi-author layout.
- **Multi-author mode** (`authors` holding two or more entries, each running on its entry's `model` where present and otherwise on the harness default):
  - Each author writes its own proposal-stage documents, under `docs/planning/authors/<author>/`.
  - Each author reviews every author's proposal set, its own included: the review-stage documents, the comparison vector, and the pairwise syntheses of each pair live under `docs/planning/authors/<proposal author>/reviews/<reviewer>/`.
  - Each document synthesis merges every pair's pairwise synthesis of its proposal document, under `docs/planning/synthesis/`.
  - From `product_requirements` on, each chain document has one copy, at `docs/planning/<output>`.
