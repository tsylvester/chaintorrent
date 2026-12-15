# Authors

Part of [Planning documents](../planning-documents.md).

The `authors` list of `.agent/orchestrate/settings.json` names the authors. Multi-author mode is optional, and either mode writes the business-case set ([chain](chain.md)):

- **Single-author mode** (`authors` omitted, empty, or holding one entry): every chain document has one copy at `docs/planning/<output>` (with subgroup files under `docs/planning/dependency-map/` for the `dependency_map`), running on the entry's `model` where present and otherwise on the harness default: one `business-case.md`, one `business-case-critique.md`, and one `business-case-revised.md` among them. No `docs/planning/authors/` subdirectory exists, and an agent never converts a single-author project into a multi-author layout.
- **Multi-author mode** (`authors` holding two or more entries, each running on its entry's `model` where present and otherwise on the harness default):
  - Each author writes its own proposal-stage documents, under `docs/planning/authors/<author>/`.
  - Each author reviews every author's proposal set, its own included: the review-stage documents live under `docs/planning/authors/<proposal author>/reviews/<reviewer>/`.
  - Each author writes its own `business-case-revised.md` under `docs/planning/authors/<author>/`, from its own `business-case.md` and every reviewer's `business-case-critique.md` of it.
  - From `product_requirements` on, each chain document has one copy, at `docs/planning/<output>`, reading each author's copy of each document its row lists.
