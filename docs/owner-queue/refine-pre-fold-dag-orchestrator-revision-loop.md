# Pending Revision-Loop Pass: `Pre-fold DAG orchestrator and unified settings catalogue` Refine

- **Kind:** pending dependency-map loop pass
- **Source:** `refine` run `ded6bc68-27b6-42fa-838a-7e2842c2d832` (`refine-plan-orch`) and `validate-document` runs `6b4d4dca`, `d199d50c`, and `b41c9b19` on milestone `Pre-fold DAG orchestrator and unified settings catalogue`:

> Changed parent planning documents: `docs/planning/dependency-map.md`, `docs/planning/milestones.md`, and `docs/planning/technical-requirements.md` (alongside `docs/planning/milestones/README.md` and `docs/planning/technical-requirements/README.md`).
>
> Held findings for `docs/planning/technical-requirements.md` amendment in the next `orchestrate-planning` revision-loop pass:
> 1. `# Proposed File Tree` (`Refined sibling entries`): add bullet `- Pre-fold DAG orchestrator and unified settings catalogue (2 Ring 2b workflow orchestrator and settings-catalogue packages, 11 flat node folders, 3 coverage-guided fuzz targets): [technical-requirements/pre-fold-dag-orchestrator-and-unified-settings-catalogue.md](technical-requirements/pre-fold-dag-orchestrator-and-unified-settings-catalogue.md).`
> 2. `# Settings service and catalogue` line 102: replace `Every user-configurable value is declared once in settings-catalogue/catalogue` with `Every user-configurable value is declared once in settings-catalogue/declaration (and served through settings-catalogue/catalogue)`.
> 3. `# Settings service and catalogue` line 142: replace `Network profile as chain-port's network identifier:` with `Network profile as settings-catalogue/declaration's ChainNetworkProfileIdentifier (projecting onto chain-port's ChainIdentifier and protocol-products's Caip2ChainNamespace):`.
> 4. `# Settings service and catalogue` line 154: replace `Publisher seed custody and proof-class preference through publisher-proof-port's proof-class identifier` with `Publisher seed custody and proof-class preference through publisher-proof-port's PublisherProofIdentifier and protocol-products's ClaimProofClassIdentifier`.

- **Blocks:** none in the build view (`docs/agents/process/roles/planning/refine.md`: *"recording a pending revision-loop pass for `orchestrate-planning`, which holds no path of the build"*).
- **Status:** `open`
- **Resolution:** pending `orchestrate-planning` revision-loop pass.
