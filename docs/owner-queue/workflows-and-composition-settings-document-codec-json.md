# Finding against build-view entry: `settings-catalogue/document_codec` refined row in `docs/planning/dependency-map/workflows-and-composition.md` names `TOML` instead of `JSON`

- **Kind:** finding against a build-view entry
- **Source:** `amend-dependency-map` / `val-doc-dependency-map` (`author-document` and `validate-document` on regenerated `dependency_map`, carried forward from `.agent/handoffs/archive/orchestrate-planning@43802fa6.md` per `docs/agents/standards/planning/planning-documents/authoring.md` "Move and link"):

  > - `docs/planning/dependency-map/workflows-and-composition.md` line 154 (`settings-catalogue/document_codec` refined source-unit row): states `TOML` settings backup, export, and validated import, whereas `docs/agents/standards/families/configuration-intake.md` (`serde_json::Value` in Rust / `unknown` narrowed via guards in TypeScript) and validated chain documents (`docs/planning/system-architecture.md`, `docs/planning/tech-stack.md`, `docs/planning/technical-requirements.md`, `docs/planning/master-plan.md`, `docs/planning/milestones.md`, and `docs/planning/dependency-map.md`) standardize configuration and settings intake/export documents on JSON.
  >
  > ### Handoff (`docs/planning/dependency-map/workflows-and-composition.md`)
  >
  > - Line 154: replace:
  >   `| `settings-catalogue/document_codec` | Shared intake: secret-free additive-versioned TOML settings backup, export, validated import rendering typed identifiers solely at document boundaries, and `fuzz/fuzz_targets/document_codec.rs` | `settings-catalogue/declaration`, `settings-catalogue/error`, `settings-catalogue/admission`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | ST-04, IC-04, XA-01 secret-free additive-versioned settings export and import |`
  >   with:
  >   `| `settings-catalogue/document_codec` | Shared intake: secret-free additive-versioned JSON settings backup, export, validated import rendering typed identifiers solely at document boundaries, and `fuzz/fuzz_targets/document_codec.rs` | `settings-catalogue/declaration`, `settings-catalogue/error`, `settings-catalogue/admission`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | ST-04, IC-04, XA-01 secret-free additive-versioned settings export and import |`

- **Blocks:** `settings-catalogue/document_codec` and `settings-catalogue/catalogue`
- **Status:** `open`
- **Resolution:** Pending `planning-correction` in an `orchestrate` session.
