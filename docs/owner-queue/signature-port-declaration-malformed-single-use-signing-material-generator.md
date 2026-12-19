# Proposed correction: `signature-port/declaration` malformed single-use signing-material generator `wrong_material_form` re-wrapping

- **Kind:** proposed correction
- **Source:** `corr-propose-sig-port-decl` (`correction` on discovery report from `implement` on `packages/signature-port/src/call`):

  > - **Planning-document and research-area edits:** None required (`docs/planning` and `docs/research` unchanged).
  > - **Build-manifest and package-root edits:** None required (`packages/signature-port/Cargo.toml` and `packages/signature-port/src/lib.rs` unchanged).
  > - **Coupling:** Uncoupled single-folder revision on `packages/signature-port/src/declaration` alone (no `Coupled:` line; all exported production and `test-support` signatures remain unchanged).
  > - **Per-folder update — `packages/signature-port/src/declaration/mod.rs`:**
  >   - **Cross-references:** Unchanged.
  >   - **`Requirements:` tags:** Version `CR-03@v2` -> `CR-03@v3` (updating inline `CR-03@v2` prose citations to `CR-03@v3`), retaining `LC08`, `S40`, `X33`.
  >   - **`#[cfg(any(test, feature = "test-support"))]` specification:** Specify that `arb_malformed_single_use_signing_material(form_descriptor)` moves `arb_malformed_signing_key_product(form_descriptor)` secret custody directly into `SingleUseWrapper` under `SingleUseFormDescriptor::Unscoped { secret_form: malformed_sk.custody.form_descriptor() }` without stripping a `SecretFormDescriptor` mismatch off valid canonical signing-key frame bytes and re-wrapping uncorrupted canonical bytes under `form_descriptor.secret_form_descriptor()` and `form_descriptor.single_use_form_descriptor()`, so every sample emitted across all `14` `SigningKeyFormDescriptor` variants fails `SingleUseSigningMaterial::decode_receipt`.
  >   - **Branch contract updates:**
  >     - Add `BRANCH-MALFORMED-SINGLE-USE-SIGNING-MATERIAL-REFUSED` under `Branches (arb_malformed_single_use_signing_material behind #[cfg(any(test, feature = "test-support"))]):`.
  >     - Version `BRANCH-CONFORMANCE-ALL-CHECKS-PASS` -> `BRANCH-CONFORMANCE-ALL-CHECKS-PASS@v2` under `Branches (run_signature_declaration_form_conformance behind #[cfg(any(test, feature = "test-support"))]):`.

- **Blocks:**
  - `packages/signature-port/src/declaration` (`revise`)
  - `packages/signature-port/src/call` (held in `.agent/worktrees/impl-signature-port-call`)
- **Status:** `released`
- **Resolution:** approved and released by owner; awaiting `correction` -> `validate` -> `documentation:` commit -> `revise` of `signature-port/declaration`.
