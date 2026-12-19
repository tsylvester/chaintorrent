# Proposed correction: `storage-port/declaration` malformed transaction-request generator sibling-form collision

- **Kind:** proposed correction
- **Source:** `corr-propose-storage-port-decl` (`correction` on discovery report from `implement` on `packages/storage-port/src/port_substitute`):

  > - **Planning-document edits (`docs/planning`):** None required.
  > - **Research-area changes (`docs/research`):** None required.
  > - **Package build-manifest and package-root edits:** None required (`packages/storage-port/Cargo.toml` and `packages/storage-port/src/lib.rs` unchanged).
  > - **Coupling classification:** Uncoupled single-folder revision on built folder `packages/storage-port/src/declaration` alone (no `Coupled:` line; all exported production and `test-support` signatures remain unchanged).
  > - **Built folder update — `packages/storage-port/src/declaration/mod.rs`:**
  >   - **Cross-references:** Unchanged.
  >   - **`Requirements:` tags:** Version `XA-03` -> `XA-03@v2` and `SW-05` -> `SW-05@v2`.
  >   - **`#[cfg(any(test, feature = "test-support"))]` specification:** Specify that mismatched-form header-wire-code arms keep `raw[1] != form.wire_code()`, while every header-patched or body-mutated arm stamping `[StorageEncodingVersion::V1.wire_code(), form.wire_code()]` onto `raw[0..2]` constructs `raw[2..]` strictly from an incompatible fencing mode (`(other_form.mode(), other_form.requires_fencing_token()) != (form.mode(), form.requires_fencing_token())` on `StorageTransactionForm`) or a disjoint `StorageTableKeyView` / `StorageTableRecordView` / domain-invariant violation.
  >     Never stamp `form.wire_code()` onto an arbitrary `other_form != form` body (such as sibling `SW-05` `ReadSnapshot` `CiphertextIndex` variants `StorageTransactionForm::ALL[0]` and `ALL[1]` differing only in `SwarmLocatorKind`, whose `GetByKey` and `RangeScan` over `StorageTableKeyView::CiphertextRoot` encode zero `SwarmLocatorProduct` bytes), and replay persisted `MalformedRejected` regression fixtures covering `StorageTransactionForm::ALL[0]` / `ALL[1]` and seed `5890546410361081527` in `run_storage_declaration_form_conformance`.
  >   - **Versioned branch contract tags:**
  >     - `BRANCH-PROPTEST-MALFORMED-ENCODING-GENERATORS` -> `BRANCH-PROPTEST-MALFORMED-ENCODING-GENERATORS@v2`
  >     - `BRANCH-FORM-CONFORMANCE-RUNNER-VIOLATION` -> `BRANCH-FORM-CONFORMANCE-RUNNER-VIOLATION@v2`
  >     - `BRANCH-FORM-CONFORMANCE-RUNNER-SUCCESS` -> `BRANCH-FORM-CONFORMANCE-RUNNER-SUCCESS@v2`

- **Blocks:**
  - `packages/storage-port/src/declaration` (`revise`)
  - `packages/storage-port/src/port_substitute` (held in `.agent/worktrees/impl-storage-port-sub`)
- **Status:** `released`
- **Resolution:** approved and released by owner; awaiting `correction` -> `validate` -> `documentation:` commit -> `revise` of `storage-port/declaration`.
