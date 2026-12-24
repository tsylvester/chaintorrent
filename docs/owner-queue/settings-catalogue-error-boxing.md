# Proposed Correction: `settings-catalogue-error-boxing`

- **Kind:** proposed correction
- **Source:** `correction` run `3e111cb8-a91d-4fe3-acbb-9af2ede28262` on built folder `packages/settings-catalogue/src/error` (from `implement` discovery report `3861d814-3142-46b6-a021-b0969df84ce5` on `packages/settings-catalogue/src/admission` at `e40ed660`), quoted verbatim below.
- **Blocks:**
  - `packages/settings-catalogue/src/admission` (`implement` / `node: settings-catalogue/admission`, built files held in `.agent/worktrees/wt-6`)
  - `packages/settings-catalogue/src/document_codec` (`implement` / `node: settings-catalogue/document_codec`)
  - `packages/settings-catalogue/src/catalogue` (`implement` / `node: settings-catalogue/catalogue`)
- **Status:** `released`
- **Resolution:** approved and released by owner; awaiting `correction` application and `@v2` revision commit.

## Verbatim Report (`correction` `3e111cb8-a91d-4fe3-acbb-9af2ede28262`)

### Proposed Planning Update (`proposed correction`)

**Source discovery:** `3861d814` (`implement` on `packages/settings-catalogue/src/admission` at `e40ed660`)
**Named built folder:** `packages/settings-catalogue/src/error`
**Blocks:** `packages/settings-catalogue/src/admission`, `packages/settings-catalogue/src/document_codec`, `packages/settings-catalogue/src/catalogue`
**Route:** Owner queue (`docs/owner-queue/`, kind `proposed correction`)

---

#### 1. Planning-Document and Research-Area Edits

- **`docs/planning`:** None required. `docs/planning/milestones/pre-fold-dag-orchestrator-and-unified-settings-catalogue.md` and `docs/planning/technical-requirements/pre-fold-dag-orchestrator-and-unified-settings-catalogue.md` specify `settings-catalogue/error` solely at its contract surface (`ST-03`, `ST-08`, `XA-04`, uniquely owned secret-free `Send + Sync + 'static` `SettingsCatalogueError`) and prescribe no inline field layout.
- **`docs/research`:** None required.

#### 2. Build-Manifest and Package-Root Changes

- **`packages/settings-catalogue/Cargo.toml`:** None required (`Box` is provided by `std`; no dependency or feature additions).
- **`packages/settings-catalogue/src/lib.rs`:** None required (`pub mod error;` is already declared and crate-root prose is representation-agnostic).

#### 3. Coupled Revision Set Assessment

- **Not a coupled revision set** (single built folder: `packages/settings-catalogue/src/error`; add no `Coupled:` line).
- **Public API compatibility:** Moving `SettingsCatalogueError`'s three private fields behind a uniquely owned `Box<SettingsCatalogueErrorState>` preserves every public type, constructor (`try_new`, `from_local_refusal`, `from_storage`, `from_pre_custody_storage`), `const fn` inspector (`kind`, `capability`, `recovery_action`, `cause`, `context`, `declaration_error`, `unconsumed_single_use_input` via built-in `Box` dereference `&*self.state` on Rust `1.98.1`), non-consuming and consuming method (`preserves_no_side_effect_guarantee`, `storage_error`, `storage_disposition`, `downcast_storage_member_source`, `has_unconsumed_single_use_inputs`, `into_unconsumed_single_use_input`, `into_storage_error`, `into_parts`), trait implementation (`Debug`, `Display`, `std::error::Error`, `PartialEq`, `Eq`), and `test-support` builder signature unchanged.
- **Sibling and downstream verification (at `e40ed660`):**
  - `packages/settings-catalogue/src/declaration` (built): leaf folder with zero dependency on `crate::error` — unaffected.
  - `packages/settings-catalogue/src/admission`, `packages/settings-catalogue/src/document_codec`, and `packages/settings-catalogue/src/catalogue`: all three are plan-only at `e40ed660`, cross-reference `crate::error`, and consume `SettingsCatalogueError` solely through its unchanged public API — no module-documentation edit is needed in any of them, and all three unblock once `settings-catalogue/src/error` is revised to pointer size.
  - Other workspace packages: zero other packages depend on `settings-catalogue` in `Cargo.toml` or cross-reference `settings_catalogue::error` at `e40ed660`.

#### 4. Per-Folder Module-Documentation Update: `packages/settings-catalogue/src/error/mod.rs`

- **Cross-references:** Unchanged (`crate::declaration`, `boundary_wrappers::idempotency_primitives`, `boundary_wrappers::secret_wrapper`, `boundary_wrappers::single_use_wrapper`, `storage_port::declaration`, and `storage_port::error`).
- **`Requirements:` tags:**
  - Keep `ST-03` unchanged.
  - Keep `ST-08` unchanged.
  - Version `XA-04` → `XA-04@v2` (matching `credential-store-port/src/error`, `firewall-port/src/error`, and `package-host-port/src/error`).
- **Module-documentation prose updates:**
  - **Module overview (paragraph 2):** Specify that `SettingsCatalogueError` surfaces intact as a uniquely owned, pointer-sized (`std::mem::size_of::<SettingsCatalogueError>() == std::mem::size_of::<usize>()`, strictly `< 128` bytes), `!Clone`, `!Copy`, `Send + Sync + 'static` value (zero `Arc` or `Rc`).
  - **`Architectural surface and owned types` (`SettingsCatalogueError` bullet):**
    - State the pointer-size invariant (`std::mem::size_of::<SettingsCatalogueError>() == std::mem::size_of::<usize>()`, strictly `< 128` bytes, zero `Arc` or `Rc`).
    - Replace the inline private-field bullet ("Keeps private `cause: SettingsCatalogueErrorCause`, `context: Option<SettingsCatalogueFailureContext>`, and `unconsumed_single_use_input: Option<SettingsSingleUseRecoveryInput>`") with private `state: Box<SettingsCatalogueErrorState>` sealing private `SettingsCatalogueErrorState { cause: SettingsCatalogueErrorCause, context: Option<SettingsCatalogueFailureContext>, unconsumed_single_use_input: Option<SettingsSingleUseRecoveryInput> }` behind a uniquely owned `Box`.
    - Add the declarative rationale (`XA-04@v2`): heap-allocating `SettingsCatalogueErrorState` inside uniquely owned `Box<SettingsCatalogueErrorState>` keeps `SettingsCatalogueError` pointer-sized (`< 128` bytes) so every direct two-arm `Result<_, SettingsCatalogueError>` return across sibling `settings-catalogue` folders (`admission`, `document_codec`, `catalogue`) and downstream callers satisfies `clippy::result_large_err` without per-function return wrappers, outer `Box<SettingsCatalogueError>` wrapping, source-level lint suppressions, or `Arc`/`Rc` reference sharing, while built-in `Box` place dereferencing (`&*self.state` on shared borrows and `*self.state` on consuming moves) preserves every public type, constructor, `const fn` inspection signature, by-value single-use move recovery, and drop-time `SingleUseWrapper`/`SingleUseStorageCheckpointTicket` zeroization unchanged.
- **Branch contract tag updates:**
  - Version `BRANCH-ERROR-TRY-NEW-VALID-AND-INFALLIBLE-CONSTRUCTORS` → `BRANCH-ERROR-TRY-NEW-VALID-AND-INFALLIBLE-CONSTRUCTORS@v2`:
    - Update **Decision** to state that `try_new`, `from_local_refusal`, `from_storage`, and `from_pre_custody_storage` box `(cause, context, unconsumed_single_use_input)` inside uniquely owned `Box<SettingsCatalogueErrorState>` (zero `Arc` or `Rc`) so `std::mem::size_of::<SettingsCatalogueError>() == std::mem::size_of::<usize>()` (`< 128` bytes, satisfying `clippy::result_large_err` on direct `Result<_, SettingsCatalogueError>` returns).
    - Update **Outcome** to state that it returns pointer-sized `Ok(SettingsCatalogueError)` or `SettingsCatalogueError` (`std::mem::size_of::<SettingsCatalogueError>() == std::mem::size_of::<usize>()`).
  - Version `BRANCH-ERROR-INSPECTION-NO-SIDE-EFFECT-AND-STORAGE-DOWNCAST` → `BRANCH-ERROR-INSPECTION-NO-SIDE-EFFECT-AND-STORAGE-DOWNCAST@v2`:
    - Update **Condition** to include `std::mem::size_of::<SettingsCatalogueError>()` alongside the non-consuming inspectors (`kind`, `capability`, `recovery_action`, `preserves_no_side_effect_guarantee`, `cause`, `context`, `declaration_error`, `storage_error`, `storage_disposition`, `downcast_storage_member_source::<M>()`, `unconsumed_single_use_input`, `has_unconsumed_single_use_inputs`).
    - Update **Decision** to state that non-consuming inspectors borrow `&*self.state` through `Box<SettingsCatalogueErrorState>` preserving every `const fn` signature unchanged while delegating classification, inner references, `StorageDisposition` no-side-effect checks, opaque member downcasting, and single-use recovery presence across both direct and inner storage recovery slots.
    - Update **Outcome** to include pointer-sized `SettingsCatalogueError` footprint (`std::mem::size_of::<SettingsCatalogueError>() == std::mem::size_of::<usize>()`).
  - Version `BRANCH-ERROR-CONSUMING-RECOVERY-AND-PARTS` → `BRANCH-ERROR-CONSUMING-RECOVERY-AND-PARTS@v2`:
    - Update **Decision** and **Outcome** to state that consuming `self` by value unboxes `*self.state` from `Box<SettingsCatalogueErrorState>` to move out `unconsumed_single_use_input`, unboxed `StorageError`, or all three fields into `SettingsCatalogueErrorParts` without cloning or losing single-use custody, and that dropping an unrecovered `SettingsCatalogueError` drops `Box<SettingsCatalogueErrorState>` so carried `SingleUseWrapper` and `SingleUseStorageCheckpointTicket` buffers zeroize in place.
  - Keep all remaining `21` branch tags in `packages/settings-catalogue/src/error/mod.rs` unversioned and unchanged (including `BRANCH-ERROR-SOURCE-CHAIN-AND-SECRET-FREE-DIAGNOSTICS`, whose observable source-chain and secret-free diagnostic contract is unchanged; `revise` updates its internal field access to `&*self.state` when implementing the `@v2` boxed storage).
