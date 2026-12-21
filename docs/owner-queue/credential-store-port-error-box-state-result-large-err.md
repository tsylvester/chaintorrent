# Proposed correction: box private `CredentialStoreErrorState` behind `Box<CredentialStoreErrorState>` (`clippy::result_large_err`)

- **Kind:** proposed correction
- **Source:** `corr-cred-store-error` (`5578a3f1-2363-4834-bd7f-d429e2c2fe4a`, `correction` on discovery report for built folder `packages/credential-store-port/src/error` in `.agent/worktrees/corr-cred-store-error`):

  > ### Proposed planning update (owner-queue item, kind: proposed correction)
  >
  > - **Route:** Owner queue (`docs/owner-queue/`), kind **proposed correction**, blocking `packages/credential-store-port/src/error` (revision) and `packages/credential-store-port/src/port_substitute` (unblocks `implement` after `error` is revised).
  > - **Resolution against rules and planning documents:** No conflict. Boxing private `CredentialStoreErrorState` behind uniquely owned `Box<CredentialStoreErrorState>` aligns with `XA-04`, zero-`Arc`/`Rc` unique ownership on boundary errors, direct two-arm `Result<_, CredentialStoreError>` returns without per-function wrappers or lint suppressions, and the established pattern in `packages/firewall-port/src/error` and `packages/package-host-port/src/error`.
  >
  > #### 1. Planning-document and research-area edits
  > - **`docs/planning`:** None required. `docs/planning/dependency-map/host-service-and-redirect-ports.md`, `docs/planning/milestones/host-cas-custody-settlement-and-application-stage-family-ports.md`, and `docs/planning/technical-requirements/host-cas-custody-settlement-and-application-stage-family-ports.md` already declare `credential-store-port/error` with the exact edges, exported types (`CredentialStoreDisposition`, `CredentialStoreRefusalDetail`, `CredentialStoreError`), and requirements (`IW-04`, `CR-07`, `XA-04`).
  > - **`docs/research`:** None required.
  >
  > #### 2. Package build-manifest and package-root updates
  > - **`packages/credential-store-port/Cargo.toml`:** None required (`Box` is in the Rust standard library prelude).
  > - **`packages/credential-store-port/src/lib.rs`:** None required (`pub mod error;` and the package-root documentation remain accurate).
  >
  > #### 3. Built folder update — `packages/credential-store-port/src/error`
  > - **Cross-references:** Unchanged (`[`crate::declaration`]`, `[`boundary_wrappers::secret_wrapper`]`, `[`boundary_wrappers::single_use_wrapper`]`, `[`boundary_wrappers::idempotency_primitives`]`, and `[`protocol_products::deployment_identity`]`).
  > - **`Requirements:` tags:**
  >   - `IW-04` (unchanged)
  >   - `CR-07` (unchanged)
  >   - `XA-04` → `XA-04@v2`
  > - **Module-documentation architectural surface update (`packages/credential-store-port/src/error/mod.rs`):**
  >   - Specify that `CredentialStoreError` seals its private closed-sum `CredentialStoreErrorState` behind uniquely owned `Box<CredentialStoreErrorState>` (`std::mem::size_of::<CredentialStoreError>() == std::mem::size_of::<usize>()`, strictly `< 128` bytes, zero `Arc`/`Rc` handles, zero raw secret bytes).
  >   - State the declarative rationale alongside `CredentialStoreError`: heap-allocating `CredentialStoreErrorState` inside uniquely owned `Box<CredentialStoreErrorState>` keeps `CredentialStoreError` pointer-sized (`< 128` bytes) so every direct two-arm `Result<_, CredentialStoreError>` return across `credential-store-port`, operating-system native keystore adapter packages, inner-calling custody adapters, and `plan-orchestrator` satisfies `clippy::result_large_err` without per-function return wrappers, outer `Box<CredentialStoreError>` wrapping, source-level lint suppressions, or `Arc`/`Rc` reference sharing (`XA-04@v2`), while built-in `Box` place dereferencing (`&*self.state` on shared borrows and `*self.state` on consuming moves) preserves every public type, constructor, `const fn` inspection signature (`disposition`, `operation_kind`, `member_identifier`, `refusal_detail`, `recovery_action`, `has_unconsumed_inputs`), by-value `CredentialStoreUnconsumedInputs` move recovery, and drop-time `SingleUseWrapper`/`SecretWrapper` scrubbing unchanged.
  > - **Branch contract tag updates (`packages/credential-store-port/src/error/mod.rs`):**
  >   - `BRANCH-UNCONSUMED-INPUTS-DROP-ZEROIZES` → `BRANCH-UNCONSUMED-INPUTS-DROP-ZEROIZES@v2`
  >   - `BRANCH-ERROR-NEW-PRE-EFFECT-MEMBER-SOURCE` → `BRANCH-ERROR-NEW-PRE-EFFECT-MEMBER-SOURCE@v2`
  >   - `BRANCH-ERROR-NEW-POST-CUSTODY-MEMBER-SOURCE` → `BRANCH-ERROR-NEW-POST-CUSTODY-MEMBER-SOURCE@v2`
  >   - `BRANCH-ERROR-NEW-PRE-EFFECT-REFUSAL` → `BRANCH-ERROR-NEW-PRE-EFFECT-REFUSAL@v2`
  >   - `BRANCH-ERROR-NEW-REPLAYED-FAILURE` → `BRANCH-ERROR-NEW-REPLAYED-FAILURE@v2`
  >   - `BRANCH-ERROR-TRY-NEW-VALID` → `BRANCH-ERROR-TRY-NEW-VALID@v2`
  >   - `BRANCH-ERROR-INSPECT-CAUSE-AND-CONTEXT` → `BRANCH-ERROR-INSPECT-CAUSE-AND-CONTEXT@v2`
  >   - `BRANCH-ERROR-INTO-UNCONSUMED-PRE-EFFECT` → `BRANCH-ERROR-INTO-UNCONSUMED-PRE-EFFECT@v2`
  >   - `BRANCH-ERROR-INTO-UNCONSUMED-EMPTY-ON-POST-CUSTODY-OR-REPLAY` → `BRANCH-ERROR-INTO-UNCONSUMED-EMPTY-ON-POST-CUSTODY-OR-REPLAY@v2`
  >   - All other branch contract tags in `packages/credential-store-port/src/error/mod.rs` remain unchanged.
  > - **`Coupled:` line:** None (not a coupled revision set; every public type, constructor, `const fn` / inspection signature, single-use/secret recovery method, and drop-time scrubbing guarantee in `packages/credential-store-port/src/error` remains 100% unchanged).

- **Blocks:** `packages/credential-store-port/src/error` (revision), `packages/credential-store-port/src/port_substitute` (`.agent/worktrees/impl-cred-store-sub`)
- **Status:** `released`
- **Resolution:** approved and released by owner to apply boxed `CredentialStoreErrorState` (`XA-04@v2` and `@v2` branch tags) to `packages/credential-store-port/src/error`.
