# Proposed correction: box private `PackageHostError` state behind `Box<PackageHostErrorInner>` (`clippy::result_large_err`)

- **Kind:** proposed correction
- **Source:** `corr-pkg-host-error` (`e259ba09-008f-40e8-a502-1e8771f4d964`, `correction` on discovery report for built folder `packages/package-host-port/src/error` in `.agent/worktrees/corr-pkg-host-error`):

  > ### Proposed Planning Update (Owner-Queue Item: Proposed Correction)
  >
  > - **Route:** Owner queue, kind `proposed correction`.
  > - **Affected built folder:** `packages/package-host-port/src/error` (no files written by this run).
  > - **Coupled revision set:** **No.** `packages/package-host-port/src/error` is the sole affected built folder (all downstream `package-host-port` folders — `port`, `acceptance`, `call`, `port_substitute` — are plan-only; `ingest-port` depends only on `package-host-port/declaration`, not `package-host-port/error`; and boxing `PackageHostError`'s private fields behind `Box<PackageHostErrorInner>` preserves every public `crate::error` type, constructor, `const fn` / inspection signature, `std::error::Error` / `Debug` / `Display` / `test-support` `PartialEq`+`Eq` implementation, single-use input recovery, drop-time scrubbing, and `test-support` builder unchanged). Do **not** add a `Coupled:` line.
  >
  > #### 1. `docs/planning` and `docs/research` Edits
  >
  > - **`docs/planning`:** None required. `docs/planning/dependency-map/cas-package-and-ingest-ports.md`, `docs/planning/milestones/host-cas-custody-settlement-and-application-stage-family-ports.md`, and `docs/planning/technical-requirements/host-cas-custody-settlement-and-application-stage-family-ports.md` already specify `package-host-port/error`'s exact dependencies, exported types (`PackageHostDisposition`, `PackageHostRefusalDetail`, `PackageHostError`), and requirement tags (`XA-01`, `XA-02`, `XA-04`, `PR-01`, `PR-02`, `PR-09`); boxing `PackageHostError`'s private state behind standard-library `Box` does not alter any source-unit row, edge, or milestone entry.
  > - **`docs/research`:** None required.
  >
  > #### 2. Package Build-Manifest and Package-Root Updates
  >
  > - **`packages/package-host-port/Cargo.toml`:** None required (`std::boxed::Box` requires zero new dependencies or features).
  > - **`packages/package-host-port/src/lib.rs`:** None required (`pub mod error;` is already declared).
  >
  > #### 3. Built Folder Module-Documentation Update — `packages/package-host-port/src/error/mod.rs`
  >
  > - **Cross-references:** Unchanged (`[`crate::declaration`]`, `[`boundary_wrappers::secret_wrapper`]`, `[`boundary_wrappers::single_use_wrapper`]`, `[`boundary_wrappers::idempotency_primitives`]`, `[`protocol_products::deployment_identity`]`, and `[`protocol_products::merkle_commitment`]`).
  > - **`Requirements:` tags:**
  >   - Keep unchanged: `XA-01`, `XA-02`, `PR-01`, `PR-02`, `PR-09`.
  >   - Version to `@v2`: **`XA-04@v2`** (replacing `XA-04`).
  > - **Architectural surface and owned types (`PackageHostError` bullet):**
  >   - Replace the inline private-fields description (`holding private disposition: PackageHostDisposition, cause: PackageHostErrorCause, and unconsumed_single_use_inputs: BTreeMap<PackageHostInputSlot, SingleUseWrapper>`) with uniquely owned boxed private storage: `PackageHostError` holds `inner: Box<PackageHostErrorInner>` over private `PackageHostErrorInner { disposition: PackageHostDisposition, cause: PackageHostErrorCause, unconsumed_single_use_inputs: BTreeMap<PackageHostInputSlot, SingleUseWrapper> }` (`std::mem::size_of::<PackageHostError>() == std::mem::size_of::<usize>()`, strictly `< 128` bytes, `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero raw secret bytes).
  >   - State the declarative rationale beside the bullet: heap-allocating `PackageHostErrorInner` inside uniquely owned `Box<PackageHostErrorInner>` keeps `PackageHostError` pointer-sized (`< 128` bytes) so every direct two-arm `Result<_, PackageHostError>` return across `package-host-port`, host package-host adapters, stage concretes, and `plan-orchestrator` satisfies `clippy::result_large_err` without per-function return wrappers, outer `Box<PackageHostError>` wrapping, source-level lint suppressions, or `Arc`/`Rc` reference sharing (`XA-04@v2`), while built-in `Box` place dereferencing (`&*self.inner` on shared borrows and `*self.inner` on consuming moves) preserves every `const fn` inspection signature (`disposition`, `member_identifier`, `refusal_detail`, `competing_roots`), by-value `SingleUseWrapper` move recovery, and drop-time `SingleUseWrapper` scrubbing.
  > - **Branch contract tags (`@v2`-versioned; zero branches added or removed):**
  >   1. **`BRANCH-CONSTRUCT-PRE-EFFECT-MEMBER@v2`** (from `BRANCH-CONSTRUCT-PRE-EFFECT-MEMBER`):
  >      - Update Decision/Outcome to box `(params.disposition.into_disposition(), PackageHostErrorCause::MemberSource { member: params.member, source: params.source }, params.unconsumed_single_use_inputs)` inside uniquely owned `Box<PackageHostErrorInner>`, returning pointer-sized `PackageHostError` (`std::mem::size_of::<PackageHostError>() == std::mem::size_of::<usize>()` strictly below Clippy's `128`-byte `result_large_err` threshold).
  >   2. **`BRANCH-CONSTRUCT-POST-CUSTODY-MEMBER@v2`** (from `BRANCH-CONSTRUCT-POST-CUSTODY-MEMBER`):
  >      - Update Decision/Outcome to box `(params.disposition.into_disposition(), PackageHostErrorCause::MemberSource { member: params.member, source: params.source }, BTreeMap::new())` inside uniquely owned `Box<PackageHostErrorInner>`, returning pointer-sized `PackageHostError` (`std::mem::size_of::<PackageHostError>() == std::mem::size_of::<usize>()`).
  >   3. **`BRANCH-CONSTRUCT-PRE-EFFECT-REFUSAL@v2`** (from `BRANCH-CONSTRUCT-PRE-EFFECT-REFUSAL`):
  >      - Update Decision/Outcome to box `(disposition, PackageHostErrorCause::RefusalDetail(params.detail.into_refusal_detail()), params.unconsumed_single_use_inputs)` inside uniquely owned `Box<PackageHostErrorInner>`, returning pointer-sized `PackageHostError` (`std::mem::size_of::<PackageHostError>() == std::mem::size_of::<usize>()`).
  >   4. **`BRANCH-CONSTRUCT-REPLAYED-FAILURE@v2`** (from `BRANCH-CONSTRUCT-REPLAYED-FAILURE`):
  >      - Update Decision/Outcome to box `(PackageHostDisposition::SettledPostEffectFailure, PackageHostErrorCause::RefusalDetail(PackageHostRefusalDetail::ReplayedFailure { outcome }), BTreeMap::new())` inside uniquely owned `Box<PackageHostErrorInner>`, returning pointer-sized `PackageHostError` (`std::mem::size_of::<PackageHostError>() == std::mem::size_of::<usize>()`).
  >   5. **`BRANCH-INSPECT-UNCONSUMED-SINGLE-USE-FORMS@v2`** (from `BRANCH-INSPECT-UNCONSUMED-SINGLE-USE-FORMS`):
  >      - Update Decision to borrow `unconsumed_single_use_inputs` through `&*self.inner` (checking `!self.inner.unconsumed_single_use_inputs.is_empty()` and projecting `(*slot, wrapper.form_descriptor())` in deterministic `BTreeMap` slot order without reading or copying private payload bytes).
  >   6. **`BRANCH-EXTRACT-UNCONSUMED-SINGLE-USE-INPUTS@v2`** (from `BRANCH-EXTRACT-UNCONSUMED-SINGLE-USE-INPUTS`):
  >      - Update Decision/Outcome to unbox `*self.inner` by value on `into_unconsumed_single_use_inputs(self)` and `into_parts(self)` so carried `SingleUseWrapper`s (alongside `disposition` and `cause` inside `PackageHostErrorParts` on `into_parts`) move out intact without cloning or dropping, while dropping an unrecovered `PackageHostError` drops `Box<PackageHostErrorInner>` and scrubs carried `SingleUseWrapper` bytes in place.
  > - **Unversioned branch prose alignment (same observable contract, no tag bump):**
  >   - Replace direct field references `self.disposition` / `self.cause` with `self.inner.disposition` / `self.inner.cause` (via `&*self.inner`) in `BRANCH-INSPECT-CAUSE-MEMBER-SOURCE`, `BRANCH-DOWNCAST-MEMBER-SOURCE-MATCH`, `BRANCH-DOWNCAST-MEMBER-SOURCE-MISMATCH-OR-REFUSAL`, `BRANCH-ERROR-TRAIT-SOURCE-MEMBER`, `BRANCH-ERROR-TRAIT-SOURCE-DECLARATION`, and `BRANCH-ERROR-TRAIT-SOURCE-NONE`.
  >   - Keep all remaining branch tags (`BRANCH-CLOSED-SET-ORDER`, `BRANCH-DISPOSITION-*`, `BRANCH-SLOT-SPELLING`, `BRANCH-AUTHORITY-VIOLATION-KIND-SPELLING`, `BRANCH-PACKUMENT-FAILURE-REASON-KIND-SPELLING`, `BRANCH-REFUSAL-DETAIL-*`, `BRANCH-INSPECT-CAUSE-*`, `BRANCH-DOWNCAST-*`, `BRANCH-ERROR-TRAIT-SOURCE-*`, `BRANCH-DISPLAY-AND-DEBUG-*`, `BRANCH-OUTER-EQUALITY-CAUSE-AND-TEST-WRAPPER-EQUALITY`) unversioned.

- **Blocks:** `packages/package-host-port/src/error` (revision), `packages/package-host-port/src/port` (`.agent/worktrees/impl-package-host-port`), `packages/package-host-port/src/acceptance` (build), `packages/package-host-port/src/call` (build), `packages/package-host-port/src/port_substitute` (build)
- **Status:** `released`
- **Resolution:** owner approved and released proposed correction; awaiting `correction` (`applyCorrection.prompt.md`) documentation commit.
