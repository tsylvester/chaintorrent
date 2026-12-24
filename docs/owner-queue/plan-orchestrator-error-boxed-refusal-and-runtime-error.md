# Proposed Correction: Boxed `CompositionRefusal` and `OrchestratorError` Private State in `plan-orchestrator/error`

- **Kind:** proposed correction
- **Blocks:** `packages/plan-orchestrator/src/declaration_graph`, `packages/plan-orchestrator/src/fold`, `packages/plan-orchestrator/src/saga_runner`, `packages/plan-orchestrator/src/completer`
- **Status:** `released` (released by `validate-discovery` run `6402898e-25ed-4be3-918a-9bdbf2d6b794`, verdict: `validated`)
- **Resolution:** pending `correction` application to `packages/plan-orchestrator/src/error`

## Verdict (`validate-discovery` run `6402898e-25ed-4be3-918a-9bdbf2d6b794`)

> - **Verdict:** *validated*
> - **Covers:** the entire proposed correction in `docs/owner-queue/plan-orchestrator-error-boxed-refusal-and-runtime-error.md` (boxing private state of both `CompositionRefusal` behind `Box<CompositionRefusalState>` and `OrchestratorError` behind `Box<OrchestratorErrorState>` in `packages/plan-orchestrator/src/error`, versioning `XA-04@v2` → `XA-04@v3` and the eight `@v2` branch tags).
> - **Folders changed:** `packages/plan-orchestrator/src/error` (built; module documentation updated by `correction`, then code, doctests, and unit tests updated by `revise`; `packages/plan-orchestrator/src/plan_intake` receives routine post-commit cross-reference `validate` with zero edits required)
> - **Planning documents changed:** none
> - **Coupled revision set:** none (no public API, constructor, accessor, trait, or builder signature changes; no `Coupled:` line is added)
> - *(Note for `revise` traceability: the struct definitions on disk are at `packages/plan-orchestrator/src/error/interface_refusals.rs:561-564` for `CompositionRefusal` and `packages/plan-orchestrator/src/error/interface_runtime.rs:162-170` for `OrchestratorError`.)*

## Source

1. Discovery from `implement` run `41bf7a18` on `packages/plan-orchestrator/src/declaration_graph` in `.agent/worktrees/wt-12` (`cargo clippy` output verbatim):

```text
error: the `Err`-variant returned from this function is very large
   --> packages\plan-orchestrator\src\declaration_graph\envelope.rs:131:10
    |
131 |     ) -> DeclarationCollectionEnvelopeReturn {
    |          ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ the `Err`-variant is at least 136 bytes
    |
    = help: try reducing the size of `error::interface_refusals::CompositionRefusal`, for example by boxing large elements or replacing it with `Box<error::interface_refusals::CompositionRefusal>`
    = help: for further information visit https://rust-lang.github.io/rust-clippy/rust-1.98.0/index.html#result_large_err
    = note: `-D clippy::result-large-err` implied by `-D warnings`

error: the `Err`-variant returned from this function is very large
   --> packages\plan-orchestrator\src\declaration_graph\mock.rs:203:6
    |
203 | ) -> CheckDeclarationGraphCyclesReturn {
    |      ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ the `Err`-variant is at least 136 bytes

error: the `Err`-variant returned from this function is very large
   --> packages\plan-orchestrator\src\declaration_graph\mod.rs:365:6
    |
365 | ) -> CheckDeclarationGraphCyclesReturn {
    |      ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ the `Err`-variant is at least 136 bytes
```

2. Proposed planning update from `correction` run `75e112c6-4a04-46b6-880c-e27a82617d66` on `packages/plan-orchestrator/src/error` (quoted verbatim, wrapped `<= 1000` chars per line):

> ## Proposed Planning Update
>
> ### 1. Grounded Finding and Footprint Audit
>
> 1. **`CompositionRefusal` exceeds `clippy::result_large_err` (`136 >= 128` bytes).**
>    - In `packages/plan-orchestrator/src/error/interface_refusals.rs:479-482`, `CompositionRefusal` stores two unboxed private fields:
>      - `pub(super) detail: CompositionRefusalDetail` (`120` bytes on 64-bit targets, dominated by `CompositionRefusalDetail::SingleUseMultipleConsumers` carrying four `24`-byte `String`-backed `StageId`/`SlotName` fields, `SingleUseFormDescriptor`, and enum discriminant), and
>      - `pub(super) acceptance_source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>` (`16` bytes).
>    - Total `std::mem::size_of::<CompositionRefusal>() == 136` bytes (`>= 128`), triggering `-D clippy::result-large-err` (implied by `-D warnings`) on every direct two-arm `Result<_, CompositionRefusal>` return required by `docs/agents/standards/code/errors-and-returns/two-arm-returns.md` and `docs/agents/standards/code/errors-and-returns/orchestrator-error-and-recovery.md` — observed verbatim in `implement` run `41bf7a18` on `packages/plan-orchestrator/src/declaration_graph` (`.agent/worktrees/wt-12`: `envelope.rs:131`, `mock.rs:203`, `mod.rs:365`) and directly blocking downstream `packages/plan-orchestrator/src/fold` (`fold_plan` returning `Result<FoldedPlan, CompositionRefusal>`).
>
> 2. **`OrchestratorError` in the same folder also exceeds `clippy::result_large_err` (`384 >= 128` bytes).**
>    - In `packages/plan-orchestrator/src/error/interface_runtime.rs:146-154`, `OrchestratorError` stores seven unboxed private fields:
>      - `trigger_stage: StageFailureContext` (`144` bytes on 64-bit targets: `StageId` [`24` bytes] + `OrchestratorFamilyIdentifier` [`1` byte] + `Option<StageIdempotencyKey>` [`112` bytes, from `IdempotencyScopeKind` (`1`B) + `[u8; 32]` + `[u8; 64]` + `u64` (`8`B) aligned to `8`] + padding),
>      - `run_idempotency_key: Option<StageIdempotencyKey>` (`112` bytes),
>      - `observed_settlement: Option<ObservedSettlementOutcome>` (`56` bytes),
>      - `trigger_source: Box<dyn std::error::Error + Send + Sync + 'static>` (`16` bytes),
>      - `compensation_failures: Vec<CompensationStageFailure>` (`24` bytes),
>      - `recovered_single_use_inputs: Vec<RecoveredSingleUseInput>` (`24` bytes), and
>      - `disposition: OrchestratorFailureDisposition` (`1` byte, plus `7` bytes padding).
>    - Total `std::mem::size_of::<OrchestratorError>() == 384` bytes (`>= 128`). It did not trip Clippy inside `error` because `OrchestratorErrorReturn` (`Result<OrchestratorError, ErrorPrimitiveValidationError>`) places `OrchestratorError` in the `Ok` arm, but every direct `Result<_, OrchestratorError>` return in downstream `packages/plan-orchestrator/src/saga_runner` and `packages/plan-orchestrator/src/completer` (specified in `docs/planning/technical-requirements/pre-fold-dag-orchestrator-and-unified-settings-catalogue.md` and `docs/planning/dependency-map/workflows-and-composition.md`) will identically fail `-D clippy::result-large-err` unless boxed here.
>
> 3. **All other error types in `packages/plan-orchestrator/src/error` are strictly `< 128` bytes and require no change:**
>    - `ConfigurationRefusal` (`interface_refusals.rs:314-317`): `56` bytes (`ConfigurationRefusalDetail` max variant `UnknownMember` = `40` bytes with discriminant in padding + `member_settings_source` `16` bytes; already returned in `Err` arms of built `packages/plan-orchestrator/src/plan_intake` without triggering `clippy::result_large_err`).
>    - `ServiceDeclarationRefusal` (`interface_refusals.rs:366-371`): `48` bytes (`Option<StageId>` `24`B + `Option<Box<dyn Error + Send + Sync + 'static>>` `16`B + `family` `1`B + `kind` `1`B + `6`B padding; already returned in `Err` arms of `declaration_graph` without triggering `clippy::result_large_err`).
>    - `ErrorPrimitiveValidationError` (`interface.rs:297`): `24` bytes.
>    - `DocumentByteCeilingExceedance` (`interface_refusals.rs:58-61`): `16` bytes.
>
> ### 2. Planning-Document and Research-Area Edits
>
> - **`docs/planning` edits:** **None.** `docs/planning/milestones/pre-fold-dag-orchestrator-and-unified-settings-catalogue.md`, `docs/planning/technical-requirements/pre-fold-dag-orchestrator-and-unified-settings-catalogue.md`, and `docs/planning/dependency-map/workflows-and-composition.md` already specify `ConfigurationRefusal`, `ServiceDeclarationRefusal`, `CompositionRefusal`, and `OrchestratorError` as distinct uniquely owned `Send + Sync + 'static` (`0` `Arc`/`Rc`) error types without prescribing inline vs boxed private struct storage.
> - **`docs/research` edits:** **None.**
>
> ### 3. Package Build-Manifest and Package-Root Changes
>
> - **`packages/plan-orchestrator/Cargo.toml`:** **None.** `Box` is provided by `std` with no new dependencies or features.
> - **`packages/plan-orchestrator/src/lib.rs`:** **None.** All six flat `pub mod` declarations (`completer`, `declaration_graph`, `error`, `fold`, `plan_intake`, `saga_runner`) and crate documentation remain accurate.
>
> ### 4. Named Built Folder Update: `packages/plan-orchestrator/src/error`
>
> Follows the workspace precedent in `packages/settings-catalogue/src/error` (`SettingsCatalogueError { pub(super) state: Box<SettingsCatalogueErrorState> }`), complying with `docs/agents/standards/code/errors-and-returns/{ownership-and-thread-safety,orchestrator-error-and-recovery,equality-and-recovery,two-arm-returns}.md` and `docs/agents/standards/structure/workplan-structure/{edges,executable-spec,tag-matching}.md` with zero public API, signature, constructor, accessor, trait, or builder changes and zero `Arc`/`Rc` or lint suppressions.
>
> #### 4.1 Cross-references (`packages/plan-orchestrator/src/error/mod.rs`)
> - **Unchanged:**
>   - [`boundary_wrappers::idempotency_primitives`]
>   - [`boundary_wrappers::secret_wrapper`]
>   - [`boundary_wrappers::single_use_wrapper`]
>
> #### 4.2 Module-documentation architectural specification updates (`packages/plan-orchestrator/src/error/mod.rs`)
> - **`CompositionRefusal` bullet:**
>   - State that `CompositionRefusal` is pointer-sized (`std::mem::size_of::<CompositionRefusal>() == std::mem::size_of::<usize>()`, strictly `< 128` bytes, `!Clone`, `!Copy`, `!Default`, `Send + Sync + 'static`, zero `Arc`/`Rc`) by sealing private `detail: CompositionRefusalDetail` and `acceptance_source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>` inside uniquely owned private `state: Box<CompositionRefusalState>` (`pub(super) struct CompositionRefusalState { pub(super) detail: CompositionRefusalDetail, pub(super) acceptance_source: Option<Box<dyn std::error::Error + Send + Sync + 'static>> }`).
>   - Rationale: heap-allocating `CompositionRefusalState` behind uniquely owned `Box<CompositionRefusalState>` keeps direct two-arm `Result<_, CompositionRefusal>` returns across sibling folders (`declaration_graph`, `fold`) and downstream composition roots strictly below `clippy::result_large_err` (`128` bytes) without per-function return wrappers, outer caller `Box<CompositionRefusal>` wrapping, lint suppressions, or `Arc`/`Rc` sharing.
>   - Keep all public constructors (`from_fold_violation`, `try_from_fold_violation`, `from_family_acceptance`), accessors (`detail`, `failed_family`, `failed_stage`, `recovery_action`, `downcast_acceptance_source_ref`), `PartialEq`/`Eq`, `Debug`, `Display`, and `std::error::Error` signatures and semantics unchanged, delegating through `self.state`.
> - **`OrchestratorError` bullet:**
>   - State that `OrchestratorError` is pointer-sized (`std::mem::size_of::<OrchestratorError>() == std::mem::size_of::<usize>()`, strictly `< 128` bytes, `!Clone`, `!Copy`, `!Default`, `Send + Sync + 'static`, zero `Arc`/`Rc`) by sealing its seven private fields (`trigger_stage: StageFailureContext`, `run_idempotency_key: Option<StageIdempotencyKey>`, `disposition: OrchestratorFailureDisposition`, `observed_settlement: Option<ObservedSettlementOutcome>`, `trigger_source: Box<dyn std::error::Error + Send + Sync + 'static>`, `compensation_failures: Vec<CompensationStageFailure>`, `recovered_single_use_inputs: Vec<RecoveredSingleUseInput>`) inside uniquely owned private `state: Box<OrchestratorErrorState>`.
>   - Rationale: heap-allocating `OrchestratorErrorState` behind uniquely owned `Box<OrchestratorErrorState>` keeps direct two-arm `Result<_, OrchestratorError>` returns across sibling folders (`saga_runner`, `completer`) and downstream composition roots strictly below `clippy::result_large_err` (`128` bytes) without per-function return wrappers, outer caller `Box<OrchestratorError>` wrapping, lint suppressions, or `Arc`/`Rc` sharing.
>   - Keep `try_new`, all non-consuming accessors and downcasters, `into_recovered_single_use_inputs(self)` (unboxing `self.state.recovered_single_use_inputs` by move without cloning or copying any `SingleUseWrapper`, while dropping an unrecovered `OrchestratorError` drops `Box<OrchestratorErrorState>` zeroizing carried `SingleUseWrapper` buffers in place), `PartialEq`/`Eq`, `Debug`, `Display`, and `std::error::Error` signatures and semantics unchanged, delegating through `self.state`.
>
> #### 4.3 `Requirements:` tags (`packages/plan-orchestrator/src/error/mod.rs`)
> - `IC-05@v3` — **unchanged**
> - `SI-10@v2` — **unchanged**
> - `XA-04@v2` → **`XA-04@v3`** (versions the error-representation obligation governing pointer-sized uniquely owned `CompositionRefusal` and `OrchestratorError` storage, matching `settings-catalogue/src/error` versioning `XA-04@v2`)
>
> #### 4.4 Branch contract tag updates (`packages/plan-orchestrator/src/error/mod.rs`)
> - **Versioned (`@v2`) branch tags:**
>   1. `BRANCH-COMP-FOLD-FROM-VALIDATED` → **`BRANCH-COMP-FOLD-FROM-VALIDATED@v2`** (`CompositionRefusal::from_fold_violation`):
>      - Condition: `params` carries `detail: ValidatedFoldCompositionRefusalDetail`.
>      - Decision: maps `params.detail` infallibly via `ValidatedFoldCompositionRefusalDetail::into_detail` and boxes `(detail, acceptance_source: None)` inside uniquely owned `Box<CompositionRefusalState>` (zero `Arc`/`Rc`, zero runtime checks, `unwrap`, `expect`, or `panic!`) so `std::mem::size_of::<CompositionRefusal>() == std::mem::size_of::<usize>()` (`< 128` bytes).
>      - Dependency: `ValidatedFoldCompositionRefusalDetail::into_detail`.
>      - Outcome: returns pointer-sized `CompositionRefusal` carrying the widened fold `CompositionRefusalDetail` and `acceptance_source: None`.
>   2. `BRANCH-COMP-FOLD-ADMITTED` → **`BRANCH-COMP-FOLD-ADMITTED@v2`** (`CompositionRefusal::try_from_fold_violation`):
>      - Condition: `params.detail` is any valid non-`FamilyAcceptance` `CompositionRefusalDetail` variant (including bounded non-empty `DeclarationGraphCycle` or `PlanDagCycle`, `MissingStageDependency`, `MissingMemberDeclaration`, `InnerServiceExpectationMismatch`, `CompatibilitySuiteMismatch`, `SingleUseMultipleConsumers`, `UnadmittedCrashRepetition`, `FinalityOrderingViolation`, `UnwiredCompensableHandler`, or `SecretFormMismatch`).
>      - Decision: boxes `params.detail` with `acceptance_source: None` inside uniquely owned `Box<CompositionRefusalState>` so `std::mem::size_of::<CompositionRefusal>() == std::mem::size_of::<usize>()` (`< 128` bytes).
>      - Dependency: none.
>      - Outcome: returns pointer-sized `Ok(CompositionRefusal)`.
>   3. `BRANCH-COMP-FAMILY-ACCEPTANCE-CONSTRUCTED` → **`BRANCH-COMP-FAMILY-ACCEPTANCE-CONSTRUCTED@v2`** (`CompositionRefusal::from_family_acceptance`):
>      - Condition: `params` carries `stage_id: StageId`, `family: OrchestratorFamilyIdentifier`, and uniquely owned opaque `acceptance_source: Box<dyn std::error::Error + Send + Sync + 'static>`.
>      - Decision: constructs `CompositionRefusalDetail::FamilyAcceptance { stage_id, family }` and boxes `(detail, acceptance_source: Some(params.acceptance_source))` inside uniquely owned `Box<CompositionRefusalState>` without per-family wrapper variants so `std::mem::size_of::<CompositionRefusal>() == std::mem::size_of::<usize>()` (`< 128` bytes).
>      - Dependency: none.
>      - Outcome: returns pointer-sized `CompositionRefusal`.
>   4. `BRANCH-COMP-DETAIL-ACCESSOR` → **`BRANCH-COMP-DETAIL-ACCESSOR@v2`** (`CompositionRefusal::detail`):
>      - Condition: `std::mem::size_of::<CompositionRefusal>()` is measured or `CompositionRefusal` is borrowed by shared reference via `detail()`.
>      - Decision: confirms pointer-sized footprint (`std::mem::size_of::<CompositionRefusal>() == std::mem::size_of::<usize>()`, `< 128` bytes) and borrows `&self.state.detail` through `Box<CompositionRefusalState>`.
>      - Dependency: none.
>      - Outcome: confirms `size_of::<CompositionRefusal>() == size_of::<usize>()` (`< 128` bytes) and returns `&CompositionRefusalDetail`.
>   5. `BRANCH-ORCH-ERROR-VALID` → **`BRANCH-ORCH-ERROR-VALID@v2`** (`OrchestratorError::try_new`):
>      - Condition: all scope, bound, disposition-outcome, and single-use recovery invariants hold.
>      - Decision: moves `trigger_stage`, `run_idempotency_key`, `disposition`, `observed_settlement`, uniquely owned opaque `trigger_source`, ordered `compensation_failures`, and move-only `recovered_single_use_inputs` unchanged into uniquely owned `Box<OrchestratorErrorState>` (zero `Arc`/`Rc`) so `std::mem::size_of::<OrchestratorError>() == std::mem::size_of::<usize>()` (`< 128` bytes).
>      - Dependency: `StageIdempotencyKey::scope_kind`, `OrchestratorFailureDisposition::forbids_all_single_use_recovery`, `OrchestratorFailureDisposition::admits_triggering_stage_single_use_recovery`, and `RecoveredSingleUseInput::origin`.
>      - Outcome: returns pointer-sized `Ok(OrchestratorError)`.
>   6. `BRANCH-ORCH-ERROR-ACCESSORS` → **`BRANCH-ORCH-ERROR-ACCESSORS@v2`** (`OrchestratorError` accessors):
>      - Condition: `std::mem::size_of::<OrchestratorError>()` is measured or `OrchestratorError` is borrowed via `trigger_stage`, `run_idempotency_key`, `disposition`, `observed_settlement`, `compensation_failures`, `recovered_single_use_inputs`, `recovered_single_use_input_count`, or `trigger_source`.
>      - Decision: confirms pointer-sized footprint (`std::mem::size_of::<OrchestratorError>() == std::mem::size_of::<usize>()`, `< 128` bytes) and borrows each attribution field, slice, count, or opaque triggering error trait object through `&*self.state` without altering or copying single-use wrappers.
>      - Dependency: none.
>      - Outcome: confirms `size_of::<OrchestratorError>() == size_of::<usize>()` (`< 128` bytes) and returns each requested reference or value.
>   7. `BRANCH-ORCH-ERROR-EXTRACT-RECOVERED-INPUTS` → **`BRANCH-ORCH-ERROR-EXTRACT-RECOVERED-INPUTS@v2`** (`OrchestratorError::into_recovered_single_use_inputs`):
>      - Condition: `OrchestratorError` is consumed by value on `ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, or `AmbiguousInFlightFailure`, or dropped unrecovered.
>      - Decision: unboxes `self.state.recovered_single_use_inputs` from `Box<OrchestratorErrorState>` by move without cloning or copying any `SingleUseWrapper`, and dropping an unrecovered `OrchestratorError` drops `Box<OrchestratorErrorState>` zeroizing carried `SingleUseWrapper` buffers in place.
>      - Dependency: none.
>      - Outcome: returns `Vec<RecoveredSingleUseInput>` by move (or drops `Box<OrchestratorErrorState>` zeroizing carried buffers in place).
>   8. `BRANCH-ORCH-ERROR-EXTRACT-REPLAYED-EMPTY` → **`BRANCH-ORCH-ERROR-EXTRACT-REPLAYED-EMPTY@v2`** (`OrchestratorError::into_recovered_single_use_inputs`):
>      - Condition: `OrchestratorError` with `disposition == OrchestratorFailureDisposition::ReplayedFailure` is consumed by value.
>      - Decision: unboxes the guaranteed-empty `self.state.recovered_single_use_inputs` vector from `Box<OrchestratorErrorState>` by move, yielding zero single-use wrappers on replay.
>      - Dependency: none.
>      - Outcome: returns empty `Vec<RecoveredSingleUseInput>`.
> - **Prose alignment on unchanged `CompositionRefusal` and `OrchestratorError` branch descriptions:** Update field-path wording in the remaining unchanged `CompositionRefusal` (`failed_family`, `failed_stage`, `downcast_acceptance_source_ref`, `Error::source`, `PartialEq::eq`, `Display::fmt`) and `OrchestratorError` (`recovery_action`, `downcast_*`, `Error::source`, `PartialEq::eq`) branch entries from `self.<field>` to `self.state.<field>` so module documentation matches the boxed representation accurately without versioning branches whose conditions, decisions, dependencies, and outcomes did not change.
> - **No branch tags added or removed.**
> - **Resulting `revise` implementation scope inside `packages/plan-orchestrator/src/error`:**
>   - `interface_refusals.rs`: define private `pub(super) struct CompositionRefusalState` and replace `CompositionRefusal` fields with `pub(super) state: Box<CompositionRefusalState>`; update `CompositionRefusal` doctest `Covers:` (`XA-04@v3`, `BRANCH-COMP-FOLD-ADMITTED@v2`) and assert `std::mem::size_of::<CompositionRefusal>() == std::mem::size_of::<usize>()` (`< 128` bytes).
>   - `interface_fold_refusals.rs`: update `ValidatedFoldCompositionRefusalDetail` doctest `Covers:` (`XA-04@v3`, `BRANCH-COMP-FOLD-FROM-VALIDATED@v2`) and assert `std::mem::size_of::<CompositionRefusal>() == std::mem::size_of::<usize>()`.
>   - `interface_runtime.rs`: define private `pub(super) struct OrchestratorErrorState` and replace `OrchestratorError` fields with `pub(super) state: Box<OrchestratorErrorState>`; update `OrchestratorError` doctest `Covers:` (`XA-04@v3`, `BRANCH-ORCH-ERROR-VALID@v2`, `BRANCH-ORCH-ERROR-EXTRACT-RECOVERED-INPUTS@v2`) and assert `std::mem::size_of::<OrchestratorError>() == std::mem::size_of::<usize>()` (`< 128` bytes).
>   - `refusals.rs`, `fold_refusals.rs`, `runtime.rs`, `error_fmt.rs`: construct and read through `Box::new(CompositionRefusalState { .. })` / `self.state.*` and `Box::new(OrchestratorErrorState { .. })` / `self.state.*`.
>   - `mock.rs`, `mock_fold_refusals.rs`, `mock_runtime.rs`: **no changes needed** (every builder constructs `CompositionRefusal` and `OrchestratorError` exclusively through their public constructors and touches no private fields).
>   - `test*.rs` and `interface*.rs` doctests in `packages/plan-orchestrator/src/error`: update `XA-04@v2` → `XA-04@v3` across every `Covers:` tag citing it, update the eight `@v2` branch tags in `test_bounded_cycles_and_validated_fold.rs`, `test_composition_refusal.rs`, and `test_orchestrator_error.rs`, and assert `std::mem::size_of::<CompositionRefusal>() == std::mem::size_of::<usize>()` (`< 128` bytes) and `std::mem::size_of::<OrchestratorError>() == std::mem::size_of::<usize>()` (`< 128` bytes).
>
> ### 5. Reach Across All Consumers and Coupled Revision Set Determination
>
> | Consumer / Artifact | State | Impact of this Update |
> | --- | --- | --- |
> | `packages/plan-orchestrator/src/error` | **Built** | Amended by this planning update; revised via `revise` after documentation commit lands. |
> | `packages/plan-orchestrator/src/plan_intake` | **Built** | Cross-references `crate::error` and uses `ConfigurationRefusal`, `AdmittedDocumentByteLength`, `DocumentByteCeilingExceedance`, `StageId`, `SlotName`, `OrchestratorFamilyIdentifier`, `OrchestratorRecoveryAction`, `ConfigurationSectionKind`, `ValidatedIntakeConfigurationRefusalDetail`, `ValidatedIntakeConfigurationRefusalParams`, and `MAX_STAGE_ID_BYTE_LENGTH`. Uses zero `CompositionRefusal` or `OrchestratorError` items, and zero public APIs change. No code, builder, generator, or test edits required; receives routine post-commit cross-reference `validate` per `docs/agents/process/roles.md`. |
> | `packages/plan-orchestrator/fuzz/fuzz_targets/plan_intake.rs` | **Built** | Imports only `ConfigurationRefusal`, `OrchestratorFamilyIdentifier`, `OrchestratorRecoveryAction`, `StageIdConstructorParamsOverrides`, and `build_stage_id`. Zero edits required. |
> | `packages/plan-orchestrator/src/declaration_graph` | **Plan-only** (main checkout; unlanded `implement` run `41bf7a18` in `.agent/worktrees/wt-12`) | Cross-references `crate::error` and returns `Result<_, CompositionRefusal>` and `Result<_, ServiceDeclarationRefusal>`. Existing `mod.rs` spec requires zero edits; unblocked from `-D clippy::result-large-err` once `error` revision lands. |
> | `packages/plan-orchestrator/src/fold` | **Plan-only** (`mod.rs` documented) | Cross-references `crate::error` and returns `Result<FoldedPlan, CompositionRefusal>`. Existing `mod.rs` spec requires zero edits; unblocked from `-D clippy::result-large-err` once `error` revision lands. |
> | `packages/plan-orchestrator/src/saga_runner` | **Plan-only** (`mod.rs` declared/framed) | Cross-references `crate::error` and will return `Result<_, OrchestratorError>`. Existing `mod.rs` requires zero edits; proactively unblocked from `-D clippy::result-large-err`. |
> | `packages/plan-orchestrator/src/completer` | **Plan-only** (`mod.rs` declared/framed) | Cross-references `crate::error` and `crate::saga_runner`. Existing `mod.rs` requires zero edits; proactively unblocked from `-D clippy::result-large-err`. |
> | Other workspace packages (`Cargo.toml`) | **None depend on `plan-orchestrator`** | Zero other packages in the workspace list `plan-orchestrator` in `Cargo.toml`. Future composition roots (`apps/installer`, `apps/daemon`) are uncreated and require no planning-document edits. |
>
> - **Coupled revision set:** **No.** Only `packages/plan-orchestrator/src/error` is revised; no public type, constructor, accessor, trait, or builder signature changes, so no other built folder must be revised or committed together with it, and no `Coupled:` line is added.
