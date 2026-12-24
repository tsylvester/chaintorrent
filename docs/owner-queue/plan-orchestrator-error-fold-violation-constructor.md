# Proposed Correction: `plan-orchestrator-error-fold-violation-constructor`

- **Kind:** proposed correction
- **Source:** `correction` run on built folder `packages/plan-orchestrator/src/error` (from `generate` discovery report `b6260b64` on Story 1 `packages/plan-orchestrator/src/declaration_graph` in `.agent/worktrees/wt-12` at `58b34f67`, also blocking `packages/plan-orchestrator/src/fold`).
- **Blocks:**
  - `packages/plan-orchestrator/src/declaration_graph` (`generate` / `implement` / `node: plan-orchestrator/declaration_graph`)
  - `packages/plan-orchestrator/src/fold` (`generate` / `implement` / `node: plan-orchestrator/fold`)
- **Status:** `released`
- **Resolution:** approved and released by owner for immediate execution.

## Discovery Summary

Built `packages/plan-orchestrator/src/error` (`@v2` added `DocumentByteCeilingExceedance`, `AdmittedDocumentByteLength`, `ValidatedIntakeConfigurationRefusalDetail`, and infallible `ConfigurationRefusal::from_intake` for `plan-orchestrator/plan_intake`) currently exposes only:

- fallible `CompositionRefusal::try_from_fold_violation(params: FoldCompositionRefusalParams) -> CompositionRefusalReturn` (`Result<CompositionRefusal, ErrorPrimitiveValidationError>`), which rejects `FamilyAcceptance` without a source and empty or `> MAX_CYCLE_PATH_LENGTH` (`64`) cycle paths; and
- infallible `CompositionRefusal::from_family_acceptance(params: FamilyAcceptanceRefusalParams) -> CompositionRefusal` (exclusively for `FamilyAcceptance`).

Downstream folders returning `Result<_, CompositionRefusal>` directly — `plan-orchestrator/declaration_graph` (`DeclarationGraphCycle`, `MissingMemberDeclaration`) and `plan-orchestrator/fold` (all `11` non-`FamilyAcceptance` `CompositionRefusalDetail` variants) — cannot unwrap `try_from_fold_violation` because workspace lints deny `unwrap_used`, `expect_used`, `panic`, and `wildcard_enum_match_arm`, and `docs/agents/standards/code/errors-and-returns/surfaced-never-altered.md` forbids fabricating fallback errors or swallowing `ErrorPrimitiveValidationError`.

This proposal adds a strictly additive `@v3` amendment to `packages/plan-orchestrator/src/error` (mirroring the `@v2` `ConfigurationRefusal::from_intake` pattern) plus the accompanying `telemetry-capture` test-support import alignment in `docs/planning/dependency-map/workflows-and-composition.md`.

## Proposed Planning Update

### 1. Planning Documents (`docs/planning`) and Research Files (`docs/research`)
- `docs/planning/dependency-map/workflows-and-composition.md` (accompanying `telemetry-capture` test-support update if `declaration_graph` and/or `fold` assert `tracing` spans/events via `telemetry_capture::capture`; `packages/plan-orchestrator/Cargo.toml` already declares `telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }` under `[dev-dependencies]`):
  - Under `### Import: telemetry-capture`, update `Consumed by (dev-dependencies / test-support only):` from `plan-orchestrator/{plan_intake,saga_runner,completer}` to `plan-orchestrator/{plan_intake,declaration_graph,fold,saga_runner,completer}` (or `{plan_intake,declaration_graph,saga_runner,completer}` if only `declaration_graph` is instrumented).
  - Under `## Components`, append `, and [telemetry-capture](#import-telemetry-capture) (test-support)` to the `Depends on` column of `plan-orchestrator/declaration_graph` (and `plan-orchestrator/fold` if instrumented), matching the existing `plan-orchestrator/plan_intake`, `plan-orchestrator/saga_runner`, and `plan-orchestrator/completer` rows.
  - Note: because `docs/planning/dependency-map/workflows-and-composition.md` is a chain document, applying this edit in the build view also records a stale-chain-document item in `docs/owner-queue/` for `orchestrate-planning` reconciliation (no other `docs/planning` document requires edits; `plan-orchestrator/error`'s source-unit row remains unchanged).
- `docs/research`: No changes required.

### 2. Package Build Manifests and Package Roots
- No `Cargo.toml` dependency additions and no `src/lib.rs` package-root declaration changes are required in `packages/plan-orchestrator`.
  - `std::collections::BTreeSet`, `MAX_CYCLE_PATH_LENGTH` (`64`), `OrchestratorFamilyIdentifier`, `StageId`, `SlotName`, `SingleUseFormDescriptor`, `SecretFormDescriptor`, `StageFinalityMode`, `MissingCompensableHandlerKind`, and `ErrorPrimitiveValidationError::{EmptyCyclePath, CyclePathExceedsMaximum}` are already available.
  - `telemetry-capture` (`features = ["test-support"]`) is already declared in `packages/plan-orchestrator/Cargo.toml` `[dev-dependencies]`.

### 3. Coupled Revision Set
- **No — not a coupled revision set.** Only `packages/plan-orchestrator/src/error` is a built folder requiring amendment (`packages/plan-orchestrator/src/{plan_intake,declaration_graph,fold,saga_runner,completer}` are all plan-only at `58b34f67`), and the `@v3` amendment is strictly additive: `CompositionRefusal::try_from_fold_violation`, `FoldCompositionRefusalParams`, `CompositionRefusalDetail`, `CompositionRefusal::from_family_acceptance`, `FamilyAcceptanceRefusalParams`, and all `@v2` APIs remain unchanged.
  - No `Coupled:` line is added to `packages/plan-orchestrator/src/error/mod.rs`.

### 4. Built Folder Update: `packages/plan-orchestrator/src/error` (`packages/plan-orchestrator/src/error/mod.rs`)

#### 4.1 Cross-References and `Requirements:` Tags
- **Cross-references:** Unchanged (`` [`boundary_wrappers::idempotency_primitives`] ``, `` [`boundary_wrappers::secret_wrapper`] ``, `` [`boundary_wrappers::single_use_wrapper`] ``).
- **`Coupled:` line:** None.
- **`Requirements:` tags:**
  - `IC-05@v2` → `IC-05@v3`
  - `SI-10` → `SI-10@v2`
  - `XA-04@v2` (unchanged)

#### 4.2 Module-Documentation Architectural Surface Additions
Add the following strictly additive types, constructors, conversions, and `test-support` builders (re-exported from `packages/plan-orchestrator/src/error/mod.rs`, defined in `interface_refusals.rs`, implemented in `refusals.rs`, and built in `mock.rs`; all production types omit `Default` and use checked/saturating arithmetic with zero `unwrap`/`expect`/`panic!`):

1. **Validated bounded family cycle path `BoundedFamilyCyclePath`** (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, private `nodes: Vec<OrchestratorFamilyIdentifier>` maintaining `1..=MAX_CYCLE_PATH_LENGTH` (`64`)):
   - `BoundedFamilyCyclePathParams { pub nodes: Vec<OrchestratorFamilyIdentifier> }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`).
   - `BoundedFamilyCyclePathReturn = Result<BoundedFamilyCyclePath, ErrorPrimitiveValidationError>`.
   - `SimpleFamilyCycleParams { pub closing_family: OrchestratorFamilyIdentifier, pub intermediate_families: Vec<OrchestratorFamilyIdentifier> }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`).
   - `pub fn BoundedFamilyCyclePath::try_new(params: BoundedFamilyCyclePathParams) -> BoundedFamilyCyclePathReturn`: rejects empty `nodes` with `ErrorPrimitiveValidationError::EmptyCyclePath`, rejects `nodes.len() > MAX_CYCLE_PATH_LENGTH` with `ErrorPrimitiveValidationError::CyclePathExceedsMaximum { actual_length, max_length }`, and admits `1..=MAX_CYCLE_PATH_LENGTH` as `Ok(BoundedFamilyCyclePath)`.
   - `#[must_use] pub fn BoundedFamilyCyclePath::from_simple_cycle(params: SimpleFamilyCycleParams) -> BoundedFamilyCyclePath`: total infallible constructor building `[closing_family, <unique intermediate_families distinct from closing_family in first-seen traversal order>, closing_family]` via a `BTreeSet<OrchestratorFamilyIdentifier>` seeded with `closing_family`. Over the closed `46`-variant `OrchestratorFamilyIdentifier` set, at most `45` unique intermediates exist, mathematically guaranteeing `2..=47 <= MAX_CYCLE_PATH_LENGTH` (`64`) with zero runtime failure paths.
   - `#[must_use] pub fn as_slice(&self) -> &[OrchestratorFamilyIdentifier]` and `#[must_use] pub fn into_vec(self) -> Vec<OrchestratorFamilyIdentifier>`.

2. **Validated bounded stage cycle path `BoundedStageCyclePath`** (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, private `nodes: Vec<StageId>` maintaining `1..=MAX_CYCLE_PATH_LENGTH` (`64`)):
   - `BoundedStageCyclePathParams { pub nodes: Vec<StageId> }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`).
   - `BoundedStageCyclePathReturn = Result<BoundedStageCyclePath, ErrorPrimitiveValidationError>`.
   - `BoundedStageCyclePrefixParams { pub closing_stage: StageId, pub intermediate_stages: Vec<StageId> }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`).
   - `pub fn BoundedStageCyclePath::try_new(params: BoundedStageCyclePathParams) -> BoundedStageCyclePathReturn`: rejects empty `nodes` with `ErrorPrimitiveValidationError::EmptyCyclePath`, rejects `nodes.len() > MAX_CYCLE_PATH_LENGTH` with `ErrorPrimitiveValidationError::CyclePathExceedsMaximum { actual_length, max_length }`, and admits `1..=MAX_CYCLE_PATH_LENGTH` as `Ok(BoundedStageCyclePath)`.
   - `#[must_use] pub fn BoundedStageCyclePath::from_cycle_prefix(params: BoundedStageCyclePrefixParams) -> BoundedStageCyclePath`: total infallible constructor retaining `closing_stage`, up to `MAX_CYCLE_PATH_LENGTH.saturating_sub(2)` (`62`) unique `intermediate_stages` distinct from `closing_stage` in first-seen traversal order (deduplicated via `BTreeSet<StageId>` seeded with `closing_stage`), and closing `closing_stage`, mathematically guaranteeing `2..=64 <= MAX_CYCLE_PATH_LENGTH` (`64`) even for plan DAGs carrying up to `MAX_PLAN_STAGES` (`128`) stages.
   - `#[must_use] pub fn as_slice(&self) -> &[StageId]` and `#[must_use] pub fn into_vec(self) -> Vec<StageId>`.

3. **Narrowed closed 11-variant `ValidatedFoldCompositionRefusalDetail`, `ValidatedFoldCompositionRefusalParams`, and infallible `CompositionRefusal::from_fold_violation`**:
   - `ValidatedFoldCompositionRefusalDetail` (`Clone`, `Debug`, `PartialEq`, `Eq`, omitting `Default`): closed `11`-variant enum structurally excluding `FamilyAcceptance`:
     - `DeclarationGraphCycle { family_cycle: BoundedFamilyCyclePath }`,
     - `PlanDagCycle { stage_cycle: BoundedStageCyclePath }`,
     - `MissingStageDependency { stage_id: StageId, missing_upstream_stage: StageId }`,
     - `MissingMemberDeclaration { stage_id: StageId, family: OrchestratorFamilyIdentifier }`,
     - `InnerServiceExpectationMismatch { stage_id: StageId, family: OrchestratorFamilyIdentifier, inner_family: OrchestratorFamilyIdentifier }`,
     - `CompatibilitySuiteMismatch { stage_id: StageId, family: OrchestratorFamilyIdentifier }`,
     - `SingleUseMultipleConsumers { producer_stage: StageId, output_slot: SlotName, existing_consumer_stage: StageId, conflicting_consumer_stage: StageId, form_descriptor: SingleUseFormDescriptor }`,
     - `SecretFormMismatch { stage_id: StageId, family: OrchestratorFamilyIdentifier, expected_form: SecretFormDescriptor, actual_form: SecretFormDescriptor }`,
     - `UnadmittedCrashRepetition { stage_id: StageId, family: OrchestratorFamilyIdentifier }`,
     - `FinalityOrderingViolation { refusal_stage: StageId, conflicting_stage: StageId, conflicting_family: OrchestratorFamilyIdentifier, conflicting_finality: StageFinalityMode }`,
     - `UnwiredCompensableHandler { stage_id: StageId, family: OrchestratorFamilyIdentifier, missing_handler: MissingCompensableHandlerKind }`.
   - Total widening method `#[must_use] pub fn ValidatedFoldCompositionRefusalDetail::into_detail(self) -> CompositionRefusalDetail` (exhaustive `11`-arm `match` converting `family_cycle.into_vec()` and `stage_cycle.into_vec()` losslessly with zero runtime checks).
   - `ValidatedFoldCompositionRefusalParams { pub detail: ValidatedFoldCompositionRefusalDetail }` (`Clone`, `Debug`, `PartialEq`, `Eq`, omitting `Default`).
   - Infallible constructor `#[must_use] pub fn CompositionRefusal::from_fold_violation(params: ValidatedFoldCompositionRefusalParams) -> CompositionRefusal` mapping `params.detail.into_detail()` with `acceptance_source: None` and zero runtime checks, `unwrap`, `expect`, or `panic!`.

4. **`#[cfg(any(test, feature = "test-support"))]` builders (in `mock.rs`, re-exported from `mod.rs`)**:
   - Struct and parameter builders (zero enum builder on `ValidatedFoldCompositionRefusalDetail`, matching `ConfigurationRefusalDetail`, `ValidatedIntakeConfigurationRefusalDetail`, and `CompositionRefusalDetail`):
     - `BoundedFamilyCyclePathParamsOverrides`, `build_bounded_family_cycle_path_params`, `build_bounded_family_cycle_path`;
     - `SimpleFamilyCycleParamsOverrides`, `build_simple_family_cycle_params`;
     - `BoundedStageCyclePathParamsOverrides`, `build_bounded_stage_cycle_path_params`, `build_bounded_stage_cycle_path`;
     - `BoundedStageCyclePrefixParamsOverrides`, `build_bounded_stage_cycle_prefix_params`;
     - `ValidatedFoldCompositionRefusalParamsOverrides`, `build_validated_fold_composition_refusal_params`.

#### 4.3 Added Branch Contract Tags (`packages/plan-orchestrator/src/error/mod.rs`)
All existing branch tags in `packages/plan-orchestrator/src/error/mod.rs` remain unchanged. Add the following branch contract blocks:

- **Branches (`BoundedFamilyCyclePath::try_new`, `from_simple_cycle`, `as_slice`, and `into_vec`):**
  - `BRANCH-BOUNDED-FAMILY-CYCLE-EMPTY`: Condition: `params.nodes.is_empty()`. Decision: rejects empty family cycle path before admission. Dependency: none. Outcome: returns `Err(ErrorPrimitiveValidationError::EmptyCyclePath)`.
  - `BRANCH-BOUNDED-FAMILY-CYCLE-EXCEEDS-MAX`: Condition: `params.nodes.len() > MAX_CYCLE_PATH_LENGTH` (`64`). Decision: rejects oversized family cycle path exceeding `MAX_CYCLE_PATH_LENGTH`. Dependency: none. Outcome: returns `Err(ErrorPrimitiveValidationError::CyclePathExceedsMaximum { actual_length: params.nodes.len(), max_length: MAX_CYCLE_PATH_LENGTH })`.
  - `BRANCH-BOUNDED-FAMILY-CYCLE-VALID`: Condition: `params.nodes.len()` lies in `1..=MAX_CYCLE_PATH_LENGTH` (`64`). Decision: admits bounded non-empty family cycle path into private ownership. Dependency: none. Outcome: returns `Ok(BoundedFamilyCyclePath)`.
  - `BRANCH-BOUNDED-FAMILY-CYCLE-FROM-SIMPLE-AND-ACCESSORS`: Condition: `BoundedFamilyCyclePath::from_simple_cycle(params)` is called with `closing_family` and `intermediate_families` (including empty, unique, duplicate, or `closing_family`-repeating lists), or an instance is read via `as_slice` or consumed via `into_vec`. Decision: constructs `[closing_family, <unique intermediates != closing_family in traversal order>, closing_family]` via `BTreeSet<OrchestratorFamilyIdentifier>` seeded with `closing_family` (guaranteed `2..=47 <= MAX_CYCLE_PATH_LENGTH` `64` over the closed `46`-variant set) and exposes borrowed `&[OrchestratorFamilyIdentifier]` or owned `Vec<OrchestratorFamilyIdentifier>`. Dependency: `std::collections::BTreeSet::insert`. Outcome: returns `BoundedFamilyCyclePath`, `&[OrchestratorFamilyIdentifier]`, or `Vec<OrchestratorFamilyIdentifier>`.
- **Branches (`BoundedStageCyclePath::try_new`, `from_cycle_prefix`, `as_slice`, and `into_vec`):**
  - `BRANCH-BOUNDED-STAGE-CYCLE-EMPTY`: Condition: `params.nodes.is_empty()`. Decision: rejects empty stage cycle path before admission. Dependency: none. Outcome: returns `Err(ErrorPrimitiveValidationError::EmptyCyclePath)`.
  - `BRANCH-BOUNDED-STAGE-CYCLE-EXCEEDS-MAX`: Condition: `params.nodes.len() > MAX_CYCLE_PATH_LENGTH` (`64`). Decision: rejects oversized stage cycle path exceeding `MAX_CYCLE_PATH_LENGTH`. Dependency: none. Outcome: returns `Err(ErrorPrimitiveValidationError::CyclePathExceedsMaximum { actual_length: params.nodes.len(), max_length: MAX_CYCLE_PATH_LENGTH })`.
  - `BRANCH-BOUNDED-STAGE-CYCLE-VALID`: Condition: `params.nodes.len()` lies in `1..=MAX_CYCLE_PATH_LENGTH` (`64`). Decision: admits bounded non-empty stage cycle path into private ownership. Dependency: none. Outcome: returns `Ok(BoundedStageCyclePath)`.
  - `BRANCH-BOUNDED-STAGE-CYCLE-FROM-PREFIX-AND-ACCESSORS`: Condition: `BoundedStageCyclePath::from_cycle_prefix(params)` is called with `closing_stage` and `intermediate_stages` (including empty, unique, duplicate, `closing_stage`-repeating, or `> MAX_CYCLE_PATH_LENGTH - 2` lists), or an instance is read via `as_slice` or consumed via `into_vec`. Decision: retains `closing_stage`, at most `MAX_CYCLE_PATH_LENGTH.saturating_sub(2)` (`62`) unique intermediates distinct from `closing_stage` in traversal order via `BTreeSet<StageId>`, and closing `closing_stage` (guaranteed `2..=64 <= MAX_CYCLE_PATH_LENGTH`), exposing borrowed `&[StageId]` or owned `Vec<StageId>`. Dependency: `std::collections::BTreeSet::insert`. Outcome: returns `BoundedStageCyclePath`, `&[StageId]`, or `Vec<StageId>`.
- **Branches (`ValidatedFoldCompositionRefusalDetail::into_detail`):**
  - `BRANCH-VALIDATED-FOLD-DETAIL-WIDEN`: Condition: `self` is any of the `11` closed `ValidatedFoldCompositionRefusalDetail` variants (`DeclarationGraphCycle`, `PlanDagCycle`, `MissingStageDependency`, `MissingMemberDeclaration`, `InnerServiceExpectationMismatch`, `CompatibilitySuiteMismatch`, `SingleUseMultipleConsumers`, `SecretFormMismatch`, `UnadmittedCrashRepetition`, `FinalityOrderingViolation`, or `UnwiredCompensableHandler`). Decision: exhaustive `11`-arm `match` widens each variant losslessly into its corresponding non-`FamilyAcceptance` `CompositionRefusalDetail` variant (calling `BoundedFamilyCyclePath::into_vec` and `BoundedStageCyclePath::into_vec`) with zero runtime checks. Dependency: `BoundedFamilyCyclePath::into_vec` and `BoundedStageCyclePath::into_vec`. Outcome: returns the matching non-`FamilyAcceptance` `CompositionRefusalDetail` value.
- **Branches (`CompositionRefusal::from_fold_violation`):**
  - `BRANCH-COMP-FOLD-FROM-VALIDATED`: Condition: `params` carries `detail: ValidatedFoldCompositionRefusalDetail`. Decision: maps `params.detail` infallibly via `ValidatedFoldCompositionRefusalDetail::into_detail` and stores `acceptance_source: None` with zero runtime checks, `unwrap`, `expect`, or `panic!`. Dependency: `ValidatedFoldCompositionRefusalDetail::into_detail`. Outcome: returns `CompositionRefusal` carrying the widened fold `CompositionRefusalDetail` and `acceptance_source: None`.

### 5. Unaffected Folders Verified
- `packages/plan-orchestrator/src/plan_intake` (plan-only at `58b34f67`): uses `ConfigurationRefusal::from_intake` and `ValidatedIntakeConfigurationRefusalDetail`; unaffected by this additive `@v3` change.
- `packages/plan-orchestrator/src/declaration_graph` and `packages/plan-orchestrator/src/fold` (plan-only at `58b34f67`): unblocked to adopt `BoundedFamilyCyclePath::from_simple_cycle`, `BoundedStageCyclePath::from_cycle_prefix`, `ValidatedFoldCompositionRefusalDetail`, and infallible `CompositionRefusal::from_fold_violation` once `@v3` lands, plus `telemetry_capture::capture` in `#[cfg(test)]` once `docs/planning/dependency-map/workflows-and-composition.md` is updated.
- `packages/plan-orchestrator/src/saga_runner` and `packages/plan-orchestrator/src/completer` (plan-only at `58b34f67`): unaffected.

### 6. Routing
- Route this proposed planning update to the owner queue (`Status: proposed`) for owner review and release (`Status: released`).
- Upon release, dispatch `correction` to apply the `@v3` module-documentation update in `packages/plan-orchestrator/src/error/mod.rs` and the `telemetry-capture` dependency-map edit in `docs/planning/dependency-map/workflows-and-composition.md` (recording the accompanying stale-chain-document item for `orchestrate-planning`), followed by `validate` and `revise` on `packages/plan-orchestrator/src/error`.
