//! Plaintext CAS commitment-scheme, quota, zero-symlink, and `compensable` and `resumable` finality acceptance function over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], and [`protocol_products::merkle_commitment`].
//!
//! This pure family-acceptance folder sits directly above [`crate::declaration`] with zero process-boundary dependencies and owns the single deterministic pre-run DAG-fold and pre-decode receipt form-acceptance function (`accept_cas_forms`) plus the distinct pre-run composition refusal error (`CasCompositionRefusal`) for `cas-port`.
//! Both the pre-run orchestrator DAG fold and runtime CAS entrypoints (`call`, `reconcile`, `port_substitute`, and `adapter-cas-filesystem`) evaluate the same acceptance function ahead of construction, effect execution, or boundary product decoding (`IC-05`), enforcing universal Option C1 unkeyed `64`-byte `CT-MERKLE-512-4K-V1` `PlaintextPublic` commitment alignment across root, outboard, and verified-slice slots alongside zero-symlink and zero-secret rules (`PR-04`), independent plaintext quota, eviction-warning exposure, and live-project pin/unpin form admission (`PR-05`), zero-remote and zero-authorization local CAS hit serving (`PR-06`), and `compensable` / `resumable` finality, saga handler wiring, crash-repetition, and execution-scope admission (`IC-05`).
//!
//! Requirements:
//! - `IC-05`
//! - `PR-04`
//! - `PR-05`
//! - `PR-06`
//!
//! Architectural surface and owned types:
//! - Standalone four-slot family acceptance signature returning computed output forms or composition refusal directly with zero per-function return wrapper:
//!   - `CasAcceptanceDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; empty struct `CasAcceptanceDeps {}` supplying the mandatory `deps` slot with zero unused collaborator handles because acceptance is pure and synchronous, omitting production `Default` so defaults exist exclusively in test-support builders).
//!   - `CasAcceptanceParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, omitting `Copy` alone for `CasMemberDeclaration`'s ordered sets and operation map; `pub declaration: CasMemberDeclaration` and `pub plan_params: CasStagePlanParams` from [`crate::declaration`]).
//!   - `CasAcceptancePayload` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `pub input_forms: CasInputSlotForms` from [`crate::declaration`] and `pub requested_execution_scope: Option<IdempotencyScopeKind>` from [`boundary_wrappers::idempotency_primitives`], allowing descriptor-only fold checks to pass `None` while stage-fold and runtime receipt checks validate the caller's `StageIdempotencyKey` scope against the operation's admitted execution scopes).
//!   - `CasAcceptanceReturn` (`Result<CasOutputSlotForms, CasCompositionRefusal>`), `CasAcceptanceFn` (`fn(&CasAcceptanceDeps, CasAcceptanceParams, CasAcceptancePayload) -> CasAcceptanceReturn`), and `pub fn accept_cas_forms(deps: &CasAcceptanceDeps, params: CasAcceptanceParams, payload: CasAcceptancePayload) -> CasAcceptanceReturn`.
//!   - Deterministic check ordering rationale: `accept_cas_forms` evaluates stage policy, quota, eviction, and tarball-ceiling invariants ahead of finality, saga-wiring, crash-repetition, and execution-scope rules, then validates `input_forms.single_use_ticket_form` ahead of per-operation slot-presence checks (so a secret-bearing `SingleUseFormDescriptor` from [`boundary_wrappers::single_use_wrapper`] is always refused as `SecretSingleUseTicketForbidden` rather than masked behind an unexpected-slot error on read-only or saga-completion operations), and finally dispatches exhaustively over all eight `CasOperationKind` variants to check per-operation slot presence and absence, Option C1 `PlaintextPublic` `CT-MERKLE-512-4K-V1` commitment alignment, provenance and `DeploymentIdFormDescriptor` membership, pin-form alignment, and `CasOutputSlotForms::from_admitted` construction.
//!   - Eviction-warning exposure rationale: `CommitArtifact` computes `exposes_eviction_warnings` on its emitted `CasCachePolicyReportFormDescriptor` as `provenance_form.requires_non_reauthorizable_eviction_warning() || matches!(plan_params.eviction_form, CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning)` so the output report reflects both non-re-authorizable commit provenance inherited from `CommitProvenance` and active LRU warning-capable eviction (`PR-05`), whereas `EnforceQuotaEviction` and `InspectCachePolicy` carry no `CommitProvenance` input slot and compute `exposes_eviction_warnings` as `matches!(plan_params.eviction_form, CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning)`.
//! - Distinct pre-run and receipt composition refusal error `CasCompositionRefusal` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles, zero `String` or text closed-set names, zero opaque member sources, and zero raw secret bytes, separate from runtime `CasError` and configuration or service-declaration refusals):
//!   - Policy, quota, eviction, and tarball-ceiling variants: `SymlinkPolicyViolation { requested_policy: CasSymlinkPolicyForm }`, `CiphertextStoreCoupling { requested_isolation: CasCiphertextIsolationForm }`, `HitRequiresRemoteOrAuthorization { requested_boundary: CasHitAccessBoundaryForm }`, `UnacceptedQuotaMode { requested_mode: CasQuotaMode }`, `UnacceptedEvictionForm { requested_form: CasEvictionFormDescriptor }`, `ZeroDeclaredTarballByteCeiling`, `DeclaredTarballCeilingExceedsProtocolMaximum { declared_bytes: u64, protocol_max_bytes: u64 }`, `DeclaredTarballCeilingExceedsMemberLimit { declared_limit: CasTarballByteLimit, member_limit: CasTarballByteLimit }`, and `BoundedQuotaBelowTarballCeiling { quota_bytes: CasQuotaBytes, tarball_ceiling: CasTarballByteLimit }`.
//!   - Read-only and irreversible finality variants: `ReadOnlyOperationRequestsFinality { operation: CasOperationKind, requested_finality: CasFinalityMode }`, `ReadOnlyOperationWiresSagaHandlers { operation: CasOperationKind, finalizer_wired: bool, compensation_wired: bool }`, `MissingIrreversibleFinalityMode { operation: CasOperationKind }`, `TerminalFinalityForbidden { operation: CasOperationKind, requested_finality: CasFinalityMode }`, and `UnacceptedOperationFinalityMode { operation: CasOperationKind, requested_finality: CasAdmittedFinalityMode }`.
//!   - Saga-wiring, crash-repetition, and execution-scope variants: `PostEffectRefusalRequiresCompensableStage { operation: CasOperationKind }`, `CompensableStageMissingSagaWiring { operation: CasOperationKind, finalizer_wired: bool, compensation_wired: bool }`, `ResumableStageWiresCompensableHandlers { operation: CasOperationKind, finalizer_wired: bool, compensation_wired: bool }`, `UnadmittedCrashRepetition { operation: CasOperationKind }`, and `UnacceptedExecutionScope { operation: CasOperationKind, requested_scope: IdempotencyScopeKind }`.
//!   - Single-use ticket and slot-layout variants: `SecretSingleUseTicketForbidden { single_use_form: SingleUseFormDescriptor, secret_form: SecretFormDescriptor }` (carrying `SecretFormDescriptor` from [`boundary_wrappers::secret_wrapper`]), `SingleUseTicketByteLengthOutOfBounds { declared_byte_length: usize, min_byte_length: usize, max_byte_length: usize }`, `UnexpectedInputSlot { operation: CasOperationKind, slot: CasInputSlotName }`, `PublicSingleUseTicketNotAdmittedByMember { single_use_form: SingleUseFormDescriptor }`, and `MissingRequiredInputSlot { operation: CasOperationKind, slot: CasInputSlotName }`.
//!   - Commitment-scheme, provenance, and pin-form variants: `NonPlaintextPublicCtMerkle512RootForm { operation: CasOperationKind, actual_form: MerkleRootForm }` (carrying `MerkleRootForm` from [`protocol_products::merkle_commitment`]), `UnacceptedRootForm { operation: CasOperationKind, root_form: CasRootFormDescriptor }`, `CommitArtifactSlotCodecOrRoleMismatch { root_form: CasRootFormDescriptor, outboard_form: MerkleOutboardForm, verified_slice_form: MerkleVerifiedSliceForm }`, `UnacceptedCommitProvenanceKind { provenance_kind: CasCommitProvenanceKind }`, `UnacceptedAuthorizedDeploymentIdForm { deployment_id_form: DeploymentIdFormDescriptor }` (carrying `DeploymentIdFormDescriptor` from [`protocol_products::deployment_identity`]), `InvalidOperationPinForm { operation: CasOperationKind, pin_form: CasPinFormDescriptor }`, and `UnacceptedPinForm { operation: CasOperationKind, pin_form: CasPinFormDescriptor }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `Overrides` (`#[derive(Default)]`) and `build_*` builders (`CasAcceptanceDepsOverrides`, `build_cas_acceptance_deps`, `CasAcceptanceParamsOverrides`, `build_cas_acceptance_params`, `CasAcceptancePayloadOverrides`, `build_cas_acceptance_payload`) producing a mutually consistent valid `CommitArtifact` acceptance request out of the box, with zero builder on the `CasCompositionRefusal` error enum.
//!   - Standalone function mock `mock_accept_cas_forms` implementing `CasAcceptanceFn` with identical signature and zero extra parameters, returning `Ok(build_cas_output_slot_forms(Default::default()))` from [`crate::declaration`].
//!
//! Branches (`accept_cas_forms`):
//! - `BRANCH-ACCEPT-REFUSE-SYMLINK-POLICY`: Condition: `params.plan_params.symlink_policy != params.declaration.accepted_symlink_policy()` (`CasSymlinkPolicyForm::SymlinksPermitted`).
//!   Decision: refuses stage plan parameters permitting symlinks inside the plaintext CAS (`PR-04`).
//!   Dependency: `CasMemberDeclaration::accepted_symlink_policy` from [`crate::declaration`].
//!   Outcome: returns `Err(CasCompositionRefusal::SymlinkPolicyViolation { requested_policy: params.plan_params.symlink_policy })`.
//! - `BRANCH-ACCEPT-REFUSE-CIPHERTEXT-COUPLING`: Condition: `params.plan_params.symlink_policy == params.declaration.accepted_symlink_policy()` and `params.plan_params.ciphertext_isolation != params.declaration.ciphertext_isolation()` (`CasCiphertextIsolationForm::SharedWithCiphertextStore`).
//!   Decision: refuses coupling plaintext CAS retention or eviction to `seed-host-port` ciphertext obligations (`PR-05`).
//!   Dependency: `CasMemberDeclaration::ciphertext_isolation` from [`crate::declaration`].
//!   Outcome: returns `Err(CasCompositionRefusal::CiphertextStoreCoupling { requested_isolation: params.plan_params.ciphertext_isolation })`.
//! - `BRANCH-ACCEPT-REFUSE-HIT-REQUIRES-REMOTE-OR-AUTH`: Condition: symlink and ciphertext-isolation policies match `params.declaration` and `params.plan_params.hit_access_boundary != params.declaration.hit_access_boundary()` (`CasHitAccessBoundaryForm::RequiresRemoteOrAuthorization`).
//!   Decision: refuses stage plan parameters requiring swarm access, chain access, entitlement acquisition, or decryption authorization to serve a local plaintext CAS hit (`PR-06`).
//!   Dependency: `CasMemberDeclaration::hit_access_boundary` from [`crate::declaration`].
//!   Outcome: returns `Err(CasCompositionRefusal::HitRequiresRemoteOrAuthorization { requested_boundary: params.plan_params.hit_access_boundary })`.
//! - `BRANCH-ACCEPT-REFUSE-UNACCEPTED-QUOTA-MODE`: Condition: symlink, ciphertext-isolation, and hit-access-boundary policies match `params.declaration` and `!params.declaration.accepted_quota_modes().contains(&params.plan_params.quota_form.mode())`.
//!   Decision: refuses a `CasQuotaMode` not admitted by `params.declaration` (`IC-05`, `PR-05`).
//!   Dependency: `CasQuotaFormDescriptor::mode` and `CasMemberDeclaration::accepted_quota_modes` from [`crate::declaration`].
//!   Outcome: returns `Err(CasCompositionRefusal::UnacceptedQuotaMode { requested_mode: params.plan_params.quota_form.mode() })`.
//! - `BRANCH-ACCEPT-REFUSE-UNACCEPTED-EVICTION-FORM`: Condition: policies and quota mode pass and `!params.declaration.accepted_eviction_forms().contains(&params.plan_params.eviction_form)`.
//!   Decision: refuses a `CasEvictionFormDescriptor` not admitted by `params.declaration` (`IC-05`, `PR-05`).
//!   Dependency: `CasMemberDeclaration::accepted_eviction_forms` from [`crate::declaration`].
//!   Outcome: returns `Err(CasCompositionRefusal::UnacceptedEvictionForm { requested_form: params.plan_params.eviction_form })`.
//! - `BRANCH-ACCEPT-REFUSE-ZERO-TARBALL-CEILING`: Condition: policies, quota mode, and eviction form pass and `params.plan_params.declared_tarball_byte_ceiling` is `Some(declared_bytes)` with `declared_bytes < MIN_CAS_TARBALL_BYTE_LENGTH` (`0_u64`).
//!   Decision: refuses a zero-byte stage tarball ceiling below `MIN_CAS_TARBALL_BYTE_LENGTH` (`PR-04`).
//!   Dependency: none.
//!   Outcome: returns `Err(CasCompositionRefusal::ZeroDeclaredTarballByteCeiling)`.
//! - `BRANCH-ACCEPT-REFUSE-TARBALL-CEILING-ABOVE-PROTOCOL-MAX`: Condition: policies, quota mode, and eviction form pass and `params.plan_params.declared_tarball_byte_ceiling` is `Some(declared_bytes)` with `declared_bytes >= MIN_CAS_TARBALL_BYTE_LENGTH` where `CasTarballByteLimit::try_new` rejects `declared_bytes > MAX_CAS_TARBALL_BYTE_LENGTH` (`1_073_741_824_u64`).
//!   Decision: refuses a stage tarball byte ceiling exceeding `MAX_CAS_TARBALL_BYTE_LENGTH` (`PR-04`).
//!   Dependency: `CasTarballByteLimit::try_new` from [`crate::declaration`].
//!   Outcome: returns `Err(CasCompositionRefusal::DeclaredTarballCeilingExceedsProtocolMaximum { declared_bytes, protocol_max_bytes: MAX_CAS_TARBALL_BYTE_LENGTH })`.
//! - `BRANCH-ACCEPT-REFUSE-TARBALL-CEILING-ABOVE-MEMBER-LIMIT`: Condition: policies, quota mode, and eviction form pass and `params.plan_params.declared_tarball_byte_ceiling` validates to `declared_limit: CasTarballByteLimit` with `declared_limit.get() > params.declaration.max_tarball_byte_length().get()`.
//!   Decision: refuses a stage tarball byte ceiling exceeding `params.declaration.max_tarball_byte_length()` (`IC-05`, `PR-04`).
//!   Dependency: `CasTarballByteLimit::try_new`, `CasTarballByteLimit::get`, and `CasMemberDeclaration::max_tarball_byte_length` from [`crate::declaration`].
//!   Outcome: returns `Err(CasCompositionRefusal::DeclaredTarballCeilingExceedsMemberLimit { declared_limit, member_limit: params.declaration.max_tarball_byte_length() })`.
//! - `BRANCH-ACCEPT-REFUSE-BOUNDED-QUOTA-BELOW-TARBALL-CEILING`: Condition: policies, quota mode, eviction form, and tarball ceiling (`effective_tarball_limit`, equal to `declared_limit` when `declared_tarball_byte_ceiling` is `Some` or `params.declaration.max_tarball_byte_length()` when `None`) pass, `params.plan_params.quota_form` is `CasQuotaFormDescriptor::BoundedBytes { max_retained_bytes }`, `(params.plan_params.declared_tarball_byte_ceiling.is_some() || params.declaration.required_slot_relations().contains(&CasCrossSlotRelation::BoundedQuotaAdmitsDeclaredTarballCeiling))` holds, and `effective_tarball_limit.get() > max_retained_bytes.get()`.
//!   Decision: enforces `CasCrossSlotRelation::BoundedQuotaAdmitsDeclaredTarballCeiling` so a bounded byte quota can retain at least one artifact at the stage's effective tarball byte ceiling (`IC-05`, `PR-05`).
//!   Dependency: `CasMemberDeclaration::required_slot_relations`, `CasQuotaBytes::get`, and `CasTarballByteLimit::get` from [`crate::declaration`].
//!   Outcome: returns `Err(CasCompositionRefusal::BoundedQuotaBelowTarballCeiling { quota_bytes: max_retained_bytes, tarball_ceiling: effective_tarball_limit })`.
//! - `BRANCH-ACCEPT-REFUSE-READ-ONLY-FINALITY`: Condition: stage policy, quota, eviction, and tarball-ceiling checks pass, `!operation_decl.performs_irreversible_effect()` (`ServeHit` or `InspectCachePolicy`), and `params.plan_params.requested_finality` is `Some(requested_finality)`.
//!   Decision: refuses irreversible finality metadata on a side-effect-free read-only CAS operation (`IC-05`, `PR-05`, `PR-06`).
//!   Dependency: `CasMemberDeclaration::operation_declaration` and `CasOperationDeclaration::performs_irreversible_effect` from [`crate::declaration`].
//!   Outcome: returns `Err(CasCompositionRefusal::ReadOnlyOperationRequestsFinality { operation: params.plan_params.operation, requested_finality })`.
//! - `BRANCH-ACCEPT-REFUSE-READ-ONLY-SAGA-WIRING`: Condition: stage policy, quota, eviction, and tarball-ceiling checks pass, `!operation_decl.performs_irreversible_effect()`, `params.plan_params.requested_finality` is `None`, and `params.plan_params.finalizer_wired || params.plan_params.compensation_wired`.
//!   Decision: refuses saga finalizer or compensation handler wiring on a read-only CAS operation (`IC-05`, `PR-05`, `PR-06`).
//!   Dependency: `CasMemberDeclaration::operation_declaration` and `CasOperationDeclaration::performs_irreversible_effect` from [`crate::declaration`].
//!   Outcome: returns `Err(CasCompositionRefusal::ReadOnlyOperationWiresSagaHandlers { operation: params.plan_params.operation, finalizer_wired: params.plan_params.finalizer_wired, compensation_wired: params.plan_params.compensation_wired })`.
//! - `BRANCH-ACCEPT-REFUSE-MISSING-IRREVERSIBLE-FINALITY`: Condition: stage policy, quota, eviction, and tarball-ceiling checks pass, `operation_decl.performs_irreversible_effect()` is `true`, and `params.plan_params.requested_finality` is `None`.
//!   Decision: refuses an irreversible CAS operation lacking an explicit `CasFinalityMode` without falling back to a production default (`IC-05`).
//!   Dependency: `CasMemberDeclaration::operation_declaration` and `CasOperationDeclaration::performs_irreversible_effect` from [`crate::declaration`].
//!   Outcome: returns `Err(CasCompositionRefusal::MissingIrreversibleFinalityMode { operation: params.plan_params.operation })`.
//! - `BRANCH-ACCEPT-REFUSE-TERMINAL-FINALITY`: Condition: stage policy, quota, eviction, and tarball-ceiling checks pass, `operation_decl.performs_irreversible_effect()` is `true`, and `params.plan_params.requested_finality` is `Some(finality_mode)` whose `into_narrowing()` returns `CasFinalityModeNarrowing::Terminal(requested_finality)`.
//!   Decision: refuses `CasFinalityMode::Terminal` because plaintext CAS mutations admit only `Compensable` and `Resumable` finality (`IC-05`, `PR-04`, `PR-05`).
//!   Dependency: `CasFinalityMode::into_narrowing` from [`crate::declaration`].
//!   Outcome: returns `Err(CasCompositionRefusal::TerminalFinalityForbidden { operation: params.plan_params.operation, requested_finality })`.
//! - `BRANCH-ACCEPT-REFUSE-UNACCEPTED-OPERATION-FINALITY`: Condition: stage policy, quota, eviction, and tarball-ceiling checks pass, `operation_decl.performs_irreversible_effect()` is `true`, and `params.plan_params.requested_finality` narrows to `CasFinalityModeNarrowing::Admitted(admitted_mode)` with `!operation_decl.admitted_finality_modes().contains(&admitted_mode)`.
//!   Decision: refuses a `CasAdmittedFinalityMode` outside `operation_decl.admitted_finality_modes()` (`IC-05`).
//!   Dependency: `CasFinalityMode::into_narrowing` and `CasOperationDeclaration::admitted_finality_modes` from [`crate::declaration`].
//!   Outcome: returns `Err(CasCompositionRefusal::UnacceptedOperationFinalityMode { operation: params.plan_params.operation, requested_finality: admitted_mode })`.
//! - `BRANCH-ACCEPT-REFUSE-POST-EFFECT-REFUSAL-WITHOUT-COMPENSABLE`: Condition: `admitted_mode` lies in `operation_decl.admitted_finality_modes()`, `operation_decl.can_refuse_after_own_effect()` is `true`, and `admitted_mode != CasAdmittedFinalityMode::Compensable` (`CasAdmittedFinalityMode::Resumable`).
//!   Decision: refuses `Resumable` finality when the operation's refusal can follow its own irreversible effect, requiring `Compensable` finality with wired finalizer and compensation (`IC-05`).
//!   Dependency: `CasOperationDeclaration::can_refuse_after_own_effect` from [`crate::declaration`].
//!   Outcome: returns `Err(CasCompositionRefusal::PostEffectRefusalRequiresCompensableStage { operation: params.plan_params.operation })`.
//! - `BRANCH-ACCEPT-REFUSE-COMPENSABLE-MISSING-SAGA-WIRING`: Condition: `admitted_mode` is `CasAdmittedFinalityMode::Compensable` in `operation_decl.admitted_finality_modes()` and `(!params.plan_params.finalizer_wired || !params.plan_params.compensation_wired)`.
//!   Decision: refuses a `Compensable` CAS stage unless both an idempotent finalizer and an idempotent compensation are wired in the plan (`IC-05`, `PR-04`).
//!   Dependency: none.
//!   Outcome: returns `Err(CasCompositionRefusal::CompensableStageMissingSagaWiring { operation: params.plan_params.operation, finalizer_wired: params.plan_params.finalizer_wired, compensation_wired: params.plan_params.compensation_wired })`.
//! - `BRANCH-ACCEPT-REFUSE-RESUMABLE-WIRES-COMPENSABLE-HANDLERS`: Condition: `admitted_mode` is `CasAdmittedFinalityMode::Resumable` in `operation_decl.admitted_finality_modes()` (with `!operation_decl.can_refuse_after_own_effect()`) and `(params.plan_params.finalizer_wired || params.plan_params.compensation_wired)`.
//!   Decision: refuses provisional finalizer or compensation wiring on a `Resumable` CAS stage that retries to completion under its key (`IC-05`).
//!   Dependency: none.
//!   Outcome: returns `Err(CasCompositionRefusal::ResumableStageWiresCompensableHandlers { operation: params.plan_params.operation, finalizer_wired: params.plan_params.finalizer_wired, compensation_wired: params.plan_params.compensation_wired })`.
//! - `BRANCH-ACCEPT-REFUSE-UNADMITTED-CRASH-REPETITION`: Condition: finality and saga-wiring checks pass on an irreversible operation, `operation_decl.crash_repetition() == CasCrashRepetitionBehavior::MayRepeatAfterCrash`, and `!params.plan_params.admit_crash_repetition`.
//!   Decision: refuses an operation whose effect may repeat after a crash unless `params.plan_params.admit_crash_repetition` explicitly admits crash repetition (`IC-05`).
//!   Dependency: `CasOperationDeclaration::crash_repetition` from [`crate::declaration`].
//!   Outcome: returns `Err(CasCompositionRefusal::UnadmittedCrashRepetition { operation: params.plan_params.operation })`.
//! - `BRANCH-ACCEPT-REFUSE-EXECUTION-SCOPE`: Condition: finality, saga-wiring, and crash-repetition checks pass and `payload.requested_execution_scope` is `Some(requested_scope)` where exhaustive five-arm `match` on `IdempotencyScopeKind` from [`boundary_wrappers::idempotency_primitives`] encounters `SagaRun` on any operation, `SagaFinalizer` or `SagaCompensation` on a read-only operation, or an `ExecutionIdempotencyScopeKind` absent from `operation_decl.admitted_execution_scopes()` on an irreversible operation.
//!   Decision: enforces disjoint run-level, primary/inner, saga-finalizer, and saga-compensation execution scopes (`IC-05`).
//!   Dependency: `CasOperationDeclaration::performs_irreversible_effect` and `CasOperationDeclaration::admitted_execution_scopes` from [`crate::declaration`].
//!   Outcome: returns `Err(CasCompositionRefusal::UnacceptedExecutionScope { operation: params.plan_params.operation, requested_scope })`.
//! - `BRANCH-ACCEPT-REFUSE-SECRET-SINGLE-USE-TICKET`: Condition: policy, bounds, finality, crash-repetition, and execution-scope checks pass and `payload.input_forms.single_use_ticket_form` is `Some(single_use_form)` matching `SingleUseFormDescriptor::Unscoped { secret_form }`, `SingleUseFormDescriptor::AssetScoped { secret_form }`, or `SingleUseFormDescriptor::EntitlementScoped { secret_form }`.
//!   Decision: exhaustive four-arm `match` over `SingleUseFormDescriptor` from [`boundary_wrappers::single_use_wrapper`] extracts `secret_form: SecretFormDescriptor` from [`boundary_wrappers::secret_wrapper`] and refuses secret-bearing single-use wrappers across every CAS operation (`PR-04`).
//!   Dependency: none.
//!   Outcome: returns `Err(CasCompositionRefusal::SecretSingleUseTicketForbidden { single_use_form, secret_form })`.
//! - `BRANCH-ACCEPT-REFUSE-SINGLE-USE-BYTE-LENGTH-OUT-OF-BOUNDS`: Condition: policy, bounds, finality, crash-repetition, and execution-scope checks pass and `payload.input_forms.single_use_ticket_form` is `Some(SingleUseFormDescriptor::PublicUnscoped { declared_byte_length, .. })` with `declared_byte_length < MIN_SINGLE_USE_BYTE_LENGTH` or `declared_byte_length > MAX_SINGLE_USE_BYTE_LENGTH`.
//!   Decision: refuses a public single-use ticket form descriptor outside `[MIN_SINGLE_USE_BYTE_LENGTH, MAX_SINGLE_USE_BYTE_LENGTH]` from [`boundary_wrappers::single_use_wrapper`] (`IC-05`, `PR-04`).
//!   Dependency: none.
//!   Outcome: returns `Err(CasCompositionRefusal::SingleUseTicketByteLengthOutOfBounds { declared_byte_length, min_byte_length: MIN_SINGLE_USE_BYTE_LENGTH, max_byte_length: MAX_SINGLE_USE_BYTE_LENGTH })`.
//! - `BRANCH-ACCEPT-REFUSE-PUBLIC-SINGLE-USE-UNADMITTED`: Condition: `params.plan_params.operation` is `CommitArtifact`, `PinProject`, `UnpinProject`, or `EnforceQuotaEviction`, `payload.input_forms.single_use_ticket_form` is `Some(single_use_form @ SingleUseFormDescriptor::PublicUnscoped { declared_byte_length, .. })` within `[MIN_SINGLE_USE_BYTE_LENGTH, MAX_SINGLE_USE_BYTE_LENGTH]`, and `!params.declaration.admits_public_single_use_input()`.
//!   Decision: enforces `CasCrossSlotRelation::SingleUseSlotRestrictsToPublicUnscoped` and member single-use admission by refusing public single-use tickets when `params.declaration` disables public single-use intake (`IC-05`).
//!   Dependency: `CasMemberDeclaration::admits_public_single_use_input` from [`crate::declaration`].
//!   Outcome: returns `Err(CasCompositionRefusal::PublicSingleUseTicketNotAdmittedByMember { single_use_form })`.
//! - `BRANCH-ACCEPT-REFUSE-UNEXPECTED-INPUT-SLOT`: Condition: policy, bounds, finality, crash-repetition, execution-scope, and single-use secret/bounds checks pass, and `payload.input_forms` populates `Some(_)` for an input slot forbidden by `params.plan_params.operation` (`SingleUseTicket` on `ServeHit`, `InspectCachePolicy`, `FinalizeCommit`, or `CompensateCommit`; `TarballOutboard`, `TarballVerifiedSlice`, `CommitProvenance`, or `ProjectPin` on `FinalizeCommit`, `CompensateCommit`, `ServeHit`, `EnforceQuotaEviction`, or `InspectCachePolicy`; `TargetRoot` on `EnforceQuotaEviction` or `InspectCachePolicy`; or `TarballOutboard`, `TarballVerifiedSlice`, or `CommitProvenance` on `PinProject` or `UnpinProject`), evaluated in deterministic slot order (`SingleUseTicket` when forbidden, then `TargetRoot` when forbidden, then `TarballOutboard`, `TarballVerifiedSlice`, `CommitProvenance`, and `ProjectPin`).
//!   Decision: refuses extraneous input slot descriptors not consumed by `params.plan_params.operation`, including authorization tickets or provenance descriptors on `ServeHit` (`IC-05`, `PR-06`).
//!   Dependency: none.
//!   Outcome: returns `Err(CasCompositionRefusal::UnexpectedInputSlot { operation: params.plan_params.operation, slot })`.
//! - `BRANCH-ACCEPT-REFUSE-MISSING-REQUIRED-INPUT-SLOT`: Condition: no forbidden slot is present and a required input slot for `params.plan_params.operation` is `None` (`TargetRoot`, `TarballOutboard`, `TarballVerifiedSlice`, or `CommitProvenance` in that order on `CommitArtifact`; `TargetRoot` on `FinalizeCommit` or `ServeHit`; or `TargetRoot` then `ProjectPin` on `PinProject` or `UnpinProject`).
//!   Decision: refuses incomplete input slot bundles missing a required form descriptor (`IC-05`, `PR-04`, `PR-05`, `PR-06`).
//!   Dependency: none.
//!   Outcome: returns `Err(CasCompositionRefusal::MissingRequiredInputSlot { operation: params.plan_params.operation, slot })`.
//! - `BRANCH-ACCEPT-REFUSE-NON-PLAINTEXT-PUBLIC-ROOT`: Condition: `payload.input_forms.target_root_form` is `Some(actual_form)` (on `CommitArtifact`, `FinalizeCommit`, `CompensateCommit`, `ServeHit`, `PinProject`, or `UnpinProject`) where `CasRootFormDescriptor::try_from_merkle_root_form(actual_form)` returns `Err(_)` (`PlaintextKeyed`, `PlaintextAbsent`, `Ciphertext`, `Sidecar`, or `ClaimSet` from [`protocol_products::merkle_commitment`]).
//!   Decision: enforces universal Option C1 `bytes64` `CT-MERKLE-512-4K-V1` `PlaintextPublic` roots and refuses keyed, absent, ciphertext, sidecar, or claim-set root forms in the plaintext CAS (`PR-04`, `PR-06`).
//!   Dependency: `CasRootFormDescriptor::try_from_merkle_root_form` from [`crate::declaration`].
//!   Outcome: returns `Err(CasCompositionRefusal::NonPlaintextPublicCtMerkle512RootForm { operation: params.plan_params.operation, actual_form })`.
//! - `BRANCH-ACCEPT-REFUSE-UNACCEPTED-ROOT-FORM`: Condition: `payload.input_forms.target_root_form` converts to `root_form: CasRootFormDescriptor` (`CtMerkle512PlaintextPublic { codec_kind }`) and `!params.declaration.accepted_root_forms().contains(&root_form)`.
//!   Decision: refuses a `CasRootFormDescriptor` whose `MerkleCodecKind` from [`protocol_products::merkle_commitment`] is absent from `params.declaration.accepted_root_forms()` (`IC-05`).
//!   Dependency: `CasRootFormDescriptor::try_from_merkle_root_form` and `CasMemberDeclaration::accepted_root_forms` from [`crate::declaration`].
//!   Outcome: returns `Err(CasCompositionRefusal::UnacceptedRootForm { operation: params.plan_params.operation, root_form })`.
//! - `BRANCH-ACCEPT-REFUSE-COMMIT-SLOT-CODEC-OR-ROLE-MISMATCH`: Condition: on `CasOperationKind::CommitArtifact`, `root_form` lies in `params.declaration.accepted_root_forms()` and `!root_form.matches_commit_artifact_forms(CasCommitArtifactFormsCheckParams { outboard_form, verified_slice_form })`.
//!   Decision: enforces `CasCrossSlotRelation::RootOutboardAndSliceShareCtMerkle512PublicCodec` by refusing any role, disclosure-mode, commitment-scheme, or `MerkleCodecKind` disagreement across `target_root_form`, `tarball_outboard_form`, and `tarball_verified_slice_form` from [`protocol_products::merkle_commitment`] (`IC-05`, `PR-04`).
//!   Dependency: `CasRootFormDescriptor::matches_commit_artifact_forms` from [`crate::declaration`].
//!   Outcome: returns `Err(CasCompositionRefusal::CommitArtifactSlotCodecOrRoleMismatch { root_form, outboard_form, verified_slice_form })`.
//! - `BRANCH-ACCEPT-REFUSE-UNACCEPTED-PROVENANCE-KIND`: Condition: on `CasOperationKind::CommitArtifact`, root, outboard, and slice forms align and `!params.declaration.accepted_commit_provenance_kinds().contains(&provenance_form.kind())`.
//!   Decision: refuses a `CasCommitProvenanceKind` absent from `params.declaration.accepted_commit_provenance_kinds()` (`IC-05`).
//!   Dependency: `CasCommitProvenanceForm::kind` and `CasMemberDeclaration::accepted_commit_provenance_kinds` from [`crate::declaration`].
//!   Outcome: returns `Err(CasCompositionRefusal::UnacceptedCommitProvenanceKind { provenance_kind: provenance_form.kind() })`.
//! - `BRANCH-ACCEPT-REFUSE-UNACCEPTED-DEPLOYMENT-ID-FORM`: Condition: on `CasOperationKind::CommitArtifact`, `provenance_form` is `CasCommitProvenanceForm::AuthorizedCiphertextDecryption { deployment_id_form, .. }`, `CasCommitProvenanceKind::AuthorizedCiphertextDecryption` lies in `params.declaration.accepted_commit_provenance_kinds()`, and `!params.declaration.accepted_deployment_id_forms().contains(&deployment_id_form)`.
//!   Decision: enforces `CasCrossSlotRelation::AuthorizedDecryptionCarriesAcceptedDeploymentIdForm` over `DeploymentIdFormDescriptor` from [`protocol_products::deployment_identity`] (`IC-05`).
//!   Dependency: `CasMemberDeclaration::accepted_deployment_id_forms` from [`crate::declaration`].
//!   Outcome: returns `Err(CasCompositionRefusal::UnacceptedAuthorizedDeploymentIdForm { deployment_id_form })`.
//! - `BRANCH-ACCEPT-REFUSE-INVALID-OPERATION-PIN-FORM`: Condition: `params.plan_params.operation` is `CommitArtifact` with `project_pin_form: Some(CasPinFormDescriptor::LiveProjectUnpin)`, `PinProject` with `project_pin_form: Some(CasPinFormDescriptor::Unpinned | CasPinFormDescriptor::LiveProjectUnpin)`, or `UnpinProject` with `project_pin_form: Some(CasPinFormDescriptor::Unpinned | CasPinFormDescriptor::LiveProjectPinned)` after root, outboard, slice, and provenance checks pass for that operation.
//!   Decision: enforces `CasCrossSlotRelation::LiveProjectPinCarriesNonZeroProjectId` and per-operation pin semantics by refusing `LiveProjectUnpin` on artifact commit, non-`LiveProjectPinned` descriptors on `PinProject`, and non-`LiveProjectUnpin` descriptors on `UnpinProject` (`IC-05`, `PR-05`).
//!   Dependency: none.
//!   Outcome: returns `Err(CasCompositionRefusal::InvalidOperationPinForm { operation: params.plan_params.operation, pin_form })`.
//! - `BRANCH-ACCEPT-REFUSE-UNACCEPTED-PIN-FORM`: Condition: `project_pin_form` is `Some(pin_form)` carrying an operation-valid `CasPinFormDescriptor` (`Unpinned` or `LiveProjectPinned` on `CommitArtifact`, `LiveProjectPinned` on `PinProject`, or `LiveProjectUnpin` on `UnpinProject`) and `!params.declaration.accepted_pin_forms().contains(&pin_form)`.
//!   Decision: refuses a `CasPinFormDescriptor` absent from `params.declaration.accepted_pin_forms()` (`IC-05`, `PR-05`).
//!   Dependency: `CasMemberDeclaration::accepted_pin_forms` from [`crate::declaration`].
//!   Outcome: returns `Err(CasCompositionRefusal::UnacceptedPinForm { operation: params.plan_params.operation, pin_form })`.
//! - `BRANCH-ACCEPT-COMMIT-ARTIFACT`: Condition: `params.plan_params.operation` is `CasOperationKind::CommitArtifact` and all policy, quota, eviction, tarball-ceiling, `Compensable`/`Resumable` finality, saga-wiring, crash-repetition, execution-scope, single-use ticket (`None` or member-admitted bounded `PublicUnscoped`), `PlaintextPublic` `CT-MERKLE-512-4K-V1` root/outboard/slice alignment, provenance (and `DeploymentIdFormDescriptor` membership on `AuthorizedCiphertextDecryption`), and optional `Unpinned`/`LiveProjectPinned` pin-form checks pass.
//!   Decision: computes `exposes_eviction_warnings = provenance_form.requires_non_reauthorizable_eviction_warning() || matches!(params.plan_params.eviction_form, CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning)` and constructs the admitted `CommitArtifact` output slot bundle (`committed_root_form` + `cache_policy_report_form` with canonical `TargetRoot` and `CommitProvenance` inheritance rules; `IC-05`, `PR-04`, `PR-05`).
//!   Dependency: `CasCommitProvenanceForm::requires_non_reauthorizable_eviction_warning`, `CasQuotaFormDescriptor::mode`, and `CasOutputSlotForms::from_admitted` (`CasAdmittedOutputFormsParams::Commit`) from [`crate::declaration`].
//!   Outcome: returns `Ok(CasOutputSlotForms)` for `CasOperationKind::CommitArtifact`.
//! - `BRANCH-ACCEPT-FINALIZE-COMMIT`: Condition: `params.plan_params.operation` is `CasOperationKind::FinalizeCommit`, all policy, bounds, `Resumable` finality, zero saga-handler wiring, crash-repetition, and `{SagaFinalizer}` execution-scope checks pass, `tarball_outboard_form`, `tarball_verified_slice_form`, `commit_provenance_form`, `project_pin_form`, and `single_use_ticket_form` are `None`, and `target_root_form` is `Some` admitted `PlaintextPublic` `CT-MERKLE-512-4K-V1` `root_form`.
//!   Decision: constructs the admitted `FinalizeCommit` output slot bundle populating `committed_root_form` with canonical `TargetRoot` inheritance (`IC-05`, `PR-04`).
//!   Dependency: `CasOutputSlotForms::from_admitted` (`CasAdmittedOutputFormsParams::Finalize`) from [`crate::declaration`].
//!   Outcome: returns `Ok(CasOutputSlotForms)` for `CasOperationKind::FinalizeCommit`.
//! - `BRANCH-ACCEPT-COMPENSATE-COMMIT`: Condition: `params.plan_params.operation` is `CasOperationKind::CompensateCommit`, all policy, bounds, `Resumable` finality, zero saga-handler wiring, crash-repetition, and `{SagaCompensation}` execution-scope checks pass, `tarball_outboard_form`, `tarball_verified_slice_form`, `commit_provenance_form`, `project_pin_form`, and `single_use_ticket_form` are `None`, and `target_root_form` is either `None` or `Some` admitted `PlaintextPublic` `CT-MERKLE-512-4K-V1` `root_form`.
//!   Decision: constructs the admitted `CompensateCommit` output slot bundle with all four output slots `None` and empty `inheritance_rules` (`IC-05`, `PR-04`).
//!   Dependency: `CasOutputSlotForms::from_admitted` (`CasAdmittedOutputFormsParams::Compensate`) from [`crate::declaration`].
//!   Outcome: returns `Ok(CasOutputSlotForms)` for `CasOperationKind::CompensateCommit`.
//! - `BRANCH-ACCEPT-SERVE-HIT`: Condition: `params.plan_params.operation` is `CasOperationKind::ServeHit`, all zero-symlink, independent-ciphertext, `LocalRetainedZeroRemoteZeroAuth` hit-boundary, quota, eviction, tarball-ceiling, read-only zero-finality/zero-wiring, and execution-scope checks pass, `tarball_outboard_form`, `tarball_verified_slice_form`, `commit_provenance_form`, `project_pin_form`, and `single_use_ticket_form` are `None`, and `target_root_form` is `Some` admitted `PlaintextPublic` `CT-MERKLE-512-4K-V1` `root_form`.
//!   Decision: constructs the admitted `ServeHit` output slot bundle populating `served_tarball_form` (`LocalRetainedZeroRemoteZeroAuth`, `ZeroSymlinks`) with canonical `TargetRoot` inheritance (`IC-05`, `PR-04`, `PR-06`).
//!   Dependency: `CasOutputSlotForms::from_admitted` (`CasAdmittedOutputFormsParams::ServeHit`) from [`crate::declaration`].
//!   Outcome: returns `Ok(CasOutputSlotForms)` for `CasOperationKind::ServeHit`.
//! - `BRANCH-ACCEPT-PIN-OR-UNPIN-PROJECT`: Condition: `params.plan_params.operation` is `CasOperationKind::PinProject` (with `project_pin_form: Some(CasPinFormDescriptor::LiveProjectPinned)`) or `CasOperationKind::UnpinProject` (with `project_pin_form: Some(CasPinFormDescriptor::LiveProjectUnpin)`), all policy, bounds, `Compensable`/`Resumable` finality, saga-wiring, crash-repetition, execution-scope, and single-use ticket checks pass, `tarball_outboard_form`, `tarball_verified_slice_form`, and `commit_provenance_form` are `None`, and `target_root_form` and `project_pin_form` lie in `params.declaration`'s accepted sets.
//!   Decision: maps `PinProject` to `CasPinOperationKind::PinProject` and `UnpinProject` to `CasPinOperationKind::UnpinProject` and constructs the admitted `pin_state_form` output bundle with canonical `TargetRoot` and `ProjectPin` inheritance (`IC-05`, `PR-05`).
//!   Dependency: `CasOutputSlotForms::from_admitted` (`CasAdmittedOutputFormsParams::PinOrUnpin`) from [`crate::declaration`].
//!   Outcome: returns `Ok(CasOutputSlotForms)` for `CasOperationKind::PinProject` or `CasOperationKind::UnpinProject`.
//! - `BRANCH-ACCEPT-EVICT-OR-INSPECT-POLICY`: Condition: `params.plan_params.operation` is `CasOperationKind::EnforceQuotaEviction` (with `Resumable` finality, zero saga-handler wiring, crash-repetition, execution-scope, and `None` or member-admitted bounded `PublicUnscoped` `single_use_ticket_form`) or `CasOperationKind::InspectCachePolicy` (with read-only zero-finality/zero-wiring, execution-scope, and `single_use_ticket_form: None`), all policy, quota, eviction, and tarball-ceiling checks pass, and `target_root_form`, `tarball_outboard_form`, `tarball_verified_slice_form`, `commit_provenance_form`, and `project_pin_form` are `None`.
//!   Decision: maps `EnforceQuotaEviction` to `CasPolicyOperationKind::EnforceQuotaEviction` and `InspectCachePolicy` to `CasPolicyOperationKind::InspectCachePolicy`, computes `exposes_eviction_warnings = matches!(params.plan_params.eviction_form, CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning)`, and constructs the admitted `cache_policy_report_form` output bundle (`IC-05`, `PR-05`).
//!   Dependency: `CasQuotaFormDescriptor::mode` and `CasOutputSlotForms::from_admitted` (`CasAdmittedOutputFormsParams::EvictOrInspectPolicy`) from [`crate::declaration`].
//!   Outcome: returns `Ok(CasOutputSlotForms)` for `CasOperationKind::EnforceQuotaEviction` or `CasOperationKind::InspectCachePolicy`.
//!
//! Branches (`CasCompositionRefusal::fmt` for `std::fmt::Display` and `CasCompositionRefusal::source` for `std::error::Error`):
//! - `BRANCH-REFUSAL-DISPLAY-AND-SOURCE`: Condition: any `CasCompositionRefusal` variant is formatted via `std::fmt::Display` or inspected via `std::error::Error::source`.
//!   Decision: exhaustive `match` with zero wildcard arms formats a secret-free diagnostic message from typed closed-set `.name()` spellings, form-descriptor summaries, and numeric bounds alone, and returns `None` from `std::error::Error::source` because composition refusals originate directly in `cas_port::acceptance` with zero lower error source.
//!   Dependency: closed-set `.name()` methods from [`crate::declaration`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], and [`protocol_products::merkle_commitment`], plus `SecretFormDescriptor::fmt` from [`boundary_wrappers::secret_wrapper`] and `SingleUseFormDescriptor::fmt` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: writes a secret-free diagnostic string and returns `std::fmt::Result`, or returns `None` from `std::error::Error::source`.

mod interface;
mod interface_refusal;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod operations;
mod refusal_display;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_commit_and_pin;
#[cfg(test)]
mod test_display;
#[cfg(test)]
mod test_finality_and_scope;
#[cfg(test)]
mod test_operations_and_display;
#[cfg(test)]
mod test_slots_and_commit;
mod validation;

use crate::declaration::{CasOperationKind, CasPinOperationKind, CasPolicyOperationKind};

use self::operations::{
    accept_commit_artifact, accept_compensate_commit, accept_evict_or_inspect_policy,
    accept_finalize_commit, accept_pin_or_unpin_project, accept_serve_hit,
};
use self::validation::{
    validate_finality_and_scope, validate_policy_and_bounds, validate_single_use_ticket,
};

pub use self::interface::{
    CasAcceptanceDeps, CasAcceptanceFn, CasAcceptanceParams, CasAcceptancePayload,
    CasAcceptanceReturn, CasCompositionRefusal,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    CasAcceptanceDepsOverrides, CasAcceptanceParamsOverrides, CasAcceptancePayloadOverrides,
    build_cas_acceptance_deps, build_cas_acceptance_params, build_cas_acceptance_payload,
    mock_accept_cas_forms,
};

/// Deterministically evaluates plaintext CAS member capabilities, stage policy guarantees, quota and tarball-ceiling bounds, finality and saga wiring, execution scope, single-use ticket rules, and per-operation slot-form alignment without reading payload bytes (`IC-05`, `PR-04`, `PR-05`, `PR-06`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05, PR-04, PR-05, PR-06, BRANCH-ACCEPT-COMMIT-ARTIFACT, BRANCH-ACCEPT-SERVE-HIT
/// // Contract: accept_cas_forms admits compliant CommitArtifact and ServeHit form requests and returns their exact CasOutputSlotForms bundles.
/// // Arrange: cohesive Filesystem member declaration paired with valid CommitArtifact and ServeHit stage plans and input slot bundles.
/// // Act: invoke accept_cas_forms for CommitArtifact and ServeHit.
/// // Assert: CommitArtifact returns committed_root_form and cache_policy_report_form with exposes_eviction_warnings = true, and ServeHit returns served_tarball_form with LocalRetainedZeroRemoteZeroAuth and ZeroSymlinks.
/// use std::collections::BTreeSet;
///
/// use boundary_wrappers::idempotency_primitives::{
///     IdempotencyScopeKind, SettlementOutcomeRecordVersion,
/// };
/// use cas_port::acceptance::{
///     CasAcceptanceDeps, CasAcceptanceParams, CasAcceptancePayload, CasCompositionRefusal,
///     accept_cas_forms,
/// };
/// use cas_port::declaration::{
///     CasAdmittedOutputFormsParams, CasCiphertextIsolationForm,
///     CasCohesiveMemberDeclarationParams, CasCohesiveOperationTable, CasCommitOutputFormsParams,
///     CasCommitProvenanceForm, CasCompensableRefusalProfile, CasCrashRepetitionBehavior,
///     CasCrossSlotRelation, CasEvictionFormDescriptor, CasFinalityMode,
///     CasHitAccessBoundaryForm, CasIdentifier, CasIndependentCiphertextGuarantee,
///     CasInnerSelectionPolicy, CasInputSlotForms, CasLocalHitBoundaryGuarantee,
///     CasMemberDeclaration, CasOperationKind, CasOutputSlotForms, CasPinFormDescriptor,
///     CasPrimaryExecutionScopeProfile, CasPrimaryFinalityProfile,
///     CasProvenanceAcceptanceProfile, CasPublicOutputCustodyGuarantee, CasQuotaFormDescriptor,
///     CasQuotaMode, CasRootFormDescriptor, CasServeHitOutputFormsParams, CasStagePlanParams,
///     CasSymlinkPolicyForm, CasTarballByteLimit, CasTarballLimitPreset,
///     CasTarballLimitPresetParams, CasValidCompensationOperationParams,
///     CasValidEvictionOperationParams, CasValidFinalizerOperationParams,
///     CasValidPrimaryIrreversibleParams, CasValidReadOnlyOperationParams,
///     CasZeroSymlinkGuarantee,
/// };
/// use protocol_products::merkle_commitment::{
///     MerkleCodecKind, MerkleOutboardForm, MerkleRootForm, MerkleVerifiedSliceForm,
/// };
///
/// // Arrange
/// let primary_ops = CasValidPrimaryIrreversibleParams {
///     execution_scope_profile: CasPrimaryExecutionScopeProfile::StageAndInnerFamilyCall,
///     crash_repetition: CasCrashRepetitionBehavior::DeduplicatedByContentRootAndKey,
///     finality_profile: CasPrimaryFinalityProfile::CompensableAndResumable {
///         refusal_profile: CasCompensableRefusalProfile::PreEffectRefusalOnly,
///     },
/// };
/// let declaration = CasMemberDeclaration::from_cohesive(CasCohesiveMemberDeclarationParams {
///     identifier: CasIdentifier::Filesystem,
///     primary_root_form: CasRootFormDescriptor::CtMerkle512PlaintextPublic {
///         codec_kind: MerkleCodecKind::FieldFrame,
///     },
///     additional_root_forms: BTreeSet::new(),
///     primary_pin_form: CasPinFormDescriptor::Unpinned,
///     additional_pin_forms: BTreeSet::from([
///         CasPinFormDescriptor::LiveProjectPinned,
///         CasPinFormDescriptor::LiveProjectUnpin,
///     ]),
///     primary_quota_mode: CasQuotaMode::UnboundedRetention,
///     additional_quota_modes: BTreeSet::from([CasQuotaMode::BoundedBytes]),
///     primary_eviction_form: CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning,
///     additional_eviction_forms: BTreeSet::new(),
///     provenance_profile: CasProvenanceAcceptanceProfile::UpstreamOnly,
///     symlink_guarantee: CasZeroSymlinkGuarantee::ZeroSymlinks,
///     ciphertext_isolation_guarantee:
///         CasIndependentCiphertextGuarantee::IndependentFromSeedHostObligations,
///     hit_access_boundary_guarantee:
///         CasLocalHitBoundaryGuarantee::LocalRetainedZeroRemoteZeroAuth,
///     admits_public_single_use_input: true,
///     max_tarball_byte_length: CasTarballByteLimit::from_preset(CasTarballLimitPresetParams {
///         preset: CasTarballLimitPreset::Maximum1GiB,
///     }),
///     required_slot_relations: BTreeSet::from(CasCrossSlotRelation::ALL),
///     inner_selection_policy: CasInnerSelectionPolicy::ProcessBoundaryLeafAdapter,
///     outcome_record_version: SettlementOutcomeRecordVersion::V1,
///     output_slot_custody_guarantee: CasPublicOutputCustodyGuarantee::PublicMultiUse,
///     operations: CasCohesiveOperationTable {
///         commit_artifact: primary_ops,
///         finalize_commit: CasValidFinalizerOperationParams {
///             crash_repetition: CasCrashRepetitionBehavior::DeduplicatedByContentRootAndKey,
///             can_raise_post_admission_refusal: true,
///         },
///         compensate_commit: CasValidCompensationOperationParams {
///             crash_repetition: CasCrashRepetitionBehavior::DeduplicatedByContentRootAndKey,
///             can_raise_post_admission_refusal: true,
///         },
///         serve_hit: CasValidReadOnlyOperationParams {
///             can_raise_post_admission_refusal: true,
///         },
///         pin_project: primary_ops,
///         unpin_project: primary_ops,
///         enforce_quota_eviction: CasValidEvictionOperationParams {
///             execution_scope_profile: CasPrimaryExecutionScopeProfile::StageAndInnerFamilyCall,
///             crash_repetition: CasCrashRepetitionBehavior::DeduplicatedByContentRootAndKey,
///             can_raise_post_admission_refusal: true,
///         },
///         inspect_cache_policy: CasValidReadOnlyOperationParams {
///             can_raise_post_admission_refusal: true,
///         },
///     },
/// });
/// let deps = CasAcceptanceDeps {};
///
/// // Act
/// let commit_out = accept_cas_forms(
///     &deps,
///     CasAcceptanceParams {
///         declaration: declaration.clone(),
///         plan_params: CasStagePlanParams {
///             operation: CasOperationKind::CommitArtifact,
///             requested_finality: Some(CasFinalityMode::Compensable),
///             finalizer_wired: true,
///             compensation_wired: true,
///             admit_crash_repetition: false,
///             quota_form: CasQuotaFormDescriptor::UnboundedRetention,
///             eviction_form: CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning,
///             symlink_policy: CasSymlinkPolicyForm::ZeroSymlinks,
///             ciphertext_isolation: CasCiphertextIsolationForm::IndependentFromSeedHostObligations,
///             hit_access_boundary: CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth,
///             declared_tarball_byte_ceiling: Some(67_108_864),
///         },
///     },
///     CasAcceptancePayload {
///         input_forms: CasInputSlotForms {
///             target_root_form: Some(MerkleRootForm::PlaintextPublic {
///                 codec_kind: MerkleCodecKind::FieldFrame,
///             }),
///             tarball_outboard_form: Some(MerkleOutboardForm::PlaintextPublic {
///                 codec_kind: MerkleCodecKind::FieldFrame,
///             }),
///             tarball_verified_slice_form: Some(MerkleVerifiedSliceForm::PlaintextPublic {
///                 codec_kind: MerkleCodecKind::FieldFrame,
///             }),
///             commit_provenance_form: Some(CasCommitProvenanceForm::PublicUpstreamIngest),
///             project_pin_form: Some(CasPinFormDescriptor::Unpinned),
///             single_use_ticket_form: None,
///         },
///         requested_execution_scope: Some(IdempotencyScopeKind::StageExecution),
///     },
/// )?;
/// let serve_out = accept_cas_forms(
///     &deps,
///     CasAcceptanceParams {
///         declaration,
///         plan_params: CasStagePlanParams {
///             operation: CasOperationKind::ServeHit,
///             requested_finality: None,
///             finalizer_wired: false,
///             compensation_wired: false,
///             admit_crash_repetition: false,
///             quota_form: CasQuotaFormDescriptor::UnboundedRetention,
///             eviction_form: CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning,
///             symlink_policy: CasSymlinkPolicyForm::ZeroSymlinks,
///             ciphertext_isolation: CasCiphertextIsolationForm::IndependentFromSeedHostObligations,
///             hit_access_boundary: CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth,
///             declared_tarball_byte_ceiling: None,
///         },
///     },
///     CasAcceptancePayload {
///         input_forms: CasInputSlotForms {
///             target_root_form: Some(MerkleRootForm::PlaintextPublic {
///                 codec_kind: MerkleCodecKind::FieldFrame,
///             }),
///             tarball_outboard_form: None,
///             tarball_verified_slice_form: None,
///             commit_provenance_form: None,
///             project_pin_form: None,
///             single_use_ticket_form: None,
///         },
///         requested_execution_scope: None,
///     },
/// )?;
///
/// // Assert
/// assert_eq!(
///     commit_out,
///     CasOutputSlotForms::from_admitted(CasAdmittedOutputFormsParams::Commit(
///         CasCommitOutputFormsParams {
///             root_form: CasRootFormDescriptor::CtMerkle512PlaintextPublic {
///                 codec_kind: MerkleCodecKind::FieldFrame,
///             },
///             quota_mode: CasQuotaMode::UnboundedRetention,
///             eviction_form: CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning,
///             exposes_eviction_warnings: true,
///         }
///     ))
/// );
/// assert_eq!(
///     serve_out,
///     CasOutputSlotForms::from_admitted(CasAdmittedOutputFormsParams::ServeHit(
///         CasServeHitOutputFormsParams {
///             root_form: CasRootFormDescriptor::CtMerkle512PlaintextPublic {
///                 codec_kind: MerkleCodecKind::FieldFrame,
///             },
///         }
///     ))
/// );
/// # Ok::<(), CasCompositionRefusal>(())
/// ```
pub fn accept_cas_forms(
    deps: &CasAcceptanceDeps,
    params: CasAcceptanceParams,
    payload: CasAcceptancePayload,
) -> CasAcceptanceReturn {
    let CasAcceptanceDeps {} = *deps;
    validate_policy_and_bounds(&params)?;
    validate_finality_and_scope(&params, payload.requested_execution_scope)?;
    validate_single_use_ticket(&params, payload.input_forms.single_use_ticket_form)?;

    let operation = params.plan_params.operation;
    let input_forms = payload.input_forms;

    match operation {
        CasOperationKind::CommitArtifact => accept_commit_artifact(&params, input_forms),
        CasOperationKind::FinalizeCommit => accept_finalize_commit(&params, input_forms),
        CasOperationKind::CompensateCommit => accept_compensate_commit(&params, input_forms),
        CasOperationKind::ServeHit => accept_serve_hit(&params, input_forms),
        CasOperationKind::PinProject => {
            accept_pin_or_unpin_project(&params, input_forms, CasPinOperationKind::PinProject)
        }
        CasOperationKind::UnpinProject => {
            accept_pin_or_unpin_project(&params, input_forms, CasPinOperationKind::UnpinProject)
        }
        CasOperationKind::EnforceQuotaEviction => accept_evict_or_inspect_policy(
            &params,
            input_forms,
            CasPolicyOperationKind::EnforceQuotaEviction,
        ),
        CasOperationKind::InspectCachePolicy => accept_evict_or_inspect_policy(
            &params,
            input_forms,
            CasPolicyOperationKind::InspectCachePolicy,
        ),
    }
}

const _: CasAcceptanceFn = accept_cas_forms;
