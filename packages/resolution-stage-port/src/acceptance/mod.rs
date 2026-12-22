//! Resolution-stage operating-mode, hedge-deadline, request-batching, `SET_MATCH` prefetch, independence-health, and finality acceptance function (`IC-05`, `PR-03`, `PR-06` to `PR-12`, `LC-12`, `SI-13`, `SI-20`).
//!
//! Cross-references [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
//!
//! This family-acceptance folder sits in `resolution-stage-port` (an irreversible write-path in-process application plan-stage family port carrying `+ reconcile` and zero `port_substitute`), depends solely on [`crate::declaration`] and the cross-referenced `boundary-wrappers` and `protocol-products` folders with zero dependency on `crate::error`, concrete packages, adapter packages, or process-boundary ports, and owns the single pure acceptance entrypoint `admit_resolution_stage_composition` shared by pre-run DAG fold admission (`plan-orchestrator/fold`) and on-receipt pre-decode conformance checks (`resolution-stage-port/call`, `resolution-stage-port/reconcile`, and resolution-stage concretes).
//! Every check runs strictly over member declarations, validated plan parameters, and closed bounded form descriptors with zero runtime payload reads, zero side effects, zero production `Default` implementations, and zero wildcard match arms over closed sets.
//!
//! Requirements:
//! - `IC-05`
//! - `PR-03`
//! - `PR-06`
//! - `PR-07`
//! - `PR-08`
//! - `PR-09`
//! - `PR-10`
//! - `PR-11`
//! - `PR-12`
//! - `LC-12`
//! - `SI-13`
//! - `SI-20`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across any closed enum's variants, zero production `Default` implementations, zero text-typed closed-set identifiers, and zero per-function return wrapper around the direct two-arm output/refusal return):
//! - Borrowed acceptance request struct `ResolutionStageAcceptanceParams<'a>` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, zero production `Default`):
//!   - Holds `pub declaration: &'a ResolutionStageMemberDeclaration`, `pub plan_parameters: &'a ResolutionStagePlanParameters`, and `pub input_form: ResolutionStageInputForm` from [`crate::declaration`].
//!   - Carries the static member declaration, validated stage plan parameters, and candidate or received input form descriptor as one typed request object so pre-run DAG fold admission and on-receipt concrete/call validation invoke the identical acceptance contract without reading runtime payload bytes.
//! - Direct two-arm acceptance return and function type aliases (with zero per-function `<Fn>SuccessReturn` or `<Fn>ErrorReturn` wrapper so both `plan-orchestrator/fold` and `ResolutionStagePortParams::expected_output_form` consume the computed `ResolutionStageOutputForm` directly):
//!   - `ResolutionStageAcceptanceReturn = Result<ResolutionStageOutputForm, ResolutionStageCompositionRefusal>`.
//!   - `AdmitResolutionStageCompositionFn = fn(ResolutionStageAcceptanceParams<'_>) -> ResolutionStageAcceptanceReturn`.
//! - Single primary exported acceptance function:
//!   - `admit_resolution_stage_composition(params: ResolutionStageAcceptanceParams<'_>) -> ResolutionStageAcceptanceReturn` checking member operating-mode and operation support, input-slot operation and mode alignment, member input-form admission, required mode-specific inner family slots, required cross-slot relations, finality and crash-repetition invariants, `SI-20` explicit consent gates, cross-slot suite/chain/disclosure/intent/`SET_MATCH`/cache-only descriptor relations, and declared emitted output-form membership before returning the computed inherited `ResolutionStageOutputForm` directly.
//! - Distinct, uniquely owned, concrete-independent, secret-free composition refusal `ResolutionStageCompositionRefusal` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles, zero raw payload or secret bytes, zero text-held closed-set names, and kept strictly separate from `ResolutionStageError` in `error` and `ResolutionStageDeclarationError` in `declaration` so pre-run composition refusals never conflate with runtime family failures or declaration-construction errors; `std::error::Error::source` returns `None` across every variant because every refusal originates directly in `acceptance`):
//!   - Member capability and input-slot alignment refusals:
//!     - `UnsupportedOperatingMode { member_id: ResolutionStageIdentifier, operating_mode: ResolutionOperatingMode }`
//!     - `UnsupportedOperationKind { member_id: ResolutionStageIdentifier, operation_kind: ResolutionStageOperationKind }`
//!     - `InputFormOperationMismatch { expected_operation: ResolutionStageOperationKind, actual_operation: ResolutionStageOperationKind, input_slot: ResolutionStageInputSlot }`
//!     - `InputFormOperatingModeMismatch { expected_mode: ResolutionOperatingMode, required_mode: ResolutionOperatingMode, input_slot: ResolutionStageInputSlot }`
//!     - `UnacceptedInputForm { member_id: ResolutionStageIdentifier, input_slot: ResolutionStageInputSlot, input_form: ResolutionStageInputForm }`
//!   - Declaration completeness, consent, and cross-slot descriptor-relation refusals:
//!     - `MissingRequiredInnerFamilySlot { member_id: ResolutionStageIdentifier, operating_mode: ResolutionOperatingMode, operation_kind: ResolutionStageOperationKind, missing_slot: ResolutionInnerFamilySlot }`
//!     - `MissingRequiredCrossSlotRelation { member_id: ResolutionStageIdentifier, operating_mode: ResolutionOperatingMode, operation_kind: ResolutionStageOperationKind, missing_relation: ResolutionCrossSlotRelation }`
//!     - `ConsentRequiredForOperation { operating_mode: ResolutionOperatingMode, operation_kind: ResolutionStageOperationKind }`
//!     - `CrossSlotRelationViolation { relation: ResolutionCrossSlotRelation, input_slot: ResolutionStageInputSlot }`
//!     - `ReleaseSetStatementFormIncompatible { release_set_form: ReleaseCompatibilitySetFormDescriptor, statement_form: CompatibilityStatementFormDescriptor }`
//!     - `ChainNamespacePrincipalMismatch { expected_namespace: Caip2ChainNamespace, principal_form: PrincipalIdFormDescriptor, input_slot: ResolutionStageInputSlot }`
//!     - `GrantBatchNamespaceMismatch { policy_namespace: Caip2ChainNamespace, input_namespace: Caip2ChainNamespace }`
//!   - Finality, crash-repetition, and emitted-output-form refusals:
//!     - `UnsupportedFinalityMode { member_id: ResolutionStageIdentifier, finality_mode: ResolutionStageFinalityMode }`
//!     - `InputFormFinalityModeMismatch { plan_finality_mode: ResolutionStageFinalityMode, slot_finality_mode: ResolutionStageFinalityMode, input_slot: ResolutionStageInputSlot }`
//!     - `IrreversibleEffectDeclarationMismatch { member_id: ResolutionStageIdentifier, operation_kind: ResolutionStageOperationKind }`
//!     - `IncompatibleCrashRepetitionPolicy { member_id: ResolutionStageIdentifier, operation_kind: ResolutionStageOperationKind, actual_policy: ResolutionCrashRepetitionPolicy }`
//!     - `CompensableFinalityRequiredAfterEffect { member_id: ResolutionStageIdentifier, operation_kind: ResolutionStageOperationKind, actual_finality_mode: ResolutionStageFinalityMode }`
//!     - `UndeclaredEmittedOutputForm { member_id: ResolutionStageIdentifier, output_form: ResolutionStageOutputForm }`
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object builder `ResolutionStageAcceptanceParamsOverrides` (`Default`, holding `pub input_form: Option<ResolutionStageInputForm>`) and `build_resolution_stage_acceptance_params<'a>(declaration: &'a ResolutionStageMemberDeclaration, plan_parameters: &'a ResolutionStagePlanParameters, overrides: ResolutionStageAcceptanceParamsOverrides) -> ResolutionStageAcceptanceParams<'a>` taking the handed borrows ahead of `overrides` in field order (reusing upstream builders from [`crate::declaration`] rather than re-authoring foreign builders, with zero enum builder on `ResolutionStageCompositionRefusal`).
//!   - Standalone function mock `mock_admit_resolution_stage_composition(params: ResolutionStageAcceptanceParams<'_>) -> ResolutionStageAcceptanceReturn` implementing `AdmitResolutionStageCompositionFn` with identical signature, identical return type, and zero extra parameters.
//!
//! Branches (`admit_resolution_stage_composition`):
//! - `BRANCH-ACCEPT-UNSUPPORTED-OPERATING-MODE`: Condition: `!params.declaration.supported_operating_modes().contains(&params.plan_parameters.operating_mode())`.
//!   Decision: refuses plan composition when the selected member declaration does not declare support for the planned `ResolutionOperatingMode` (`DefaultHedged` or `CacheOnly`; `IC-05`, `SI-20`).
//!   Dependency: `ResolutionStageMemberDeclaration::supported_operating_modes`, `ResolutionStageMemberDeclaration::member_id`, and `ResolutionStagePlanParameters::operating_mode`.
//!   Outcome: returns `Err(ResolutionStageCompositionRefusal::UnsupportedOperatingMode { member_id, operating_mode })`.
//! - `BRANCH-ACCEPT-UNSUPPORTED-OPERATION-KIND`: Condition: `operating_mode` is supported by `params.declaration` and `!params.declaration.supported_operations().contains(&params.plan_parameters.operation_kind())`.
//!   Decision: refuses plan composition when the member declaration does not declare support for the planned `ResolutionStageOperationKind` (`IC-05`, `PR-03`, `PR-09`, `PR-10`, `PR-11`, `PR-12`).
//!   Dependency: `ResolutionStageMemberDeclaration::supported_operations`, `ResolutionStageMemberDeclaration::member_id`, and `ResolutionStagePlanParameters::operation_kind`.
//!   Outcome: returns `Err(ResolutionStageCompositionRefusal::UnsupportedOperationKind { member_id, operation_kind })`.
//! - `BRANCH-ACCEPT-INPUT-FORM-OPERATION-MISMATCH`: Condition: operating mode and operation kind are supported and `params.input_form.operation_kind() != params.plan_parameters.operation_kind()`.
//!   Decision: refuses an input form descriptor whose owning operation disagrees with the stage's planned `ResolutionStageOperationKind` (`IC-05`).
//!   Dependency: `ResolutionStageInputForm::operation_kind`, `ResolutionStageInputForm::input_slot`, and `ResolutionStagePlanParameters::operation_kind`.
//!   Outcome: returns `Err(ResolutionStageCompositionRefusal::InputFormOperationMismatch { expected_operation, actual_operation, input_slot })`.
//! - `BRANCH-ACCEPT-INPUT-FORM-OPERATING-MODE-MISMATCH`: Condition: input form matches `operation_kind` and `params.input_form.required_operating_mode() != params.plan_parameters.operating_mode()`.
//!   Decision: refuses an input form descriptor requiring a different `ResolutionOperatingMode` (including `ResolvePackageHedged` under `CacheOnly`, `ResolvePackageCacheOnly` under `DefaultHedged`, or `EvaluateIndependenceHealth` with mismatched `operating_mode`; `IC-05`, `SI-20`).
//!   Dependency: `ResolutionStageInputForm::required_operating_mode`, `ResolutionStageInputForm::input_slot`, and `ResolutionStagePlanParameters::operating_mode`.
//!   Outcome: returns `Err(ResolutionStageCompositionRefusal::InputFormOperatingModeMismatch { expected_mode, required_mode, input_slot })`.
//! - `BRANCH-ACCEPT-UNACCEPTED-INPUT-FORM`: Condition: input form matches planned operation and operating mode and `!params.declaration.accepted_input_forms().contains(&params.input_form)`.
//!   Decision: fails closed when the member declaration does not admit `params.input_form` (`IC-05`).
//!   Dependency: `ResolutionStageMemberDeclaration::accepted_input_forms`, `ResolutionStageMemberDeclaration::member_id`, and `ResolutionStageInputForm::input_slot`.
//!   Outcome: returns `Err(ResolutionStageCompositionRefusal::UnacceptedInputForm { member_id, input_slot, input_form: params.input_form })`.
//! - `BRANCH-ACCEPT-MISSING-REQUIRED-INNER-FAMILY-SLOT`:
//!   Condition: input form is accepted by `params.declaration` and any `ResolutionInnerFamilySlot` required for `(operating_mode, operation_kind)` is absent from `params.declaration.inner_family_slots()`.
//!   Required slots are `{Cas, Ingest, Storage, Clock}` for `ResolvePackage` or `EvaluateIndependenceHealth` in `CacheOnly` (`SI-20`, `PR-06`, `PR-08`, `SI-13`); all twelve `ResolutionInnerFamilySlot::ALL` slots for `ResolvePackage` in `DefaultHedged` (`PR-03`, `PR-06`–`PR-08`); `{Chain, ConsumptionStage, Transport, Discovery, Storage, Clock}` for `SynthesizeOutagePackument` (`PR-09`); `{Chain, Submission, Custody, Storage, Clock, IdempotencyStore}` for `EnqueueGrantRequestBatch` (`PR-10`, `LC-12`); `{Chain, Transport, Discovery, SeedHost, Storage, Clock, IdempotencyStore}` for `PrefetchSetMatch` (`PR-11`); and `{Cas, Ingest, Chain, Transport, SeedHost, Custody, Storage, Clock, IdempotencyStore}` for `EvaluateIndependenceHealth` in `DefaultHedged` (`PR-12`, `SI-13`).
//!   Decision: scans required slots in ascending `ResolutionInnerFamilySlot` order for deterministic refusal reporting and rejects any member declaration missing a required inner family slot; in `CacheOnly` mode the declaration may hold its full dual-mode slot superset while acceptance requires only `ResolutionInnerFamilySlot::is_admitted_in_mode(CacheOnly)` slots (`IC-05`, `SI-20`).
//!   Dependency: `ResolutionStageMemberDeclaration::inner_family_slots` and `ResolutionInnerFamilySlot::is_admitted_in_mode`.
//!   Outcome: returns `Err(ResolutionStageCompositionRefusal::MissingRequiredInnerFamilySlot { member_id, operating_mode, operation_kind, missing_slot })`.
//! - `BRANCH-ACCEPT-MISSING-REQUIRED-CROSS-SLOT-RELATION`:
//!   Condition: required inner family slots are declared and any `ResolutionCrossSlotRelation` required for `(operating_mode, operation_kind)` is absent from `params.declaration.required_cross_slot_relations()`.
//!   Required relations are `CacheOnlyZeroRemoteTraffic` in `CacheOnly`; `UniversalCtMerkle512AssetRoot` across all operations; `StrictFiveStageSourceOrder`, `CiphertextRequiresAuthenticatedDecryption`, and `CompatibilityStatementSuiteAlignment` on `ResolvePackage` in `DefaultHedged`; `CiphertextRequiresAuthenticatedDecryption` and `CompatibilityStatementSuiteAlignment` on `SynthesizeOutagePackument`; `OpenGrantRequestConfersZeroAuthorization` and `PrincipalAndSignedIntentFormMatch` on `EnqueueGrantRequestBatch`; `SetMatchGrantedParameterSetAlignment` on `PrefetchSetMatch`; `ActiveEndToEndHealthProbeRequired` on `EvaluateIndependenceHealth`; and `CompensableFinalityWhenRefusalFollowsEffect` on every irreversible operation (`ResolvePackage`, `EnqueueGrantRequestBatch`, `PrefetchSetMatch`).
//!   Decision: scans required relations in ascending `ResolutionCrossSlotRelation` order for deterministic refusal reporting and rejects any member declaration omitting a mandatory cross-slot invariant (`IC-05`, `PR-03`, `PR-06`–`PR-12`, `LC-12`, `SI-13`, `SI-20`).
//!   Dependency: `ResolutionStageMemberDeclaration::required_cross_slot_relations` and `ResolutionStageOperationKind::performs_irreversible_effect`.
//!   Outcome: returns `Err(ResolutionStageCompositionRefusal::MissingRequiredCrossSlotRelation { member_id, operating_mode, operation_kind, missing_relation })`.
//! - `BRANCH-ACCEPT-FINALITY-AND-CRASH-REPETITION-REFUSED`:
//!   Condition: required inner slots and cross-slot relations are declared and any finality or crash-repetition invariant fails:
//!   `!params.declaration.supported_finality_modes().contains(&params.plan_parameters.finality_mode())`; `params.input_form.declared_finality_mode()` is `Some(slot_finality_mode)` disagreeing with `params.plan_parameters.finality_mode()`; `operation_kind.performs_irreversible_effect()` is `true` while `!params.declaration.performs_irreversible_side_effect()`; `operation_kind.requires_reconciliation_on_lease_lapse()` is `true` (`EnqueueGrantRequestBatch` or `PrefetchSetMatch`) while `params.declaration.crash_repetition_policy() != ResolutionCrashRepetitionPolicy::LeaseFencedReconcileOnLapse`; or `operation_kind.performs_irreversible_effect()`, `params.declaration.can_raise_post_admission_refusal()`, and `params.declaration.refusal_can_follow_own_effect()` are all `true` while `params.plan_parameters.finality_mode() != ResolutionStageFinalityMode::Compensable`.
//!   Decision: enforces finality-mode support, slot/plan finality agreement, honest irreversible-effect declaration, lease-fenced crash reconciliation on write-path `EnqueueGrantRequestBatch` and `PrefetchSetMatch`, and mandatory `Compensable` finality whenever an irreversible operation can raise a refusal after its own effect while admitting `Resumable` on read-only operations (`SynthesizeOutagePackument`, `EvaluateIndependenceHealth`) and on irreversible declarations where refusal cannot follow the member's own effect (`IC-05`).
//!   Dependency: `ResolutionStageMemberDeclaration::supported_finality_modes`, `performs_irreversible_side_effect`, `crash_repetition_policy`, `can_raise_post_admission_refusal`, `refusal_can_follow_own_effect`, `ResolutionStageInputForm::declared_finality_mode`, `ResolutionStagePlanParameters::finality_mode`, `ResolutionStageOperationKind::performs_irreversible_effect`, and `ResolutionStageOperationKind::requires_reconciliation_on_lease_lapse`.
//!   Outcome: returns `Err(ResolutionStageCompositionRefusal)` carrying `UnsupportedFinalityMode`, `InputFormFinalityModeMismatch`, `IrreversibleEffectDeclarationMismatch`, `IncompatibleCrashRepetitionPolicy`, or `CompensableFinalityRequiredAfterEffect`.
//! - `BRANCH-ACCEPT-CONSENT-REQUIRED-FOR-OPERATION`: Condition: finality and crash-repetition invariants hold and either `operation_kind == ResolutionStageOperationKind::EnqueueGrantRequestBatch` while `!params.plan_parameters.consent_state().automatic_grant_requests_consented()`, or `operation_kind == ResolutionStageOperationKind::PrefetchSetMatch` while `!params.plan_parameters.consent_state().ciphertext_prefetch_consented()`.
//!   Decision: enforces `SI-20` explicit consent gates (backed by mandatory first-run ~2x disk and bandwidth doubling disclosure on `ResolutionConsentState`) before admitting automatic batched grant requests (`PR-10`, `LC-12`) or background ciphertext prefetch (`PR-11`).
//!   Dependency: `ResolutionStagePlanParameters::consent_state`, `ResolutionConsentState::automatic_grant_requests_consented`, and `ResolutionConsentState::ciphertext_prefetch_consented`.
//!   Outcome: returns `Err(ResolutionStageCompositionRefusal::ConsentRequiredForOperation { operating_mode, operation_kind })`.
//! - `BRANCH-ACCEPT-CACHE-ONLY-PACKAGE-DESCRIPTOR-REFUSED`: Condition: `params.input_form` is `ResolutionStageInputForm::ResolvePackageCacheOnly { plaintext_root_form }` and `plaintext_root_form` is not `MerkleRootForm::PlaintextPublic { .. }`.
//!   Decision: enforces `UniversalCtMerkle512AssetRoot` (`PR-06`, `PR-08`, `SI-20`) requiring cache-only plaintext CAS resolution to bind a universal `Public` `CT-MERKLE-512-4K-V1` plaintext root form descriptor.
//!   Dependency: exhaustive `match` over `MerkleRootForm` from [`protocol_products::merkle_commitment`].
//!   Outcome: returns `Err(ResolutionStageCompositionRefusal::CrossSlotRelationViolation { relation: ResolutionCrossSlotRelation::UniversalCtMerkle512AssetRoot, input_slot: ResolutionStageInputSlot::PackageRequest })`.
//! - `BRANCH-ACCEPT-HEDGED-PACKAGE-DESCRIPTOR-REFUSED`:
//!   Condition: `params.input_form` is `ResolutionStageInputForm::ResolvePackageHedged { commitment_scheme, statement_form, hash_card_form, principal_form }` and any cross-slot suite, release-set, chain-namespace, or disclosure relation fails:
//!   `plan_parameters.admitted_release_set_form()` is `Some(release_set_form)` with `!release_set_form.admits_statement_form(statement_form)`; `plan_parameters.grant_batch_policy()` is `Some(grant_policy)` whose `caip2_namespace()` disagrees with `principal_form` (`Eip155` requires `EvmBytes20`, `ChainPq` requires `ProtocolBytes64`);
//!   `statement_form.uses_lattice_algebra()` is `true` with `commitment_scheme == CommitmentSchemeId::Blake3Bao1k`; `statement_form == CompatibilityStatementFormDescriptor::ClassicalPairingLaunch` with `principal_form == PrincipalIdFormDescriptor::ProtocolBytes64`; `hash_card_form == DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential` with `principal_form != PrincipalIdFormDescriptor::ProtocolBytes64` or `!statement_form.uses_lattice_algebra()`; or `hash_card_form == DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic` with `statement_form == CompatibilityStatementFormDescriptor::HybridDualCombiner` (whose `AlternativeDDualEntitlement` suite requires `Entitlement` rather than `Asset` scope).
//!   Decision: enforces `IC-05` release-set admission, chain-namespace principal-width parity, Option H1 post-quantum commitment-scheme binding, confidential `Chain_PQ` lattice disclosure, and First Finder `Asset`-scope escrow alignment ahead of hedged package resolution (`PR-03`, `PR-06`–`PR-08`).
//!   Dependency: `ReleaseCompatibilitySetFormDescriptor::admits_statement_form` and `CompatibilityStatementFormDescriptor::uses_lattice_algebra` from [`protocol_products::compatibility_suite`], `ResolutionGrantRequestBatchPolicy::caip2_namespace`, and exhaustive matches over `Caip2ChainNamespace`, `PrincipalIdFormDescriptor`, `CommitmentSchemeId`, `CompatibilityStatementFormDescriptor`, and `DeploymentHashCardFormDescriptor`.
//!   Outcome: returns `Err(ResolutionStageCompositionRefusal)` carrying `ReleaseSetStatementFormIncompatible`, `ChainNamespacePrincipalMismatch`, or `CrossSlotRelationViolation { relation: ResolutionCrossSlotRelation::CompatibilityStatementSuiteAlignment, input_slot: ResolutionStageInputSlot::PackageRequest }`.
//! - `BRANCH-ACCEPT-OUTAGE-PACKUMENT-DESCRIPTOR-REFUSED`: Condition: `params.input_form` is `ResolutionStageInputForm::SynthesizeOutagePackument { commitment_scheme, hash_card_form, principal_form }` and either `plan_parameters.grant_batch_policy()` is `Some(grant_policy)` whose `caip2_namespace()` disagrees with `principal_form` (`Eip155` requires `EvmBytes20`, `ChainPq` requires `ProtocolBytes64`); `principal_form == PrincipalIdFormDescriptor::ProtocolBytes64` with `commitment_scheme == CommitmentSchemeId::Blake3Bao1k`; or `hash_card_form == DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential` with `principal_form != PrincipalIdFormDescriptor::ProtocolBytes64` or `commitment_scheme != CommitmentSchemeId::CtMerkle512_4kV1`.
//!   Decision: enforces `IC-05` and `PR-09` chain-namespace principal alignment, `Chain_PQ` post-quantum commitment-scheme alignment, and confidential-disclosure post-quantum constraints ahead of zero-metadata-store outage packument synthesis.
//!   Dependency: `ResolutionGrantRequestBatchPolicy::caip2_namespace` and exhaustive matches over `Caip2ChainNamespace`, `PrincipalIdFormDescriptor`, `CommitmentSchemeId`, and `DeploymentHashCardFormDescriptor`.
//!   Outcome: returns `Err(ResolutionStageCompositionRefusal)` carrying `ChainNamespacePrincipalMismatch` or `CrossSlotRelationViolation { relation: ResolutionCrossSlotRelation::CompatibilityStatementSuiteAlignment, input_slot: ResolutionStageInputSlot::OutageAliasQuery }`.
//! - `BRANCH-ACCEPT-GRANT-BATCH-DESCRIPTOR-REFUSED`: Condition: `params.input_form` is `ResolutionStageInputForm::EnqueueGrantRequestBatch { principal_form, signed_intent_form, caip2_namespace, finality_mode: _ }` and either `signed_intent_form.principal_form() != principal_form`, `signed_intent_form.caip2_namespace() != caip2_namespace`, or `plan_parameters.grant_batch_policy()` is `Some(grant_policy)` with `grant_policy.caip2_namespace() != caip2_namespace`.
//!   Decision: enforces `PrincipalAndSignedIntentFormMatch` (`PR-10`, `LC-12`, `IC-05`) requiring exact agreement across principal width, `SignedIntentFormDescriptor`, slot `Caip2ChainNamespace`, and the plan's `ResolutionGrantRequestBatchPolicy` namespace (`eip155` with `EvmEip712` and `EvmBytes20`; `chainpq` with `PqNativeMlDsa87` and `ProtocolBytes64`).
//!   Dependency: `SignedIntentFormDescriptor::principal_form` and `SignedIntentFormDescriptor::caip2_namespace` from [`protocol_products::intent_and_voucher_forms`], and `ResolutionGrantRequestBatchPolicy::caip2_namespace`.
//!   Outcome: returns `Err(ResolutionStageCompositionRefusal::CrossSlotRelationViolation { relation: ResolutionCrossSlotRelation::PrincipalAndSignedIntentFormMatch, input_slot: ResolutionStageInputSlot::GrantRequestBatch })` or `Err(ResolutionStageCompositionRefusal::GrantBatchNamespaceMismatch { policy_namespace, input_namespace })`.
//! - `BRANCH-ACCEPT-PREFETCH-SET-MATCH-DESCRIPTOR-REFUSED`: Condition: `params.input_form` is `ResolutionStageInputForm::PrefetchSetMatch { commitment_scheme, locator_kind: _, credential_form, finality_mode: _ }` and any `SET_MATCH` suite relation fails: `credential_form.capability_choice().uses_lattice_algebra()` is `true` with `commitment_scheme == CommitmentSchemeId::Blake3Bao1k`; `plan_parameters.admitted_release_set_form()` is `Some(release_set_form)` with `!release_set_form.admits_statement_form(CompatibilityStatementFormDescriptor::from_capability_choice(credential_form.capability_choice()))`; or `plan_parameters.grant_batch_policy()` is `Some(grant_policy)` with `grant_policy.caip2_namespace() == Caip2ChainNamespace::ChainPq` and `!credential_form.capability_choice().uses_lattice_algebra()`.
//!   Decision: enforces `SetMatchGrantedParameterSetAlignment` (`PR-11`, `IC-05`) requiring commitment-scheme, release-set, and chain-stage alignment for the prefetched deployment's `CredentialForm` (independent of `SwarmLocatorKind` transport encoding).
//!   Dependency: `CredentialForm::capability_choice` and `AlgebraicCapabilityChoice::uses_lattice_algebra` from [`protocol_products::credential_forms`], `CompatibilityStatementFormDescriptor::from_capability_choice` and `ReleaseCompatibilitySetFormDescriptor::admits_statement_form` from [`protocol_products::compatibility_suite`], and `ResolutionGrantRequestBatchPolicy::caip2_namespace`.
//!   Outcome: returns `Err(ResolutionStageCompositionRefusal)` carrying `ReleaseSetStatementFormIncompatible` or `CrossSlotRelationViolation { relation: ResolutionCrossSlotRelation::SetMatchGrantedParameterSetAlignment, input_slot: ResolutionStageInputSlot::SetMatchPrefetch }`.
//! - `BRANCH-ACCEPT-HEALTH-CACHE-ONLY-CUSTODY-REFUSED`: Condition: `params.input_form` is `ResolutionStageInputForm::EvaluateIndependenceHealth { operating_mode: ResolutionOperatingMode::CacheOnly, tls_profile_form: _, secret_custody_class: SecretCustodyClass::CustodyProtected }`.
//!   Decision: enforces `CacheOnlyZeroRemoteTraffic` (`SI-20`, `PR-12`, `SI-13`) refusing custody-protected key probes in `PCN-CACHE-ONLY-MODE` where no chain identity or persistent custody key material exists (while admitting both `TlsProfileDescriptorFormDescriptor` variants and both `SecretCustodyClass` variants in `DefaultHedged`).
//!   Dependency: exhaustive `match` over `ResolutionOperatingMode`, `TlsProfileDescriptorFormDescriptor` from [`protocol_products::key_commitment`], and `SecretCustodyClass` from [`boundary_wrappers::secret_wrapper`].
//!   Outcome: returns `Err(ResolutionStageCompositionRefusal::CrossSlotRelationViolation { relation: ResolutionCrossSlotRelation::CacheOnlyZeroRemoteTraffic, input_slot: ResolutionStageInputSlot::HealthProbeQuery })`.
//! - `BRANCH-ACCEPT-UNDECLARED-EMITTED-OUTPUT-FORM`: Condition: all declaration, mode, operation, input-form, inner-slot, cross-slot, finality, consent, and descriptor-relation checks pass, the deterministic `ResolutionStageOutputForm` is computed from `(params.input_form, params.plan_parameters)`, and `!params.declaration.emitted_output_forms().contains(&output_form)`.
//!   Decision: fails closed when the member declaration does not declare the computed output form in `emitted_output_forms` (`IC-05`).
//!   Dependency: `ResolutionStageMemberDeclaration::emitted_output_forms` and `ResolutionStageMemberDeclaration::member_id`.
//!   Outcome: returns `Err(ResolutionStageCompositionRefusal::UndeclaredEmittedOutputForm { member_id, output_form })`.
//! - `BRANCH-ACCEPT-ADMITTED-OUTPUT-FORM`: Condition: every declaration, mode, operation, input-form, inner-slot, cross-slot, finality, consent, descriptor-relation, and emitted-output-form check succeeds.
//!   Decision: computes and admits the exact inherited `ResolutionStageOutputForm` strictly from `params.input_form` and `params.plan_parameters` with zero runtime payload reads (`ResolvePackageCacheOnly` to `ResolvedPackageCacheOnly`; `ResolvePackageHedged` to `ResolvedPackageHedged` with `non_blocking_upstream_serve: plan_parameters.hedge_policy().non_blocking_upstream_serve()`; `SynthesizeOutagePackument` to `SynthesizedOutagePackument` with `dist_tags_best_effort: true`; `EnqueueGrantRequestBatch` to `EnqueuedGrantRequestBatch` with `open_request_authorizes_nothing: true`; `PrefetchSetMatch` to `PrefetchedSetMatch`; `EvaluateIndependenceHealth` to `EvaluatedIndependenceHealth` with `active_probe_verified: true`).
//!   Dependency: `ResolutionStageMemberDeclaration::emitted_output_forms` and `ResolutionHedgeDeadlinePolicy::non_blocking_upstream_serve`.
//!   Outcome: returns `Ok(output_form)` directly with zero per-function return wrapper (`IC-05`, `PR-03`, `PR-06`–`PR-12`, `LC-12`, `SI-13`, `SI-20`).
//!
//! Branches (`ResolutionStageCompositionRefusal::fmt` for `std::fmt::Display` and `std::error::Error::source`):
//! - `BRANCH-COMPOSITION-REFUSAL-DISPLAY-AND-SOURCE`: Condition: any `ResolutionStageCompositionRefusal` variant is formatted via `std::fmt::Display` or inspected via `std::error::Error::source`.
//!   Decision: exhaustive `match` renders a secret-free diagnostic strictly from closed identifiers' canonical `name()` spellings and form-descriptor summaries without reading payload or secret bytes, and `source()` returns `None` across every variant because every composition refusal originates directly in `acceptance` with zero wrapped inner error.
//!   Dependency: closed identifier `name()` helpers and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes secret-free diagnostic text returning `std::fmt::Result`, or returns `None` from `std::error::Error::source`.

mod checks;
mod checks_descriptors;
mod error_fmt;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_descriptor_batch_prefetch_health;
#[cfg(test)]
mod test_descriptor_relations;
#[cfg(test)]
mod test_finality_and_consent;
#[cfg(test)]
mod test_refusal_display;
#[cfg(test)]
mod test_slots_and_relations;

pub use interface::{
    AdmitResolutionStageCompositionFn, ResolutionStageAcceptanceParams,
    ResolutionStageAcceptanceReturn, ResolutionStageCompositionRefusal,
};
#[cfg(any(test, feature = "test-support"))]
pub use mock::{
    ResolutionStageAcceptanceParamsOverrides, build_resolution_stage_acceptance_params,
    mock_admit_resolution_stage_composition,
};

/// Pure pre-run DAG fold and on-receipt pre-decode acceptance function checking member declarations, validated plan parameters, and closed bounded form descriptors with zero runtime payload reads (`IC-05`, `PR-03`, `PR-06` to `PR-12`, `LC-12`, `SI-13`, `SI-20`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05, PR-12, SI-13, SI-20, BRANCH-ACCEPT-ADMITTED-OUTPUT-FORM, BRANCH-ACCEPT-HEALTH-CACHE-ONLY-CUSTODY-REFUSED, BRANCH-COMPOSITION-REFUSAL-DISPLAY-AND-SOURCE
/// // Contract: admit_resolution_stage_composition admits an aligned CacheOnly EvaluateIndependenceHealth form with MemoryOnly custody and refuses CustodyProtected in CacheOnly with CacheOnlyZeroRemoteTraffic whose Display is non-empty and Error::source() is None.
/// // Arrange: canonical HedgedResolution declaration, CacheOnly EvaluateIndependenceHealth plan parameters, and both MemoryOnly and CustodyProtected input forms.
/// // Act: invoke admit_resolution_stage_composition on both input forms.
/// // Assert: MemoryOnly returns Ok(EvaluatedIndependenceHealth { operating_mode: CacheOnly, active_probe_verified: true }) and CustodyProtected returns Err(CrossSlotRelationViolation { relation: CacheOnlyZeroRemoteTraffic, input_slot: HealthProbeQuery }) with non-empty Display and source() == None.
/// use std::collections::BTreeSet;
/// use std::error::Error;
///
/// use boundary_wrappers::secret_wrapper::SecretCustodyClass;
/// use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;
/// use resolution_stage_port::acceptance::{
///     ResolutionStageAcceptanceParams, ResolutionStageCompositionRefusal,
///     admit_resolution_stage_composition,
/// };
/// use resolution_stage_port::declaration::{
///     HealthProbeComponent, ResolutionConsentState, ResolutionConsentStateConstructorParams,
///     ResolutionCrossSlotRelation, ResolutionHealthProbePolicy,
///     ResolutionHealthProbePolicyConstructorParams, ResolutionHedgeDeadlinePolicy,
///     ResolutionHedgeDeadlinePolicyConstructorParams, ResolutionOperatingMode,
///     ResolutionStageFinalityMode, ResolutionStageIdentifier, ResolutionStageInputForm,
///     ResolutionStageInputSlot, ResolutionStageMemberDeclaration, ResolutionStageOperationKind,
///     ResolutionStageOutputForm, ResolutionStagePlanParameters,
///     ResolutionStagePlanParametersConstructorParams,
/// };
///
/// // Arrange
/// let declaration =
///     ResolutionStageMemberDeclaration::for_member(ResolutionStageIdentifier::HedgedResolution);
/// let plan_parameters = ResolutionStagePlanParameters::try_new(
///     ResolutionStagePlanParametersConstructorParams {
///         operating_mode: ResolutionOperatingMode::CacheOnly,
///         operation_kind: ResolutionStageOperationKind::EvaluateIndependenceHealth,
///         consent_state: ResolutionConsentState::try_new(
///             ResolutionConsentStateConstructorParams {
///                 operating_mode: ResolutionOperatingMode::CacheOnly,
///                 automatic_grant_requests_consented: false,
///                 ciphertext_prefetch_consented: false,
///                 first_run_doubling_disclosed: false,
///             },
///         )?,
///         hedge_policy: ResolutionHedgeDeadlinePolicy::try_new(
///             ResolutionHedgeDeadlinePolicyConstructorParams {
///                 operating_mode: ResolutionOperatingMode::CacheOnly,
///                 hedge_delay_millis: 150,
///                 bounded_grant_wait_millis: 5_000,
///                 source_sequence: ResolutionOperatingMode::CacheOnly
///                     .canonical_source_sequence()
///                     .to_vec(),
///                 non_blocking_upstream_serve: true,
///             },
///         )?,
///         grant_batch_policy: None,
///         prefetch_policy: None,
///         health_probe_policy: ResolutionHealthProbePolicy::try_new(
///             ResolutionHealthProbePolicyConstructorParams {
///                 operating_mode: ResolutionOperatingMode::CacheOnly,
///                 probe_deadline_millis: 2_000,
///                 required_components: BTreeSet::from([
///                     HealthProbeComponent::PlaintextCas,
///                     HealthProbeComponent::IngestEndpoint,
///                 ]),
///             },
///         )?,
///         finality_mode: ResolutionStageFinalityMode::Resumable,
///         outage_packument_max_versions: 64,
///         admitted_release_set_form: None,
///     },
/// )?;
///
/// // Act
/// let admitted = admit_resolution_stage_composition(ResolutionStageAcceptanceParams {
///     declaration: &declaration,
///     plan_parameters: &plan_parameters,
///     input_form: ResolutionStageInputForm::EvaluateIndependenceHealth {
///         operating_mode: ResolutionOperatingMode::CacheOnly,
///         tls_profile_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
///         secret_custody_class: SecretCustodyClass::MemoryOnly,
///     },
/// })?;
/// let refused = admit_resolution_stage_composition(ResolutionStageAcceptanceParams {
///     declaration: &declaration,
///     plan_parameters: &plan_parameters,
///     input_form: ResolutionStageInputForm::EvaluateIndependenceHealth {
///         operating_mode: ResolutionOperatingMode::CacheOnly,
///         tls_profile_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
///         secret_custody_class: SecretCustodyClass::CustodyProtected,
///     },
/// });
///
/// // Assert
/// assert_eq!(
///     admitted,
///     ResolutionStageOutputForm::EvaluatedIndependenceHealth {
///         operating_mode: ResolutionOperatingMode::CacheOnly,
///         active_probe_verified: true,
///     }
/// );
/// let expected_refusal = ResolutionStageCompositionRefusal::CrossSlotRelationViolation {
///     relation: ResolutionCrossSlotRelation::CacheOnlyZeroRemoteTraffic,
///     input_slot: ResolutionStageInputSlot::HealthProbeQuery,
/// };
/// assert_eq!(refused, Err(expected_refusal.clone()));
/// assert!(!expected_refusal.to_string().is_empty());
/// assert!(expected_refusal.source().is_none());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn admit_resolution_stage_composition(
    params: ResolutionStageAcceptanceParams<'_>,
) -> ResolutionStageAcceptanceReturn {
    checks::validate_declaration_and_slot_alignment(params)?;
    checks::validate_required_inner_family_slots(params)?;
    checks::validate_required_cross_slot_relations(params)?;
    checks::validate_finality_and_crash_repetition(params)?;
    checks::validate_consent_gates(params)?;
    let output_form = checks_descriptors::validate_and_compute_output_form(params)?;
    if !params
        .declaration
        .emitted_output_forms()
        .contains(&output_form)
    {
        return Err(
            ResolutionStageCompositionRefusal::UndeclaredEmittedOutputForm {
                member_id: params.declaration.member_id(),
                output_form,
            },
        );
    }
    Ok(output_form)
}
