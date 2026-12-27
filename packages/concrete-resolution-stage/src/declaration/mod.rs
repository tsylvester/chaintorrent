//! Static `ResolutionStageMemberDeclaration` for `ResolutionStageIdentifier::HedgedResolution` matching `ResolutionStageMemberDeclaration::for_member` across both operating modes, `5` operations, `134` input forms, `90` output forms, `10` cross-slot relations, all `12` `ResolutionInnerFamilySlot`s (including `ConsumptionStage`), `Compensable`/`Resumable` finality, and `LeaseFencedReconcileOnLapse`.
//!
//! Cross-references:
//! - Intra-package: [`crate::settings`]
//! - Shared products: [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::intent_and_voucher_forms`], [`protocol_products::compatibility_suite`]
//! - Owning family port: [`resolution_stage_port::declaration`]
//!
//! This declaration folder sits inside `concrete-resolution-stage` (an in-process write-path irreversible application plan-stage concrete carrying zero sibling-concrete dependencies, zero peer-stage dependencies, and zero `tracing` or `telemetry-capture` dependencies; it measures, stores, and reports zero durations).
//! It exposes the canonical concrete-independent static `ResolutionStageMemberDeclaration` for `ResolutionStageIdentifier::HedgedResolution`, verifies supplied declarations against that canonical member surface, projects validated `Settings` from [`crate::settings`] into `ResolutionStagePlanParameters`, derives mode-aligned inherited `ResolutionStageOutputForm` descriptors from admitted `ResolutionStageInputForm` descriptors without reading runtime payload values, and projects mode-admitted inner family slots and operations ahead of fold admission.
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
//! Architectural surface and owned types (with zero production `Default` trait implementations, zero wildcard match arms over closed sets, and zero runtime payload reads into form descriptors):
//! - Canonical member identity, cardinality, and finality constants matching `ResolutionStageMemberDeclaration::for_member(ResolutionStageIdentifier::HedgedResolution)` in [`resolution_stage_port::declaration`]:
//!   - `HEDGED_RESOLUTION_MEMBER_ID: ResolutionStageIdentifier = ResolutionStageIdentifier::HedgedResolution` identifying the single resolution-stage concrete member owned by `concrete-resolution-stage`.
//!   - `HEDGED_RESOLUTION_OPERATING_MODE_COUNT: usize = ResolutionOperatingMode::ALL.len()` (`2`: `DefaultHedged` and `CacheOnly`; `SI-20`).
//!   - `HEDGED_RESOLUTION_OPERATION_COUNT: usize = ResolutionStageOperationKind::ALL.len()` (`5`: `ResolvePackage`, `SynthesizeOutagePackument`, `EnqueueGrantRequestBatch`, `PrefetchSetMatch`, and `EvaluateIndependenceHealth`).
//!   - `HEDGED_RESOLUTION_ACCEPTED_INPUT_FORM_COUNT: usize = 134_usize`:
//!     - `2` `ResolvePackageCacheOnly { plaintext_root_form: MerkleRootForm::PlaintextPublic { codec_kind } }` forms across `MerkleCodecKind::ALL` from [`protocol_products::merkle_commitment`] (`SI-20`, `PR-06`, `PR-08`).
//!     - `48` `ResolvePackageHedged { commitment_scheme, statement_form, hash_card_form, principal_form }` forms across `CommitmentSchemeId::ALL` (`2`), `CompatibilityStatementFormDescriptor::ALL` (`3`) and `DeploymentHashCardFormDescriptor::ALL` (`4`) from [`protocol_products::compatibility_suite`], and `PrincipalIdFormDescriptor::ALL` (`2`) from [`protocol_products::deployment_identity`] (`IC-05`, `PR-03`, `PR-06`–`PR-08`).
//!     - `16` `SynthesizeOutagePackument { commitment_scheme, hash_card_form, principal_form }` forms across `CommitmentSchemeId::ALL` (`2`), `DeploymentHashCardFormDescriptor::ALL` (`4`), and `PrincipalIdFormDescriptor::ALL` (`2`) (`PR-09`).
//!     - `4` namespace-aligned `EnqueueGrantRequestBatch { principal_form, signed_intent_form, caip2_namespace, finality_mode }` forms across `(EvmBytes20, EvmEip712, Eip155)` and `(ProtocolBytes64, PqNativeMlDsa87, ChainPq)` over [`protocol_products::deployment_identity`] and [`protocol_products::intent_and_voucher_forms`] paired with `ResolutionStageFinalityMode::ALL` (`2`), binding single-use `SignedIntentProduct` custody over [`boundary_wrappers::single_use_wrapper`] (`PR-10`, `LC-12`).
//!     - `56` `PrefetchSetMatch { commitment_scheme, locator_kind, credential_form, finality_mode }` forms across `CommitmentSchemeId::ALL` (`2`), `SwarmLocatorKind::ALL` (`2`) from [`protocol_products::swarm_locators`], `CredentialForm::ALL` (`7`) from [`protocol_products::credential_forms`], and `ResolutionStageFinalityMode::ALL` (`2`) (`PR-11`).
//!     - `8` `EvaluateIndependenceHealth { operating_mode, tls_profile_form, secret_custody_class }` forms across `ResolutionOperatingMode::ALL` (`2`), `TlsProfileDescriptorFormDescriptor::ALL` (`2`) from [`protocol_products::key_commitment`], and `SecretCustodyClass::ALL` (`2`) from [`boundary_wrappers::secret_wrapper`] (`PR-12`, `SI-13`, `SI-20`).
//!   - `HEDGED_RESOLUTION_EMITTED_OUTPUT_FORM_COUNT: usize = 90_usize`:
//!     - `2` `ResolvedPackageCacheOnly { plaintext_root_form: MerkleRootForm::PlaintextPublic { codec_kind } }` forms across `MerkleCodecKind::ALL`.
//!     - `24` `ResolvedPackageHedged { commitment_scheme, statement_form, hash_card_form, non_blocking_upstream_serve: true }` forms across `CommitmentSchemeId::ALL` (`2`), `CompatibilityStatementFormDescriptor::ALL` (`3`), and `DeploymentHashCardFormDescriptor::ALL` (`4`) (`PR-08`).
//!     - `2` `SynthesizedOutagePackument { commitment_scheme, dist_tags_best_effort: true }` forms across `CommitmentSchemeId::ALL` (`2`) (`PR-09`).
//!     - `4` namespace-aligned `EnqueuedGrantRequestBatch { principal_form, caip2_namespace, finality_mode, open_request_authorizes_nothing: true }` forms across `(EvmBytes20, Eip155)` and `(ProtocolBytes64, ChainPq)` paired with `ResolutionStageFinalityMode::ALL` (`2`) (`PR-10`, `LC-12`).
//!     - `56` `PrefetchedSetMatch { commitment_scheme, locator_kind, credential_form, finality_mode }` forms across `CommitmentSchemeId::ALL` (`2`), `SwarmLocatorKind::ALL` (`2`), `CredentialForm::ALL` (`7`), and `ResolutionStageFinalityMode::ALL` (`2`) (`PR-11`).
//!     - `2` `EvaluatedIndependenceHealth { operating_mode, active_probe_verified: true }` forms across `ResolutionOperatingMode::ALL` (`2`) (`PR-12`, `SI-13`).
//!   - `HEDGED_RESOLUTION_CROSS_SLOT_RELATION_COUNT: usize = ResolutionCrossSlotRelation::ALL.len()` (`10`: all `ResolutionCrossSlotRelation::ALL` relations enforcing `CacheOnlyZeroRemoteTraffic`, `StrictFiveStageSourceOrder`, `UniversalCtMerkle512AssetRoot`, `CiphertextRequiresAuthenticatedDecryption`, `OpenGrantRequestConfersZeroAuthorization`, `PrincipalAndSignedIntentFormMatch`, `CompatibilityStatementSuiteAlignment`, `SetMatchGrantedParameterSetAlignment`, `ActiveEndToEndHealthProbeRequired`, and `CompensableFinalityWhenRefusalFollowsEffect`).
//!   - `HEDGED_RESOLUTION_INNER_FAMILY_SLOT_COUNT: usize = ResolutionInnerFamilySlot::ALL.len()` (`12`: `Cas`, `Ingest`, `ConsumptionStage`, `Chain`, `Submission`, `Transport`, `Discovery`, `SeedHost`, `Custody`, `Storage`, `Clock`, and `IdempotencyStore`).
//!   - `HEDGED_RESOLUTION_CACHE_ONLY_INNER_FAMILY_SLOT_COUNT: usize = 4_usize` (`Cas`, `Ingest`, `Storage`, and `Clock` alone under `SI-20`).
//!   - `HEDGED_RESOLUTION_CACHE_ONLY_OPERATION_COUNT: usize = 2_usize` (`ResolvePackage` and `EvaluateIndependenceHealth` alone under `SI-20`).
//!   - `HEDGED_RESOLUTION_FINALITY_MODE_COUNT: usize = ResolutionStageFinalityMode::ALL.len()` (`2`: `Compensable` and `Resumable`, with `Compensable` mandatory whenever a post-effect refusal can follow an irreversible effect).
//!   - `HEDGED_RESOLUTION_CRASH_REPETITION_POLICY: ResolutionCrashRepetitionPolicy = ResolutionCrashRepetitionPolicy::LeaseFencedReconcileOnLapse` (binding `FencingToken`, `ExecutionStageIdempotencyKey`, `InputFingerprint`, and `SettlementOutcomeRecordVersion` lease-fenced reconciliation over [`boundary_wrappers::idempotency_primitives`] for `EnqueueGrantRequestBatch` and `PrefetchSetMatch`).
//!   - `HEDGED_RESOLUTION_PERFORMS_IRREVERSIBLE_SIDE_EFFECT: bool = true`, `HEDGED_RESOLUTION_CAN_RAISE_POST_ADMISSION_REFUSAL: bool = true`, and `HEDGED_RESOLUTION_REFUSAL_CAN_FOLLOW_OWN_EFFECT: bool = true`.
//! - Typed parameter structs (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, zero production `Default` trait implementation):
//!   - `PlanParametersFromSettingsParams<'a> { pub settings: &'a Settings, pub operation_kind: ResolutionStageOperationKind, pub finality_mode: ResolutionStageFinalityMode, pub admitted_release_set_form: Option<ReleaseCompatibilitySetFormDescriptor> }`.
//!   - `DeriveOutputFormParams<'a> { pub settings: &'a Settings, pub input_form: ResolutionStageInputForm }`.
//! - Named return aliases and standalone function signature aliases:
//!   - `MemberDeclarationConformanceReturn = Result<(), HedgedResolutionDeclarationError>`.
//!   - `PlanParametersFromSettingsReturn = Result<ResolutionStagePlanParameters, HedgedResolutionDeclarationError>`.
//!   - `DeriveOutputFormReturn = Result<ResolutionStageOutputForm, HedgedResolutionDeclarationError>`.
//!   - `HedgedResolutionMemberDeclarationFn = fn() -> ResolutionStageMemberDeclaration`.
//!   - `VerifyMemberDeclarationConformanceFn = fn(&ResolutionStageMemberDeclaration) -> MemberDeclarationConformanceReturn`.
//!   - `BuildPlanParametersFromSettingsFn = fn(PlanParametersFromSettingsParams<'_>) -> PlanParametersFromSettingsReturn`.
//!   - `DeriveOutputFormForInputFn = fn(DeriveOutputFormParams<'_>) -> DeriveOutputFormReturn`.
//!   - `ActiveInnerFamilySlotsForSettingsFn = fn(&Settings) -> BTreeSet<ResolutionInnerFamilySlot>`.
//!   - `AdmittedOperationsForSettingsFn = fn(&Settings) -> BTreeSet<ResolutionStageOperationKind>`.
//! - Standalone public functions:
//!   - `hedged_resolution_member_declaration() -> ResolutionStageMemberDeclaration`.
//!   - `verify_member_declaration_conformance(declaration: &ResolutionStageMemberDeclaration) -> MemberDeclarationConformanceReturn`.
//!   - `build_plan_parameters_from_settings(params: PlanParametersFromSettingsParams<'_>) -> PlanParametersFromSettingsReturn`.
//!   - `derive_output_form_for_input(params: DeriveOutputFormParams<'_>) -> DeriveOutputFormReturn`.
//!   - `active_inner_family_slots_for_settings(settings: &Settings) -> BTreeSet<ResolutionInnerFamilySlot>`.
//!   - `admitted_operations_for_settings(settings: &Settings) -> BTreeSet<ResolutionStageOperationKind>`.
//! - Distinct pre-fold concrete declaration error `HedgedResolutionDeclarationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero raw secret bytes, distinct from `ResolutionSettingsError`, member runtime errors, and `ResolutionStageError`; `std::error::Error::source` returns `Some(inner)` solely on `DeclarationPolicy(inner)` and `None` on all leaf variants):
//!   - `DeclarationDoesNotMatchCanonicalMember`
//!   - `InputFormModeMismatch { settings_mode: ResolutionOperatingMode, form_required_mode: ResolutionOperatingMode }`
//!   - `InputFormNotAdmittedByMember { input_form: ResolutionStageInputForm }`
//!   - `HealthProbeCustodyClassMismatch { expected_custody_class: SecretCustodyClass, actual_custody_class: SecretCustodyClass }`
//!   - `DeclarationPolicy(ResolutionStageDeclarationError)`
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `<Type>Overrides` and `build_<type>` builders for `PlanParametersFromSettingsParams` (`PlanParametersFromSettingsParamsOverrides`, `build_plan_parameters_from_settings_params`, taking handed `&'a Settings` ahead of `overrides`) and `DeriveOutputFormParams` (`DeriveOutputFormParamsOverrides`, `build_derive_output_form_params`, taking handed `&'a Settings` ahead of `overrides`).
//!   - Standalone function mocks matching each `*Fn` signature alias: `mock_hedged_resolution_member_declaration`, `mock_verify_member_declaration_conformance`, `mock_build_plan_parameters_from_settings`, `mock_derive_output_form_for_input`, `mock_active_inner_family_slots_for_settings`, and `mock_admitted_operations_for_settings`.
//!
//! Branches (`hedged_resolution_member_declaration`):
//! - `BRANCH-DECLARATION-CANONICAL-HEDGED-RESOLUTION`: Condition: `hedged_resolution_member_declaration()` is invoked.
//!   Decision: delegates directly to `ResolutionStageMemberDeclaration::for_member(HEDGED_RESOLUTION_MEMBER_ID)` (`ResolutionStageIdentifier::HedgedResolution`) to return the canonical static member declaration spanning both operating modes, `5` operations, `134` accepted input forms, `90` emitted output forms, `10` cross-slot relations, all `12` inner family slots (including `ConsumptionStage`), `Compensable` and `Resumable` finality modes, and `LeaseFencedReconcileOnLapse` crash-repetition policy (`IC-05`, `PR-03`, `PR-06`–`PR-12`, `LC-12`, `SI-13`, `SI-20`).
//!   Dependency: `ResolutionStageMemberDeclaration::for_member` in [`resolution_stage_port::declaration`].
//!   Outcome: returns the canonical `ResolutionStageMemberDeclaration`.
//!
//! Branches (`verify_member_declaration_conformance`):
//! - `BRANCH-CONFORMANCE-DECLARATION-MISMATCH`: Condition: `*declaration != hedged_resolution_member_declaration()` (any operating mode, operation, accepted input form, emitted output form, cross-slot relation, inner family slot, finality mode, crash-repetition policy, or side-effect/refusal flag diverges from the canonical static declaration for `ResolutionStageIdentifier::HedgedResolution`).
//!   Decision: compares `declaration` against `hedged_resolution_member_declaration()` via `PartialEq::eq` and fails closed on any drift.
//!   Dependency: `hedged_resolution_member_declaration` and `PartialEq::eq` on `ResolutionStageMemberDeclaration` in [`resolution_stage_port::declaration`].
//!   Outcome: returns `Err(HedgedResolutionDeclarationError::DeclarationDoesNotMatchCanonicalMember)`.
//! - `BRANCH-CONFORMANCE-DECLARATION-MATCHES`: Condition: `*declaration == hedged_resolution_member_declaration()`.
//!   Decision: confirms exact conformance with the canonical `ResolutionStageIdentifier::HedgedResolution` static declaration across every mode, operation, form set, relation, inner slot, finality mode, and crash-repetition policy.
//!   Dependency: `hedged_resolution_member_declaration` and `PartialEq::eq` on `ResolutionStageMemberDeclaration` in [`resolution_stage_port::declaration`].
//!   Outcome: returns `Ok(())`.
//!
//! Branches (`build_plan_parameters_from_settings`):
//! - `BRANCH-PLAN-FROM-SETTINGS-DECLARATION-REFUSED`: Condition: `ResolutionStagePlanParameters::try_new` rejects the projected parameters (for example, `params.operation_kind` is `SynthesizeOutagePackument`, `EnqueueGrantRequestBatch`, or `PrefetchSetMatch` under `CacheOnly` settings, or `params.admitted_release_set_form` is `None` under `DefaultHedged` settings).
//!   Decision: projects the validated `Settings` sub-policies into `ResolutionStagePlanParametersConstructorParams`, delegates validation to `ResolutionStagePlanParameters::try_new`, and propagates the upstream `ResolutionStageDeclarationError` unchanged inside `HedgedResolutionDeclarationError::DeclarationPolicy` (`SI-20`, `IC-05`).
//!   Dependency: `Settings::operating_mode`, `Settings::consent_state`, `Settings::hedge_policy`, `Settings::grant_batch_policy`, `Settings::prefetch_policy`, `Settings::health_probe_policy`, `Settings::outage_packument_max_versions` in [`crate::settings`], and `ResolutionStagePlanParameters::try_new` in [`resolution_stage_port::declaration`].
//!   Outcome: returns `Err(HedgedResolutionDeclarationError::DeclarationPolicy(err))`.
//! - `BRANCH-PLAN-FROM-SETTINGS-VALID`: Condition: `params.operation_kind` is admitted in `params.settings.operating_mode()` and `params.admitted_release_set_form` satisfies `ResolutionStagePlanParameters::try_new` for that mode (`Some(_)` in `DefaultHedged`).
//!   Decision: constructs the validated `ResolutionStagePlanParameters` directly from the admitted `Settings` sub-policies, `params.operation_kind`, `params.finality_mode`, and `params.admitted_release_set_form`.
//!   Dependency: `Settings::operating_mode`, `Settings::consent_state`, `Settings::hedge_policy`, `Settings::grant_batch_policy`, `Settings::prefetch_policy`, `Settings::health_probe_policy`, `Settings::outage_packument_max_versions` in [`crate::settings`], and `ResolutionStagePlanParameters::try_new` in [`resolution_stage_port::declaration`].
//!   Outcome: returns `Ok(ResolutionStagePlanParameters)`.
//!
//! Branches (`derive_output_form_for_input`):
//! - `BRANCH-DERIVE-OUTPUT-MODE-MISMATCH`: Condition: `params.input_form.required_operating_mode() != params.settings.operating_mode()`.
//!   Decision: refuses any input form whose required operating mode disagrees with admitted `Settings::operating_mode` ahead of form-specific checks (`SI-20`).
//!   Dependency: `ResolutionStageInputForm::required_operating_mode` in [`resolution_stage_port::declaration`] and `Settings::operating_mode` in [`crate::settings`].
//!   Outcome: returns `Err(HedgedResolutionDeclarationError::InputFormModeMismatch { settings_mode: params.settings.operating_mode(), form_required_mode: params.input_form.required_operating_mode() })`.
//! - `BRANCH-DERIVE-OUTPUT-FORM-NOT-ADMITTED`: Condition: `params.input_form.required_operating_mode() == params.settings.operating_mode()`, and either `params.input_form` is `ResolvePackageCacheOnly { plaintext_root_form }` with a non-`MerkleRootForm::PlaintextPublic` root form, or `params.input_form` is `EnqueueGrantRequestBatch { principal_form, signed_intent_form, caip2_namespace, .. }` with `signed_intent_form.principal_form() != principal_form || signed_intent_form.caip2_namespace() != caip2_namespace`.
//!   Decision: refuses input forms outside the `134` canonical forms admitted by `hedged_resolution_member_declaration()` (`PR-06`, `PR-10`, `LC-12`).
//!   Dependency: `SignedIntentFormDescriptor::principal_form` and `SignedIntentFormDescriptor::caip2_namespace` in [`protocol_products::intent_and_voucher_forms`].
//!   Outcome: returns `Err(HedgedResolutionDeclarationError::InputFormNotAdmittedByMember { input_form: params.input_form })`.
//! - `BRANCH-DERIVE-OUTPUT-CUSTODY-CLASS-MISMATCH`: Condition: `params.input_form` is `EvaluateIndependenceHealth { operating_mode, secret_custody_class, .. }` with `operating_mode == params.settings.operating_mode()` and `secret_custody_class != params.settings.health_probe_secret_custody_class()`.
//!   Decision: refuses active health-probe input forms whose `SecretCustodyClass` disagrees with `Settings::health_probe_secret_custody_class` (`CustodyProtected` in `DefaultHedged`; `MemoryOnly` in `CacheOnly`; `SI-13`, `SI-20`).
//!   Dependency: `Settings::health_probe_secret_custody_class` in [`crate::settings`].
//!   Outcome: returns `Err(HedgedResolutionDeclarationError::HealthProbeCustodyClassMismatch { expected_custody_class: params.settings.health_probe_secret_custody_class(), actual_custody_class: secret_custody_class })`.
//! - `BRANCH-DERIVE-OUTPUT-FORM-ADMITTED`: Condition: `params.input_form` matches `params.settings.operating_mode()`, belongs to the `134` canonical admitted input forms, and (on `EvaluateIndependenceHealth`) matches `params.settings.health_probe_secret_custody_class()`.
//!   Decision: exhaustive `match` derives the exact inherited `ResolutionStageOutputForm` (`ResolvedPackageCacheOnly`, `ResolvedPackageHedged` with `non_blocking_upstream_serve: true`, `SynthesizedOutagePackument` with `dist_tags_best_effort: true`, `EnqueuedGrantRequestBatch` with `open_request_authorizes_nothing: true`, `PrefetchedSetMatch`, or `EvaluatedIndependenceHealth` with `active_probe_verified: true`) inside the `90` canonical emitted output forms (`IC-05`, `PR-03`, `PR-06`–`PR-12`, `LC-12`, `SI-13`, `SI-20`).
//!   Dependency: `ResolutionStageInputForm::required_operating_mode` in [`resolution_stage_port::declaration`], `Settings::operating_mode` and `Settings::health_probe_secret_custody_class` in [`crate::settings`], and `SignedIntentFormDescriptor::principal_form` and `SignedIntentFormDescriptor::caip2_namespace` in [`protocol_products::intent_and_voucher_forms`].
//!   Outcome: returns `Ok(ResolutionStageOutputForm)`.
//!
//! Branches (`active_inner_family_slots_for_settings`):
//! - `BRANCH-ACTIVE-INNER-SLOTS-DEFAULT-HEDGED`: Condition: `settings.operating_mode() == ResolutionOperatingMode::DefaultHedged`.
//!   Decision: filters `ResolutionInnerFamilySlot::ALL` through `ResolutionInnerFamilySlot::is_admitted_in_mode(ResolutionOperatingMode::DefaultHedged)`, admitting all `12` inner family slots including `ConsumptionStage`, `Chain`, `Submission`, `Transport`, `Discovery`, `SeedHost`, `Custody`, and `IdempotencyStore` (`PR-03`, `PR-07`, `PR-10`, `PR-11`).
//!   Dependency: `Settings::operating_mode` in [`crate::settings`] and `ResolutionInnerFamilySlot::is_admitted_in_mode` in [`resolution_stage_port::declaration`].
//!   Outcome: returns `BTreeSet<ResolutionInnerFamilySlot>` of cardinality `HEDGED_RESOLUTION_INNER_FAMILY_SLOT_COUNT` (`12`).
//! - `BRANCH-ACTIVE-INNER-SLOTS-CACHE-ONLY`: Condition: `settings.operating_mode() == ResolutionOperatingMode::CacheOnly`.
//!   Decision: filters `ResolutionInnerFamilySlot::ALL` through `ResolutionInnerFamilySlot::is_admitted_in_mode(ResolutionOperatingMode::CacheOnly)`, admitting `Cas`, `Ingest`, `Storage`, and `Clock` alone and excluding all remote chain, relayer, swarm, custody, and decryption-stage slots (`SI-20`).
//!   Dependency: `Settings::operating_mode` in [`crate::settings`] and `ResolutionInnerFamilySlot::is_admitted_in_mode` in [`resolution_stage_port::declaration`].
//!   Outcome: returns `BTreeSet<ResolutionInnerFamilySlot>` of cardinality `HEDGED_RESOLUTION_CACHE_ONLY_INNER_FAMILY_SLOT_COUNT` (`4`).
//!
//! Branches (`admitted_operations_for_settings`):
//! - `BRANCH-ADMITTED-OPERATIONS-DEFAULT-HEDGED`: Condition: `settings.operating_mode() == ResolutionOperatingMode::DefaultHedged`.
//!   Decision: filters `ResolutionStageOperationKind::ALL` through `ResolutionStageOperationKind::is_admitted_in_mode(ResolutionOperatingMode::DefaultHedged)`, admitting all `5` resolution-stage operations (`PR-03`, `PR-09`–`PR-12`, `LC-12`, `SI-13`).
//!   Dependency: `Settings::operating_mode` in [`crate::settings`] and `ResolutionStageOperationKind::is_admitted_in_mode` in [`resolution_stage_port::declaration`].
//!   Outcome: returns `BTreeSet<ResolutionStageOperationKind>` of cardinality `HEDGED_RESOLUTION_OPERATION_COUNT` (`5`).
//! - `BRANCH-ADMITTED-OPERATIONS-CACHE-ONLY`: Condition: `settings.operating_mode() == ResolutionOperatingMode::CacheOnly`.
//!   Decision: filters `ResolutionStageOperationKind::ALL` through `ResolutionStageOperationKind::is_admitted_in_mode(ResolutionOperatingMode::CacheOnly)`, admitting `ResolvePackage` and `EvaluateIndependenceHealth` alone and excluding `SynthesizeOutagePackument`, `EnqueueGrantRequestBatch`, and `PrefetchSetMatch` (`SI-20`).
//!   Dependency: `Settings::operating_mode` in [`crate::settings`] and `ResolutionStageOperationKind::is_admitted_in_mode` in [`resolution_stage_port::declaration`].
//!   Outcome: returns `BTreeSet<ResolutionStageOperationKind>` of cardinality `HEDGED_RESOLUTION_CACHE_ONLY_OPERATION_COUNT` (`2`).
//!
//! Branches (`HedgedResolutionDeclarationError::fmt` for `std::fmt::Display` and `HedgedResolutionDeclarationError::source` for `std::error::Error`):
//! - `BRANCH-ERROR-DISPLAY-SECRET-FREE`: Condition: any `HedgedResolutionDeclarationError` variant is formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` writes a secret-free diagnostic message using closed mode names, `SecretCustodyClass::name`, form-descriptor `Debug` metadata, or delegated `ResolutionStageDeclarationError::fmt`.
//!   Dependency: `ResolutionOperatingMode::name` and `ResolutionStageDeclarationError::fmt` in [`resolution_stage_port::declaration`], `SecretCustodyClass::name` in [`boundary_wrappers::secret_wrapper`], and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//! - `BRANCH-ERROR-SOURCE-DELEGATE`: Condition: `self` is `HedgedResolutionDeclarationError::DeclarationPolicy(inner)`.
//!   Decision: exhaustive `match` exposes the carried `ResolutionStageDeclarationError` reference as the underlying error source.
//!   Dependency: none.
//!   Outcome: returns `Some(inner)`.
//! - `BRANCH-ERROR-SOURCE-NONE`: Condition: `self` is `DeclarationDoesNotMatchCanonicalMember`, `InputFormModeMismatch`, `InputFormNotAdmittedByMember`, or `HealthProbeCustodyClassMismatch`.
//!   Decision: exhaustive `match` identifies the refusal as originating directly in `concrete-resolution-stage/declaration` with zero lower source.
//!   Dependency: none.
//!   Outcome: returns `None`.

mod error_fmt;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod projection;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_output_forms;

pub use self::interface::{
    ActiveInnerFamilySlotsForSettingsFn, AdmittedOperationsForSettingsFn,
    BuildPlanParametersFromSettingsFn, DeriveOutputFormForInputFn, DeriveOutputFormParams,
    DeriveOutputFormReturn, HEDGED_RESOLUTION_ACCEPTED_INPUT_FORM_COUNT,
    HEDGED_RESOLUTION_CACHE_ONLY_INNER_FAMILY_SLOT_COUNT,
    HEDGED_RESOLUTION_CACHE_ONLY_OPERATION_COUNT,
    HEDGED_RESOLUTION_CAN_RAISE_POST_ADMISSION_REFUSAL, HEDGED_RESOLUTION_CRASH_REPETITION_POLICY,
    HEDGED_RESOLUTION_CROSS_SLOT_RELATION_COUNT, HEDGED_RESOLUTION_EMITTED_OUTPUT_FORM_COUNT,
    HEDGED_RESOLUTION_FINALITY_MODE_COUNT, HEDGED_RESOLUTION_INNER_FAMILY_SLOT_COUNT,
    HEDGED_RESOLUTION_MEMBER_ID, HEDGED_RESOLUTION_OPERATING_MODE_COUNT,
    HEDGED_RESOLUTION_OPERATION_COUNT, HEDGED_RESOLUTION_PERFORMS_IRREVERSIBLE_SIDE_EFFECT,
    HEDGED_RESOLUTION_REFUSAL_CAN_FOLLOW_OWN_EFFECT, HedgedResolutionDeclarationError,
    HedgedResolutionMemberDeclarationFn, MemberDeclarationConformanceReturn,
    PlanParametersFromSettingsParams, PlanParametersFromSettingsReturn,
    VerifyMemberDeclarationConformanceFn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    DeriveOutputFormParamsOverrides, PlanParametersFromSettingsParamsOverrides,
    build_derive_output_form_params, build_plan_parameters_from_settings_params,
    mock_active_inner_family_slots_for_settings, mock_admitted_operations_for_settings,
    mock_build_plan_parameters_from_settings, mock_derive_output_form_for_input,
    mock_hedged_resolution_member_declaration, mock_verify_member_declaration_conformance,
};
pub use self::projection::{
    active_inner_family_slots_for_settings, admitted_operations_for_settings,
    build_plan_parameters_from_settings, derive_output_form_for_input,
    hedged_resolution_member_declaration, verify_member_declaration_conformance,
};
