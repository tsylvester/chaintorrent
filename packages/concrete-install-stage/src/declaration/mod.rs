//! Static `InstallStageMemberDeclaration` for `InstallStageIdentifier::Coordinator` across all `10` input slots, `6` output slots, `9` slot relations, `32` inner families, `7` operations, `9` checkpoints, and `Compensable`/`Resumable` lease-fenced finality.
//!
//! Cross-references:
//! - Intra-package: [`crate::settings`]
//! - Shared products: [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], [`protocol_products::compatibility_suite`]
//! - Owning family port: [`install_stage_port::declaration`]
//!
//! This folder of `concrete-install-stage` carries zero process-boundary dependencies, zero sibling-concrete or peer-stage dependencies, zero `tracing` or `telemetry-capture` dependencies, and zero production `Default` implementations.
//! It owns the static `InstallStageMemberDeclaration` for `InstallStageIdentifier::Coordinator`, the exact output-form inheritance table across declared input and output slots, per-operation `Compensable`/`Resumable` finality projection, settings-backed `InstallStagePlanParams` construction, and pre-run form-descriptor admission over [`crate::settings`] and [`install_stage_port::declaration`] without reading runtime payload values.
//!
//! Requirements:
//! - `SI-01`
//! - `SI-02`
//! - `SI-03`
//! - `SI-04`
//! - `SI-05`
//! - `SI-06`
//! - `SI-07`
//! - `SI-08`
//! - `SI-09`
//! - `SI-10`
//! - `SI-11`
//! - `SI-12`
//! - `SI-13`
//! - `SI-14`
//! - `SI-15`
//! - `SI-16`
//! - `SI-17`
//! - `SI-18`
//! - `SI-19`
//! - `SI-20`
//! - `IC-01`
//! - `IC-02`
//! - `IC-03`
//! - `IC-04`
//! - `IC-05`
//! - `IC-06`
//! - `IC-07`
//! - `IC-08`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across any closed enum's variants and zero production `Default` implementations):
//! - Static member identity, encoding version, cardinality, and output-inheritance constants:
//!   - `COORDINATOR_MEMBER_ID` (`InstallStageIdentifier::Coordinator` from [`install_stage_port::declaration`], identifying the single Rust bootstrap coordinator shared by `VsCodeExtension` and `postinstall`-free `NpmBootstrap` under `SI-01`, `SI-02`, and `IC-01`).
//!   - `COORDINATOR_ENCODING_VERSION` (`InstallStageDeclarationEncodingVersion::V1` from [`install_stage_port::declaration`], fixing the additive declaration record version under `IC-04` and `SI-17`).
//!   - `COORDINATOR_INPUT_SLOT_COUNT` (`10_usize`, covering every `InstallStageInputSlot::ALL` variant: `PlatformContext`, `ArtifactBundle`, `StoreRootLayout`, `ConsentRecord`, `RedirectConfig`, `CompositionPlan`, `OnboardingSecret`, `UpdateManifest`, `RepairRequest`, `UninstallRequest`).
//!   - `COORDINATOR_OUTPUT_SLOT_COUNT` (`6_usize`, covering every `InstallStageOutputSlot::ALL` variant: `InstallReceipt`, `StoreMigrationReceipt`, `RedirectBackupReceipt`, `CompositionStatementReceipt`, `HealthReport`, `CheckpointLedgerReceipt`).
//!   - `COORDINATOR_SLOT_RELATION_COUNT` (`9_usize`, covering every `InstallStageSlotRelation::ALL` invariant across platform/service/verifier alignment, six-store-root completeness, `CacheOnly` consent isolation, accepted-redirect backup snapshots, release compatibility-set admission, active-probe readiness, update schema-version monotonicity, state-preserving uninstall confirmation, and post-effect compensable finality).
//!   - `COORDINATOR_INNER_FAMILY_COUNT` (`32_usize`, covering every `InstallStageInnerFamilyKind::ALL` inner family port including `IdempotencyStore` and `AtRestCipher` custody).
//!   - `COORDINATOR_OPERATION_COUNT` (`7_usize`, covering every `InstallOperationKind::ALL` variant: `CleanInstall`, `IdempotentReinstall`, `ResumeInterrupted`, `StoreRootMigration`, `Repair`, `SignedAtomicUpdate`, `StatePreservingUninstall`).
//!   - `COORDINATOR_CHECKPOINT_COUNT` (`9_usize`, covering every `InstallCheckpointKind::ALL` durable checkpoint from `PlatformDetected` through `HealthVerified` under `SI-15` and `IC-07`).
//!   - `COORDINATOR_OUTPUT_INHERITANCE` (`[InstallStageOutputInheritance; 12]`, strictly ascending in derived `Ord` order, declaring every output-slot form dependency on declared input slots):
//!     - `InstallReceipt` inherits from `PlatformContext`, `ArtifactBundle`, `StoreRootLayout`, `ConsentRecord`, `RedirectConfig`, and `CompositionPlan`.
//!     - `StoreMigrationReceipt` inherits from `StoreRootLayout`; `RedirectBackupReceipt` inherits from `RedirectConfig`; `CompositionStatementReceipt` inherits from `CompositionPlan`.
//!     - `HealthReport` inherits from `PlatformContext` and `CompositionPlan`; `CheckpointLedgerReceipt` inherits from `StoreRootLayout`.
//! - Upstream descriptor grounding reused verbatim without redefinition:
//!   - Secret and single-use custody descriptors from [`boundary_wrappers::secret_wrapper`] and [`boundary_wrappers::single_use_wrapper`] (`SecretCustodyClass::CustodyProtected`, `SecretFormDescriptor`, `SingleUsePayloadKind::Secret`, `SingleUseFormDescriptor`, `SingleUseCommitMode::DurableStoreCustody`) bound via `OnboardingSecretFormDescriptor` (`SI-11`, `IC-04`).
//!   - Idempotency primitives from [`boundary_wrappers::idempotency_primitives`] (`SettlementOutcomeRecordVersion::V1`, `ExecutionIdempotencyScopeKind::StageExecution`) bound via `Settings` from [`crate::settings`] into `InstallStagePlanParams` (`SI-15`, `IC-07`).
//!   - Cross-family protocol form descriptors from [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`] bound inside `InstallCompositionFormDescriptor` (`SI-09`, `SI-10`, `SI-12`, `IC-05`).
//! - Owned request, admission-context, and return types:
//!   - `CoordinatorPlanRequest` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!     `{ pub entry_surface: OnboardingEntrySurface, pub control_surface: InstallControlSurface, pub operation: InstallOperationKind, pub finality_override: Option<InstallStageFinalityMode>, pub operating_mode_override: Option<InstallOperatingMode>, pub swarm_provisioning_override: Option<SwarmClientProvisioningMode>, pub identity_onboarding_override: Option<IdentityOnboardingMode> }`.
//!   - `CoordinatorAdmissionContext` (`Clone`, `Debug`, `PartialEq`, `Eq`):
//!     `{ pub platform: PlatformTargetFormDescriptor, pub store_root_layout: StoreRootLayoutFormDescriptor, pub consent: InstallConsentFormDescriptor, pub redirect: RedirectFormDescriptor, pub composition: InstallCompositionFormDescriptor, pub onboarding_secret: Option<OnboardingSecretFormDescriptor>, pub update: Option<UpdateFormDescriptor>, pub repair: Option<RepairFormDescriptor>, pub uninstall_policy: Option<UninstallPreservationPolicy>, pub health_report: HealthReportFormDescriptor }`.
//!   - Named return aliases:
//!     `CoordinatorDeclarationReturn = Result<InstallStageMemberDeclaration, CoordinatorDeclarationError>`,
//!     `CoordinatorPlanParamsReturn = Result<InstallStagePlanParams, CoordinatorDeclarationError>`, and
//!     `CoordinatorAdmissionCheckReturn = Result<(), CoordinatorDeclarationError>`.
//! - Owned declaration and pre-run admission functions:
//!   - `coordinator_member_declaration() -> CoordinatorDeclarationReturn`: constructs the validated static `InstallStageMemberDeclaration` for `InstallStageIdentifier::Coordinator` declaring `performs_irreversible_effect: true`, `finality_mode: InstallStageFinalityMode::Compensable` (required because `Coordinator` admits compensable operations and post-effect refusals can follow its own effects under `SI-08`, `SI-17`, `SI-18`, and `IC-07`), `declares_idempotent_compensation: true`, `declares_idempotent_finalizer: true`, `crash_repetition: InstallStageCrashRepetitionBehavior::IdempotentLeaseFencedReplay`, `can_refuse_after_admission: true`, and `refusal_can_follow_own_effect: true`.
//!   - `const fn coordinator_default_finality_for_operation(operation: InstallOperationKind) -> InstallStageFinalityMode`: projects each `InstallOperationKind` onto `InstallStageFinalityMode::Compensable` when `operation.requires_compensable_finality()` holds (`CleanInstall`, `StoreRootMigration`, `SignedAtomicUpdate`, `StatePreservingUninstall`) or `InstallStageFinalityMode::Resumable` for checkpoint-resumable operations (`IdempotentReinstall`, `ResumeInterrupted`, `Repair`).
//!   - `coordinator_plan_params_for_settings(settings: &Settings, request: CoordinatorPlanRequest) -> CoordinatorPlanParamsReturn`: derives validated `InstallStagePlanParams` from `&Settings` ([`crate::settings`]) and `CoordinatorPlanRequest`, preserving `settings.outcome_record_version()`, `settings.default_idempotency_scope()`, `settings.active_probe_timeout_millis()`, and `settings.checkpoint_lease_ttl_millis()`.
//!   - `validate_coordinator_admission(settings: &Settings, plan_params: &InstallStagePlanParams, context: &CoordinatorAdmissionContext) -> CoordinatorAdmissionCheckReturn`: validates pre-run cross-slot and settings-to-form coherence across platform/service elevation policy, six-store-root and IPC permission scoping, release compatibility-set parity, operating-mode/consent parity, `CacheOnly` secret exclusion, operation-specific optional slot presence, update verifier parity, repair control-surface parity, and health-report control-surface parity.
//! - Secret-free, uniquely owned thread-safe error `CoordinatorDeclarationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc` handles, zero raw secrets):
//!   - `Declaration(InstallStageDeclarationError)` (surfaced unchanged via `std::error::Error::source`).
//!   - `ServiceFacilityDisallowedByPolicy { facility: ServiceFacilityKind, policy: ServiceElevationPolicy }`.
//!   - `UserOnlyElevationForbidsServicePrincipalScope { target: &'static str }`.
//!   - `ReleaseCompatibilitySetMismatch { expected_release_set: ReleaseCompatibilitySetFormDescriptor, actual_release_set: ReleaseCompatibilitySetFormDescriptor }`.
//!   - `OperatingModeConsentMismatch { plan_mode: InstallOperatingMode, consent_mode: InstallOperatingMode }`.
//!   - `CacheOnlyForbidsOnboardingSecret`.
//!   - `OperationMissingRequiredForm { operation: InstallOperationKind, missing_slot: InstallStageInputSlot }`.
//!   - `OperationForbidsUnrelatedForm { operation: InstallOperationKind, unexpected_slot: InstallStageInputSlot }`.
//!   - `UpdateArtifactVerifierMismatch { platform_verifier: ArtifactSignatureScheme, update_verifier: ArtifactSignatureScheme }`.
//!   - `RepairControlSurfaceMismatch { plan_surface: InstallControlSurface, repair_surface: InstallControlSurface }`.
//!   - `HealthReportControlSurfaceMismatch { plan_surface: InstallControlSurface, report_surface: InstallControlSurface }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `CoordinatorPlanRequestOverrides` (`#[derive(Default)]`), `build_coordinator_plan_request`, `CoordinatorAdmissionContextOverrides` (`#[derive(Default)]`), and `build_coordinator_admission_context` (with zero `Default` bounds on generic parameters and zero `port_substitute`).
//!
//! Branches (`coordinator_member_declaration`):
//! - `BRANCH-COORDINATOR-DECLARATION-STATIC`: Condition: invoked to obtain the canonical static `InstallStageMemberDeclaration` for `InstallStageIdentifier::Coordinator`.
//!   Decision: populates `InstallStageMemberDeclarationConstructorParams` with `COORDINATOR_MEMBER_ID` (`Coordinator`), `COORDINATOR_ENCODING_VERSION` (`V1`), all `10` `InstallStageInputSlot::ALL` slots, all `6` `InstallStageOutputSlot::ALL` slots, `COORDINATOR_OUTPUT_INHERITANCE`, all `9` `InstallStageSlotRelation::ALL` relations, all `32` `InstallStageInnerFamilyKind::ALL` inner families, all `7` `InstallOperationKind::ALL` operations, all `9` `InstallCheckpointKind::ALL` checkpoints, `performs_irreversible_effect: true`, `finality_mode: InstallStageFinalityMode::Compensable`, `declares_idempotent_compensation: true`, `declares_idempotent_finalizer: true`, `crash_repetition: InstallStageCrashRepetitionBehavior::IdempotentLeaseFencedReplay`, `can_refuse_after_admission: true`, and `refusal_can_follow_own_effect: true`, delegating validation to `InstallStageMemberDeclaration::try_new` without panicking (`SI-01`–`SI-20`, `IC-01`–`IC-08`).
//!   Dependency: `InstallStageMemberDeclaration::try_new` from [`install_stage_port::declaration`].
//!   Outcome: returns `Ok(InstallStageMemberDeclaration)` holding the validated static coordinator declaration.
//!
//! Branches (`coordinator_default_finality_for_operation`):
//! - `BRANCH-FINALITY-FOR-OPERATION-COMPENSABLE`: Condition: `operation.requires_compensable_finality()` holds (`CleanInstall`, `StoreRootMigration`, `SignedAtomicUpdate`, or `StatePreservingUninstall`).
//!   Decision: selects `InstallStageFinalityMode::Compensable` so pre-change backups, rollback compensations, and finalizers are wired (`SI-08`, `SI-17`, `SI-18`, `IC-07`).
//!   Dependency: `InstallOperationKind::requires_compensable_finality` from [`install_stage_port::declaration`].
//!   Outcome: returns `InstallStageFinalityMode::Compensable`.
//! - `BRANCH-FINALITY-FOR-OPERATION-RESUMABLE`: Condition: `!operation.requires_compensable_finality()` holds (`IdempotentReinstall`, `ResumeInterrupted`, or `Repair`).
//!   Decision: selects `InstallStageFinalityMode::Resumable` for idempotent lease-fenced checkpoint continuation (`SI-14`, `SI-15`, `SI-16`, `IC-07`).
//!   Dependency: `InstallOperationKind::requires_compensable_finality` from [`install_stage_port::declaration`].
//!   Outcome: returns `InstallStageFinalityMode::Resumable`.
//!
//! Branches (`coordinator_plan_params_for_settings`):
//! - `BRANCH-PLAN-PARAMS-MODE-IDENTITY-REFUSED`: Condition: `request.identity_onboarding_override` is `Some(explicit)` conflicting with effective `operating_mode` (`request.operating_mode_override.unwrap_or_else(|| settings.default_operating_mode())`), i.e. `CacheOnly` paired with `CreateNewIdentity` or `ImportExistingIdentity`, or `FullNetworked` paired with `DisabledCacheOnly`.
//!   Decision: passes the explicit override unchanged to `InstallStagePlanParams::try_new` so mode/identity incoherence fails closed (`SI-11`, `SI-19`, `SI-20`).
//!   Dependency: `Settings::default_operating_mode`, `Settings::default_swarm_provisioning`, `Settings::outcome_record_version`, `Settings::default_idempotency_scope`, `Settings::active_probe_timeout_millis`, `Settings::checkpoint_lease_ttl_millis` from [`crate::settings`], `coordinator_default_finality_for_operation`, and `InstallStagePlanParams::try_new` from [`install_stage_port::declaration`].
//!   Outcome: returns `Err(CoordinatorDeclarationError::Declaration(InstallStageDeclarationError::CacheOnlyForbidsIdentityOnboarding { identity_onboarding }))` or `Err(CoordinatorDeclarationError::Declaration(InstallStageDeclarationError::FullNetworkedRequiresIdentityOnboarding))`.
//! - `BRANCH-PLAN-PARAMS-FINALITY-REFUSED`: Condition: effective operating mode and identity onboarding are coherent, `request.operation.requires_compensable_finality()` is `true`, and `request.finality_override == Some(InstallStageFinalityMode::Resumable)`.
//!   Decision: delegates finality enforcement to `InstallStagePlanParams::try_new`, refusing non-compensable finality on operations requiring pre-change backup and rollback (`SI-08`, `SI-17`, `SI-18`, `IC-07`).
//!   Dependency: `Settings` accessors from [`crate::settings`] and `InstallStagePlanParams::try_new` from [`install_stage_port::declaration`].
//!   Outcome: returns `Err(CoordinatorDeclarationError::Declaration(InstallStageDeclarationError::OperationRequiresCompensableFinality { operation: request.operation, finality_mode: InstallStageFinalityMode::Resumable }))`.
//! - `BRANCH-PLAN-PARAMS-VALID`: Condition: effective `operating_mode`, `identity_onboarding` (explicit `Some` override when provided; otherwise `IdentityOnboardingMode::DisabledCacheOnly` for `CacheOnly`, or `settings.default_identity_onboarding()` with `IdentityOnboardingMode::CreateNewIdentity` fallback when switching from `CacheOnly` settings to `FullNetworked`), `swarm_provisioning`, and `finality_mode` (`request.finality_override.unwrap_or_else(|| coordinator_default_finality_for_operation(request.operation))`) satisfy all `InstallStagePlanParams` invariants alongside `settings`'s validated probe-timeout and checkpoint-lease bounds.
//!   Decision: delegates validated construction to `InstallStagePlanParams::try_new` preserving `settings.outcome_record_version()` (`V1`) and `settings.default_idempotency_scope()` (`StageExecution`) (`SI-01`–`SI-20`, `IC-01`–`IC-08`).
//!   Dependency: `Settings` accessors from [`crate::settings`], `coordinator_default_finality_for_operation`, and `InstallStagePlanParams::try_new` from [`install_stage_port::declaration`].
//!   Outcome: returns `Ok(InstallStagePlanParams)`.
//!
//! Branches (`validate_coordinator_admission`):
//! - `BRANCH-ADMIT-SERVICE-FACILITY-DISALLOWED`: Condition: `!settings.admits_service_facility(context.platform.service_facility())` (elevated system service facility requested under `ServiceElevationPolicy::RequireUserServiceOnly`).
//!   Decision: refuses disallowed elevated service registration ahead of execution (`SI-03`, `SI-06`, `IC-03`).
//!   Dependency: `PlatformTargetFormDescriptor::service_facility` from [`install_stage_port::declaration`] and `Settings::admits_service_facility`, `Settings::service_elevation_policy` from [`crate::settings`].
//!   Outcome: returns `Err(CoordinatorDeclarationError::ServiceFacilityDisallowedByPolicy { facility, policy })`.
//! - `BRANCH-ADMIT-USER-ONLY-SCOPE-CONFLICT`: Condition: prior check passes, `settings.service_elevation_policy() == ServiceElevationPolicy::RequireUserServiceOnly`, and either any root in `context.store_root_layout.root_scopes()` (scanned in canonical `InstallStoreRootKind::ALL` order) or `context.store_root_layout.ipc_endpoint_scope()` equals `StorePermissionScope::ServicePrincipalScoped`.
//!   Decision: refuses elevated service-principal store or IPC scoping under user-only elevation policy (`SI-05`, `SI-06`, `IC-03`).
//!   Dependency: `Settings::service_elevation_policy` from [`crate::settings`] and `StoreRootLayoutFormDescriptor::root_scopes`, `StoreRootLayoutFormDescriptor::ipc_endpoint_scope`, `InstallStoreRootKind::name` from [`install_stage_port::declaration`].
//!   Outcome: returns `Err(CoordinatorDeclarationError::UserOnlyElevationForbidsServicePrincipalScope { target })` naming the offending root's static spelling or `"ipc_endpoint_scope"`.
//! - `BRANCH-ADMIT-RELEASE-SET-MISMATCH`: Condition: prior checks pass and `context.composition.release_set_form() != settings.default_release_compatibility_set_form()`.
//!   Decision: refuses composition plans targeting a different release compatibility-set form than the admitted coordinator configuration (`SI-10`, `IC-05`).
//!   Dependency: `Settings::default_release_compatibility_set_form` from [`crate::settings`] and `InstallCompositionFormDescriptor::release_set_form` from [`install_stage_port::declaration`].
//!   Outcome: returns `Err(CoordinatorDeclarationError::ReleaseCompatibilitySetMismatch { expected_release_set, actual_release_set })`.
//! - `BRANCH-ADMIT-MODE-CONSENT-MISMATCH`: Condition: prior checks pass and `context.consent.operating_mode() != plan_params.operating_mode()`.
//!   Decision: enforces exact operating-mode parity between `InstallStagePlanParams` and `InstallConsentFormDescriptor` (`SI-19`, `SI-20`).
//!   Dependency: `InstallConsentFormDescriptor::operating_mode` and `InstallStagePlanParams::operating_mode` from [`install_stage_port::declaration`].
//!   Outcome: returns `Err(CoordinatorDeclarationError::OperatingModeConsentMismatch { plan_mode, consent_mode })`.
//! - `BRANCH-ADMIT-CACHE-ONLY-SECRET-FORBIDDEN`: Condition: prior checks pass, `plan_params.operating_mode() == InstallOperatingMode::CacheOnly`, and `context.onboarding_secret.is_some()`.
//!   Decision: refuses custody-protected onboarding secrets under zero-identity `CacheOnly` operation (`SI-11`, `SI-20`).
//!   Dependency: `InstallStagePlanParams::operating_mode` from [`install_stage_port::declaration`].
//!   Outcome: returns `Err(CoordinatorDeclarationError::CacheOnlyForbidsOnboardingSecret)`.
//! - `BRANCH-ADMIT-OPERATION-MISSING-REQUIRED-FORM`: Condition: prior checks pass and `plan_params.operation()` lacks its mandatory operation-specific form (`SignedAtomicUpdate` with `context.update.is_none()`, `Repair` with `context.repair.is_none()`, or `StatePreservingUninstall` with `context.uninstall_policy.is_none()`).
//!   Decision: refuses update, repair, or uninstall admission missing its required descriptor slot (`SI-16`, `SI-17`, `SI-18`, `IC-07`).
//!   Dependency: `InstallStagePlanParams::operation` from [`install_stage_port::declaration`].
//!   Outcome: returns `Err(CoordinatorDeclarationError::OperationMissingRequiredForm { operation, missing_slot })`.
//! - `BRANCH-ADMIT-OPERATION-FORBIDS-UNRELATED-FORM`: Condition: prior checks pass and `context` carries an optional form slot belonging to a different operation (checked in canonical `InstallStageInputSlot` order: `UpdateManifest` when `operation != SignedAtomicUpdate`, `RepairRequest` when `operation != Repair`, `UninstallRequest` when `operation != StatePreservingUninstall`).
//!   Decision: refuses unrelated operation descriptors so stale or misrouted update, repair, or uninstall forms never leak across operations (`SI-16`, `SI-17`, `SI-18`, `IC-07`).
//!   Dependency: `InstallStagePlanParams::operation` from [`install_stage_port::declaration`].
//!   Outcome: returns `Err(CoordinatorDeclarationError::OperationForbidsUnrelatedForm { operation, unexpected_slot })`.
//! - `BRANCH-ADMIT-UPDATE-VERIFIER-MISMATCH`: Condition: prior checks pass, `context.update` is `Some(update)` (for `SignedAtomicUpdate`), and `update.artifact_verifier() != context.platform.artifact_verifier()`.
//!   Decision: enforces identical artifact signature verification scheme between the platform target and the signed atomic update descriptor (`SI-04`, `SI-17`, `IC-02`).
//!   Dependency: `UpdateFormDescriptor::artifact_verifier` and `PlatformTargetFormDescriptor::artifact_verifier` from [`install_stage_port::declaration`].
//!   Outcome: returns `Err(CoordinatorDeclarationError::UpdateArtifactVerifierMismatch { platform_verifier, update_verifier })`.
//! - `BRANCH-ADMIT-REPAIR-SURFACE-MISMATCH`: Condition: prior checks pass, `context.repair` is `Some(repair)` (for `Repair`), and `repair.invoking_surface() != plan_params.control_surface()`.
//!   Decision: enforces identical invoking control surface between the plan parameters and the repair descriptor (`SI-16`, `IC-04`).
//!   Dependency: `RepairFormDescriptor::invoking_surface` and `InstallStagePlanParams::control_surface` from [`install_stage_port::declaration`].
//!   Outcome: returns `Err(CoordinatorDeclarationError::RepairControlSurfaceMismatch { plan_surface, repair_surface })`.
//! - `BRANCH-ADMIT-HEALTH-REPORT-SURFACE-MISMATCH`: Condition: prior checks pass and `context.health_report.control_surface != plan_params.control_surface()`.
//!   Decision: enforces identical control-surface projection between the plan parameters and the active-probe `HealthReportFormDescriptor` (`SI-13`, `IC-08`).
//!   Dependency: `InstallStagePlanParams::control_surface` from [`install_stage_port::declaration`].
//!   Outcome: returns `Err(CoordinatorDeclarationError::HealthReportControlSurfaceMismatch { plan_surface, report_surface })`.
//! - `BRANCH-ADMIT-VALID`: Condition: service facility policy, store-root and IPC scoping, release compatibility set, operating-mode consent, `CacheOnly` secret exclusion, operation-specific slot presence/exclusion, update verifier parity, repair surface parity, and health-report surface parity all pass.
//!   Decision: admits the coordinator form context ahead of stage execution (`SI-01`–`SI-20`, `IC-01`–`IC-08`).
//!   Dependency: `Settings` accessors from [`crate::settings`] and form-descriptor accessors from [`install_stage_port::declaration`].
//!   Outcome: returns `Ok(())`.
//!
//! Branches (`CoordinatorDeclarationError::fmt` for `std::fmt::Display` and `std::error::Error::source`):
//! - `BRANCH-ERROR-DISPLAY-REDACTED`: Condition: any `CoordinatorDeclarationError` variant is formatted via `std::fmt::Display`.
//!   Decision: formats a concise, secret-free diagnostic naming the violated declaration or pre-run admission invariant using closed identifier `name()` spellings and `InstallStageDeclarationError::fmt` without emitting raw secrets or payload bytes (`IC-04`).
//!   Dependency: `InstallStageDeclarationError::fmt`, `ServiceFacilityKind::name`, `ServiceElevationPolicy::name`, `ReleaseCompatibilitySetFormDescriptor::name`, `InstallOperatingMode::name`, `InstallOperationKind::name`, `InstallStageInputSlot::name`, `ArtifactSignatureScheme::name`, and `InstallControlSurface::name`.
//!   Outcome: writes redacted diagnostic text and returns `std::fmt::Result`.
//! - `BRANCH-ERROR-SOURCE-DECLARATION`: Condition: `std::error::Error::source(&self)` is called on `CoordinatorDeclarationError::Declaration(error)`.
//!   Decision: surfaces the underlying `InstallStageDeclarationError` unchanged.
//!   Dependency: none.
//!   Outcome: returns `Some(error)`.
//! - `BRANCH-ERROR-SOURCE-DIRECT`: Condition: `std::error::Error::source(&self)` is called on any non-`Declaration` `CoordinatorDeclarationError` variant.
//!   Decision: reports no inner error source.
//!   Dependency: none.
//!   Outcome: returns `None`.

mod error_fmt;
mod interface;
mod logic;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_admission;

pub use self::interface::{
    COORDINATOR_CHECKPOINT_COUNT, COORDINATOR_ENCODING_VERSION, COORDINATOR_INNER_FAMILY_COUNT,
    COORDINATOR_INPUT_SLOT_COUNT, COORDINATOR_MEMBER_ID, COORDINATOR_OPERATION_COUNT,
    COORDINATOR_OUTPUT_INHERITANCE, COORDINATOR_OUTPUT_SLOT_COUNT, COORDINATOR_SLOT_RELATION_COUNT,
    CoordinatorAdmissionCheckReturn, CoordinatorAdmissionContext, CoordinatorDeclarationError,
    CoordinatorDeclarationReturn, CoordinatorPlanParamsReturn, CoordinatorPlanRequest,
};
pub use self::logic::{
    coordinator_default_finality_for_operation, coordinator_member_declaration,
    coordinator_plan_params_for_settings, validate_coordinator_admission,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    CoordinatorAdmissionContextOverrides, CoordinatorPlanRequestOverrides,
    build_coordinator_admission_context, build_coordinator_plan_request,
};
