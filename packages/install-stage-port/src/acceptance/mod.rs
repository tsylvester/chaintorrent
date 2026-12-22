//! Install-stage platform, store-root non-coincidence, consent, and `compensable` finality acceptance function (`IC-05`, `SI-01` to `SI-20`, `IC-01` to `IC-08`).
//!
//! Cross-references [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
//!
//! This family-port folder owns the sole acceptance function (`admit_install_stage_composition`) for `install-stage-port`, consumed both by `plan-orchestrator/fold` ahead of execution using declared forms and plan parameters and by `install-stage-port/call` and `concrete-install-stage` on receipt ahead of product decoding.
//! Because pre-run composition refusals are distinct from runtime family errors and runtime value refusals, `InstallStageCompositionRefusal` is its own uniquely owned, secret-free error type with zero dependency on `install-stage-port/error`, and `admit_install_stage_composition` returns `Result<InstallStageOutputForms, InstallStageCompositionRefusal>` directly through the named `InstallStageAcceptanceReturn` alias with zero per-function return wrapper.
//! Every acceptance check inspects static member declarations, validated stage plan parameters, wired inner-family collaborator sets (`declaration.collaborators == B::SET`), DAG finality-ordering context, and closed slot form descriptors alone, with zero runtime payload values, zero secret bytes, zero process-boundary I/O, and zero leaked concrete or adapter types.
//! Both onboarding entry surfaces (`OnboardingEntrySurface::VsCodeExtension` per `SI-01` and `postinstall`-free `OnboardingEntrySurface::NpmBootstrap` per `SI-02`) converge on `InstallStageIdentifier::Coordinator` (`IC-01`) through this single acceptance surface.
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
//! Architectural surface and owned types (with zero shared prefix or suffix across any closed enum's variants, zero production `Default` implementations, and derived total `Ord` across all closed form descriptors and ordered parameter/slot bundles):
//! - Input slot form-descriptor records (each deriving `Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, plus `Copy` where all fields are `Copy`):
//!   - `ArtifactBundleFormDescriptor` (`Copy`): `{ pub operating_system: TargetOperatingSystem, pub architecture: TargetCpuArchitecture, pub artifact_verifier: ArtifactSignatureScheme }` declaring the target OS, CPU architecture, and native/cross-platform signature scheme of a downloaded native artifact bundle (`SI-03`, `SI-04`, `IC-02`).
//!   - `StoreRootIsolationFormDescriptor`: `{ pub layout: StoreRootLayoutFormDescriptor, pub root_target_assignments: BTreeMap<InstallStoreRootKind, InstallStoreRootKind>, pub ipc_isolated_from_store_roots: bool }` pairing the validated six-root permission layout from [`crate::declaration`] with each logical `InstallStoreRootKind`'s assigned physical store-root partition and explicit IPC-endpoint isolation so store-root non-coincidence and completeness are verifiable without reading runtime filesystem paths (`SI-05`, `SI-14`, `IC-07`).
//!   - `UninstallRequestFormDescriptor` (`Copy`): `{ pub preservation_policy: UninstallPreservationPolicy, pub explicit_removal_confirmed: bool }` pairing the `SI-18` uninstall preservation policy with explicit user confirmation so identity/recovery material and plaintext CAS are preserved by default unless explicitly confirmed for removal.
//! - Closed input-slot form descriptor sum `InstallStageInputSlotForm` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, omitting `Copy` solely because carried descriptors hold `BTreeMap`/`BTreeSet` fields, with variants declared in exact ascending `InstallStageInputSlot` order so derived `Ord` agrees with slot identity):
//!   - Variants: `PlatformContext(PlatformTargetFormDescriptor)`, `ArtifactBundle(ArtifactBundleFormDescriptor)`, `StoreRootLayout(StoreRootIsolationFormDescriptor)`, `ConsentRecord(InstallConsentFormDescriptor)`, `RedirectConfig(RedirectFormDescriptor)`, `CompositionPlan(InstallCompositionFormDescriptor)`, `OnboardingSecret(OnboardingSecretFormDescriptor)`, `UpdateManifest(UpdateFormDescriptor)`, `RepairRequest(RepairFormDescriptor)`, and `UninstallRequest(UninstallRequestFormDescriptor)`.
//!   - Exposes total slot projection `pub const fn input_slot(&self) -> InstallStageInputSlot` over [`crate::declaration`].
//! - Output slot form-descriptor records (each deriving `Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, plus `Copy` where all fields are `Copy`):
//!   - `InstallReceiptFormDescriptor` (`Copy`): `{ pub operation: InstallOperationKind, pub entry_surface: OnboardingEntrySurface, pub control_surface: InstallControlSurface, pub operating_mode: InstallOperatingMode, pub platform: PlatformTargetFormDescriptor, pub preserves_existing_user_state: bool, pub update_schema_transition: Option<UpdateSchemaTransitionKind>, pub uninstall_policy: Option<UninstallPreservationPolicy> }`.
//!   - `StoreMigrationReceiptFormDescriptor`: `{ pub layout: StoreRootLayoutFormDescriptor, pub ipc_isolated_from_store_roots: bool, pub operation: InstallOperationKind }`.
//!   - `RedirectBackupReceiptFormDescriptor` (`Copy`): `{ pub redirect_form: Option<RedirectFormDescriptor>, pub backup_snapshot_required: bool }` carrying `Some(redirect_form)` on accepted-redirect operations and `None` on `StatePreservingUninstall` restoring prior package-manager configuration without fabricating a new redirect scope, with `backup_snapshot_required` set to `true` on every emitted receipt (`SI-07`, `SI-08`, `SI-18`, `IC-06`, `IC-07`).
//!   - `CheckpointLedgerReceiptFormDescriptor`: `{ pub operation: InstallOperationKind, pub finality_mode: InstallStageFinalityMode, pub crash_repetition: InstallStageCrashRepetitionBehavior, pub outcome_record_version: SettlementOutcomeRecordVersion, pub idempotency_scope: ExecutionIdempotencyScopeKind, pub required_checkpoints: BTreeSet<InstallCheckpointKind> }` (`SI-08`, `SI-15`, `IC-07`).
//! - Closed output-slot form descriptor sum `InstallStageOutputSlotForm` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, omitting `Copy` solely because carried descriptors hold `BTreeMap`/`BTreeSet` fields, with variants declared in exact ascending `InstallStageOutputSlot` order so derived `Ord` agrees with slot identity):
//!   - Variants: `InstallReceipt(InstallReceiptFormDescriptor)`, `StoreMigrationReceipt(StoreMigrationReceiptFormDescriptor)`, `RedirectBackupReceipt(RedirectBackupReceiptFormDescriptor)`, `CompositionStatementReceipt(InstallCompositionFormDescriptor)`, `HealthReport(HealthReportFormDescriptor)`, and `CheckpointLedgerReceipt(CheckpointLedgerReceiptFormDescriptor)`.
//!   - Exposes total projections `pub const fn output_slot(&self) -> InstallStageOutputSlot` over [`crate::declaration`] and `pub const fn custody_mode(&self) -> OutputSlotCustodyMode` over [`boundary_wrappers::idempotency_primitives`], returning `OutputSlotCustodyMode::PublicMultiUse` on every variant because install receipts, store migration receipts, redirect backup receipts, composition statements, health reports, and checkpoint ledgers never carry raw custody secrets (`SI-11`, `IC-04`; single-use `OnboardingSecret` inputs commit into `DurableStoreCustody` rather than emitting cleartext output slots).
//! - Stage finality-ordering context, acceptance plan parameters, and input/output form bundles (each deriving `Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, plus `Copy` on `InstallStageFinalityOrderingContext`):
//!   - `InstallStageFinalityOrderingContext` (`Copy`): `{ pub has_downstream_or_concurrent_refusal_capable_stage: bool, pub has_non_compensable_upstream_or_concurrent_irreversible_stage: bool, pub finalizer_wired_in_plan: bool, pub compensation_wired_in_plan: bool }` carrying DAG finality-ordering predicates and saga finalizer/compensation wiring flags without any runtime payload value.
//!   - `InstallStageAcceptancePlanParams`: `{ pub stage_params: InstallStagePlanParams, pub wired_inner_families: BTreeSet<InstallStageInnerFamilyKind>, pub finality_ordering: InstallStageFinalityOrderingContext }`.
//!     Because `InstallStageIdentifier` (`Coordinator`), `InstallStageCrashRepetitionBehavior` (`IdempotentLeaseFencedReplay`), and `SettlementOutcomeRecordVersion` (`V1`) each hold one declared variant already fixed on `InstallStageMemberDeclaration` and `InstallStagePlanParams`, they are projected directly into `InstallStageOutputForms` without introducing unreachable mismatch branches.
//!   - `InstallStageInputForms`: `{ pub slots: BTreeMap<InstallStageInputSlot, InstallStageInputSlotForm> }` mapping each supplied input slot in canonical ascending `InstallStageInputSlot` order to its closed form descriptor.
//!   - `InstallStageOutputForms`: `{ pub member_id: InstallStageIdentifier, pub operation: InstallOperationKind, pub entry_surface: OnboardingEntrySurface, pub control_surface: InstallControlSurface, pub operating_mode: InstallOperatingMode, pub swarm_provisioning: SwarmClientProvisioningMode, pub identity_onboarding: IdentityOnboardingMode, pub finality_mode: InstallStageFinalityMode, pub crash_repetition: InstallStageCrashRepetitionBehavior, pub outcome_record_version: SettlementOutcomeRecordVersion, pub idempotency_scope: ExecutionIdempotencyScopeKind, pub consumed_single_use_input_slots: BTreeSet<InstallStageInputSlot>, pub single_use_commit_mode: Option<SingleUseCommitMode>, pub output_slots: BTreeMap<InstallStageOutputSlot, InstallStageOutputSlotForm>, pub output_custody_modes: BTreeMap<InstallStageOutputSlot, OutputSlotCustodyMode>, pub output_inheritance: BTreeSet<InstallStageOutputInheritance> }`.
//!     `output_inheritance` retains every entry of `declaration.output_inheritance()` whose `inherited_from_input_slot` is present in `input_forms.slots` and whose `output_slot` is present in `output_slots`.
//! - Sole acceptance entrypoint and named signature aliases (returning `Result<InstallStageOutputForms, InstallStageCompositionRefusal>` directly with zero per-function return wrapper):
//!   - `pub type InstallStageAcceptanceReturn = Result<InstallStageOutputForms, InstallStageCompositionRefusal>;`
//!   - `pub type AdmitInstallStageCompositionFn = fn(&InstallStageMemberDeclaration, InstallStageAcceptancePlanParams, InstallStageInputForms) -> InstallStageAcceptanceReturn;`
//!   - `pub fn admit_install_stage_composition(declaration: &InstallStageMemberDeclaration, plan_params: InstallStageAcceptancePlanParams, input_forms: InstallStageInputForms) -> InstallStageAcceptanceReturn`
//! - Distinct uniquely owned, secret-free, thread-safe pre-run composition refusal error `InstallStageCompositionRefusal` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles, zero raw secret bytes, zero closed-set names held as text, and returning `None` from `std::error::Error::source`; separate from `InstallStageError` and `InstallStageDeclarationError`):
//!   - Member, collaborator, execution-scope, and finality refusals: `OperationNotAdmitted { member_id: InstallStageIdentifier, operation: InstallOperationKind }`, `CollaboratorSetMismatch { declared_families: BTreeSet<InstallStageInnerFamilyKind>, wired_families: BTreeSet<InstallStageInnerFamilyKind> }`, `FinalityModeMismatch { declaration_finality: InstallStageFinalityMode, plan_finality: InstallStageFinalityMode }`, `DisallowedPrimaryExecutionScope { idempotency_scope: ExecutionIdempotencyScopeKind }`, `NonCompensableStageBeforeRefusalCapableStage { operation: InstallOperationKind, finality_mode: InstallStageFinalityMode }`, `RefusalCapableStageAfterNonCompensableStage { operation: InstallOperationKind }`, `CompensableSagaWiringMissing { operation: InstallOperationKind, finalizer_wired: bool, compensation_wired: bool }`, and `UnexpectedSagaWiringForResumableStage { operation: InstallOperationKind, finalizer_wired: bool, compensation_wired: bool }`.
//!   - Input/output slot integrity and declaration completeness refusals: `InputSlotKeyMismatch { map_slot: InstallStageInputSlot, descriptor_slot: InstallStageInputSlot }`, `CacheOnlyForbidsOnboardingSecret`, `InputSlotNotDeclared { slot: InstallStageInputSlot }`, `MissingRequiredInputSlot { operation: InstallOperationKind, slot: InstallStageInputSlot }`, `UnexpectedInputSlot { operation: InstallOperationKind, slot: InstallStageInputSlot }`, `MissingRequiredInnerFamily { operation: InstallOperationKind, inner_family: InstallStageInnerFamilyKind }`, `MissingRequiredSlotRelation { operation: InstallOperationKind, relation: InstallStageSlotRelation }`, `MissingRequiredCheckpoint { operation: InstallOperationKind, checkpoint: InstallCheckpointKind }`, and `OutputSlotNotDeclared { operation: InstallOperationKind, slot: InstallStageOutputSlot }`.
//!   - Platform, artifact, update, and six-store-root refusals: `ArtifactPlatformMismatch { expected_operating_system: TargetOperatingSystem, actual_operating_system: TargetOperatingSystem, expected_architecture: TargetCpuArchitecture, actual_architecture: TargetCpuArchitecture }`, `ArtifactVerifierMismatch { expected_verifier: ArtifactSignatureScheme, actual_verifier: ArtifactSignatureScheme }`, `UpdateArtifactVerifierMismatch { platform_verifier: ArtifactSignatureScheme, update_verifier: ArtifactSignatureScheme }`, `StoreRootAssignmentIncomplete { missing_root: InstallStoreRootKind }`, `CoincidentStoreRoots { first_root: InstallStoreRootKind, second_root: InstallStoreRootKind, shared_partition: InstallStoreRootKind }`, `IpcEndpointCoincidesWithStoreRoot`, and `UnprivilegedServiceRequiresCurrentPrincipalScope { service_facility: ServiceFacilityKind, offending_scope: StorePermissionScope }`.
//!   - Consent, redirect, onboarding-secret, repair, and uninstall refusals: `ConsentOperatingModeMismatch { plan_mode: InstallOperatingMode, consent_mode: InstallOperatingMode }`, `RedirectConsentConflict { redirect_decision: RedirectConsentDecision, consent_decision: Option<RedirectConsentDecision> }`, `RedirectMutationRequiresCompensableFinality { operation: InstallOperationKind, finality_mode: InstallStageFinalityMode }`, `OnboardingSecretRequiresConsentItem { missing_consent_item: InstallConsentItem }`, `RepairControlSurfaceMismatch { plan_surface: InstallControlSurface, invoking_surface: InstallControlSurface }`, `UninstallExplicitRemovalConfirmationRequired { policy: UninstallPreservationPolicy }`, and `UnexpectedExplicitRemovalConfirmationForDefaultUninstall`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders for every owned struct (`ArtifactBundleFormDescriptor`, `StoreRootIsolationFormDescriptor`, `UninstallRequestFormDescriptor`, `InstallReceiptFormDescriptor`, `StoreMigrationReceiptFormDescriptor`, `RedirectBackupReceiptFormDescriptor`, `CheckpointLedgerReceiptFormDescriptor`, `InstallStageFinalityOrderingContext`, `InstallStageAcceptancePlanParams`, `InstallStageInputForms`, and `InstallStageOutputForms`), with zero builders on closed enums (`InstallStageInputSlotForm`, `InstallStageOutputSlotForm`) or error (`InstallStageCompositionRefusal`), zero `Default` bounds on generic parameters, and zero `port_substitute`.
//!   - Production-typed function mock `mock_admit_install_stage_composition` matching `AdmitInstallStageCompositionFn` (`fn(&InstallStageMemberDeclaration, InstallStageAcceptancePlanParams, InstallStageInputForms) -> InstallStageAcceptanceReturn`), returning `Ok(build_install_stage_output_forms(Default::default()))` with zero extra arguments, option bags, or call-recording state.
//!
//! Branches (closed-set canonical `Ord` ordering across owned slot-form descriptors and ordered parameter/slot bundles):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `InstallStageInputSlotForm` and `InstallStageOutputSlotForm` values are compared across all declared variants and single-field differences, and every owned parameter, receipt, isolation, and bundle struct (`ArtifactBundleFormDescriptor`, `StoreRootIsolationFormDescriptor`, `UninstallRequestFormDescriptor`, `InstallReceiptFormDescriptor`, `StoreMigrationReceiptFormDescriptor`, `RedirectBackupReceiptFormDescriptor`, `CheckpointLedgerReceiptFormDescriptor`, `InstallStageFinalityOrderingContext`, `InstallStageAcceptancePlanParams`, `InstallStageInputForms`, `InstallStageOutputForms`) is compared across single-field differences.
//!   Decision: derived `Ord` ranks `InstallStageInputSlotForm` and `InstallStageOutputSlotForm` strictly in declared `InstallStageInputSlot` / `InstallStageOutputSlot` variant order and then by carried fields in declared order, and ranks every owned struct deterministically by fields in declared order.
//!   Dependency: `Ord::cmp`, `InstallStageInputSlotForm::input_slot`, and `InstallStageOutputSlotForm::output_slot`.
//!   Outcome: variant order matches ascending `InstallStageInputSlot` / `InstallStageOutputSlot` `Ord` order, and same-variant and struct comparisons order deterministically.
//!
//! Branches (`InstallStageInputSlotForm::input_slot`, `InstallStageOutputSlotForm::output_slot`, and `InstallStageOutputSlotForm::custody_mode`):
//! - `BRANCH-INPUT-SLOT-FORM-PROJECTION`: Condition: any closed `InstallStageInputSlotForm` variant is queried via `input_slot(&self)`.
//!   Decision: exhaustive `match` maps each of the ten variants to its matching `InstallStageInputSlot` variant over [`crate::declaration`].
//!   Dependency: none.
//!   Outcome: returns the exact `InstallStageInputSlot`.
//! - `BRANCH-OUTPUT-SLOT-FORM-PROJECTIONS`: Condition: any closed `InstallStageOutputSlotForm` variant is queried via `output_slot(&self)` or `custody_mode(&self)`.
//!   Decision: exhaustive `match` maps each of the six variants to its matching `InstallStageOutputSlot` and maps every install-stage output slot variant to `OutputSlotCustodyMode::PublicMultiUse` over [`boundary_wrappers::idempotency_primitives`] because raw custody secrets never appear in install receipts, store migration receipts, redirect backup receipts, composition statements, health reports, or checkpoint ledgers (`SI-11`, `IC-04`).
//!   Dependency: none.
//!   Outcome: returns the exact `InstallStageOutputSlot` or `OutputSlotCustodyMode::PublicMultiUse`.
//!
//! Branches (`admit_install_stage_composition` — member admission, collaborator set, execution scope, and DAG finality ordering):
//! - `BRANCH-ACCEPT-OPERATION-NOT-ADMITTED`: Condition: `!declaration.admitted_operations().contains(&plan_params.stage_params.operation())`.
//!   Decision: refuses any install-stage operation absent from the member declaration's `admitted_operations` set before checking collaborators, finality, or input slots (`IC-01`, `IC-05`).
//!   Dependency: `InstallStageMemberDeclaration::admitted_operations`, `InstallStageMemberDeclaration::member_id`, `InstallStagePlanParams::operation`, and `BTreeSet::contains`.
//!   Outcome: returns `Err(InstallStageCompositionRefusal::OperationNotAdmitted { member_id: declaration.member_id(), operation: plan_params.stage_params.operation() })`.
//! - `BRANCH-ACCEPT-COLLABORATOR-SET-MISMATCH`: Condition: operation is admitted and `plan_params.wired_inner_families != *declaration.inner_families()`.
//!   Decision: enforces exact `declaration.collaborators == B::SET` collaborator-set agreement between the plan's wired inner families and the member's static declaration (`IC-05`, `SI-10`).
//!   Dependency: `InstallStageMemberDeclaration::inner_families`.
//!   Outcome: returns `Err(InstallStageCompositionRefusal::CollaboratorSetMismatch { declared_families: declaration.inner_families().clone(), wired_families: plan_params.wired_inner_families })`.
//! - `BRANCH-ACCEPT-FINALITY-MODE-MISMATCH`: Condition: collaborator set matches and `plan_params.stage_params.finality_mode() != declaration.finality_mode()`.
//!   Decision: enforces exact agreement between the plan's requested finality mode and the member declaration's fixed `Compensable` or `Resumable` finality mode (`SI-08`, `IC-07`).
//!   Dependency: `InstallStagePlanParams::finality_mode` and `InstallStageMemberDeclaration::finality_mode`.
//!   Outcome: returns `Err(InstallStageCompositionRefusal::FinalityModeMismatch { declaration_finality: declaration.finality_mode(), plan_finality: plan_params.stage_params.finality_mode() })`.
//! - `BRANCH-ACCEPT-DISALLOWED-EXECUTION-SCOPE`: Condition: finality mode matches and `plan_params.stage_params.idempotency_scope()` is `ExecutionIdempotencyScopeKind::SagaCompensation` or `ExecutionIdempotencyScopeKind::SagaFinalizer`.
//!   Decision: restricts forward stage composition admission to primary execution scopes (`StageExecution` or `InnerFamilyCall`), refusing saga compensation or finalizer scopes as forward stage executions (`IC-05`, `IC-07`).
//!   Dependency: `InstallStagePlanParams::idempotency_scope`.
//!   Outcome: returns `Err(InstallStageCompositionRefusal::DisallowedPrimaryExecutionScope { idempotency_scope: plan_params.stage_params.idempotency_scope() })`.
//! - `BRANCH-ACCEPT-NON-COMPENSABLE-BEFORE-REFUSAL`: Condition: execution scope is admitted, `declaration.finality_mode() == InstallStageFinalityMode::Resumable`, and `plan_params.finality_ordering.has_downstream_or_concurrent_refusal_capable_stage` is `true`.
//!   Decision: refuses plans placing a `Resumable` install stage upstream of or concurrent with any other refusal-capable DAG stage (`SI-08`, `IC-05`, `IC-07`).
//!   Dependency: `InstallStageMemberDeclaration::finality_mode`.
//!   Outcome: returns `Err(InstallStageCompositionRefusal::NonCompensableStageBeforeRefusalCapableStage { operation, finality_mode: declaration.finality_mode() })`.
//! - `BRANCH-ACCEPT-REFUSAL-AFTER-NON-COMPENSABLE`: Condition: non-compensable upstream check passes, `declaration.can_refuse_after_admission()` is `true`, and `plan_params.finality_ordering.has_non_compensable_upstream_or_concurrent_irreversible_stage` is `true`.
//!   Decision: refuses plans placing a post-admission refusal-capable install stage downstream of or concurrent with any non-compensable or unwired irreversible DAG stage (`SI-08`, `IC-05`, `IC-07`).
//!   Dependency: `InstallStageMemberDeclaration::can_refuse_after_admission`.
//!   Outcome: returns `Err(InstallStageCompositionRefusal::RefusalCapableStageAfterNonCompensableStage { operation })`.
//! - `BRANCH-ACCEPT-COMPENSABLE-WIRING-MISSING`: Condition: finality ordering holds, `declaration.finality_mode().requires_compensation_and_finalizer()` is `true` (`Compensable`), and `!plan_params.finality_ordering.finalizer_wired_in_plan || !plan_params.finality_ordering.compensation_wired_in_plan`.
//!   Decision: requires every `Compensable` install stage to wire both its idempotent finalizer and its idempotent compensation in the admitted plan (`SI-08`, `SI-17`, `SI-18`, `IC-07`).
//!   Dependency: `InstallStageFinalityMode::requires_compensation_and_finalizer`.
//!   Outcome: returns `Err(InstallStageCompositionRefusal::CompensableSagaWiringMissing { operation, finalizer_wired: plan_params.finality_ordering.finalizer_wired_in_plan, compensation_wired: plan_params.finality_ordering.compensation_wired_in_plan })`.
//! - `BRANCH-ACCEPT-UNEXPECTED-RESUMABLE-WIRING`: Condition: finality ordering holds, `!declaration.finality_mode().requires_compensation_and_finalizer()` (`Resumable`), and `plan_params.finality_ordering.finalizer_wired_in_plan || plan_params.finality_ordering.compensation_wired_in_plan`.
//!   Decision: refuses finalizer or compensation wiring attached to a `Resumable` install stage (`IC-05`, `IC-07`).
//!   Dependency: `InstallStageFinalityMode::requires_compensation_and_finalizer`.
//!   Outcome: returns `Err(InstallStageCompositionRefusal::UnexpectedSagaWiringForResumableStage { operation, finalizer_wired: plan_params.finality_ordering.finalizer_wired_in_plan, compensation_wired: plan_params.finality_ordering.compensation_wired_in_plan })`.
//!
//! Branches (`admit_install_stage_composition` — input-slot integrity, cache-only secret prohibition, and operation slot completeness):
//! - `BRANCH-ACCEPT-INPUT-SLOT-KEY-MISMATCH`: Condition: iterating `input_forms.slots` in canonical ascending `InstallStageInputSlot` order encounters an entry `(map_slot, slot_form)` with `slot_form.input_slot() != *map_slot`.
//!   Decision: refuses mismatched slot-key / descriptor-variant pairings ahead of operation-specific inspection (`IC-05`).
//!   Dependency: `InstallStageInputSlotForm::input_slot`.
//!   Outcome: returns `Err(InstallStageCompositionRefusal::InputSlotKeyMismatch { map_slot: *map_slot, descriptor_slot: slot_form.input_slot() })`.
//! - `BRANCH-ACCEPT-CACHE-ONLY-FORBIDS-ONBOARDING-SECRET`: Condition: slot keys agree, `plan_params.stage_params.operating_mode() == InstallOperatingMode::CacheOnly`, and `input_forms.slots.contains_key(&InstallStageInputSlot::OnboardingSecret)`.
//!   Decision: refuses custody onboarding secret inputs under `CacheOnly` mode ahead of declaration-slot scans so `SI-20` zero-identity violations surface with exact classification (`SI-20`).
//!   Dependency: `InstallStagePlanParams::operating_mode` and `BTreeMap::contains_key`.
//!   Outcome: returns `Err(InstallStageCompositionRefusal::CacheOnlyForbidsOnboardingSecret)`.
//! - `BRANCH-ACCEPT-INPUT-SLOT-NOT-DECLARED`: Condition: iterating `input_forms.slots.keys()` in canonical ascending order encounters a slot absent from `declaration.accepted_input_slots()`.
//!   Decision: refuses any supplied input slot not declared as accepted on the member (`IC-05`).
//!   Dependency: `InstallStageMemberDeclaration::accepted_input_slots` and `BTreeSet::contains`.
//!   Outcome: returns `Err(InstallStageCompositionRefusal::InputSlotNotDeclared { slot })`.
//! - `BRANCH-ACCEPT-MISSING-REQUIRED-INPUT-SLOT`: Condition: iterating the exact required `BTreeSet<InstallStageInputSlot>` for `(operation, operating_mode, repair_components)` in canonical ascending order encounters a slot absent from `input_forms.slots`:
//!   `CleanInstall` requires `{PlatformContext, ArtifactBundle, StoreRootLayout, ConsentRecord, RedirectConfig, CompositionPlan}` plus `OnboardingSecret` when `operating_mode == FullNetworked`;
//!   `IdempotentReinstall` and `ResumeInterrupted` require `{PlatformContext, ArtifactBundle, StoreRootLayout, ConsentRecord, RedirectConfig, CompositionPlan}`;
//!   `StoreRootMigration` requires `{PlatformContext, StoreRootLayout}`;
//!   `Repair` requires `{PlatformContext, RepairRequest}` plus `ArtifactBundle` when `RepairRequest::target_components()` contains `Binaries`, `StoreRootLayout` when it contains `StorePermissions`, and `CompositionPlan` when it contains `AdapterComposition` (checking `PlatformContext` and `RepairRequest` ahead of component-derived slots so `target_components()` is available, then scanning the full required set in ascending `InstallStageInputSlot` order);
//!   `SignedAtomicUpdate` requires `{PlatformContext, ArtifactBundle, CompositionPlan, UpdateManifest}`;
//!   `StatePreservingUninstall` requires `{PlatformContext, UninstallRequest}`.
//!   Decision: rejects any incomplete install-stage input-form bundle before decode or execution (`IC-05`, `SI-01`..`SI-20`, `IC-01`..`IC-08`).
//!   Dependency: `RepairFormDescriptor::target_components` and `BTreeMap::contains_key`.
//!   Outcome: returns `Err(InstallStageCompositionRefusal::MissingRequiredInputSlot { operation, slot })`.
//! - `BRANCH-ACCEPT-UNEXPECTED-INPUT-SLOT`: Condition: all required input slots are present and iterating `input_forms.slots.keys()` in ascending order encounters a slot absent from the admitted `required ∪ optional` set for `(operation, operating_mode)`:
//!   `CleanInstall` admits zero optional slots;
//!   `IdempotentReinstall` and `ResumeInterrupted` admit optional `OnboardingSecret` solely when `operating_mode == FullNetworked`;
//!   `StoreRootMigration` admits optional `ConsentRecord`;
//!   `Repair` admits optional `ArtifactBundle`, `StoreRootLayout`, `ConsentRecord`, `RedirectConfig`, `CompositionPlan`, plus `OnboardingSecret` solely when `operating_mode == FullNetworked`;
//!   `SignedAtomicUpdate` and `StatePreservingUninstall` admit optional `StoreRootLayout` and `ConsentRecord`.
//!   Decision: fails closed on extraneous or cross-operation input slots (`IC-05`, `SI-14`..`SI-18`).
//!   Dependency: `BTreeSet::contains`.
//!   Outcome: returns `Err(InstallStageCompositionRefusal::UnexpectedInputSlot { operation, slot })`.
//!
//! Branches (`admit_install_stage_composition` — platform, artifact, update, six-store-root non-coincidence, consent, redirect, onboarding-secret, repair, and uninstall checks):
//! - `BRANCH-ACCEPT-ARTIFACT-PLATFORM-MISMATCH`: Condition: `ArtifactBundle` is supplied and `artifact.operating_system != platform.operating_system() || artifact.architecture != platform.architecture()`.
//!   Decision: refuses wrong-OS or wrong-architecture native artifacts before verification or activation (`SI-03`, `SI-04`, `IC-02`).
//!   Dependency: `PlatformTargetFormDescriptor::operating_system` and `PlatformTargetFormDescriptor::architecture`.
//!   Outcome: returns `Err(InstallStageCompositionRefusal::ArtifactPlatformMismatch { expected_operating_system: platform.operating_system(), actual_operating_system: artifact.operating_system, expected_architecture: platform.architecture(), actual_architecture: artifact.architecture })`.
//! - `BRANCH-ACCEPT-ARTIFACT-VERIFIER-MISMATCH`: Condition: `ArtifactBundle` OS and architecture match `PlatformContext` and `artifact.artifact_verifier != platform.artifact_verifier()`.
//!   Decision: refuses artifact bundles signed under a different `ArtifactSignatureScheme` than the platform target's admitted verifier (`SI-04`, `IC-02`).
//!   Dependency: `PlatformTargetFormDescriptor::artifact_verifier`.
//!   Outcome: returns `Err(InstallStageCompositionRefusal::ArtifactVerifierMismatch { expected_verifier: platform.artifact_verifier(), actual_verifier: artifact.artifact_verifier })`.
//! - `BRANCH-ACCEPT-UPDATE-VERIFIER-MISMATCH`: Condition: `UpdateManifest` is supplied (`SignedAtomicUpdate`) and `update.artifact_verifier() != platform.artifact_verifier()`.
//!   Decision: refuses signed atomic updates whose verifier disagrees with the authenticated platform target and artifact bundle verifier (`SI-04`, `SI-17`, `IC-02`).
//!   Dependency: `UpdateFormDescriptor::artifact_verifier` and `PlatformTargetFormDescriptor::artifact_verifier`.
//!   Outcome: returns `Err(InstallStageCompositionRefusal::UpdateArtifactVerifierMismatch { platform_verifier: platform.artifact_verifier(), update_verifier: update.artifact_verifier() })`.
//! - `BRANCH-ACCEPT-STORE-ROOT-ASSIGNMENT-INCOMPLETE`: Condition: `StoreRootLayout` is supplied and scanning `InstallStoreRootKind::ALL` in canonical ascending order encounters a root absent from `store_layout.root_target_assignments`.
//!   Decision: refuses incomplete six-store-root partition assignments before provisioning or migration (`SI-05`, `SI-14`, `IC-07`).
//!   Dependency: `BTreeMap::get`.
//!   Outcome: returns `Err(InstallStageCompositionRefusal::StoreRootAssignmentIncomplete { missing_root })`.
//! - `BRANCH-ACCEPT-COINCIDENT-STORE-ROOTS`: Condition: all six `InstallStoreRootKind::ALL` roots are present in `store_layout.root_target_assignments` and scanning `InstallStoreRootKind::ALL` in canonical ascending order finds two distinct logical roots (`first_root < second_root`) mapped to the same `shared_partition`.
//!   Decision: enforces strict pairwise non-coincidence across `Configuration`, `PlaintextCas`, `OwnedCiphertext`, `DurableJob`, `LogsAndMetrics`, and `Temporary` store roots (`SI-05`, `SI-14`, `IC-07`).
//!   Dependency: `BTreeMap::insert`.
//!   Outcome: returns `Err(InstallStageCompositionRefusal::CoincidentStoreRoots { first_root, second_root, shared_partition })`.
//! - `BRANCH-ACCEPT-IPC-COINCIDES-WITH-STORE-ROOT`: Condition: six-store-root partition assignments are complete and pairwise distinct and `!store_layout.ipc_isolated_from_store_roots`.
//!   Decision: refuses layouts where the local IPC endpoint coincides with any of the six store roots (`SI-05`).
//!   Dependency: none.
//!   Outcome: returns `Err(InstallStageCompositionRefusal::IpcEndpointCoincidesWithStoreRoot)`.
//! - `BRANCH-ACCEPT-UNPRIVILEGED-SERVICE-PERMISSION-SCOPE`: Condition: `StoreRootLayout` is supplied, store roots and IPC isolation hold, `!platform.service_facility().requires_elevation()` (`SystemdUser`, `LaunchdUserAgent`, or `WindowsScheduledTask`), and either any root in `InstallStoreRootKind::ALL` maps in `store_layout.layout.root_scopes()` to `StorePermissionScope::ServicePrincipalScoped` or `store_layout.layout.ipc_endpoint_scope() == StorePermissionScope::ServicePrincipalScoped`.
//!   Decision: refuses system-service principal permissioning under an unprivileged user service so ordinary-user installs enforce `StorePermissionScope::CurrentPrincipalOnly` across every store root and IPC endpoint (`SI-05`, `SI-06`, `IC-03`).
//!   Dependency: `PlatformTargetFormDescriptor::service_facility`, `ServiceFacilityKind::requires_elevation`, `StoreRootLayoutFormDescriptor::root_scopes`, and `StoreRootLayoutFormDescriptor::ipc_endpoint_scope`.
//!   Outcome: returns `Err(InstallStageCompositionRefusal::UnprivilegedServiceRequiresCurrentPrincipalScope { service_facility: platform.service_facility(), offending_scope: StorePermissionScope::ServicePrincipalScoped })`.
//! - `BRANCH-ACCEPT-CONSENT-MODE-MISMATCH`: Condition: `ConsentRecord` is supplied and `consent.operating_mode() != plan_params.stage_params.operating_mode()`.
//!   Decision: refuses consent records whose `FullNetworked` vs `CacheOnly` operating mode disagrees with the stage plan (`SI-19`, `SI-20`).
//!   Dependency: `InstallConsentFormDescriptor::operating_mode` and `InstallStagePlanParams::operating_mode`.
//!   Outcome: returns `Err(InstallStageCompositionRefusal::ConsentOperatingModeMismatch { plan_mode: plan_params.stage_params.operating_mode(), consent_mode: consent.operating_mode() })`.
//! - `BRANCH-ACCEPT-REDIRECT-CONSENT-CONFLICT`: Condition: `RedirectConfig` is supplied and either (`redirect_config.consent_decision() == RedirectConsentDecision::Accepted` while `ConsentRecord` is absent or its `PackageManagerRedirect` entry is not `Some(RedirectConsentDecision::Accepted)`) or (`redirect_config.consent_decision() == RedirectConsentDecision::Declined` while `ConsentRecord`'s `PackageManagerRedirect` entry equals `Some(RedirectConsentDecision::Accepted)`).
//!   Decision: enforces exact agreement between the recorded package-manager redirect consent disposition and the redirect configuration applied (`SI-07`, `SI-19`, `IC-06`).
//!   Dependency: `RedirectFormDescriptor::consent_decision`, `InstallConsentFormDescriptor::item_decisions`, and `BTreeMap::get`.
//!   Outcome: returns `Err(InstallStageCompositionRefusal::RedirectConsentConflict { redirect_decision: redirect_config.consent_decision(), consent_decision })`.
//! - `BRANCH-ACCEPT-REDIRECT-MUTATION-REQUIRES-COMPENSABLE`: Condition: `RedirectConfig` consent aligns, `redirect_config.requires_backup_snapshot()` is `true` (`AcceptedWithBackup`), and `declaration.finality_mode() != InstallStageFinalityMode::Compensable`.
//!   Decision: mandates `Compensable` finality whenever package-manager configuration is modified so pre-change backup and rollback compensation are always active even on reinstall, resume, or repair (`SI-07`, `SI-08`, `IC-06`, `IC-07`).
//!   Dependency: `RedirectFormDescriptor::requires_backup_snapshot` and `InstallStageMemberDeclaration::finality_mode`.
//!   Outcome: returns `Err(InstallStageCompositionRefusal::RedirectMutationRequiresCompensableFinality { operation, finality_mode: declaration.finality_mode() })`.
//! - `BRANCH-ACCEPT-ONBOARDING-SECRET-CONSENT-MISSING`: Condition: `OnboardingSecret` is supplied (`FullNetworked`) and scanning `[InstallConsentItem::CustodyUserPresence, InstallConsentItem::RecoveryConfirmation]` in ascending `Ord` order finds `ConsentRecord` absent or `consent.item_decisions().get(&item) != Some(&RedirectConsentDecision::Accepted)`.
//!   Decision: requires explicit `CustodyUserPresence` and `RecoveryConfirmation` consent acceptance before custody onboarding consumes a single-use secret (`SI-11`, `SI-19`).
//!   Dependency: `InstallConsentFormDescriptor::item_decisions` and `BTreeMap::get`.
//!   Outcome: returns `Err(InstallStageCompositionRefusal::OnboardingSecretRequiresConsentItem { missing_consent_item: item })`.
//! - `BRANCH-ACCEPT-REPAIR-SURFACE-MISMATCH`: Condition: `RepairRequest` is supplied (`Repair`) and `repair.invoking_surface() != plan_params.stage_params.control_surface()`.
//!   Decision: enforces exact agreement between the invoking CLI, Tauri desktop, extension, or daemon IPC control surface and the plan's declared `control_surface` (`SI-16`, `IC-04`, `IC-08`).
//!   Dependency: `RepairFormDescriptor::invoking_surface` and `InstallStagePlanParams::control_surface`.
//!   Outcome: returns `Err(InstallStageCompositionRefusal::RepairControlSurfaceMismatch { plan_surface: plan_params.stage_params.control_surface(), invoking_surface: repair.invoking_surface() })`.
//! - `BRANCH-ACCEPT-UNINSTALL-CONFIRMATION-REQUIRED`: Condition: `UninstallRequest` is supplied (`StatePreservingUninstall`), `uninstall.preservation_policy.requires_explicit_removal_confirmation()` is `true`, and `!uninstall.explicit_removal_confirmed`.
//!   Decision: refuses destructive removal of identity/recovery material or plaintext CAS without explicit user removal confirmation (`SI-18`).
//!   Dependency: `UninstallPreservationPolicy::requires_explicit_removal_confirmation`.
//!   Outcome: returns `Err(InstallStageCompositionRefusal::UninstallExplicitRemovalConfirmationRequired { policy: uninstall.preservation_policy })`.
//! - `BRANCH-ACCEPT-UNINSTALL-UNEXPECTED-CONFIRMATION`: Condition: `UninstallRequest` is supplied (`StatePreservingUninstall`), `!uninstall.preservation_policy.requires_explicit_removal_confirmation()` (`PreserveUserStateDefault`), and `uninstall.explicit_removal_confirmed` is `true`.
//!   Decision: refuses contradictory explicit-removal confirmation attached to default state-preserving uninstall (`SI-18`).
//!   Dependency: `UninstallPreservationPolicy::requires_explicit_removal_confirmation`.
//!   Outcome: returns `Err(InstallStageCompositionRefusal::UnexpectedExplicitRemovalConfirmationForDefaultUninstall)`.
//!
//! Branches (`admit_install_stage_composition` — declaration inner-family, cross-slot-relation, checkpoint, and output-slot completeness, plus admitted output emission):
//! - `BRANCH-ACCEPT-MISSING-REQUIRED-INNER-FAMILY`: Condition: all slot-form checks pass and `declaration.inner_families()` omits an `InstallStageInnerFamilyKind` required for `(operation, operating_mode, swarm_provisioning, input_forms)`, scanned in canonical ascending `InstallStageInnerFamilyKind::ALL` order:
//!   always `{PlatformPaths, Lifecycle, Storage, Filesystem, IdempotencyStore}` plus `Ipc` on every non-uninstall operation;
//!   `ArtifactVerifier` whenever `ArtifactBundle` is supplied;
//!   `Cas` whenever `StoreRootLayout` or `CompositionPlan` is supplied or `StatePreservingUninstall` has `!preservation_policy.preserves_plaintext_cas()`;
//!   `Redirect` whenever `RedirectConfig` is `AcceptedWithBackup` or `operation == StatePreservingUninstall`;
//!   `Firewall` whenever `ConsentRecord` maps `OsPermissionOrFirewall` to `Accepted`;
//!   `PackageHost` and `Ingest` whenever `CompositionPlan` is supplied;
//!   when `CompositionPlan` is supplied under `FullNetworked`, `{Custody, Identity, Submission, Chain, Hashing, Kdf, Signature, ChainForms, Envelope}` plus `{Transport, Discovery, SeedHost}` whenever `swarm_provisioning == SwarmClientProvisioningMode::OwnedDefault` (`SI-09`);
//!   `{CredentialStore, Custody, Identity, AtRestCipher}` whenever `OnboardingSecret` is supplied (`SI-11`);
//!   and `{CredentialStore, Custody}` on `StatePreservingUninstall` when `!preservation_policy.preserves_identity_and_recovery()`.
//!   Decision: refuses under-declared member collaborator sets before construction or execution (`IC-05`, `SI-01`..`SI-20`, `IC-01`..`IC-08`).
//!   Dependency: `InstallStageMemberDeclaration::inner_families`, `InstallStagePlanParams::operating_mode`, `InstallStagePlanParams::swarm_provisioning`, `InstallConsentFormDescriptor::item_decisions`, `RedirectFormDescriptor::requires_backup_snapshot`, `UninstallPreservationPolicy::preserves_identity_and_recovery`, `UninstallPreservationPolicy::preserves_plaintext_cas`, `BTreeMap::get`, and `BTreeSet::contains`.
//!   Outcome: returns `Err(InstallStageCompositionRefusal::MissingRequiredInnerFamily { operation, inner_family })`.
//! - `BRANCH-ACCEPT-MISSING-REQUIRED-SLOT-RELATION`: Condition: required inner families hold and `declaration.cross_slot_relations()` omits a required `InstallStageSlotRelation`, scanned in canonical ascending `InstallStageSlotRelation::ALL` order:
//!   `PlatformMatchesArtifactVerifierAndService` on every operation;
//!   `StoreRootsDistinctAndComplete` whenever `StoreRootLayout` is supplied;
//!   `CacheOnlyForbidsIdentityAndNetworkConsent` whenever `operating_mode == CacheOnly` or `ConsentRecord` is supplied;
//!   `AcceptedRedirectRequiresBackupSnapshot` whenever `RedirectConfig` is `AcceptedWithBackup` or `operation == StatePreservingUninstall`;
//!   `CompositionMatchesReleaseCompatibilitySet` whenever `CompositionPlan` is supplied;
//!   `ReadyHealthRequiresActiveProbe` on every non-uninstall operation;
//!   `UpdateTransitionMatchesSchemaVersions` on `SignedAtomicUpdate`;
//!   `UninstallPreservesUserStateUnlessExplicitlyConfirmed` on `StatePreservingUninstall`;
//!   and `PostEffectRefusalRequiresCompensableFinality` whenever `declaration.refusal_can_follow_own_effect()` or `declaration.finality_mode() == InstallStageFinalityMode::Compensable`.
//!   Decision: refuses member declarations omitting required cross-slot provenance or safety invariants (`IC-05`, `SI-03`..`SI-20`).
//!   Dependency: `InstallStageMemberDeclaration::cross_slot_relations`, `InstallStageMemberDeclaration::refusal_can_follow_own_effect`, `InstallStageMemberDeclaration::finality_mode`, `InstallStagePlanParams::operating_mode`, `RedirectFormDescriptor::requires_backup_snapshot`, and `BTreeSet::contains`.
//!   Outcome: returns `Err(InstallStageCompositionRefusal::MissingRequiredSlotRelation { operation, relation })`.
//! - `BRANCH-ACCEPT-MISSING-REQUIRED-CHECKPOINT`: Condition: required cross-slot relations hold and `declaration.admitted_checkpoints()` omits a required `InstallCheckpointKind`, scanned in canonical ascending `InstallCheckpointKind::ALL` order:
//!   `PlatformDetected` on every operation;
//!   `ArtifactsAuthenticated` whenever `ArtifactBundle` is supplied;
//!   `StoresProvisioned` whenever `StoreRootLayout` is supplied;
//!   `ConfigBackedUp` whenever `declaration.finality_mode() == InstallStageFinalityMode::Compensable`;
//!   `ServiceRegistered` on `CleanInstall`, `IdempotentReinstall`, `ResumeInterrupted`, `SignedAtomicUpdate`, `StatePreservingUninstall`, and `Repair` with `RepairComponentKind::ServiceRegistration`;
//!   `RedirectApplied` whenever `RedirectConfig` is `AcceptedWithBackup` or `operation == StatePreservingUninstall`;
//!   `CompositionAdmitted` whenever `CompositionPlan` is supplied;
//!   `IdentityAndCustodyInitialized` whenever `OnboardingSecret` is supplied;
//!   and `HealthVerified` on every non-uninstall operation.
//!   Decision: refuses member declarations omitting durable checkpoints required for interrupted recovery, migration, repair, update, or uninstall (`SI-08`, `SI-15`..`SI-18`, `IC-07`).
//!   Dependency: `InstallStageMemberDeclaration::admitted_checkpoints`, `InstallStageMemberDeclaration::finality_mode`, `RedirectFormDescriptor::requires_backup_snapshot`, `RepairFormDescriptor::target_components`, and `BTreeSet::contains`.
//!   Outcome: returns `Err(InstallStageCompositionRefusal::MissingRequiredCheckpoint { operation, checkpoint })`.
//! - `BRANCH-ACCEPT-OUTPUT-SLOT-NOT-DECLARED`: Condition: required checkpoints hold and any computed `InstallStageOutputSlot` (`InstallReceipt` and `CheckpointLedgerReceipt` on every operation; `StoreMigrationReceipt` whenever `StoreRootLayout` is supplied; `RedirectBackupReceipt` whenever `RedirectConfig` is `AcceptedWithBackup` or `operation == StatePreservingUninstall`; `CompositionStatementReceipt` whenever `CompositionPlan` is supplied; and `HealthReport` on every non-uninstall operation), scanned in canonical ascending `InstallStageOutputSlot` order, is absent from `declaration.emitted_output_slots()`.
//!   Decision: refuses member declarations that do not declare every output slot the operation emits (`IC-05`).
//!   Dependency: `InstallStageMemberDeclaration::emitted_output_slots` and `BTreeSet::contains`.
//!   Outcome: returns `Err(InstallStageCompositionRefusal::OutputSlotNotDeclared { operation, slot })`.
//! - `BRANCH-ACCEPT-ADMITTED`: Condition: all member, collaborator, finality-ordering, input-slot, platform/artifact/update, store-root non-coincidence, consent/redirect, onboarding-secret, repair/uninstall, inner-family, relation, checkpoint, and output-slot checks succeed.
//!   Decision: computes `output_slots`:
//!   `InstallReceipt` sets `preserves_existing_user_state` to `uninstall.preservation_policy.preserves_identity_and_recovery() && uninstall.preservation_policy.preserves_plaintext_cas()` on `StatePreservingUninstall` and `operation.preserves_existing_user_state()` on every other operation, with `update_schema_transition` set to `Some(update.schema_transition())` when `UpdateManifest` is supplied (else `None`) and `uninstall_policy` set to `Some(uninstall.preservation_policy)` when `UninstallRequest` is supplied (else `None`);
//!   `RedirectBackupReceipt` sets `redirect_form` to `Some(redirect_config)` on accepted-redirect operations or `None` on `StatePreservingUninstall` with `backup_snapshot_required: true`;
//!   `HealthReport` projects `HealthReportFormDescriptor { health_state: InstallHealthState::Ready, probe_basis: HealthProbeBasis::ActiveEndToEndProbe, control_surface }` on non-uninstall operations per `SI-13` and `IC-08`, and `CheckpointLedgerReceipt` carries `required_checkpoints`;
//!   computes `output_custody_modes` via `InstallStageOutputSlotForm::custody_mode`, `consumed_single_use_input_slots` (`{OnboardingSecret}` iff supplied) with `single_use_commit_mode` (`Some(onboarding_secret.commit_mode())` iff supplied), and `output_inheritance` filtered to entries whose input and output slots are both present.
//!   Dependency: `InstallStageOutputSlotForm::custody_mode`, `InstallOperationKind::preserves_existing_user_state`, `UninstallPreservationPolicy::preserves_identity_and_recovery`, `UninstallPreservationPolicy::preserves_plaintext_cas`, `UpdateFormDescriptor::schema_transition`, `OnboardingSecretFormDescriptor::commit_mode`, and `InstallStageMemberDeclaration::output_inheritance`.
//!   Outcome: returns `Ok(InstallStageOutputForms)` directly with zero per-function return wrapper.
//!
//! Branches (`InstallStageCompositionRefusal::fmt` for `std::fmt::Display` and `std::error::Error::source`):
//! - `BRANCH-REFUSAL-DISPLAY-SECRET-FREE`: Condition: any `InstallStageCompositionRefusal` variant is formatted via `std::fmt::Display` or inspected via `std::error::Error::source`.
//!   Decision: exhaustive `match` formats non-secret refusal diagnostics strictly from closed identifier `.name()` projections, bounded counts, and booleans without raw secret material, and `Error::source` returns `None` across all direct variants.
//!   Dependency: closed-set `.name()` projections over [`crate::declaration`] and [`boundary_wrappers::idempotency_primitives`] and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result` (`None` from `source`).

mod completeness_and_outputs;
mod error_fmt;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_receipts;
mod slot_checks;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_completeness_and_display;
#[cfg(test)]
mod test_domain_checks;
#[cfg(test)]
mod test_input_slots;
#[cfg(test)]
mod test_member_and_finality;
#[cfg(test)]
mod test_operations;
#[cfg(test)]
mod test_platform_and_stores;
mod validation;

use crate::declaration::InstallStageMemberDeclaration;

pub use self::interface::{
    AdmitInstallStageCompositionFn, ArtifactBundleFormDescriptor,
    CheckpointLedgerReceiptFormDescriptor, InstallReceiptFormDescriptor,
    InstallStageAcceptancePlanParams, InstallStageAcceptanceReturn, InstallStageCompositionRefusal,
    InstallStageFinalityOrderingContext, InstallStageInputForms, InstallStageInputSlotForm,
    InstallStageOutputForms, InstallStageOutputSlotForm, RedirectBackupReceiptFormDescriptor,
    StoreMigrationReceiptFormDescriptor, StoreRootIsolationFormDescriptor,
    UninstallRequestFormDescriptor,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    ArtifactBundleFormDescriptorOverrides, CheckpointLedgerReceiptFormDescriptorOverrides,
    InstallReceiptFormDescriptorOverrides, InstallStageAcceptancePlanParamsOverrides,
    InstallStageFinalityOrderingContextOverrides, InstallStageInputFormsOverrides,
    InstallStageOutputFormsOverrides, RedirectBackupReceiptFormDescriptorOverrides,
    StoreMigrationReceiptFormDescriptorOverrides, StoreRootIsolationFormDescriptorOverrides,
    UninstallRequestFormDescriptorOverrides, build_artifact_bundle_form_descriptor,
    build_checkpoint_ledger_receipt_form_descriptor, build_install_receipt_form_descriptor,
    build_install_stage_acceptance_plan_params, build_install_stage_finality_ordering_context,
    build_install_stage_input_forms, build_install_stage_output_forms,
    build_redirect_backup_receipt_form_descriptor, build_store_migration_receipt_form_descriptor,
    build_store_root_isolation_form_descriptor, build_uninstall_request_form_descriptor,
    mock_admit_install_stage_composition,
};

/// Admits or refuses an `install-stage-port` composition ahead of execution or product decoding solely from static member declarations, validated plan parameters, wired collaborator sets, DAG finality ordering, and closed slot form descriptors (`IC-05`, `SI-01` to `SI-20`, `IC-01` to `IC-08`).
///
/// # Examples
///
/// ```
/// // Covers: SI-05, SI-08, SI-13, SI-14, IC-01, IC-05, IC-07, IC-08, BRANCH-INPUT-SLOT-FORM-PROJECTION, BRANCH-OUTPUT-SLOT-FORM-PROJECTIONS, BRANCH-ACCEPT-ADMITTED, BRANCH-ACCEPT-COINCIDENT-STORE-ROOTS, BRANCH-REFUSAL-DISPLAY-SECRET-FREE
/// // Contract: admit_install_stage_composition admits a distinct six-store-root StoreRootMigration and refuses coincident store roots with a secret-free CoincidentStoreRoots refusal whose Error::source() is None.
/// // Arrange: Coordinator declaration, Compensable StoreRootMigration plan params, a pairwise-distinct six-store-root layout, and a layout colliding PlaintextCas and OwnedCiphertext.
/// // Act: call admit_install_stage_composition on both layouts and inspect slot projections, output custody modes, refusal Display, and Error::source().
/// // Assert: distinct layout admits with four PublicMultiUse output slots; coincident layout fails with CoincidentStoreRoots, non-empty secret-free Display, and Error::source() == None.
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::error::Error;
///
/// use boundary_wrappers::idempotency_primitives::{
///     ExecutionIdempotencyScopeKind, OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
/// };
/// use install_stage_port::acceptance::{
///     InstallStageAcceptancePlanParams, InstallStageCompositionRefusal,
///     InstallStageFinalityOrderingContext, InstallStageInputForms, InstallStageInputSlotForm,
///     InstallStageOutputSlotForm, StoreRootIsolationFormDescriptor,
///     admit_install_stage_composition,
/// };
/// use install_stage_port::declaration::{
///     ArtifactSignatureScheme, IdentityOnboardingMode, InstallCheckpointKind,
///     InstallControlSurface, InstallOperatingMode, InstallOperationKind,
///     InstallStageCrashRepetitionBehavior, InstallStageDeclarationEncodingVersion,
///     InstallStageFinalityMode, InstallStageIdentifier, InstallStageInnerFamilyKind,
///     InstallStageInputSlot, InstallStageMemberDeclaration,
///     InstallStageMemberDeclarationConstructorParams, InstallStageOutputSlot,
///     InstallStagePlanParams, InstallStagePlanParamsConstructorParams, InstallStageSlotRelation,
///     InstallStoreRootKind, OnboardingEntrySurface, PlatformTargetFormDescriptor,
///     PlatformTargetFormDescriptorConstructorParams, ServiceFacilityKind, StorePermissionScope,
///     StoreRootLayoutFormDescriptor, StoreRootLayoutFormDescriptorConstructorParams,
///     SwarmClientProvisioningMode, TargetCpuArchitecture, TargetOperatingSystem,
/// };
///
/// // Arrange
/// let declaration = InstallStageMemberDeclaration::try_new(
///     InstallStageMemberDeclarationConstructorParams {
///         member_id: InstallStageIdentifier::Coordinator,
///         encoding_version: InstallStageDeclarationEncodingVersion::V1,
///         accepted_input_slots: BTreeSet::from([
///             InstallStageInputSlot::PlatformContext,
///             InstallStageInputSlot::StoreRootLayout,
///         ]),
///         emitted_output_slots: BTreeSet::from([
///             InstallStageOutputSlot::InstallReceipt,
///             InstallStageOutputSlot::StoreMigrationReceipt,
///             InstallStageOutputSlot::HealthReport,
///             InstallStageOutputSlot::CheckpointLedgerReceipt,
///         ]),
///         output_inheritance: BTreeSet::new(),
///         cross_slot_relations: BTreeSet::from(InstallStageSlotRelation::ALL),
///         inner_families: BTreeSet::from(InstallStageInnerFamilyKind::ALL),
///         admitted_operations: BTreeSet::from(InstallOperationKind::ALL),
///         admitted_checkpoints: BTreeSet::from(InstallCheckpointKind::ALL),
///         performs_irreversible_effect: true,
///         finality_mode: InstallStageFinalityMode::Compensable,
///         declares_idempotent_compensation: true,
///         declares_idempotent_finalizer: true,
///         crash_repetition: InstallStageCrashRepetitionBehavior::IdempotentLeaseFencedReplay,
///         can_refuse_after_admission: true,
///         refusal_can_follow_own_effect: true,
///     },
/// )?;
/// let plan_params = InstallStageAcceptancePlanParams {
///     stage_params: InstallStagePlanParams::try_new(InstallStagePlanParamsConstructorParams {
///         entry_surface: OnboardingEntrySurface::NpmBootstrap,
///         control_surface: InstallControlSurface::Cli,
///         operation: InstallOperationKind::StoreRootMigration,
///         operating_mode: InstallOperatingMode::FullNetworked,
///         swarm_provisioning: SwarmClientProvisioningMode::OwnedDefault,
///         identity_onboarding: IdentityOnboardingMode::CreateNewIdentity,
///         finality_mode: InstallStageFinalityMode::Compensable,
///         outcome_record_version: SettlementOutcomeRecordVersion::V1,
///         idempotency_scope: ExecutionIdempotencyScopeKind::StageExecution,
///         active_probe_timeout_millis: 30_000,
///         checkpoint_lease_ttl_millis: 60_000,
///     })?,
///     wired_inner_families: BTreeSet::from(InstallStageInnerFamilyKind::ALL),
///     finality_ordering: InstallStageFinalityOrderingContext {
///         has_downstream_or_concurrent_refusal_capable_stage: false,
///         has_non_compensable_upstream_or_concurrent_irreversible_stage: false,
///         finalizer_wired_in_plan: true,
///         compensation_wired_in_plan: true,
///     },
/// };
/// let platform = PlatformTargetFormDescriptor::try_new(
///     PlatformTargetFormDescriptorConstructorParams {
///         operating_system: TargetOperatingSystem::Linux,
///         architecture: TargetCpuArchitecture::X86_64,
///         service_facility: ServiceFacilityKind::SystemdUser,
///         artifact_verifier: ArtifactSignatureScheme::Sigstore,
///     },
/// )?;
/// let layout = StoreRootLayoutFormDescriptor::try_new(
///     StoreRootLayoutFormDescriptorConstructorParams {
///         root_scopes: InstallStoreRootKind::ALL
///             .into_iter()
///             .map(|root| (root, StorePermissionScope::CurrentPrincipalOnly))
///             .collect(),
///         ipc_endpoint_scope: StorePermissionScope::CurrentPrincipalOnly,
///     },
/// )?;
/// let distinct_assignments: BTreeMap<InstallStoreRootKind, InstallStoreRootKind> =
///     InstallStoreRootKind::ALL.into_iter().map(|r| (r, r)).collect();
/// let mut coincident_assignments = distinct_assignments.clone();
/// coincident_assignments.insert(
///     InstallStoreRootKind::OwnedCiphertext,
///     InstallStoreRootKind::PlaintextCas,
/// );
/// let platform_form = InstallStageInputSlotForm::PlatformContext(platform);
/// let valid_inputs = InstallStageInputForms {
///     slots: BTreeMap::from([
///         (platform_form.input_slot(), platform_form.clone()),
///         (
///             InstallStageInputSlot::StoreRootLayout,
///             InstallStageInputSlotForm::StoreRootLayout(StoreRootIsolationFormDescriptor {
///                 layout: layout.clone(),
///                 root_target_assignments: distinct_assignments,
///                 ipc_isolated_from_store_roots: true,
///             }),
///         ),
///     ]),
/// };
/// let coincident_inputs = InstallStageInputForms {
///     slots: BTreeMap::from([
///         (platform_form.input_slot(), platform_form),
///         (
///             InstallStageInputSlot::StoreRootLayout,
///             InstallStageInputSlotForm::StoreRootLayout(StoreRootIsolationFormDescriptor {
///                 layout,
///                 root_target_assignments: coincident_assignments,
///                 ipc_isolated_from_store_roots: true,
///             }),
///         ),
///     ]),
/// };
///
/// // Act
/// let admitted = admit_install_stage_composition(&declaration, plan_params.clone(), valid_inputs)?;
/// let refused = admit_install_stage_composition(&declaration, plan_params, coincident_inputs)
///     .err()
///     .ok_or("coincident store roots must be refused")?;
///
/// // Assert
/// assert_eq!(admitted.output_slots.len(), 4);
/// assert!(admitted.output_slots.values().all(|form| {
///     form.custody_mode() == OutputSlotCustodyMode::PublicMultiUse
///         && admitted.output_slots.contains_key(&form.output_slot())
/// }));
/// assert!(matches!(
///     admitted.output_slots.get(&InstallStageOutputSlot::StoreMigrationReceipt),
///     Some(InstallStageOutputSlotForm::StoreMigrationReceipt(_))
/// ));
/// assert_eq!(
///     refused,
///     InstallStageCompositionRefusal::CoincidentStoreRoots {
///         first_root: InstallStoreRootKind::PlaintextCas,
///         second_root: InstallStoreRootKind::OwnedCiphertext,
///         shared_partition: InstallStoreRootKind::PlaintextCas,
///     }
/// );
/// assert!(refused.to_string().contains("owned_ciphertext"));
/// assert!(refused.source().is_none());
/// Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn admit_install_stage_composition(
    declaration: &InstallStageMemberDeclaration,
    plan_params: InstallStageAcceptancePlanParams,
    input_forms: InstallStageInputForms,
) -> InstallStageAcceptanceReturn {
    validation::validate_member_and_finality(declaration, &plan_params)?;
    let extracted =
        validation::validate_and_extract_input_slots(declaration, &plan_params, &input_forms)?;
    slot_checks::validate_slot_domain_invariants(declaration, &plan_params, &extracted)?;
    completeness_and_outputs::validate_completeness_and_emit_outputs(
        declaration,
        &plan_params,
        &input_forms,
        &extracted,
    )
}
