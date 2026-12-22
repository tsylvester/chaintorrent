//! Public input/output slot form descriptors, finality-ordering context, acceptance plan parameters, pre-run composition refusal error, and named signature aliases for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;

use crate::declaration::{
    ArtifactSignatureScheme, HealthReportFormDescriptor, IdentityOnboardingMode,
    InstallCheckpointKind, InstallCompositionFormDescriptor, InstallConsentFormDescriptor,
    InstallConsentItem, InstallControlSurface, InstallOperatingMode, InstallOperationKind,
    InstallStageCrashRepetitionBehavior, InstallStageFinalityMode, InstallStageIdentifier,
    InstallStageInnerFamilyKind, InstallStageInputSlot, InstallStageMemberDeclaration,
    InstallStageOutputInheritance, InstallStageOutputSlot, InstallStagePlanParams,
    InstallStageSlotRelation, InstallStoreRootKind, OnboardingEntrySurface,
    OnboardingSecretFormDescriptor, PlatformTargetFormDescriptor, RedirectConsentDecision,
    RedirectFormDescriptor, RepairFormDescriptor, ServiceFacilityKind, StorePermissionScope,
    StoreRootLayoutFormDescriptor, SwarmClientProvisioningMode, TargetCpuArchitecture,
    TargetOperatingSystem, UninstallPreservationPolicy, UpdateFormDescriptor,
    UpdateSchemaTransitionKind,
};

/// Closed form descriptor declaring the target OS, CPU architecture, and signature scheme of a downloaded native artifact bundle (`SI-03`, `SI-04`, `IC-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ArtifactBundleFormDescriptor {
    /// Target operating system built for this artifact bundle.
    pub operating_system: TargetOperatingSystem,
    /// Target CPU architecture built for this artifact bundle.
    pub architecture: TargetCpuArchitecture,
    /// Signature verification scheme authenticating this artifact bundle.
    pub artifact_verifier: ArtifactSignatureScheme,
}

/// Closed form descriptor pairing the validated six-store-root permission layout with each logical root's assigned physical partition and explicit IPC-endpoint isolation (`SI-05`, `SI-14`, `IC-07`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StoreRootIsolationFormDescriptor {
    /// Validated six-store-root permission layout from [`crate::declaration`].
    pub layout: StoreRootLayoutFormDescriptor,
    /// Assignment from each logical [`InstallStoreRootKind`] to its physical partition discriminator.
    pub root_target_assignments: BTreeMap<InstallStoreRootKind, InstallStoreRootKind>,
    /// Whether the local IPC endpoint is strictly isolated from all six store roots.
    pub ipc_isolated_from_store_roots: bool,
}

/// Closed form descriptor pairing the `SI-18` uninstall preservation policy with explicit user removal confirmation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UninstallRequestFormDescriptor {
    /// Preservation policy governing identity/recovery material and plaintext CAS on uninstall.
    pub preservation_policy: UninstallPreservationPolicy,
    /// Whether the user explicitly confirmed destructive removal of preserved user state.
    pub explicit_removal_confirmed: bool,
}

/// Closed input-slot form descriptor sum ordered identically to ascending [`InstallStageInputSlot`] variants.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InstallStageInputSlotForm {
    /// Platform OS, CPU architecture, host service facility, and artifact verifier (`PlatformContext`).
    PlatformContext(PlatformTargetFormDescriptor),
    /// Native artifact bundle platform and verifier descriptor (`ArtifactBundle`).
    ArtifactBundle(ArtifactBundleFormDescriptor),
    /// Six-store-root permission layout and physical partition isolation descriptor (`StoreRootLayout`).
    StoreRootLayout(StoreRootIsolationFormDescriptor),
    /// Operating-mode consent dispositions and first-run closure disclosure (`ConsentRecord`).
    ConsentRecord(InstallConsentFormDescriptor),
    /// Reversible package-manager redirect form descriptor (`RedirectConfig`).
    RedirectConfig(RedirectFormDescriptor),
    /// Full adapter-composition compatibility form descriptor (`CompositionPlan`).
    CompositionPlan(InstallCompositionFormDescriptor),
    /// Single-use custody onboarding secret form descriptor (`OnboardingSecret`).
    OnboardingSecret(OnboardingSecretFormDescriptor),
    /// Signed atomic update verifier and schema transition form descriptor (`UpdateManifest`).
    UpdateManifest(UpdateFormDescriptor),
    /// State-preserving repair target components and invoking surface (`RepairRequest`).
    RepairRequest(RepairFormDescriptor),
    /// Uninstall preservation policy and explicit confirmation flag (`UninstallRequest`).
    UninstallRequest(UninstallRequestFormDescriptor),
}

/// Closed form descriptor emitted on [`InstallStageOutputSlot::InstallReceipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InstallReceiptFormDescriptor {
    /// Executed installation lifecycle operation kind.
    pub operation: InstallOperationKind,
    /// Onboarding entry surface initiating the install stage (`SI-01`, `SI-02`).
    pub entry_surface: OnboardingEntrySurface,
    /// Control surface driving the install stage (`SI-16`, `IC-04`, `IC-08`).
    pub control_surface: InstallControlSurface,
    /// Admitted operating mode (`FullNetworked` or `CacheOnly`).
    pub operating_mode: InstallOperatingMode,
    /// Authenticated platform target form descriptor.
    pub platform: PlatformTargetFormDescriptor,
    /// Whether existing user identity/recovery material and plaintext CAS are preserved.
    pub preserves_existing_user_state: bool,
    /// Configuration schema transition when executing `SignedAtomicUpdate`.
    pub update_schema_transition: Option<UpdateSchemaTransitionKind>,
    /// Uninstall preservation policy when executing `StatePreservingUninstall`.
    pub uninstall_policy: Option<UninstallPreservationPolicy>,
}

/// Closed form descriptor emitted on [`InstallStageOutputSlot::StoreMigrationReceipt`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StoreMigrationReceiptFormDescriptor {
    /// Validated six-store-root permission layout.
    pub layout: StoreRootLayoutFormDescriptor,
    /// Whether the local IPC endpoint remains isolated from all six store roots.
    pub ipc_isolated_from_store_roots: bool,
    /// Installation lifecycle operation emitting the store migration or provisioning receipt.
    pub operation: InstallOperationKind,
}

/// Closed form descriptor emitted on [`InstallStageOutputSlot::RedirectBackupReceipt`] (`SI-07`, `SI-08`, `SI-18`, `IC-06`, `IC-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RedirectBackupReceiptFormDescriptor {
    /// Accepted redirect form on mutating redirect operations, or `None` on `StatePreservingUninstall`.
    pub redirect_form: Option<RedirectFormDescriptor>,
    /// Whether a pre-change backup snapshot is mandatory (`true` on every emitted receipt).
    pub backup_snapshot_required: bool,
}

/// Closed form descriptor emitted on [`InstallStageOutputSlot::CheckpointLedgerReceipt`] (`SI-08`, `SI-15`, `IC-07`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CheckpointLedgerReceiptFormDescriptor {
    /// Executed installation lifecycle operation kind.
    pub operation: InstallOperationKind,
    /// Fixed finality mode of the admitted stage (`Compensable` or `Resumable`).
    pub finality_mode: InstallStageFinalityMode,
    /// Crash-repetition recovery classification.
    pub crash_repetition: InstallStageCrashRepetitionBehavior,
    /// Additive settlement outcome record version.
    pub outcome_record_version: SettlementOutcomeRecordVersion,
    /// Primary execution idempotency scope.
    pub idempotency_scope: ExecutionIdempotencyScopeKind,
    /// Canonical set of durable recovery checkpoints required for this operation.
    pub required_checkpoints: BTreeSet<InstallCheckpointKind>,
}

/// Closed output-slot form descriptor sum ordered identically to ascending [`InstallStageOutputSlot`] variants.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InstallStageOutputSlotForm {
    /// Primary installation receipt form (`InstallReceipt`).
    InstallReceipt(InstallReceiptFormDescriptor),
    /// Store provisioning or migration receipt form (`StoreMigrationReceipt`).
    StoreMigrationReceipt(StoreMigrationReceiptFormDescriptor),
    /// Reversible redirect backup receipt form (`RedirectBackupReceipt`).
    RedirectBackupReceipt(RedirectBackupReceiptFormDescriptor),
    /// Admitted adapter-composition statement receipt form (`CompositionStatementReceipt`).
    CompositionStatementReceipt(InstallCompositionFormDescriptor),
    /// Active end-to-end health readiness report form (`HealthReport`).
    HealthReport(HealthReportFormDescriptor),
    /// Durable checkpoint ledger receipt form (`CheckpointLedgerReceipt`).
    CheckpointLedgerReceipt(CheckpointLedgerReceiptFormDescriptor),
}

/// Closed DAG finality-ordering predicates and saga finalizer/compensation wiring flags inspected ahead of execution (`SI-08`, `IC-05`, `IC-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InstallStageFinalityOrderingContext {
    /// Whether any downstream or concurrent DAG stage can refuse after plan admission.
    pub has_downstream_or_concurrent_refusal_capable_stage: bool,
    /// Whether any upstream or concurrent DAG stage performs a non-compensable irreversible effect.
    pub has_non_compensable_upstream_or_concurrent_irreversible_stage: bool,
    /// Whether the stage's idempotent saga finalizer is wired in the plan.
    pub finalizer_wired_in_plan: bool,
    /// Whether the stage's idempotent saga compensation is wired in the plan.
    pub compensation_wired_in_plan: bool,
}

/// Plan parameters bundle supplied to [`super::admit_install_stage_composition`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InstallStageAcceptancePlanParams {
    /// Validated stage plan parameters from [`crate::declaration`].
    pub stage_params: InstallStagePlanParams,
    /// Exact set of inner family collaborators wired in the enclosing plan (`declaration.collaborators == B::SET`).
    pub wired_inner_families: BTreeSet<InstallStageInnerFamilyKind>,
    /// DAG finality-ordering predicates and saga wiring flags.
    pub finality_ordering: InstallStageFinalityOrderingContext,
}

/// Ordered input-slot form bundle supplied to [`super::admit_install_stage_composition`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InstallStageInputForms {
    /// Map from canonical [`InstallStageInputSlot`] to its closed [`InstallStageInputSlotForm`].
    pub slots: BTreeMap<InstallStageInputSlot, InstallStageInputSlotForm>,
}

/// Computed output forms, custody modes, single-use consumption tracking, and filtered output inheritance admitted by [`super::admit_install_stage_composition`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InstallStageOutputForms {
    /// Admitted member identifier (`Coordinator`).
    pub member_id: InstallStageIdentifier,
    /// Admitted installation lifecycle operation kind.
    pub operation: InstallOperationKind,
    /// Admitted onboarding entry surface.
    pub entry_surface: OnboardingEntrySurface,
    /// Admitted control surface.
    pub control_surface: InstallControlSurface,
    /// Admitted operating mode (`FullNetworked` or `CacheOnly`).
    pub operating_mode: InstallOperatingMode,
    /// Admitted swarm client provisioning mode.
    pub swarm_provisioning: SwarmClientProvisioningMode,
    /// Admitted identity onboarding mode.
    pub identity_onboarding: IdentityOnboardingMode,
    /// Fixed finality mode of the admitted stage.
    pub finality_mode: InstallStageFinalityMode,
    /// Crash-repetition recovery classification.
    pub crash_repetition: InstallStageCrashRepetitionBehavior,
    /// Additive settlement outcome record version.
    pub outcome_record_version: SettlementOutcomeRecordVersion,
    /// Primary execution idempotency scope.
    pub idempotency_scope: ExecutionIdempotencyScopeKind,
    /// Single-use input slots consumed into durable custody (`{OnboardingSecret}` iff supplied).
    pub consumed_single_use_input_slots: BTreeSet<InstallStageInputSlot>,
    /// Commit mode governing consumed single-use inputs (`Some(DurableStoreCustody)` iff `OnboardingSecret` supplied).
    pub single_use_commit_mode: Option<SingleUseCommitMode>,
    /// Computed output slot form descriptors in canonical ascending [`InstallStageOutputSlot`] order.
    pub output_slots: BTreeMap<InstallStageOutputSlot, InstallStageOutputSlotForm>,
    /// Output custody modes projected from every emitted output slot (`OutputSlotCustodyMode::PublicMultiUse`).
    pub output_custody_modes: BTreeMap<InstallStageOutputSlot, OutputSlotCustodyMode>,
    /// Declared output-inheritance entries whose input and output slots are both present.
    pub output_inheritance: BTreeSet<InstallStageOutputInheritance>,
}

/// Distinct uniquely owned, secret-free, thread-safe pre-run composition refusal returned by [`super::admit_install_stage_composition`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InstallStageCompositionRefusal {
    /// Planned operation is absent from `declaration.admitted_operations()`.
    OperationNotAdmitted {
        /// Member identifier from the static declaration.
        member_id: InstallStageIdentifier,
        /// Unadmitted installation lifecycle operation.
        operation: InstallOperationKind,
    },
    /// Plan's wired inner family set disagrees with `declaration.inner_families()`.
    CollaboratorSetMismatch {
        /// Inner families declared statically on the member.
        declared_families: BTreeSet<InstallStageInnerFamilyKind>,
        /// Inner families wired in the enclosing plan.
        wired_families: BTreeSet<InstallStageInnerFamilyKind>,
    },
    /// Plan's requested finality mode disagrees with `declaration.finality_mode()`.
    FinalityModeMismatch {
        /// Finality mode fixed on the member declaration.
        declaration_finality: InstallStageFinalityMode,
        /// Finality mode requested by the stage plan.
        plan_finality: InstallStageFinalityMode,
    },
    /// Plan supplied a saga compensation or finalizer scope for a forward stage execution.
    DisallowedPrimaryExecutionScope {
        /// Disallowed execution idempotency scope.
        idempotency_scope: ExecutionIdempotencyScopeKind,
    },
    /// `Resumable` install stage was placed upstream of or concurrent with a refusal-capable DAG stage.
    NonCompensableStageBeforeRefusalCapableStage {
        /// Planned operation.
        operation: InstallOperationKind,
        /// Non-compensable finality mode (`Resumable`).
        finality_mode: InstallStageFinalityMode,
    },
    /// Post-admission refusal-capable install stage was placed downstream of or concurrent with a non-compensable irreversible DAG stage.
    RefusalCapableStageAfterNonCompensableStage {
        /// Planned operation.
        operation: InstallOperationKind,
    },
    /// `Compensable` install stage omitted finalizer or compensation wiring in the plan.
    CompensableSagaWiringMissing {
        /// Planned operation.
        operation: InstallOperationKind,
        /// Whether the finalizer was wired in the plan.
        finalizer_wired: bool,
        /// Whether compensation was wired in the plan.
        compensation_wired: bool,
    },
    /// `Resumable` install stage unexpectedly attached finalizer or compensation wiring in the plan.
    UnexpectedSagaWiringForResumableStage {
        /// Planned operation.
        operation: InstallOperationKind,
        /// Whether a finalizer was wired in the plan.
        finalizer_wired: bool,
        /// Whether compensation was wired in the plan.
        compensation_wired: bool,
    },
    /// Input-slot map key disagrees with the carried [`InstallStageInputSlotForm`] variant's slot identity.
    InputSlotKeyMismatch {
        /// Map key slot in `input_forms.slots`.
        map_slot: InstallStageInputSlot,
        /// Slot projected from the descriptor variant.
        descriptor_slot: InstallStageInputSlot,
    },
    /// `OnboardingSecret` was supplied under `CacheOnly` mode (`SI-20`).
    CacheOnlyForbidsOnboardingSecret,
    /// Supplied input slot is absent from `declaration.accepted_input_slots()`.
    InputSlotNotDeclared {
        /// Undeclared input slot.
        slot: InstallStageInputSlot,
    },
    /// Required input slot for `(operation, operating_mode, repair_components)` is absent.
    MissingRequiredInputSlot {
        /// Planned operation.
        operation: InstallOperationKind,
        /// First missing required input slot in canonical order.
        slot: InstallStageInputSlot,
    },
    /// Supplied input slot is outside the admitted `required ∪ optional` set for `(operation, operating_mode)`.
    UnexpectedInputSlot {
        /// Planned operation.
        operation: InstallOperationKind,
        /// First extraneous input slot in canonical order.
        slot: InstallStageInputSlot,
    },
    /// Member declaration omits an inner family required for this composition.
    MissingRequiredInnerFamily {
        /// Planned operation.
        operation: InstallOperationKind,
        /// First missing required inner family in canonical order.
        inner_family: InstallStageInnerFamilyKind,
    },
    /// Member declaration omits a cross-slot relation required for this composition.
    MissingRequiredSlotRelation {
        /// Planned operation.
        operation: InstallOperationKind,
        /// First missing required cross-slot relation in canonical order.
        relation: InstallStageSlotRelation,
    },
    /// Member declaration omits a durable checkpoint required for this operation.
    MissingRequiredCheckpoint {
        /// Planned operation.
        operation: InstallOperationKind,
        /// First missing required checkpoint in canonical order.
        checkpoint: InstallCheckpointKind,
    },
    /// Member declaration omits a computed output slot emitted by this operation.
    OutputSlotNotDeclared {
        /// Planned operation.
        operation: InstallOperationKind,
        /// First undeclared emitted output slot in canonical order.
        slot: InstallStageOutputSlot,
    },
    /// `ArtifactBundle` OS or CPU architecture disagrees with `PlatformContext` (`SI-03`, `SI-04`, `IC-02`).
    ArtifactPlatformMismatch {
        /// Expected operating system from `PlatformContext`.
        expected_operating_system: TargetOperatingSystem,
        /// Actual operating system declared on `ArtifactBundle`.
        actual_operating_system: TargetOperatingSystem,
        /// Expected CPU architecture from `PlatformContext`.
        expected_architecture: TargetCpuArchitecture,
        /// Actual CPU architecture declared on `ArtifactBundle`.
        actual_architecture: TargetCpuArchitecture,
    },
    /// `ArtifactBundle` signature verifier disagrees with `PlatformContext` (`SI-04`, `IC-02`).
    ArtifactVerifierMismatch {
        /// Expected artifact signature verifier from `PlatformContext`.
        expected_verifier: ArtifactSignatureScheme,
        /// Actual artifact signature verifier declared on `ArtifactBundle`.
        actual_verifier: ArtifactSignatureScheme,
    },
    /// `UpdateManifest` signature verifier disagrees with `PlatformContext` (`SI-04`, `SI-17`, `IC-02`).
    UpdateArtifactVerifierMismatch {
        /// Artifact signature verifier declared on `PlatformContext`.
        platform_verifier: ArtifactSignatureScheme,
        /// Artifact signature verifier declared on `UpdateManifest`.
        update_verifier: ArtifactSignatureScheme,
    },
    /// `StoreRootLayout` omits a partition assignment for one of the six [`InstallStoreRootKind`] roots (`SI-05`, `SI-14`).
    StoreRootAssignmentIncomplete {
        /// First missing logical store root in canonical [`InstallStoreRootKind::ALL`] order.
        missing_root: InstallStoreRootKind,
    },
    /// Two distinct logical store roots map to the same physical store-root partition (`SI-05`, `SI-14`, `IC-07`).
    CoincidentStoreRoots {
        /// Earlier logical store root in canonical ascending order.
        first_root: InstallStoreRootKind,
        /// Later logical store root colliding with `first_root`.
        second_root: InstallStoreRootKind,
        /// Physical partition shared by both logical roots.
        shared_partition: InstallStoreRootKind,
    },
    /// Local IPC endpoint coincides with a store root (`SI-05`).
    IpcEndpointCoincidesWithStoreRoot,
    /// Unprivileged user service facility paired with `ServicePrincipalScoped` store or IPC permissioning (`SI-05`, `SI-06`, `IC-03`).
    UnprivilegedServiceRequiresCurrentPrincipalScope {
        /// Unprivileged host service facility.
        service_facility: ServiceFacilityKind,
        /// Offending store or IPC permission scope (`ServicePrincipalScoped`).
        offending_scope: StorePermissionScope,
    },
    /// `ConsentRecord` operating mode disagrees with `plan_params.stage_params.operating_mode()` (`SI-19`, `SI-20`).
    ConsentOperatingModeMismatch {
        /// Operating mode from the stage plan.
        plan_mode: InstallOperatingMode,
        /// Operating mode recorded on `ConsentRecord`.
        consent_mode: InstallOperatingMode,
    },
    /// `RedirectConfig` consent decision conflicts with `ConsentRecord`'s `PackageManagerRedirect` entry (`SI-07`, `SI-19`, `IC-06`).
    RedirectConsentConflict {
        /// Consent decision projected from `RedirectConfig`.
        redirect_decision: RedirectConsentDecision,
        /// Consent decision recorded in `ConsentRecord` (`None` when `ConsentRecord` or entry is absent).
        consent_decision: Option<RedirectConsentDecision>,
    },
    /// Accepted mutating `RedirectConfig` requires `Compensable` finality (`SI-07`, `SI-08`, `IC-06`, `IC-07`).
    RedirectMutationRequiresCompensableFinality {
        /// Planned operation.
        operation: InstallOperationKind,
        /// Non-compensable finality mode (`Resumable`).
        finality_mode: InstallStageFinalityMode,
    },
    /// `OnboardingSecret` lacks explicit `Accepted` consent for `CustodyUserPresence` or `RecoveryConfirmation` (`SI-11`, `SI-19`).
    OnboardingSecretRequiresConsentItem {
        /// First missing or declined required consent item in ascending `Ord` order.
        missing_consent_item: InstallConsentItem,
    },
    /// `RepairRequest` invoking surface disagrees with `plan_params.stage_params.control_surface()` (`SI-16`, `IC-04`, `IC-08`).
    RepairControlSurfaceMismatch {
        /// Control surface declared in the stage plan.
        plan_surface: InstallControlSurface,
        /// Invoking control surface declared on `RepairRequest`.
        invoking_surface: InstallControlSurface,
    },
    /// Destructive `UninstallRequest` policy lacks explicit user removal confirmation (`SI-18`).
    UninstallExplicitRemovalConfirmationRequired {
        /// Destructive uninstall preservation policy requiring explicit confirmation.
        policy: UninstallPreservationPolicy,
    },
    /// Default state-preserving uninstall unexpectedly carried `explicit_removal_confirmed = true` (`SI-18`).
    UnexpectedExplicitRemovalConfirmationForDefaultUninstall,
}

/// Direct two-arm return alias of [`super::admit_install_stage_composition`] with zero per-function return wrapper.
pub type InstallStageAcceptanceReturn =
    Result<InstallStageOutputForms, InstallStageCompositionRefusal>;

/// Named function-pointer signature alias for [`super::admit_install_stage_composition`] and its `test-support` mock.
pub type AdmitInstallStageCompositionFn = fn(
    &InstallStageMemberDeclaration,
    InstallStageAcceptancePlanParams,
    InstallStageInputForms,
) -> InstallStageAcceptanceReturn;
