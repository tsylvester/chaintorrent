//! Public constants, request and admission-context structs, return aliases, and secret-free [`CoordinatorDeclarationError`] surface for [`super`].

use install_stage_port::declaration::{
    ArtifactSignatureScheme, HealthReportFormDescriptor, IdentityOnboardingMode,
    InstallCheckpointKind, InstallCompositionFormDescriptor, InstallConsentFormDescriptor,
    InstallControlSurface, InstallOperatingMode, InstallOperationKind,
    InstallStageDeclarationEncodingVersion, InstallStageDeclarationError, InstallStageFinalityMode,
    InstallStageIdentifier, InstallStageInnerFamilyKind, InstallStageInputSlot,
    InstallStageMemberDeclaration, InstallStageOutputInheritance, InstallStageOutputSlot,
    InstallStagePlanParams, InstallStageSlotRelation, OnboardingEntrySurface,
    OnboardingSecretFormDescriptor, PlatformTargetFormDescriptor, RedirectFormDescriptor,
    RepairFormDescriptor, ServiceFacilityKind, StoreRootLayoutFormDescriptor,
    SwarmClientProvisioningMode, UninstallPreservationPolicy, UpdateFormDescriptor,
};
use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;

use crate::settings::ServiceElevationPolicy;

/// Canonical selectable member identifier for the shared Rust bootstrap coordinator (`SI-01`, `SI-02`, `IC-01`).
pub const COORDINATOR_MEMBER_ID: InstallStageIdentifier = InstallStageIdentifier::Coordinator;

/// Additive static declaration record encoding version (`IC-04`, `SI-17`).
pub const COORDINATOR_ENCODING_VERSION: InstallStageDeclarationEncodingVersion =
    InstallStageDeclarationEncodingVersion::V1;

/// Count of declared accepted input slots covering every [`InstallStageInputSlot::ALL`] variant.
pub const COORDINATOR_INPUT_SLOT_COUNT: usize = InstallStageInputSlot::ALL.len();

/// Count of declared emitted output slots covering every [`InstallStageOutputSlot::ALL`] variant.
pub const COORDINATOR_OUTPUT_SLOT_COUNT: usize = InstallStageOutputSlot::ALL.len();

/// Count of declared cross-slot invariants covering every [`InstallStageSlotRelation::ALL`] variant.
pub const COORDINATOR_SLOT_RELATION_COUNT: usize = InstallStageSlotRelation::ALL.len();

/// Count of declared inner family ports covering every [`InstallStageInnerFamilyKind::ALL`] variant.
pub const COORDINATOR_INNER_FAMILY_COUNT: usize = InstallStageInnerFamilyKind::ALL.len();

/// Count of admitted lifecycle operations covering every [`InstallOperationKind::ALL`] variant.
pub const COORDINATOR_OPERATION_COUNT: usize = InstallOperationKind::ALL.len();

/// Count of admitted durable checkpoints covering every [`InstallCheckpointKind::ALL`] variant (`SI-15`, `IC-07`).
pub const COORDINATOR_CHECKPOINT_COUNT: usize = InstallCheckpointKind::ALL.len();

/// Exact output-slot form inheritance table in strictly ascending derived `Ord` order over declared input and output slots.
pub const COORDINATOR_OUTPUT_INHERITANCE: [InstallStageOutputInheritance; 12] = [
    InstallStageOutputInheritance {
        output_slot: InstallStageOutputSlot::InstallReceipt,
        inherited_from_input_slot: InstallStageInputSlot::PlatformContext,
    },
    InstallStageOutputInheritance {
        output_slot: InstallStageOutputSlot::InstallReceipt,
        inherited_from_input_slot: InstallStageInputSlot::ArtifactBundle,
    },
    InstallStageOutputInheritance {
        output_slot: InstallStageOutputSlot::InstallReceipt,
        inherited_from_input_slot: InstallStageInputSlot::StoreRootLayout,
    },
    InstallStageOutputInheritance {
        output_slot: InstallStageOutputSlot::InstallReceipt,
        inherited_from_input_slot: InstallStageInputSlot::ConsentRecord,
    },
    InstallStageOutputInheritance {
        output_slot: InstallStageOutputSlot::InstallReceipt,
        inherited_from_input_slot: InstallStageInputSlot::RedirectConfig,
    },
    InstallStageOutputInheritance {
        output_slot: InstallStageOutputSlot::InstallReceipt,
        inherited_from_input_slot: InstallStageInputSlot::CompositionPlan,
    },
    InstallStageOutputInheritance {
        output_slot: InstallStageOutputSlot::StoreMigrationReceipt,
        inherited_from_input_slot: InstallStageInputSlot::StoreRootLayout,
    },
    InstallStageOutputInheritance {
        output_slot: InstallStageOutputSlot::RedirectBackupReceipt,
        inherited_from_input_slot: InstallStageInputSlot::RedirectConfig,
    },
    InstallStageOutputInheritance {
        output_slot: InstallStageOutputSlot::CompositionStatementReceipt,
        inherited_from_input_slot: InstallStageInputSlot::CompositionPlan,
    },
    InstallStageOutputInheritance {
        output_slot: InstallStageOutputSlot::HealthReport,
        inherited_from_input_slot: InstallStageInputSlot::PlatformContext,
    },
    InstallStageOutputInheritance {
        output_slot: InstallStageOutputSlot::HealthReport,
        inherited_from_input_slot: InstallStageInputSlot::CompositionPlan,
    },
    InstallStageOutputInheritance {
        output_slot: InstallStageOutputSlot::CheckpointLedgerReceipt,
        inherited_from_input_slot: InstallStageInputSlot::StoreRootLayout,
    },
];

/// Plan-parameter derivation request combining entry/control surfaces, operation, and optional overrides over [`crate::settings::Settings`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CoordinatorPlanRequest {
    /// Onboarding entry surface (`SI-01`, `SI-02`, `IC-01`).
    pub entry_surface: OnboardingEntrySurface,
    /// Control surface driving the operation (`SI-16`, `IC-04`, `IC-08`).
    pub control_surface: InstallControlSurface,
    /// Lifecycle operation kind (`SI-08`, `SI-14` to `SI-18`, `IC-07`).
    pub operation: InstallOperationKind,
    /// Optional explicit finality override; defaults via [`super::coordinator_default_finality_for_operation`].
    pub finality_override: Option<InstallStageFinalityMode>,
    /// Optional operating-mode override; defaults to `settings.default_operating_mode()`.
    pub operating_mode_override: Option<InstallOperatingMode>,
    /// Optional swarm-provisioning override; defaults to `settings.default_swarm_provisioning()`.
    pub swarm_provisioning_override: Option<SwarmClientProvisioningMode>,
    /// Optional identity-onboarding override; defaults coherently with effective operating mode.
    pub identity_onboarding_override: Option<IdentityOnboardingMode>,
}

/// Pre-run form-descriptor admission context validated ahead of stage execution without reading runtime payload values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoordinatorAdmissionContext {
    /// Validated platform, architecture, service facility, and artifact verifier descriptor.
    pub platform: PlatformTargetFormDescriptor,
    /// Validated six-store-root and IPC permission layout descriptor.
    pub store_root_layout: StoreRootLayoutFormDescriptor,
    /// Validated onboarding consent and first-run closure disclosure descriptor.
    pub consent: InstallConsentFormDescriptor,
    /// Reversible package-manager redirect descriptor.
    pub redirect: RedirectFormDescriptor,
    /// Validated cross-family composition plan descriptor.
    pub composition: InstallCompositionFormDescriptor,
    /// Optional custody-protected single-use onboarding secret descriptor (forbidden in `CacheOnly`).
    pub onboarding_secret: Option<OnboardingSecretFormDescriptor>,
    /// Optional signed atomic update descriptor (required exclusively for `SignedAtomicUpdate`).
    pub update: Option<UpdateFormDescriptor>,
    /// Optional state-preserving repair descriptor (required exclusively for `Repair`).
    pub repair: Option<RepairFormDescriptor>,
    /// Optional uninstall preservation policy (required exclusively for `StatePreservingUninstall`).
    pub uninstall_policy: Option<UninstallPreservationPolicy>,
    /// Active end-to-end health report descriptor aligned with the invoking control surface.
    pub health_report: HealthReportFormDescriptor,
}

/// Two-arm return type for [`super::coordinator_member_declaration`].
pub type CoordinatorDeclarationReturn =
    Result<InstallStageMemberDeclaration, CoordinatorDeclarationError>;

/// Two-arm return type for [`super::coordinator_plan_params_for_settings`].
pub type CoordinatorPlanParamsReturn = Result<InstallStagePlanParams, CoordinatorDeclarationError>;

/// Two-arm return type for [`super::validate_coordinator_admission`].
pub type CoordinatorAdmissionCheckReturn = Result<(), CoordinatorDeclarationError>;

/// Secret-free, uniquely owned thread-safe error for static coordinator declaration, plan-parameter derivation, and pre-run admission (`IC-04`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CoordinatorDeclarationError {
    /// Upstream [`install_stage_port::declaration`] refusal surfaced unchanged via [`std::error::Error::source`].
    Declaration(InstallStageDeclarationError),
    /// Requested service facility is disallowed by the configured [`ServiceElevationPolicy`] (`SI-03`, `SI-06`, `IC-03`).
    ServiceFacilityDisallowedByPolicy {
        /// Disallowed host service facility.
        facility: ServiceFacilityKind,
        /// Configured service elevation policy that refused `facility`.
        policy: ServiceElevationPolicy,
    },
    /// `RequireUserServiceOnly` elevation policy forbids `ServicePrincipalScoped` store or IPC permissions (`SI-05`, `SI-06`, `IC-03`).
    UserOnlyElevationForbidsServicePrincipalScope {
        /// Static spelling of the offending store root or `"ipc_endpoint_scope"`.
        target: &'static str,
    },
    /// Composition plan targets a different release compatibility-set form than configured settings (`SI-10`, `IC-05`).
    ReleaseCompatibilitySetMismatch {
        /// Release compatibility-set form expected by coordinator settings.
        expected_release_set: ReleaseCompatibilitySetFormDescriptor,
        /// Release compatibility-set form declared by the composition plan.
        actual_release_set: ReleaseCompatibilitySetFormDescriptor,
    },
    /// Operating mode in `InstallConsentFormDescriptor` disagrees with `InstallStagePlanParams` (`SI-19`, `SI-20`).
    OperatingModeConsentMismatch {
        /// Operating mode declared by plan parameters.
        plan_mode: InstallOperatingMode,
        /// Operating mode declared by the consent record.
        consent_mode: InstallOperatingMode,
    },
    /// Zero-identity `CacheOnly` operation forbids custody-protected onboarding secrets (`SI-11`, `SI-20`).
    CacheOnlyForbidsOnboardingSecret,
    /// Operation lacked its mandatory operation-specific input form slot (`SI-16`, `SI-17`, `SI-18`, `IC-07`).
    OperationMissingRequiredForm {
        /// Lifecycle operation whose mandatory slot was omitted.
        operation: InstallOperationKind,
        /// Missing mandatory input slot.
        missing_slot: InstallStageInputSlot,
    },
    /// Context carried an optional operation-specific form slot belonging to a different operation (`SI-16`, `SI-17`, `SI-18`, `IC-07`).
    OperationForbidsUnrelatedForm {
        /// Active lifecycle operation that forbids `unexpected_slot`.
        operation: InstallOperationKind,
        /// Unrelated input slot present in the admission context.
        unexpected_slot: InstallStageInputSlot,
    },
    /// Update descriptor artifact verifier disagrees with the platform target verifier (`SI-04`, `SI-17`, `IC-02`).
    UpdateArtifactVerifierMismatch {
        /// Artifact signature scheme declared by the platform target.
        platform_verifier: ArtifactSignatureScheme,
        /// Artifact signature scheme declared by the update manifest.
        update_verifier: ArtifactSignatureScheme,
    },
    /// Repair descriptor invoking surface disagrees with plan parameters (`SI-16`, `IC-04`).
    RepairControlSurfaceMismatch {
        /// Control surface declared by plan parameters.
        plan_surface: InstallControlSurface,
        /// Control surface declared by the repair request.
        repair_surface: InstallControlSurface,
    },
    /// Health report control surface disagrees with plan parameters (`SI-13`, `IC-08`).
    HealthReportControlSurfaceMismatch {
        /// Control surface declared by plan parameters.
        plan_surface: InstallControlSurface,
        /// Control surface declared by the health report.
        report_surface: InstallControlSurface,
    },
}
