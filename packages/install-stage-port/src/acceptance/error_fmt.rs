//! Slot-form projections and secret-free `Display` and `std::error::Error` implementations for [`super`].

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt::{self, Display, Formatter};

use boundary_wrappers::idempotency_primitives::OutputSlotCustodyMode;

use crate::declaration::{
    InstallStageInnerFamilyKind, InstallStageInputSlot, InstallStageOutputSlot,
};

use super::interface::{
    InstallStageCompositionRefusal, InstallStageInputSlotForm, InstallStageOutputSlotForm,
};

impl InstallStageInputSlotForm {
    /// Projects this closed input-slot form descriptor onto its exact [`InstallStageInputSlot`].
    #[must_use]
    pub const fn input_slot(&self) -> InstallStageInputSlot {
        match self {
            Self::PlatformContext(_) => InstallStageInputSlot::PlatformContext,
            Self::ArtifactBundle(_) => InstallStageInputSlot::ArtifactBundle,
            Self::StoreRootLayout(_) => InstallStageInputSlot::StoreRootLayout,
            Self::ConsentRecord(_) => InstallStageInputSlot::ConsentRecord,
            Self::RedirectConfig(_) => InstallStageInputSlot::RedirectConfig,
            Self::CompositionPlan(_) => InstallStageInputSlot::CompositionPlan,
            Self::OnboardingSecret(_) => InstallStageInputSlot::OnboardingSecret,
            Self::UpdateManifest(_) => InstallStageInputSlot::UpdateManifest,
            Self::RepairRequest(_) => InstallStageInputSlot::RepairRequest,
            Self::UninstallRequest(_) => InstallStageInputSlot::UninstallRequest,
        }
    }
}

impl InstallStageOutputSlotForm {
    /// Projects this closed output-slot form descriptor onto its exact [`InstallStageOutputSlot`].
    #[must_use]
    pub const fn output_slot(&self) -> InstallStageOutputSlot {
        match self {
            Self::InstallReceipt(_) => InstallStageOutputSlot::InstallReceipt,
            Self::StoreMigrationReceipt(_) => InstallStageOutputSlot::StoreMigrationReceipt,
            Self::RedirectBackupReceipt(_) => InstallStageOutputSlot::RedirectBackupReceipt,
            Self::CompositionStatementReceipt(_) => {
                InstallStageOutputSlot::CompositionStatementReceipt
            }
            Self::HealthReport(_) => InstallStageOutputSlot::HealthReport,
            Self::CheckpointLedgerReceipt(_) => InstallStageOutputSlot::CheckpointLedgerReceipt,
        }
    }

    /// Projects the [`OutputSlotCustodyMode`] for this output slot (`PublicMultiUse` on every install-stage output slot per `SI-11` and `IC-04`).
    #[must_use]
    pub const fn custody_mode(&self) -> OutputSlotCustodyMode {
        match self {
            Self::InstallReceipt(_)
            | Self::StoreMigrationReceipt(_)
            | Self::RedirectBackupReceipt(_)
            | Self::CompositionStatementReceipt(_)
            | Self::HealthReport(_)
            | Self::CheckpointLedgerReceipt(_) => OutputSlotCustodyMode::PublicMultiUse,
        }
    }
}

fn write_family_set(
    f: &mut Formatter<'_>,
    families: &BTreeSet<InstallStageInnerFamilyKind>,
) -> fmt::Result {
    write!(f, "[count={}: ", families.len())?;
    let mut first = true;
    for family in families {
        if !first {
            f.write_str(", ")?;
        }
        f.write_str(family.name())?;
        first = false;
    }
    f.write_str("]")
}

impl Display for InstallStageCompositionRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::OperationNotAdmitted {
                member_id,
                operation,
            } => write!(
                f,
                "install-stage member {} does not admit operation {}",
                member_id.name(),
                operation.name()
            ),
            Self::CollaboratorSetMismatch {
                declared_families,
                wired_families,
            } => {
                f.write_str("wired inner family set disagrees with member declaration: declared=")?;
                write_family_set(f, declared_families)?;
                f.write_str(", wired=")?;
                write_family_set(f, wired_families)
            }
            Self::FinalityModeMismatch {
                declaration_finality,
                plan_finality,
            } => write!(
                f,
                "plan finality mode {} disagrees with member declaration finality mode {}",
                plan_finality.name(),
                declaration_finality.name()
            ),
            Self::DisallowedPrimaryExecutionScope { idempotency_scope } => write!(
                f,
                "execution idempotency scope {} is not permitted for forward install-stage composition",
                idempotency_scope.name()
            ),
            Self::NonCompensableStageBeforeRefusalCapableStage {
                operation,
                finality_mode,
            } => write!(
                f,
                "operation {} with non-compensable finality mode {} cannot precede or run concurrently with a refusal-capable stage",
                operation.name(),
                finality_mode.name()
            ),
            Self::RefusalCapableStageAfterNonCompensableStage { operation } => write!(
                f,
                "post-admission refusal-capable operation {} cannot follow or run concurrently with a non-compensable irreversible stage",
                operation.name()
            ),
            Self::CompensableSagaWiringMissing {
                operation,
                finalizer_wired,
                compensation_wired,
            } => write!(
                f,
                "compensable operation {} requires both finalizer and compensation wiring (finalizer_wired={}, compensation_wired={})",
                operation.name(),
                finalizer_wired,
                compensation_wired
            ),
            Self::UnexpectedSagaWiringForResumableStage {
                operation,
                finalizer_wired,
                compensation_wired,
            } => write!(
                f,
                "resumable operation {} forbids saga finalizer or compensation wiring (finalizer_wired={}, compensation_wired={})",
                operation.name(),
                finalizer_wired,
                compensation_wired
            ),
            Self::InputSlotKeyMismatch {
                map_slot,
                descriptor_slot,
            } => write!(
                f,
                "input slot key {} disagrees with descriptor variant slot {}",
                map_slot.name(),
                descriptor_slot.name()
            ),
            Self::CacheOnlyForbidsOnboardingSecret => f.write_str(
                "operating mode cache_only forbids input slot onboarding_secret",
            ),
            Self::InputSlotNotDeclared { slot } => write!(
                f,
                "input slot {} is not declared as accepted on the install-stage member",
                slot.name()
            ),
            Self::MissingRequiredInputSlot { operation, slot } => write!(
                f,
                "operation {} is missing required input slot {}",
                operation.name(),
                slot.name()
            ),
            Self::UnexpectedInputSlot { operation, slot } => write!(
                f,
                "operation {} does not admit extraneous input slot {}",
                operation.name(),
                slot.name()
            ),
            Self::MissingRequiredInnerFamily {
                operation,
                inner_family,
            } => write!(
                f,
                "member declaration for operation {} is missing required inner family {}",
                operation.name(),
                inner_family.name()
            ),
            Self::MissingRequiredSlotRelation {
                operation,
                relation,
            } => write!(
                f,
                "member declaration for operation {} is missing required cross-slot relation {}",
                operation.name(),
                relation.name()
            ),
            Self::MissingRequiredCheckpoint {
                operation,
                checkpoint,
            } => write!(
                f,
                "member declaration for operation {} is missing required durable checkpoint {}",
                operation.name(),
                checkpoint.name()
            ),
            Self::OutputSlotNotDeclared { operation, slot } => write!(
                f,
                "member declaration for operation {} does not declare emitted output slot {}",
                operation.name(),
                slot.name()
            ),
            Self::ArtifactPlatformMismatch {
                expected_operating_system,
                actual_operating_system,
                expected_architecture,
                actual_architecture,
            } => write!(
                f,
                "artifact bundle target ({}, {}) disagrees with platform target ({}, {})",
                actual_operating_system.name(),
                actual_architecture.name(),
                expected_operating_system.name(),
                expected_architecture.name()
            ),
            Self::ArtifactVerifierMismatch {
                expected_verifier,
                actual_verifier,
            } => write!(
                f,
                "artifact bundle verifier {} disagrees with platform verifier {}",
                actual_verifier.name(),
                expected_verifier.name()
            ),
            Self::UpdateArtifactVerifierMismatch {
                platform_verifier,
                update_verifier,
            } => write!(
                f,
                "update manifest verifier {} disagrees with platform verifier {}",
                update_verifier.name(),
                platform_verifier.name()
            ),
            Self::StoreRootAssignmentIncomplete { missing_root } => write!(
                f,
                "store-root isolation assignment is missing logical store root {}",
                missing_root.name()
            ),
            Self::CoincidentStoreRoots {
                first_root,
                second_root,
                shared_partition,
            } => write!(
                f,
                "logical store roots {} and {} coincide on physical partition {}",
                first_root.name(),
                second_root.name(),
                shared_partition.name()
            ),
            Self::IpcEndpointCoincidesWithStoreRoot => {
                f.write_str("local ipc endpoint must be isolated from all six store roots")
            }
            Self::UnprivilegedServiceRequiresCurrentPrincipalScope {
                service_facility,
                offending_scope,
            } => write!(
                f,
                "unprivileged service facility {} forbids store or ipc permission scope {}",
                service_facility.name(),
                offending_scope.name()
            ),
            Self::ConsentOperatingModeMismatch {
                plan_mode,
                consent_mode,
            } => write!(
                f,
                "consent record operating mode {} disagrees with stage plan operating mode {}",
                consent_mode.name(),
                plan_mode.name()
            ),
            Self::RedirectConsentConflict {
                redirect_decision,
                consent_decision,
            } => {
                let recorded = match consent_decision {
                    Some(decision) => decision.name(),
                    None => "absent",
                };
                write!(
                    f,
                    "redirect configuration decision {} conflicts with recorded consent decision {}",
                    redirect_decision.name(),
                    recorded
                )
            }
            Self::RedirectMutationRequiresCompensableFinality {
                operation,
                finality_mode,
            } => write!(
                f,
                "accepted mutating redirect for operation {} requires compensable finality, not {}",
                operation.name(),
                finality_mode.name()
            ),
            Self::OnboardingSecretRequiresConsentItem {
                missing_consent_item,
            } => write!(
                f,
                "onboarding_secret requires accepted consent for {}",
                missing_consent_item.name()
            ),
            Self::RepairControlSurfaceMismatch {
                plan_surface,
                invoking_surface,
            } => write!(
                f,
                "repair request invoking surface {} disagrees with stage plan control surface {}",
                invoking_surface.name(),
                plan_surface.name()
            ),
            Self::UninstallExplicitRemovalConfirmationRequired { policy } => write!(
                f,
                "destructive uninstall policy {} requires explicit user removal confirmation",
                policy.name()
            ),
            Self::UnexpectedExplicitRemovalConfirmationForDefaultUninstall => f.write_str(
                "default uninstall policy preserve_user_state_default forbids explicit removal confirmation",
            ),
        }
    }
}

impl Error for InstallStageCompositionRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}
