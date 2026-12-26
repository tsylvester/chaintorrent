//! Total deterministic projection from [`ClaimStageCompositionRefusal`] onto [`ClaimStageSlot`] for [`super`].

use crate::acceptance::ClaimStageCompositionRefusal;
use crate::declaration::ClaimStageInputSlot;
use crate::error::ClaimStageSlot;

/// Exhaustively maps every [`ClaimStageCompositionRefusal`] variant onto its exact owning [`ClaimStageSlot`] (`Input` or `Output`) without wildcard fallbacks or free-form strings (`PC-03` to `PC-07`, `CD-06`, `LC-09`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: PC-03@v3, PC-06@v3, X33@v3, BRANCH-SLOT-FOR-REFUSAL-PLAN-AND-INTENT, BRANCH-SLOT-FOR-REFUSAL-CARRIED-SLOT, BRANCH-SLOT-FOR-REFUSAL-DOMAIN-SPECIFIC
/// // Contract: slot_for_composition_refusal maps plan/intent refusals to Input(Intent), preserves carried input/output slots, and maps domain-specific refusals to their owning ClaimStageInputSlot.
/// // Arrange: three ClaimStageCompositionRefusal values spanning OperationMismatch, MissingRequiredInputSlot(SidecarBundle), and NonMlDsa87ClaimantAnchor.
/// // Act: invoke slot_for_composition_refusal on all three refusals.
/// // Assert: returns Input(Intent), Input(SidecarBundle), and Input(ClaimantPqAnchor) respectively.
/// use claim_stage_port::acceptance::ClaimStageCompositionRefusal;
/// use claim_stage_port::call::slot_for_composition_refusal;
/// use claim_stage_port::declaration::{ClaimStageInputSlot, ClaimStageOperation};
/// use claim_stage_port::error::ClaimStageSlot;
/// use protocol_products::key_commitment::SignatureSchemeId;
///
/// // Arrange
/// let plan_refusal = ClaimStageCompositionRefusal::OperationMismatch {
///     declaration_operation: ClaimStageOperation::ClaimEscrow,
///     plan_operation: ClaimStageOperation::AddSidecar,
/// };
/// let carried_refusal = ClaimStageCompositionRefusal::MissingRequiredInputSlot {
///     operation: ClaimStageOperation::AddSidecar,
///     slot: ClaimStageInputSlot::SidecarBundle,
/// };
/// let domain_refusal = ClaimStageCompositionRefusal::NonMlDsa87ClaimantAnchor {
///     actual_scheme: SignatureSchemeId::MlDsa65,
/// };
///
/// // Act
/// let plan_slot = slot_for_composition_refusal(&plan_refusal);
/// let carried_slot = slot_for_composition_refusal(&carried_refusal);
/// let domain_slot = slot_for_composition_refusal(&domain_refusal);
///
/// // Assert
/// assert_eq!(plan_slot, ClaimStageSlot::Input(ClaimStageInputSlot::Intent));
/// assert_eq!(carried_slot, ClaimStageSlot::Input(ClaimStageInputSlot::SidecarBundle));
/// assert_eq!(domain_slot, ClaimStageSlot::Input(ClaimStageInputSlot::ClaimantPqAnchor));
/// ```
#[must_use]
pub const fn slot_for_composition_refusal(
    refusal: &ClaimStageCompositionRefusal,
) -> ClaimStageSlot {
    match refusal {
        ClaimStageCompositionRefusal::OperationMismatch { .. }
        | ClaimStageCompositionRefusal::FinalityModeNotAdmitted { .. }
        | ClaimStageCompositionRefusal::CrashRepetitionPolicyNotAdmitted { .. }
        | ClaimStageCompositionRefusal::NonCompensableStageBeforeRefusalCapableStage { .. }
        | ClaimStageCompositionRefusal::RefusalCapableStageAfterNonCompensableStage { .. }
        | ClaimStageCompositionRefusal::CompensableWiringMissingInPlan { .. }
        | ClaimStageCompositionRefusal::UnexpectedSagaWiringForNonCompensableStage { .. }
        | ClaimStageCompositionRefusal::CollaboratorSetMismatch { .. }
        | ClaimStageCompositionRefusal::RequiredInnerCapabilityMissing { .. }
        | ClaimStageCompositionRefusal::ReleaseFormDisallowsChainNamespace { .. }
        | ClaimStageCompositionRefusal::IntentChainNamespaceMismatch { .. }
        | ClaimStageCompositionRefusal::IntentActionMismatch { .. } => {
            ClaimStageSlot::Input(ClaimStageInputSlot::Intent)
        }
        ClaimStageCompositionRefusal::InputSlotKeyMismatch { map_slot, .. } => {
            ClaimStageSlot::Input(*map_slot)
        }
        ClaimStageCompositionRefusal::MissingRequiredInputSlot { slot, .. }
        | ClaimStageCompositionRefusal::UnexpectedInputSlot { slot, .. }
        | ClaimStageCompositionRefusal::InvalidReplayKeyingMode { slot, .. }
        | ClaimStageCompositionRefusal::InvalidSingleUseMaterialKind { slot, .. }
        | ClaimStageCompositionRefusal::ParameterSetLifecycleMismatch { slot, .. }
        | ClaimStageCompositionRefusal::ChainFormsDisallowsCapabilityChoice { slot, .. }
        | ClaimStageCompositionRefusal::InputFormNotAcceptedByDeclaration { slot, .. } => {
            ClaimStageSlot::Input(*slot)
        }
        ClaimStageCompositionRefusal::OutputFormNotEmittedByDeclaration { slot, .. } => {
            ClaimStageSlot::Output(*slot)
        }
        ClaimStageCompositionRefusal::EscrowHashCardPostureMismatch { .. }
        | ClaimStageCompositionRefusal::EscrowHashCardDisclosureDisallowed { .. }
        | ClaimStageCompositionRefusal::ClaimEscrowRequiresFirstFinderEscrowCard { .. }
        | ClaimStageCompositionRefusal::EscrowHashCardChainMismatch { .. }
        | ClaimStageCompositionRefusal::ReleaseFormDisallowsCompatibilityStatement { .. }
        | ClaimStageCompositionRefusal::ChainFormsDisallowsStatementForm { .. } => {
            ClaimStageSlot::Input(ClaimStageInputSlot::EscrowHashCard)
        }
        ClaimStageCompositionRefusal::VoucherChainFormMismatch { .. }
        | ClaimStageCompositionRefusal::InvalidClaimSetRootForm { .. } => {
            ClaimStageSlot::Input(ClaimStageInputSlot::Voucher)
        }
        ClaimStageCompositionRefusal::NonMlDsa87ClaimantAnchor { .. } => {
            ClaimStageSlot::Input(ClaimStageInputSlot::ClaimantPqAnchor)
        }
        ClaimStageCompositionRefusal::VerifierKeyFormDisallowsScheme { .. }
        | ClaimStageCompositionRefusal::VerifierKeySchemeIncompatibleWithVoucher { .. } => {
            ClaimStageSlot::Input(ClaimStageInputSlot::VerifierKey)
        }
        ClaimStageCompositionRefusal::HandoverNotDeclaredOnMember { .. }
        | ClaimStageCompositionRefusal::InvalidHandoverSecretCustody { .. }
        | ClaimStageCompositionRefusal::InvalidHandoverSingleUseScope { .. }
        | ClaimStageCompositionRefusal::HandoverIssuanceSecretRequiresAssetScope { .. }
        | ClaimStageCompositionRefusal::HandoverEnvelopeAlgebraMustBeRecipientDelivery { .. } => {
            ClaimStageSlot::Input(ClaimStageInputSlot::HandoverSecret)
        }
        ClaimStageCompositionRefusal::HandoverProofFormMismatch { .. }
        | ClaimStageCompositionRefusal::HandoverVerifierFormMismatch { .. }
        | ClaimStageCompositionRefusal::HandoverSecretProofCredentialMismatch { .. }
        | ClaimStageCompositionRefusal::HandoverEnvelopeAlgebraMismatch { .. } => {
            ClaimStageSlot::Input(ClaimStageInputSlot::HandoverProof)
        }
        ClaimStageCompositionRefusal::MissingSuccessorSidecarCount { .. }
        | ClaimStageCompositionRefusal::SuccessorSidecarCountMismatch { .. }
        | ClaimStageCompositionRefusal::UnexpectedSuccessorSidecarCount { .. }
        | ClaimStageCompositionRefusal::SidecarMutationPolicyMismatch { .. }
        | ClaimStageCompositionRefusal::SidecarCapsuleFormMismatch { .. }
        | ClaimStageCompositionRefusal::SidecarWrapSuiteMismatch { .. }
        | ClaimStageCompositionRefusal::InvalidSidecarRootForm { .. }
        | ClaimStageCompositionRefusal::CtMerkle512RequiredForSidecar { .. }
        | ClaimStageCompositionRefusal::InvalidSidecarLocatorScope { .. }
        | ClaimStageCompositionRefusal::SidecarLocatorSchemeMismatch { .. } => {
            ClaimStageSlot::Input(ClaimStageInputSlot::SidecarBundle)
        }
        ClaimStageCompositionRefusal::SuccessorDeploymentIdSingleUseMismatch { .. }
        | ClaimStageCompositionRefusal::SuccessorCounterLayoutMismatch { .. }
        | ClaimStageCompositionRefusal::InvalidSuccessorCiphertextLocatorScope { .. }
        | ClaimStageCompositionRefusal::SuccessorCiphertextSidecarSchemeMismatch { .. } => {
            ClaimStageSlot::Input(ClaimStageInputSlot::SuccessorDeployment)
        }
        ClaimStageCompositionRefusal::InvalidReplacementDeliveryPurpose { .. }
        | ClaimStageCompositionRefusal::InvalidReplacementIntervalForm { .. }
        | ClaimStageCompositionRefusal::ReplacementEntitlementFormMismatch { .. }
        | ClaimStageCompositionRefusal::ReplacementCredentialFormMismatch { .. }
        | ClaimStageCompositionRefusal::ReplacementStatementFormMismatch { .. }
        | ClaimStageCompositionRefusal::ReplacementProofFormMismatch { .. }
        | ClaimStageCompositionRefusal::ReplacementEnvelopeFormMismatch { .. }
        | ClaimStageCompositionRefusal::ReplacementWrapCoinsFormMismatch { .. }
        | ClaimStageCompositionRefusal::ReplacementWitnessFormMismatch { .. } => {
            ClaimStageSlot::Input(ClaimStageInputSlot::ReplacementDelivery)
        }
    }
}
