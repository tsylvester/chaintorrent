//! Slot, custody, input-inheritance projections, and descriptor invariant validation on [`super::ClaimStageInputFormDescriptor`] and [`super::ClaimStageOutputFormDescriptor`].

use boundary_wrappers::idempotency_primitives::OutputSlotCustodyMode;
use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseScope};
use protocol_products::delivery_statements::DeliveryPurpose;
use protocol_products::deployment_identity::IntervalIndexFormDescriptor;
use protocol_products::key_commitment::{ReplayKeyingModeIdentifier, SignatureSchemeId};
use protocol_products::merkle_commitment::MerkleRootForm;

use super::interface_error::ClaimStageDeclarationError;
use super::interface_forms::{ClaimStageInputFormDescriptor, ClaimStageOutputFormDescriptor};
use super::interface_identifiers::{
    ClaimStageInputSlot, ClaimStageOperation, ClaimStageOutputSlot, IssuanceHandoverPolicy,
};

const AUTHORITY_RECEIPT_INPUT_SLOTS: [ClaimStageInputSlot; 6] = [
    ClaimStageInputSlot::Voucher,
    ClaimStageInputSlot::Intent,
    ClaimStageInputSlot::ClaimantParameterSet,
    ClaimStageInputSlot::ClaimantPqAnchor,
    ClaimStageInputSlot::VerifierKey,
    ClaimStageInputSlot::EscrowHashCard,
];

const HANDOVER_ACCEPTANCE_INPUT_SLOTS: [ClaimStageInputSlot; 2] = [
    ClaimStageInputSlot::HandoverSecret,
    ClaimStageInputSlot::HandoverProof,
];

const ADDED_SIDECAR_INPUT_SLOTS: [ClaimStageInputSlot; 3] = [
    ClaimStageInputSlot::Intent,
    ClaimStageInputSlot::EscrowHashCard,
    ClaimStageInputSlot::SidecarBundle,
];

const SUCCESSOR_HASH_CARD_INPUT_SLOTS: [ClaimStageInputSlot; 4] = [
    ClaimStageInputSlot::Intent,
    ClaimStageInputSlot::EscrowHashCard,
    ClaimStageInputSlot::SidecarBundle,
    ClaimStageInputSlot::SuccessorDeployment,
];

const MIGRATED_CREDENTIAL_INPUT_SLOTS: [ClaimStageInputSlot; 4] = [
    ClaimStageInputSlot::Intent,
    ClaimStageInputSlot::EscrowHashCard,
    ClaimStageInputSlot::ClaimantParameterSet,
    ClaimStageInputSlot::ReplacementDelivery,
];

const RETIRED_PARAMETER_SET_INPUT_SLOTS: [ClaimStageInputSlot; 2] = [
    ClaimStageInputSlot::Intent,
    ClaimStageInputSlot::EscrowHashCard,
];

impl ClaimStageInputFormDescriptor {
    /// Projects the closed [`ClaimStageInputSlot`] corresponding to `self`.
    #[must_use]
    pub const fn input_slot(&self) -> ClaimStageInputSlot {
        match self {
            Self::Voucher { .. } => ClaimStageInputSlot::Voucher,
            Self::Intent { .. } => ClaimStageInputSlot::Intent,
            Self::ClaimantParameterSet { .. } => ClaimStageInputSlot::ClaimantParameterSet,
            Self::ClaimantPqAnchor { .. } => ClaimStageInputSlot::ClaimantPqAnchor,
            Self::VerifierKey { .. } => ClaimStageInputSlot::VerifierKey,
            Self::EscrowHashCard { .. } => ClaimStageInputSlot::EscrowHashCard,
            Self::HandoverSecret { .. } => ClaimStageInputSlot::HandoverSecret,
            Self::HandoverProof { .. } => ClaimStageInputSlot::HandoverProof,
            Self::SidecarBundle { .. } => ClaimStageInputSlot::SidecarBundle,
            Self::SuccessorDeployment { .. } => ClaimStageInputSlot::SuccessorDeployment,
            Self::ReplacementDelivery { .. } => ClaimStageInputSlot::ReplacementDelivery,
        }
    }

    /// Returns whether this input form descriptor belongs to a move-only single-use custody slot.
    #[must_use]
    pub const fn is_single_use(&self) -> bool {
        self.input_slot().is_single_use_slot()
    }
}

impl ClaimStageOutputFormDescriptor {
    /// Projects the closed [`ClaimStageOutputSlot`] corresponding to `self`.
    #[must_use]
    pub const fn output_slot(&self) -> ClaimStageOutputSlot {
        match self {
            Self::AuthorityReceipt { .. } => ClaimStageOutputSlot::AuthorityReceipt,
            Self::HandoverAcceptance { .. } => ClaimStageOutputSlot::HandoverAcceptance,
            Self::AddedSidecar { .. } => ClaimStageOutputSlot::AddedSidecar,
            Self::SuccessorHashCard { .. } => ClaimStageOutputSlot::SuccessorHashCard,
            Self::MigratedCredential { .. } => ClaimStageOutputSlot::MigratedCredential,
            Self::RetiredParameterSet { .. } => ClaimStageOutputSlot::RetiredParameterSet,
        }
    }

    /// Returns the static slice of [`ClaimStageInputSlot`]s whose properties this output form inherits.
    #[must_use]
    pub const fn inherits_from_input_slots(&self) -> &'static [ClaimStageInputSlot] {
        match self {
            Self::AuthorityReceipt { .. } => &AUTHORITY_RECEIPT_INPUT_SLOTS,
            Self::HandoverAcceptance { .. } => &HANDOVER_ACCEPTANCE_INPUT_SLOTS,
            Self::AddedSidecar { .. } => &ADDED_SIDECAR_INPUT_SLOTS,
            Self::SuccessorHashCard { .. } => &SUCCESSOR_HASH_CARD_INPUT_SLOTS,
            Self::MigratedCredential { .. } => &MIGRATED_CREDENTIAL_INPUT_SLOTS,
            Self::RetiredParameterSet { .. } => &RETIRED_PARAMETER_SET_INPUT_SLOTS,
        }
    }
}

pub(super) fn validate_input_form_invariants(
    operation: ClaimStageOperation,
    form: &ClaimStageInputFormDescriptor,
) -> Result<(), ClaimStageDeclarationError> {
    match form {
        ClaimStageInputFormDescriptor::ClaimantPqAnchor { signer_scheme, .. } => {
            if *signer_scheme != SignatureSchemeId::MlDsa87 {
                return Err(ClaimStageDeclarationError::NonMlDsa87ClaimantAnchor {
                    actual_scheme: *signer_scheme,
                });
            }
        }
        ClaimStageInputFormDescriptor::Voucher {
            replay_mode,
            claim_set_root_form,
            single_use_material_kind,
            ..
        } => {
            if *replay_mode != ReplayKeyingModeIdentifier::VoucherIdentifier {
                return Err(ClaimStageDeclarationError::InvalidReplayKeyingMode {
                    slot: ClaimStageInputSlot::Voucher,
                    actual_mode: *replay_mode,
                });
            }
            if *single_use_material_kind != PublicSingleUseMaterialKind::ClaimVoucher {
                return Err(ClaimStageDeclarationError::InvalidSingleUseMaterialKind {
                    slot: ClaimStageInputSlot::Voucher,
                    actual_kind: *single_use_material_kind,
                });
            }
            match claim_set_root_form {
                MerkleRootForm::ClaimSet { .. } => {}
                MerkleRootForm::PlaintextPublic { .. }
                | MerkleRootForm::PlaintextKeyed { .. }
                | MerkleRootForm::PlaintextAbsent { .. }
                | MerkleRootForm::Ciphertext { .. }
                | MerkleRootForm::Sidecar { .. } => {
                    return Err(ClaimStageDeclarationError::InvalidClaimSetRootForm {
                        actual_form: *claim_set_root_form,
                    });
                }
            }
        }
        ClaimStageInputFormDescriptor::Intent {
            intent_form,
            caip2_namespace,
            action_kind,
            replay_mode,
            single_use_material_kind,
        } => {
            if *replay_mode != ReplayKeyingModeIdentifier::IntentCounter {
                return Err(ClaimStageDeclarationError::InvalidReplayKeyingMode {
                    slot: ClaimStageInputSlot::Intent,
                    actual_mode: *replay_mode,
                });
            }
            if *single_use_material_kind != PublicSingleUseMaterialKind::SignedIntent {
                return Err(ClaimStageDeclarationError::InvalidSingleUseMaterialKind {
                    slot: ClaimStageInputSlot::Intent,
                    actual_kind: *single_use_material_kind,
                });
            }
            if intent_form.caip2_namespace() != *caip2_namespace {
                return Err(ClaimStageDeclarationError::IntentNamespaceMismatch {
                    intent_form: *intent_form,
                    caip2_namespace: *caip2_namespace,
                });
            }
            if *action_kind != operation.primary_intent_action() {
                return Err(ClaimStageDeclarationError::IntentActionMismatch {
                    operation,
                    actual_action: *action_kind,
                });
            }
        }
        ClaimStageInputFormDescriptor::HandoverSecret {
            secret_material_kind,
            secret_custody_class,
            single_use_scope,
            ..
        } => {
            if *secret_material_kind != SecretMaterialKind::IssuanceSecret {
                return Err(
                    ClaimStageDeclarationError::InvalidHandoverSecretMaterialKind {
                        actual_kind: *secret_material_kind,
                    },
                );
            }
            if *secret_custody_class != SecretCustodyClass::CustodyProtected {
                return Err(
                    ClaimStageDeclarationError::InvalidHandoverSecretCustodyClass {
                        actual_class: *secret_custody_class,
                    },
                );
            }
            if *single_use_scope != SingleUseScope::AssetScope {
                return Err(ClaimStageDeclarationError::InvalidHandoverSingleUseScope {
                    actual_scope: *single_use_scope,
                });
            }
        }
        ClaimStageInputFormDescriptor::SuccessorDeployment {
            deployment_id_form,
            deployment_id_single_use,
            ..
        } => {
            if *deployment_id_single_use != deployment_id_form.single_use_form_descriptor() {
                return Err(
                    ClaimStageDeclarationError::DeploymentIdSingleUseFormMismatch {
                        deployment_id_form: *deployment_id_form,
                        actual_form: *deployment_id_single_use,
                    },
                );
            }
        }
        ClaimStageInputFormDescriptor::ReplacementDelivery {
            interval_form,
            purpose,
            ..
        } => {
            if *purpose != DeliveryPurpose::Replacement {
                return Err(
                    ClaimStageDeclarationError::InvalidReplacementDeliveryPurpose {
                        actual_purpose: *purpose,
                    },
                );
            }
            if *interval_form != IntervalIndexFormDescriptor::PostGenesisPositive {
                return Err(ClaimStageDeclarationError::InvalidReplacementIntervalForm {
                    actual_form: *interval_form,
                });
            }
        }
        ClaimStageInputFormDescriptor::ClaimantParameterSet { .. }
        | ClaimStageInputFormDescriptor::VerifierKey { .. }
        | ClaimStageInputFormDescriptor::EscrowHashCard { .. }
        | ClaimStageInputFormDescriptor::HandoverProof { .. }
        | ClaimStageInputFormDescriptor::SidecarBundle { .. } => {}
    }

    Ok(())
}

pub(super) fn validate_output_form_invariants(
    form: &ClaimStageOutputFormDescriptor,
) -> Result<(), ClaimStageDeclarationError> {
    match form {
        ClaimStageOutputFormDescriptor::HandoverAcceptance {
            handover_policy,
            custody_mode,
            ..
        } => {
            if *handover_policy != IssuanceHandoverPolicy::EncryptedWithCompatibilityProof {
                return Err(
                    ClaimStageDeclarationError::InvalidHandoverAcceptancePolicy {
                        actual_policy: *handover_policy,
                    },
                );
            }
            if *custody_mode != OutputSlotCustodyMode::EncryptedSingleUseClaimOnce {
                return Err(
                    ClaimStageDeclarationError::InvalidHandoverAcceptanceCustodyMode {
                        actual_mode: *custody_mode,
                    },
                );
            }
        }
        ClaimStageOutputFormDescriptor::AuthorityReceipt { .. }
        | ClaimStageOutputFormDescriptor::AddedSidecar { .. }
        | ClaimStageOutputFormDescriptor::SuccessorHashCard { .. }
        | ClaimStageOutputFormDescriptor::MigratedCredential { .. }
        | ClaimStageOutputFormDescriptor::RetiredParameterSet { .. } => {}
    }

    Ok(())
}
