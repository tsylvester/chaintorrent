//! Slot-form projections on [`DeliveryStageInputSlotForm`] and [`DeliveryStageOutputSlotForm`] plus secret-free `Display` and `std::error::Error` implementations for [`DeliveryStageCompositionRefusal`].

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt::{self, Display, Formatter};

use boundary_wrappers::idempotency_primitives::OutputSlotCustodyMode;
use protocol_products::merkle_commitment::MerkleRootForm;

use crate::declaration::{
    DeliveryStageInnerFamilyRole, DeliveryStageInputSlot, DeliveryStageOutputSlot,
};

use super::interface::{DeliveryStageInputSlotForm, DeliveryStageOutputSlotForm};
use super::interface_error::DeliveryStageCompositionRefusal;

impl DeliveryStageInputSlotForm {
    /// Projects the exact closed [`DeliveryStageInputSlot`] corresponding to this descriptor variant.
    #[must_use]
    pub const fn input_slot(self) -> DeliveryStageInputSlot {
        match self {
            Self::DeploymentHashCard(_) => DeliveryStageInputSlot::DeploymentHashCard,
            Self::ParameterSet(_) => DeliveryStageInputSlot::ParameterSet,
            Self::IssuanceSecret { .. } => DeliveryStageInputSlot::IssuanceSecret,
            Self::HolderCredential { .. } => DeliveryStageInputSlot::HolderCredential,
            Self::ReissueWitness { .. } => DeliveryStageInputSlot::ReissueWitness,
            Self::RecipientEnvelopeKey(_) => DeliveryStageInputSlot::RecipientEnvelopeKey,
            Self::AuthorEnvelopeKey(_) => DeliveryStageInputSlot::AuthorEnvelopeKey,
            Self::PreviousEnvelope(_) => DeliveryStageInputSlot::PreviousEnvelope,
            Self::WrapCoins { .. } => DeliveryStageInputSlot::WrapCoins,
            Self::DeliveryStatement(_) => DeliveryStageInputSlot::DeliveryStatement,
            Self::SignedIntent { .. } => DeliveryStageInputSlot::SignedIntent,
            Self::PaymentAsset(_) => DeliveryStageInputSlot::PaymentAsset,
            Self::ClaimVoucher { .. } => DeliveryStageInputSlot::ClaimVoucher,
            Self::TargetInterval(_) => DeliveryStageInputSlot::TargetInterval,
            Self::SidecarMerkleRoot(_) => DeliveryStageInputSlot::SidecarMerkleRoot,
        }
    }
}

impl DeliveryStageOutputSlotForm {
    /// Projects the exact closed [`DeliveryStageOutputSlot`] corresponding to this descriptor variant.
    #[must_use]
    pub const fn output_slot(self) -> DeliveryStageOutputSlot {
        match self {
            Self::DeliveredEnvelope(_) => DeliveryStageOutputSlot::DeliveredEnvelope,
            Self::DeliveryStatement(_) => DeliveryStageOutputSlot::DeliveryStatement,
            Self::DeliveryProof(_) => DeliveryStageOutputSlot::DeliveryProof,
            Self::SettledInterval(_) => DeliveryStageOutputSlot::SettledInterval,
            Self::SettledPaymentAsset(_) => DeliveryStageOutputSlot::SettledPaymentAsset,
            Self::ClaimSidecarRoot(_) => DeliveryStageOutputSlot::ClaimSidecarRoot,
            Self::HandedOverIssuanceSecret { .. } => {
                DeliveryStageOutputSlot::HandedOverIssuanceSecret
            }
            Self::RetiredParameterSet(_) => DeliveryStageOutputSlot::RetiredParameterSet,
        }
    }

    /// Projects the durable settlement outcome custody mode for this output slot form (`EncryptedSingleUseClaimOnce` solely on `HandedOverIssuanceSecret`, matching [`DeliveryStageOutputSlot::outcome_custody_mode`]).
    #[must_use]
    pub const fn custody_mode(self) -> OutputSlotCustodyMode {
        match self {
            Self::HandedOverIssuanceSecret { .. } => {
                OutputSlotCustodyMode::EncryptedSingleUseClaimOnce
            }
            Self::DeliveredEnvelope(_)
            | Self::DeliveryStatement(_)
            | Self::DeliveryProof(_)
            | Self::SettledInterval(_)
            | Self::SettledPaymentAsset(_)
            | Self::ClaimSidecarRoot(_)
            | Self::RetiredParameterSet(_) => OutputSlotCustodyMode::PublicMultiUse,
        }
    }
}

fn fmt_role_set(
    roles: &BTreeSet<DeliveryStageInnerFamilyRole>,
    f: &mut Formatter<'_>,
) -> fmt::Result {
    f.write_str("[")?;
    for (idx, role) in roles.iter().enumerate() {
        if idx > 0 {
            f.write_str(", ")?;
        }
        f.write_str(role.name())?;
    }
    f.write_str("]")
}

fn fmt_merkle_root_form(form: MerkleRootForm, f: &mut Formatter<'_>) -> fmt::Result {
    let scheme = match form.scheme_id() {
        Some(id) => id.name(),
        None => "none",
    };
    write!(
        f,
        "merkle_root(role={}, scheme={}, codec={})",
        form.role().name(),
        scheme,
        form.codec_kind().name()
    )
}

fn fmt_input_slot_form(form: DeliveryStageInputSlotForm, f: &mut Formatter<'_>) -> fmt::Result {
    match form {
        DeliveryStageInputSlotForm::DeploymentHashCard(d) => {
            write!(f, "deployment_hash_card({})", d.name())
        }
        DeliveryStageInputSlotForm::ParameterSet(d) => write!(f, "parameter_set({})", d.name()),
        DeliveryStageInputSlotForm::IssuanceSecret {
            form,
            single_use_scope,
            custody_class,
            material_kind,
        } => write!(
            f,
            "issuance_secret(form={}, scope={}, custody={}, material={})",
            form.name(),
            single_use_scope.name(),
            custody_class.name(),
            material_kind.name()
        ),
        DeliveryStageInputSlotForm::HolderCredential {
            form,
            custody_class,
            material_kind,
        } => write!(
            f,
            "holder_credential(form={}, custody={}, material={})",
            form.name(),
            custody_class.name(),
            material_kind.name()
        ),
        DeliveryStageInputSlotForm::ReissueWitness {
            form,
            single_use_scope,
            custody_class,
            material_kind,
        } => write!(
            f,
            "reissue_witness(form={}, scope={}, custody={}, material={})",
            form.name(),
            single_use_scope.name(),
            custody_class.name(),
            material_kind.name()
        ),
        DeliveryStageInputSlotForm::RecipientEnvelopeKey(d) => {
            write!(f, "recipient_envelope_key({})", d.name())
        }
        DeliveryStageInputSlotForm::AuthorEnvelopeKey(d) => {
            write!(f, "author_envelope_key({})", d.name())
        }
        DeliveryStageInputSlotForm::PreviousEnvelope(d) => {
            write!(f, "previous_envelope({})", d.name())
        }
        DeliveryStageInputSlotForm::WrapCoins {
            form,
            single_use_scope,
            custody_class,
            material_kind,
        } => write!(
            f,
            "wrap_coins(form={}, scope={}, custody={}, material={})",
            form.name(),
            single_use_scope.name(),
            custody_class.name(),
            material_kind.name()
        ),
        DeliveryStageInputSlotForm::DeliveryStatement(d) => {
            write!(f, "delivery_statement({})", d.name())
        }
        DeliveryStageInputSlotForm::SignedIntent {
            form,
            single_use_scope,
            payload_kind,
            replay_keying_mode,
        } => write!(
            f,
            "signed_intent(form={}, scope={}, payload={}, replay={})",
            form.name(),
            single_use_scope.name(),
            payload_kind.name(),
            replay_keying_mode.name()
        ),
        DeliveryStageInputSlotForm::PaymentAsset(d) => write!(f, "payment_asset({})", d.name()),
        DeliveryStageInputSlotForm::ClaimVoucher {
            form,
            single_use_scope,
            payload_kind,
            replay_keying_mode,
        } => write!(
            f,
            "claim_voucher(form={}, scope={}, payload={}, replay={})",
            form.name(),
            single_use_scope.name(),
            payload_kind.name(),
            replay_keying_mode.name()
        ),
        DeliveryStageInputSlotForm::TargetInterval(d) => {
            write!(f, "target_interval({})", d.name())
        }
        DeliveryStageInputSlotForm::SidecarMerkleRoot(root) => {
            f.write_str("sidecar_merkle_root(")?;
            fmt_merkle_root_form(root, f)?;
            f.write_str(")")
        }
    }
}

impl Display for DeliveryStageCompositionRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnacceptedDeliveryForm { member_id, form } => write!(
                f,
                "delivery stage member '{}' does not accept operation '{}' on chain-forms '{}'",
                member_id.name(),
                form.operation_kind().name(),
                form.chain_forms().name()
            ),
            Self::CollaboratorSetMismatch {
                declared_roles,
                wired_roles,
            } => {
                f.write_str("delivery stage collaborator set mismatch: declared=")?;
                fmt_role_set(declared_roles, f)?;
                f.write_str(", wired=")?;
                fmt_role_set(wired_roles, f)
            }
            Self::ReleaseFormNotAdmitted { release_form } => write!(
                f,
                "release compatibility-set form '{}' is not admitted by delivery stage member",
                release_form.name()
            ),
            Self::CompatibilityStatementFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "compatibility statement form mismatch: expected '{}', got '{}'",
                expected_form.name(),
                actual_form.name()
            ),
            Self::ReleaseFormDisallowsCompatibilityStatement {
                release_form,
                statement_form,
                chain_forms,
            } => write!(
                f,
                "release compatibility-set '{}' disallows compatibility statement '{}' on chain-forms '{}'",
                release_form.name(),
                statement_form.name(),
                chain_forms.name()
            ),
            Self::MissingVerifierForm {
                operation_kind,
                expected_verifier_form,
            } => write!(
                f,
                "operation '{}' requires bound verifier form '{}'",
                operation_kind.name(),
                expected_verifier_form.name()
            ),
            Self::UnexpectedVerifierForm {
                operation_kind,
                unexpected_verifier_form,
            } => write!(
                f,
                "operation '{}' forbids verifier form binding '{}'",
                operation_kind.name(),
                unexpected_verifier_form.name()
            ),
            Self::VerifierFormMismatch {
                operation_kind,
                expected_verifier_form,
                actual_verifier_form,
            } => write!(
                f,
                "operation '{}' verifier form mismatch: expected '{}', got '{}'",
                operation_kind.name(),
                expected_verifier_form.name(),
                actual_verifier_form.name()
            ),
            Self::DeliveryOnlyOwnershipGuardRequired { operation_kind } => write!(
                f,
                "operation '{}' requires LC-11 delivery-only ownership transition guard",
                operation_kind.name()
            ),
            Self::NonCompensableStageBeforeRefusalCapableStage {
                operation_kind,
                finality_mode,
            } => write!(
                f,
                "non-compensable '{}' delivery stage '{}' cannot stand upstream of or concurrent with a refusal-capable stage",
                finality_mode.name(),
                operation_kind.name()
            ),
            Self::RefusalCapableStageAfterNonCompensableStage {
                operation_kind,
                refusal_capability,
            } => write!(
                f,
                "refusal-capable ('{}') delivery stage '{}' cannot stand downstream of or concurrent with a non-compensable stage",
                refusal_capability.name(),
                operation_kind.name()
            ),
            Self::CompensableWiringMissingInPlan {
                operation_kind,
                finalizer_wired,
                compensation_wired,
            } => write!(
                f,
                "compensable delivery stage '{}' requires wired saga hooks (finalizer_wired={finalizer_wired}, compensation_wired={compensation_wired})",
                operation_kind.name()
            ),
            Self::UnexpectedSagaWiringForNonCompensableStage {
                operation_kind,
                finality_mode,
            } => write!(
                f,
                "non-compensable '{}' delivery stage '{}' forbids finalizer and compensation wiring",
                finality_mode.name(),
                operation_kind.name()
            ),
            Self::ExecutionScopeMismatch {
                operation_kind,
                declared_scope,
                requested_scope,
            } => write!(
                f,
                "operation '{}' execution scope mismatch: declared '{}', requested '{}'",
                operation_kind.name(),
                declared_scope.name(),
                requested_scope.name()
            ),
            Self::InputSlotKeyMismatch {
                map_slot,
                descriptor_slot,
            } => write!(
                f,
                "input slot key '{}' disagrees with descriptor slot '{}'",
                map_slot.name(),
                descriptor_slot.name()
            ),
            Self::ForbiddenIssuanceSecretForReissueOperation { operation_kind } => write!(
                f,
                "reissue operation '{}' forbids issuance_secret input slot",
                operation_kind.name()
            ),
            Self::MissingRequiredInputSlot {
                operation_kind,
                slot,
            } => write!(
                f,
                "operation '{}' is missing required input slot '{}'",
                operation_kind.name(),
                slot.name()
            ),
            Self::UnexpectedInputSlot {
                operation_kind,
                slot,
            } => write!(
                f,
                "operation '{}' refuses unexpected input slot '{}'",
                operation_kind.name(),
                slot.name()
            ),
            Self::HolderAssistedGrantRefusedForEntitlementScope { slot, actual_scope } => write!(
                f,
                "holder-assisted grant refused on input slot '{}' with scope '{}'",
                slot.name(),
                actual_scope.name()
            ),
            Self::EscrowHandoverRequiresAssetScope { slot, actual_scope } => write!(
                f,
                "escrow issuance-secret handover requires asset_scope on input slot '{}', got '{}'",
                slot.name(),
                actual_scope.name()
            ),
            Self::SecretCustodyMismatch {
                slot,
                expected_custody_class,
                actual_custody_class,
                expected_material_kind,
                actual_material_kind,
            } => write!(
                f,
                "input slot '{}' secret custody mismatch: expected ({}, {}), got ({}, {})",
                slot.name(),
                expected_custody_class.name(),
                expected_material_kind.name(),
                actual_custody_class.name(),
                actual_material_kind.name()
            ),
            Self::SingleUseDescriptorMismatch {
                slot,
                expected_scope,
                actual_scope,
                expected_payload_kind,
                actual_payload_kind,
            } => write!(
                f,
                "input slot '{}' single-use descriptor mismatch: expected (scope={}, payload={}), got (scope={}, payload={})",
                slot.name(),
                expected_scope.name(),
                expected_payload_kind.name(),
                actual_scope.name(),
                actual_payload_kind.name()
            ),
            Self::ReplayKeyingModeMismatch {
                slot,
                expected_mode,
                actual_mode,
            } => write!(
                f,
                "input slot '{}' replay keying mode mismatch: expected '{}', got '{}'",
                slot.name(),
                expected_mode.name(),
                actual_mode.name()
            ),
            Self::PricedMintRequiresCaip19PaymentAsset { actual_form } => write!(
                f,
                "priced mint requires CAIP-19 payment asset form, got '{}'",
                actual_form.name()
            ),
            Self::IncompatibleSidecarAdditionHashCard {
                hash_card_form,
                chain_forms,
                source_identity_scope,
                claimant_capability,
            } => write!(
                f,
                "sidecar addition hash card '{}' is incompatible with chain-forms '{}', source scope '{}', claimant capability '{}'",
                hash_card_form.name(),
                chain_forms.name(),
                source_identity_scope.name(),
                claimant_capability.name()
            ),
            Self::SidecarMerkleRootFormRefused {
                expected_scheme_id,
                actual_form,
            } => {
                write!(
                    f,
                    "sidecar Merkle root form refused: expected sidecar scheme '{}', got ",
                    expected_scheme_id.name()
                )?;
                fmt_merkle_root_form(*actual_form, f)
            }
            Self::InputSlotFormMismatch {
                operation_kind,
                slot,
                expected_form,
                actual_form,
            } => {
                write!(
                    f,
                    "operation '{}' input slot '{}' form mismatch: expected ",
                    operation_kind.name(),
                    slot.name()
                )?;
                fmt_input_slot_form(*expected_form, f)?;
                f.write_str(", got ")?;
                fmt_input_slot_form(*actual_form, f)
            }
        }
    }
}

impl Error for DeliveryStageCompositionRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::UnacceptedDeliveryForm { .. }
            | Self::CollaboratorSetMismatch { .. }
            | Self::ReleaseFormNotAdmitted { .. }
            | Self::CompatibilityStatementFormMismatch { .. }
            | Self::ReleaseFormDisallowsCompatibilityStatement { .. }
            | Self::MissingVerifierForm { .. }
            | Self::UnexpectedVerifierForm { .. }
            | Self::VerifierFormMismatch { .. }
            | Self::DeliveryOnlyOwnershipGuardRequired { .. }
            | Self::NonCompensableStageBeforeRefusalCapableStage { .. }
            | Self::RefusalCapableStageAfterNonCompensableStage { .. }
            | Self::CompensableWiringMissingInPlan { .. }
            | Self::UnexpectedSagaWiringForNonCompensableStage { .. }
            | Self::ExecutionScopeMismatch { .. }
            | Self::InputSlotKeyMismatch { .. }
            | Self::ForbiddenIssuanceSecretForReissueOperation { .. }
            | Self::MissingRequiredInputSlot { .. }
            | Self::UnexpectedInputSlot { .. }
            | Self::HolderAssistedGrantRefusedForEntitlementScope { .. }
            | Self::EscrowHandoverRequiresAssetScope { .. }
            | Self::SecretCustodyMismatch { .. }
            | Self::SingleUseDescriptorMismatch { .. }
            | Self::ReplayKeyingModeMismatch { .. }
            | Self::PricedMintRequiresCaip19PaymentAsset { .. }
            | Self::IncompatibleSidecarAdditionHashCard { .. }
            | Self::SidecarMerkleRootFormRefused { .. }
            | Self::InputSlotFormMismatch { .. } => None,
        }
    }
}
