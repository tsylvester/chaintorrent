//! Received attempt-context, pairwise-envelope, unwrap-slot, and single-use decrypt form validation helpers for [`super::admit_consumption_stage_composition`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, PlaintextRootDisclosureMode};

use crate::declaration::{
    AttemptContextFormSummary, ConsumptionInputSlot, ConsumptionStageMemberDeclaration,
    ConsumptionStagePlanParams,
};

use super::interface::{ConsumptionStageCompositionRefusal, UnwrapAndDecryptGroupInputForms};

const fn is_memory_only_decrypt_single_use_form(form: SingleUseFormDescriptor) -> bool {
    let is_memory_only = match form.custody_class() {
        Some(SecretCustodyClass::MemoryOnly) => true,
        Some(SecretCustodyClass::CustodyProtected) | None => false,
    };
    if !is_memory_only {
        return false;
    }
    match form.material_kind() {
        Some(SecretMaterialKind::PieceGroupKey | SecretMaterialKind::DerivedKeyMaterial) => true,
        Some(
            SecretMaterialKind::IdentitySigningKey
            | SecretMaterialKind::PostQuantumAnchorKey
            | SecretMaterialKind::RecipientEnvelopeSecret
            | SecretMaterialKind::IssuanceSecret
            | SecretMaterialKind::HolderSeed
            | SecretMaterialKind::PublisherDerivationSeed
            | SecretMaterialKind::WrappingKey
            | SecretMaterialKind::DecryptedCredential
            | SecretMaterialKind::VerificationSecret
            | SecretMaterialKind::CipherState
            | SecretMaterialKind::EphemeralPairingSecret
            | SecretMaterialKind::TrapdoorSetupIntermediate
            | SecretMaterialKind::ProtocolWitness
            | SecretMaterialKind::EntropyDraw,
        )
        | None => false,
    }
}

pub(super) fn validate_attempt_context_form(
    plan_params: &ConsumptionStagePlanParams,
    summary: AttemptContextFormSummary,
) -> Result<(), ConsumptionStageCompositionRefusal> {
    let acq = plan_params.acquisition_form();
    let auth = plan_params.authorization_form();
    let expected_scheme_id = match acq.plaintext_disclosure_mode() {
        PlaintextRootDisclosureMode::Public => CommitmentSchemeId::CtMerkle512_4kV1,
        PlaintextRootDisclosureMode::Keyed | PlaintextRootDisclosureMode::Absent => {
            acq.commitment_scheme()
        }
    };
    if summary.asset_root_scheme != expected_scheme_id {
        return Err(
            ConsumptionStageCompositionRefusal::AttemptContextAssetRootSchemeMismatch {
                expected_scheme_id,
                actual_scheme_id: summary.asset_root_scheme,
            },
        );
    }
    if summary.deployment_id_form != DeploymentIdFormDescriptor::CanonicalBytes64 {
        return Err(
            ConsumptionStageCompositionRefusal::AttemptContextDeploymentIdFormMismatch {
                expected_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                actual_form: summary.deployment_id_form,
            },
        );
    }
    if summary.parameter_set_digest_form != ParameterSetDigestFormDescriptor::CanonicalBytes64 {
        return Err(
            ConsumptionStageCompositionRefusal::AttemptContextParameterSetDigestFormMismatch {
                expected_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                actual_form: summary.parameter_set_digest_form,
            },
        );
    }
    if summary.entitlement_contract_form != auth.principal_form() {
        return Err(
            ConsumptionStageCompositionRefusal::AttemptContextPrincipalFormMismatch {
                expected_form: auth.principal_form(),
                actual_form: summary.entitlement_contract_form,
            },
        );
    }
    if summary.holder_identity_form != auth.principal_form() {
        return Err(
            ConsumptionStageCompositionRefusal::AttemptContextPrincipalFormMismatch {
                expected_form: auth.principal_form(),
                actual_form: summary.holder_identity_form,
            },
        );
    }
    if summary.entitlement_id_form != auth.entitlement_form() {
        return Err(
            ConsumptionStageCompositionRefusal::AttemptContextEntitlementFormMismatch {
                expected_form: auth.entitlement_form(),
                actual_form: summary.entitlement_id_form,
            },
        );
    }
    if summary.bound_handshake_key_form != auth.handshake_key_form() {
        return Err(
            ConsumptionStageCompositionRefusal::AttemptContextHandshakeKeyFormMismatch {
                expected_form: auth.handshake_key_form(),
                actual_form: summary.bound_handshake_key_form,
            },
        );
    }
    if summary.device_key_commitment_form != auth.device_key_form() {
        return Err(
            ConsumptionStageCompositionRefusal::AttemptContextDeviceKeyFormMismatch {
                expected_form: auth.device_key_form(),
                actual_form: summary.device_key_commitment_form,
            },
        );
    }
    if summary.interval_index_form != auth.interval_form() {
        return Err(
            ConsumptionStageCompositionRefusal::AttemptContextIntervalFormMismatch {
                expected_form: auth.interval_form(),
                actual_form: summary.interval_index_form,
            },
        );
    }
    if !summary
        .declared_tier
        .satisfies_minimum(auth.min_settlement_tier())
    {
        return Err(
            ConsumptionStageCompositionRefusal::AttemptContextTierBelowMinimum {
                declared_tier: summary.declared_tier,
                min_tier: auth.min_settlement_tier(),
            },
        );
    }
    Ok(())
}

pub(super) fn validate_single_use_decrypt_forms(
    declaration: &ConsumptionStageMemberDeclaration,
    plan_params: &ConsumptionStagePlanParams,
    single_use_forms: &BTreeSet<SingleUseFormDescriptor>,
    require_plan_match: bool,
) -> Result<(), ConsumptionStageCompositionRefusal> {
    let expected_plan_form = plan_params.decrypt_form().single_use_decrypt_input_form();
    for &actual_form in single_use_forms {
        if !is_memory_only_decrypt_single_use_form(actual_form) {
            return Err(
                ConsumptionStageCompositionRefusal::NonMemoryOnlySingleUseDecryptFormRefused {
                    actual_form,
                },
            );
        }
        if !declaration
            .accepted_single_use_decrypt_forms()
            .contains(&actual_form)
        {
            return Err(
                ConsumptionStageCompositionRefusal::SingleUseDecryptFormNotAccepted { actual_form },
            );
        }
        if require_plan_match && actual_form != expected_plan_form {
            return Err(ConsumptionStageCompositionRefusal::InputSlotFormMismatch {
                slot: ConsumptionInputSlot::SingleUseDecryptInput,
            });
        }
    }
    Ok(())
}

pub(super) fn validate_unwrap_input_forms(
    declaration: &ConsumptionStageMemberDeclaration,
    plan_params: &ConsumptionStagePlanParams,
    forms: &UnwrapAndDecryptGroupInputForms,
) -> Result<(), ConsumptionStageCompositionRefusal> {
    validate_attempt_context_form(plan_params, forms.attempt_context_form)?;

    let env_algebra = forms.envelope_form.envelope_algebra();
    if env_algebra.is_pairwise_device_pairing_algebra() {
        return Err(
            ConsumptionStageCompositionRefusal::PairwiseEnvelopeAlgebraRefused {
                slot: ConsumptionInputSlot::Envelope,
                algebra: env_algebra,
            },
        );
    }
    let sk_algebra = forms.envelope_secret_key_form.envelope_algebra();
    if sk_algebra.is_pairwise_device_pairing_algebra() {
        return Err(
            ConsumptionStageCompositionRefusal::PairwiseEnvelopeAlgebraRefused {
                slot: ConsumptionInputSlot::EnvelopeSecretKey,
                algebra: sk_algebra,
            },
        );
    }

    let pre = plan_params.pre_decapsulation_form();
    let acq = plan_params.acquisition_form();
    let dec = plan_params.decrypt_form();
    let slot_mismatches = [
        (
            forms.hash_card_form != pre.hash_card_form(),
            ConsumptionInputSlot::HashCard,
        ),
        (
            forms.compatibility_statement_form != pre.statement_form(),
            ConsumptionInputSlot::CompatibilityStatement,
        ),
        (
            forms.release_set_form != pre.release_set_form(),
            ConsumptionInputSlot::ReleaseCompatibilitySet,
        ),
        (
            forms.piece_geometry_form != pre.piece_geometry_form(),
            ConsumptionInputSlot::PieceGeometry,
        ),
        (
            forms.group_index_form != pre.group_index_form(),
            ConsumptionInputSlot::GroupIndex,
        ),
        (
            forms.sidecar_entry_form != pre.sidecar_entry_form(),
            ConsumptionInputSlot::SidecarEntry,
        ),
        (
            forms.sidecar_root_form != pre.sidecar_root_form(),
            ConsumptionInputSlot::MerkleRoot,
        ),
        (
            forms.ciphertext_slice_form != acq.ciphertext_slice_form(),
            ConsumptionInputSlot::CiphertextSlice,
        ),
        (
            forms.sidecar_slice_form != acq.sidecar_slice_form(),
            ConsumptionInputSlot::SidecarSlice,
        ),
        (
            forms.plaintext_root_form != acq.plaintext_root_form(),
            ConsumptionInputSlot::MerkleRoot,
        ),
        (
            forms.plaintext_outboard_form != acq.plaintext_outboard_form(),
            ConsumptionInputSlot::PlaintextOutboard,
        ),
        (
            forms.verification_secret_form != acq.verification_secret_form(),
            ConsumptionInputSlot::VerificationSecret,
        ),
        (
            forms.ciphertext_locator_form != acq.ciphertext_locator_form(),
            ConsumptionInputSlot::SwarmLocator,
        ),
        (
            forms.sidecar_locator_form != acq.sidecar_locator_form(),
            ConsumptionInputSlot::SwarmLocator,
        ),
        (
            forms.parameter_set_form != dec.parameter_set_form(),
            ConsumptionInputSlot::ParameterSet,
        ),
        (
            forms.envelope_form != dec.envelope_form(),
            ConsumptionInputSlot::Envelope,
        ),
        (
            forms.envelope_secret_key_form != dec.envelope_secret_key_form(),
            ConsumptionInputSlot::EnvelopeSecretKey,
        ),
    ];
    for (is_mismatch, slot) in slot_mismatches {
        if is_mismatch {
            return Err(ConsumptionStageCompositionRefusal::InputSlotFormMismatch { slot });
        }
    }

    validate_single_use_decrypt_forms(
        declaration,
        plan_params,
        &forms.single_use_decrypt_forms,
        true,
    )
}
