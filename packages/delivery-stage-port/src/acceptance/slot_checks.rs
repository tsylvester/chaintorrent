//! Private input-slot structural, `CD-08` scope, secret-custody, single-use, and replay-keying checks for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::single_use_wrapper::{SingleUsePayloadKind, SingleUseScope};
use protocol_products::credential_forms::IdentityScope;
use protocol_products::key_commitment::ReplayKeyingModeIdentifier;

use crate::declaration::{
    ClaimLineageMode, DeliveryStageFormDescriptor, DeliveryStageInputSlot,
    DeliveryStageOperationKind,
};

use super::interface::{DeliveryStageInputForms, DeliveryStageInputSlotForm};
use super::interface_error::DeliveryStageCompositionRefusal;

fn required_input_slots(form: DeliveryStageFormDescriptor) -> BTreeSet<DeliveryStageInputSlot> {
    match form {
        DeliveryStageFormDescriptor::Mint(mint_form) => {
            let mut slots = BTreeSet::from([
                DeliveryStageInputSlot::DeploymentHashCard,
                DeliveryStageInputSlot::ParameterSet,
                DeliveryStageInputSlot::IssuanceSecret,
                DeliveryStageInputSlot::ReissueWitness,
                DeliveryStageInputSlot::RecipientEnvelopeKey,
                DeliveryStageInputSlot::WrapCoins,
                DeliveryStageInputSlot::DeliveryStatement,
                DeliveryStageInputSlot::SignedIntent,
            ]);
            if mint_form.is_priced() {
                slots.insert(DeliveryStageInputSlot::PaymentAsset);
            }
            slots
        }
        DeliveryStageFormDescriptor::ResaleTransfer(resale_form) => {
            let mut slots = BTreeSet::from([
                DeliveryStageInputSlot::ParameterSet,
                DeliveryStageInputSlot::HolderCredential,
                DeliveryStageInputSlot::ReissueWitness,
                DeliveryStageInputSlot::RecipientEnvelopeKey,
                DeliveryStageInputSlot::WrapCoins,
                DeliveryStageInputSlot::DeliveryStatement,
                DeliveryStageInputSlot::SignedIntent,
                DeliveryStageInputSlot::TargetInterval,
            ]);
            if form.requires_previous_envelope_chain() {
                slots.insert(DeliveryStageInputSlot::AuthorEnvelopeKey);
                slots.insert(DeliveryStageInputSlot::PreviousEnvelope);
            }
            if resale_form.is_priced() {
                slots.insert(DeliveryStageInputSlot::PaymentAsset);
            }
            slots
        }
        DeliveryStageFormDescriptor::AssetScopeGrant(_) => {
            let mut slots = BTreeSet::from([
                DeliveryStageInputSlot::DeploymentHashCard,
                DeliveryStageInputSlot::ParameterSet,
                DeliveryStageInputSlot::HolderCredential,
                DeliveryStageInputSlot::ReissueWitness,
                DeliveryStageInputSlot::RecipientEnvelopeKey,
                DeliveryStageInputSlot::WrapCoins,
                DeliveryStageInputSlot::DeliveryStatement,
                DeliveryStageInputSlot::SignedIntent,
            ]);
            if form.requires_previous_envelope_chain() {
                slots.insert(DeliveryStageInputSlot::AuthorEnvelopeKey);
                slots.insert(DeliveryStageInputSlot::PreviousEnvelope);
            }
            slots
        }
        DeliveryStageFormDescriptor::ArchiveEnvelopePickup(_) => BTreeSet::from([
            DeliveryStageInputSlot::ParameterSet,
            DeliveryStageInputSlot::TargetInterval,
        ]),
        DeliveryStageFormDescriptor::ClaimLineage(claim_form) => {
            let mut slots = BTreeSet::from([
                DeliveryStageInputSlot::ParameterSet,
                DeliveryStageInputSlot::ClaimVoucher,
                DeliveryStageInputSlot::SignedIntent,
            ]);
            match claim_form.lineage_mode() {
                ClaimLineageMode::SidecarAddition => {
                    slots.insert(DeliveryStageInputSlot::DeploymentHashCard);
                    slots.insert(DeliveryStageInputSlot::SidecarMerkleRoot);
                }
                ClaimLineageMode::IssuanceSecretHandover => {
                    slots.insert(DeliveryStageInputSlot::IssuanceSecret);
                    slots.insert(DeliveryStageInputSlot::RecipientEnvelopeKey);
                    slots.insert(DeliveryStageInputSlot::WrapCoins);
                }
                ClaimLineageMode::VoluntaryReplacement => {
                    slots.insert(DeliveryStageInputSlot::IssuanceSecret);
                    slots.insert(DeliveryStageInputSlot::ReissueWitness);
                    slots.insert(DeliveryStageInputSlot::RecipientEnvelopeKey);
                    slots.insert(DeliveryStageInputSlot::WrapCoins);
                    slots.insert(DeliveryStageInputSlot::DeliveryStatement);
                    slots.insert(DeliveryStageInputSlot::TargetInterval);
                }
                ClaimLineageMode::ParameterSetRetirement => {}
            }
            slots
        }
    }
}

pub(super) fn validate_slot_keys_and_set(
    selected_form: DeliveryStageFormDescriptor,
    input_forms: &DeliveryStageInputForms,
) -> Result<(), DeliveryStageCompositionRefusal> {
    let operation_kind = selected_form.operation_kind();
    for (&map_slot, &slot_form) in &input_forms.slots {
        let descriptor_slot = slot_form.input_slot();
        if descriptor_slot != map_slot {
            return Err(DeliveryStageCompositionRefusal::InputSlotKeyMismatch {
                map_slot,
                descriptor_slot,
            });
        }
    }
    let forbids_issuance_secret = match operation_kind {
        DeliveryStageOperationKind::ResaleTransfer
        | DeliveryStageOperationKind::AssetScopeGrant => true,
        DeliveryStageOperationKind::Mint
        | DeliveryStageOperationKind::ArchiveEnvelopePickup
        | DeliveryStageOperationKind::ClaimLineage => false,
    };
    if forbids_issuance_secret
        && input_forms
            .slots
            .contains_key(&DeliveryStageInputSlot::IssuanceSecret)
    {
        return Err(
            DeliveryStageCompositionRefusal::ForbiddenIssuanceSecretForReissueOperation {
                operation_kind,
            },
        );
    }
    let required = required_input_slots(selected_form);
    for &slot in &required {
        if !input_forms.slots.contains_key(&slot) {
            return Err(DeliveryStageCompositionRefusal::MissingRequiredInputSlot {
                operation_kind,
                slot,
            });
        }
    }
    for &slot in input_forms.slots.keys() {
        if !required.contains(&slot) {
            return Err(DeliveryStageCompositionRefusal::UnexpectedInputSlot {
                operation_kind,
                slot,
            });
        }
    }
    Ok(())
}

pub(super) fn validate_cd08_identity_scopes(
    selected_form: DeliveryStageFormDescriptor,
    input_forms: &DeliveryStageInputForms,
) -> Result<(), DeliveryStageCompositionRefusal> {
    match selected_form {
        DeliveryStageFormDescriptor::AssetScopeGrant(_) => {
            for (&slot, &slot_form) in &input_forms.slots {
                let carries_entitlement = match slot_form {
                    DeliveryStageInputSlotForm::ParameterSet(form) => {
                        form.identity_scope() == IdentityScope::Entitlement
                    }
                    DeliveryStageInputSlotForm::HolderCredential { form, .. } => {
                        form.identity_scope() == IdentityScope::Entitlement
                    }
                    DeliveryStageInputSlotForm::ReissueWitness {
                        form,
                        single_use_scope,
                        ..
                    } => {
                        form.identity_scope() == IdentityScope::Entitlement
                            || single_use_scope == SingleUseScope::EntitlementScope
                    }
                    DeliveryStageInputSlotForm::PreviousEnvelope(form) => {
                        form.identity_scope() == Some(IdentityScope::Entitlement)
                    }
                    DeliveryStageInputSlotForm::WrapCoins {
                        form,
                        single_use_scope,
                        ..
                    } => {
                        form.identity_scope() == Some(IdentityScope::Entitlement)
                            || single_use_scope == SingleUseScope::EntitlementScope
                    }
                    DeliveryStageInputSlotForm::DeliveryStatement(form) => {
                        form.identity_scope() == IdentityScope::Entitlement
                    }
                    DeliveryStageInputSlotForm::DeploymentHashCard(_)
                    | DeliveryStageInputSlotForm::IssuanceSecret { .. }
                    | DeliveryStageInputSlotForm::RecipientEnvelopeKey(_)
                    | DeliveryStageInputSlotForm::AuthorEnvelopeKey(_)
                    | DeliveryStageInputSlotForm::SignedIntent { .. }
                    | DeliveryStageInputSlotForm::PaymentAsset(_)
                    | DeliveryStageInputSlotForm::ClaimVoucher { .. }
                    | DeliveryStageInputSlotForm::TargetInterval(_)
                    | DeliveryStageInputSlotForm::SidecarMerkleRoot(_) => false,
                };
                if carries_entitlement {
                    return Err(
                        DeliveryStageCompositionRefusal::HolderAssistedGrantRefusedForEntitlementScope {
                            slot,
                            actual_scope: IdentityScope::Entitlement,
                        },
                    );
                }
            }
        }
        DeliveryStageFormDescriptor::ClaimLineage(claim_form)
            if claim_form.lineage_mode() == ClaimLineageMode::IssuanceSecretHandover =>
        {
            for (&slot, &slot_form) in &input_forms.slots {
                let carries_entitlement = match slot_form {
                    DeliveryStageInputSlotForm::ParameterSet(form) => {
                        form.identity_scope() == IdentityScope::Entitlement
                    }
                    DeliveryStageInputSlotForm::IssuanceSecret {
                        form,
                        single_use_scope,
                        ..
                    } => {
                        form.identity_scope() == IdentityScope::Entitlement
                            || single_use_scope == SingleUseScope::EntitlementScope
                    }
                    DeliveryStageInputSlotForm::WrapCoins {
                        form,
                        single_use_scope,
                        ..
                    } => {
                        form.identity_scope() == Some(IdentityScope::Entitlement)
                            || single_use_scope == SingleUseScope::EntitlementScope
                    }
                    DeliveryStageInputSlotForm::DeploymentHashCard(_)
                    | DeliveryStageInputSlotForm::HolderCredential { .. }
                    | DeliveryStageInputSlotForm::ReissueWitness { .. }
                    | DeliveryStageInputSlotForm::RecipientEnvelopeKey(_)
                    | DeliveryStageInputSlotForm::AuthorEnvelopeKey(_)
                    | DeliveryStageInputSlotForm::PreviousEnvelope(_)
                    | DeliveryStageInputSlotForm::DeliveryStatement(_)
                    | DeliveryStageInputSlotForm::SignedIntent { .. }
                    | DeliveryStageInputSlotForm::PaymentAsset(_)
                    | DeliveryStageInputSlotForm::ClaimVoucher { .. }
                    | DeliveryStageInputSlotForm::TargetInterval(_)
                    | DeliveryStageInputSlotForm::SidecarMerkleRoot(_) => false,
                };
                if carries_entitlement {
                    return Err(
                        DeliveryStageCompositionRefusal::EscrowHandoverRequiresAssetScope {
                            slot,
                            actual_scope: IdentityScope::Entitlement,
                        },
                    );
                }
            }
        }
        DeliveryStageFormDescriptor::Mint(_)
        | DeliveryStageFormDescriptor::ResaleTransfer(_)
        | DeliveryStageFormDescriptor::ArchiveEnvelopePickup(_)
        | DeliveryStageFormDescriptor::ClaimLineage(_) => {}
    }
    Ok(())
}

const fn required_wrap_coins_scope(selected_form: DeliveryStageFormDescriptor) -> SingleUseScope {
    match selected_form {
        DeliveryStageFormDescriptor::Mint(f) => f.identity_scope().to_single_use_scope(),
        DeliveryStageFormDescriptor::ResaleTransfer(f) => f.identity_scope().to_single_use_scope(),
        DeliveryStageFormDescriptor::AssetScopeGrant(f) => f.single_use_scope(),
        DeliveryStageFormDescriptor::ArchiveEnvelopePickup(f) => {
            f.identity_scope().to_single_use_scope()
        }
        DeliveryStageFormDescriptor::ClaimLineage(f) => match f.lineage_mode() {
            ClaimLineageMode::IssuanceSecretHandover | ClaimLineageMode::ParameterSetRetirement => {
                f.source_parameter_set_form()
                    .identity_scope()
                    .to_single_use_scope()
            }
            ClaimLineageMode::SidecarAddition | ClaimLineageMode::VoluntaryReplacement => f
                .claimant_parameter_set_form()
                .identity_scope()
                .to_single_use_scope(),
        },
    }
}

pub(super) fn validate_custody_single_use_and_replay(
    selected_form: DeliveryStageFormDescriptor,
    input_forms: &DeliveryStageInputForms,
) -> Result<(), DeliveryStageCompositionRefusal> {
    for (&slot, &slot_form) in &input_forms.slots {
        let actual_pair = match slot_form {
            DeliveryStageInputSlotForm::IssuanceSecret {
                custody_class,
                material_kind,
                ..
            }
            | DeliveryStageInputSlotForm::HolderCredential {
                custody_class,
                material_kind,
                ..
            }
            | DeliveryStageInputSlotForm::ReissueWitness {
                custody_class,
                material_kind,
                ..
            }
            | DeliveryStageInputSlotForm::WrapCoins {
                custody_class,
                material_kind,
                ..
            } => Some((custody_class, material_kind)),
            DeliveryStageInputSlotForm::DeploymentHashCard(_)
            | DeliveryStageInputSlotForm::ParameterSet(_)
            | DeliveryStageInputSlotForm::RecipientEnvelopeKey(_)
            | DeliveryStageInputSlotForm::AuthorEnvelopeKey(_)
            | DeliveryStageInputSlotForm::PreviousEnvelope(_)
            | DeliveryStageInputSlotForm::DeliveryStatement(_)
            | DeliveryStageInputSlotForm::SignedIntent { .. }
            | DeliveryStageInputSlotForm::PaymentAsset(_)
            | DeliveryStageInputSlotForm::ClaimVoucher { .. }
            | DeliveryStageInputSlotForm::TargetInterval(_)
            | DeliveryStageInputSlotForm::SidecarMerkleRoot(_) => None,
        };
        if let (
            Some((actual_custody_class, actual_material_kind)),
            Some(expected_custody_class),
            Some(expected_material_kind),
        ) = (
            actual_pair,
            slot.expected_secret_custody_class(),
            slot.expected_secret_material_kind(),
        ) && (actual_custody_class != expected_custody_class
            || actual_material_kind != expected_material_kind)
        {
            return Err(DeliveryStageCompositionRefusal::SecretCustodyMismatch {
                slot,
                expected_custody_class,
                actual_custody_class,
                expected_material_kind,
                actual_material_kind,
            });
        }
    }

    let op_wrap_scope = required_wrap_coins_scope(selected_form);
    for (&slot, &slot_form) in &input_forms.slots {
        match slot_form {
            DeliveryStageInputSlotForm::IssuanceSecret {
                form,
                single_use_scope,
                ..
            } => {
                let expected_scope = form.identity_scope().to_single_use_scope();
                if single_use_scope != expected_scope {
                    return Err(
                        DeliveryStageCompositionRefusal::SingleUseDescriptorMismatch {
                            slot,
                            expected_scope,
                            actual_scope: single_use_scope,
                            expected_payload_kind: SingleUsePayloadKind::Secret,
                            actual_payload_kind: SingleUsePayloadKind::Secret,
                        },
                    );
                }
            }
            DeliveryStageInputSlotForm::ReissueWitness {
                form,
                single_use_scope,
                ..
            } => {
                let expected_scope = form.identity_scope().to_single_use_scope();
                if single_use_scope != expected_scope {
                    return Err(
                        DeliveryStageCompositionRefusal::SingleUseDescriptorMismatch {
                            slot,
                            expected_scope,
                            actual_scope: single_use_scope,
                            expected_payload_kind: SingleUsePayloadKind::Secret,
                            actual_payload_kind: SingleUsePayloadKind::Secret,
                        },
                    );
                }
            }
            DeliveryStageInputSlotForm::WrapCoins {
                form,
                single_use_scope,
                ..
            } => {
                let expected_scope = match form.identity_scope() {
                    Some(scope) => scope.to_single_use_scope(),
                    None => op_wrap_scope,
                };
                if single_use_scope != expected_scope {
                    return Err(
                        DeliveryStageCompositionRefusal::SingleUseDescriptorMismatch {
                            slot,
                            expected_scope,
                            actual_scope: single_use_scope,
                            expected_payload_kind: SingleUsePayloadKind::Secret,
                            actual_payload_kind: SingleUsePayloadKind::Secret,
                        },
                    );
                }
            }
            DeliveryStageInputSlotForm::SignedIntent {
                single_use_scope,
                payload_kind,
                ..
            }
            | DeliveryStageInputSlotForm::ClaimVoucher {
                single_use_scope,
                payload_kind,
                ..
            } => {
                if single_use_scope != SingleUseScope::Unscoped
                    || payload_kind != SingleUsePayloadKind::Public
                {
                    return Err(
                        DeliveryStageCompositionRefusal::SingleUseDescriptorMismatch {
                            slot,
                            expected_scope: SingleUseScope::Unscoped,
                            actual_scope: single_use_scope,
                            expected_payload_kind: SingleUsePayloadKind::Public,
                            actual_payload_kind: payload_kind,
                        },
                    );
                }
            }
            DeliveryStageInputSlotForm::DeploymentHashCard(_)
            | DeliveryStageInputSlotForm::ParameterSet(_)
            | DeliveryStageInputSlotForm::HolderCredential { .. }
            | DeliveryStageInputSlotForm::RecipientEnvelopeKey(_)
            | DeliveryStageInputSlotForm::AuthorEnvelopeKey(_)
            | DeliveryStageInputSlotForm::PreviousEnvelope(_)
            | DeliveryStageInputSlotForm::DeliveryStatement(_)
            | DeliveryStageInputSlotForm::PaymentAsset(_)
            | DeliveryStageInputSlotForm::TargetInterval(_)
            | DeliveryStageInputSlotForm::SidecarMerkleRoot(_) => {}
        }
    }

    for (&slot, &slot_form) in &input_forms.slots {
        match slot_form {
            DeliveryStageInputSlotForm::SignedIntent {
                replay_keying_mode, ..
            } => {
                if replay_keying_mode != ReplayKeyingModeIdentifier::IntentCounter {
                    return Err(DeliveryStageCompositionRefusal::ReplayKeyingModeMismatch {
                        slot,
                        expected_mode: ReplayKeyingModeIdentifier::IntentCounter,
                        actual_mode: replay_keying_mode,
                    });
                }
            }
            DeliveryStageInputSlotForm::ClaimVoucher {
                replay_keying_mode, ..
            } => {
                if replay_keying_mode != ReplayKeyingModeIdentifier::VoucherIdentifier {
                    return Err(DeliveryStageCompositionRefusal::ReplayKeyingModeMismatch {
                        slot,
                        expected_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
                        actual_mode: replay_keying_mode,
                    });
                }
            }
            DeliveryStageInputSlotForm::DeploymentHashCard(_)
            | DeliveryStageInputSlotForm::ParameterSet(_)
            | DeliveryStageInputSlotForm::IssuanceSecret { .. }
            | DeliveryStageInputSlotForm::HolderCredential { .. }
            | DeliveryStageInputSlotForm::ReissueWitness { .. }
            | DeliveryStageInputSlotForm::RecipientEnvelopeKey(_)
            | DeliveryStageInputSlotForm::AuthorEnvelopeKey(_)
            | DeliveryStageInputSlotForm::PreviousEnvelope(_)
            | DeliveryStageInputSlotForm::WrapCoins { .. }
            | DeliveryStageInputSlotForm::DeliveryStatement(_)
            | DeliveryStageInputSlotForm::PaymentAsset(_)
            | DeliveryStageInputSlotForm::TargetInterval(_)
            | DeliveryStageInputSlotForm::SidecarMerkleRoot(_) => {}
        }
    }
    Ok(())
}
