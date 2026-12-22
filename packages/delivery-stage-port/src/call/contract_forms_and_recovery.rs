//! `#[cfg(any(test, feature = "test-support"))]` borrow-only input-form extraction for [`super`].

use std::collections::BTreeMap;

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{SingleUsePayloadKind, SingleUseScope};
use protocol_products::credential_forms::{
    IssuanceSecretProduct, ReissueWitnessProduct, SingleUseCredentialProduct,
};
use protocol_products::envelope_and_pop_forms::WrapCoinsProduct;
use protocol_products::intent_and_voucher_forms::{ClaimVoucherProduct, SignedIntentProduct};
use protocol_products::key_commitment::ReplayKeyingModeIdentifier;

use crate::acceptance::{DeliveryStageInputForms, DeliveryStageInputSlotForm};
use crate::declaration::DeliveryStageInputSlot;
use crate::port::{ClaimLineageInput, DeliveryStageFreshInput};

fn issuance_secret_slot_form(product: &IssuanceSecretProduct) -> DeliveryStageInputSlotForm {
    let form = product.form_descriptor();
    DeliveryStageInputSlotForm::IssuanceSecret {
        form,
        single_use_scope: form.identity_scope().to_single_use_scope(),
        custody_class: SecretCustodyClass::CustodyProtected,
        material_kind: SecretMaterialKind::IssuanceSecret,
    }
}

fn holder_credential_slot_form(product: &SingleUseCredentialProduct) -> DeliveryStageInputSlotForm {
    DeliveryStageInputSlotForm::HolderCredential {
        form: product.form_descriptor(),
        custody_class: SecretCustodyClass::MemoryOnly,
        material_kind: SecretMaterialKind::DecryptedCredential,
    }
}

fn reissue_witness_slot_form(product: &ReissueWitnessProduct) -> DeliveryStageInputSlotForm {
    let form = product.form_descriptor();
    DeliveryStageInputSlotForm::ReissueWitness {
        form,
        single_use_scope: form.identity_scope().to_single_use_scope(),
        custody_class: SecretCustodyClass::MemoryOnly,
        material_kind: SecretMaterialKind::ProtocolWitness,
    }
}

fn wrap_coins_slot_form(product: &WrapCoinsProduct) -> DeliveryStageInputSlotForm {
    let form = product.form_descriptor();
    let single_use_scope = match form.envelope_form().identity_scope() {
        Some(identity_scope) => identity_scope.to_single_use_scope(),
        None => SingleUseScope::Unscoped,
    };
    DeliveryStageInputSlotForm::WrapCoins {
        form,
        single_use_scope,
        custody_class: SecretCustodyClass::MemoryOnly,
        material_kind: form.secret_material_kind(),
    }
}

fn signed_intent_slot_form(product: &SignedIntentProduct) -> DeliveryStageInputSlotForm {
    DeliveryStageInputSlotForm::SignedIntent {
        form: product.form_descriptor(),
        single_use_scope: SingleUseScope::Unscoped,
        payload_kind: SingleUsePayloadKind::Public,
        replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
    }
}

fn claim_voucher_slot_form(product: &ClaimVoucherProduct) -> DeliveryStageInputSlotForm {
    DeliveryStageInputSlotForm::ClaimVoucher {
        form: product.form_descriptor(),
        single_use_scope: SingleUseScope::Unscoped,
        payload_kind: SingleUsePayloadKind::Public,
        replay_keying_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
    }
}

/// Borrows every wrapped product inside `fresh_input` without consuming move-only single-use wrappers or reading raw secret bytes, projecting exact canonical [`DeliveryStageInputForms`].
pub(super) fn extract_delivery_stage_input_forms(
    fresh_input: &DeliveryStageFreshInput,
) -> DeliveryStageInputForms {
    let mut slots = BTreeMap::new();
    match fresh_input {
        DeliveryStageFreshInput::Mint(input) => {
            slots.insert(
                DeliveryStageInputSlot::DeploymentHashCard,
                DeliveryStageInputSlotForm::DeploymentHashCard(
                    input.deployment_hash_card.form_descriptor(),
                ),
            );
            slots.insert(
                DeliveryStageInputSlot::ParameterSet,
                DeliveryStageInputSlotForm::ParameterSet(input.parameter_set.form_descriptor()),
            );
            slots.insert(
                DeliveryStageInputSlot::IssuanceSecret,
                issuance_secret_slot_form(&input.issuance_secret),
            );
            slots.insert(
                DeliveryStageInputSlot::ReissueWitness,
                reissue_witness_slot_form(&input.reissue_witness),
            );
            slots.insert(
                DeliveryStageInputSlot::RecipientEnvelopeKey,
                DeliveryStageInputSlotForm::RecipientEnvelopeKey(
                    input.recipient_envelope_key.form_descriptor(),
                ),
            );
            slots.insert(
                DeliveryStageInputSlot::WrapCoins,
                wrap_coins_slot_form(&input.wrap_coins),
            );
            slots.insert(
                DeliveryStageInputSlot::DeliveryStatement,
                DeliveryStageInputSlotForm::DeliveryStatement(
                    input.delivery_statement.form_descriptor(),
                ),
            );
            slots.insert(
                DeliveryStageInputSlot::SignedIntent,
                signed_intent_slot_form(&input.signed_intent),
            );
            if let Some(ref payment_asset) = input.payment_asset {
                slots.insert(
                    DeliveryStageInputSlot::PaymentAsset,
                    DeliveryStageInputSlotForm::PaymentAsset(payment_asset.form_descriptor()),
                );
            }
        }
        DeliveryStageFreshInput::ResaleTransfer(input) => {
            slots.insert(
                DeliveryStageInputSlot::ParameterSet,
                DeliveryStageInputSlotForm::ParameterSet(input.parameter_set.form_descriptor()),
            );
            slots.insert(
                DeliveryStageInputSlot::HolderCredential,
                holder_credential_slot_form(&input.holder_credential),
            );
            slots.insert(
                DeliveryStageInputSlot::ReissueWitness,
                reissue_witness_slot_form(&input.reissue_witness),
            );
            slots.insert(
                DeliveryStageInputSlot::RecipientEnvelopeKey,
                DeliveryStageInputSlotForm::RecipientEnvelopeKey(
                    input.recipient_envelope_key.form_descriptor(),
                ),
            );
            if let Some(ref chained) = input.chained_envelope {
                slots.insert(
                    DeliveryStageInputSlot::AuthorEnvelopeKey,
                    DeliveryStageInputSlotForm::AuthorEnvelopeKey(
                        chained.author_envelope_key.form_descriptor(),
                    ),
                );
                slots.insert(
                    DeliveryStageInputSlot::PreviousEnvelope,
                    DeliveryStageInputSlotForm::PreviousEnvelope(
                        chained.previous_envelope.form_descriptor(),
                    ),
                );
            }
            slots.insert(
                DeliveryStageInputSlot::WrapCoins,
                wrap_coins_slot_form(&input.wrap_coins),
            );
            slots.insert(
                DeliveryStageInputSlot::DeliveryStatement,
                DeliveryStageInputSlotForm::DeliveryStatement(
                    input.delivery_statement.form_descriptor(),
                ),
            );
            slots.insert(
                DeliveryStageInputSlot::SignedIntent,
                signed_intent_slot_form(&input.signed_intent),
            );
            if let Some(ref payment_asset) = input.payment_asset {
                slots.insert(
                    DeliveryStageInputSlot::PaymentAsset,
                    DeliveryStageInputSlotForm::PaymentAsset(payment_asset.form_descriptor()),
                );
            }
            slots.insert(
                DeliveryStageInputSlot::TargetInterval,
                DeliveryStageInputSlotForm::TargetInterval(input.target_interval.form_descriptor()),
            );
        }
        DeliveryStageFreshInput::AssetScopeGrant(input) => {
            slots.insert(
                DeliveryStageInputSlot::DeploymentHashCard,
                DeliveryStageInputSlotForm::DeploymentHashCard(
                    input.deployment_hash_card.form_descriptor(),
                ),
            );
            slots.insert(
                DeliveryStageInputSlot::ParameterSet,
                DeliveryStageInputSlotForm::ParameterSet(input.parameter_set.form_descriptor()),
            );
            slots.insert(
                DeliveryStageInputSlot::HolderCredential,
                holder_credential_slot_form(&input.holder_credential),
            );
            slots.insert(
                DeliveryStageInputSlot::ReissueWitness,
                reissue_witness_slot_form(&input.reissue_witness),
            );
            slots.insert(
                DeliveryStageInputSlot::RecipientEnvelopeKey,
                DeliveryStageInputSlotForm::RecipientEnvelopeKey(
                    input.recipient_envelope_key.form_descriptor(),
                ),
            );
            if let Some(ref chained) = input.chained_envelope {
                slots.insert(
                    DeliveryStageInputSlot::AuthorEnvelopeKey,
                    DeliveryStageInputSlotForm::AuthorEnvelopeKey(
                        chained.author_envelope_key.form_descriptor(),
                    ),
                );
                slots.insert(
                    DeliveryStageInputSlot::PreviousEnvelope,
                    DeliveryStageInputSlotForm::PreviousEnvelope(
                        chained.previous_envelope.form_descriptor(),
                    ),
                );
            }
            slots.insert(
                DeliveryStageInputSlot::WrapCoins,
                wrap_coins_slot_form(&input.wrap_coins),
            );
            slots.insert(
                DeliveryStageInputSlot::DeliveryStatement,
                DeliveryStageInputSlotForm::DeliveryStatement(
                    input.delivery_statement.form_descriptor(),
                ),
            );
            slots.insert(
                DeliveryStageInputSlot::SignedIntent,
                signed_intent_slot_form(&input.signed_intent),
            );
        }
        DeliveryStageFreshInput::ArchiveEnvelopePickup(input) => {
            slots.insert(
                DeliveryStageInputSlot::ParameterSet,
                DeliveryStageInputSlotForm::ParameterSet(input.parameter_set.form_descriptor()),
            );
            slots.insert(
                DeliveryStageInputSlot::TargetInterval,
                DeliveryStageInputSlotForm::TargetInterval(input.target_interval.form_descriptor()),
            );
        }
        DeliveryStageFreshInput::ClaimLineage(claim) => match claim.as_ref() {
            ClaimLineageInput::SidecarAddition(input) => {
                slots.insert(
                    DeliveryStageInputSlot::DeploymentHashCard,
                    DeliveryStageInputSlotForm::DeploymentHashCard(
                        input.deployment_hash_card.form_descriptor(),
                    ),
                );
                slots.insert(
                    DeliveryStageInputSlot::ParameterSet,
                    DeliveryStageInputSlotForm::ParameterSet(
                        input.claimant_parameter_set.form_descriptor(),
                    ),
                );
                slots.insert(
                    DeliveryStageInputSlot::SignedIntent,
                    signed_intent_slot_form(&input.signed_intent),
                );
                slots.insert(
                    DeliveryStageInputSlot::ClaimVoucher,
                    claim_voucher_slot_form(&input.claim_voucher),
                );
                slots.insert(
                    DeliveryStageInputSlot::SidecarMerkleRoot,
                    DeliveryStageInputSlotForm::SidecarMerkleRoot(input.sidecar_merkle_root.form()),
                );
            }
            ClaimLineageInput::IssuanceSecretHandover(input) => {
                slots.insert(
                    DeliveryStageInputSlot::ParameterSet,
                    DeliveryStageInputSlotForm::ParameterSet(
                        input.source_parameter_set.form_descriptor(),
                    ),
                );
                slots.insert(
                    DeliveryStageInputSlot::IssuanceSecret,
                    issuance_secret_slot_form(&input.issuance_secret),
                );
                slots.insert(
                    DeliveryStageInputSlot::RecipientEnvelopeKey,
                    DeliveryStageInputSlotForm::RecipientEnvelopeKey(
                        input.recipient_envelope_key.form_descriptor(),
                    ),
                );
                slots.insert(
                    DeliveryStageInputSlot::WrapCoins,
                    wrap_coins_slot_form(&input.wrap_coins),
                );
                slots.insert(
                    DeliveryStageInputSlot::SignedIntent,
                    signed_intent_slot_form(&input.signed_intent),
                );
                slots.insert(
                    DeliveryStageInputSlot::ClaimVoucher,
                    claim_voucher_slot_form(&input.claim_voucher),
                );
            }
            ClaimLineageInput::VoluntaryReplacement(input) => {
                slots.insert(
                    DeliveryStageInputSlot::ParameterSet,
                    DeliveryStageInputSlotForm::ParameterSet(
                        input.claimant_parameter_set.form_descriptor(),
                    ),
                );
                slots.insert(
                    DeliveryStageInputSlot::IssuanceSecret,
                    issuance_secret_slot_form(&input.issuance_secret),
                );
                slots.insert(
                    DeliveryStageInputSlot::ReissueWitness,
                    reissue_witness_slot_form(&input.reissue_witness),
                );
                slots.insert(
                    DeliveryStageInputSlot::RecipientEnvelopeKey,
                    DeliveryStageInputSlotForm::RecipientEnvelopeKey(
                        input.recipient_envelope_key.form_descriptor(),
                    ),
                );
                slots.insert(
                    DeliveryStageInputSlot::WrapCoins,
                    wrap_coins_slot_form(&input.wrap_coins),
                );
                slots.insert(
                    DeliveryStageInputSlot::DeliveryStatement,
                    DeliveryStageInputSlotForm::DeliveryStatement(
                        input.delivery_statement.form_descriptor(),
                    ),
                );
                slots.insert(
                    DeliveryStageInputSlot::SignedIntent,
                    signed_intent_slot_form(&input.signed_intent),
                );
                slots.insert(
                    DeliveryStageInputSlot::ClaimVoucher,
                    claim_voucher_slot_form(&input.claim_voucher),
                );
                slots.insert(
                    DeliveryStageInputSlot::TargetInterval,
                    DeliveryStageInputSlotForm::TargetInterval(
                        input.target_interval.form_descriptor(),
                    ),
                );
            }
            ClaimLineageInput::ParameterSetRetirement(input) => {
                slots.insert(
                    DeliveryStageInputSlot::ParameterSet,
                    DeliveryStageInputSlotForm::ParameterSet(
                        input.source_parameter_set.form_descriptor(),
                    ),
                );
                slots.insert(
                    DeliveryStageInputSlot::SignedIntent,
                    signed_intent_slot_form(&input.signed_intent),
                );
                slots.insert(
                    DeliveryStageInputSlot::ClaimVoucher,
                    claim_voucher_slot_form(&input.claim_voucher),
                );
            }
        },
    }
    DeliveryStageInputForms { slots }
}
