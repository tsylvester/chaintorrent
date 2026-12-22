//! `#[cfg(any(test, feature = "test-support"))]` `KMAC256` single-use recovery snapshotting and diagnostic secret-leak detection for [`super`].

use std::collections::BTreeMap;

use boundary_wrappers::secret_wrapper::KeyedDigest;
use protocol_products::credential_forms::{
    CredentialSecretKeyedDigestParams, IssuanceSecretProduct, ReissueWitnessProduct,
    SingleUseCredentialProduct,
};
use protocol_products::envelope_and_pop_forms::WrapCoinsProduct;
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherProduct, IntentVoucherKeyedDigestParams, SignedIntentProduct,
};

use crate::declaration::DeliveryStageInputSlot;
use crate::error::{DeliveryStageRecoveredInputForms, DeliveryStageRecoveredInputs};
use crate::port::{ClaimLineageInput, DeliveryStageFreshInput};

const CONTRACT_RECOVERY_DIGEST_KEY: &[u8] = b"delivery-stage-call-recovery-key";
const CONTRACT_RECOVERY_DIGEST_CONTEXT: &[u8] = b"delivery-stage-call-recovery-v1";
const HEX_LOWER: [u8; 16] = *b"0123456789abcdef";
const HEX_UPPER: [u8; 16] = *b"0123456789ABCDEF";
const LEAK_NEEDLE_PREFIX_BYTES: usize = 8;

pub(super) struct SingleUseRecoverySnapshot {
    pub(super) forms: DeliveryStageRecoveredInputForms,
    pub(super) digests: BTreeMap<DeliveryStageInputSlot, KeyedDigest>,
    pub(super) secret_leak_needles: Vec<String>,
}

fn cred_digest_params() -> CredentialSecretKeyedDigestParams<'static> {
    CredentialSecretKeyedDigestParams {
        digest_key: CONTRACT_RECOVERY_DIGEST_KEY,
        context: CONTRACT_RECOVERY_DIGEST_CONTEXT,
    }
}

fn intent_digest_params() -> IntentVoucherKeyedDigestParams<'static> {
    IntentVoucherKeyedDigestParams {
        digest_key: CONTRACT_RECOVERY_DIGEST_KEY,
        context: CONTRACT_RECOVERY_DIGEST_CONTEXT,
    }
}

pub(super) fn build_secret_leak_needles(raw_bytes: &[u8]) -> Vec<String> {
    if raw_bytes.is_empty() {
        return Vec::new();
    }
    let prefix_len = raw_bytes.len().min(LEAK_NEEDLE_PREFIX_BYTES);
    let prefix = &raw_bytes[..prefix_len];
    let mut lower = String::with_capacity(prefix_len.saturating_mul(2));
    let mut upper = String::with_capacity(prefix_len.saturating_mul(2));
    for &byte in prefix {
        let hi = usize::from(byte >> 4);
        let lo = usize::from(byte & 0x0f);
        lower.push(char::from(HEX_LOWER[hi]));
        lower.push(char::from(HEX_LOWER[lo]));
        upper.push(char::from(HEX_UPPER[hi]));
        upper.push(char::from(HEX_UPPER[lo]));
    }
    let debug_slice = format!("{prefix:?}");
    let trimmed_debug = debug_slice
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(&debug_slice)
        .to_owned();
    vec![lower, upper, trimmed_debug]
}

pub(super) fn text_contains_secret_leak(rendered: &str, needles: &[String]) -> bool {
    needles
        .iter()
        .any(|needle| !needle.is_empty() && rendered.contains(needle.as_str()))
}

fn record_issuance_secret(
    product: &IssuanceSecretProduct,
    forms: &mut DeliveryStageRecoveredInputForms,
    digests: &mut BTreeMap<DeliveryStageInputSlot, KeyedDigest>,
    needles: &mut Vec<String>,
) -> bool {
    forms.issuance_secret = Some(product.form_descriptor());
    if let Ok(raw) = product.expose_for_custody() {
        needles.extend(build_secret_leak_needles(raw));
    }
    match product.keyed_digest(cred_digest_params()) {
        Ok(digest) => {
            digests.insert(DeliveryStageInputSlot::IssuanceSecret, digest);
            true
        }
        Err(_) => false,
    }
}

fn record_holder_credential(
    product: &SingleUseCredentialProduct,
    forms: &mut DeliveryStageRecoveredInputForms,
    digests: &mut BTreeMap<DeliveryStageInputSlot, KeyedDigest>,
) -> bool {
    forms.holder_credential = Some(product.form_descriptor());
    match product.keyed_digest(cred_digest_params()) {
        Ok(digest) => {
            digests.insert(DeliveryStageInputSlot::HolderCredential, digest);
            true
        }
        Err(_) => false,
    }
}

fn record_reissue_witness(
    product: &ReissueWitnessProduct,
    forms: &mut DeliveryStageRecoveredInputForms,
    digests: &mut BTreeMap<DeliveryStageInputSlot, KeyedDigest>,
) -> bool {
    forms.reissue_witness = Some(product.form_descriptor());
    match product.keyed_digest(cred_digest_params()) {
        Ok(digest) => {
            digests.insert(DeliveryStageInputSlot::ReissueWitness, digest);
            true
        }
        Err(_) => false,
    }
}

fn record_wrap_coins(
    product: &WrapCoinsProduct,
    forms: &mut DeliveryStageRecoveredInputForms,
    digests: &mut BTreeMap<DeliveryStageInputSlot, KeyedDigest>,
) -> bool {
    forms.wrap_coins = Some(product.form_descriptor());
    match product.keyed_digest(cred_digest_params()) {
        Ok(digest) => {
            digests.insert(DeliveryStageInputSlot::WrapCoins, digest);
            true
        }
        Err(_) => false,
    }
}

fn record_signed_intent(
    product: &SignedIntentProduct,
    forms: &mut DeliveryStageRecoveredInputForms,
    digests: &mut BTreeMap<DeliveryStageInputSlot, KeyedDigest>,
) -> bool {
    forms.signed_intent = Some(product.form_descriptor());
    match product.keyed_digest(intent_digest_params()) {
        Ok(digest) => {
            digests.insert(DeliveryStageInputSlot::SignedIntent, digest);
            true
        }
        Err(_) => false,
    }
}

fn record_claim_voucher(
    product: &ClaimVoucherProduct,
    forms: &mut DeliveryStageRecoveredInputForms,
    digests: &mut BTreeMap<DeliveryStageInputSlot, KeyedDigest>,
) -> bool {
    forms.claim_voucher = Some(product.form_descriptor());
    match product.keyed_digest(intent_digest_params()) {
        Ok(digest) => {
            digests.insert(DeliveryStageInputSlot::ClaimVoucher, digest);
            true
        }
        Err(_) => false,
    }
}

pub(super) fn snapshot_fresh_single_use_inputs(
    fresh_input: &DeliveryStageFreshInput,
) -> Option<SingleUseRecoverySnapshot> {
    let mut forms = DeliveryStageRecoveredInputForms {
        issuance_secret: None,
        holder_credential: None,
        reissue_witness: None,
        wrap_coins: None,
        signed_intent: None,
        claim_voucher: None,
    };
    let mut digests = BTreeMap::new();
    let mut secret_leak_needles = Vec::new();
    let ok = match fresh_input {
        DeliveryStageFreshInput::Mint(input) => {
            record_issuance_secret(
                &input.issuance_secret,
                &mut forms,
                &mut digests,
                &mut secret_leak_needles,
            ) && record_reissue_witness(&input.reissue_witness, &mut forms, &mut digests)
                && record_wrap_coins(&input.wrap_coins, &mut forms, &mut digests)
                && record_signed_intent(&input.signed_intent, &mut forms, &mut digests)
        }
        DeliveryStageFreshInput::ResaleTransfer(input) => {
            record_holder_credential(&input.holder_credential, &mut forms, &mut digests)
                && record_reissue_witness(&input.reissue_witness, &mut forms, &mut digests)
                && record_wrap_coins(&input.wrap_coins, &mut forms, &mut digests)
                && record_signed_intent(&input.signed_intent, &mut forms, &mut digests)
        }
        DeliveryStageFreshInput::AssetScopeGrant(input) => {
            record_holder_credential(&input.holder_credential, &mut forms, &mut digests)
                && record_reissue_witness(&input.reissue_witness, &mut forms, &mut digests)
                && record_wrap_coins(&input.wrap_coins, &mut forms, &mut digests)
                && record_signed_intent(&input.signed_intent, &mut forms, &mut digests)
        }
        DeliveryStageFreshInput::ArchiveEnvelopePickup(_) => true,
        DeliveryStageFreshInput::ClaimLineage(claim) => match claim.as_ref() {
            ClaimLineageInput::SidecarAddition(input) => {
                record_signed_intent(&input.signed_intent, &mut forms, &mut digests)
                    && record_claim_voucher(&input.claim_voucher, &mut forms, &mut digests)
            }
            ClaimLineageInput::IssuanceSecretHandover(input) => {
                record_issuance_secret(
                    &input.issuance_secret,
                    &mut forms,
                    &mut digests,
                    &mut secret_leak_needles,
                ) && record_wrap_coins(&input.wrap_coins, &mut forms, &mut digests)
                    && record_signed_intent(&input.signed_intent, &mut forms, &mut digests)
                    && record_claim_voucher(&input.claim_voucher, &mut forms, &mut digests)
            }
            ClaimLineageInput::VoluntaryReplacement(input) => {
                record_issuance_secret(
                    &input.issuance_secret,
                    &mut forms,
                    &mut digests,
                    &mut secret_leak_needles,
                ) && record_reissue_witness(&input.reissue_witness, &mut forms, &mut digests)
                    && record_wrap_coins(&input.wrap_coins, &mut forms, &mut digests)
                    && record_signed_intent(&input.signed_intent, &mut forms, &mut digests)
                    && record_claim_voucher(&input.claim_voucher, &mut forms, &mut digests)
            }
            ClaimLineageInput::ParameterSetRetirement(input) => {
                record_signed_intent(&input.signed_intent, &mut forms, &mut digests)
                    && record_claim_voucher(&input.claim_voucher, &mut forms, &mut digests)
            }
        },
    };
    if ok {
        Some(SingleUseRecoverySnapshot {
            forms,
            digests,
            secret_leak_needles,
        })
    } else {
        None
    }
}

pub(super) fn verify_recovered_inputs(
    expected: &SingleUseRecoverySnapshot,
    recovered: Option<DeliveryStageRecoveredInputs>,
) -> bool {
    let Some(recovered_inputs) = recovered else {
        return expected.digests.is_empty();
    };
    if recovered_inputs.form_descriptors() != expected.forms {
        return false;
    }
    let params = recovered_inputs.into_params();
    let mut actual_forms = DeliveryStageRecoveredInputForms {
        issuance_secret: None,
        holder_credential: None,
        reissue_witness: None,
        wrap_coins: None,
        signed_intent: None,
        claim_voucher: None,
    };
    let mut actual_digests = BTreeMap::new();
    let mut unused_needles = Vec::new();
    if let Some(ref p) = params.issuance_secret
        && !record_issuance_secret(
            p,
            &mut actual_forms,
            &mut actual_digests,
            &mut unused_needles,
        )
    {
        return false;
    }
    if let Some(ref p) = params.holder_credential
        && !record_holder_credential(p, &mut actual_forms, &mut actual_digests)
    {
        return false;
    }
    if let Some(ref p) = params.reissue_witness
        && !record_reissue_witness(p, &mut actual_forms, &mut actual_digests)
    {
        return false;
    }
    if let Some(ref p) = params.wrap_coins
        && !record_wrap_coins(p, &mut actual_forms, &mut actual_digests)
    {
        return false;
    }
    if let Some(ref p) = params.signed_intent
        && !record_signed_intent(p, &mut actual_forms, &mut actual_digests)
    {
        return false;
    }
    if let Some(ref p) = params.claim_voucher
        && !record_claim_voucher(p, &mut actual_forms, &mut actual_digests)
    {
        return false;
    }
    actual_forms == expected.forms && actual_digests == expected.digests
}
