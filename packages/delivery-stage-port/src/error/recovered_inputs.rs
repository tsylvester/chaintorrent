//! Construction, slot/form inspection, consuming extraction, secret-free formatting, and `test-support` constant-time equality for [`DeliveryStageRecoveredInputs`] and [`DeliveryStageRecoveredInputsParams`].

use std::collections::BTreeSet;
use std::fmt::{self, Debug, Display, Formatter};

use protocol_products::credential_forms::{
    CredentialProductFormDescriptor, IssuanceSecretFormDescriptor, ReissueWitnessFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::WrapCoinsFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};
#[cfg(any(test, feature = "test-support"))]
use subtle::Choice;

use crate::declaration::DeliveryStageInputSlot;

use super::interface_error::{
    DeliveryStageRecoveredInputForms, DeliveryStageRecoveredInputs,
    DeliveryStageRecoveredInputsParams,
};

impl DeliveryStageRecoveredInputs {
    /// Infallibly constructs a [`DeliveryStageRecoveredInputs`] container retaining all supplied move-only single-use products privately.
    #[must_use]
    pub fn from_params(params: DeliveryStageRecoveredInputsParams) -> Self {
        Self {
            issuance_secret: params.issuance_secret,
            holder_credential: params.holder_credential,
            reissue_witness: params.reissue_witness,
            wrap_coins: params.wrap_coins,
            signed_intent: params.signed_intent,
            claim_voucher: params.claim_voucher,
        }
    }

    /// Returns `true` when all six single-use recovery slots are `None`.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.issuance_secret.is_none()
            && self.holder_credential.is_none()
            && self.reissue_witness.is_none()
            && self.wrap_coins.is_none()
            && self.signed_intent.is_none()
            && self.claim_voucher.is_none()
    }

    /// Returns the ordered set of populated [`DeliveryStageInputSlot`] identifiers.
    #[must_use]
    pub fn recovered_slots(&self) -> BTreeSet<DeliveryStageInputSlot> {
        let mut slots = BTreeSet::new();
        if self.issuance_secret.is_some() {
            slots.insert(DeliveryStageInputSlot::IssuanceSecret);
        }
        if self.holder_credential.is_some() {
            slots.insert(DeliveryStageInputSlot::HolderCredential);
        }
        if self.reissue_witness.is_some() {
            slots.insert(DeliveryStageInputSlot::ReissueWitness);
        }
        if self.wrap_coins.is_some() {
            slots.insert(DeliveryStageInputSlot::WrapCoins);
        }
        if self.signed_intent.is_some() {
            slots.insert(DeliveryStageInputSlot::SignedIntent);
        }
        if self.claim_voucher.is_some() {
            slots.insert(DeliveryStageInputSlot::ClaimVoucher);
        }
        slots
    }

    /// Projects secret-free closed form descriptors across all six single-use slots.
    #[must_use]
    pub const fn form_descriptors(&self) -> DeliveryStageRecoveredInputForms {
        DeliveryStageRecoveredInputForms {
            issuance_secret: self.issuance_secret_form(),
            holder_credential: self.holder_credential_form(),
            reissue_witness: self.reissue_witness_form(),
            wrap_coins: self.wrap_coins_form(),
            signed_intent: self.signed_intent_form(),
            claim_voucher: self.claim_voucher_form(),
        }
    }

    /// Returns the closed [`IssuanceSecretFormDescriptor`] if an issuance secret was recovered.
    #[must_use]
    pub const fn issuance_secret_form(&self) -> Option<IssuanceSecretFormDescriptor> {
        match &self.issuance_secret {
            Some(product) => Some(product.form_descriptor()),
            None => None,
        }
    }

    /// Returns the closed [`CredentialProductFormDescriptor`] if a holder credential was recovered.
    #[must_use]
    pub const fn holder_credential_form(&self) -> Option<CredentialProductFormDescriptor> {
        match &self.holder_credential {
            Some(product) => Some(product.form_descriptor()),
            None => None,
        }
    }

    /// Returns the closed [`ReissueWitnessFormDescriptor`] if a reissue witness was recovered.
    #[must_use]
    pub const fn reissue_witness_form(&self) -> Option<ReissueWitnessFormDescriptor> {
        match &self.reissue_witness {
            Some(product) => Some(product.form_descriptor()),
            None => None,
        }
    }

    /// Returns the closed [`WrapCoinsFormDescriptor`] if wrap coins were recovered.
    #[must_use]
    pub const fn wrap_coins_form(&self) -> Option<WrapCoinsFormDescriptor> {
        match &self.wrap_coins {
            Some(product) => Some(product.form_descriptor()),
            None => None,
        }
    }

    /// Returns the closed [`SignedIntentFormDescriptor`] if a signed intent was recovered.
    #[must_use]
    pub const fn signed_intent_form(&self) -> Option<SignedIntentFormDescriptor> {
        match &self.signed_intent {
            Some(product) => Some(product.form_descriptor()),
            None => None,
        }
    }

    /// Returns the closed [`ClaimVoucherFormDescriptor`] if a claim voucher was recovered.
    #[must_use]
    pub const fn claim_voucher_form(&self) -> Option<ClaimVoucherFormDescriptor> {
        match &self.claim_voucher {
            Some(product) => Some(product.form_descriptor()),
            None => None,
        }
    }

    /// Consumes `self` and moves every unconsumed single-use wrapper back to the caller unchanged.
    #[must_use]
    pub fn into_params(self) -> DeliveryStageRecoveredInputsParams {
        DeliveryStageRecoveredInputsParams {
            issuance_secret: self.issuance_secret,
            holder_credential: self.holder_credential,
            reissue_witness: self.reissue_witness,
            wrap_coins: self.wrap_coins,
            signed_intent: self.signed_intent,
            claim_voucher: self.claim_voucher,
        }
    }
}

fn fmt_recovered_forms_debug(
    type_name: &str,
    forms: &DeliveryStageRecoveredInputForms,
    f: &mut Formatter<'_>,
) -> fmt::Result {
    f.debug_struct(type_name)
        .field(
            DeliveryStageInputSlot::IssuanceSecret.name(),
            &forms.issuance_secret,
        )
        .field(
            DeliveryStageInputSlot::HolderCredential.name(),
            &forms.holder_credential,
        )
        .field(
            DeliveryStageInputSlot::ReissueWitness.name(),
            &forms.reissue_witness,
        )
        .field(DeliveryStageInputSlot::WrapCoins.name(), &forms.wrap_coins)
        .field(
            DeliveryStageInputSlot::SignedIntent.name(),
            &forms.signed_intent,
        )
        .field(
            DeliveryStageInputSlot::ClaimVoucher.name(),
            &forms.claim_voucher,
        )
        .finish()
}

impl Debug for DeliveryStageRecoveredInputsParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let forms = DeliveryStageRecoveredInputForms {
            issuance_secret: self.issuance_secret.as_ref().map(|p| p.form_descriptor()),
            holder_credential: self.holder_credential.as_ref().map(|p| p.form_descriptor()),
            reissue_witness: self.reissue_witness.as_ref().map(|p| p.form_descriptor()),
            wrap_coins: self.wrap_coins.as_ref().map(|p| p.form_descriptor()),
            signed_intent: self.signed_intent.as_ref().map(|p| p.form_descriptor()),
            claim_voucher: self.claim_voucher.as_ref().map(|p| p.form_descriptor()),
        };
        fmt_recovered_forms_debug("DeliveryStageRecoveredInputsParams", &forms, f)
    }
}

impl Debug for DeliveryStageRecoveredInputs {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let forms = self.form_descriptors();
        fmt_recovered_forms_debug("DeliveryStageRecoveredInputs", &forms, f)
    }
}

impl Display for DeliveryStageRecoveredInputs {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let forms = self.form_descriptors();
        let entries: [(DeliveryStageInputSlot, Option<&'static str>); 6] = [
            (
                DeliveryStageInputSlot::IssuanceSecret,
                forms
                    .issuance_secret
                    .map(IssuanceSecretFormDescriptor::name),
            ),
            (
                DeliveryStageInputSlot::HolderCredential,
                forms
                    .holder_credential
                    .map(CredentialProductFormDescriptor::name),
            ),
            (
                DeliveryStageInputSlot::ReissueWitness,
                forms
                    .reissue_witness
                    .map(ReissueWitnessFormDescriptor::name),
            ),
            (
                DeliveryStageInputSlot::WrapCoins,
                forms.wrap_coins.map(WrapCoinsFormDescriptor::name),
            ),
            (
                DeliveryStageInputSlot::SignedIntent,
                forms.signed_intent.map(SignedIntentFormDescriptor::name),
            ),
            (
                DeliveryStageInputSlot::ClaimVoucher,
                forms.claim_voucher.map(ClaimVoucherFormDescriptor::name),
            ),
        ];
        let mut wrote_any = false;
        for (slot, maybe_form_name) in entries {
            if let Some(form_name) = maybe_form_name {
                if wrote_any {
                    f.write_str(", ")?;
                }
                write!(f, "{}={form_name}", slot.name())?;
                wrote_any = true;
            }
        }
        if !wrote_any {
            f.write_str("none")?;
        }
        Ok(())
    }
}

#[cfg(any(test, feature = "test-support"))]
fn option_slot_ct_eq<T: PartialEq>(left: Option<&T>, right: Option<&T>) -> Choice {
    match (left, right) {
        (None, None) => Choice::from(1_u8),
        (Some(l), Some(r)) => Choice::from(u8::from(l == r)),
        (Some(_), None) | (None, Some(_)) => Choice::from(0_u8),
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for DeliveryStageRecoveredInputsParams {
    fn eq(&self, other: &Self) -> bool {
        let issuance = option_slot_ct_eq(
            self.issuance_secret.as_ref(),
            other.issuance_secret.as_ref(),
        );
        let credential = option_slot_ct_eq(
            self.holder_credential.as_ref(),
            other.holder_credential.as_ref(),
        );
        let witness = option_slot_ct_eq(
            self.reissue_witness.as_ref(),
            other.reissue_witness.as_ref(),
        );
        let coins = option_slot_ct_eq(self.wrap_coins.as_ref(), other.wrap_coins.as_ref());
        let intent = option_slot_ct_eq(self.signed_intent.as_ref(), other.signed_intent.as_ref());
        let voucher = option_slot_ct_eq(self.claim_voucher.as_ref(), other.claim_voucher.as_ref());
        bool::from(issuance & credential & witness & coins & intent & voucher)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for DeliveryStageRecoveredInputsParams {}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for DeliveryStageRecoveredInputs {
    fn eq(&self, other: &Self) -> bool {
        let issuance = option_slot_ct_eq(
            self.issuance_secret.as_ref(),
            other.issuance_secret.as_ref(),
        );
        let credential = option_slot_ct_eq(
            self.holder_credential.as_ref(),
            other.holder_credential.as_ref(),
        );
        let witness = option_slot_ct_eq(
            self.reissue_witness.as_ref(),
            other.reissue_witness.as_ref(),
        );
        let coins = option_slot_ct_eq(self.wrap_coins.as_ref(), other.wrap_coins.as_ref());
        let intent = option_slot_ct_eq(self.signed_intent.as_ref(), other.signed_intent.as_ref());
        let voucher = option_slot_ct_eq(self.claim_voucher.as_ref(), other.claim_voucher.as_ref());
        bool::from(issuance & credential & witness & coins & intent & voucher)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for DeliveryStageRecoveredInputs {}
