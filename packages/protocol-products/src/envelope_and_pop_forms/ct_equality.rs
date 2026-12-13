//! `#[cfg(any(test, feature = "test-support"))]` `subtle::ConstantTimeEq`, `PartialEq`, and `Eq` implementations across `EnvelopeSecretKeyProduct`, `WrapCoinsProduct`, `EnvelopeSecretKeyView`, `WrapCoinsView`, and `WrapCoinsCommitError`.

use subtle::{Choice, ConstantTimeEq};

use super::interface_envelope_and_error::{
    AlternativeDWrapCoinsView, ElGamalWrapCoinsView, MlKem1024P384PairwiseWrapCoinsView,
    MlKem1024PairwiseWrapCoinsView, MlweWrapCoinsView, WrapCoinsCommitError, WrapCoinsProduct,
    WrapCoinsView,
};
use super::interface_keys_and_pop::{
    AlternativeDSecretKeyView, ElGamalRecipientSecretKeyView, EnvelopeSecretKeyProduct,
    EnvelopeSecretKeyView, MlKem1024P384PairwiseSecretKeyView, MlKem1024PairwiseSecretKeyView,
    MlweEnvelopeSecretKeyView,
};

fn eq_choice<T: Eq>(left: &T, right: &T) -> Choice {
    Choice::from(u8::from(left == right))
}

impl ConstantTimeEq for EnvelopeSecretKeyProduct {
    fn ct_eq(&self, other: &Self) -> Choice {
        let form_choice = self
            .form_descriptor
            .wire_code()
            .ct_eq(&other.form_descriptor.wire_code());
        let encoding_choice = self.encoding.ct_eq(&other.encoding);
        form_choice & encoding_choice
    }
}

impl PartialEq for EnvelopeSecretKeyProduct {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for EnvelopeSecretKeyProduct {}

impl ConstantTimeEq for WrapCoinsProduct {
    fn ct_eq(&self, other: &Self) -> Choice {
        let form_choice = self
            .form_descriptor
            .wire_code()
            .ct_eq(&other.form_descriptor.wire_code());
        let encoding_choice = self.encoding.ct_eq(&other.encoding);
        form_choice & encoding_choice
    }
}

impl PartialEq for WrapCoinsProduct {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for WrapCoinsProduct {}

impl ConstantTimeEq for WrapCoinsCommitError {
    fn ct_eq(&self, other: &Self) -> Choice {
        eq_choice(&self.reason, &other.reason) & self.unconsumed.ct_eq(&other.unconsumed)
    }
}

impl PartialEq for WrapCoinsCommitError {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for WrapCoinsCommitError {}

impl ConstantTimeEq for MlweEnvelopeSecretKeyView {
    fn ct_eq(&self, other: &Self) -> Choice {
        eq_choice(&self.suite_id, &other.suite_id)
            & self.short_secret_s_b.ct_eq(&other.short_secret_s_b)
    }
}

impl PartialEq for MlweEnvelopeSecretKeyView {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for MlweEnvelopeSecretKeyView {}

impl ConstantTimeEq for ElGamalRecipientSecretKeyView {
    fn ct_eq(&self, other: &Self) -> Choice {
        eq_choice(&self.suite_id, &other.suite_id)
            & self.scalar_x.ct_eq(&other.scalar_x)
            & self.scalar_y.ct_eq(&other.scalar_y)
    }
}

impl PartialEq for ElGamalRecipientSecretKeyView {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for ElGamalRecipientSecretKeyView {}

impl ConstantTimeEq for AlternativeDSecretKeyView {
    fn ct_eq(&self, other: &Self) -> Choice {
        eq_choice(&self.suite_id, &other.suite_id)
            & self.short_secret_s_b.ct_eq(&other.short_secret_s_b)
            & self.scalar_x.ct_eq(&other.scalar_x)
            & self.scalar_y.ct_eq(&other.scalar_y)
    }
}

impl PartialEq for AlternativeDSecretKeyView {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for AlternativeDSecretKeyView {}

impl ConstantTimeEq for MlKem1024PairwiseSecretKeyView {
    fn ct_eq(&self, other: &Self) -> Choice {
        eq_choice(
            &self.reader_pq_key_commitment,
            &other.reader_pq_key_commitment,
        ) & self.decapsulation_key_dk.ct_eq(&other.decapsulation_key_dk)
    }
}

impl PartialEq for MlKem1024PairwiseSecretKeyView {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for MlKem1024PairwiseSecretKeyView {}

impl ConstantTimeEq for MlKem1024P384PairwiseSecretKeyView {
    fn ct_eq(&self, other: &Self) -> Choice {
        eq_choice(
            &self.reader_pq_key_commitment,
            &other.reader_pq_key_commitment,
        ) & self.decapsulation_key_dk.ct_eq(&other.decapsulation_key_dk)
            & self.p384_secret_scalar.ct_eq(&other.p384_secret_scalar)
    }
}

impl PartialEq for MlKem1024P384PairwiseSecretKeyView {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for MlKem1024P384PairwiseSecretKeyView {}

impl ConstantTimeEq for EnvelopeSecretKeyView {
    fn ct_eq(&self, other: &Self) -> Choice {
        let form_choice = self
            .form_descriptor()
            .wire_code()
            .ct_eq(&other.form_descriptor().wire_code());
        match (self, other) {
            (Self::ModuleLweRecipient(a), Self::ModuleLweRecipient(b)) => form_choice & a.ct_eq(b),
            (
                Self::ElGamalBls12_381Recipient(a) | Self::ElGamalBn254Recipient(a),
                Self::ElGamalBls12_381Recipient(b) | Self::ElGamalBn254Recipient(b),
            ) => form_choice & a.ct_eq(b),
            (Self::AlternativeDDualRecipient(a), Self::AlternativeDDualRecipient(b)) => {
                form_choice & a.ct_eq(b)
            }
            (Self::MlKem1024PairwiseEphemeral(a), Self::MlKem1024PairwiseEphemeral(b)) => {
                form_choice & a.ct_eq(b)
            }
            (Self::MlKem1024P384PairwiseEphemeral(a), Self::MlKem1024P384PairwiseEphemeral(b)) => {
                form_choice & a.ct_eq(b)
            }
            _ => Choice::from(0_u8),
        }
    }
}

impl PartialEq for EnvelopeSecretKeyView {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for EnvelopeSecretKeyView {}

impl ConstantTimeEq for MlweWrapCoinsView {
    fn ct_eq(&self, other: &Self) -> Choice {
        eq_choice(&self.parameter_set_digest, &other.parameter_set_digest)
            & self.lattice_wrap_coins.ct_eq(&other.lattice_wrap_coins)
    }
}

impl PartialEq for MlweWrapCoinsView {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for MlweWrapCoinsView {}

impl ConstantTimeEq for ElGamalWrapCoinsView {
    fn ct_eq(&self, other: &Self) -> Choice {
        eq_choice(&self.credential_form, &other.credential_form)
            & eq_choice(&self.parameter_set_digest, &other.parameter_set_digest)
            & self.coin_rho.ct_eq(&other.coin_rho)
            & self.coin_sigma.ct_eq(&other.coin_sigma)
    }
}

impl PartialEq for ElGamalWrapCoinsView {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for ElGamalWrapCoinsView {}

impl ConstantTimeEq for AlternativeDWrapCoinsView {
    fn ct_eq(&self, other: &Self) -> Choice {
        eq_choice(&self.parameter_set_digest, &other.parameter_set_digest)
            & self.lattice_wrap_coins.ct_eq(&other.lattice_wrap_coins)
            & self.coin_rho.ct_eq(&other.coin_rho)
            & self.coin_sigma.ct_eq(&other.coin_sigma)
    }
}

impl PartialEq for AlternativeDWrapCoinsView {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for AlternativeDWrapCoinsView {}

impl ConstantTimeEq for MlKem1024PairwiseWrapCoinsView {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.transcript_digest[..].ct_eq(&other.transcript_digest[..])
            & self.hedged_mlkem_coin_m.ct_eq(&other.hedged_mlkem_coin_m)
    }
}

impl PartialEq for MlKem1024PairwiseWrapCoinsView {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for MlKem1024PairwiseWrapCoinsView {}

impl ConstantTimeEq for MlKem1024P384PairwiseWrapCoinsView {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.transcript_digest[..].ct_eq(&other.transcript_digest[..])
            & self.hedged_mlkem_coin_m.ct_eq(&other.hedged_mlkem_coin_m)
            & self
                .p384_ephemeral_scalar
                .ct_eq(&other.p384_ephemeral_scalar)
    }
}

impl PartialEq for MlKem1024P384PairwiseWrapCoinsView {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for MlKem1024P384PairwiseWrapCoinsView {}

impl ConstantTimeEq for WrapCoinsView {
    fn ct_eq(&self, other: &Self) -> Choice {
        let form_choice = self
            .form_descriptor()
            .wire_code()
            .ct_eq(&other.form_descriptor().wire_code());
        match (self, other) {
            (Self::C12MpAssetMlwe(a), Self::C12MpAssetMlwe(b)) => form_choice & a.ct_eq(b),
            (
                Self::BonehBoyenBls12_381AssetElGamal(a)
                | Self::BonehBoyenBls12_381EntitlementElGamal(a)
                | Self::BonehBoyenBn254AssetElGamal(a)
                | Self::BonehBoyenBn254EntitlementElGamal(a),
                Self::BonehBoyenBls12_381AssetElGamal(b)
                | Self::BonehBoyenBls12_381EntitlementElGamal(b)
                | Self::BonehBoyenBn254AssetElGamal(b)
                | Self::BonehBoyenBn254EntitlementElGamal(b),
            ) => form_choice & a.ct_eq(b),
            (Self::AlternativeDDualEntitlement(a), Self::AlternativeDDualEntitlement(b)) => {
                form_choice & a.ct_eq(b)
            }
            (Self::MlKem1024PairwiseSecretSync(a), Self::MlKem1024PairwiseSecretSync(b)) => {
                form_choice & a.ct_eq(b)
            }
            (
                Self::MlKem1024P384PairwiseSecretSync(a),
                Self::MlKem1024P384PairwiseSecretSync(b),
            ) => form_choice & a.ct_eq(b),
            _ => Choice::from(0_u8),
        }
    }
}

impl PartialEq for WrapCoinsView {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for WrapCoinsView {}
