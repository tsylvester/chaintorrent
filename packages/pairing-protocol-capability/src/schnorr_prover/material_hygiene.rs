//! Pre-commit recovery methods and formatting for [`SchnorrClassicalProveError`] and [`SchnorrUnconsumedSingleUseInputs`], `From` point projections, secret-redacting `Debug`, `Drop` zeroization, and `test-support` constant-time equality.

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

#[cfg(any(test, feature = "test-support"))]
use subtle::{Choice, ConstantTimeEq};

use crate::elgamal_envelope::{ElGamalCiphertextMaterial, ElGamalPublicKeyMaterial};

#[cfg(any(test, feature = "test-support"))]
use super::interface_capability::{ProveMintMaterialPayload, ProveTransferMaterialPayload};
use super::interface_error::{
    SchnorrClassicalProveError, SchnorrProverError, SchnorrUnconsumedSingleUseInputs,
};
use super::interface_material::{
    SchnorrEnvelopePoints, SchnorrMintWitnessMaterial, SchnorrPublicKeyPoints,
    SchnorrTransferWitnessMaterial,
};

impl Debug for SchnorrUnconsumedSingleUseInputs {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SchnorrUnconsumedSingleUseInputs")
            .field(
                "unconsumed_reissue_witness",
                &self.unconsumed_reissue_witness,
            )
            .field("unconsumed_wrap_coins", &self.unconsumed_wrap_coins)
            .finish()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for SchnorrUnconsumedSingleUseInputs {
    fn eq(&self, other: &Self) -> bool {
        self.unconsumed_reissue_witness == other.unconsumed_reissue_witness
            && self.unconsumed_wrap_coins == other.unconsumed_wrap_coins
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for SchnorrUnconsumedSingleUseInputs {}

impl SchnorrClassicalProveError {
    pub(super) fn new(
        reason: SchnorrProverError,
        unconsumed: SchnorrUnconsumedSingleUseInputs,
    ) -> Self {
        Self {
            reason,
            unconsumed: Box::new(unconsumed),
        }
    }

    /// Borrows the underlying secret-free [`SchnorrProverError`] reason.
    #[must_use]
    pub const fn reason(&self) -> &SchnorrProverError {
        &self.reason
    }

    /// Consumes `self` by value and moves out the intact [`SchnorrUnconsumedSingleUseInputs`].
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> SchnorrUnconsumedSingleUseInputs {
        *self.unconsumed
    }
}

impl Debug for SchnorrClassicalProveError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SchnorrClassicalProveError")
            .field("reason", &self.reason)
            .field("unconsumed", &*self.unconsumed)
            .finish()
    }
}

impl Display for SchnorrClassicalProveError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match &self.unconsumed.unconsumed_reissue_witness {
            Some(witness) => write!(
                f,
                "classical Schnorr prove failed ({}); unconsumed witness={}, unconsumed wrap_coins={}",
                self.reason,
                witness.form_descriptor().name(),
                self.unconsumed
                    .unconsumed_wrap_coins
                    .form_descriptor()
                    .name()
            ),
            None => write!(
                f,
                "classical Schnorr prove failed ({}); unconsumed witness=none, unconsumed wrap_coins={}",
                self.reason,
                self.unconsumed
                    .unconsumed_wrap_coins
                    .form_descriptor()
                    .name()
            ),
        }
    }
}

impl Error for SchnorrClassicalProveError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.reason)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for SchnorrClassicalProveError {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason && *self.unconsumed == *other.unconsumed
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for SchnorrClassicalProveError {}

impl<G1: Clone, G2: Clone> From<&ElGamalPublicKeyMaterial<G1, G2>>
    for SchnorrPublicKeyPoints<G1, G2>
{
    fn from(material: &ElGamalPublicKeyMaterial<G1, G2>) -> Self {
        Self {
            curve: material.curve,
            pk1_g1: material.pk1_g1.clone(),
            pk2_g2: material.pk2_g2.clone(),
            pk1_g1_evm_bytes: material.pk1_g1_evm_bytes.clone(),
            pk2_g2_evm_bytes: material.pk2_g2_evm_bytes.clone(),
        }
    }
}

impl<G1: Clone, G2: Clone> From<&ElGamalCiphertextMaterial<G1, G2>>
    for SchnorrEnvelopePoints<G1, G2>
{
    fn from(material: &ElGamalCiphertextMaterial<G1, G2>) -> Self {
        Self {
            curve: material.curve,
            c1_g1: material.c1_g1.clone(),
            c2_g1: material.c2_g1.clone(),
            d1_g2: material.d1_g2.clone(),
            d2_g2: material.d2_g2.clone(),
            c1_g1_evm_bytes: material.c1_g1_evm_bytes.clone(),
            c2_g1_evm_bytes: material.c2_g1_evm_bytes.clone(),
            d1_g2_evm_bytes: material.d1_g2_evm_bytes.clone(),
            d2_g2_evm_bytes: material.d2_g2_evm_bytes.clone(),
        }
    }
}

impl<S: zeroize::Zeroize> Debug for SchnorrMintWitnessMaterial<S> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SchnorrMintWitnessMaterial")
            .field("curve", &self.curve)
            .field("credential_form", &self.credential_form)
            .field("master_scalar_alpha", &"[REDACTED]")
            .field("issuance_scalar_r", &"[REDACTED]")
            .field("coin_rho", &"[REDACTED]")
            .field("coin_sigma", &"[REDACTED]")
            .field(
                "master_scalar_alpha_secret",
                &self.master_scalar_alpha_secret,
            )
            .field("issuance_scalar_r_secret", &self.issuance_scalar_r_secret)
            .field("coin_rho_secret", &self.coin_rho_secret)
            .field("coin_sigma_secret", &self.coin_sigma_secret)
            .finish()
    }
}

impl<S: zeroize::Zeroize> Drop for SchnorrMintWitnessMaterial<S> {
    fn drop(&mut self) {
        self.master_scalar_alpha.zeroize();
        self.issuance_scalar_r.zeroize();
        self.coin_rho.zeroize();
        self.coin_sigma.zeroize();
    }
}

impl<S: zeroize::Zeroize> Debug for SchnorrTransferWitnessMaterial<S> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SchnorrTransferWitnessMaterial")
            .field("curve", &self.curve)
            .field("credential_form", &self.credential_form)
            .field("author_scalar_x", &"[REDACTED]")
            .field("author_scalar_y", &"[REDACTED]")
            .field("rerandomization_scalar_s", &"[REDACTED]")
            .field("coin_rho", &"[REDACTED]")
            .field("coin_sigma", &"[REDACTED]")
            .field("author_scalar_x_secret", &self.author_scalar_x_secret)
            .field("author_scalar_y_secret", &self.author_scalar_y_secret)
            .field(
                "rerandomization_scalar_s_secret",
                &self.rerandomization_scalar_s_secret,
            )
            .field("coin_rho_secret", &self.coin_rho_secret)
            .field("coin_sigma_secret", &self.coin_sigma_secret)
            .finish()
    }
}

impl<S: zeroize::Zeroize> Drop for SchnorrTransferWitnessMaterial<S> {
    fn drop(&mut self) {
        self.author_scalar_x.zeroize();
        self.author_scalar_y.zeroize();
        self.rerandomization_scalar_s.zeroize();
        self.coin_rho.zeroize();
        self.coin_sigma.zeroize();
    }
}

#[cfg(any(test, feature = "test-support"))]
impl<S: zeroize::Zeroize + ConstantTimeEq> ConstantTimeEq for SchnorrMintWitnessMaterial<S> {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.curve.tag().ct_eq(&other.curve.tag())
            & self
                .credential_form
                .wire_code()
                .ct_eq(&other.credential_form.wire_code())
            & self.master_scalar_alpha.ct_eq(&other.master_scalar_alpha)
            & self.issuance_scalar_r.ct_eq(&other.issuance_scalar_r)
            & self.coin_rho.ct_eq(&other.coin_rho)
            & self.coin_sigma.ct_eq(&other.coin_sigma)
            & self
                .master_scalar_alpha_secret
                .ct_eq(&other.master_scalar_alpha_secret)
            & self
                .issuance_scalar_r_secret
                .ct_eq(&other.issuance_scalar_r_secret)
            & self.coin_rho_secret.ct_eq(&other.coin_rho_secret)
            & self.coin_sigma_secret.ct_eq(&other.coin_sigma_secret)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl<S: zeroize::Zeroize + ConstantTimeEq> PartialEq for SchnorrMintWitnessMaterial<S> {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl<S: zeroize::Zeroize + ConstantTimeEq> Eq for SchnorrMintWitnessMaterial<S> {}

#[cfg(any(test, feature = "test-support"))]
impl<S: zeroize::Zeroize + ConstantTimeEq> ConstantTimeEq for SchnorrTransferWitnessMaterial<S> {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.curve.tag().ct_eq(&other.curve.tag())
            & self
                .credential_form
                .wire_code()
                .ct_eq(&other.credential_form.wire_code())
            & self.author_scalar_x.ct_eq(&other.author_scalar_x)
            & self.author_scalar_y.ct_eq(&other.author_scalar_y)
            & self
                .rerandomization_scalar_s
                .ct_eq(&other.rerandomization_scalar_s)
            & self.coin_rho.ct_eq(&other.coin_rho)
            & self.coin_sigma.ct_eq(&other.coin_sigma)
            & self
                .author_scalar_x_secret
                .ct_eq(&other.author_scalar_x_secret)
            & self
                .author_scalar_y_secret
                .ct_eq(&other.author_scalar_y_secret)
            & self
                .rerandomization_scalar_s_secret
                .ct_eq(&other.rerandomization_scalar_s_secret)
            & self.coin_rho_secret.ct_eq(&other.coin_rho_secret)
            & self.coin_sigma_secret.ct_eq(&other.coin_sigma_secret)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl<S: zeroize::Zeroize + ConstantTimeEq> PartialEq for SchnorrTransferWitnessMaterial<S> {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl<S: zeroize::Zeroize + ConstantTimeEq> Eq for SchnorrTransferWitnessMaterial<S> {}

#[cfg(any(test, feature = "test-support"))]
impl<S: zeroize::Zeroize + ConstantTimeEq, G1: PartialEq, G2: PartialEq> PartialEq
    for ProveMintMaterialPayload<'_, S, G1, G2>
{
    fn eq(&self, other: &Self) -> bool {
        self.anchor == other.anchor
            && self.statement == other.statement
            && self.witness == other.witness
            && self.nonces == other.nonces
    }
}

#[cfg(any(test, feature = "test-support"))]
impl<S: zeroize::Zeroize + ConstantTimeEq, G1: Eq, G2: Eq> Eq
    for ProveMintMaterialPayload<'_, S, G1, G2>
{
}

#[cfg(any(test, feature = "test-support"))]
impl<S: zeroize::Zeroize + ConstantTimeEq, G1: PartialEq, G2: PartialEq> PartialEq
    for ProveTransferMaterialPayload<'_, S, G1, G2>
{
    fn eq(&self, other: &Self) -> bool {
        self.anchor == other.anchor
            && self.statement == other.statement
            && self.witness == other.witness
            && self.nonces == other.nonces
    }
}

#[cfg(any(test, feature = "test-support"))]
impl<S: zeroize::Zeroize + ConstantTimeEq, G1: Eq, G2: Eq> Eq
    for ProveTransferMaterialPayload<'_, S, G1, G2>
{
}
