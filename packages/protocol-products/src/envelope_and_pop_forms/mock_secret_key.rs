//! Reusable `test-support` `Overrides` and `build_*` builders for [`EnvelopeSecretKeyProduct`] and its five typed views.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{SecretMaterialKind, SecretWrapper};

use crate::credential_forms::PAIRING_SCALAR_BYTES;
use crate::deployment_identity::{
    CompatibilitySuiteId, CompatibilitySuiteIdConstructorParamsOverrides,
    build_compatibility_suite_id,
};
use crate::key_commitment::PqKeyCommitment;

use super::interface::{
    EnvelopeSecretKeyFormDescriptor, FIPS203_ML_KEM_1024_DECAPSULATION_KEY_BYTES,
    MIN_MLWE_SECRET_KEY_BYTES, P384_SECRET_SCALAR_BYTES,
};
use super::interface_keys_and_pop::{
    AlternativeDSecretKeyView, ElGamalRecipientSecretKeyView, EnvelopeSecretKeyProduct,
    EnvelopeSecretKeyProductConstructorParams, EnvelopeSecretKeyProductReceiptParams,
    EnvelopeSecretKeyView, MlKem1024P384PairwiseSecretKeyView, MlKem1024PairwiseSecretKeyView,
    MlweEnvelopeSecretKeyView,
};
use super::mock::{
    DEFAULT_READER_PQ_COMMITMENT_BYTE, default_initial_pq_anchor, wrap_secret_for_kind,
};

pub(super) const DEFAULT_MLWE_SHORT_SECRET_BYTE: u8 = 0x31;
pub(super) const DEFAULT_ELGAMAL_SCALAR_X_BYTE: u8 = 0x42;
pub(super) const DEFAULT_ELGAMAL_SCALAR_Y_BYTE: u8 = 0x53;
pub(super) const DEFAULT_MLKEM_DK_BYTE: u8 = 0x64;
pub(super) const DEFAULT_P384_SCALAR_BYTE: u8 = 0x75;

pub(super) fn wrap_recipient_envelope_secret(secret_bytes: Vec<u8>) -> SecretWrapper {
    wrap_secret_for_kind(SecretMaterialKind::RecipientEnvelopeSecret, secret_bytes)
}

pub(super) fn wrap_ephemeral_pairing_secret(secret_bytes: Vec<u8>) -> SecretWrapper {
    wrap_secret_for_kind(SecretMaterialKind::EphemeralPairingSecret, secret_bytes)
}

/// Optional field overrides for [`build_mlwe_envelope_secret_key_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MlweEnvelopeSecretKeyViewOverrides {
    /// Optional replacement [`CompatibilitySuiteId`].
    pub suite_id: Option<CompatibilitySuiteId>,
    /// Optional replacement `Module-LWE` short key `s_B` [`SecretWrapper`].
    pub short_secret_s_b: Option<SecretWrapper>,
}

/// Builds a valid [`MlweEnvelopeSecretKeyView`].
pub fn build_mlwe_envelope_secret_key_view(
    overrides: MlweEnvelopeSecretKeyViewOverrides,
) -> MlweEnvelopeSecretKeyView {
    MlweEnvelopeSecretKeyView {
        suite_id: overrides.suite_id.unwrap_or_else(|| {
            build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides::default())
        }),
        short_secret_s_b: overrides.short_secret_s_b.unwrap_or_else(|| {
            wrap_recipient_envelope_secret(vec![
                DEFAULT_MLWE_SHORT_SECRET_BYTE;
                MIN_MLWE_SECRET_KEY_BYTES
            ])
        }),
    }
}

/// Optional field overrides for [`build_elgamal_recipient_secret_key_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ElGamalRecipientSecretKeyViewOverrides {
    /// Optional replacement [`CompatibilitySuiteId`].
    pub suite_id: Option<CompatibilitySuiteId>,
    /// Optional replacement `32`-byte `G1` scalar `x` [`SecretWrapper`].
    pub scalar_x: Option<SecretWrapper>,
    /// Optional replacement `32`-byte `G2` scalar `y` [`SecretWrapper`].
    pub scalar_y: Option<SecretWrapper>,
}

/// Builds a valid [`ElGamalRecipientSecretKeyView`] with distinct `scalar_x != scalar_y`.
pub fn build_elgamal_recipient_secret_key_view(
    overrides: ElGamalRecipientSecretKeyViewOverrides,
) -> ElGamalRecipientSecretKeyView {
    ElGamalRecipientSecretKeyView {
        suite_id: overrides.suite_id.unwrap_or_else(|| {
            build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides::default())
        }),
        scalar_x: overrides.scalar_x.unwrap_or_else(|| {
            wrap_recipient_envelope_secret(vec![
                DEFAULT_ELGAMAL_SCALAR_X_BYTE;
                PAIRING_SCALAR_BYTES
            ])
        }),
        scalar_y: overrides.scalar_y.unwrap_or_else(|| {
            wrap_recipient_envelope_secret(vec![
                DEFAULT_ELGAMAL_SCALAR_Y_BYTE;
                PAIRING_SCALAR_BYTES
            ])
        }),
    }
}

/// Optional field overrides for [`build_alternative_d_secret_key_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AlternativeDSecretKeyViewOverrides {
    /// Optional replacement [`CompatibilitySuiteId`].
    pub suite_id: Option<CompatibilitySuiteId>,
    /// Optional replacement `Module-LWE` short key `s_B` [`SecretWrapper`].
    pub short_secret_s_b: Option<SecretWrapper>,
    /// Optional replacement `32`-byte `G1` scalar `x` [`SecretWrapper`].
    pub scalar_x: Option<SecretWrapper>,
    /// Optional replacement `32`-byte `G2` scalar `y` [`SecretWrapper`].
    pub scalar_y: Option<SecretWrapper>,
}

/// Builds a valid [`AlternativeDSecretKeyView`] with distinct `scalar_x != scalar_y`.
pub fn build_alternative_d_secret_key_view(
    overrides: AlternativeDSecretKeyViewOverrides,
) -> AlternativeDSecretKeyView {
    AlternativeDSecretKeyView {
        suite_id: overrides.suite_id.unwrap_or_else(|| {
            build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides::default())
        }),
        short_secret_s_b: overrides.short_secret_s_b.unwrap_or_else(|| {
            wrap_recipient_envelope_secret(vec![
                DEFAULT_MLWE_SHORT_SECRET_BYTE;
                MIN_MLWE_SECRET_KEY_BYTES
            ])
        }),
        scalar_x: overrides.scalar_x.unwrap_or_else(|| {
            wrap_recipient_envelope_secret(vec![
                DEFAULT_ELGAMAL_SCALAR_X_BYTE;
                PAIRING_SCALAR_BYTES
            ])
        }),
        scalar_y: overrides.scalar_y.unwrap_or_else(|| {
            wrap_recipient_envelope_secret(vec![
                DEFAULT_ELGAMAL_SCALAR_Y_BYTE;
                PAIRING_SCALAR_BYTES
            ])
        }),
    }
}

/// Optional field overrides for [`build_ml_kem_1024_pairwise_secret_key_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MlKem1024PairwiseSecretKeyViewOverrides {
    /// Optional replacement initial reader [`PqKeyCommitment`].
    pub reader_pq_key_commitment: Option<PqKeyCommitment>,
    /// Optional replacement `3,168`-byte `ML-KEM-1024` decapsulation key `dk` [`SecretWrapper`].
    pub decapsulation_key_dk: Option<SecretWrapper>,
}

/// Builds a valid [`MlKem1024PairwiseSecretKeyView`] (`EphemeralPairingSecret`, `MemoryOnly`).
pub fn build_ml_kem_1024_pairwise_secret_key_view(
    overrides: MlKem1024PairwiseSecretKeyViewOverrides,
) -> MlKem1024PairwiseSecretKeyView {
    MlKem1024PairwiseSecretKeyView {
        reader_pq_key_commitment: overrides
            .reader_pq_key_commitment
            .unwrap_or_else(|| default_initial_pq_anchor(DEFAULT_READER_PQ_COMMITMENT_BYTE)),
        decapsulation_key_dk: overrides.decapsulation_key_dk.unwrap_or_else(|| {
            wrap_ephemeral_pairing_secret(vec![
                DEFAULT_MLKEM_DK_BYTE;
                FIPS203_ML_KEM_1024_DECAPSULATION_KEY_BYTES
            ])
        }),
    }
}

/// Optional field overrides for [`build_ml_kem_1024_p384_pairwise_secret_key_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MlKem1024P384PairwiseSecretKeyViewOverrides {
    /// Optional replacement initial reader [`PqKeyCommitment`].
    pub reader_pq_key_commitment: Option<PqKeyCommitment>,
    /// Optional replacement `3,168`-byte `ML-KEM-1024` decapsulation key `dk` [`SecretWrapper`].
    pub decapsulation_key_dk: Option<SecretWrapper>,
    /// Optional replacement `48`-byte `P-384` secret scalar [`SecretWrapper`].
    pub p384_secret_scalar: Option<SecretWrapper>,
}

/// Builds a valid [`MlKem1024P384PairwiseSecretKeyView`] (`EphemeralPairingSecret`, `MemoryOnly`).
pub fn build_ml_kem_1024_p384_pairwise_secret_key_view(
    overrides: MlKem1024P384PairwiseSecretKeyViewOverrides,
) -> MlKem1024P384PairwiseSecretKeyView {
    MlKem1024P384PairwiseSecretKeyView {
        reader_pq_key_commitment: overrides
            .reader_pq_key_commitment
            .unwrap_or_else(|| default_initial_pq_anchor(DEFAULT_READER_PQ_COMMITMENT_BYTE)),
        decapsulation_key_dk: overrides.decapsulation_key_dk.unwrap_or_else(|| {
            wrap_ephemeral_pairing_secret(vec![
                DEFAULT_MLKEM_DK_BYTE;
                FIPS203_ML_KEM_1024_DECAPSULATION_KEY_BYTES
            ])
        }),
        p384_secret_scalar: overrides.p384_secret_scalar.unwrap_or_else(|| {
            wrap_ephemeral_pairing_secret(vec![DEFAULT_P384_SCALAR_BYTE; P384_SECRET_SCALAR_BYTES])
        }),
    }
}

pub(super) fn default_secret_key_view_for_form(
    form: EnvelopeSecretKeyFormDescriptor,
) -> EnvelopeSecretKeyView {
    match form {
        EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient => {
            EnvelopeSecretKeyView::ModuleLweCat5Recipient(build_mlwe_envelope_secret_key_view(
                MlweEnvelopeSecretKeyViewOverrides::default(),
            ))
        }
        EnvelopeSecretKeyFormDescriptor::ModuleLweCat3Recipient => {
            EnvelopeSecretKeyView::ModuleLweCat3Recipient(build_mlwe_envelope_secret_key_view(
                MlweEnvelopeSecretKeyViewOverrides::default(),
            ))
        }
        EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient => {
            EnvelopeSecretKeyView::ElGamalBls12_381Recipient(
                build_elgamal_recipient_secret_key_view(
                    ElGamalRecipientSecretKeyViewOverrides::default(),
                ),
            )
        }
        EnvelopeSecretKeyFormDescriptor::ElGamalBn254Recipient => {
            EnvelopeSecretKeyView::ElGamalBn254Recipient(build_elgamal_recipient_secret_key_view(
                ElGamalRecipientSecretKeyViewOverrides::default(),
            ))
        }
        EnvelopeSecretKeyFormDescriptor::AlternativeDDualRecipient => {
            EnvelopeSecretKeyView::AlternativeDDualRecipient(build_alternative_d_secret_key_view(
                AlternativeDSecretKeyViewOverrides::default(),
            ))
        }
        EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral => {
            EnvelopeSecretKeyView::MlKem1024PairwiseEphemeral(
                build_ml_kem_1024_pairwise_secret_key_view(
                    MlKem1024PairwiseSecretKeyViewOverrides::default(),
                ),
            )
        }
        EnvelopeSecretKeyFormDescriptor::MlKem1024P384PairwiseEphemeral => {
            EnvelopeSecretKeyView::MlKem1024P384PairwiseEphemeral(
                build_ml_kem_1024_p384_pairwise_secret_key_view(
                    MlKem1024P384PairwiseSecretKeyViewOverrides::default(),
                ),
            )
        }
    }
}

/// Optional field overrides for [`build_envelope_secret_key_product_constructor_params`] and [`build_envelope_secret_key_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EnvelopeSecretKeyProductConstructorParamsOverrides {
    /// Optional replacement [`EnvelopeSecretKeyFormDescriptor`].
    pub form_descriptor: Option<EnvelopeSecretKeyFormDescriptor>,
    /// Optional replacement [`EnvelopeSecretKeyView`].
    pub view: Option<EnvelopeSecretKeyView>,
}

/// Builds valid [`EnvelopeSecretKeyProductConstructorParams`], aligning unspecified `form_descriptor` or `view`.
pub fn build_envelope_secret_key_product_constructor_params(
    overrides: EnvelopeSecretKeyProductConstructorParamsOverrides,
) -> EnvelopeSecretKeyProductConstructorParams {
    match overrides.view {
        Some(explicit_view) => EnvelopeSecretKeyProductConstructorParams {
            form_descriptor: overrides
                .form_descriptor
                .unwrap_or_else(|| explicit_view.form_descriptor()),
            view: explicit_view,
        },
        None => {
            let form_descriptor = overrides
                .form_descriptor
                .unwrap_or(EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient);
            EnvelopeSecretKeyProductConstructorParams {
                form_descriptor,
                view: default_secret_key_view_for_form(form_descriptor),
            }
        }
    }
}

/// Builds a real [`EnvelopeSecretKeyProduct`] via [`EnvelopeSecretKeyProduct::try_new`].
pub fn build_envelope_secret_key_product(
    overrides: EnvelopeSecretKeyProductConstructorParamsOverrides,
) -> EnvelopeSecretKeyProduct {
    EnvelopeSecretKeyProduct::try_new(build_envelope_secret_key_product_constructor_params(
        overrides,
    ))
    .expect("built EnvelopeSecretKeyProductConstructorParams satisfy secret-key invariants")
}

/// Optional field overrides for [`build_envelope_secret_key_product_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EnvelopeSecretKeyProductReceiptParamsOverrides {
    /// Optional replacement accepted [`EnvelopeSecretKeyFormDescriptor`].
    pub accepted_form: Option<EnvelopeSecretKeyFormDescriptor>,
}

/// Builds [`EnvelopeSecretKeyProductReceiptParams`].
pub fn build_envelope_secret_key_product_receipt_params(
    overrides: EnvelopeSecretKeyProductReceiptParamsOverrides,
) -> EnvelopeSecretKeyProductReceiptParams {
    EnvelopeSecretKeyProductReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient),
    }
}
