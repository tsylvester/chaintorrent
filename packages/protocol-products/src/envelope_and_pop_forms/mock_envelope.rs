//! Reusable `test-support` `Overrides` and `build_*` builders for [`EnvelopeProduct`] and its six typed views.

#![allow(clippy::expect_used)]

use crate::credential_forms::{
    BLS12_381_EIP2537_G1_BYTES, BLS12_381_EIP2537_G2_BYTES, BN254_EIP196_G1_BYTES,
    BN254_EIP197_G2_BYTES, CredentialForm,
};
use crate::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, ParameterSetDigest, ParameterSetDigestConstructorParamsOverrides,
    build_parameter_set_digest,
};
use crate::key_commitment::PqKeyCommitment;

use super::interface::{
    AES_256_GCM_NONCE_BYTES, EnvelopeProductFormDescriptor, FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES,
    MIN_MLWE_ENVELOPE_CT_KEM_BYTES, MIN_MLWE_ENVELOPE_CT_PAY_BYTES,
    MIN_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES,
};
use super::interface_envelope_and_error::{
    AlternativeDEnvelopeView, ElGamalBls12_381EnvelopeView, ElGamalBn254EnvelopeView,
    EnvelopeProduct, EnvelopeProductConstructorParams, EnvelopeProductReceiptParams, EnvelopeView,
    MlKem1024P384PairwiseEnvelopeView, MlKem1024PairwiseEnvelopeView, MlweCredentialEnvelopeView,
};
use super::mock::{
    DEFAULT_P384_COORD_X_BYTE, DEFAULT_P384_COORD_Y_BYTE, DEFAULT_READER_PQ_COMMITMENT_BYTE,
    DEFAULT_ROOT_PQ_COMMITMENT_BYTE, canonical_eip2537_g1_bytes, canonical_eip2537_g2_bytes,
    canonical_p384_sec1_uncompressed_bytes, default_initial_pq_anchor,
};

pub(super) const DEFAULT_RECIPIENT_PK_DIGEST_BYTE: u8 = 0x3C;
pub(super) const DEFAULT_MLWE_CT_KEM_BYTE: u8 = 0x4D;
pub(super) const DEFAULT_MLWE_CT_PAY_BYTE: u8 = 0x5E;
pub(super) const DEFAULT_ENV_C1_BYTE: u8 = 0x61;
pub(super) const DEFAULT_ENV_C2_BYTE: u8 = 0x62;
pub(super) const DEFAULT_ENV_D1_BYTE: u8 = 0x71;
pub(super) const DEFAULT_ENV_D2_BYTE: u8 = 0x72;
pub(super) const DEFAULT_TRANSCRIPT_DIGEST_BYTE: u8 = 0x83;
pub(super) const DEFAULT_MLKEM_CT_BYTE: u8 = 0x94;
pub(super) const DEFAULT_AES_GCM_NONCE_BYTE: u8 = 0xA5;
pub(super) const DEFAULT_WRAPPED_SECRETS_BYTE: u8 = 0xB6;

/// Optional field overrides for [`build_mlwe_credential_envelope_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct MlweCredentialEnvelopeViewOverrides {
    /// Optional replacement [`ParameterSetDigest`].
    pub parameter_set_digest: Option<ParameterSetDigest>,
    /// Optional replacement `64`-byte recipient public-key digest.
    pub recipient_public_key_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `Module-LWE` KEM ciphertext `ct_kem`.
    pub kem_ciphertext_ct_kem: Option<Vec<u8>>,
    /// Optional replacement `Module-LWE` payload stream `ct_pay`.
    pub payload_stream_ct_pay: Option<Vec<u8>>,
}

/// Builds a valid [`MlweCredentialEnvelopeView`].
pub fn build_mlwe_credential_envelope_view(
    overrides: MlweCredentialEnvelopeViewOverrides,
) -> MlweCredentialEnvelopeView {
    MlweCredentialEnvelopeView {
        parameter_set_digest: overrides.parameter_set_digest.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
        }),
        recipient_public_key_digest: overrides
            .recipient_public_key_digest
            .unwrap_or([DEFAULT_RECIPIENT_PK_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES]),
        kem_ciphertext_ct_kem: overrides
            .kem_ciphertext_ct_kem
            .unwrap_or_else(|| vec![DEFAULT_MLWE_CT_KEM_BYTE; MIN_MLWE_ENVELOPE_CT_KEM_BYTES]),
        payload_stream_ct_pay: overrides
            .payload_stream_ct_pay
            .unwrap_or_else(|| vec![DEFAULT_MLWE_CT_PAY_BYTE; MIN_MLWE_ENVELOPE_CT_PAY_BYTES]),
    }
}

/// Optional field overrides for [`build_elgamal_bls12_381_envelope_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ElGamalBls12_381EnvelopeViewOverrides {
    /// Optional replacement [`CredentialForm`] (`BonehBoyenBls12_381Asset` by default).
    pub credential_form: Option<CredentialForm>,
    /// Optional replacement [`ParameterSetDigest`].
    pub parameter_set_digest: Option<ParameterSetDigest>,
    /// Optional replacement `64`-byte recipient public-key digest.
    pub recipient_public_key_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `128`-byte `EIP-2537` `G1` point `C_1`.
    pub c1_g1: Option<[u8; BLS12_381_EIP2537_G1_BYTES]>,
    /// Optional replacement `128`-byte `EIP-2537` `G1` point `C_2`.
    pub c2_g1: Option<[u8; BLS12_381_EIP2537_G1_BYTES]>,
    /// Optional replacement `256`-byte `EIP-2537` `G2` point `D_1`.
    pub d1_g2: Option<[u8; BLS12_381_EIP2537_G2_BYTES]>,
    /// Optional replacement `256`-byte `EIP-2537` `G2` point `D_2`.
    pub d2_g2: Option<[u8; BLS12_381_EIP2537_G2_BYTES]>,
}

/// Builds a valid [`ElGamalBls12_381EnvelopeView`].
pub fn build_elgamal_bls12_381_envelope_view(
    overrides: ElGamalBls12_381EnvelopeViewOverrides,
) -> ElGamalBls12_381EnvelopeView {
    ElGamalBls12_381EnvelopeView {
        credential_form: overrides
            .credential_form
            .unwrap_or(CredentialForm::BonehBoyenBls12_381Asset),
        parameter_set_digest: overrides.parameter_set_digest.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
        }),
        recipient_public_key_digest: overrides
            .recipient_public_key_digest
            .unwrap_or([DEFAULT_RECIPIENT_PK_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES]),
        c1_g1: overrides
            .c1_g1
            .unwrap_or_else(|| canonical_eip2537_g1_bytes(DEFAULT_ENV_C1_BYTE)),
        c2_g1: overrides
            .c2_g1
            .unwrap_or_else(|| canonical_eip2537_g1_bytes(DEFAULT_ENV_C2_BYTE)),
        d1_g2: overrides
            .d1_g2
            .unwrap_or_else(|| canonical_eip2537_g2_bytes(DEFAULT_ENV_D1_BYTE)),
        d2_g2: overrides
            .d2_g2
            .unwrap_or_else(|| canonical_eip2537_g2_bytes(DEFAULT_ENV_D2_BYTE)),
    }
}

/// Optional field overrides for [`build_elgamal_bn254_envelope_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ElGamalBn254EnvelopeViewOverrides {
    /// Optional replacement [`CredentialForm`] (`BonehBoyenBn254Asset` by default).
    pub credential_form: Option<CredentialForm>,
    /// Optional replacement [`ParameterSetDigest`].
    pub parameter_set_digest: Option<ParameterSetDigest>,
    /// Optional replacement `64`-byte recipient public-key digest.
    pub recipient_public_key_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `64`-byte `BN254` `G1` point `C_1`.
    pub c1_g1: Option<[u8; BN254_EIP196_G1_BYTES]>,
    /// Optional replacement `64`-byte `BN254` `G1` point `C_2`.
    pub c2_g1: Option<[u8; BN254_EIP196_G1_BYTES]>,
    /// Optional replacement `128`-byte `BN254` `G2` point `D_1`.
    pub d1_g2: Option<[u8; BN254_EIP197_G2_BYTES]>,
    /// Optional replacement `128`-byte `BN254` `G2` point `D_2`.
    pub d2_g2: Option<[u8; BN254_EIP197_G2_BYTES]>,
}

/// Builds a valid [`ElGamalBn254EnvelopeView`].
pub fn build_elgamal_bn254_envelope_view(
    overrides: ElGamalBn254EnvelopeViewOverrides,
) -> ElGamalBn254EnvelopeView {
    ElGamalBn254EnvelopeView {
        credential_form: overrides
            .credential_form
            .unwrap_or(CredentialForm::BonehBoyenBn254Asset),
        parameter_set_digest: overrides.parameter_set_digest.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
        }),
        recipient_public_key_digest: overrides
            .recipient_public_key_digest
            .unwrap_or([DEFAULT_RECIPIENT_PK_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES]),
        c1_g1: overrides
            .c1_g1
            .unwrap_or([DEFAULT_ENV_C1_BYTE; BN254_EIP196_G1_BYTES]),
        c2_g1: overrides
            .c2_g1
            .unwrap_or([DEFAULT_ENV_C2_BYTE; BN254_EIP196_G1_BYTES]),
        d1_g2: overrides
            .d1_g2
            .unwrap_or([DEFAULT_ENV_D1_BYTE; BN254_EIP197_G2_BYTES]),
        d2_g2: overrides
            .d2_g2
            .unwrap_or([DEFAULT_ENV_D2_BYTE; BN254_EIP197_G2_BYTES]),
    }
}

/// Optional field overrides for [`build_alternative_d_envelope_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct AlternativeDEnvelopeViewOverrides {
    /// Optional replacement [`ParameterSetDigest`].
    pub parameter_set_digest: Option<ParameterSetDigest>,
    /// Optional replacement `64`-byte recipient public-key digest.
    pub recipient_public_key_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `Module-LWE` KEM ciphertext `ct_kem`.
    pub kem_ciphertext_ct_kem: Option<Vec<u8>>,
    /// Optional replacement `Module-LWE` payload stream `ct_pay`.
    pub payload_stream_ct_pay: Option<Vec<u8>>,
    /// Optional replacement `128`-byte `EIP-2537` `G1` point `C_1`.
    pub c1_g1: Option<[u8; BLS12_381_EIP2537_G1_BYTES]>,
    /// Optional replacement `128`-byte `EIP-2537` `G1` point `C_2`.
    pub c2_g1: Option<[u8; BLS12_381_EIP2537_G1_BYTES]>,
    /// Optional replacement `256`-byte `EIP-2537` `G2` point `D_1`.
    pub d1_g2: Option<[u8; BLS12_381_EIP2537_G2_BYTES]>,
    /// Optional replacement `256`-byte `EIP-2537` `G2` point `D_2`.
    pub d2_g2: Option<[u8; BLS12_381_EIP2537_G2_BYTES]>,
}

/// Builds a valid [`AlternativeDEnvelopeView`].
pub fn build_alternative_d_envelope_view(
    overrides: AlternativeDEnvelopeViewOverrides,
) -> AlternativeDEnvelopeView {
    AlternativeDEnvelopeView {
        parameter_set_digest: overrides.parameter_set_digest.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
        }),
        recipient_public_key_digest: overrides
            .recipient_public_key_digest
            .unwrap_or([DEFAULT_RECIPIENT_PK_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES]),
        kem_ciphertext_ct_kem: overrides
            .kem_ciphertext_ct_kem
            .unwrap_or_else(|| vec![DEFAULT_MLWE_CT_KEM_BYTE; MIN_MLWE_ENVELOPE_CT_KEM_BYTES]),
        payload_stream_ct_pay: overrides
            .payload_stream_ct_pay
            .unwrap_or_else(|| vec![DEFAULT_MLWE_CT_PAY_BYTE; MIN_MLWE_ENVELOPE_CT_PAY_BYTES]),
        c1_g1: overrides
            .c1_g1
            .unwrap_or_else(|| canonical_eip2537_g1_bytes(DEFAULT_ENV_C1_BYTE)),
        c2_g1: overrides
            .c2_g1
            .unwrap_or_else(|| canonical_eip2537_g1_bytes(DEFAULT_ENV_C2_BYTE)),
        d1_g2: overrides
            .d1_g2
            .unwrap_or_else(|| canonical_eip2537_g2_bytes(DEFAULT_ENV_D1_BYTE)),
        d2_g2: overrides
            .d2_g2
            .unwrap_or_else(|| canonical_eip2537_g2_bytes(DEFAULT_ENV_D2_BYTE)),
    }
}

/// Optional field overrides for [`build_ml_kem_1024_pairwise_envelope_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct MlKem1024PairwiseEnvelopeViewOverrides {
    /// Optional replacement initial root [`PqKeyCommitment`].
    pub root_pq_key_commitment: Option<PqKeyCommitment>,
    /// Optional replacement initial reader [`PqKeyCommitment`].
    pub reader_pq_key_commitment: Option<PqKeyCommitment>,
    /// Optional replacement `64`-byte transcript digest.
    pub transcript_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `1,568`-byte `ML-KEM-1024` ciphertext `ct`.
    pub mlkem_ciphertext_ct: Option<Vec<u8>>,
    /// Optional replacement `12`-byte `AES-256-GCM` nonce.
    pub aes_gcm_nonce: Option<[u8; AES_256_GCM_NONCE_BYTES]>,
    /// Optional replacement `AES-256-GCM`-wrapped `envelope_secrets` ciphertext.
    pub wrapped_envelope_secrets_ciphertext: Option<Vec<u8>>,
}

/// Builds a valid [`MlKem1024PairwiseEnvelopeView`] with distinct root and reader anchors.
pub fn build_ml_kem_1024_pairwise_envelope_view(
    overrides: MlKem1024PairwiseEnvelopeViewOverrides,
) -> MlKem1024PairwiseEnvelopeView {
    MlKem1024PairwiseEnvelopeView {
        root_pq_key_commitment: overrides
            .root_pq_key_commitment
            .unwrap_or_else(|| default_initial_pq_anchor(DEFAULT_ROOT_PQ_COMMITMENT_BYTE)),
        reader_pq_key_commitment: overrides
            .reader_pq_key_commitment
            .unwrap_or_else(|| default_initial_pq_anchor(DEFAULT_READER_PQ_COMMITMENT_BYTE)),
        transcript_digest: overrides
            .transcript_digest
            .unwrap_or([DEFAULT_TRANSCRIPT_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES]),
        mlkem_ciphertext_ct: overrides
            .mlkem_ciphertext_ct
            .unwrap_or_else(|| vec![DEFAULT_MLKEM_CT_BYTE; FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES]),
        aes_gcm_nonce: overrides
            .aes_gcm_nonce
            .unwrap_or([DEFAULT_AES_GCM_NONCE_BYTE; AES_256_GCM_NONCE_BYTES]),
        wrapped_envelope_secrets_ciphertext: overrides
            .wrapped_envelope_secrets_ciphertext
            .unwrap_or_else(|| {
                vec![DEFAULT_WRAPPED_SECRETS_BYTE; MIN_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES]
            }),
    }
}

/// Optional field overrides for [`build_ml_kem_1024_p384_pairwise_envelope_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct MlKem1024P384PairwiseEnvelopeViewOverrides {
    /// Optional replacement initial root [`PqKeyCommitment`].
    pub root_pq_key_commitment: Option<PqKeyCommitment>,
    /// Optional replacement initial reader [`PqKeyCommitment`].
    pub reader_pq_key_commitment: Option<PqKeyCommitment>,
    /// Optional replacement `64`-byte transcript digest.
    pub transcript_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `1,568`-byte `ML-KEM-1024` ciphertext `ct`.
    pub mlkem_ciphertext_ct: Option<Vec<u8>>,
    /// Optional replacement `97`-byte uncompressed `SEC1` `P-384` ephemeral public key.
    pub p384_ephemeral_public_key_sec1: Option<Vec<u8>>,
    /// Optional replacement `12`-byte `AES-256-GCM` nonce.
    pub aes_gcm_nonce: Option<[u8; AES_256_GCM_NONCE_BYTES]>,
    /// Optional replacement `AES-256-GCM`-wrapped `envelope_secrets` ciphertext.
    pub wrapped_envelope_secrets_ciphertext: Option<Vec<u8>>,
}

/// Builds a valid [`MlKem1024P384PairwiseEnvelopeView`] with distinct root and reader anchors.
pub fn build_ml_kem_1024_p384_pairwise_envelope_view(
    overrides: MlKem1024P384PairwiseEnvelopeViewOverrides,
) -> MlKem1024P384PairwiseEnvelopeView {
    MlKem1024P384PairwiseEnvelopeView {
        root_pq_key_commitment: overrides
            .root_pq_key_commitment
            .unwrap_or_else(|| default_initial_pq_anchor(DEFAULT_ROOT_PQ_COMMITMENT_BYTE)),
        reader_pq_key_commitment: overrides
            .reader_pq_key_commitment
            .unwrap_or_else(|| default_initial_pq_anchor(DEFAULT_READER_PQ_COMMITMENT_BYTE)),
        transcript_digest: overrides
            .transcript_digest
            .unwrap_or([DEFAULT_TRANSCRIPT_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES]),
        mlkem_ciphertext_ct: overrides
            .mlkem_ciphertext_ct
            .unwrap_or_else(|| vec![DEFAULT_MLKEM_CT_BYTE; FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES]),
        p384_ephemeral_public_key_sec1: overrides.p384_ephemeral_public_key_sec1.unwrap_or_else(
            || {
                canonical_p384_sec1_uncompressed_bytes(
                    DEFAULT_P384_COORD_X_BYTE,
                    DEFAULT_P384_COORD_Y_BYTE,
                )
            },
        ),
        aes_gcm_nonce: overrides
            .aes_gcm_nonce
            .unwrap_or([DEFAULT_AES_GCM_NONCE_BYTE; AES_256_GCM_NONCE_BYTES]),
        wrapped_envelope_secrets_ciphertext: overrides
            .wrapped_envelope_secrets_ciphertext
            .unwrap_or_else(|| {
                vec![DEFAULT_WRAPPED_SECRETS_BYTE; MIN_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES]
            }),
    }
}

pub(super) fn default_envelope_view_for_form(form: EnvelopeProductFormDescriptor) -> EnvelopeView {
    match form {
        EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe => EnvelopeView::C12MpCat5AssetMlwe(
            build_mlwe_credential_envelope_view(MlweCredentialEnvelopeViewOverrides::default()),
        ),
        EnvelopeProductFormDescriptor::C12MpCat3AssetMlwe => EnvelopeView::C12MpCat3AssetMlwe(
            build_mlwe_credential_envelope_view(MlweCredentialEnvelopeViewOverrides::default()),
        ),
        EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal => {
            EnvelopeView::BonehBoyenBls12_381AssetElGamal(build_elgamal_bls12_381_envelope_view(
                ElGamalBls12_381EnvelopeViewOverrides {
                    credential_form: Some(CredentialForm::BonehBoyenBls12_381Asset),
                    ..ElGamalBls12_381EnvelopeViewOverrides::default()
                },
            ))
        }
        EnvelopeProductFormDescriptor::BonehBoyenBls12_381EntitlementElGamal => {
            EnvelopeView::BonehBoyenBls12_381EntitlementElGamal(
                build_elgamal_bls12_381_envelope_view(ElGamalBls12_381EnvelopeViewOverrides {
                    credential_form: Some(CredentialForm::BonehBoyenBls12_381Entitlement),
                    ..ElGamalBls12_381EnvelopeViewOverrides::default()
                }),
            )
        }
        EnvelopeProductFormDescriptor::BonehBoyenBn254AssetElGamal => {
            EnvelopeView::BonehBoyenBn254AssetElGamal(build_elgamal_bn254_envelope_view(
                ElGamalBn254EnvelopeViewOverrides {
                    credential_form: Some(CredentialForm::BonehBoyenBn254Asset),
                    ..ElGamalBn254EnvelopeViewOverrides::default()
                },
            ))
        }
        EnvelopeProductFormDescriptor::BonehBoyenBn254EntitlementElGamal => {
            EnvelopeView::BonehBoyenBn254EntitlementElGamal(build_elgamal_bn254_envelope_view(
                ElGamalBn254EnvelopeViewOverrides {
                    credential_form: Some(CredentialForm::BonehBoyenBn254Entitlement),
                    ..ElGamalBn254EnvelopeViewOverrides::default()
                },
            ))
        }
        EnvelopeProductFormDescriptor::AlternativeDDualEntitlement => {
            EnvelopeView::AlternativeDDualEntitlement(build_alternative_d_envelope_view(
                AlternativeDEnvelopeViewOverrides::default(),
            ))
        }
        EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync => {
            EnvelopeView::MlKem1024PairwiseSecretSync(build_ml_kem_1024_pairwise_envelope_view(
                MlKem1024PairwiseEnvelopeViewOverrides::default(),
            ))
        }
        EnvelopeProductFormDescriptor::MlKem1024P384PairwiseSecretSync => {
            EnvelopeView::MlKem1024P384PairwiseSecretSync(
                build_ml_kem_1024_p384_pairwise_envelope_view(
                    MlKem1024P384PairwiseEnvelopeViewOverrides::default(),
                ),
            )
        }
    }
}

/// Optional field overrides for [`build_envelope_product_constructor_params`] and [`build_envelope_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct EnvelopeProductConstructorParamsOverrides {
    /// Optional replacement [`EnvelopeProductFormDescriptor`].
    pub form_descriptor: Option<EnvelopeProductFormDescriptor>,
    /// Optional replacement [`EnvelopeView`].
    pub view: Option<EnvelopeView>,
}

/// Builds valid [`EnvelopeProductConstructorParams`], aligning unspecified `form_descriptor` or `view`.
pub fn build_envelope_product_constructor_params(
    overrides: EnvelopeProductConstructorParamsOverrides,
) -> EnvelopeProductConstructorParams {
    match overrides.view {
        Some(explicit_view) => EnvelopeProductConstructorParams {
            form_descriptor: overrides
                .form_descriptor
                .unwrap_or_else(|| explicit_view.form_descriptor()),
            view: explicit_view,
        },
        None => {
            let form_descriptor = overrides
                .form_descriptor
                .unwrap_or(EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal);
            EnvelopeProductConstructorParams {
                form_descriptor,
                view: default_envelope_view_for_form(form_descriptor),
            }
        }
    }
}

/// Builds a real [`EnvelopeProduct`] via [`EnvelopeProduct::try_new`].
pub fn build_envelope_product(
    overrides: EnvelopeProductConstructorParamsOverrides,
) -> EnvelopeProduct {
    EnvelopeProduct::try_new(build_envelope_product_constructor_params(overrides))
        .expect("built EnvelopeProductConstructorParams satisfy envelope invariants")
}

/// Optional field overrides for [`build_envelope_product_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EnvelopeProductReceiptParamsOverrides {
    /// Optional replacement accepted [`EnvelopeProductFormDescriptor`].
    pub accepted_form: Option<EnvelopeProductFormDescriptor>,
}

/// Builds [`EnvelopeProductReceiptParams`].
pub fn build_envelope_product_receipt_params(
    overrides: EnvelopeProductReceiptParamsOverrides,
) -> EnvelopeProductReceiptParams {
    EnvelopeProductReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal),
    }
}
