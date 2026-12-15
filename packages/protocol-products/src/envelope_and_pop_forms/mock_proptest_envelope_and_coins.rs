//! Multi-sample seeded `proptest` form builders (`arb_envelope_product_for_form`, `arb_envelope_product`) for [`EnvelopeProduct`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use proptest::prelude::Strategy;
use proptest::strategy::Union;

use crate::credential_forms::{BN254_EIP196_G1_BYTES, BN254_EIP197_G2_BYTES, CredentialForm};
use crate::deployment_identity::{BYTES64_IDENTIFIER_BYTES, arb_parameter_set_digest};
use crate::key_commitment::{
    InitialPqKeyCommitmentView, PqKeyCommitment, PqKeyCommitmentConstructorParams,
    PqKeyCommitmentFormDescriptor, PqKeyCommitmentView, SignatureSchemeId,
};

use super::interface::{
    AES_256_GCM_NONCE_BYTES, EnvelopeProductFormDescriptor, FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES,
    MAX_MLWE_ENVELOPE_CT_KEM_BYTES, MAX_MLWE_ENVELOPE_CT_PAY_BYTES,
    MAX_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES, MIN_MLWE_ENVELOPE_CT_KEM_BYTES,
    MIN_MLWE_ENVELOPE_CT_PAY_BYTES, MIN_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES,
    PairwiseSyncHeaderSample, PairwiseSyncHeaderStrategy,
};
use super::interface_envelope_and_error::{
    AlternativeDEnvelopeView, ElGamalBls12_381EnvelopeView, ElGamalBn254EnvelopeView,
    EnvelopeProduct, EnvelopeProductConstructorParams, EnvelopeView,
    MlKem1024P384PairwiseEnvelopeView, MlKem1024PairwiseEnvelopeView, MlweCredentialEnvelopeView,
};
use super::interface_error::EnvelopeProductStrategy;
use super::mock_proptest::{
    arb_eip2537_g1_bytes, arb_eip2537_g2_bytes, arb_non_zero_bounded_vec, arb_non_zero_fixed_bytes,
    arb_p384_sec1_bytes,
};

fn arb_pairwise_sync_header() -> PairwiseSyncHeaderStrategy {
    (
        arb_non_zero_fixed_bytes::<BYTES64_IDENTIFIER_BYTES>(),
        arb_non_zero_fixed_bytes::<BYTES64_IDENTIFIER_BYTES>(),
        arb_non_zero_fixed_bytes::<BYTES64_IDENTIFIER_BYTES>(),
    )
        .prop_map(|(root_bytes, candidate_reader, transcript_digest)| {
            let mut reader_bytes = candidate_reader;
            if reader_bytes == root_bytes {
                reader_bytes[0] = reader_bytes[0].wrapping_add(1);
                if reader_bytes == [0_u8; BYTES64_IDENTIFIER_BYTES] {
                    reader_bytes[0] = 1_u8;
                }
            }
            let root_pq_key_commitment =
                PqKeyCommitment::try_new(PqKeyCommitmentConstructorParams {
                    form_descriptor: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                    view: PqKeyCommitmentView::InitialAnchor(InitialPqKeyCommitmentView {
                        scheme_id: SignatureSchemeId::MlDsa87,
                        commitment: root_bytes,
                    }),
                })
                .expect("non-zero initial root PqKeyCommitment encodes validly");
            let reader_pq_key_commitment =
                PqKeyCommitment::try_new(PqKeyCommitmentConstructorParams {
                    form_descriptor: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                    view: PqKeyCommitmentView::InitialAnchor(InitialPqKeyCommitmentView {
                        scheme_id: SignatureSchemeId::MlDsa87,
                        commitment: reader_bytes,
                    }),
                })
                .expect("distinct non-zero initial reader PqKeyCommitment encodes validly");
            PairwiseSyncHeaderSample {
                root_pq_key_commitment,
                reader_pq_key_commitment,
                transcript_digest,
            }
        })
        .boxed()
}

/// Multi-sample seeded `proptest` form builder for [`EnvelopeProduct`] under `form_descriptor`.
pub fn arb_envelope_product_for_form(
    form_descriptor: EnvelopeProductFormDescriptor,
) -> EnvelopeProductStrategy {
    match form_descriptor {
        EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe
        | EnvelopeProductFormDescriptor::C12MpCat3AssetMlwe => (
            arb_parameter_set_digest(),
            arb_non_zero_fixed_bytes::<BYTES64_IDENTIFIER_BYTES>(),
            arb_non_zero_bounded_vec(
                MIN_MLWE_ENVELOPE_CT_KEM_BYTES,
                MAX_MLWE_ENVELOPE_CT_KEM_BYTES,
            ),
            arb_non_zero_bounded_vec(
                MIN_MLWE_ENVELOPE_CT_PAY_BYTES,
                MAX_MLWE_ENVELOPE_CT_PAY_BYTES,
            ),
        )
            .prop_map(
                move |(
                    parameter_set_digest,
                    recipient_public_key_digest,
                    kem_ciphertext_ct_kem,
                    payload_stream_ct_pay,
                )| {
                    let inner = MlweCredentialEnvelopeView {
                        parameter_set_digest,
                        recipient_public_key_digest,
                        kem_ciphertext_ct_kem,
                        payload_stream_ct_pay,
                    };
                    let view =
                        if form_descriptor == EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe {
                            EnvelopeView::C12MpCat5AssetMlwe(inner)
                        } else {
                            EnvelopeView::C12MpCat3AssetMlwe(inner)
                        };
                    EnvelopeProduct::try_new(EnvelopeProductConstructorParams {
                        form_descriptor,
                        view,
                    })
                    .expect("seeded C12-MP Module-LWE envelope encodes validly")
                },
            )
            .boxed(),
        EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal
        | EnvelopeProductFormDescriptor::BonehBoyenBls12_381EntitlementElGamal => {
            let credential_form = if form_descriptor
                == EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal
            {
                CredentialForm::BonehBoyenBls12_381Asset
            } else {
                CredentialForm::BonehBoyenBls12_381Entitlement
            };
            (
                arb_parameter_set_digest(),
                arb_non_zero_fixed_bytes::<BYTES64_IDENTIFIER_BYTES>(),
                arb_eip2537_g1_bytes(),
                arb_eip2537_g1_bytes(),
                arb_eip2537_g2_bytes(),
                arb_eip2537_g2_bytes(),
            )
                .prop_map(
                    move |(
                        parameter_set_digest,
                        recipient_public_key_digest,
                        c1_g1,
                        c2_g1,
                        d1_g2,
                        d2_g2,
                    )| {
                        let inner = ElGamalBls12_381EnvelopeView {
                            credential_form,
                            parameter_set_digest,
                            recipient_public_key_digest,
                            c1_g1,
                            c2_g1,
                            d1_g2,
                            d2_g2,
                        };
                        let view = if form_descriptor
                            == EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal
                        {
                            EnvelopeView::BonehBoyenBls12_381AssetElGamal(inner)
                        } else {
                            EnvelopeView::BonehBoyenBls12_381EntitlementElGamal(inner)
                        };
                        EnvelopeProduct::try_new(EnvelopeProductConstructorParams {
                            form_descriptor,
                            view,
                        })
                        .expect("seeded BLS12-381 ElGamal envelope encodes validly")
                    },
                )
                .boxed()
        }
        EnvelopeProductFormDescriptor::BonehBoyenBn254AssetElGamal
        | EnvelopeProductFormDescriptor::BonehBoyenBn254EntitlementElGamal => {
            let credential_form =
                if form_descriptor == EnvelopeProductFormDescriptor::BonehBoyenBn254AssetElGamal {
                    CredentialForm::BonehBoyenBn254Asset
                } else {
                    CredentialForm::BonehBoyenBn254Entitlement
                };
            (
                arb_parameter_set_digest(),
                arb_non_zero_fixed_bytes::<BYTES64_IDENTIFIER_BYTES>(),
                arb_non_zero_fixed_bytes::<BN254_EIP196_G1_BYTES>(),
                arb_non_zero_fixed_bytes::<BN254_EIP196_G1_BYTES>(),
                arb_non_zero_fixed_bytes::<BN254_EIP197_G2_BYTES>(),
                arb_non_zero_fixed_bytes::<BN254_EIP197_G2_BYTES>(),
            )
                .prop_map(
                    move |(
                        parameter_set_digest,
                        recipient_public_key_digest,
                        c1_g1,
                        c2_g1,
                        d1_g2,
                        d2_g2,
                    )| {
                        let inner = ElGamalBn254EnvelopeView {
                            credential_form,
                            parameter_set_digest,
                            recipient_public_key_digest,
                            c1_g1,
                            c2_g1,
                            d1_g2,
                            d2_g2,
                        };
                        let view = if form_descriptor
                            == EnvelopeProductFormDescriptor::BonehBoyenBn254AssetElGamal
                        {
                            EnvelopeView::BonehBoyenBn254AssetElGamal(inner)
                        } else {
                            EnvelopeView::BonehBoyenBn254EntitlementElGamal(inner)
                        };
                        EnvelopeProduct::try_new(EnvelopeProductConstructorParams {
                            form_descriptor,
                            view,
                        })
                        .expect("seeded BN254 ElGamal envelope encodes validly")
                    },
                )
                .boxed()
        }
        EnvelopeProductFormDescriptor::AlternativeDDualEntitlement => (
            arb_parameter_set_digest(),
            arb_non_zero_fixed_bytes::<BYTES64_IDENTIFIER_BYTES>(),
            arb_non_zero_bounded_vec(
                MIN_MLWE_ENVELOPE_CT_KEM_BYTES,
                MAX_MLWE_ENVELOPE_CT_KEM_BYTES,
            ),
            arb_non_zero_bounded_vec(
                MIN_MLWE_ENVELOPE_CT_PAY_BYTES,
                MAX_MLWE_ENVELOPE_CT_PAY_BYTES,
            ),
            arb_eip2537_g1_bytes(),
            arb_eip2537_g1_bytes(),
            arb_eip2537_g2_bytes(),
            arb_eip2537_g2_bytes(),
        )
            .prop_map(
                move |(
                    parameter_set_digest,
                    recipient_public_key_digest,
                    kem_ciphertext_ct_kem,
                    payload_stream_ct_pay,
                    c1_g1,
                    c2_g1,
                    d1_g2,
                    d2_g2,
                )| {
                    EnvelopeProduct::try_new(EnvelopeProductConstructorParams {
                        form_descriptor,
                        view: EnvelopeView::AlternativeDDualEntitlement(AlternativeDEnvelopeView {
                            parameter_set_digest,
                            recipient_public_key_digest,
                            kem_ciphertext_ct_kem,
                            payload_stream_ct_pay,
                            c1_g1,
                            c2_g1,
                            d1_g2,
                            d2_g2,
                        }),
                    })
                    .expect("seeded Alternative D envelope encodes validly")
                },
            )
            .boxed(),
        EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync => (
            arb_pairwise_sync_header(),
            arb_non_zero_bounded_vec(
                FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES,
                FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES,
            ),
            arb_non_zero_fixed_bytes::<AES_256_GCM_NONCE_BYTES>(),
            arb_non_zero_bounded_vec(
                MIN_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES,
                MAX_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES,
            ),
        )
            .prop_map(
                move |(
                    hdr,
                    mlkem_ciphertext_ct,
                    aes_gcm_nonce,
                    wrapped_envelope_secrets_ciphertext,
                )| {
                    EnvelopeProduct::try_new(EnvelopeProductConstructorParams {
                        form_descriptor,
                        view: EnvelopeView::MlKem1024PairwiseSecretSync(
                            MlKem1024PairwiseEnvelopeView {
                                root_pq_key_commitment: hdr.root_pq_key_commitment,
                                reader_pq_key_commitment: hdr.reader_pq_key_commitment,
                                transcript_digest: hdr.transcript_digest,
                                mlkem_ciphertext_ct,
                                aes_gcm_nonce,
                                wrapped_envelope_secrets_ciphertext,
                            },
                        ),
                    })
                    .expect("seeded MlKem1024PairwiseSecretSync envelope encodes validly")
                },
            )
            .boxed(),
        EnvelopeProductFormDescriptor::MlKem1024P384PairwiseSecretSync => (
            arb_pairwise_sync_header(),
            arb_non_zero_bounded_vec(
                FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES,
                FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES,
            ),
            arb_p384_sec1_bytes(),
            arb_non_zero_fixed_bytes::<AES_256_GCM_NONCE_BYTES>(),
            arb_non_zero_bounded_vec(
                MIN_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES,
                MAX_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES,
            ),
        )
            .prop_map(
                move |(
                    hdr,
                    mlkem_ciphertext_ct,
                    p384_ephemeral_public_key_sec1,
                    aes_gcm_nonce,
                    wrapped_envelope_secrets_ciphertext,
                )| {
                    EnvelopeProduct::try_new(EnvelopeProductConstructorParams {
                        form_descriptor,
                        view: EnvelopeView::MlKem1024P384PairwiseSecretSync(
                            MlKem1024P384PairwiseEnvelopeView {
                                root_pq_key_commitment: hdr.root_pq_key_commitment,
                                reader_pq_key_commitment: hdr.reader_pq_key_commitment,
                                transcript_digest: hdr.transcript_digest,
                                mlkem_ciphertext_ct,
                                p384_ephemeral_public_key_sec1,
                                aes_gcm_nonce,
                                wrapped_envelope_secrets_ciphertext,
                            },
                        ),
                    })
                    .expect("seeded MlKem1024P384PairwiseSecretSync envelope encodes validly")
                },
            )
            .boxed(),
    }
}

/// Multi-sample seeded `proptest` form builder covering every closed [`EnvelopeProductFormDescriptor`] variant.
pub fn arb_envelope_product() -> EnvelopeProductStrategy {
    let arms: Vec<EnvelopeProductStrategy> = EnvelopeProductFormDescriptor::ALL
        .into_iter()
        .map(arb_envelope_product_for_form)
        .collect();
    Union::new(arms).boxed()
}
