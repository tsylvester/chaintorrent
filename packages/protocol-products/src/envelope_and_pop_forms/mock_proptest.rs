//! Multi-sample seeded `proptest` form builders (`arb_*`) for [`EnvelopePublicKeyProduct`] and [`EnvelopeSecretKeyProduct`] covering every closed `*FormDescriptor` variant, boundary extreme, and seeded interior range.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use proptest::collection;
use proptest::prelude::{Just, Strategy, any};
use proptest::prop_oneof;
use proptest::strategy::Union;

use crate::credential_forms::{
    BLS12_381_EIP2537_G1_BYTES, BLS12_381_EIP2537_G2_BYTES, BN254_EIP196_G1_BYTES,
    BN254_EIP197_G2_BYTES, EIP2537_FP_WORD_BYTES, EIP2537_FP_ZERO_PAD_BYTES, PAIRING_SCALAR_BYTES,
};
use crate::deployment_identity::arb_compatibility_suite_id;
use crate::key_commitment::{
    ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES, PqKeyCommitmentFormDescriptor,
    PqKeyCommitmentStrategy, arb_pq_key_commitment_for_form,
};

use super::interface::{
    DistinctScalarBytesPair, DistinctScalarPairStrategy, EnvelopePublicKeyFormDescriptor,
    EnvelopeSecretKeyFormDescriptor, FIPS203_ML_KEM_1024_DECAPSULATION_KEY_BYTES,
    FIPS203_ML_KEM_1024_ENCAPSULATION_KEY_BYTES, FIPS203_ML_KEM_1024_POLY_VECTOR_BYTES,
    FIPS203_ML_KEM_FIELD_MODULUS_Q, FixedBytesStrategy, MAX_MLWE_PUBLIC_VECTOR_TB_BYTES,
    MAX_MLWE_SECRET_KEY_BYTES, MIN_MLWE_PUBLIC_VECTOR_TB_BYTES, MIN_MLWE_SECRET_KEY_BYTES,
    MLWE_MATRIX_SEED_B_BYTES, P384_SECRET_SCALAR_BYTES, RawBytesStrategy,
    SEC1_UNCOMPRESSED_POINT_TAG, SecretWrapperStrategy,
};
use super::interface_error::{EnvelopePublicKeyProductStrategy, EnvelopeSecretKeyProductStrategy};
use super::interface_keys_and_pop::{
    AlternativeDPublicKeyView, AlternativeDSecretKeyView, ElGamalBls12_381PublicKeyView,
    ElGamalBn254PublicKeyView, ElGamalRecipientSecretKeyView, EnvelopePublicKeyProduct,
    EnvelopePublicKeyProductConstructorParams, EnvelopePublicKeyView, EnvelopeSecretKeyProduct,
    EnvelopeSecretKeyProductConstructorParams, EnvelopeSecretKeyView,
    MlKem1024P384PairwisePublicKeyView, MlKem1024P384PairwiseSecretKeyView,
    MlKem1024PairwisePublicKeyView, MlKem1024PairwiseSecretKeyView, MlweEnvelopePublicKeyView,
    MlweEnvelopeSecretKeyView,
};
use super::mock::{
    canonical_eip2537_g1_bytes, canonical_eip2537_g2_bytes, canonical_fips203_ek_bytes,
    canonical_p384_sec1_uncompressed_bytes, pack_fips203_coeff_pair,
};
use super::mock_secret_key::{wrap_ephemeral_pairing_secret, wrap_recipient_envelope_secret};

pub(super) fn arb_non_zero_fixed_bytes<const N: usize>() -> FixedBytesStrategy<N> {
    let mut low_extreme = [0_u8; N];
    if let Some(last) = low_extreme.last_mut() {
        *last = 1_u8;
    }
    let mut high_bit_extreme = [0_u8; N];
    if let Some(first) = high_bit_extreme.first_mut() {
        *first = 0x80_u8;
    }
    let max_extreme = [u8::MAX; N];
    let interior = (0_usize..N, 1_u8..=u8::MAX, collection::vec(any::<u8>(), N)).prop_map(
        |(non_zero_idx, non_zero_byte, raw)| {
            let mut arr = [0_u8; N];
            arr.copy_from_slice(&raw);
            arr[non_zero_idx] = non_zero_byte;
            arr
        },
    );
    prop_oneof![
        Just(low_extreme),
        Just(high_bit_extreme),
        Just(max_extreme),
        interior,
    ]
    .boxed()
}

pub(super) fn arb_non_zero_bounded_vec(min_len: usize, max_len: usize) -> RawBytesStrategy {
    let len_strategy = if min_len == max_len {
        Just(min_len).boxed()
    } else {
        let min_plus_one = (min_len + 1).min(max_len);
        let max_minus_one = max_len.saturating_sub(1).max(min_len);
        prop_oneof![
            Just(min_len),
            Just(min_plus_one),
            Just(max_minus_one),
            Just(max_len),
            min_len..=max_len,
        ]
        .boxed()
    };
    (
        len_strategy,
        any::<u8>(),
        any::<usize>(),
        1_u8..=u8::MAX,
        collection::vec(any::<u8>(), 1..=32),
    )
        .prop_map(|(len, fill_byte, pos_seed, non_zero_byte, prefix)| {
            let mut out = vec![fill_byte; len];
            let overlay = prefix.len().min(len);
            out[..overlay].copy_from_slice(&prefix[..overlay]);
            out[pos_seed % len] = non_zero_byte;
            out
        })
        .boxed()
}

pub(super) fn arb_eip2537_g1_bytes() -> FixedBytesStrategy<BLS12_381_EIP2537_G1_BYTES> {
    let low_extreme = canonical_eip2537_g1_bytes(1_u8);
    let high_extreme = canonical_eip2537_g1_bytes(u8::MAX);
    let interior = (
        1_u8..=u8::MAX,
        collection::vec(any::<u8>(), BLS12_381_EIP2537_G1_BYTES),
    )
        .prop_map(|(non_zero, raw)| {
            let mut arr = [0_u8; BLS12_381_EIP2537_G1_BYTES];
            arr.copy_from_slice(&raw);
            for word in arr.as_chunks_mut::<EIP2537_FP_WORD_BYTES>().0 {
                word[..EIP2537_FP_ZERO_PAD_BYTES].fill(0);
            }
            arr[EIP2537_FP_WORD_BYTES - 1] = non_zero;
            arr
        });
    prop_oneof![Just(low_extreme), Just(high_extreme), interior].boxed()
}

pub(super) fn arb_eip2537_g2_bytes() -> FixedBytesStrategy<BLS12_381_EIP2537_G2_BYTES> {
    let low_extreme = canonical_eip2537_g2_bytes(1_u8);
    let high_extreme = canonical_eip2537_g2_bytes(u8::MAX);
    let interior = (
        1_u8..=u8::MAX,
        collection::vec(any::<u8>(), BLS12_381_EIP2537_G2_BYTES),
    )
        .prop_map(|(non_zero, raw)| {
            let mut arr = [0_u8; BLS12_381_EIP2537_G2_BYTES];
            arr.copy_from_slice(&raw);
            for word in arr.as_chunks_mut::<EIP2537_FP_WORD_BYTES>().0 {
                word[..EIP2537_FP_ZERO_PAD_BYTES].fill(0);
            }
            arr[EIP2537_FP_WORD_BYTES - 1] = non_zero;
            arr
        });
    prop_oneof![Just(low_extreme), Just(high_extreme), interior].boxed()
}

pub(super) fn arb_fips203_ek_bytes() -> RawBytesStrategy {
    let low_extreme = canonical_fips203_ek_bytes(1_u16, 1_u8);
    let high_extreme = canonical_fips203_ek_bytes(FIPS203_ML_KEM_FIELD_MODULUS_Q - 1, u8::MAX);
    let interior = (
        1_u16..FIPS203_ML_KEM_FIELD_MODULUS_Q,
        0_u16..FIPS203_ML_KEM_FIELD_MODULUS_Q,
        arb_non_zero_fixed_bytes::<32>(),
    )
        .prop_map(|(base_c0, base_c1, rho_seed)| {
            let mut out = Vec::with_capacity(FIPS203_ML_KEM_1024_ENCAPSULATION_KEY_BYTES);
            for idx in 0..(FIPS203_ML_KEM_1024_POLY_VECTOR_BYTES / 3) {
                let step = u16::try_from(idx % 64).expect("64 fits in u16");
                let c0 = if idx == 0 {
                    base_c0
                } else {
                    (base_c0 + step) % FIPS203_ML_KEM_FIELD_MODULUS_Q
                };
                let c1 = (base_c1 + step) % FIPS203_ML_KEM_FIELD_MODULUS_Q;
                out.extend_from_slice(&pack_fips203_coeff_pair(c0, c1));
            }
            out.extend_from_slice(&rho_seed);
            out
        });
    prop_oneof![Just(low_extreme), Just(high_extreme), interior].boxed()
}

pub(super) fn arb_p384_sec1_bytes() -> RawBytesStrategy {
    let low_extreme = canonical_p384_sec1_uncompressed_bytes(1_u8, 1_u8);
    let high_extreme = canonical_p384_sec1_uncompressed_bytes(u8::MAX, u8::MAX);
    let interior = (
        arb_non_zero_fixed_bytes::<P384_SECRET_SCALAR_BYTES>(),
        arb_non_zero_fixed_bytes::<P384_SECRET_SCALAR_BYTES>(),
    )
        .prop_map(|(coord_x, coord_y)| {
            let mut out = Vec::with_capacity(ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES);
            out.push(SEC1_UNCOMPRESSED_POINT_TAG);
            out.extend_from_slice(&coord_x);
            out.extend_from_slice(&coord_y);
            out
        });
    prop_oneof![Just(low_extreme), Just(high_extreme), interior].boxed()
}

pub(super) fn arb_initial_pq_anchor() -> PqKeyCommitmentStrategy {
    arb_pq_key_commitment_for_form(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor)
}

pub(super) fn arb_distinct_scalar_pair() -> DistinctScalarPairStrategy {
    (
        arb_non_zero_fixed_bytes::<PAIRING_SCALAR_BYTES>(),
        arb_non_zero_fixed_bytes::<PAIRING_SCALAR_BYTES>(),
    )
        .prop_map(|(first, candidate_second)| {
            let mut second = candidate_second;
            if second == first {
                second[0] = second[0].wrapping_add(1);
                if second == [0_u8; PAIRING_SCALAR_BYTES] {
                    second[0] = 1_u8;
                }
            }
            DistinctScalarBytesPair { first, second }
        })
        .boxed()
}

fn arb_recipient_secret_wrapper(min_len: usize, max_len: usize) -> SecretWrapperStrategy {
    arb_non_zero_bounded_vec(min_len, max_len)
        .prop_map(wrap_recipient_envelope_secret)
        .boxed()
}

pub(super) fn arb_ephemeral_pairing_secret_wrapper(
    min_len: usize,
    max_len: usize,
) -> SecretWrapperStrategy {
    arb_non_zero_bounded_vec(min_len, max_len)
        .prop_map(wrap_ephemeral_pairing_secret)
        .boxed()
}

/// Multi-sample seeded `proptest` form builder for [`EnvelopePublicKeyProduct`] under `form_descriptor`.
pub fn arb_envelope_public_key_product_for_form(
    form_descriptor: EnvelopePublicKeyFormDescriptor,
) -> EnvelopePublicKeyProductStrategy {
    match form_descriptor {
        EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient
        | EnvelopePublicKeyFormDescriptor::ModuleLweCat3Recipient => (
            arb_compatibility_suite_id(),
            arb_non_zero_fixed_bytes::<MLWE_MATRIX_SEED_B_BYTES>(),
            arb_non_zero_bounded_vec(
                MIN_MLWE_PUBLIC_VECTOR_TB_BYTES,
                MAX_MLWE_PUBLIC_VECTOR_TB_BYTES,
            ),
        )
            .prop_map(move |(suite_id, matrix_seed_b, public_vector_t_b)| {
                let inner = MlweEnvelopePublicKeyView {
                    suite_id,
                    matrix_seed_b,
                    public_vector_t_b,
                };
                let view =
                    if form_descriptor == EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient {
                        EnvelopePublicKeyView::ModuleLweCat5Recipient(inner)
                    } else {
                        EnvelopePublicKeyView::ModuleLweCat3Recipient(inner)
                    };
                EnvelopePublicKeyProduct::try_new(EnvelopePublicKeyProductConstructorParams {
                    form_descriptor,
                    view,
                })
                .expect("seeded Module-LWE recipient public key encodes validly")
            })
            .boxed(),
        EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient => (
            arb_compatibility_suite_id(),
            arb_eip2537_g1_bytes(),
            arb_eip2537_g2_bytes(),
        )
            .prop_map(move |(suite_id, pk1_g1, pk2_g2)| {
                EnvelopePublicKeyProduct::try_new(EnvelopePublicKeyProductConstructorParams {
                    form_descriptor,
                    view: EnvelopePublicKeyView::ElGamalBls12_381Recipient(
                        ElGamalBls12_381PublicKeyView {
                            suite_id,
                            pk1_g1,
                            pk2_g2,
                        },
                    ),
                })
                .expect("seeded BLS12-381 ElGamal public key encodes validly")
            })
            .boxed(),
        EnvelopePublicKeyFormDescriptor::ElGamalBn254Recipient => (
            arb_compatibility_suite_id(),
            arb_non_zero_fixed_bytes::<BN254_EIP196_G1_BYTES>(),
            arb_non_zero_fixed_bytes::<BN254_EIP197_G2_BYTES>(),
        )
            .prop_map(move |(suite_id, pk1_g1, pk2_g2)| {
                EnvelopePublicKeyProduct::try_new(EnvelopePublicKeyProductConstructorParams {
                    form_descriptor,
                    view: EnvelopePublicKeyView::ElGamalBn254Recipient(ElGamalBn254PublicKeyView {
                        suite_id,
                        pk1_g1,
                        pk2_g2,
                    }),
                })
                .expect("seeded BN254 ElGamal public key encodes validly")
            })
            .boxed(),
        EnvelopePublicKeyFormDescriptor::AlternativeDDualRecipient => (
            arb_compatibility_suite_id(),
            arb_non_zero_fixed_bytes::<MLWE_MATRIX_SEED_B_BYTES>(),
            arb_non_zero_bounded_vec(
                MIN_MLWE_PUBLIC_VECTOR_TB_BYTES,
                MAX_MLWE_PUBLIC_VECTOR_TB_BYTES,
            ),
            arb_eip2537_g1_bytes(),
            arb_eip2537_g2_bytes(),
        )
            .prop_map(
                move |(suite_id, matrix_seed_b, public_vector_t_b, pk1_g1, pk2_g2)| {
                    EnvelopePublicKeyProduct::try_new(EnvelopePublicKeyProductConstructorParams {
                        form_descriptor,
                        view: EnvelopePublicKeyView::AlternativeDDualRecipient(
                            AlternativeDPublicKeyView {
                                suite_id,
                                matrix_seed_b,
                                public_vector_t_b,
                                pk1_g1,
                                pk2_g2,
                            },
                        ),
                    })
                    .expect("seeded Alternative D public key encodes validly")
                },
            )
            .boxed(),
        EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral => {
            (arb_initial_pq_anchor(), arb_fips203_ek_bytes())
                .prop_map(move |(reader_pq_key_commitment, encapsulation_key_ek)| {
                    EnvelopePublicKeyProduct::try_new(EnvelopePublicKeyProductConstructorParams {
                        form_descriptor,
                        view: EnvelopePublicKeyView::MlKem1024PairwiseEphemeral(
                            MlKem1024PairwisePublicKeyView {
                                reader_pq_key_commitment,
                                encapsulation_key_ek,
                            },
                        ),
                    })
                    .expect("seeded MlKem1024PairwiseEphemeral public key encodes validly")
                })
                .boxed()
        }
        EnvelopePublicKeyFormDescriptor::MlKem1024P384PairwiseEphemeral => (
            arb_initial_pq_anchor(),
            arb_fips203_ek_bytes(),
            arb_p384_sec1_bytes(),
        )
            .prop_map(
                move |(reader_pq_key_commitment, encapsulation_key_ek, p384_public_key_sec1)| {
                    EnvelopePublicKeyProduct::try_new(EnvelopePublicKeyProductConstructorParams {
                        form_descriptor,
                        view: EnvelopePublicKeyView::MlKem1024P384PairwiseEphemeral(
                            MlKem1024P384PairwisePublicKeyView {
                                reader_pq_key_commitment,
                                encapsulation_key_ek,
                                p384_public_key_sec1,
                            },
                        ),
                    })
                    .expect("seeded MlKem1024P384PairwiseEphemeral public key encodes validly")
                },
            )
            .boxed(),
    }
}

/// Multi-sample seeded `proptest` form builder covering every closed [`EnvelopePublicKeyFormDescriptor`] variant.
pub fn arb_envelope_public_key_product() -> EnvelopePublicKeyProductStrategy {
    let arms: Vec<EnvelopePublicKeyProductStrategy> = EnvelopePublicKeyFormDescriptor::ALL
        .into_iter()
        .map(arb_envelope_public_key_product_for_form)
        .collect();
    Union::new(arms).boxed()
}

/// Multi-sample seeded `proptest` form builder for [`EnvelopeSecretKeyProduct`] under `form_descriptor`.
pub fn arb_envelope_secret_key_product_for_form(
    form_descriptor: EnvelopeSecretKeyFormDescriptor,
) -> EnvelopeSecretKeyProductStrategy {
    match form_descriptor {
        EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient
        | EnvelopeSecretKeyFormDescriptor::ModuleLweCat3Recipient => (
            arb_compatibility_suite_id(),
            arb_recipient_secret_wrapper(MIN_MLWE_SECRET_KEY_BYTES, MAX_MLWE_SECRET_KEY_BYTES),
        )
            .prop_map(move |(suite_id, short_secret_s_b)| {
                let inner = MlweEnvelopeSecretKeyView {
                    suite_id,
                    short_secret_s_b,
                };
                let view =
                    if form_descriptor == EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient {
                        EnvelopeSecretKeyView::ModuleLweCat5Recipient(inner)
                    } else {
                        EnvelopeSecretKeyView::ModuleLweCat3Recipient(inner)
                    };
                EnvelopeSecretKeyProduct::try_new(EnvelopeSecretKeyProductConstructorParams {
                    form_descriptor,
                    view,
                })
                .expect("seeded Module-LWE recipient secret key encodes validly")
            })
            .boxed(),
        EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient
        | EnvelopeSecretKeyFormDescriptor::ElGamalBn254Recipient => {
            (arb_compatibility_suite_id(), arb_distinct_scalar_pair())
                .prop_map(move |(suite_id, pair)| {
                    let inner = ElGamalRecipientSecretKeyView {
                        suite_id,
                        scalar_x: wrap_recipient_envelope_secret(pair.first.to_vec()),
                        scalar_y: wrap_recipient_envelope_secret(pair.second.to_vec()),
                    };
                    let view = if form_descriptor
                        == EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient
                    {
                        EnvelopeSecretKeyView::ElGamalBls12_381Recipient(inner)
                    } else {
                        EnvelopeSecretKeyView::ElGamalBn254Recipient(inner)
                    };
                    EnvelopeSecretKeyProduct::try_new(EnvelopeSecretKeyProductConstructorParams {
                        form_descriptor,
                        view,
                    })
                    .expect("seeded ElGamal recipient secret key encodes validly")
                })
                .boxed()
        }
        EnvelopeSecretKeyFormDescriptor::AlternativeDDualRecipient => (
            arb_compatibility_suite_id(),
            arb_recipient_secret_wrapper(MIN_MLWE_SECRET_KEY_BYTES, MAX_MLWE_SECRET_KEY_BYTES),
            arb_distinct_scalar_pair(),
        )
            .prop_map(move |(suite_id, short_secret_s_b, pair)| {
                EnvelopeSecretKeyProduct::try_new(EnvelopeSecretKeyProductConstructorParams {
                    form_descriptor,
                    view: EnvelopeSecretKeyView::AlternativeDDualRecipient(
                        AlternativeDSecretKeyView {
                            suite_id,
                            short_secret_s_b,
                            scalar_x: wrap_recipient_envelope_secret(pair.first.to_vec()),
                            scalar_y: wrap_recipient_envelope_secret(pair.second.to_vec()),
                        },
                    ),
                })
                .expect("seeded Alternative D secret key encodes validly")
            })
            .boxed(),
        EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral => (
            arb_initial_pq_anchor(),
            arb_ephemeral_pairing_secret_wrapper(
                FIPS203_ML_KEM_1024_DECAPSULATION_KEY_BYTES,
                FIPS203_ML_KEM_1024_DECAPSULATION_KEY_BYTES,
            ),
        )
            .prop_map(move |(reader_pq_key_commitment, decapsulation_key_dk)| {
                EnvelopeSecretKeyProduct::try_new(EnvelopeSecretKeyProductConstructorParams {
                    form_descriptor,
                    view: EnvelopeSecretKeyView::MlKem1024PairwiseEphemeral(
                        MlKem1024PairwiseSecretKeyView {
                            reader_pq_key_commitment,
                            decapsulation_key_dk,
                        },
                    ),
                })
                .expect("seeded MlKem1024PairwiseEphemeral secret key encodes validly")
            })
            .boxed(),
        EnvelopeSecretKeyFormDescriptor::MlKem1024P384PairwiseEphemeral => (
            arb_initial_pq_anchor(),
            arb_ephemeral_pairing_secret_wrapper(
                FIPS203_ML_KEM_1024_DECAPSULATION_KEY_BYTES,
                FIPS203_ML_KEM_1024_DECAPSULATION_KEY_BYTES,
            ),
            arb_ephemeral_pairing_secret_wrapper(
                P384_SECRET_SCALAR_BYTES,
                P384_SECRET_SCALAR_BYTES,
            ),
        )
            .prop_map(
                move |(reader_pq_key_commitment, decapsulation_key_dk, p384_secret_scalar)| {
                    EnvelopeSecretKeyProduct::try_new(EnvelopeSecretKeyProductConstructorParams {
                        form_descriptor,
                        view: EnvelopeSecretKeyView::MlKem1024P384PairwiseEphemeral(
                            MlKem1024P384PairwiseSecretKeyView {
                                reader_pq_key_commitment,
                                decapsulation_key_dk,
                                p384_secret_scalar,
                            },
                        ),
                    })
                    .expect("seeded MlKem1024P384PairwiseEphemeral secret key encodes validly")
                },
            )
            .boxed(),
    }
}

/// Multi-sample seeded `proptest` form builder covering every closed [`EnvelopeSecretKeyFormDescriptor`] variant.
pub fn arb_envelope_secret_key_product() -> EnvelopeSecretKeyProductStrategy {
    let arms: Vec<EnvelopeSecretKeyProductStrategy> = EnvelopeSecretKeyFormDescriptor::ALL
        .into_iter()
        .map(arb_envelope_secret_key_product_for_form)
        .collect();
    Union::new(arms).boxed()
}
