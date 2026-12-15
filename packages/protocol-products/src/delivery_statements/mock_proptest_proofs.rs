//! Multi-sample seeded `proptest` form builders for [`DeliveryProofProduct`] and relational [`RelatedDeliveryStatementProofPair`] pairs across all `12` proof forms and `16` statement forms with zero unboxed `prop_flat_map` nesting.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use proptest::collection;
use proptest::prelude::{BoxedStrategy, Just, Strategy, any};
use proptest::prop_oneof;
use proptest::strategy::Union;

use crate::credential_forms::{BN254_EIP197_G2_BYTES, PAIRING_SCALAR_BYTES};
use crate::deployment_identity::BYTES64_IDENTIFIER_BYTES;

use super::interface::{
    BLS12_381_SCALAR_MODULUS_BE, BN254_BASE_FIELD_MODULUS_BE, BN254_SCALAR_MODULUS_BE,
    Bn254G2MessagesStrategy, DeliveryProofFormDescriptor, DeliveryPurpose,
    DeliveryStatementFormDescriptor, FixedBytesStrategy, Lnp22RoundDigestsStrategy,
    MAX_LNP22_REGIME_A_PROOF_BYTES, MAX_LNP22_REGIME_B_PROOF_BYTES, MIN_LNP22_REGIME_A_PROOF_BYTES,
    MIN_LNP22_REGIME_B_PROOF_BYTES, MintScalarsStrategy, RawBytesStrategy, TransferScalarsStrategy,
    VerifierForm,
};
use super::interface_error::{
    DeliveryProofProductStrategy, RelatedDeliveryStatementProofPair,
    RelatedDeliveryStatementProofPairStrategy,
};
use super::interface_products::{
    AlternativeDConjunctiveMintProofView, AlternativeDConjunctiveTransferProofView,
    DeliveryProofConstructorParams, DeliveryProofProduct, DeliveryProofView, Lnp22VeProofView,
    SchnorrBn254G2FirstMessageMintProofView, SchnorrBn254G2FirstMessageTransferProofView,
    SchnorrG2DirectMintProofView, SchnorrG2DirectTransferProofView,
};
use super::mock_proptest::{arb_non_zero_bounded_vec, arb_non_zero_fixed_bytes};
use super::mock_proptest_statements::arb_statement_for_form_purpose_and_t3;

fn subtract_one_be<const N: usize>(modulus: [u8; N]) -> [u8; N] {
    let mut out = modulus;
    for byte in out.iter_mut().rev() {
        if *byte > 0 {
            *byte -= 1;
            break;
        }
        *byte = u8::MAX;
    }
    out
}

fn reduce_non_zero_below_modulus(
    mut candidate: [u8; PAIRING_SCALAR_BYTES],
    modulus: [u8; PAIRING_SCALAR_BYTES],
) -> [u8; PAIRING_SCALAR_BYTES] {
    if candidate >= modulus {
        candidate[0] %= modulus[0];
    }
    if candidate == [0_u8; PAIRING_SCALAR_BYTES] {
        candidate[PAIRING_SCALAR_BYTES - 1] = 1_u8;
    }
    candidate
}

pub(super) fn arb_reduced_scalar(
    modulus: [u8; PAIRING_SCALAR_BYTES],
) -> FixedBytesStrategy<PAIRING_SCALAR_BYTES> {
    let mut one = [0_u8; PAIRING_SCALAR_BYTES];
    one[PAIRING_SCALAR_BYTES - 1] = 1_u8;
    let max_valid = subtract_one_be(modulus);
    let interior = collection::vec(any::<u8>(), PAIRING_SCALAR_BYTES).prop_map(move |raw| {
        let mut arr = [0_u8; PAIRING_SCALAR_BYTES];
        arr.copy_from_slice(&raw);
        reduce_non_zero_below_modulus(arr, modulus)
    });
    prop_oneof![Just(one), Just(max_valid), interior].boxed()
}

pub(super) fn arb_mint_scalars(modulus: [u8; PAIRING_SCALAR_BYTES]) -> MintScalarsStrategy {
    (
        arb_reduced_scalar(modulus),
        arb_reduced_scalar(modulus),
        arb_reduced_scalar(modulus),
        arb_reduced_scalar(modulus),
        arb_reduced_scalar(modulus),
    )
        .prop_map(|(s0, s1, s2, s3, s4)| [s0, s1, s2, s3, s4])
        .boxed()
}

pub(super) fn arb_transfer_scalars(modulus: [u8; PAIRING_SCALAR_BYTES]) -> TransferScalarsStrategy {
    (
        arb_reduced_scalar(modulus),
        arb_reduced_scalar(modulus),
        arb_reduced_scalar(modulus),
        arb_reduced_scalar(modulus),
        arb_reduced_scalar(modulus),
        arb_reduced_scalar(modulus),
    )
        .prop_map(|(s0, s1, s2, s3, s4, s5)| [s0, s1, s2, s3, s4, s5])
        .boxed()
}

fn arb_bn254_g2_single_message() -> FixedBytesStrategy<BN254_EIP197_G2_BYTES> {
    let max_coord = subtract_one_be(BN254_BASE_FIELD_MODULUS_BE);
    let mut low_extreme = [0_u8; BN254_EIP197_G2_BYTES];
    low_extreme[PAIRING_SCALAR_BYTES - 1] = 1_u8;
    let mut max_extreme = [0_u8; BN254_EIP197_G2_BYTES];
    for word in max_extreme.as_chunks_mut::<PAIRING_SCALAR_BYTES>().0 {
        word.copy_from_slice(&max_coord);
    }
    let interior = (
        0_usize..4_usize,
        1_u8..=u8::MAX,
        collection::vec(any::<u8>(), BN254_EIP197_G2_BYTES),
    )
        .prop_map(|(non_zero_word, non_zero_byte, raw)| {
            let mut arr = [0_u8; BN254_EIP197_G2_BYTES];
            arr.copy_from_slice(&raw);
            for (word_idx, word) in arr
                .as_chunks_mut::<PAIRING_SCALAR_BYTES>()
                .0
                .iter_mut()
                .enumerate()
            {
                if *word >= BN254_BASE_FIELD_MODULUS_BE {
                    word[0] %= BN254_BASE_FIELD_MODULUS_BE[0];
                }
                if word_idx == non_zero_word && *word == [0_u8; PAIRING_SCALAR_BYTES] {
                    word[PAIRING_SCALAR_BYTES - 1] = non_zero_byte;
                }
            }
            arr
        });
    prop_oneof![Just(low_extreme), Just(max_extreme), interior].boxed()
}

pub(super) fn arb_bn254_g2_messages() -> Bn254G2MessagesStrategy {
    (
        arb_bn254_g2_single_message(),
        arb_bn254_g2_single_message(),
        arb_bn254_g2_single_message(),
    )
        .prop_map(|(m0, m1, m2)| [m0, m1, m2])
        .boxed()
}

pub(super) fn arb_lnp22_round_digests() -> Lnp22RoundDigestsStrategy {
    (
        arb_non_zero_fixed_bytes::<BYTES64_IDENTIFIER_BYTES>(),
        arb_non_zero_fixed_bytes::<BYTES64_IDENTIFIER_BYTES>(),
        arb_non_zero_fixed_bytes::<BYTES64_IDENTIFIER_BYTES>(),
        arb_non_zero_fixed_bytes::<BYTES64_IDENTIFIER_BYTES>(),
    )
        .prop_map(|(mut d0, mut d1, mut d2, mut d3)| {
            d0[0] = 0x01;
            d1[0] = 0x02;
            d2[0] = 0x03;
            d3[0] = 0x04;
            [d0, d1, d2, d3]
        })
        .boxed()
}

pub(super) fn arb_abdlop_bytes_for_verifier(verifier_form: VerifierForm) -> RawBytesStrategy {
    let min_bytes = if verifier_form.is_statistically_binding_regime_a() {
        MIN_LNP22_REGIME_A_PROOF_BYTES
    } else {
        MIN_LNP22_REGIME_B_PROOF_BYTES
    };
    let max_bytes = if verifier_form.is_statistically_binding_regime_a() {
        MAX_LNP22_REGIME_A_PROOF_BYTES
    } else {
        MAX_LNP22_REGIME_B_PROOF_BYTES
    };
    arb_non_zero_bounded_vec(min_bytes, max_bytes)
}

fn arb_admitted_purpose_for_proof(
    form: DeliveryProofFormDescriptor,
) -> BoxedStrategy<DeliveryPurpose> {
    let admitted: Vec<DeliveryPurpose> = DeliveryPurpose::ALL
        .into_iter()
        .filter(|&purpose| form.admits_purpose(purpose))
        .collect();
    Union::new(admitted.into_iter().map(|purpose| Just(purpose).boxed())).boxed()
}

pub(super) fn arb_proof_for_form_purpose_and_t3(
    form_descriptor: DeliveryProofFormDescriptor,
    purpose_strategy: BoxedStrategy<DeliveryPurpose>,
    t3_strategy: FixedBytesStrategy<BYTES64_IDENTIFIER_BYTES>,
) -> DeliveryProofProductStrategy {
    let vf = form_descriptor.verifier_form();
    match form_descriptor {
        DeliveryProofFormDescriptor::SchnorrG2DirectMint => (
            purpose_strategy,
            arb_mint_scalars(BLS12_381_SCALAR_MODULUS_BE),
        )
            .prop_map(move |(purpose, schnorr_scalars)| {
                DeliveryProofProduct::try_new(DeliveryProofConstructorParams {
                    form_descriptor,
                    view: DeliveryProofView::SchnorrG2DirectMint(SchnorrG2DirectMintProofView {
                        purpose,
                        schnorr_scalars,
                    }),
                })
                .expect("seeded SchnorrG2DirectMint encodes validly")
            })
            .boxed(),
        DeliveryProofFormDescriptor::SchnorrG2DirectTransfer => (
            purpose_strategy,
            arb_transfer_scalars(BLS12_381_SCALAR_MODULUS_BE),
        )
            .prop_map(move |(purpose, schnorr_scalars)| {
                DeliveryProofProduct::try_new(DeliveryProofConstructorParams {
                    form_descriptor,
                    view: DeliveryProofView::SchnorrG2DirectTransfer(
                        SchnorrG2DirectTransferProofView {
                            purpose,
                            schnorr_scalars,
                        },
                    ),
                })
                .expect("seeded SchnorrG2DirectTransfer encodes validly")
            })
            .boxed(),
        DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageMint => (
            purpose_strategy,
            arb_mint_scalars(BN254_SCALAR_MODULUS_BE),
            arb_bn254_g2_messages(),
        )
            .prop_map(move |(purpose, schnorr_scalars, g2_first_messages)| {
                DeliveryProofProduct::try_new(DeliveryProofConstructorParams {
                    form_descriptor,
                    view: DeliveryProofView::SchnorrBn254G2FirstMessageMint(
                        SchnorrBn254G2FirstMessageMintProofView {
                            purpose,
                            schnorr_scalars,
                            g2_first_messages,
                        },
                    ),
                })
                .expect("seeded SchnorrBn254G2FirstMessageMint encodes validly")
            })
            .boxed(),
        DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageTransfer => (
            purpose_strategy,
            arb_transfer_scalars(BN254_SCALAR_MODULUS_BE),
            arb_bn254_g2_messages(),
        )
            .prop_map(move |(purpose, schnorr_scalars, g2_first_messages)| {
                DeliveryProofProduct::try_new(DeliveryProofConstructorParams {
                    form_descriptor,
                    view: DeliveryProofView::SchnorrBn254G2FirstMessageTransfer(
                        SchnorrBn254G2FirstMessageTransferProofView {
                            purpose,
                            schnorr_scalars,
                            g2_first_messages,
                        },
                    ),
                })
                .expect("seeded SchnorrBn254G2FirstMessageTransfer encodes validly")
            })
            .boxed(),
        DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB => (
            purpose_strategy,
            arb_lnp22_round_digests(),
            arb_abdlop_bytes_for_verifier(vf),
        )
            .prop_map(move |(purpose, round_challenge_digests, abdlop_bytes)| {
                DeliveryProofProduct::try_new(DeliveryProofConstructorParams {
                    form_descriptor,
                    view: DeliveryProofView::Lnp22VeCat5RegimeB(Lnp22VeProofView {
                        verifier_form: vf,
                        purpose,
                        round_challenge_digests,
                        abdlop_commitment_and_opening_bytes: abdlop_bytes,
                    }),
                })
                .expect("seeded Lnp22VeCat5RegimeB encodes validly")
            })
            .boxed(),
        DeliveryProofFormDescriptor::Lnp22VeCat5RegimeA => (
            purpose_strategy,
            arb_lnp22_round_digests(),
            arb_abdlop_bytes_for_verifier(vf),
        )
            .prop_map(move |(purpose, round_challenge_digests, abdlop_bytes)| {
                DeliveryProofProduct::try_new(DeliveryProofConstructorParams {
                    form_descriptor,
                    view: DeliveryProofView::Lnp22VeCat5RegimeA(Lnp22VeProofView {
                        verifier_form: vf,
                        purpose,
                        round_challenge_digests,
                        abdlop_commitment_and_opening_bytes: abdlop_bytes,
                    }),
                })
                .expect("seeded Lnp22VeCat5RegimeA encodes validly")
            })
            .boxed(),
        DeliveryProofFormDescriptor::Lnp22VeCat3RegimeB => (
            purpose_strategy,
            arb_lnp22_round_digests(),
            arb_abdlop_bytes_for_verifier(vf),
        )
            .prop_map(move |(purpose, round_challenge_digests, abdlop_bytes)| {
                DeliveryProofProduct::try_new(DeliveryProofConstructorParams {
                    form_descriptor,
                    view: DeliveryProofView::Lnp22VeCat3RegimeB(Lnp22VeProofView {
                        verifier_form: vf,
                        purpose,
                        round_challenge_digests,
                        abdlop_commitment_and_opening_bytes: abdlop_bytes,
                    }),
                })
                .expect("seeded Lnp22VeCat3RegimeB encodes validly")
            })
            .boxed(),
        DeliveryProofFormDescriptor::Lnp22VeCat3RegimeA => (
            purpose_strategy,
            arb_lnp22_round_digests(),
            arb_abdlop_bytes_for_verifier(vf),
        )
            .prop_map(move |(purpose, round_challenge_digests, abdlop_bytes)| {
                DeliveryProofProduct::try_new(DeliveryProofConstructorParams {
                    form_descriptor,
                    view: DeliveryProofView::Lnp22VeCat3RegimeA(Lnp22VeProofView {
                        verifier_form: vf,
                        purpose,
                        round_challenge_digests,
                        abdlop_commitment_and_opening_bytes: abdlop_bytes,
                    }),
                })
                .expect("seeded Lnp22VeCat3RegimeA encodes validly")
            })
            .boxed(),
        DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeBMint => (
            purpose_strategy,
            t3_strategy,
            arb_mint_scalars(BLS12_381_SCALAR_MODULUS_BE),
            arb_lnp22_round_digests(),
            arb_abdlop_bytes_for_verifier(vf),
        )
            .prop_map(
                move |(
                    purpose,
                    shared_t3_context_digest,
                    schnorr_scalars,
                    round_challenge_digests,
                    abdlop_commitment_and_opening_bytes,
                )| {
                    DeliveryProofProduct::try_new(DeliveryProofConstructorParams {
                        form_descriptor,
                        view: DeliveryProofView::AlternativeDConjunctiveRegimeBMint(
                            AlternativeDConjunctiveMintProofView {
                                verifier_form: vf,
                                purpose,
                                shared_t3_context_digest,
                                schnorr_scalars,
                                round_challenge_digests,
                                abdlop_commitment_and_opening_bytes,
                            },
                        ),
                    })
                    .expect("seeded AlternativeDConjunctiveRegimeBMint encodes validly")
                },
            )
            .boxed(),
        DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeAMint => (
            purpose_strategy,
            t3_strategy,
            arb_mint_scalars(BLS12_381_SCALAR_MODULUS_BE),
            arb_lnp22_round_digests(),
            arb_abdlop_bytes_for_verifier(vf),
        )
            .prop_map(
                move |(
                    purpose,
                    shared_t3_context_digest,
                    schnorr_scalars,
                    round_challenge_digests,
                    abdlop_commitment_and_opening_bytes,
                )| {
                    DeliveryProofProduct::try_new(DeliveryProofConstructorParams {
                        form_descriptor,
                        view: DeliveryProofView::AlternativeDConjunctiveRegimeAMint(
                            AlternativeDConjunctiveMintProofView {
                                verifier_form: vf,
                                purpose,
                                shared_t3_context_digest,
                                schnorr_scalars,
                                round_challenge_digests,
                                abdlop_commitment_and_opening_bytes,
                            },
                        ),
                    })
                    .expect("seeded AlternativeDConjunctiveRegimeAMint encodes validly")
                },
            )
            .boxed(),
        DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeBTransfer => (
            purpose_strategy,
            t3_strategy,
            arb_transfer_scalars(BLS12_381_SCALAR_MODULUS_BE),
            arb_lnp22_round_digests(),
            arb_abdlop_bytes_for_verifier(vf),
        )
            .prop_map(
                move |(
                    purpose,
                    shared_t3_context_digest,
                    schnorr_scalars,
                    round_challenge_digests,
                    abdlop_commitment_and_opening_bytes,
                )| {
                    DeliveryProofProduct::try_new(DeliveryProofConstructorParams {
                        form_descriptor,
                        view: DeliveryProofView::AlternativeDConjunctiveRegimeBTransfer(
                            AlternativeDConjunctiveTransferProofView {
                                verifier_form: vf,
                                purpose,
                                shared_t3_context_digest,
                                schnorr_scalars,
                                round_challenge_digests,
                                abdlop_commitment_and_opening_bytes,
                            },
                        ),
                    })
                    .expect("seeded AlternativeDConjunctiveRegimeBTransfer encodes validly")
                },
            )
            .boxed(),
        DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeATransfer => (
            purpose_strategy,
            t3_strategy,
            arb_transfer_scalars(BLS12_381_SCALAR_MODULUS_BE),
            arb_lnp22_round_digests(),
            arb_abdlop_bytes_for_verifier(vf),
        )
            .prop_map(
                move |(
                    purpose,
                    shared_t3_context_digest,
                    schnorr_scalars,
                    round_challenge_digests,
                    abdlop_commitment_and_opening_bytes,
                )| {
                    DeliveryProofProduct::try_new(DeliveryProofConstructorParams {
                        form_descriptor,
                        view: DeliveryProofView::AlternativeDConjunctiveRegimeATransfer(
                            AlternativeDConjunctiveTransferProofView {
                                verifier_form: vf,
                                purpose,
                                shared_t3_context_digest,
                                schnorr_scalars,
                                round_challenge_digests,
                                abdlop_commitment_and_opening_bytes,
                            },
                        ),
                    })
                    .expect("seeded AlternativeDConjunctiveTransferProofView encodes validly")
                },
            )
            .boxed(),
    }
}

/// Multi-sample seeded `proptest` form builder for [`DeliveryProofProduct`] under `form_descriptor`.
pub fn arb_delivery_proof_product_for_form(
    form_descriptor: DeliveryProofFormDescriptor,
) -> DeliveryProofProductStrategy {
    arb_proof_for_form_purpose_and_t3(
        form_descriptor,
        arb_admitted_purpose_for_proof(form_descriptor),
        arb_non_zero_fixed_bytes::<BYTES64_IDENTIFIER_BYTES>(),
    )
}

/// Multi-sample seeded `proptest` form builder spanning all `12` closed [`DeliveryProofFormDescriptor`] variants.
pub fn arb_delivery_proof_product() -> DeliveryProofProductStrategy {
    Union::new(
        DeliveryProofFormDescriptor::ALL
            .into_iter()
            .map(arb_delivery_proof_product_for_form),
    )
    .boxed()
}

/// Multi-sample seeded `proptest` relational pair builder for `(DeliveryStatementProduct, DeliveryProofProduct)` under `statement_form`.
pub fn arb_related_delivery_statement_proof_pair_for_form(
    statement_form: DeliveryStatementFormDescriptor,
) -> RelatedDeliveryStatementProofPairStrategy {
    let proof_form = statement_form.expected_proof_form();
    let cases: Vec<RelatedDeliveryStatementProofPairStrategy> = DeliveryPurpose::ALL
        .into_iter()
        .filter(|&purpose| statement_form.admits_purpose(purpose))
        .map(|purpose| {
            if statement_form.carries_shared_t3_context_digest() {
                let t3_choices: [[u8; BYTES64_IDENTIFIER_BYTES]; 3] = [
                    {
                        let mut low = [0_u8; BYTES64_IDENTIFIER_BYTES];
                        low[BYTES64_IDENTIFIER_BYTES - 1] = 1_u8;
                        low
                    },
                    [0xA5_u8; BYTES64_IDENTIFIER_BYTES],
                    [u8::MAX; BYTES64_IDENTIFIER_BYTES],
                ];
                Union::new(t3_choices.into_iter().map(move |shared_t3| {
                    (
                        arb_statement_for_form_purpose_and_t3(
                            statement_form,
                            Just(purpose).boxed(),
                            Just(shared_t3).boxed(),
                        ),
                        arb_proof_for_form_purpose_and_t3(
                            proof_form,
                            Just(purpose).boxed(),
                            Just(shared_t3).boxed(),
                        ),
                    )
                        .prop_map(|(statement, proof)| RelatedDeliveryStatementProofPair {
                            statement,
                            proof,
                        })
                        .boxed()
                }))
                .boxed()
            } else {
                (
                    arb_statement_for_form_purpose_and_t3(
                        statement_form,
                        Just(purpose).boxed(),
                        arb_non_zero_fixed_bytes::<BYTES64_IDENTIFIER_BYTES>(),
                    ),
                    arb_proof_for_form_purpose_and_t3(
                        proof_form,
                        Just(purpose).boxed(),
                        arb_non_zero_fixed_bytes::<BYTES64_IDENTIFIER_BYTES>(),
                    ),
                )
                    .prop_map(|(statement, proof)| RelatedDeliveryStatementProofPair {
                        statement,
                        proof,
                    })
                    .boxed()
            }
        })
        .collect();
    Union::new(cases).boxed()
}

/// Multi-sample seeded `proptest` relational pair builder spanning all `16` closed [`DeliveryStatementFormDescriptor`] variants.
pub fn arb_related_delivery_statement_proof_pair() -> RelatedDeliveryStatementProofPairStrategy {
    Union::new(
        DeliveryStatementFormDescriptor::ALL
            .into_iter()
            .map(arb_related_delivery_statement_proof_pair_for_form),
    )
    .boxed()
}
