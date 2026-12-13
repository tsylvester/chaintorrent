//! Multi-sample seeded `proptest` form builders (`arb_wrap_coins_product_for_form`, `arb_wrap_coins_product`) for [`WrapCoinsProduct`].

#![allow(clippy::expect_used)]

use proptest::prelude::Strategy;
use proptest::strategy::Union;

use crate::credential_forms::CredentialForm;
use crate::deployment_identity::{BYTES64_IDENTIFIER_BYTES, arb_parameter_set_digest};

use super::interface::{
    FIPS203_ML_KEM_1024_HEDGED_COIN_M_BYTES, MAX_MLWE_WRAP_COINS_BYTES, MIN_MLWE_WRAP_COINS_BYTES,
    P384_SECRET_SCALAR_BYTES, SecretWrapperStrategy, WrapCoinsFormDescriptor,
};
use super::interface_envelope_and_error::{
    AlternativeDWrapCoinsView, ElGamalWrapCoinsView, MlKem1024P384PairwiseWrapCoinsView,
    MlKem1024PairwiseWrapCoinsView, MlweWrapCoinsView, WrapCoinsProduct,
    WrapCoinsProductConstructorParams, WrapCoinsView,
};
use super::interface_error::WrapCoinsProductStrategy;
use super::mock_proptest::{
    arb_distinct_scalar_pair, arb_ephemeral_pairing_secret_wrapper, arb_non_zero_bounded_vec,
    arb_non_zero_fixed_bytes,
};
use super::mock_wrap_coins_and_conformance::wrap_protocol_witness_secret;

fn arb_protocol_witness_wrapper(min_len: usize, max_len: usize) -> SecretWrapperStrategy {
    arb_non_zero_bounded_vec(min_len, max_len)
        .prop_map(wrap_protocol_witness_secret)
        .boxed()
}

/// Multi-sample seeded `proptest` form builder for [`WrapCoinsProduct`] under `form_descriptor`.
pub fn arb_wrap_coins_product_for_form(
    form_descriptor: WrapCoinsFormDescriptor,
) -> WrapCoinsProductStrategy {
    match form_descriptor {
        WrapCoinsFormDescriptor::C12MpAssetMlwe => (
            arb_parameter_set_digest(),
            arb_protocol_witness_wrapper(MIN_MLWE_WRAP_COINS_BYTES, MAX_MLWE_WRAP_COINS_BYTES),
        )
            .prop_map(move |(parameter_set_digest, lattice_wrap_coins)| {
                WrapCoinsProduct::try_new(WrapCoinsProductConstructorParams {
                    form_descriptor,
                    view: WrapCoinsView::C12MpAssetMlwe(MlweWrapCoinsView {
                        parameter_set_digest,
                        lattice_wrap_coins,
                    }),
                })
                .expect("seeded C12MpAssetMlwe wrap coins encode validly")
            })
            .boxed(),
        WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal
        | WrapCoinsFormDescriptor::BonehBoyenBls12_381EntitlementElGamal
        | WrapCoinsFormDescriptor::BonehBoyenBn254AssetElGamal
        | WrapCoinsFormDescriptor::BonehBoyenBn254EntitlementElGamal => {
            let credential_form = match form_descriptor {
                WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal => {
                    CredentialForm::BonehBoyenBls12_381Asset
                }
                WrapCoinsFormDescriptor::BonehBoyenBls12_381EntitlementElGamal => {
                    CredentialForm::BonehBoyenBls12_381Entitlement
                }
                WrapCoinsFormDescriptor::BonehBoyenBn254AssetElGamal => {
                    CredentialForm::BonehBoyenBn254Asset
                }
                _ => CredentialForm::BonehBoyenBn254Entitlement,
            };
            (arb_parameter_set_digest(), arb_distinct_scalar_pair())
                .prop_map(move |(parameter_set_digest, pair)| {
                    let inner = ElGamalWrapCoinsView {
                        credential_form,
                        parameter_set_digest,
                        coin_rho: wrap_protocol_witness_secret(pair.first.to_vec()),
                        coin_sigma: wrap_protocol_witness_secret(pair.second.to_vec()),
                    };
                    let view = match form_descriptor {
                        WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal => {
                            WrapCoinsView::BonehBoyenBls12_381AssetElGamal(inner)
                        }
                        WrapCoinsFormDescriptor::BonehBoyenBls12_381EntitlementElGamal => {
                            WrapCoinsView::BonehBoyenBls12_381EntitlementElGamal(inner)
                        }
                        WrapCoinsFormDescriptor::BonehBoyenBn254AssetElGamal => {
                            WrapCoinsView::BonehBoyenBn254AssetElGamal(inner)
                        }
                        _ => WrapCoinsView::BonehBoyenBn254EntitlementElGamal(inner),
                    };
                    WrapCoinsProduct::try_new(WrapCoinsProductConstructorParams {
                        form_descriptor,
                        view,
                    })
                    .expect("seeded ElGamal wrap coins encode validly")
                })
                .boxed()
        }
        WrapCoinsFormDescriptor::AlternativeDDualEntitlement => (
            arb_parameter_set_digest(),
            arb_protocol_witness_wrapper(MIN_MLWE_WRAP_COINS_BYTES, MAX_MLWE_WRAP_COINS_BYTES),
            arb_distinct_scalar_pair(),
        )
            .prop_map(move |(parameter_set_digest, lattice_wrap_coins, pair)| {
                WrapCoinsProduct::try_new(WrapCoinsProductConstructorParams {
                    form_descriptor,
                    view: WrapCoinsView::AlternativeDDualEntitlement(AlternativeDWrapCoinsView {
                        parameter_set_digest,
                        lattice_wrap_coins,
                        coin_rho: wrap_protocol_witness_secret(pair.first.to_vec()),
                        coin_sigma: wrap_protocol_witness_secret(pair.second.to_vec()),
                    }),
                })
                .expect("seeded Alternative D wrap coins encode validly")
            })
            .boxed(),
        WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync => (
            arb_non_zero_fixed_bytes::<BYTES64_IDENTIFIER_BYTES>(),
            arb_ephemeral_pairing_secret_wrapper(
                FIPS203_ML_KEM_1024_HEDGED_COIN_M_BYTES,
                FIPS203_ML_KEM_1024_HEDGED_COIN_M_BYTES,
            ),
        )
            .prop_map(move |(transcript_digest, hedged_mlkem_coin_m)| {
                WrapCoinsProduct::try_new(WrapCoinsProductConstructorParams {
                    form_descriptor,
                    view: WrapCoinsView::MlKem1024PairwiseSecretSync(
                        MlKem1024PairwiseWrapCoinsView {
                            transcript_digest,
                            hedged_mlkem_coin_m,
                        },
                    ),
                })
                .expect("seeded MlKem1024PairwiseSecretSync wrap coins encode validly")
            })
            .boxed(),
        WrapCoinsFormDescriptor::MlKem1024P384PairwiseSecretSync => (
            arb_non_zero_fixed_bytes::<BYTES64_IDENTIFIER_BYTES>(),
            arb_ephemeral_pairing_secret_wrapper(
                FIPS203_ML_KEM_1024_HEDGED_COIN_M_BYTES,
                FIPS203_ML_KEM_1024_HEDGED_COIN_M_BYTES,
            ),
            arb_ephemeral_pairing_secret_wrapper(
                P384_SECRET_SCALAR_BYTES,
                P384_SECRET_SCALAR_BYTES,
            ),
        )
            .prop_map(
                move |(transcript_digest, hedged_mlkem_coin_m, p384_ephemeral_scalar)| {
                    WrapCoinsProduct::try_new(WrapCoinsProductConstructorParams {
                        form_descriptor,
                        view: WrapCoinsView::MlKem1024P384PairwiseSecretSync(
                            MlKem1024P384PairwiseWrapCoinsView {
                                transcript_digest,
                                hedged_mlkem_coin_m,
                                p384_ephemeral_scalar,
                            },
                        ),
                    })
                    .expect("seeded MlKem1024P384PairwiseSecretSync wrap coins encode validly")
                },
            )
            .boxed(),
    }
}

/// Multi-sample seeded `proptest` form builder covering every closed [`WrapCoinsFormDescriptor`] variant.
pub fn arb_wrap_coins_product() -> WrapCoinsProductStrategy {
    let arms: Vec<WrapCoinsProductStrategy> = WrapCoinsFormDescriptor::ALL
        .into_iter()
        .map(arb_wrap_coins_product_for_form)
        .collect();
    Union::new(arms).boxed()
}
