//! Multi-sample seeded `proptest` form builders (`arb_delivery_statement_product_for_form`, `arb_delivery_statement_product`) covering all `14` closed [`DeliveryStatementFormDescriptor`] variants, boundary extremes, and seeded interior ranges with flat `.boxed()` combinators.

#![allow(clippy::expect_used)]

use proptest::prelude::{BoxedStrategy, Strategy};
use proptest::strategy::Union;

use crate::credential_forms::{BN254_EIP196_G1_BYTES, BN254_EIP197_G2_BYTES};
use crate::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use crate::envelope_and_pop_forms::{
    AlternativeDEnvelopeViewOverrides, AlternativeDPublicKeyViewOverrides,
    ElGamalBls12_381EnvelopeViewOverrides, ElGamalBls12_381PublicKeyViewOverrides,
    ElGamalBn254EnvelopeViewOverrides, ElGamalBn254PublicKeyViewOverrides, EnvelopeProduct,
    EnvelopeProductConstructorParamsOverrides, EnvelopeProductFormDescriptor,
    EnvelopePublicKeyFormDescriptor, EnvelopePublicKeyProduct,
    EnvelopePublicKeyProductConstructorParamsOverrides, EnvelopePublicKeyView, EnvelopeView,
    MLWE_MATRIX_SEED_B_BYTES, MlweCredentialEnvelopeViewOverrides,
    MlweEnvelopePublicKeyViewOverrides, build_alternative_d_envelope_view,
    build_alternative_d_public_key_view, build_elgamal_bls12_381_envelope_view,
    build_elgamal_bls12_381_public_key_view, build_elgamal_bn254_envelope_view,
    build_elgamal_bn254_public_key_view, build_envelope_product, build_envelope_public_key_product,
    build_mlwe_credential_envelope_view, build_mlwe_envelope_public_key_view,
};

use super::interface::{DeliveryPurpose, DeliveryStatementFormDescriptor, FixedBytesStrategy};
use super::interface_error::DeliveryStatementProductStrategy;
use super::interface_products::{
    AlternativeDConjunctiveMintStatementView, AlternativeDConjunctiveTransferStatementView,
    ChainedSchnorrMintStatementView, ChainedSchnorrTransferStatementView,
    DeliveryStatementCommonContext, DeliveryStatementConstructorParams, DeliveryStatementProduct,
    DeliveryStatementView, UnchainedLnp22StatementView,
};
use super::mock_helpers::{canonical_eip2537_g1, canonical_eip2537_g2};
use super::mock_proptest::{
    arb_admitted_purpose_for_statement, arb_embedded_subframe_group, arb_non_zero_fixed_bytes,
    arb_statement_header_group, arb_statement_material_group, assemble_common_context,
};

fn assemble_public_key(
    pk_form: EnvelopePublicKeyFormDescriptor,
    common: &DeliveryStatementCommonContext,
    seed_b: [u8; MLWE_MATRIX_SEED_B_BYTES],
    vec_tb: Vec<u8>,
    curve_fill: u8,
) -> EnvelopePublicKeyProduct {
    let fill = curve_fill.max(1);
    let view = match pk_form {
        EnvelopePublicKeyFormDescriptor::ModuleLweRecipient => {
            EnvelopePublicKeyView::ModuleLweRecipient(build_mlwe_envelope_public_key_view(
                MlweEnvelopePublicKeyViewOverrides {
                    suite_id: Some(common.suite_id.clone()),
                    matrix_seed_b: Some(seed_b),
                    public_vector_t_b: Some(vec_tb),
                },
            ))
        }
        EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient => {
            EnvelopePublicKeyView::ElGamalBls12_381Recipient(
                build_elgamal_bls12_381_public_key_view(ElGamalBls12_381PublicKeyViewOverrides {
                    suite_id: Some(common.suite_id.clone()),
                    pk1_g1: Some(canonical_eip2537_g1(fill)),
                    pk2_g2: Some(canonical_eip2537_g2(fill)),
                }),
            )
        }
        EnvelopePublicKeyFormDescriptor::ElGamalBn254Recipient => {
            EnvelopePublicKeyView::ElGamalBn254Recipient(build_elgamal_bn254_public_key_view(
                ElGamalBn254PublicKeyViewOverrides {
                    suite_id: Some(common.suite_id.clone()),
                    pk1_g1: Some([fill; BN254_EIP196_G1_BYTES]),
                    pk2_g2: Some([fill; BN254_EIP197_G2_BYTES]),
                },
            ))
        }
        _ => EnvelopePublicKeyView::AlternativeDDualRecipient(build_alternative_d_public_key_view(
            AlternativeDPublicKeyViewOverrides {
                suite_id: Some(common.suite_id.clone()),
                matrix_seed_b: Some(seed_b),
                public_vector_t_b: Some(vec_tb),
                pk1_g1: Some(canonical_eip2537_g1(fill)),
                pk2_g2: Some(canonical_eip2537_g2(fill)),
            },
        )),
    };
    build_envelope_public_key_product(EnvelopePublicKeyProductConstructorParamsOverrides {
        form_descriptor: Some(pk_form),
        view: Some(view),
    })
}

fn assemble_envelope(
    env_form: EnvelopeProductFormDescriptor,
    common: &DeliveryStatementCommonContext,
    ct_kem: Vec<u8>,
    ct_pay: Vec<u8>,
    curve_fill: u8,
    distinct_tag: u8,
) -> EnvelopeProduct {
    let fill = curve_fill.wrapping_add(distinct_tag).max(1);
    let mut pk_digest = [fill; BYTES64_IDENTIFIER_BYTES];
    pk_digest[0] = distinct_tag.max(1);
    let view = match env_form {
        EnvelopeProductFormDescriptor::C12MpAssetMlwe => EnvelopeView::C12MpAssetMlwe(
            build_mlwe_credential_envelope_view(MlweCredentialEnvelopeViewOverrides {
                parameter_set_digest: Some(common.parameter_set_digest.clone()),
                recipient_public_key_digest: Some(pk_digest),
                kem_ciphertext_ct_kem: Some(ct_kem),
                payload_stream_ct_pay: Some(ct_pay),
            }),
        ),
        EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal
        | EnvelopeProductFormDescriptor::BonehBoyenBls12_381EntitlementElGamal => {
            let cf = env_form
                .credential_form()
                .expect("recipient envelope form projects credential_form");
            let inner =
                build_elgamal_bls12_381_envelope_view(ElGamalBls12_381EnvelopeViewOverrides {
                    credential_form: Some(cf),
                    parameter_set_digest: Some(common.parameter_set_digest.clone()),
                    recipient_public_key_digest: Some(pk_digest),
                    c1_g1: Some(canonical_eip2537_g1(fill)),
                    c2_g1: Some(canonical_eip2537_g1(fill.wrapping_add(1).max(1))),
                    d1_g2: Some(canonical_eip2537_g2(fill)),
                    d2_g2: Some(canonical_eip2537_g2(fill.wrapping_add(1).max(1))),
                });
            match env_form {
                EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal => {
                    EnvelopeView::BonehBoyenBls12_381AssetElGamal(inner)
                }
                _ => EnvelopeView::BonehBoyenBls12_381EntitlementElGamal(inner),
            }
        }
        EnvelopeProductFormDescriptor::BonehBoyenBn254AssetElGamal
        | EnvelopeProductFormDescriptor::BonehBoyenBn254EntitlementElGamal => {
            let cf = env_form
                .credential_form()
                .expect("recipient envelope form projects credential_form");
            let inner = build_elgamal_bn254_envelope_view(ElGamalBn254EnvelopeViewOverrides {
                credential_form: Some(cf),
                parameter_set_digest: Some(common.parameter_set_digest.clone()),
                recipient_public_key_digest: Some(pk_digest),
                c1_g1: Some([fill; BN254_EIP196_G1_BYTES]),
                c2_g1: Some([fill.wrapping_add(1).max(1); BN254_EIP196_G1_BYTES]),
                d1_g2: Some([fill; BN254_EIP197_G2_BYTES]),
                d2_g2: Some([fill.wrapping_add(1).max(1); BN254_EIP197_G2_BYTES]),
            });
            match env_form {
                EnvelopeProductFormDescriptor::BonehBoyenBn254AssetElGamal => {
                    EnvelopeView::BonehBoyenBn254AssetElGamal(inner)
                }
                _ => EnvelopeView::BonehBoyenBn254EntitlementElGamal(inner),
            }
        }
        _ => EnvelopeView::AlternativeDDualEntitlement(build_alternative_d_envelope_view(
            AlternativeDEnvelopeViewOverrides {
                parameter_set_digest: Some(common.parameter_set_digest.clone()),
                recipient_public_key_digest: Some(pk_digest),
                kem_ciphertext_ct_kem: Some(ct_kem),
                payload_stream_ct_pay: Some(ct_pay),
                c1_g1: Some(canonical_eip2537_g1(fill)),
                c2_g1: Some(canonical_eip2537_g1(fill.wrapping_add(1).max(1))),
                d1_g2: Some(canonical_eip2537_g2(fill)),
                d2_g2: Some(canonical_eip2537_g2(fill.wrapping_add(1).max(1))),
            },
        )),
    };
    build_envelope_product(EnvelopeProductConstructorParamsOverrides {
        form_descriptor: Some(env_form),
        view: Some(view),
    })
}

pub(super) fn arb_statement_for_form_purpose_and_t3(
    form_descriptor: DeliveryStatementFormDescriptor,
    purpose_strategy: BoxedStrategy<DeliveryPurpose>,
    t3_strategy: FixedBytesStrategy<BYTES64_IDENTIFIER_BYTES>,
) -> DeliveryStatementProductStrategy {
    (
        purpose_strategy,
        t3_strategy,
        arb_statement_header_group(),
        arb_statement_material_group(),
        arb_embedded_subframe_group(),
    )
        .prop_map(move |(purpose, t3_digest, hdr, mat, sub)| {
            let common = assemble_common_context(purpose, &hdr, &mat);
            let pk_form = form_descriptor.recipient_public_key_form();
            let env_form = form_descriptor.envelope_form();
            let vf = form_descriptor.verifier_form();
            let cf = form_descriptor.credential_form();
            let recipient_pk = assemble_public_key(
                pk_form,
                &common,
                sub.recipient_seed_b,
                sub.recipient_tb,
                sub.curve_fill_b,
            );
            let new_envelope = assemble_envelope(
                env_form,
                &common,
                sub.new_ct_kem,
                sub.new_ct_pay,
                sub.curve_fill_b,
                2,
            );
            let view = match form_descriptor {
                DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint => {
                    DeliveryStatementView::ChainedSchnorrBls12_381AssetMint(
                        ChainedSchnorrMintStatementView {
                            verifier_form: vf,
                            credential_form: cf,
                            common,
                            recipient_envelope_public_key: recipient_pk,
                            new_envelope,
                        },
                    )
                }
                DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381EntitlementMint => {
                    DeliveryStatementView::ChainedSchnorrBls12_381EntitlementMint(
                        ChainedSchnorrMintStatementView {
                            verifier_form: vf,
                            credential_form: cf,
                            common,
                            recipient_envelope_public_key: recipient_pk,
                            new_envelope,
                        },
                    )
                }
                DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetMint => {
                    DeliveryStatementView::ChainedSchnorrBn254AssetMint(
                        ChainedSchnorrMintStatementView {
                            verifier_form: vf,
                            credential_form: cf,
                            common,
                            recipient_envelope_public_key: recipient_pk,
                            new_envelope,
                        },
                    )
                }
                DeliveryStatementFormDescriptor::ChainedSchnorrBn254EntitlementMint => {
                    DeliveryStatementView::ChainedSchnorrBn254EntitlementMint(
                        ChainedSchnorrMintStatementView {
                            verifier_form: vf,
                            credential_form: cf,
                            common,
                            recipient_envelope_public_key: recipient_pk,
                            new_envelope,
                        },
                    )
                }
                DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer
                | DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381EntitlementTransfer
                | DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetTransfer
                | DeliveryStatementFormDescriptor::ChainedSchnorrBn254EntitlementTransfer => {
                    let author_pk = assemble_public_key(
                        pk_form,
                        &common,
                        sub.author_seed_b,
                        sub.author_tb,
                        sub.curve_fill_a,
                    );
                    let previous_envelope = assemble_envelope(
                        env_form,
                        &common,
                        sub.prev_ct_kem,
                        sub.prev_ct_pay,
                        sub.curve_fill_a,
                        1,
                    );
                    let inner = ChainedSchnorrTransferStatementView {
                        verifier_form: vf,
                        credential_form: cf,
                        common,
                        author_envelope_public_key: author_pk,
                        recipient_envelope_public_key: recipient_pk,
                        previous_envelope_digest: mat.prev_envelope_digest,
                        previous_envelope,
                        new_envelope,
                    };
                    match form_descriptor {
                        DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer => {
                            DeliveryStatementView::ChainedSchnorrBls12_381AssetTransfer(inner)
                        }
                        DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381EntitlementTransfer => {
                            DeliveryStatementView::ChainedSchnorrBls12_381EntitlementTransfer(inner)
                        }
                        DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetTransfer => {
                            DeliveryStatementView::ChainedSchnorrBn254AssetTransfer(inner)
                        }
                        _ => DeliveryStatementView::ChainedSchnorrBn254EntitlementTransfer(inner),
                    }
                }
                DeliveryStatementFormDescriptor::UnchainedLnp22RegimeBAsset => {
                    DeliveryStatementView::UnchainedLnp22RegimeBAsset(UnchainedLnp22StatementView {
                        verifier_form: vf,
                        common,
                        recipient_envelope_public_key: recipient_pk,
                        new_envelope,
                    })
                }
                DeliveryStatementFormDescriptor::UnchainedLnp22RegimeAAsset => {
                    DeliveryStatementView::UnchainedLnp22RegimeAAsset(UnchainedLnp22StatementView {
                        verifier_form: vf,
                        common,
                        recipient_envelope_public_key: recipient_pk,
                        new_envelope,
                    })
                }
                DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBMint
                | DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeAMint => {
                    let inner = AlternativeDConjunctiveMintStatementView {
                        verifier_form: vf,
                        common,
                        shared_t3_context_digest: t3_digest,
                        recipient_envelope_public_key: recipient_pk,
                        new_envelope,
                    };
                    match form_descriptor {
                        DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBMint => {
                            DeliveryStatementView::AlternativeDConjunctiveRegimeBMint(inner)
                        }
                        _ => DeliveryStatementView::AlternativeDConjunctiveRegimeAMint(inner),
                    }
                }
                DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBTransfer
                | DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeATransfer => {
                    let author_pk = assemble_public_key(
                        pk_form,
                        &common,
                        sub.author_seed_b,
                        sub.author_tb,
                        sub.curve_fill_a,
                    );
                    let previous_envelope = assemble_envelope(
                        env_form,
                        &common,
                        sub.prev_ct_kem,
                        sub.prev_ct_pay,
                        sub.curve_fill_a,
                        1,
                    );
                    let inner = AlternativeDConjunctiveTransferStatementView {
                        verifier_form: vf,
                        common,
                        shared_t3_context_digest: t3_digest,
                        author_envelope_public_key: author_pk,
                        recipient_envelope_public_key: recipient_pk,
                        previous_envelope_digest: mat.prev_envelope_digest,
                        previous_envelope,
                        new_envelope,
                    };
                    match form_descriptor {
                        DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBTransfer => {
                            DeliveryStatementView::AlternativeDConjunctiveRegimeBTransfer(inner)
                        }
                        _ => DeliveryStatementView::AlternativeDConjunctiveRegimeATransfer(inner),
                    }
                }
            };
            DeliveryStatementProduct::try_new(DeliveryStatementConstructorParams {
                form_descriptor,
                view,
            })
            .expect("seeded DeliveryStatementView encodes validly via DeliveryStatementProduct::try_new")
        })
        .boxed()
}

/// Multi-sample seeded `proptest` form builder for [`DeliveryStatementProduct`] under `form_descriptor`.
pub fn arb_delivery_statement_product_for_form(
    form_descriptor: DeliveryStatementFormDescriptor,
) -> DeliveryStatementProductStrategy {
    arb_statement_for_form_purpose_and_t3(
        form_descriptor,
        arb_admitted_purpose_for_statement(form_descriptor),
        arb_non_zero_fixed_bytes::<BYTES64_IDENTIFIER_BYTES>(),
    )
}

/// Multi-sample seeded `proptest` form builder spanning all `14` closed [`DeliveryStatementFormDescriptor`] variants.
pub fn arb_delivery_statement_product() -> DeliveryStatementProductStrategy {
    Union::new(
        DeliveryStatementFormDescriptor::ALL
            .into_iter()
            .map(arb_delivery_statement_product_for_form),
    )
    .boxed()
}
