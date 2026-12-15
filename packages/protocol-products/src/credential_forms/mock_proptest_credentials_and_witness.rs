//! Multi-sample seeded `proptest` form builders (`arb_*`) for `CredentialProduct`, `SingleUseCredentialProduct`, and `ReissueWitnessProduct`.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use proptest::prelude::{BoxedStrategy, Strategy};
use proptest::strategy::Union;

use crate::deployment_identity::arb_parameter_set_digest;

use super::interface::{
    BN254_EIP196_G1_BYTES, BN254_EIP197_G2_BYTES, CredentialProductFormDescriptor,
    MAX_C12_MP_COSET_PERTURBATION_R_BYTES, MAX_C12_MP_CREDENTIAL_E_REST_BYTES,
    MIN_C12_MP_COSET_PERTURBATION_R_BYTES, MIN_C12_MP_CREDENTIAL_E_REST_BYTES,
    PAIRING_SCALAR_BYTES, ReissueWitnessFormDescriptor,
};
use super::interface_products::{
    AlternativeDCredentialMaterialView, BonehBoyenBls12_381CredentialMaterialView,
    BonehBoyenBn254CredentialMaterialView, C12MpCredentialMaterialView, CredentialProduct,
    CredentialProductConstructorParams, CredentialView, SingleUseCredentialProduct,
    SingleUseCredentialProductConstructorParams,
};
use super::interface_witness_and_error::{
    AlternativeDMintWitnessMaterialView, AlternativeDTransferWitnessMaterialView,
    BonehBoyenMintWitnessMaterialView, BonehBoyenTransferWitnessMaterialView,
    C12MpMintWitnessMaterialView, C12MpTransferWitnessMaterialView, ReissueWitnessProduct,
    ReissueWitnessProductConstructorParams, ReissueWitnessView,
};
use super::mock_proptest::{
    arb_decrypted_credential_wrapper, arb_eip2537_g1_credential_wrapper,
    arb_eip2537_g2_credential_wrapper, arb_protocol_witness_wrapper,
};

fn arb_c12_mp_credential_material() -> BoxedStrategy<C12MpCredentialMaterialView> {
    (
        arb_parameter_set_digest(),
        arb_decrypted_credential_wrapper(
            MIN_C12_MP_CREDENTIAL_E_REST_BYTES,
            MAX_C12_MP_CREDENTIAL_E_REST_BYTES,
        ),
    )
        .prop_map(|(digest, e_rest)| C12MpCredentialMaterialView {
            parameter_set_digest: digest,
            e_rest,
        })
        .boxed()
}

fn arb_bls12_381_credential_material() -> BoxedStrategy<BonehBoyenBls12_381CredentialMaterialView> {
    (
        arb_parameter_set_digest(),
        arb_eip2537_g1_credential_wrapper(),
        arb_eip2537_g2_credential_wrapper(),
    )
        .prop_map(
            |(digest, point_a_g1, point_b_g2)| BonehBoyenBls12_381CredentialMaterialView {
                parameter_set_digest: digest,
                point_a_g1,
                point_b_g2,
            },
        )
        .boxed()
}

fn arb_bn254_credential_material() -> BoxedStrategy<BonehBoyenBn254CredentialMaterialView> {
    (
        arb_parameter_set_digest(),
        arb_decrypted_credential_wrapper(BN254_EIP196_G1_BYTES, BN254_EIP196_G1_BYTES),
        arb_decrypted_credential_wrapper(BN254_EIP197_G2_BYTES, BN254_EIP197_G2_BYTES),
    )
        .prop_map(
            |(digest, point_a_g1, point_b_g2)| BonehBoyenBn254CredentialMaterialView {
                parameter_set_digest: digest,
                point_a_g1,
                point_b_g2,
            },
        )
        .boxed()
}

fn arb_credential_view_for_form(
    form_descriptor: CredentialProductFormDescriptor,
) -> BoxedStrategy<CredentialView> {
    match form_descriptor {
        CredentialProductFormDescriptor::C12MpCat5Asset => arb_c12_mp_credential_material()
            .prop_map(CredentialView::C12MpCat5Asset)
            .boxed(),
        CredentialProductFormDescriptor::C12MpCat3Asset => arb_c12_mp_credential_material()
            .prop_map(CredentialView::C12MpCat3Asset)
            .boxed(),
        CredentialProductFormDescriptor::BonehBoyenBls12_381Asset => {
            arb_bls12_381_credential_material()
                .prop_map(CredentialView::BonehBoyenBls12_381Asset)
                .boxed()
        }
        CredentialProductFormDescriptor::BonehBoyenBls12_381Entitlement => {
            arb_bls12_381_credential_material()
                .prop_map(CredentialView::BonehBoyenBls12_381Entitlement)
                .boxed()
        }
        CredentialProductFormDescriptor::BonehBoyenBn254Asset => arb_bn254_credential_material()
            .prop_map(CredentialView::BonehBoyenBn254Asset)
            .boxed(),
        CredentialProductFormDescriptor::BonehBoyenBn254Entitlement => {
            arb_bn254_credential_material()
                .prop_map(CredentialView::BonehBoyenBn254Entitlement)
                .boxed()
        }
        CredentialProductFormDescriptor::AlternativeDDualEntitlement => (
            arb_parameter_set_digest(),
            arb_decrypted_credential_wrapper(
                MIN_C12_MP_CREDENTIAL_E_REST_BYTES,
                MAX_C12_MP_CREDENTIAL_E_REST_BYTES,
            ),
            arb_eip2537_g1_credential_wrapper(),
            arb_eip2537_g2_credential_wrapper(),
        )
            .prop_map(|(digest, e_rest, point_a_g1, point_b_g2)| {
                CredentialView::AlternativeDDualEntitlement(AlternativeDCredentialMaterialView {
                    parameter_set_digest: digest,
                    e_rest,
                    point_a_g1,
                    point_b_g2,
                })
            })
            .boxed(),
    }
}

/// Multi-sample seeded `proptest` form builder for [`CredentialProduct`] under `form_descriptor`.
pub fn arb_credential_product_for_form(
    form_descriptor: CredentialProductFormDescriptor,
) -> BoxedStrategy<CredentialProduct> {
    arb_credential_view_for_form(form_descriptor)
        .prop_map(move |view| {
            CredentialProduct::try_new(CredentialProductConstructorParams {
                form_descriptor,
                view,
            })
            .expect("seeded CredentialProduct encodes validly")
        })
        .boxed()
}

/// Multi-sample seeded `proptest` form builder covering every closed [`CredentialProductFormDescriptor`] variant.
pub fn arb_credential_product() -> BoxedStrategy<CredentialProduct> {
    let arms: Vec<BoxedStrategy<CredentialProduct>> = CredentialProductFormDescriptor::ALL
        .into_iter()
        .map(arb_credential_product_for_form)
        .collect();
    Union::new(arms).boxed()
}

/// Multi-sample seeded `proptest` form builder for [`SingleUseCredentialProduct`] under `form_descriptor`.
pub fn arb_single_use_credential_product_for_form(
    form_descriptor: CredentialProductFormDescriptor,
) -> BoxedStrategy<SingleUseCredentialProduct> {
    arb_credential_view_for_form(form_descriptor)
        .prop_map(move |view| {
            SingleUseCredentialProduct::try_new(SingleUseCredentialProductConstructorParams {
                form_descriptor,
                view,
            })
            .expect("seeded SingleUseCredentialProduct encodes validly")
        })
        .boxed()
}

/// Multi-sample seeded `proptest` form builder covering every closed [`CredentialProductFormDescriptor`] variant.
pub fn arb_single_use_credential_product() -> BoxedStrategy<SingleUseCredentialProduct> {
    let arms: Vec<BoxedStrategy<SingleUseCredentialProduct>> = CredentialProductFormDescriptor::ALL
        .into_iter()
        .map(arb_single_use_credential_product_for_form)
        .collect();
    Union::new(arms).boxed()
}

fn arb_c12_mp_mint_witness_material() -> BoxedStrategy<C12MpMintWitnessMaterialView> {
    (
        arb_parameter_set_digest(),
        arb_protocol_witness_wrapper(
            MIN_C12_MP_CREDENTIAL_E_REST_BYTES,
            MAX_C12_MP_CREDENTIAL_E_REST_BYTES,
        ),
    )
        .prop_map(|(digest, credential_e_rest)| C12MpMintWitnessMaterialView {
            parameter_set_digest: digest,
            credential_e_rest,
        })
        .boxed()
}

fn arb_c12_mp_transfer_witness_material() -> BoxedStrategy<C12MpTransferWitnessMaterialView> {
    (
        arb_parameter_set_digest(),
        arb_protocol_witness_wrapper(
            MIN_C12_MP_CREDENTIAL_E_REST_BYTES,
            MAX_C12_MP_CREDENTIAL_E_REST_BYTES,
        ),
        arb_protocol_witness_wrapper(
            MIN_C12_MP_COSET_PERTURBATION_R_BYTES,
            MAX_C12_MP_COSET_PERTURBATION_R_BYTES,
        ),
    )
        .prop_map(|(digest, credential_e_rest, coset_perturbation_r)| {
            C12MpTransferWitnessMaterialView {
                parameter_set_digest: digest,
                credential_e_rest,
                coset_perturbation_r,
            }
        })
        .boxed()
}

fn arb_boneh_boyen_mint_witness_material() -> BoxedStrategy<BonehBoyenMintWitnessMaterialView> {
    (
        arb_parameter_set_digest(),
        arb_protocol_witness_wrapper(PAIRING_SCALAR_BYTES, PAIRING_SCALAR_BYTES),
        arb_protocol_witness_wrapper(PAIRING_SCALAR_BYTES, PAIRING_SCALAR_BYTES),
    )
        .prop_map(|(digest, master_scalar_alpha, issuance_scalar_r)| {
            BonehBoyenMintWitnessMaterialView {
                parameter_set_digest: digest,
                master_scalar_alpha,
                issuance_scalar_r,
            }
        })
        .boxed()
}

fn arb_boneh_boyen_transfer_witness_material()
-> BoxedStrategy<BonehBoyenTransferWitnessMaterialView> {
    (
        arb_parameter_set_digest(),
        arb_protocol_witness_wrapper(PAIRING_SCALAR_BYTES, PAIRING_SCALAR_BYTES),
    )
        .prop_map(
            |(digest, rerandomization_scalar_s)| BonehBoyenTransferWitnessMaterialView {
                parameter_set_digest: digest,
                rerandomization_scalar_s,
            },
        )
        .boxed()
}

/// Multi-sample seeded `proptest` form builder for [`ReissueWitnessProduct`] under `form_descriptor`.
pub fn arb_reissue_witness_product_for_form(
    form_descriptor: ReissueWitnessFormDescriptor,
) -> BoxedStrategy<ReissueWitnessProduct> {
    let view_strategy = match form_descriptor {
        ReissueWitnessFormDescriptor::C12MpCat5AssetMint => arb_c12_mp_mint_witness_material()
            .prop_map(ReissueWitnessView::C12MpCat5AssetMint)
            .boxed(),
        ReissueWitnessFormDescriptor::C12MpCat5AssetTransfer => {
            arb_c12_mp_transfer_witness_material()
                .prop_map(ReissueWitnessView::C12MpCat5AssetTransfer)
                .boxed()
        }
        ReissueWitnessFormDescriptor::C12MpCat3AssetMint => arb_c12_mp_mint_witness_material()
            .prop_map(ReissueWitnessView::C12MpCat3AssetMint)
            .boxed(),
        ReissueWitnessFormDescriptor::C12MpCat3AssetTransfer => {
            arb_c12_mp_transfer_witness_material()
                .prop_map(ReissueWitnessView::C12MpCat3AssetTransfer)
                .boxed()
        }
        ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetMint => {
            arb_boneh_boyen_mint_witness_material()
                .prop_map(ReissueWitnessView::BonehBoyenBls12_381AssetMint)
                .boxed()
        }
        ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetTransfer => {
            arb_boneh_boyen_transfer_witness_material()
                .prop_map(ReissueWitnessView::BonehBoyenBls12_381AssetTransfer)
                .boxed()
        }
        ReissueWitnessFormDescriptor::BonehBoyenBls12_381EntitlementMint => {
            arb_boneh_boyen_mint_witness_material()
                .prop_map(ReissueWitnessView::BonehBoyenBls12_381EntitlementMint)
                .boxed()
        }
        ReissueWitnessFormDescriptor::BonehBoyenBls12_381EntitlementTransfer => {
            arb_boneh_boyen_transfer_witness_material()
                .prop_map(ReissueWitnessView::BonehBoyenBls12_381EntitlementTransfer)
                .boxed()
        }
        ReissueWitnessFormDescriptor::BonehBoyenBn254AssetMint => {
            arb_boneh_boyen_mint_witness_material()
                .prop_map(ReissueWitnessView::BonehBoyenBn254AssetMint)
                .boxed()
        }
        ReissueWitnessFormDescriptor::BonehBoyenBn254AssetTransfer => {
            arb_boneh_boyen_transfer_witness_material()
                .prop_map(ReissueWitnessView::BonehBoyenBn254AssetTransfer)
                .boxed()
        }
        ReissueWitnessFormDescriptor::BonehBoyenBn254EntitlementMint => {
            arb_boneh_boyen_mint_witness_material()
                .prop_map(ReissueWitnessView::BonehBoyenBn254EntitlementMint)
                .boxed()
        }
        ReissueWitnessFormDescriptor::BonehBoyenBn254EntitlementTransfer => {
            arb_boneh_boyen_transfer_witness_material()
                .prop_map(ReissueWitnessView::BonehBoyenBn254EntitlementTransfer)
                .boxed()
        }
        ReissueWitnessFormDescriptor::AlternativeDDualEntitlementMint => (
            arb_parameter_set_digest(),
            arb_protocol_witness_wrapper(
                MIN_C12_MP_CREDENTIAL_E_REST_BYTES,
                MAX_C12_MP_CREDENTIAL_E_REST_BYTES,
            ),
            arb_protocol_witness_wrapper(PAIRING_SCALAR_BYTES, PAIRING_SCALAR_BYTES),
            arb_protocol_witness_wrapper(PAIRING_SCALAR_BYTES, PAIRING_SCALAR_BYTES),
        )
            .prop_map(
                |(digest, credential_e_rest, master_scalar_alpha, issuance_scalar_r)| {
                    ReissueWitnessView::AlternativeDDualEntitlementMint(
                        AlternativeDMintWitnessMaterialView {
                            parameter_set_digest: digest,
                            credential_e_rest,
                            master_scalar_alpha,
                            issuance_scalar_r,
                        },
                    )
                },
            )
            .boxed(),
        ReissueWitnessFormDescriptor::AlternativeDDualEntitlementTransfer => (
            arb_parameter_set_digest(),
            arb_protocol_witness_wrapper(
                MIN_C12_MP_CREDENTIAL_E_REST_BYTES,
                MAX_C12_MP_CREDENTIAL_E_REST_BYTES,
            ),
            arb_protocol_witness_wrapper(
                MIN_C12_MP_COSET_PERTURBATION_R_BYTES,
                MAX_C12_MP_COSET_PERTURBATION_R_BYTES,
            ),
            arb_protocol_witness_wrapper(PAIRING_SCALAR_BYTES, PAIRING_SCALAR_BYTES),
        )
            .prop_map(
                |(digest, credential_e_rest, coset_perturbation_r, rerandomization_scalar_s)| {
                    ReissueWitnessView::AlternativeDDualEntitlementTransfer(
                        AlternativeDTransferWitnessMaterialView {
                            parameter_set_digest: digest,
                            credential_e_rest,
                            coset_perturbation_r,
                            rerandomization_scalar_s,
                        },
                    )
                },
            )
            .boxed(),
    };
    view_strategy
        .prop_map(move |view| {
            ReissueWitnessProduct::try_new(ReissueWitnessProductConstructorParams {
                form_descriptor,
                view,
            })
            .expect("seeded ReissueWitnessProduct encodes validly")
        })
        .boxed()
}

/// Multi-sample seeded `proptest` form builder covering every closed [`ReissueWitnessFormDescriptor`] variant.
pub fn arb_reissue_witness_product() -> BoxedStrategy<ReissueWitnessProduct> {
    let arms: Vec<BoxedStrategy<ReissueWitnessProduct>> = ReissueWitnessFormDescriptor::ALL
        .into_iter()
        .map(arb_reissue_witness_product_for_form)
        .collect();
    Union::new(arms).boxed()
}
