//! Multi-sample seeded `proptest` form builders (`arb_*`) for `CredentialProduct`, `SingleUseCredentialProduct`, and `ReissueWitnessProduct`.

#![allow(clippy::expect_used)]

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

fn arb_credential_view_for_form(
    form_descriptor: CredentialProductFormDescriptor,
) -> BoxedStrategy<CredentialView> {
    match form_descriptor {
        CredentialProductFormDescriptor::C12MpAsset => (
            arb_parameter_set_digest(),
            arb_decrypted_credential_wrapper(
                MIN_C12_MP_CREDENTIAL_E_REST_BYTES,
                MAX_C12_MP_CREDENTIAL_E_REST_BYTES,
            ),
        )
            .prop_map(|(digest, e_rest)| {
                CredentialView::C12MpAsset(C12MpCredentialMaterialView {
                    parameter_set_digest: digest,
                    e_rest,
                })
            })
            .boxed(),
        CredentialProductFormDescriptor::BonehBoyenBls12_381Asset
        | CredentialProductFormDescriptor::BonehBoyenBls12_381Entitlement => (
            arb_parameter_set_digest(),
            arb_eip2537_g1_credential_wrapper(),
            arb_eip2537_g2_credential_wrapper(),
        )
            .prop_map(move |(digest, point_a_g1, point_b_g2)| {
                let inner = BonehBoyenBls12_381CredentialMaterialView {
                    parameter_set_digest: digest,
                    point_a_g1,
                    point_b_g2,
                };
                match form_descriptor {
                    CredentialProductFormDescriptor::BonehBoyenBls12_381Asset => {
                        CredentialView::BonehBoyenBls12_381Asset(inner)
                    }
                    _ => CredentialView::BonehBoyenBls12_381Entitlement(inner),
                }
            })
            .boxed(),
        CredentialProductFormDescriptor::BonehBoyenBn254Asset
        | CredentialProductFormDescriptor::BonehBoyenBn254Entitlement => (
            arb_parameter_set_digest(),
            arb_decrypted_credential_wrapper(BN254_EIP196_G1_BYTES, BN254_EIP196_G1_BYTES),
            arb_decrypted_credential_wrapper(BN254_EIP197_G2_BYTES, BN254_EIP197_G2_BYTES),
        )
            .prop_map(move |(digest, point_a_g1, point_b_g2)| {
                let inner = BonehBoyenBn254CredentialMaterialView {
                    parameter_set_digest: digest,
                    point_a_g1,
                    point_b_g2,
                };
                match form_descriptor {
                    CredentialProductFormDescriptor::BonehBoyenBn254Asset => {
                        CredentialView::BonehBoyenBn254Asset(inner)
                    }
                    _ => CredentialView::BonehBoyenBn254Entitlement(inner),
                }
            })
            .boxed(),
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

/// Multi-sample seeded `proptest` form builder for [`ReissueWitnessProduct`] under `form_descriptor`.
pub fn arb_reissue_witness_product_for_form(
    form_descriptor: ReissueWitnessFormDescriptor,
) -> BoxedStrategy<ReissueWitnessProduct> {
    match form_descriptor {
        ReissueWitnessFormDescriptor::C12MpAssetMint => (
            arb_parameter_set_digest(),
            arb_protocol_witness_wrapper(
                MIN_C12_MP_CREDENTIAL_E_REST_BYTES,
                MAX_C12_MP_CREDENTIAL_E_REST_BYTES,
            ),
        )
            .prop_map(move |(digest, credential_e_rest)| {
                ReissueWitnessProduct::try_new(ReissueWitnessProductConstructorParams {
                    form_descriptor,
                    view: ReissueWitnessView::C12MpAssetMint(C12MpMintWitnessMaterialView {
                        parameter_set_digest: digest,
                        credential_e_rest,
                    }),
                })
                .expect("seeded C12MpAssetMint ReissueWitnessProduct encodes validly")
            })
            .boxed(),
        ReissueWitnessFormDescriptor::C12MpAssetTransfer => (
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
            .prop_map(move |(digest, credential_e_rest, coset_perturbation_r)| {
                ReissueWitnessProduct::try_new(ReissueWitnessProductConstructorParams {
                    form_descriptor,
                    view: ReissueWitnessView::C12MpAssetTransfer(
                        C12MpTransferWitnessMaterialView {
                            parameter_set_digest: digest,
                            credential_e_rest,
                            coset_perturbation_r,
                        },
                    ),
                })
                .expect("seeded C12MpAssetTransfer ReissueWitnessProduct encodes validly")
            })
            .boxed(),
        ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetMint
        | ReissueWitnessFormDescriptor::BonehBoyenBls12_381EntitlementMint
        | ReissueWitnessFormDescriptor::BonehBoyenBn254AssetMint
        | ReissueWitnessFormDescriptor::BonehBoyenBn254EntitlementMint => (
            arb_parameter_set_digest(),
            arb_protocol_witness_wrapper(PAIRING_SCALAR_BYTES, PAIRING_SCALAR_BYTES),
            arb_protocol_witness_wrapper(PAIRING_SCALAR_BYTES, PAIRING_SCALAR_BYTES),
        )
            .prop_map(move |(digest, master_scalar_alpha, issuance_scalar_r)| {
                let inner = BonehBoyenMintWitnessMaterialView {
                    parameter_set_digest: digest,
                    master_scalar_alpha,
                    issuance_scalar_r,
                };
                let view = match form_descriptor {
                    ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetMint => {
                        ReissueWitnessView::BonehBoyenBls12_381AssetMint(inner)
                    }
                    ReissueWitnessFormDescriptor::BonehBoyenBls12_381EntitlementMint => {
                        ReissueWitnessView::BonehBoyenBls12_381EntitlementMint(inner)
                    }
                    ReissueWitnessFormDescriptor::BonehBoyenBn254AssetMint => {
                        ReissueWitnessView::BonehBoyenBn254AssetMint(inner)
                    }
                    _ => ReissueWitnessView::BonehBoyenBn254EntitlementMint(inner),
                };
                ReissueWitnessProduct::try_new(ReissueWitnessProductConstructorParams {
                    form_descriptor,
                    view,
                })
                .expect("seeded BonehBoyenMint ReissueWitnessProduct encodes validly")
            })
            .boxed(),
        ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetTransfer
        | ReissueWitnessFormDescriptor::BonehBoyenBls12_381EntitlementTransfer
        | ReissueWitnessFormDescriptor::BonehBoyenBn254AssetTransfer
        | ReissueWitnessFormDescriptor::BonehBoyenBn254EntitlementTransfer => (
            arb_parameter_set_digest(),
            arb_protocol_witness_wrapper(PAIRING_SCALAR_BYTES, PAIRING_SCALAR_BYTES),
        )
            .prop_map(move |(digest, rerandomization_scalar_s)| {
                let inner = BonehBoyenTransferWitnessMaterialView {
                    parameter_set_digest: digest,
                    rerandomization_scalar_s,
                };
                let view = match form_descriptor {
                    ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetTransfer => {
                        ReissueWitnessView::BonehBoyenBls12_381AssetTransfer(inner)
                    }
                    ReissueWitnessFormDescriptor::BonehBoyenBls12_381EntitlementTransfer => {
                        ReissueWitnessView::BonehBoyenBls12_381EntitlementTransfer(inner)
                    }
                    ReissueWitnessFormDescriptor::BonehBoyenBn254AssetTransfer => {
                        ReissueWitnessView::BonehBoyenBn254AssetTransfer(inner)
                    }
                    _ => ReissueWitnessView::BonehBoyenBn254EntitlementTransfer(inner),
                };
                ReissueWitnessProduct::try_new(ReissueWitnessProductConstructorParams {
                    form_descriptor,
                    view,
                })
                .expect("seeded BonehBoyenTransfer ReissueWitnessProduct encodes validly")
            })
            .boxed(),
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
                move |(digest, credential_e_rest, master_scalar_alpha, issuance_scalar_r)| {
                    ReissueWitnessProduct::try_new(ReissueWitnessProductConstructorParams {
                        form_descriptor,
                        view: ReissueWitnessView::AlternativeDDualEntitlementMint(
                            AlternativeDMintWitnessMaterialView {
                                parameter_set_digest: digest,
                                credential_e_rest,
                                master_scalar_alpha,
                                issuance_scalar_r,
                            },
                        ),
                    })
                    .expect("seeded AlternativeDMint ReissueWitnessProduct encodes validly")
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
                move |(
                    digest,
                    credential_e_rest,
                    coset_perturbation_r,
                    rerandomization_scalar_s,
                )| {
                    ReissueWitnessProduct::try_new(ReissueWitnessProductConstructorParams {
                        form_descriptor,
                        view: ReissueWitnessView::AlternativeDDualEntitlementTransfer(
                            AlternativeDTransferWitnessMaterialView {
                                parameter_set_digest: digest,
                                credential_e_rest,
                                coset_perturbation_r,
                                rerandomization_scalar_s,
                            },
                        ),
                    })
                    .expect("seeded AlternativeDTransfer ReissueWitnessProduct encodes validly")
                },
            )
            .boxed(),
    }
}

/// Multi-sample seeded `proptest` form builder covering every closed [`ReissueWitnessFormDescriptor`] variant.
pub fn arb_reissue_witness_product() -> BoxedStrategy<ReissueWitnessProduct> {
    let arms: Vec<BoxedStrategy<ReissueWitnessProduct>> = ReissueWitnessFormDescriptor::ALL
        .into_iter()
        .map(arb_reissue_witness_product_for_form)
        .collect();
    Union::new(arms).boxed()
}
