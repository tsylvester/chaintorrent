//! Multi-sample seeded `proptest` form builders (`arb_pop_statement_product_for_form`, `arb_pop_statement_product`) for [`PopStatementProduct`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use proptest::prelude::Strategy;
use proptest::strategy::Union;

use crate::credential_forms::{BN254_EIP196_G1_BYTES, BN254_EIP197_G2_BYTES, PAIRING_SCALAR_BYTES};
use crate::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, arb_compatibility_suite_id, arb_principal_id,
};
use crate::key_commitment::{ML_DSA_87_SIGNATURE_BYTES, arb_handshake_key_commitment};

use super::interface::{
    MAX_MLWE_T1_POP_PROOF_BYTES, MIN_MLWE_T1_POP_PROOF_BYTES, PopStatementFormDescriptor,
};
use super::interface_error::PopStatementProductStrategy;
use super::interface_keys_and_pop::{
    AlternativeDDualPopStatementView, MlweT1PopStatementView, PairwiseDeviceBindingPopView,
    PopStatementProduct, PopStatementProductConstructorParams, PopStatementView,
    SchnorrBls12_381PopStatementView, SchnorrBn254PopStatementView,
};
use super::mock_proptest::{
    arb_eip2537_g1_bytes, arb_eip2537_g2_bytes, arb_initial_pq_anchor, arb_non_zero_bounded_vec,
    arb_non_zero_fixed_bytes,
};

/// Multi-sample seeded `proptest` form builder for [`PopStatementProduct`] under `form_descriptor`.
pub fn arb_pop_statement_product_for_form(
    form_descriptor: PopStatementFormDescriptor,
) -> PopStatementProductStrategy {
    match form_descriptor {
        PopStatementFormDescriptor::MlweCat5T1ShortKeyPop
        | PopStatementFormDescriptor::MlweCat3T1ShortKeyPop => (
            arb_compatibility_suite_id(),
            arb_principal_id(),
            arb_handshake_key_commitment(),
            arb_non_zero_fixed_bytes::<BYTES64_IDENTIFIER_BYTES>(),
            arb_non_zero_bounded_vec(MIN_MLWE_T1_POP_PROOF_BYTES, MAX_MLWE_T1_POP_PROOF_BYTES),
        )
            .prop_map(
                move |(
                    suite_id,
                    recipient_principal,
                    signer_key_commitment,
                    public_key_digest,
                    t1_pop_proof_bytes,
                )| {
                    let inner = MlweT1PopStatementView {
                        suite_id,
                        recipient_principal,
                        signer_key_commitment,
                        public_key_digest,
                        t1_pop_proof_bytes,
                    };
                    let view =
                        if form_descriptor == PopStatementFormDescriptor::MlweCat5T1ShortKeyPop {
                            PopStatementView::MlweCat5T1ShortKeyPop(inner)
                        } else {
                            PopStatementView::MlweCat3T1ShortKeyPop(inner)
                        };
                    PopStatementProduct::try_new(PopStatementProductConstructorParams {
                        form_descriptor,
                        view,
                    })
                    .expect("seeded Module-LWE T1 PoP encodes validly")
                },
            )
            .boxed(),
        PopStatementFormDescriptor::SchnorrBls12_381Pop => (
            arb_compatibility_suite_id(),
            arb_principal_id(),
            arb_handshake_key_commitment(),
            arb_non_zero_fixed_bytes::<BYTES64_IDENTIFIER_BYTES>(),
            arb_eip2537_g1_bytes(),
            arb_non_zero_fixed_bytes::<PAIRING_SCALAR_BYTES>(),
            arb_eip2537_g2_bytes(),
            arb_non_zero_fixed_bytes::<PAIRING_SCALAR_BYTES>(),
        )
            .prop_map(
                move |(
                    suite_id,
                    recipient_principal,
                    signer_key_commitment,
                    public_key_digest,
                    commitment_r1_g1,
                    response_s1,
                    commitment_r2_g2,
                    response_s2,
                )| {
                    PopStatementProduct::try_new(PopStatementProductConstructorParams {
                        form_descriptor,
                        view: PopStatementView::SchnorrBls12_381Pop(
                            SchnorrBls12_381PopStatementView {
                                suite_id,
                                recipient_principal,
                                signer_key_commitment,
                                public_key_digest,
                                commitment_r1_g1,
                                response_s1,
                                commitment_r2_g2,
                                response_s2,
                            },
                        ),
                    })
                    .expect("seeded SchnorrBls12_381Pop encodes validly")
                },
            )
            .boxed(),
        PopStatementFormDescriptor::SchnorrBn254Pop => (
            arb_compatibility_suite_id(),
            arb_principal_id(),
            arb_handshake_key_commitment(),
            arb_non_zero_fixed_bytes::<BYTES64_IDENTIFIER_BYTES>(),
            arb_non_zero_fixed_bytes::<BN254_EIP196_G1_BYTES>(),
            arb_non_zero_fixed_bytes::<PAIRING_SCALAR_BYTES>(),
            arb_non_zero_fixed_bytes::<BN254_EIP197_G2_BYTES>(),
            arb_non_zero_fixed_bytes::<PAIRING_SCALAR_BYTES>(),
        )
            .prop_map(
                move |(
                    suite_id,
                    recipient_principal,
                    signer_key_commitment,
                    public_key_digest,
                    commitment_r1_g1,
                    response_s1,
                    commitment_r2_g2,
                    response_s2,
                )| {
                    PopStatementProduct::try_new(PopStatementProductConstructorParams {
                        form_descriptor,
                        view: PopStatementView::SchnorrBn254Pop(SchnorrBn254PopStatementView {
                            suite_id,
                            recipient_principal,
                            signer_key_commitment,
                            public_key_digest,
                            commitment_r1_g1,
                            response_s1,
                            commitment_r2_g2,
                            response_s2,
                        }),
                    })
                    .expect("seeded SchnorrBn254Pop encodes validly")
                },
            )
            .boxed(),
        PopStatementFormDescriptor::AlternativeDDualPop => (
            arb_compatibility_suite_id(),
            arb_principal_id(),
            arb_handshake_key_commitment(),
            arb_non_zero_fixed_bytes::<BYTES64_IDENTIFIER_BYTES>(),
            arb_non_zero_bounded_vec(MIN_MLWE_T1_POP_PROOF_BYTES, MAX_MLWE_T1_POP_PROOF_BYTES),
            arb_eip2537_g1_bytes(),
            arb_non_zero_fixed_bytes::<PAIRING_SCALAR_BYTES>(),
            arb_eip2537_g2_bytes(),
            arb_non_zero_fixed_bytes::<PAIRING_SCALAR_BYTES>(),
        )
            .prop_map(
                move |(
                    suite_id,
                    recipient_principal,
                    signer_key_commitment,
                    public_key_digest,
                    t1_pop_proof_bytes,
                    commitment_r1_g1,
                    response_s1,
                    commitment_r2_g2,
                    response_s2,
                )| {
                    PopStatementProduct::try_new(PopStatementProductConstructorParams {
                        form_descriptor,
                        view: PopStatementView::AlternativeDDualPop(
                            AlternativeDDualPopStatementView {
                                suite_id,
                                recipient_principal,
                                signer_key_commitment,
                                public_key_digest,
                                t1_pop_proof_bytes,
                                commitment_r1_g1,
                                response_s1,
                                commitment_r2_g2,
                                response_s2,
                            },
                        ),
                    })
                    .expect("seeded AlternativeDDualPop encodes validly")
                },
            )
            .boxed(),
        PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding
        | PopStatementFormDescriptor::MlKem1024P384PairwiseDeviceBinding => (
            arb_initial_pq_anchor(),
            arb_non_zero_fixed_bytes::<BYTES64_IDENTIFIER_BYTES>(),
            arb_non_zero_fixed_bytes::<BYTES64_IDENTIFIER_BYTES>(),
            arb_non_zero_bounded_vec(ML_DSA_87_SIGNATURE_BYTES, ML_DSA_87_SIGNATURE_BYTES),
        )
            .prop_map(
                move |(
                    reader_pq_key_commitment,
                    ephemeral_public_key_digest,
                    session_commitment_digest,
                    reader_mldsa87_signature,
                )| {
                    let inner = PairwiseDeviceBindingPopView {
                        reader_pq_key_commitment,
                        ephemeral_public_key_digest,
                        session_commitment_digest,
                        reader_mldsa87_signature,
                    };
                    let view = if form_descriptor
                        == PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding
                    {
                        PopStatementView::MlKem1024PairwiseDeviceBinding(inner)
                    } else {
                        PopStatementView::MlKem1024P384PairwiseDeviceBinding(inner)
                    };
                    PopStatementProduct::try_new(PopStatementProductConstructorParams {
                        form_descriptor,
                        view,
                    })
                    .expect("seeded pairwise device-binding PoP encodes validly")
                },
            )
            .boxed(),
    }
}

/// Multi-sample seeded `proptest` form builder covering every closed [`PopStatementFormDescriptor`] variant.
pub fn arb_pop_statement_product() -> PopStatementProductStrategy {
    let arms: Vec<PopStatementProductStrategy> = PopStatementFormDescriptor::ALL
        .into_iter()
        .map(arb_pop_statement_product_for_form)
        .collect();
    Union::new(arms).boxed()
}
