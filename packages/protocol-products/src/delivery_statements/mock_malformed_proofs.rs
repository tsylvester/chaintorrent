//! Shrinking malformed-encoding and mismatched-relation `proptest` generators [`arb_malformed_delivery_proof_product`] and [`arb_mismatched_delivery_statement_proof_pair`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use canonical_codec::evm_abi::{
    MalformedEvmAbiStrategyParamsOverrides, arb_malformed_evm_abi_bytes,
    build_malformed_evm_abi_strategy_params,
};
use canonical_codec::field_frame::FieldValue;
use proptest::prelude::{Just, Strategy};
use proptest::strategy::Union;

use crate::credential_forms::{BN254_EIP197_G2_BYTES, PAIRING_SCALAR_BYTES};
use crate::deployment_identity::{BYTES64_IDENTIFIER_BYTES, ENCODING_VERSION_TAG_BYTES};

use super::interface::{
    BLS12_381_SCALAR_MODULUS_BE, BN254_BASE_FIELD_MODULUS_BE, BN254_SCALAR_MODULUS_BE,
    DeliveryProofFormDescriptor, DeliveryPurpose, DeliveryStatementFormDescriptor,
    DeliveryStatementVersion, DeliveryStatementsEncodingVersion, LNP22_FIAT_SHAMIR_ROUND_COUNT,
    MIN_LNP22_REGIME_A_PROOF_BYTES, MIN_LNP22_REGIME_B_PROOF_BYTES, RawBytesStrategy, VerifierForm,
};
use super::interface_error::{
    DeliveryProofProductStrategy, RelatedDeliveryStatementProofPair,
    RelatedDeliveryStatementProofPairStrategy,
};
use super::interface_products::DeliveryProofProduct;
use super::mock_malformed::{
    arb_malformed_delivery_statement_product, decode_raw_v1_evm_fields, encode_raw_v1_evm_fields,
    prepend_v1_tag, prepend_wire_version,
};
use super::mock_proofs::{
    DeliveryProofConstructorParamsOverrides, build_delivery_proof_product,
    proof_view_for_form_and_binding,
};
use super::mock_proptest::{arb_admitted_purpose_for_statement, arb_non_zero_fixed_bytes};
use super::mock_proptest_proofs::{
    arb_delivery_proof_product_for_form, arb_proof_for_form_purpose_and_t3,
};
use super::mock_proptest_statements::arb_statement_for_form_purpose_and_t3;

/// Shrinking malformed-encoding `proptest` generator for [`DeliveryProofProduct`] under `form_descriptor`.
pub fn arb_malformed_delivery_proof_product(
    form_descriptor: DeliveryProofFormDescriptor,
) -> DeliveryProofProductStrategy {
    let schema = form_descriptor
        .schema()
        .expect("DeliveryProofFormDescriptor::schema succeeds");
    let seed_product = build_delivery_proof_product(DeliveryProofConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        view: None,
    });
    let base_fields = decode_raw_v1_evm_fields(&schema, &seed_product.encoding);
    let seed_abi = seed_product.encoding[ENCODING_VERSION_TAG_BYTES..].to_vec();
    let seed_abi_for_high_ver = seed_abi.clone();
    let vf = form_descriptor.verifier_form();

    let mut arms: Vec<RawBytesStrategy> = vec![
        Just(Vec::new()).boxed(),
        Just(prepend_wire_version(0_u8, &seed_abi)).boxed(),
        (2_u8..=u8::MAX)
            .prop_map(move |bad_ver| prepend_wire_version(bad_ver, &seed_abi_for_high_ver))
            .boxed(),
        Just(vec![DeliveryStatementsEncodingVersion::V1.wire_code()]).boxed(),
        arb_malformed_evm_abi_bytes(build_malformed_evm_abi_strategy_params(
            MalformedEvmAbiStrategyParamsOverrides {
                schema: Some(schema.clone()),
                canonical_bytes: Some(seed_abi),
            },
        ))
        .prop_map(prepend_v1_tag)
        .boxed(),
    ];

    let wrong_version = match form_descriptor.statement_version() {
        DeliveryStatementVersion::ChainedSchnorr => DeliveryStatementVersion::UnchainedLnp22,
        DeliveryStatementVersion::UnchainedLnp22
        | DeliveryStatementVersion::AlternativeDConjunctive => {
            DeliveryStatementVersion::ChainedSchnorr
        }
    };
    let wrong_verifier = match vf {
        VerifierForm::SchnorrG2Direct => VerifierForm::SchnorrBn254G2FirstMessage,
        VerifierForm::SchnorrBn254G2FirstMessage => VerifierForm::SchnorrG2Direct,
        VerifierForm::Lnp22VeCat5RegimeB => VerifierForm::Lnp22VeCat3RegimeB,
        VerifierForm::Lnp22VeCat5RegimeA => VerifierForm::Lnp22VeCat3RegimeA,
        VerifierForm::Lnp22VeCat3RegimeB => VerifierForm::Lnp22VeCat5RegimeB,
        VerifierForm::Lnp22VeCat3RegimeA => VerifierForm::Lnp22VeCat5RegimeA,
        VerifierForm::AlternativeDConjunctiveRegimeB => {
            VerifierForm::AlternativeDConjunctiveRegimeA
        }
        VerifierForm::AlternativeDConjunctiveRegimeA => {
            VerifierForm::AlternativeDConjunctiveRegimeB
        }
    };

    struct HeaderMutation {
        index: usize,
        value: FieldValue,
    }

    for mutation in [
        HeaderMutation {
            index: 0,
            value: FieldValue::Uint16(0),
        },
        HeaderMutation {
            index: 0,
            value: FieldValue::Uint16(wrong_version.wire_code()),
        },
        HeaderMutation {
            index: 1,
            value: FieldValue::Uint8(0),
        },
        HeaderMutation {
            index: 1,
            value: FieldValue::Uint8(wrong_verifier.wire_code()),
        },
        HeaderMutation {
            index: 2,
            value: FieldValue::Uint16(0),
        },
        HeaderMutation {
            index: 2,
            value: FieldValue::Uint16(99),
        },
    ] {
        let mut mutated = base_fields.clone();
        mutated[mutation.index] = mutation.value;
        arms.push(Just(encode_raw_v1_evm_fields(&schema, mutated)).boxed());
    }

    for purpose in DeliveryPurpose::ALL {
        if !form_descriptor.admits_purpose(purpose) {
            let mut mutated = base_fields.clone();
            mutated[2] = FieldValue::Uint16(purpose.wire_code());
            arms.push(Just(encode_raw_v1_evm_fields(&schema, mutated)).boxed());
        }
    }

    if form_descriptor.carries_shared_t3_context_digest() {
        let mut zero_t3 = base_fields.clone();
        zero_t3[3] = FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES]);
        arms.push(Just(encode_raw_v1_evm_fields(&schema, zero_t3)).boxed());
    }

    if vf.uses_pairing_verifier() {
        let first_scalar_idx = if form_descriptor.carries_shared_t3_context_digest() {
            4
        } else {
            3
        };
        let scalar_modulus = match vf {
            VerifierForm::SchnorrBn254G2FirstMessage => BN254_SCALAR_MODULUS_BE,
            VerifierForm::SchnorrG2Direct
            | VerifierForm::AlternativeDConjunctiveRegimeB
            | VerifierForm::AlternativeDConjunctiveRegimeA
            | VerifierForm::Lnp22VeCat5RegimeB
            | VerifierForm::Lnp22VeCat5RegimeA
            | VerifierForm::Lnp22VeCat3RegimeB
            | VerifierForm::Lnp22VeCat3RegimeA => BLS12_381_SCALAR_MODULUS_BE,
        };

        let mut zero_scalar = base_fields.clone();
        zero_scalar[first_scalar_idx] = FieldValue::Bytes32([0_u8; PAIRING_SCALAR_BYTES]);
        arms.push(Just(encode_raw_v1_evm_fields(&schema, zero_scalar)).boxed());

        let mut mod_scalar = base_fields.clone();
        mod_scalar[first_scalar_idx] = FieldValue::Bytes32(scalar_modulus);
        arms.push(Just(encode_raw_v1_evm_fields(&schema, mod_scalar)).boxed());

        let mut max_scalar = base_fields.clone();
        max_scalar[first_scalar_idx] = FieldValue::Bytes32([u8::MAX; PAIRING_SCALAR_BYTES]);
        arms.push(Just(encode_raw_v1_evm_fields(&schema, max_scalar)).boxed());
    }

    if vf.requires_g2_first_messages() {
        let first_g2_idx = base_fields.len() - 3;
        let mut zero_g2 = base_fields.clone();
        zero_g2[first_g2_idx] = FieldValue::Bytes(vec![0_u8; BN254_EIP197_G2_BYTES]);
        arms.push(Just(encode_raw_v1_evm_fields(&schema, zero_g2)).boxed());

        let mut bad_coord_bytes = [0x01_u8; BN254_EIP197_G2_BYTES];
        bad_coord_bytes[..PAIRING_SCALAR_BYTES].copy_from_slice(&BN254_BASE_FIELD_MODULUS_BE);
        let mut bad_coord = base_fields.clone();
        bad_coord[first_g2_idx] = FieldValue::Bytes(bad_coord_bytes.to_vec());
        arms.push(Just(encode_raw_v1_evm_fields(&schema, bad_coord)).boxed());
    }

    if vf.uses_lattice_verifier() {
        let abdlop_idx = base_fields.len() - 1;
        let round_start_idx = abdlop_idx - LNP22_FIAT_SHAMIR_ROUND_COUNT;

        let mut zero_round = base_fields.clone();
        zero_round[round_start_idx] = FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES]);
        arms.push(Just(encode_raw_v1_evm_fields(&schema, zero_round)).boxed());

        let mut dup_round = base_fields.clone();
        dup_round[round_start_idx + 2] = dup_round[round_start_idx].clone();
        arms.push(Just(encode_raw_v1_evm_fields(&schema, dup_round)).boxed());

        let zero_abdlop_len = if vf.is_statistically_binding_regime_a() {
            MIN_LNP22_REGIME_A_PROOF_BYTES
        } else {
            MIN_LNP22_REGIME_B_PROOF_BYTES
        };
        let mut zero_abdlop = base_fields;
        zero_abdlop[abdlop_idx] = FieldValue::Bytes(vec![0_u8; zero_abdlop_len]);
        arms.push(Just(encode_raw_v1_evm_fields(&schema, zero_abdlop)).boxed());
    }

    Union::new(arms)
        .prop_map(move |encoding| DeliveryProofProduct {
            form_descriptor,
            encoding,
        })
        .boxed()
}

/// Shrinking mismatched-relation `proptest` generator for `(DeliveryStatementProduct, DeliveryProofProduct)` pairs under `statement_form`.
pub fn arb_mismatched_delivery_statement_proof_pair(
    statement_form: DeliveryStatementFormDescriptor,
) -> RelatedDeliveryStatementProofPairStrategy {
    let expected_proof_form = statement_form.expected_proof_form();
    let wrong_proof_form = match expected_proof_form {
        DeliveryProofFormDescriptor::SchnorrG2DirectMint => {
            DeliveryProofFormDescriptor::SchnorrG2DirectTransfer
        }
        DeliveryProofFormDescriptor::SchnorrG2DirectTransfer => {
            DeliveryProofFormDescriptor::SchnorrG2DirectMint
        }
        DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageMint => {
            DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageTransfer
        }
        DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageTransfer => {
            DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageMint
        }
        DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB => {
            DeliveryProofFormDescriptor::Lnp22VeCat3RegimeB
        }
        DeliveryProofFormDescriptor::Lnp22VeCat5RegimeA => {
            DeliveryProofFormDescriptor::Lnp22VeCat3RegimeA
        }
        DeliveryProofFormDescriptor::Lnp22VeCat3RegimeB => {
            DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB
        }
        DeliveryProofFormDescriptor::Lnp22VeCat3RegimeA => {
            DeliveryProofFormDescriptor::Lnp22VeCat5RegimeA
        }
        DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeBMint => {
            DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeBTransfer
        }
        DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeBTransfer => {
            DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeBMint
        }
        DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeAMint => {
            DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeATransfer
        }
        DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeATransfer => {
            DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeAMint
        }
    };

    let mut arms: Vec<RelatedDeliveryStatementProofPairStrategy> = Vec::new();

    // 1. Valid statement paired with a valid proof of a mismatched proof form descriptor.
    arms.push(
        (
            arb_statement_for_form_purpose_and_t3(
                statement_form,
                arb_admitted_purpose_for_statement(statement_form),
                arb_non_zero_fixed_bytes::<BYTES64_IDENTIFIER_BYTES>(),
            ),
            arb_delivery_proof_product_for_form(wrong_proof_form),
        )
            .prop_map(|(statement, proof)| RelatedDeliveryStatementProofPair { statement, proof })
            .boxed(),
    );

    // 2. Malformed statement paired with a valid proof of `expected_proof_form`.
    arms.push(
        (
            arb_malformed_delivery_statement_product(statement_form),
            arb_delivery_proof_product_for_form(expected_proof_form),
        )
            .prop_map(|(statement, proof)| RelatedDeliveryStatementProofPair { statement, proof })
            .boxed(),
    );

    // 3. Valid statement and valid proof of `expected_proof_form` carrying distinct admitted DeliveryPurpose values.
    let admitted_purposes: Vec<DeliveryPurpose> = DeliveryPurpose::ALL
        .into_iter()
        .filter(|&p| statement_form.admits_purpose(p))
        .collect();
    if admitted_purposes.len() >= 2 {
        let p_stmt = admitted_purposes[0];
        let p_proof = admitted_purposes[1];
        let shared_t3 = [0xA5_u8; BYTES64_IDENTIFIER_BYTES];
        let fixed_proof = build_delivery_proof_product(DeliveryProofConstructorParamsOverrides {
            form_descriptor: Some(expected_proof_form),
            view: Some(proof_view_for_form_and_binding(
                expected_proof_form,
                Some(p_proof),
                Some(shared_t3),
            )),
        });
        arms.push(
            arb_statement_for_form_purpose_and_t3(
                statement_form,
                Just(p_stmt).boxed(),
                Just(shared_t3).boxed(),
            )
            .prop_map(move |statement| RelatedDeliveryStatementProofPair {
                statement,
                proof: fixed_proof.clone(),
            })
            .boxed(),
        );
    }

    // 4. On AlternativeDConjunctive*, matching form and purpose with distinct shared_t3_context_digest values.
    if statement_form.carries_shared_t3_context_digest() {
        let p = admitted_purposes[0];
        arms.push(
            (
                arb_statement_for_form_purpose_and_t3(
                    statement_form,
                    Just(p).boxed(),
                    Just([0xA5_u8; BYTES64_IDENTIFIER_BYTES]).boxed(),
                ),
                arb_proof_for_form_purpose_and_t3(
                    expected_proof_form,
                    Just(p).boxed(),
                    Just([0xB7_u8; BYTES64_IDENTIFIER_BYTES]).boxed(),
                ),
            )
                .prop_map(|(statement, proof)| RelatedDeliveryStatementProofPair {
                    statement,
                    proof,
                })
                .boxed(),
        );
    }

    Union::new(arms).boxed()
}
