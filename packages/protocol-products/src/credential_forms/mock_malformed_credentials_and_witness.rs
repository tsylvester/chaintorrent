//! Shrinking malformed-encoding `proptest` generators (`arb_malformed_*`) for `CredentialProduct`, `SingleUseCredentialProduct`, and `ReissueWitnessProduct`.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseScope, SingleUseWrapperConstructorParamsOverrides,
    build_public_single_use_wrapper,
};
use canonical_codec::field_frame::FieldValue;
use proptest::prelude::{BoxedStrategy, Just, Strategy};
use proptest::prop_oneof;
use proptest::strategy::Union;

use crate::deployment_identity::BYTES64_IDENTIFIER_BYTES;

use super::interface::{
    BLS12_381_EIP2537_G1_BYTES, BN254_EIP196_G1_BYTES, BN254_EIP197_G2_BYTES,
    CredentialProductFormDescriptor, ENCODING_VERSION_TAG_BYTES,
    MIN_C12_MP_COSET_PERTURBATION_R_BYTES, MIN_C12_MP_CREDENTIAL_E_REST_BYTES,
    PAIRING_SCALAR_BYTES, ReissueWitnessFormDescriptor,
};
use super::interface_products::{CredentialProduct, SingleUseCredentialProduct};
use super::interface_witness_and_error::ReissueWitnessProduct;
use super::mock::{
    DEFAULT_BLS_G1_BYTE, DEFAULT_BLS_G2_BYTE, DEFAULT_BN_G1_BYTE, DEFAULT_BN_G2_BYTE,
    DEFAULT_COSET_R_BYTE, DEFAULT_CREDENTIAL_E_REST_BYTE, DEFAULT_ISSUANCE_SCALAR_R_BYTE,
    DEFAULT_RERANDOM_SCALAR_S_BYTE, DEFAULT_SCALAR_ALPHA_BYTE, canonical_eip2537_g1_bytes,
    canonical_eip2537_g2_bytes,
};
use super::mock_credentials_and_witness::{
    CredentialProductConstructorParamsOverrides,
    SingleUseCredentialProductConstructorParamsOverrides, build_credential_product,
    build_single_use_credential_product,
};
use super::mock_malformed::{
    NON_ZERO_DIGEST_BYTES, ZERO_DIGEST_BYTES, build_header_plus_tail,
    encode_versioned_raw_evm_frame, make_decrypted_credential_form, make_protocol_witness_form,
    mismatched_credential_form_code, mismatched_identity_scope_code,
    mismatched_witness_origin_code, non_canonical_eip2537_vec, unsupported_version_bytes_strategy,
    v1_prefixed_evm_wire_corruption_strategy, wrap_raw_secret_bytes, wrap_raw_single_use_bytes,
};
use super::mock_witness_and_conformance::{
    ReissueWitnessProductConstructorParamsOverrides, build_reissue_witness_product,
};

fn build_witness_header_plus_tail(
    cf_code: u8,
    scope_code: u8,
    origin_code: u8,
    digest: [u8; BYTES64_IDENTIFIER_BYTES],
    tail: Vec<FieldValue>,
) -> Vec<FieldValue> {
    let mut fields = Vec::with_capacity(4 + tail.len());
    fields.push(FieldValue::Uint8(cf_code));
    fields.push(FieldValue::Uint8(scope_code));
    fields.push(FieldValue::Uint8(origin_code));
    fields.push(FieldValue::Bytes64(digest));
    fields.extend(tail);
    fields
}

const fn credential_bls_g1_slot(form_descriptor: CredentialProductFormDescriptor) -> Option<usize> {
    match form_descriptor {
        CredentialProductFormDescriptor::BonehBoyenBls12_381Asset
        | CredentialProductFormDescriptor::BonehBoyenBls12_381Entitlement => Some(0),
        CredentialProductFormDescriptor::AlternativeDDualEntitlement => Some(1),
        CredentialProductFormDescriptor::C12MpCat5Asset
        | CredentialProductFormDescriptor::C12MpCat3Asset
        | CredentialProductFormDescriptor::BonehBoyenBn254Asset
        | CredentialProductFormDescriptor::BonehBoyenBn254Entitlement => None,
    }
}

fn malformed_credential_wire_bytes_for_form(
    form_descriptor: CredentialProductFormDescriptor,
    canonical_abi_bytes: Vec<u8>,
) -> BoxedStrategy<Vec<u8>> {
    let schema = form_descriptor
        .schema()
        .expect("CredentialProductFormDescriptor::schema succeeds");
    let cf = form_descriptor.credential_form();
    let scope = form_descriptor.identity_scope();
    let (valid_tail, zero_tail) = match form_descriptor {
        CredentialProductFormDescriptor::C12MpCat5Asset
        | CredentialProductFormDescriptor::C12MpCat3Asset => (
            vec![FieldValue::Bytes(vec![
                DEFAULT_CREDENTIAL_E_REST_BYTE;
                MIN_C12_MP_CREDENTIAL_E_REST_BYTES
            ])],
            vec![FieldValue::Bytes(vec![
                0_u8;
                MIN_C12_MP_CREDENTIAL_E_REST_BYTES
            ])],
        ),
        CredentialProductFormDescriptor::BonehBoyenBls12_381Asset
        | CredentialProductFormDescriptor::BonehBoyenBls12_381Entitlement => (
            vec![
                FieldValue::Bytes(canonical_eip2537_g1_bytes(DEFAULT_BLS_G1_BYTE).to_vec()),
                FieldValue::Bytes(canonical_eip2537_g2_bytes(DEFAULT_BLS_G2_BYTE).to_vec()),
            ],
            vec![
                FieldValue::Bytes(vec![0_u8; BLS12_381_EIP2537_G1_BYTES]),
                FieldValue::Bytes(canonical_eip2537_g2_bytes(DEFAULT_BLS_G2_BYTE).to_vec()),
            ],
        ),
        CredentialProductFormDescriptor::BonehBoyenBn254Asset
        | CredentialProductFormDescriptor::BonehBoyenBn254Entitlement => (
            vec![
                FieldValue::Bytes(vec![DEFAULT_BN_G1_BYTE; BN254_EIP196_G1_BYTES]),
                FieldValue::Bytes(vec![DEFAULT_BN_G2_BYTE; BN254_EIP197_G2_BYTES]),
            ],
            vec![
                FieldValue::Bytes(vec![0_u8; BN254_EIP196_G1_BYTES]),
                FieldValue::Bytes(vec![DEFAULT_BN_G2_BYTE; BN254_EIP197_G2_BYTES]),
            ],
        ),
        CredentialProductFormDescriptor::AlternativeDDualEntitlement => (
            vec![
                FieldValue::Bytes(vec![
                    DEFAULT_CREDENTIAL_E_REST_BYTE;
                    MIN_C12_MP_CREDENTIAL_E_REST_BYTES
                ]),
                FieldValue::Bytes(canonical_eip2537_g1_bytes(DEFAULT_BLS_G1_BYTE).to_vec()),
                FieldValue::Bytes(canonical_eip2537_g2_bytes(DEFAULT_BLS_G2_BYTE).to_vec()),
            ],
            vec![
                FieldValue::Bytes(vec![
                    DEFAULT_CREDENTIAL_E_REST_BYTE;
                    MIN_C12_MP_CREDENTIAL_E_REST_BYTES
                ]),
                FieldValue::Bytes(vec![0_u8; BLS12_381_EIP2537_G1_BYTES]),
                FieldValue::Bytes(canonical_eip2537_g2_bytes(DEFAULT_BLS_G2_BYTE).to_vec()),
            ],
        ),
    };

    let mut arms: Vec<BoxedStrategy<Vec<u8>>> = vec![
        unsupported_version_bytes_strategy(canonical_abi_bytes.clone()),
        v1_prefixed_evm_wire_corruption_strategy(schema.clone(), canonical_abi_bytes),
        Just(encode_versioned_raw_evm_frame(
            &schema,
            build_header_plus_tail(
                0_u8,
                scope.wire_code(),
                NON_ZERO_DIGEST_BYTES,
                valid_tail.clone(),
            ),
        ))
        .boxed(),
        Just(encode_versioned_raw_evm_frame(
            &schema,
            build_header_plus_tail(
                mismatched_credential_form_code(cf),
                scope.wire_code(),
                NON_ZERO_DIGEST_BYTES,
                valid_tail.clone(),
            ),
        ))
        .boxed(),
        Just(encode_versioned_raw_evm_frame(
            &schema,
            build_header_plus_tail(
                cf.wire_code(),
                mismatched_identity_scope_code(scope),
                NON_ZERO_DIGEST_BYTES,
                valid_tail.clone(),
            ),
        ))
        .boxed(),
        Just(encode_versioned_raw_evm_frame(
            &schema,
            build_header_plus_tail(
                cf.wire_code(),
                scope.wire_code(),
                ZERO_DIGEST_BYTES,
                valid_tail.clone(),
            ),
        ))
        .boxed(),
        Just(encode_versioned_raw_evm_frame(
            &schema,
            build_header_plus_tail(
                cf.wire_code(),
                scope.wire_code(),
                NON_ZERO_DIGEST_BYTES,
                zero_tail,
            ),
        ))
        .boxed(),
    ];

    if let Some(g1_slot) = credential_bls_g1_slot(form_descriptor) {
        let pad_schema = schema;
        let base_tail = valid_tail;
        arms.push(
            non_canonical_eip2537_vec(canonical_eip2537_g1_bytes(DEFAULT_BLS_G1_BYTE).to_vec())
                .prop_map(move |dirty_g1| {
                    let mut tail = base_tail.clone();
                    tail[g1_slot] = FieldValue::Bytes(dirty_g1);
                    encode_versioned_raw_evm_frame(
                        &pad_schema,
                        build_header_plus_tail(
                            cf.wire_code(),
                            scope.wire_code(),
                            NON_ZERO_DIGEST_BYTES,
                            tail,
                        ),
                    )
                })
                .boxed(),
        );
    }

    Union::new(arms).boxed()
}

/// Shrinking malformed-encoding `proptest` generator for [`CredentialProduct`] under `form_descriptor`.
pub fn arb_malformed_credential_product(
    form_descriptor: CredentialProductFormDescriptor,
) -> BoxedStrategy<CredentialProduct> {
    let seed_product = build_credential_product(CredentialProductConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        view: None,
    });
    let canonical_versioned = seed_product.encoding.expose_secret_bytes().to_vec();
    let canonical_abi_bytes = canonical_versioned[ENCODING_VERSION_TAG_BYTES..].to_vec();
    let corrupt_wire =
        malformed_credential_wire_bytes_for_form(form_descriptor, canonical_abi_bytes)
            .prop_map(move |bytes| CredentialProduct {
                form_descriptor,
                encoding: wrap_raw_secret_bytes(make_decrypted_credential_form, bytes),
            })
            .boxed();
    let wrong_material = Just(canonical_versioned)
        .prop_map(move |bytes| CredentialProduct {
            form_descriptor,
            encoding: wrap_raw_secret_bytes(make_protocol_witness_form, bytes),
        })
        .boxed();
    prop_oneof![corrupt_wire, wrong_material].boxed()
}

/// Shrinking malformed-encoding `proptest` generator for [`SingleUseCredentialProduct`] under `form_descriptor`.
pub fn arb_malformed_single_use_credential_product(
    form_descriptor: CredentialProductFormDescriptor,
) -> BoxedStrategy<SingleUseCredentialProduct> {
    let seed_product =
        build_single_use_credential_product(SingleUseCredentialProductConstructorParamsOverrides {
            form_descriptor: Some(form_descriptor),
            view: None,
        });
    let canonical_versioned = seed_product.encoding.expose_secret_bytes().to_vec();
    let canonical_abi_bytes = canonical_versioned[ENCODING_VERSION_TAG_BYTES..].to_vec();
    let single_use_scope = form_descriptor.identity_scope().to_single_use_scope();
    let corrupt_wire =
        malformed_credential_wire_bytes_for_form(form_descriptor, canonical_abi_bytes)
            .prop_map(move |bytes| SingleUseCredentialProduct {
                form_descriptor,
                encoding: wrap_raw_single_use_bytes(
                    single_use_scope,
                    make_decrypted_credential_form,
                    bytes,
                ),
            })
            .boxed();
    let wrong_wrapper = Just(canonical_versioned.clone())
        .prop_map(move |bytes| SingleUseCredentialProduct {
            form_descriptor,
            encoding: wrap_raw_single_use_bytes(
                SingleUseScope::Unscoped,
                make_protocol_witness_form,
                bytes,
            ),
        })
        .boxed();
    let public_wrapper = Just(canonical_versioned)
        .prop_map(move |bytes| SingleUseCredentialProduct {
            form_descriptor,
            encoding: build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: None,
                material: Some(SingleUseMaterial::Public(bytes)),
            }),
        })
        .boxed();
    prop_oneof![corrupt_wire, wrong_wrapper, public_wrapper].boxed()
}

/// Shrinking malformed-encoding `proptest` generator for [`ReissueWitnessProduct`] under `form_descriptor`.
pub fn arb_malformed_reissue_witness_product(
    form_descriptor: ReissueWitnessFormDescriptor,
) -> BoxedStrategy<ReissueWitnessProduct> {
    let schema = form_descriptor
        .schema()
        .expect("ReissueWitnessFormDescriptor::schema succeeds");
    let seed_product =
        build_reissue_witness_product(ReissueWitnessProductConstructorParamsOverrides {
            form_descriptor: Some(form_descriptor),
            view: None,
        });
    let canonical_versioned = seed_product.encoding.expose_secret_bytes().to_vec();
    let canonical_abi_bytes = canonical_versioned[ENCODING_VERSION_TAG_BYTES..].to_vec();
    let cf = form_descriptor.credential_form();
    let scope = form_descriptor.identity_scope();
    let origin = form_descriptor.witness_origin();
    let single_use_scope = scope.to_single_use_scope();

    let (valid_tail, zero_tail) = match form_descriptor {
        ReissueWitnessFormDescriptor::C12MpCat5AssetMint
        | ReissueWitnessFormDescriptor::C12MpCat3AssetMint => (
            vec![FieldValue::Bytes(vec![
                DEFAULT_CREDENTIAL_E_REST_BYTE;
                MIN_C12_MP_CREDENTIAL_E_REST_BYTES
            ])],
            vec![FieldValue::Bytes(vec![
                0_u8;
                MIN_C12_MP_CREDENTIAL_E_REST_BYTES
            ])],
        ),
        ReissueWitnessFormDescriptor::C12MpCat5AssetTransfer
        | ReissueWitnessFormDescriptor::C12MpCat3AssetTransfer => (
            vec![
                FieldValue::Bytes(vec![
                    DEFAULT_CREDENTIAL_E_REST_BYTE;
                    MIN_C12_MP_CREDENTIAL_E_REST_BYTES
                ]),
                FieldValue::Bytes(vec![
                    DEFAULT_COSET_R_BYTE;
                    MIN_C12_MP_COSET_PERTURBATION_R_BYTES
                ]),
            ],
            vec![
                FieldValue::Bytes(vec![
                    DEFAULT_CREDENTIAL_E_REST_BYTE;
                    MIN_C12_MP_CREDENTIAL_E_REST_BYTES
                ]),
                FieldValue::Bytes(vec![0_u8; MIN_C12_MP_COSET_PERTURBATION_R_BYTES]),
            ],
        ),
        ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetMint
        | ReissueWitnessFormDescriptor::BonehBoyenBls12_381EntitlementMint
        | ReissueWitnessFormDescriptor::BonehBoyenBn254AssetMint
        | ReissueWitnessFormDescriptor::BonehBoyenBn254EntitlementMint => (
            vec![
                FieldValue::Bytes32([DEFAULT_SCALAR_ALPHA_BYTE; PAIRING_SCALAR_BYTES]),
                FieldValue::Bytes32([DEFAULT_ISSUANCE_SCALAR_R_BYTE; PAIRING_SCALAR_BYTES]),
            ],
            vec![
                FieldValue::Bytes32([DEFAULT_SCALAR_ALPHA_BYTE; PAIRING_SCALAR_BYTES]),
                FieldValue::Bytes32([0_u8; PAIRING_SCALAR_BYTES]),
            ],
        ),
        ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetTransfer
        | ReissueWitnessFormDescriptor::BonehBoyenBls12_381EntitlementTransfer
        | ReissueWitnessFormDescriptor::BonehBoyenBn254AssetTransfer
        | ReissueWitnessFormDescriptor::BonehBoyenBn254EntitlementTransfer => (
            vec![FieldValue::Bytes32(
                [DEFAULT_RERANDOM_SCALAR_S_BYTE; PAIRING_SCALAR_BYTES],
            )],
            vec![FieldValue::Bytes32([0_u8; PAIRING_SCALAR_BYTES])],
        ),
        ReissueWitnessFormDescriptor::AlternativeDDualEntitlementMint => (
            vec![
                FieldValue::Bytes(vec![
                    DEFAULT_CREDENTIAL_E_REST_BYTE;
                    MIN_C12_MP_CREDENTIAL_E_REST_BYTES
                ]),
                FieldValue::Bytes32([DEFAULT_SCALAR_ALPHA_BYTE; PAIRING_SCALAR_BYTES]),
                FieldValue::Bytes32([DEFAULT_ISSUANCE_SCALAR_R_BYTE; PAIRING_SCALAR_BYTES]),
            ],
            vec![
                FieldValue::Bytes(vec![
                    DEFAULT_CREDENTIAL_E_REST_BYTE;
                    MIN_C12_MP_CREDENTIAL_E_REST_BYTES
                ]),
                FieldValue::Bytes32([0_u8; PAIRING_SCALAR_BYTES]),
                FieldValue::Bytes32([DEFAULT_ISSUANCE_SCALAR_R_BYTE; PAIRING_SCALAR_BYTES]),
            ],
        ),
        ReissueWitnessFormDescriptor::AlternativeDDualEntitlementTransfer => (
            vec![
                FieldValue::Bytes(vec![
                    DEFAULT_CREDENTIAL_E_REST_BYTE;
                    MIN_C12_MP_CREDENTIAL_E_REST_BYTES
                ]),
                FieldValue::Bytes(vec![
                    DEFAULT_COSET_R_BYTE;
                    MIN_C12_MP_COSET_PERTURBATION_R_BYTES
                ]),
                FieldValue::Bytes32([DEFAULT_RERANDOM_SCALAR_S_BYTE; PAIRING_SCALAR_BYTES]),
            ],
            vec![
                FieldValue::Bytes(vec![
                    DEFAULT_CREDENTIAL_E_REST_BYTE;
                    MIN_C12_MP_CREDENTIAL_E_REST_BYTES
                ]),
                FieldValue::Bytes(vec![
                    DEFAULT_COSET_R_BYTE;
                    MIN_C12_MP_COSET_PERTURBATION_R_BYTES
                ]),
                FieldValue::Bytes32([0_u8; PAIRING_SCALAR_BYTES]),
            ],
        ),
    };

    let wire_arms: Vec<BoxedStrategy<Vec<u8>>> = vec![
        unsupported_version_bytes_strategy(canonical_abi_bytes.clone()),
        v1_prefixed_evm_wire_corruption_strategy(schema.clone(), canonical_abi_bytes),
        Just(encode_versioned_raw_evm_frame(
            &schema,
            build_witness_header_plus_tail(
                0_u8,
                scope.wire_code(),
                origin.wire_code(),
                NON_ZERO_DIGEST_BYTES,
                valid_tail.clone(),
            ),
        ))
        .boxed(),
        Just(encode_versioned_raw_evm_frame(
            &schema,
            build_witness_header_plus_tail(
                mismatched_credential_form_code(cf),
                scope.wire_code(),
                origin.wire_code(),
                NON_ZERO_DIGEST_BYTES,
                valid_tail.clone(),
            ),
        ))
        .boxed(),
        Just(encode_versioned_raw_evm_frame(
            &schema,
            build_witness_header_plus_tail(
                cf.wire_code(),
                mismatched_identity_scope_code(scope),
                origin.wire_code(),
                NON_ZERO_DIGEST_BYTES,
                valid_tail.clone(),
            ),
        ))
        .boxed(),
        Just(encode_versioned_raw_evm_frame(
            &schema,
            build_witness_header_plus_tail(
                cf.wire_code(),
                scope.wire_code(),
                mismatched_witness_origin_code(origin),
                NON_ZERO_DIGEST_BYTES,
                valid_tail.clone(),
            ),
        ))
        .boxed(),
        Just(encode_versioned_raw_evm_frame(
            &schema,
            build_witness_header_plus_tail(
                cf.wire_code(),
                scope.wire_code(),
                origin.wire_code(),
                ZERO_DIGEST_BYTES,
                valid_tail,
            ),
        ))
        .boxed(),
        Just(encode_versioned_raw_evm_frame(
            &schema,
            build_witness_header_plus_tail(
                cf.wire_code(),
                scope.wire_code(),
                origin.wire_code(),
                NON_ZERO_DIGEST_BYTES,
                zero_tail,
            ),
        ))
        .boxed(),
    ];

    let corrupt_wire = Union::new(wire_arms)
        .prop_map(move |bytes| ReissueWitnessProduct {
            form_descriptor,
            encoding: wrap_raw_single_use_bytes(
                single_use_scope,
                make_protocol_witness_form,
                bytes,
            ),
        })
        .boxed();
    let wrong_wrapper = Just(canonical_versioned.clone())
        .prop_map(move |bytes| ReissueWitnessProduct {
            form_descriptor,
            encoding: wrap_raw_single_use_bytes(
                SingleUseScope::Unscoped,
                make_decrypted_credential_form,
                bytes,
            ),
        })
        .boxed();
    let public_wrapper = Just(canonical_versioned)
        .prop_map(move |bytes| ReissueWitnessProduct {
            form_descriptor,
            encoding: build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: None,
                material: Some(SingleUseMaterial::Public(bytes)),
            }),
        })
        .boxed();

    prop_oneof![corrupt_wire, wrong_wrapper, public_wrapper].boxed()
}
