//! Shrinking malformed-encoding `proptest` generator (`arb_malformed_wrap_coins_product`) for [`WrapCoinsProduct`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::SecretMaterialKind;
use boundary_wrappers::single_use_wrapper::{ReceiptInspectionParams, SingleUseScope};
use canonical_codec::field_frame::FieldValue;
use proptest::prelude::{Just, Strategy};
use proptest::strategy::Union;

use crate::credential_forms::{CredentialForm, PAIRING_SCALAR_BYTES};
use crate::deployment_identity::{BYTES64_IDENTIFIER_BYTES, ENCODING_VERSION_TAG_BYTES};

use super::interface::{
    FIPS203_ML_KEM_1024_HEDGED_COIN_M_BYTES, MIN_MLWE_WRAP_COINS_BYTES, P384_SECRET_SCALAR_BYTES,
    RawBytesStrategy, WrapCoinsFormDescriptor,
};
use super::interface_envelope_and_error::WrapCoinsProduct;
use super::interface_error::WrapCoinsProductStrategy;
use super::mock_envelope::DEFAULT_TRANSCRIPT_DIGEST_BYTE;
use super::mock_malformed::{
    NON_ZERO_BYTES64, ZERO_BYTES64, encode_versioned_raw_evm_frame, mismatched_algebra_code,
    unsupported_version_bytes_strategy, v1_prefixed_evm_wire_corruption_strategy,
    wrap_raw_single_use_bytes,
};
use super::mock_wrap_coins_and_conformance::{
    DEFAULT_COIN_RHO_BYTE, DEFAULT_COIN_SIGMA_BYTE, DEFAULT_HEDGED_COIN_M_BYTE,
    DEFAULT_LATTICE_WRAP_COINS_BYTE, DEFAULT_P384_WRAP_SCALAR_BYTE,
    WrapCoinsProductConstructorParamsOverrides, build_wrap_coins_product,
};

fn wrap_coins_valid_fields(form_descriptor: WrapCoinsFormDescriptor) -> Vec<FieldValue> {
    let alg_code = form_descriptor.envelope_algebra().wire_code();
    match form_descriptor {
        WrapCoinsFormDescriptor::C12MpCat5AssetMlwe
        | WrapCoinsFormDescriptor::C12MpCat3AssetMlwe => {
            let cf = form_descriptor
                .credential_form()
                .expect("Module-LWE wrap coins carry CredentialForm");
            vec![
                FieldValue::Uint8(alg_code),
                FieldValue::Uint8(cf.wire_code()),
                FieldValue::Bytes64(NON_ZERO_BYTES64),
                FieldValue::Bytes(vec![
                    DEFAULT_LATTICE_WRAP_COINS_BYTE;
                    MIN_MLWE_WRAP_COINS_BYTES
                ]),
            ]
        }
        WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal
        | WrapCoinsFormDescriptor::BonehBoyenBls12_381EntitlementElGamal
        | WrapCoinsFormDescriptor::BonehBoyenBn254AssetElGamal
        | WrapCoinsFormDescriptor::BonehBoyenBn254EntitlementElGamal => {
            let cf = form_descriptor
                .credential_form()
                .expect("ElGamal wrap coins carry CredentialForm");
            vec![
                FieldValue::Uint8(alg_code),
                FieldValue::Uint8(cf.wire_code()),
                FieldValue::Bytes64(NON_ZERO_BYTES64),
                FieldValue::Bytes32([DEFAULT_COIN_RHO_BYTE; PAIRING_SCALAR_BYTES]),
                FieldValue::Bytes32([DEFAULT_COIN_SIGMA_BYTE; PAIRING_SCALAR_BYTES]),
            ]
        }
        WrapCoinsFormDescriptor::AlternativeDDualEntitlement => vec![
            FieldValue::Uint8(alg_code),
            FieldValue::Uint8(CredentialForm::AlternativeDDualEntitlement.wire_code()),
            FieldValue::Bytes64(NON_ZERO_BYTES64),
            FieldValue::Bytes(vec![
                DEFAULT_LATTICE_WRAP_COINS_BYTE;
                MIN_MLWE_WRAP_COINS_BYTES
            ]),
            FieldValue::Bytes32([DEFAULT_COIN_RHO_BYTE; PAIRING_SCALAR_BYTES]),
            FieldValue::Bytes32([DEFAULT_COIN_SIGMA_BYTE; PAIRING_SCALAR_BYTES]),
        ],
        WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync => vec![
            FieldValue::Uint8(alg_code),
            FieldValue::Bytes64([DEFAULT_TRANSCRIPT_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES]),
            FieldValue::Bytes32(
                [DEFAULT_HEDGED_COIN_M_BYTE; FIPS203_ML_KEM_1024_HEDGED_COIN_M_BYTES],
            ),
        ],
        WrapCoinsFormDescriptor::MlKem1024P384PairwiseSecretSync => vec![
            FieldValue::Uint8(alg_code),
            FieldValue::Bytes64([DEFAULT_TRANSCRIPT_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES]),
            FieldValue::Bytes32(
                [DEFAULT_HEDGED_COIN_M_BYTE; FIPS203_ML_KEM_1024_HEDGED_COIN_M_BYTES],
            ),
            FieldValue::Bytes(vec![
                DEFAULT_P384_WRAP_SCALAR_BYTE;
                P384_SECRET_SCALAR_BYTES
            ]),
        ],
    }
}

/// Shrinking malformed-encoding `proptest` generator for [`WrapCoinsProduct`] under `form_descriptor`.
pub fn arb_malformed_wrap_coins_product(
    form_descriptor: WrapCoinsFormDescriptor,
) -> WrapCoinsProductStrategy {
    let schema = form_descriptor
        .schema()
        .expect("WrapCoinsFormDescriptor::schema succeeds");
    let seed = build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        view: None,
    });
    let seed_form = seed.encoding.form_descriptor();
    let canonical_bytes = seed
        .encoding
        .inspect_for_receipt(ReceiptInspectionParams {
            accepted_form: seed_form,
        })
        .expect("built WrapCoinsProduct wrapper inspects cleanly")
        .to_vec();

    let canonical_abi_bytes = canonical_bytes[ENCODING_VERSION_TAG_BYTES..].to_vec();

    let expected_scope = form_descriptor.single_use_scope();
    let expected_kind = form_descriptor.secret_material_kind();
    let wrong_scope = match expected_scope {
        SingleUseScope::AssetScope => SingleUseScope::EntitlementScope,
        SingleUseScope::EntitlementScope => SingleUseScope::Unscoped,
        SingleUseScope::Unscoped => SingleUseScope::AssetScope,
    };

    let base_fields = wrap_coins_valid_fields(form_descriptor);
    let mut unknown_alg = base_fields.clone();
    unknown_alg[0] = FieldValue::Uint8(0_u8);
    let mut wrong_alg = base_fields.clone();
    wrong_alg[0] = FieldValue::Uint8(mismatched_algebra_code(form_descriptor.envelope_algebra()));

    let mut wire_arms: Vec<RawBytesStrategy> = vec![
        unsupported_version_bytes_strategy(canonical_abi_bytes.clone()),
        v1_prefixed_evm_wire_corruption_strategy(schema.clone(), canonical_abi_bytes),
        Just(encode_versioned_raw_evm_frame(&schema, unknown_alg)).boxed(),
        Just(encode_versioned_raw_evm_frame(&schema, wrong_alg)).boxed(),
    ];

    if form_descriptor
        .envelope_algebra()
        .is_recipient_delivery_algebra()
    {
        let mut zero_digest = base_fields.clone();
        zero_digest[2] = FieldValue::Bytes64(ZERO_BYTES64);
        let mut zero_coin = base_fields.clone();
        if let FieldValue::Bytes32(arr) = &mut zero_coin[3] {
            arr.fill(0);
        } else if let FieldValue::Bytes(vec) = &mut zero_coin[3] {
            vec.fill(0);
        }
        wire_arms.push(Just(encode_versioned_raw_evm_frame(&schema, zero_digest)).boxed());
        wire_arms.push(Just(encode_versioned_raw_evm_frame(&schema, zero_coin)).boxed());
    } else {
        let mut zero_transcript = base_fields.clone();
        zero_transcript[1] = FieldValue::Bytes64(ZERO_BYTES64);
        let mut zero_m = base_fields.clone();
        zero_m[2] = FieldValue::Bytes32([0_u8; FIPS203_ML_KEM_1024_HEDGED_COIN_M_BYTES]);
        wire_arms.push(Just(encode_versioned_raw_evm_frame(&schema, zero_transcript)).boxed());
        wire_arms.push(Just(encode_versioned_raw_evm_frame(&schema, zero_m)).boxed());
    }

    match form_descriptor {
        WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal
        | WrapCoinsFormDescriptor::BonehBoyenBls12_381EntitlementElGamal
        | WrapCoinsFormDescriptor::BonehBoyenBn254AssetElGamal
        | WrapCoinsFormDescriptor::BonehBoyenBn254EntitlementElGamal
        | WrapCoinsFormDescriptor::AlternativeDDualEntitlement => {
            let rho_idx = if form_descriptor == WrapCoinsFormDescriptor::AlternativeDDualEntitlement
            {
                4_usize
            } else {
                3_usize
            };
            let mut dup_coins = base_fields;
            dup_coins[rho_idx + 1] =
                FieldValue::Bytes32([DEFAULT_COIN_RHO_BYTE; PAIRING_SCALAR_BYTES]);
            wire_arms.push(Just(encode_versioned_raw_evm_frame(&schema, dup_coins)).boxed());
        }
        WrapCoinsFormDescriptor::C12MpCat5AssetMlwe
        | WrapCoinsFormDescriptor::C12MpCat3AssetMlwe
        | WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync
        | WrapCoinsFormDescriptor::MlKem1024P384PairwiseSecretSync => {}
    }

    let wire_corrupted = Union::new(wire_arms)
        .prop_map(move |bytes| WrapCoinsProduct {
            form_descriptor,
            encoding: wrap_raw_single_use_bytes(expected_scope, expected_kind, bytes),
        })
        .boxed();
    let wrong_wrapper_scope = Just(canonical_bytes.clone())
        .prop_map(move |bytes| WrapCoinsProduct {
            form_descriptor,
            encoding: wrap_raw_single_use_bytes(wrong_scope, expected_kind, bytes),
        })
        .boxed();
    let wrong_wrapper_kind = Just(canonical_bytes)
        .prop_map(move |bytes| WrapCoinsProduct {
            form_descriptor,
            encoding: wrap_raw_single_use_bytes(
                expected_scope,
                SecretMaterialKind::WrappingKey,
                bytes,
            ),
        })
        .boxed();

    Union::new(vec![
        wire_corrupted,
        wrong_wrapper_scope,
        wrong_wrapper_kind,
    ])
    .boxed()
}
