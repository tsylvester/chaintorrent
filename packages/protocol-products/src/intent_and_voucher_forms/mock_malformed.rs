//! Shrinking malformed-encoding `proptest` generators [`arb_malformed_signed_intent_product`] and [`arb_malformed_claim_voucher_product`] composing empty `V1` encodings, unsupported encoding versions, `SingleUseFormDescriptor` mismatches, `V1`-prefixed `arb_malformed_evm_abi_bytes` wire corruptions, and `V1`-prefixed domain-invariant corruptions wrapped under valid form descriptors.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    MAX_SINGLE_USE_BYTE_LENGTH, PublicSingleUseMaterialKind, SingleUseFormDescriptor,
    SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use canonical_codec::evm_abi::{
    EvmAbiCodec, EvmAbiCodecConstructorParams, MalformedEvmAbiStrategyParams,
    arb_malformed_evm_abi_bytes,
};
use canonical_codec::field_frame::{
    EncodeFrameParams, EncodeFramePayload, FieldFrame, FieldFrameConstructorParams,
    FieldFrameSchema, FieldValue, ICanonicalWordCodec,
};
use proptest::prelude::{Just, Strategy};
use proptest::prop_oneof;
use proptest::strategy::Union;

use crate::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, ENCODING_VERSION_TAG_BYTES, EVM_PRINCIPAL_ID_BYTES,
};
use crate::key_commitment::{ML_DSA_87_SIGNATURE_BYTES, SignatureSchemeId};

use super::interface::{
    ClaimProofClassIdentifier, ClaimVoucherFormDescriptor, ED25519_SIGNATURE_BYTES,
    EIP712_HASH_BYTES, IntentActionKind, IntentAndVoucherEncodingVersion, RawEncodingStrategy,
    SignedIntentFormDescriptor,
};
use super::interface_error::{ClaimVoucherProductStrategy, SignedIntentProductStrategy};
use super::interface_products::{ClaimVoucherProduct, SignedIntentProduct};
use super::mock::{
    SignedIntentConstructorParamsOverrides, SignedIntentProductOverrides,
    build_signed_intent_product, build_signed_intent_product_from_custody,
};
use super::mock_claim_voucher::{
    ClaimVoucherConstructorParamsOverrides, ClaimVoucherProductOverrides,
    build_claim_voucher_product, build_claim_voucher_product_from_custody,
};

fn normalize_non_empty_public_bytes(mut raw_bytes: Vec<u8>) -> Vec<u8> {
    if raw_bytes.is_empty() {
        raw_bytes.push(IntentAndVoucherEncodingVersion::V1.wire_code());
    }
    if raw_bytes.len() > MAX_SINGLE_USE_BYTE_LENGTH {
        raw_bytes.truncate(MAX_SINGLE_USE_BYTE_LENGTH);
    }
    raw_bytes
}

pub(super) fn prepend_version_tag(version_code: u8, abi_bytes: &[u8]) -> Vec<u8> {
    let mut versioned =
        Vec::with_capacity(ENCODING_VERSION_TAG_BYTES.saturating_add(abi_bytes.len()));
    versioned.push(version_code);
    versioned.extend_from_slice(abi_bytes);
    versioned
}

pub(super) fn prepend_v1_tag(abi_bytes: Vec<u8>) -> Vec<u8> {
    prepend_version_tag(IntentAndVoucherEncodingVersion::V1.wire_code(), &abi_bytes)
}

fn wrap_public_single_use(
    material_kind: PublicSingleUseMaterialKind,
    raw_bytes: Vec<u8>,
) -> SingleUseWrapper {
    let normalized = normalize_non_empty_public_bytes(raw_bytes);
    let declared_byte_length = normalized.len();
    SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
            material_kind,
            declared_byte_length,
        },
        material: SingleUseMaterial::Public(normalized),
    })
    .expect("non-empty bounded public vector satisfies SingleUseWrapper::try_new")
}

fn wrap_secret_single_use(raw_bytes: Vec<u8>) -> SingleUseWrapper {
    let normalized = normalize_non_empty_public_bytes(raw_bytes);
    let secret_form = SecretFormDescriptor::DecryptedCredential {
        declared_byte_length: normalized.len(),
    };
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(secret_form),
        secret_bytes: Some(normalized),
    });
    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
        material: Some(SingleUseMaterial::Secret(secret)),
    })
}

pub(super) fn wrap_malformed_signed_intent(
    form_descriptor: SignedIntentFormDescriptor,
    raw_bytes: Vec<u8>,
) -> SignedIntentProduct {
    build_signed_intent_product_from_custody(SignedIntentProductOverrides {
        form_descriptor: Some(form_descriptor),
        custody: Some(wrap_public_single_use(
            PublicSingleUseMaterialKind::SignedIntent,
            raw_bytes,
        )),
    })
}

pub(super) fn wrap_malformed_claim_voucher(
    form_descriptor: ClaimVoucherFormDescriptor,
    raw_bytes: Vec<u8>,
) -> ClaimVoucherProduct {
    build_claim_voucher_product_from_custody(ClaimVoucherProductOverrides {
        form_descriptor: Some(form_descriptor),
        custody: Some(wrap_public_single_use(
            PublicSingleUseMaterialKind::ClaimVoucher,
            raw_bytes,
        )),
    })
}

pub(super) fn encode_domain_corrupted_evm_abi(
    schema: &FieldFrameSchema,
    fields: Vec<FieldValue>,
) -> Vec<u8> {
    let frame = FieldFrame::try_new(FieldFrameConstructorParams { fields })
        .expect("domain-corrupted fields fit FieldFrame structural limits");
    EvmAbiCodec::new(EvmAbiCodecConstructorParams)
        .encode_frame(
            EncodeFrameParams {
                schema: schema.clone(),
            },
            EncodeFramePayload { frame: &frame },
        )
        .expect("domain-corrupted frame fits form schema under EvmAbiCodec")
        .bytes
}

pub(super) fn encode_versioned_domain_corrupted_evm_abi(
    schema: &FieldFrameSchema,
    fields: Vec<FieldValue>,
) -> Vec<u8> {
    prepend_v1_tag(encode_domain_corrupted_evm_abi(schema, fields))
}

fn evm_signed_intent_valid_fields() -> Vec<FieldValue> {
    vec![
        FieldValue::Uint64(8_453),
        FieldValue::Bytes20([0x11_u8; EVM_PRINCIPAL_ID_BYTES]),
        FieldValue::Bytes20([0x22_u8; EVM_PRINCIPAL_ID_BYTES]),
        FieldValue::Uint8(IntentActionKind::Lock.wire_code()),
        FieldValue::Uint64(0),
        FieldValue::Uint64(1_900_000_600),
        FieldValue::Bytes32([0x33_u8; EIP712_HASH_BYTES]),
        FieldValue::Bytes32([0x44_u8; EIP712_HASH_BYTES]),
        FieldValue::Bytes(vec![0xAA, 0xBB, 0xCC, 0xDD]),
        FieldValue::Uint16(SignatureSchemeId::Ed25519.wire_code()),
        FieldValue::Bytes64([0x55_u8; BYTES64_IDENTIFIER_BYTES]),
        FieldValue::Bytes(vec![0x66_u8; ED25519_SIGNATURE_BYTES]),
    ]
}

fn pq_signed_intent_valid_fields() -> Vec<FieldValue> {
    vec![
        FieldValue::Uint64(8_453),
        FieldValue::Bytes64([0x12_u8; BYTES64_IDENTIFIER_BYTES]),
        FieldValue::Bytes64([0x23_u8; BYTES64_IDENTIFIER_BYTES]),
        FieldValue::Uint8(IntentActionKind::RotatePqKeyCommitment.wire_code()),
        FieldValue::Uint64(1),
        FieldValue::Uint64(1_900_000_600),
        FieldValue::Bytes64([0x34_u8; BYTES64_IDENTIFIER_BYTES]),
        FieldValue::Bytes(vec![0xDE, 0xAD, 0xBE, 0xEF]),
        FieldValue::Uint16(SignatureSchemeId::MlDsa87.wire_code()),
        FieldValue::Bytes64([0x45_u8; BYTES64_IDENTIFIER_BYTES]),
        FieldValue::Bytes(vec![0x56_u8; ML_DSA_87_SIGNATURE_BYTES]),
    ]
}

fn push_domain_corruptions(
    arms: &mut Vec<RawEncodingStrategy>,
    schema: &FieldFrameSchema,
    base: &[FieldValue],
    mutations: impl IntoIterator<Item = (usize, FieldValue)>,
) {
    for (index, replacement) in mutations {
        let mut fields = base.to_vec();
        fields[index] = replacement;
        arms.push(Just(encode_versioned_domain_corrupted_evm_abi(schema, fields)).boxed());
    }
}

/// Composes shrinking malformed [`SignedIntentProduct`] encodings wrapped under `form_descriptor`.
pub fn arb_malformed_signed_intent_product(
    form_descriptor: SignedIntentFormDescriptor,
) -> SignedIntentProductStrategy {
    let schema = form_descriptor
        .schema()
        .expect("closed SignedIntentFormDescriptor produces valid FieldFrameSchema");
    let seed_product = build_signed_intent_product(SignedIntentConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        view: None,
    });
    let versioned_seed = seed_product
        .expose_for_custody()
        .expect("SignedIntentProduct custody is PublicUnscoped")
        .to_vec();
    let canonical_abi_bytes = versioned_seed
        .get(ENCODING_VERSION_TAG_BYTES..)
        .unwrap_or(&versioned_seed)
        .to_vec();
    let bad_ver_abi = canonical_abi_bytes.clone();
    let wrong_kind_seed = versioned_seed.clone();
    let secret_seed = versioned_seed;

    let mut arms: Vec<RawEncodingStrategy> = vec![
        Just(vec![IntentAndVoucherEncodingVersion::V1.wire_code()]).boxed(),
        Just(prepend_version_tag(0_u8, &canonical_abi_bytes)).boxed(),
        (2_u8..=u8::MAX)
            .prop_map(move |ver| prepend_version_tag(ver, &bad_ver_abi))
            .boxed(),
        arb_malformed_evm_abi_bytes(MalformedEvmAbiStrategyParams {
            schema: schema.clone(),
            canonical_bytes: canonical_abi_bytes,
        })
        .prop_map(prepend_v1_tag)
        .boxed(),
    ];

    match form_descriptor {
        SignedIntentFormDescriptor::EvmEip712 => {
            let base = evm_signed_intent_valid_fields();
            push_domain_corruptions(
                &mut arms,
                &schema,
                &base,
                [
                    (0, FieldValue::Uint64(0)),
                    (1, FieldValue::Bytes20([0_u8; EVM_PRINCIPAL_ID_BYTES])),
                    (2, FieldValue::Bytes20([0_u8; EVM_PRINCIPAL_ID_BYTES])),
                    (3, FieldValue::Uint8(0)),
                    (3, FieldValue::Uint8(99)),
                    (5, FieldValue::Uint64(0)),
                    (6, FieldValue::Bytes32([0_u8; EIP712_HASH_BYTES])),
                    (7, FieldValue::Bytes32([0_u8; EIP712_HASH_BYTES])),
                    (9, FieldValue::Uint16(0)),
                    (9, FieldValue::Uint16(99)),
                    (10, FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES])),
                    (
                        11,
                        FieldValue::Bytes(vec![0x66_u8; ED25519_SIGNATURE_BYTES.saturating_add(1)]),
                    ),
                    (11, FieldValue::Bytes(vec![0_u8; ED25519_SIGNATURE_BYTES])),
                ],
            );
        }
        SignedIntentFormDescriptor::PqNativeMlDsa87 => {
            let base = pq_signed_intent_valid_fields();
            push_domain_corruptions(
                &mut arms,
                &schema,
                &base,
                [
                    (0, FieldValue::Uint64(0)),
                    (1, FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES])),
                    (2, FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES])),
                    (3, FieldValue::Uint8(0)),
                    (3, FieldValue::Uint8(99)),
                    (5, FieldValue::Uint64(0)),
                    (6, FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES])),
                    (8, FieldValue::Uint16(0)),
                    (
                        8,
                        FieldValue::Uint16(SignatureSchemeId::Secp256k1.wire_code()),
                    ),
                    (9, FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES])),
                    (10, FieldValue::Bytes(vec![0_u8; ML_DSA_87_SIGNATURE_BYTES])),
                ],
            );
        }
    }

    let raw_wrapped = Union::new(arms)
        .prop_map(move |raw_bytes| wrap_malformed_signed_intent(form_descriptor, raw_bytes))
        .boxed();
    let wrong_public_kind = Just(wrong_kind_seed)
        .prop_map(move |bytes| {
            build_signed_intent_product_from_custody(SignedIntentProductOverrides {
                form_descriptor: Some(form_descriptor),
                custody: Some(wrap_public_single_use(
                    PublicSingleUseMaterialKind::ClaimVoucher,
                    bytes,
                )),
            })
        })
        .boxed();
    let secret_wrapper_mismatch = Just(secret_seed)
        .prop_map(move |bytes| {
            build_signed_intent_product_from_custody(SignedIntentProductOverrides {
                form_descriptor: Some(form_descriptor),
                custody: Some(wrap_secret_single_use(bytes)),
            })
        })
        .boxed();
    prop_oneof![
        8 => raw_wrapped,
        1 => wrong_public_kind,
        1 => secret_wrapper_mismatch,
    ]
    .boxed()
}

fn base_dual_claim_voucher_valid_fields() -> Vec<FieldValue> {
    vec![
        FieldValue::Uint64(8_453),
        FieldValue::Bytes20([0x71_u8; EVM_PRINCIPAL_ID_BYTES]),
        FieldValue::Uint64(1),
        FieldValue::Bytes64([0x72_u8; BYTES64_IDENTIFIER_BYTES]),
        FieldValue::Bytes20([0x73_u8; EVM_PRINCIPAL_ID_BYTES]),
        FieldValue::Bytes64([0x74_u8; BYTES64_IDENTIFIER_BYTES]),
        FieldValue::Bytes64([0x75_u8; BYTES64_IDENTIFIER_BYTES]),
        FieldValue::Uint8(ClaimProofClassIdentifier::Provenance.wire_code()),
        FieldValue::Bytes64([0x5A_u8; BYTES64_IDENTIFIER_BYTES]),
        FieldValue::Uint64(1_900_000_000),
        FieldValue::Uint64(1_900_000_600),
        FieldValue::Uint16(SignatureSchemeId::MlDsa87.wire_code()),
        FieldValue::Bytes64([0x76_u8; BYTES64_IDENTIFIER_BYTES]),
        FieldValue::Bytes(vec![0x77_u8; ML_DSA_87_SIGNATURE_BYTES]),
        FieldValue::Bytes64([0x78_u8; BYTES64_IDENTIFIER_BYTES]),
        FieldValue::Uint16(SignatureSchemeId::Ed25519.wire_code()),
        FieldValue::Bytes64([0x79_u8; BYTES64_IDENTIFIER_BYTES]),
        FieldValue::Bytes(vec![0x7A_u8; ED25519_SIGNATURE_BYTES]),
    ]
}

fn pq_claim_voucher_valid_fields() -> Vec<FieldValue> {
    vec![
        FieldValue::Uint64(8_453),
        FieldValue::Bytes64([0x81_u8; BYTES64_IDENTIFIER_BYTES]),
        FieldValue::Uint64(1),
        FieldValue::Bytes64([0x82_u8; BYTES64_IDENTIFIER_BYTES]),
        FieldValue::Bytes64([0x83_u8; BYTES64_IDENTIFIER_BYTES]),
        FieldValue::Bytes64([0x84_u8; BYTES64_IDENTIFIER_BYTES]),
        FieldValue::Bytes64([0x85_u8; BYTES64_IDENTIFIER_BYTES]),
        FieldValue::Uint8(ClaimProofClassIdentifier::Provenance.wire_code()),
        FieldValue::Bytes64([0x5A_u8; BYTES64_IDENTIFIER_BYTES]),
        FieldValue::Uint64(1_900_000_000),
        FieldValue::Uint64(1_900_000_600),
        FieldValue::Uint16(SignatureSchemeId::MlDsa87.wire_code()),
        FieldValue::Bytes64([0x86_u8; BYTES64_IDENTIFIER_BYTES]),
        FieldValue::Bytes(vec![0x87_u8; ML_DSA_87_SIGNATURE_BYTES]),
    ]
}

/// Composes shrinking malformed [`ClaimVoucherProduct`] encodings wrapped under `form_descriptor`.
pub fn arb_malformed_claim_voucher_product(
    form_descriptor: ClaimVoucherFormDescriptor,
) -> ClaimVoucherProductStrategy {
    let schema = form_descriptor
        .schema()
        .expect("closed ClaimVoucherFormDescriptor produces valid FieldFrameSchema");
    let seed_product = build_claim_voucher_product(ClaimVoucherConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        view: None,
    });
    let versioned_seed = seed_product
        .expose_for_custody()
        .expect("ClaimVoucherProduct custody is PublicUnscoped")
        .to_vec();
    let canonical_abi_bytes = versioned_seed
        .get(ENCODING_VERSION_TAG_BYTES..)
        .unwrap_or(&versioned_seed)
        .to_vec();
    let bad_ver_abi = canonical_abi_bytes.clone();
    let wrong_kind_seed = versioned_seed.clone();
    let secret_seed = versioned_seed;

    let mut arms: Vec<RawEncodingStrategy> = vec![
        Just(vec![IntentAndVoucherEncodingVersion::V1.wire_code()]).boxed(),
        Just(prepend_version_tag(0_u8, &canonical_abi_bytes)).boxed(),
        (2_u8..=u8::MAX)
            .prop_map(move |ver| prepend_version_tag(ver, &bad_ver_abi))
            .boxed(),
        arb_malformed_evm_abi_bytes(MalformedEvmAbiStrategyParams {
            schema: schema.clone(),
            canonical_bytes: canonical_abi_bytes,
        })
        .prop_map(prepend_v1_tag)
        .boxed(),
    ];

    match form_descriptor {
        ClaimVoucherFormDescriptor::BaseDualSigned => {
            let base = base_dual_claim_voucher_valid_fields();
            push_domain_corruptions(
                &mut arms,
                &schema,
                &base,
                [
                    (0, FieldValue::Uint64(0)),
                    (1, FieldValue::Bytes20([0_u8; EVM_PRINCIPAL_ID_BYTES])),
                    (2, FieldValue::Uint64(0)),
                    (3, FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES])),
                    (4, FieldValue::Bytes20([0_u8; EVM_PRINCIPAL_ID_BYTES])),
                    (4, FieldValue::Bytes20([0x71_u8; EVM_PRINCIPAL_ID_BYTES])),
                    (5, FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES])),
                    (6, FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES])),
                    (7, FieldValue::Uint8(0)),
                    (7, FieldValue::Uint8(99)),
                    (8, FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES])),
                    (9, FieldValue::Uint64(0)),
                    (10, FieldValue::Uint64(1_900_000_000)),
                    (11, FieldValue::Uint16(0)),
                    (
                        11,
                        FieldValue::Uint16(SignatureSchemeId::MlDsa65.wire_code()),
                    ),
                    (12, FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES])),
                    (13, FieldValue::Bytes(vec![0_u8; ML_DSA_87_SIGNATURE_BYTES])),
                    (14, FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES])),
                    (15, FieldValue::Uint16(99)),
                    (
                        15,
                        FieldValue::Uint16(SignatureSchemeId::MlDsa87.wire_code()),
                    ),
                    (16, FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES])),
                    (16, FieldValue::Bytes64([0x76_u8; BYTES64_IDENTIFIER_BYTES])),
                    (
                        17,
                        FieldValue::Bytes(vec![0x7A_u8; ED25519_SIGNATURE_BYTES.saturating_add(1)]),
                    ),
                    (17, FieldValue::Bytes(vec![0_u8; ED25519_SIGNATURE_BYTES])),
                ],
            );
        }
        ClaimVoucherFormDescriptor::PqPureMlDsa87 => {
            let base = pq_claim_voucher_valid_fields();
            push_domain_corruptions(
                &mut arms,
                &schema,
                &base,
                [
                    (0, FieldValue::Uint64(0)),
                    (1, FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES])),
                    (2, FieldValue::Uint64(0)),
                    (3, FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES])),
                    (4, FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES])),
                    (4, FieldValue::Bytes64([0x81_u8; BYTES64_IDENTIFIER_BYTES])),
                    (5, FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES])),
                    (6, FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES])),
                    (7, FieldValue::Uint8(0)),
                    (7, FieldValue::Uint8(99)),
                    (8, FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES])),
                    (9, FieldValue::Uint64(0)),
                    (10, FieldValue::Uint64(1_900_000_000)),
                    (11, FieldValue::Uint16(0)),
                    (
                        11,
                        FieldValue::Uint16(SignatureSchemeId::MlDsa65.wire_code()),
                    ),
                    (12, FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES])),
                    (13, FieldValue::Bytes(vec![0_u8; ML_DSA_87_SIGNATURE_BYTES])),
                ],
            );
        }
    }

    let raw_wrapped = Union::new(arms)
        .prop_map(move |raw_bytes| wrap_malformed_claim_voucher(form_descriptor, raw_bytes))
        .boxed();
    let wrong_public_kind = Just(wrong_kind_seed)
        .prop_map(move |bytes| {
            build_claim_voucher_product_from_custody(ClaimVoucherProductOverrides {
                form_descriptor: Some(form_descriptor),
                custody: Some(wrap_public_single_use(
                    PublicSingleUseMaterialKind::SignedIntent,
                    bytes,
                )),
            })
        })
        .boxed();
    let secret_wrapper_mismatch = Just(secret_seed)
        .prop_map(move |bytes| {
            build_claim_voucher_product_from_custody(ClaimVoucherProductOverrides {
                form_descriptor: Some(form_descriptor),
                custody: Some(wrap_secret_single_use(bytes)),
            })
        })
        .boxed();
    prop_oneof![
        8 => raw_wrapped,
        1 => wrong_public_kind,
        1 => secret_wrapper_mismatch,
    ]
    .boxed()
}
