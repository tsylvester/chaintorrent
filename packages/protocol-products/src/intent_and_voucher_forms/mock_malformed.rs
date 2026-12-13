//! Shrinking malformed-encoding `proptest` generators [`arb_malformed_signed_intent_product`] and [`arb_malformed_claim_voucher_product`] composing `arb_malformed_evm_abi_bytes` wire corruptions with domain-invariant corruptions wrapped under valid form descriptors.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    MAX_SECRET_BYTE_LENGTH, SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseWrapper, SingleUseWrapperConstructorParams,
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
use proptest::strategy::Union;

use crate::deployment_identity::{BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES};
use crate::key_commitment::{ML_DSA_87_SIGNATURE_BYTES, SignatureSchemeId};

use super::interface::{
    ClaimProofClassIdentifier, ClaimVoucherFormDescriptor, ED25519_SIGNATURE_BYTES,
    EIP712_HASH_BYTES, IntentActionKind, RawEncodingStrategy, SignedIntentFormDescriptor,
};
use super::interface_error::{ClaimVoucherProductStrategy, SignedIntentProductStrategy};
use super::interface_products::{ClaimVoucherProduct, SignedIntentProduct};
use super::mock::{SignedIntentConstructorParamsOverrides, build_signed_intent_product};
use super::mock_claim_voucher::{
    ClaimVoucherConstructorParamsOverrides, build_claim_voucher_product,
};

fn normalize_non_empty_secret_bytes(mut raw_bytes: Vec<u8>) -> Vec<u8> {
    if raw_bytes.is_empty() {
        raw_bytes.push(0xFF_u8);
    }
    if raw_bytes.len() > MAX_SECRET_BYTE_LENGTH {
        raw_bytes.truncate(MAX_SECRET_BYTE_LENGTH);
    }
    raw_bytes
}

pub(super) fn wrap_malformed_signed_intent(
    form_descriptor: SignedIntentFormDescriptor,
    raw_bytes: Vec<u8>,
) -> SignedIntentProduct {
    let normalized = normalize_non_empty_secret_bytes(raw_bytes);
    let secret_form = SecretFormDescriptor::IdentitySigningKey {
        declared_byte_length: normalized.len(),
    };
    let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: secret_form,
        secret_bytes: normalized,
    })
    .expect("non-empty bounded wire vector satisfies SecretWrapper::try_new");
    let custody = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: SingleUseFormDescriptor::Unscoped { secret_form },
        secret,
    })
    .expect("matching Unscoped IdentitySigningKey descriptor satisfies SingleUseWrapper::try_new");
    SignedIntentProduct {
        form_descriptor,
        custody,
    }
}

pub(super) fn wrap_malformed_claim_voucher(
    form_descriptor: ClaimVoucherFormDescriptor,
    raw_bytes: Vec<u8>,
) -> ClaimVoucherProduct {
    let normalized = normalize_non_empty_secret_bytes(raw_bytes);
    let secret_form = SecretFormDescriptor::PostQuantumAnchorKey {
        declared_byte_length: normalized.len(),
    };
    let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: secret_form,
        secret_bytes: normalized,
    })
    .expect("non-empty bounded wire vector satisfies SecretWrapper::try_new");
    let custody = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: SingleUseFormDescriptor::Unscoped { secret_form },
        secret,
    })
    .expect(
        "matching Unscoped PostQuantumAnchorKey descriptor satisfies SingleUseWrapper::try_new",
    );
    ClaimVoucherProduct {
        form_descriptor,
        custody,
    }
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

fn mutate_field(base: &[FieldValue], index: usize, replacement: FieldValue) -> Vec<FieldValue> {
    let mut out = base.to_vec();
    out[index] = replacement;
    out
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
    let canonical_bytes = seed_product
        .expose_for_custody()
        .expect("SignedIntentProduct custody is CustodyProtected")
        .to_vec();

    let mut arms: Vec<RawEncodingStrategy> =
        vec![arb_malformed_evm_abi_bytes(MalformedEvmAbiStrategyParams {
            schema: schema.clone(),
            canonical_bytes,
        })];

    match form_descriptor {
        SignedIntentFormDescriptor::EvmEip712 => {
            let base = evm_signed_intent_valid_fields();
            let corruptions = [
                mutate_field(&base, 0, FieldValue::Uint64(0)),
                mutate_field(
                    &base,
                    1,
                    FieldValue::Bytes20([0_u8; EVM_PRINCIPAL_ID_BYTES]),
                ),
                mutate_field(
                    &base,
                    2,
                    FieldValue::Bytes20([0_u8; EVM_PRINCIPAL_ID_BYTES]),
                ),
                mutate_field(&base, 3, FieldValue::Uint8(0)),
                mutate_field(&base, 3, FieldValue::Uint8(99)),
                mutate_field(&base, 5, FieldValue::Uint64(0)),
                mutate_field(&base, 6, FieldValue::Bytes32([0_u8; EIP712_HASH_BYTES])),
                mutate_field(&base, 7, FieldValue::Bytes32([0_u8; EIP712_HASH_BYTES])),
                mutate_field(&base, 9, FieldValue::Uint16(0)),
                mutate_field(&base, 9, FieldValue::Uint16(99)),
                mutate_field(
                    &base,
                    10,
                    FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES]),
                ),
                mutate_field(
                    &base,
                    11,
                    FieldValue::Bytes(vec![0x66_u8; ED25519_SIGNATURE_BYTES + 1]),
                ),
                mutate_field(
                    &base,
                    11,
                    FieldValue::Bytes(vec![0_u8; ED25519_SIGNATURE_BYTES]),
                ),
            ];
            for fields in corruptions {
                arms.push(Just(encode_domain_corrupted_evm_abi(&schema, fields)).boxed());
            }
        }
        SignedIntentFormDescriptor::PqNativeMlDsa87 => {
            let base = pq_signed_intent_valid_fields();
            let corruptions = [
                mutate_field(&base, 0, FieldValue::Uint64(0)),
                mutate_field(
                    &base,
                    1,
                    FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES]),
                ),
                mutate_field(
                    &base,
                    2,
                    FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES]),
                ),
                mutate_field(&base, 3, FieldValue::Uint8(0)),
                mutate_field(&base, 3, FieldValue::Uint8(99)),
                mutate_field(&base, 5, FieldValue::Uint64(0)),
                mutate_field(
                    &base,
                    6,
                    FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES]),
                ),
                mutate_field(&base, 8, FieldValue::Uint16(0)),
                mutate_field(
                    &base,
                    8,
                    FieldValue::Uint16(SignatureSchemeId::Secp256k1.wire_code()),
                ),
                mutate_field(
                    &base,
                    9,
                    FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES]),
                ),
                mutate_field(
                    &base,
                    10,
                    FieldValue::Bytes(vec![0_u8; ML_DSA_87_SIGNATURE_BYTES]),
                ),
            ];
            for fields in corruptions {
                arms.push(Just(encode_domain_corrupted_evm_abi(&schema, fields)).boxed());
            }
        }
    }

    Union::new(arms)
        .prop_map(move |raw_bytes| wrap_malformed_signed_intent(form_descriptor, raw_bytes))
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
    let canonical_bytes = seed_product
        .expose_for_custody()
        .expect("ClaimVoucherProduct custody is CustodyProtected")
        .to_vec();

    let mut arms: Vec<RawEncodingStrategy> =
        vec![arb_malformed_evm_abi_bytes(MalformedEvmAbiStrategyParams {
            schema: schema.clone(),
            canonical_bytes,
        })];

    match form_descriptor {
        ClaimVoucherFormDescriptor::BaseDualSigned => {
            let base = base_dual_claim_voucher_valid_fields();
            let corruptions = [
                mutate_field(&base, 0, FieldValue::Uint64(0)),
                mutate_field(
                    &base,
                    1,
                    FieldValue::Bytes20([0_u8; EVM_PRINCIPAL_ID_BYTES]),
                ),
                mutate_field(&base, 2, FieldValue::Uint64(0)),
                mutate_field(
                    &base,
                    3,
                    FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES]),
                ),
                mutate_field(
                    &base,
                    4,
                    FieldValue::Bytes20([0_u8; EVM_PRINCIPAL_ID_BYTES]),
                ),
                mutate_field(
                    &base,
                    4,
                    FieldValue::Bytes20([0x71_u8; EVM_PRINCIPAL_ID_BYTES]),
                ),
                mutate_field(
                    &base,
                    5,
                    FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES]),
                ),
                mutate_field(
                    &base,
                    6,
                    FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES]),
                ),
                mutate_field(&base, 7, FieldValue::Uint8(0)),
                mutate_field(&base, 7, FieldValue::Uint8(99)),
                mutate_field(
                    &base,
                    8,
                    FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES]),
                ),
                mutate_field(&base, 9, FieldValue::Uint64(0)),
                mutate_field(&base, 10, FieldValue::Uint64(1_900_000_000)),
                mutate_field(&base, 11, FieldValue::Uint16(0)),
                mutate_field(
                    &base,
                    11,
                    FieldValue::Uint16(SignatureSchemeId::MlDsa65.wire_code()),
                ),
                mutate_field(
                    &base,
                    12,
                    FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES]),
                ),
                mutate_field(
                    &base,
                    13,
                    FieldValue::Bytes(vec![0_u8; ML_DSA_87_SIGNATURE_BYTES]),
                ),
                mutate_field(
                    &base,
                    14,
                    FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES]),
                ),
                mutate_field(&base, 15, FieldValue::Uint16(99)),
                mutate_field(
                    &base,
                    15,
                    FieldValue::Uint16(SignatureSchemeId::MlDsa87.wire_code()),
                ),
                mutate_field(
                    &base,
                    16,
                    FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES]),
                ),
                mutate_field(
                    &base,
                    16,
                    FieldValue::Bytes64([0x76_u8; BYTES64_IDENTIFIER_BYTES]),
                ),
                mutate_field(
                    &base,
                    17,
                    FieldValue::Bytes(vec![0x7A_u8; ED25519_SIGNATURE_BYTES + 1]),
                ),
                mutate_field(
                    &base,
                    17,
                    FieldValue::Bytes(vec![0_u8; ED25519_SIGNATURE_BYTES]),
                ),
            ];
            for fields in corruptions {
                arms.push(Just(encode_domain_corrupted_evm_abi(&schema, fields)).boxed());
            }
        }
        ClaimVoucherFormDescriptor::PqPureMlDsa87 => {
            let base = pq_claim_voucher_valid_fields();
            let corruptions = [
                mutate_field(&base, 0, FieldValue::Uint64(0)),
                mutate_field(
                    &base,
                    1,
                    FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES]),
                ),
                mutate_field(&base, 2, FieldValue::Uint64(0)),
                mutate_field(
                    &base,
                    3,
                    FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES]),
                ),
                mutate_field(
                    &base,
                    4,
                    FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES]),
                ),
                mutate_field(
                    &base,
                    4,
                    FieldValue::Bytes64([0x81_u8; BYTES64_IDENTIFIER_BYTES]),
                ),
                mutate_field(
                    &base,
                    5,
                    FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES]),
                ),
                mutate_field(
                    &base,
                    6,
                    FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES]),
                ),
                mutate_field(&base, 7, FieldValue::Uint8(0)),
                mutate_field(&base, 7, FieldValue::Uint8(99)),
                mutate_field(
                    &base,
                    8,
                    FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES]),
                ),
                mutate_field(&base, 9, FieldValue::Uint64(0)),
                mutate_field(&base, 10, FieldValue::Uint64(1_900_000_000)),
                mutate_field(&base, 11, FieldValue::Uint16(0)),
                mutate_field(
                    &base,
                    11,
                    FieldValue::Uint16(SignatureSchemeId::MlDsa65.wire_code()),
                ),
                mutate_field(
                    &base,
                    12,
                    FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES]),
                ),
                mutate_field(
                    &base,
                    13,
                    FieldValue::Bytes(vec![0_u8; ML_DSA_87_SIGNATURE_BYTES]),
                ),
            ];
            for fields in corruptions {
                arms.push(Just(encode_domain_corrupted_evm_abi(&schema, fields)).boxed());
            }
        }
    }

    Union::new(arms)
        .prop_map(move |raw_bytes| wrap_malformed_claim_voucher(form_descriptor, raw_bytes))
        .boxed()
}
