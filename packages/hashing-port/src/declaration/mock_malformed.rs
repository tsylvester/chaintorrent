//! Shrinking malformed-encoding `proptest` generators for input and slice-range single-family boundary products.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use proptest::collection;
use proptest::prelude::{BoxedStrategy, Just, Strategy, any};
use proptest::prop_oneof;

use super::interface::{
    HASHING_SECRET_INPUT_HEADER_BYTES, HASHING_SINGLE_USE_HEADER_BYTES, HashingByteInputForm,
    HashingByteInputProduct, HashingEncodingVersion, HashingSecretInputForm,
    HashingSecretInputProduct, HashingSingleUseInputForm, HashingSingleUseInputProduct,
    HashingSliceRangeForm, HashingSliceRangeProduct, MAX_HASHING_PUBLIC_INPUT_ENCODED_BYTES,
    MAX_HASHING_SECRET_INPUT_ENCODED_BYTES, MAX_HASHING_SINGLE_USE_HEADER_ENCODED_BYTES,
    MAX_HASHING_SLICE_RANGE_ENCODED_BYTES,
};
use super::mock::build_single_use_wrapper_for_form;

pub(super) fn arb_unsupported_version_tag() -> BoxedStrategy<u8> {
    prop_oneof![Just(0_u8), 2_u8..=u8::MAX].boxed()
}

pub(super) fn secret_form_with_declared_len(
    base: SecretFormDescriptor,
    declared_byte_length: usize,
) -> SecretFormDescriptor {
    match base {
        SecretFormDescriptor::IdentitySigningKey { .. } => {
            SecretFormDescriptor::IdentitySigningKey {
                declared_byte_length,
            }
        }
        SecretFormDescriptor::PostQuantumAnchorKey { .. } => {
            SecretFormDescriptor::PostQuantumAnchorKey {
                declared_byte_length,
            }
        }
        SecretFormDescriptor::RecipientEnvelopeSecret { .. } => {
            SecretFormDescriptor::RecipientEnvelopeSecret {
                declared_byte_length,
            }
        }
        SecretFormDescriptor::IssuanceSecret { .. } => SecretFormDescriptor::IssuanceSecret {
            declared_byte_length,
        },
        SecretFormDescriptor::HolderSeed { .. } => SecretFormDescriptor::HolderSeed {
            declared_byte_length,
        },
        SecretFormDescriptor::PublisherDerivationSeed { .. } => {
            SecretFormDescriptor::PublisherDerivationSeed {
                declared_byte_length,
            }
        }
        SecretFormDescriptor::WrappingKey { .. } => SecretFormDescriptor::WrappingKey {
            declared_byte_length,
        },
        SecretFormDescriptor::DecryptedCredential { .. } => {
            SecretFormDescriptor::DecryptedCredential {
                declared_byte_length,
            }
        }
        SecretFormDescriptor::PieceGroupKey { .. } => SecretFormDescriptor::PieceGroupKey {
            declared_byte_length,
        },
        SecretFormDescriptor::VerificationSecret { .. } => {
            SecretFormDescriptor::VerificationSecret {
                declared_byte_length,
            }
        }
        SecretFormDescriptor::CipherState { .. } => SecretFormDescriptor::CipherState {
            declared_byte_length,
        },
        SecretFormDescriptor::EphemeralPairingSecret { .. } => {
            SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length,
            }
        }
        SecretFormDescriptor::TrapdoorSetupIntermediate { .. } => {
            SecretFormDescriptor::TrapdoorSetupIntermediate {
                declared_byte_length,
            }
        }
        SecretFormDescriptor::ProtocolWitness { .. } => SecretFormDescriptor::ProtocolWitness {
            declared_byte_length,
        },
        SecretFormDescriptor::DerivedKeyMaterial { .. } => {
            SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length,
            }
        }
        SecretFormDescriptor::EntropyDraw { .. } => SecretFormDescriptor::EntropyDraw {
            declared_byte_length,
        },
    }
}

/// Shrinking `proptest` generator emitting malformed [`HashingByteInputProduct`] frames wrapped under `form`.
pub fn arb_malformed_hashing_byte_input_product(
    form: HashingByteInputForm,
) -> BoxedStrategy<HashingByteInputProduct> {
    let v1 = HashingEncodingVersion::V1.wire_tag();
    let role_code = form.input_role.wire_code();
    let wrong_role_code = if role_code == 1 { 2_u8 } else { 1_u8 };
    let over_payload_len = form.max_payload_bytes.saturating_add(1);

    let raw_bytes_strategy = prop_oneof![
        // Empty encoding
        Just(Vec::new()),
        // Over-ceiling frame
        (1_usize..=8_usize).prop_map(move |extra| vec![
            v1;
            MAX_HASHING_PUBLIC_INPUT_ENCODED_BYTES
                + extra
        ]),
        // Unsupported version wire tag (0 or >= 2)
        (
            arb_unsupported_version_tag(),
            collection::vec(any::<u8>(), 0..=16)
        )
            .prop_map(|(bad_ver, mut tail)| {
                let mut frame = Vec::with_capacity(1 + tail.len());
                frame.push(bad_ver);
                frame.append(&mut tail);
                frame
            }),
        // Truncated V1 header (< 10 bytes)
        collection::vec(any::<u8>(), 0..=8).prop_map(move |mut tail| {
            let mut frame = vec![v1];
            frame.append(&mut tail);
            frame
        }),
        // Unrecognized input_role wire code (0 or >= 6)
        prop_oneof![Just(0_u8), 6_u8..=u8::MAX].prop_map(move |bad_role| {
            let mut frame = vec![v1, bad_role];
            frame.extend_from_slice(&form.max_payload_bytes.to_le_bytes());
            frame.extend_from_slice(&0_u32.to_le_bytes());
            frame
        }),
        // Mismatched input_role wire code or max_payload_bytes header
        prop_oneof![
            Just((wrong_role_code, form.max_payload_bytes)),
            Just((role_code, form.max_payload_bytes.wrapping_add(1))),
        ]
        .prop_map(move |(hdr_role, hdr_max)| {
            let mut frame = vec![v1, hdr_role];
            frame.extend_from_slice(&hdr_max.to_le_bytes());
            frame.extend_from_slice(&0_u32.to_le_bytes());
            frame
        }),
        // Declared payload_len exceeds form.max_payload_bytes
        Just(over_payload_len).prop_map(move |bad_len| {
            let mut frame = vec![v1, role_code];
            frame.extend_from_slice(&form.max_payload_bytes.to_le_bytes());
            frame.extend_from_slice(&bad_len.to_le_bytes());
            frame
        }),
        // Trailing bytes beyond 10 + payload_len
        collection::vec(any::<u8>(), 1..=16).prop_map(move |mut extra| {
            let mut frame = vec![v1, role_code];
            frame.extend_from_slice(&form.max_payload_bytes.to_le_bytes());
            frame.extend_from_slice(&0_u32.to_le_bytes());
            frame.append(&mut extra);
            frame
        }),
    ];

    raw_bytes_strategy
        .prop_map(move |canonical_bytes| HashingByteInputProduct {
            form,
            canonical_bytes,
        })
        .boxed()
}

/// Shrinking `proptest` generator emitting malformed [`HashingSecretInputProduct`] frames wrapped under `form`.
pub fn arb_malformed_hashing_secret_input_product(
    form: HashingSecretInputForm,
) -> BoxedStrategy<HashingSecretInputProduct> {
    let v1 = HashingEncodingVersion::V1.wire_tag();
    let mat_tag = form.secret_form.material_kind().tag();
    let wrong_mat_tag = if mat_tag == 1 { 2_u8 } else { 1_u8 };
    let cust_tag = form.secret_form.custody_class().tag();
    let wrong_cust_tag = if cust_tag == 1 { 2_u8 } else { 1_u8 };
    let declared = form.secret_form.declared_byte_length().max(1);
    let declared_u32 = u32::try_from(declared).unwrap_or(1);

    let raw_secret_frame_strategy = prop_oneof![
        // Over-ceiling frame (> MAX_HASHING_SECRET_INPUT_ENCODED_BYTES)
        (1_usize..=8_usize).prop_map(move |extra| vec![
            v1;
            MAX_HASHING_SECRET_INPUT_ENCODED_BYTES
                + extra
        ]),
        // Unsupported version wire tag (0 or >= 2)
        (
            arb_unsupported_version_tag(),
            collection::vec(any::<u8>(), 0..=16)
        )
            .prop_map(|(bad_ver, mut tail)| {
                let mut frame = vec![bad_ver];
                frame.append(&mut tail);
                frame
            }),
        // Truncated V1 header (1..7 bytes)
        collection::vec(any::<u8>(), 0..=(HASHING_SECRET_INPUT_HEADER_BYTES - 2)).prop_map(
            move |mut tail| {
                let mut frame = vec![v1];
                frame.append(&mut tail);
                frame
            }
        ),
        // Mismatched material_kind tag, custody_class tag, or declared_byte_length in header
        prop_oneof![
            Just((wrong_mat_tag, cust_tag, declared_u32)),
            Just((mat_tag, wrong_cust_tag, declared_u32)),
            Just((mat_tag, cust_tag, declared_u32.wrapping_add(1))),
            Just((mat_tag, cust_tag, 0_u32)),
        ]
        .prop_map(move |(m_tag, c_tag, d_len)| {
            let mut frame = vec![v1, m_tag, c_tag];
            frame.extend_from_slice(&d_len.to_le_bytes());
            frame.resize(HASHING_SECRET_INPUT_HEADER_BYTES + declared, 0x44_u8);
            frame
        }),
        // Trailing bytes beyond HASHING_SECRET_INPUT_HEADER_BYTES + declared_byte_length
        (1_usize..=8_usize).prop_map(move |extra| {
            let mut frame = vec![v1, mat_tag, cust_tag];
            frame.extend_from_slice(&declared_u32.to_le_bytes());
            frame.resize(
                HASHING_SECRET_INPUT_HEADER_BYTES + declared + extra,
                0x44_u8,
            );
            frame
        }),
    ];

    raw_secret_frame_strategy
        .prop_map(move |frame| {
            let raw_form = secret_form_with_declared_len(form.secret_form, frame.len());
            let encoded_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(raw_form),
                secret_bytes: Some(frame),
            });
            HashingSecretInputProduct {
                form,
                encoded_secret,
            }
        })
        .boxed()
}

fn single_use_header_material_tag(form: SingleUseFormDescriptor) -> u8 {
    match form {
        SingleUseFormDescriptor::Unscoped { secret_form }
        | SingleUseFormDescriptor::AssetScoped { secret_form }
        | SingleUseFormDescriptor::EntitlementScoped { secret_form } => {
            secret_form.material_kind().tag()
        }
        SingleUseFormDescriptor::PublicUnscoped { material_kind, .. } => material_kind.tag(),
    }
}

/// Shrinking `proptest` generator emitting malformed [`HashingSingleUseInputProduct`] wrappers under `form`,
/// preserving an unconsumed [`boundary_wrappers::single_use_wrapper::SingleUseWrapper`] for move recovery checks.
pub fn arb_malformed_hashing_single_use_input_product(
    form: HashingSingleUseInputForm,
) -> BoxedStrategy<HashingSingleUseInputProduct> {
    let v1 = HashingEncodingVersion::V1.wire_tag();
    let scope_tag = form.single_use_form.scope().tag();
    let wrong_scope_tag = if scope_tag == 1 { 2_u8 } else { 1_u8 };
    let kind_tag = form.single_use_form.payload_kind().tag();
    let wrong_kind_tag = if kind_tag == 1 { 2_u8 } else { 1_u8 };
    let mat_tag = single_use_header_material_tag(form.single_use_form);
    let wrong_mat_tag = if mat_tag == 1 { 2_u8 } else { 1_u8 };
    let declared_u32 =
        u32::try_from(form.single_use_form.declared_byte_length().max(1)).unwrap_or(1);

    let mismatched_wrapper_form = match form.single_use_form {
        SingleUseFormDescriptor::PublicUnscoped {
            declared_byte_length,
            ..
        } => SingleUseFormDescriptor::Unscoped {
            secret_form: SecretFormDescriptor::EntropyDraw {
                declared_byte_length: declared_byte_length.max(1),
            },
        },
        SingleUseFormDescriptor::Unscoped { .. }
        | SingleUseFormDescriptor::AssetScoped { .. }
        | SingleUseFormDescriptor::EntitlementScoped { .. } => {
            SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                declared_byte_length: form.single_use_form.declared_byte_length().max(1),
            }
        }
    };

    let valid_header = {
        let mut h = vec![v1, scope_tag, kind_tag, mat_tag];
        h.extend_from_slice(&declared_u32.to_le_bytes());
        h
    };

    let case_strategy = prop_oneof![
        // Empty header_bytes
        Just((Vec::new(), false)),
        // Over-ceiling header_bytes (> MAX_HASHING_SINGLE_USE_HEADER_ENCODED_BYTES)
        (1_usize..=8_usize).prop_map(move |extra| {
            (
                vec![v1; MAX_HASHING_SINGLE_USE_HEADER_ENCODED_BYTES + extra],
                false,
            )
        }),
        // Unsupported version wire tag (0 or >= 2)
        (
            arb_unsupported_version_tag(),
            collection::vec(any::<u8>(), 0..=8)
        )
            .prop_map(|(bad_ver, mut tail)| {
                let mut h = vec![bad_ver];
                h.append(&mut tail);
                (h, false)
            }),
        // Truncated V1 header (< 8 bytes)
        collection::vec(any::<u8>(), 0..=(HASHING_SINGLE_USE_HEADER_BYTES - 2)).prop_map(
            move |mut tail| {
                let mut h = vec![v1];
                h.append(&mut tail);
                (h, false)
            }
        ),
        // Trailing bytes in header (9..=64 bytes)
        collection::vec(
            any::<u8>(),
            1..=(MAX_HASHING_SINGLE_USE_HEADER_ENCODED_BYTES - HASHING_SINGLE_USE_HEADER_BYTES),
        )
        .prop_map({
            let base = valid_header.clone();
            move |mut extra| {
                let mut h = base.clone();
                h.append(&mut extra);
                (h, false)
            }
        }),
        // Mismatched scope, payload_kind, material_tag, or declared_byte_length
        prop_oneof![
            Just((wrong_scope_tag, kind_tag, mat_tag, declared_u32)),
            Just((scope_tag, wrong_kind_tag, mat_tag, declared_u32)),
            Just((scope_tag, kind_tag, wrong_mat_tag, declared_u32)),
            Just((scope_tag, kind_tag, mat_tag, declared_u32.wrapping_add(1))),
        ]
        .prop_map(move |(s, k, m, d)| {
            let mut h = vec![v1, s, k, m];
            h.extend_from_slice(&d.to_le_bytes());
            (h, false)
        }),
        // Valid 8-byte header paired with mismatched custodied_wrapper form (inspect_for_receipt refusal)
        Just((valid_header, true)),
    ];

    case_strategy
        .prop_map(move |(header_bytes, use_mismatched_wrapper)| {
            let wrapper_form = if use_mismatched_wrapper {
                mismatched_wrapper_form
            } else {
                form.single_use_form
            };
            HashingSingleUseInputProduct {
                form,
                header_bytes,
                custodied_wrapper: build_single_use_wrapper_for_form(wrapper_form),
            }
        })
        .boxed()
}

/// Shrinking `proptest` generator emitting malformed [`HashingSliceRangeProduct`] frames wrapped under `form`.
pub fn arb_malformed_hashing_slice_range_product(
    form: HashingSliceRangeForm,
) -> BoxedStrategy<HashingSliceRangeProduct> {
    let v1 = HashingEncodingVersion::V1.wire_tag();
    let max_bytes = form.max_slice_bytes;
    let overflow_len = 1_u32.max(max_bytes);

    let raw_strategy = prop_oneof![
        // Empty encoding
        Just(Vec::new()),
        // Over-ceiling frame (> 32 bytes)
        (1_usize..=8_usize).prop_map(move |extra| vec![
            v1;
            MAX_HASHING_SLICE_RANGE_ENCODED_BYTES
                + extra
        ]),
        // Unsupported version wire tag (0 or >= 2)
        (
            arb_unsupported_version_tag(),
            collection::vec(any::<u8>(), 0..=16)
        )
            .prop_map(|(bad_ver, mut tail)| {
                let mut frame = vec![bad_ver];
                frame.append(&mut tail);
                frame
            }),
        // Truncated V1 frame (< 17 bytes)
        collection::vec(any::<u8>(), 0..=15).prop_map(move |mut tail| {
            let mut frame = vec![v1];
            frame.append(&mut tail);
            frame
        }),
        // Trailing bytes (18..=32 bytes)
        collection::vec(any::<u8>(), 1..=15).prop_map(move |mut extra| {
            let mut frame = vec![v1];
            frame.extend_from_slice(&max_bytes.to_le_bytes());
            frame.extend_from_slice(&0_u64.to_le_bytes());
            frame.extend_from_slice(&0_u32.to_le_bytes());
            frame.append(&mut extra);
            frame
        }),
        // Mismatched max_slice_bytes in header
        Just({
            let mut frame = vec![v1];
            frame.extend_from_slice(&max_bytes.wrapping_add(1).to_le_bytes());
            frame.extend_from_slice(&0_u64.to_le_bytes());
            frame.extend_from_slice(&0_u32.to_le_bytes());
            frame
        }),
        // slice_byte_length > max_slice_bytes (u32::MAX exceeds MAX_VERIFIED_SLICE_BYTES)
        Just({
            let mut frame = vec![v1];
            frame.extend_from_slice(&max_bytes.to_le_bytes());
            frame.extend_from_slice(&0_u64.to_le_bytes());
            frame.extend_from_slice(&u32::MAX.to_le_bytes());
            frame
        }),
        // u64 offset overflow: u64::MAX + overflow_len
        Just({
            let mut frame = vec![v1];
            frame.extend_from_slice(&max_bytes.to_le_bytes());
            frame.extend_from_slice(&u64::MAX.to_le_bytes());
            frame.extend_from_slice(&overflow_len.to_le_bytes());
            frame
        }),
    ];

    raw_strategy
        .prop_map(move |canonical_bytes| HashingSliceRangeProduct {
            form,
            canonical_bytes,
        })
        .boxed()
}
