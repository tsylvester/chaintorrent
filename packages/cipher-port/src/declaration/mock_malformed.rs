//! Shrinking malformed-encoding `proptest` generators for `CipherIvProduct`, `SingleUseCipherIvProduct`, and `CipherSliceProduct` (`CR-01`).

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use proptest::collection::vec;
use proptest::prelude::{Just, Strategy};
use proptest::prop_oneof;
use protocol_products::piece_geometry::{CounterLayout, MAX_GROUP_INDEX};

use super::interface::{
    AES_CTR_96_32_MAX_COUNTER_VALUE, CIPHER_SLICE_V1_PREFIX_BYTES, CipherEncodingVersion,
    CipherIvFormDescriptor, CipherIvProduct, CipherIvProductStrategy, CipherSliceFormDescriptor,
    CipherSlicePayloadKind, CipherSliceProduct, CipherSliceProductStrategy, MAX_CIPHER_SLICE_BYTES,
    MAX_CIPHER_SLICE_ENCODED_BYTES, MAX_PIECE_GROUP_SIZE_BYTES, SingleUseCipherIvProduct,
    SingleUseCipherIvProductStrategy,
};
use super::mock_products::{
    CipherIvProductConstructorParamsOverrides, CipherSliceProductConstructorParamsOverrides,
    build_cipher_iv_product, build_cipher_slice_product,
};

fn valid_iv_frame(form_descriptor: CipherIvFormDescriptor) -> Vec<u8> {
    build_cipher_iv_product(CipherIvProductConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        view: None,
    })
    .encoding
}

fn valid_slice_frame(form_descriptor: CipherSliceFormDescriptor) -> Vec<u8> {
    build_cipher_slice_product(CipherSliceProductConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        view: None,
    })
    .encoding
}

fn other_iv_form_code(form_descriptor: CipherIvFormDescriptor) -> u8 {
    match form_descriptor {
        CipherIvFormDescriptor::SixtyFourBit => CipherIvFormDescriptor::NinetySixBit.wire_code(),
        CipherIvFormDescriptor::NinetySixBit => CipherIvFormDescriptor::SixtyFourBit.wire_code(),
    }
}

fn other_layout_code(counter_layout: CounterLayout) -> u8 {
    match counter_layout {
        CounterLayout::SixtyFourIvSixtyFour => CounterLayout::NinetySixIvThirtyTwo.wire_code(),
        CounterLayout::NinetySixIvThirtyTwo => CounterLayout::SixtyFourIvSixtyFour.wire_code(),
    }
}

/// Emits shrinking malformed [`CipherIvProduct`] encodings wrapped under `form_descriptor`.
pub fn arb_malformed_cipher_iv_product(
    form_descriptor: CipherIvFormDescriptor,
) -> CipherIvProductStrategy {
    let base = valid_iv_frame(form_descriptor);
    let expected_len = form_descriptor.encoded_byte_length();
    let wrong_form_code = other_iv_form_code(form_descriptor);
    let wrong_layout_code = other_layout_code(form_descriptor.counter_layout());

    let raw_bytes_strategy = prop_oneof![
        // Empty 0-byte encoding
        Just(Vec::new()),
        // 1-byte truncated encoding `[1_u8]`
        Just(vec![CipherEncodingVersion::V1.wire_code()]),
        // Arbitrary truncated header (< expected_len)
        vec(0_u8..=u8::MAX, 2_usize..expected_len).prop_map(|mut buf| {
            buf[0] = CipherEncodingVersion::V1.wire_code();
            buf
        }),
        // Trailing-byte over-length buffer
        (1_usize..=16_usize, 0_u8..=u8::MAX).prop_map({
            let base = base.clone();
            move |(extra, pad)| {
                let mut buf = base.clone();
                buf.extend(std::iter::repeat_n(pad, extra));
                buf
            }
        }),
        // Unsupported encoding version (`0_u8` or `2_u8..=u8::MAX`)
        prop_oneof![Just(0_u8), 2_u8..=u8::MAX].prop_map({
            let base = base.clone();
            move |bad_ver| {
                let mut buf = base.clone();
                buf[0] = bad_ver;
                buf
            }
        }),
        // Unknown or form-mismatched wire form code
        prop_oneof![Just(0_u8), Just(wrong_form_code), 3_u8..=u8::MAX].prop_map({
            let base = base.clone();
            move |bad_form| {
                let mut buf = base.clone();
                buf[1] = bad_form;
                buf
            }
        }),
        // Unknown or layout-mismatched CounterLayout wire code
        prop_oneof![Just(0_u8), Just(wrong_layout_code), 3_u8..=u8::MAX].prop_map({
            let base = base.clone();
            move |bad_layout| {
                let mut buf = base.clone();
                buf[2] = bad_layout;
                buf
            }
        }),
        // All-zero DeploymentId (`bytes[3..67]`)
        Just({
            let mut buf = base.clone();
            buf[3..67].fill(0_u8);
            buf
        }),
        // All-zero PayloadCipherIv (`bytes[67..]`)
        Just({
            let mut buf = base;
            buf[67..].fill(0_u8);
            buf
        }),
    ];

    raw_bytes_strategy
        .prop_map(move |encoding| CipherIvProduct {
            form_descriptor,
            encoding,
        })
        .boxed()
}

/// Emits shrinking malformed move-only [`SingleUseCipherIvProduct`] instances under `form_descriptor`.
pub fn arb_malformed_single_use_cipher_iv_product(
    form_descriptor: CipherIvFormDescriptor,
) -> SingleUseCipherIvProductStrategy {
    let base = valid_iv_frame(form_descriptor);
    let expected_su_form = form_descriptor.single_use_form_descriptor();
    let wrong_form_code = other_iv_form_code(form_descriptor);
    let wrong_layout_code = other_layout_code(form_descriptor.counter_layout());

    prop_oneof![
        // SingleUseFormDescriptor mismatch: wrong PublicSingleUseMaterialKind
        Just(()).prop_map({
            let base = base.clone();
            move |()| SingleUseCipherIvProduct {
                form_descriptor,
                wrapper: build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                        material_kind: PublicSingleUseMaterialKind::DeploymentId,
                        declared_byte_length: base.len(),
                    }),
                    material: Some(SingleUseMaterial::Public(base.clone())),
                }),
            }
        }),
        // SingleUseFormDescriptor mismatch: 1-byte truncated `[1_u8]`
        Just(()).prop_map(move |()| SingleUseCipherIvProduct {
            form_descriptor,
            wrapper: build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::PayloadCipherIv,
                    declared_byte_length: 1,
                }),
                material: Some(SingleUseMaterial::Public(vec![
                    CipherEncodingVersion::V1.wire_code(),
                ])),
            }),
        }),
        // SingleUseFormDescriptor mismatch: secret-backed wrapper under public IV form
        Just(()).prop_map(move |()| {
            let secret_form = SecretFormDescriptor::CipherState {
                declared_byte_length: 32,
            };
            SingleUseCipherIvProduct {
                form_descriptor,
                wrapper: build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_form),
                            secret_bytes: Some(vec![0x42_u8; 32]),
                        },
                    ))),
                }),
            }
        }),
        // Unsupported encoding version inside matching SingleUseFormDescriptor
        prop_oneof![Just(0_u8), 2_u8..=u8::MAX].prop_map({
            let base = base.clone();
            move |bad_ver| {
                let mut buf = base.clone();
                buf[0] = bad_ver;
                SingleUseCipherIvProduct {
                    form_descriptor,
                    wrapper: build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(expected_su_form),
                        material: Some(SingleUseMaterial::Public(buf)),
                    }),
                }
            }
        }),
        // Mismatched or unknown IV form or CounterLayout wire code
        prop_oneof![
            Just((0_u8, base[2])),
            Just((wrong_form_code, base[2])),
            Just((base[1], wrong_layout_code))
        ]
        .prop_map({
            let base = base.clone();
            move |(b1, b2)| {
                let mut buf = base.clone();
                buf[1] = b1;
                buf[2] = b2;
                SingleUseCipherIvProduct {
                    form_descriptor,
                    wrapper: build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(expected_su_form),
                        material: Some(SingleUseMaterial::Public(buf)),
                    }),
                }
            }
        }),
        // All-zero DeploymentId or all-zero PayloadCipherIv inside matching SingleUseFormDescriptor
        prop_oneof![Just(true), Just(false)].prop_map(move |zero_dep| {
            let mut buf = base.clone();
            if zero_dep {
                buf[3..67].fill(0_u8);
            } else {
                buf[67..].fill(0_u8);
            }
            SingleUseCipherIvProduct {
                form_descriptor,
                wrapper: build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(expected_su_form),
                    material: Some(SingleUseMaterial::Public(buf)),
                }),
            }
        }),
    ]
    .boxed()
}

fn other_slice_form_code(form_descriptor: CipherSliceFormDescriptor) -> u8 {
    match form_descriptor {
        CipherSliceFormDescriptor::PlaintextSixtyFourIvSixtyFour => {
            CipherSliceFormDescriptor::CiphertextSixtyFourIvSixtyFour.wire_code()
        }
        CipherSliceFormDescriptor::PlaintextNinetySixIvThirtyTwo => {
            CipherSliceFormDescriptor::CiphertextNinetySixIvThirtyTwo.wire_code()
        }
        CipherSliceFormDescriptor::CiphertextSixtyFourIvSixtyFour => {
            CipherSliceFormDescriptor::PlaintextSixtyFourIvSixtyFour.wire_code()
        }
        CipherSliceFormDescriptor::CiphertextNinetySixIvThirtyTwo => {
            CipherSliceFormDescriptor::PlaintextNinetySixIvThirtyTwo.wire_code()
        }
    }
}

fn other_payload_kind_code(payload_kind: CipherSlicePayloadKind) -> u8 {
    match payload_kind {
        CipherSlicePayloadKind::Plaintext => CipherSlicePayloadKind::Ciphertext.wire_code(),
        CipherSlicePayloadKind::Ciphertext => CipherSlicePayloadKind::Plaintext.wire_code(),
    }
}

/// Emits shrinking malformed [`CipherSliceProduct`] encodings wrapped under `form_descriptor`.
pub fn arb_malformed_cipher_slice_product(
    form_descriptor: CipherSliceFormDescriptor,
) -> CipherSliceProductStrategy {
    let base = valid_slice_frame(form_descriptor);
    let wrong_form_code = other_slice_form_code(form_descriptor);
    let wrong_kind_code = other_payload_kind_code(form_descriptor.payload_kind());
    let wrong_layout_code = other_layout_code(form_descriptor.counter_layout());

    let raw_bytes_strategy = prop_oneof![
        // Empty 0-byte encoding
        Just(Vec::new()),
        // 1-byte truncated `[1_u8]`
        Just(vec![CipherEncodingVersion::V1.wire_code()]),
        // Truncated header (`2..CIPHER_SLICE_V1_PREFIX_BYTES`)
        vec(0_u8..=u8::MAX, 2_usize..CIPHER_SLICE_V1_PREFIX_BYTES).prop_map(|mut buf| {
            buf[0] = CipherEncodingVersion::V1.wire_code();
            buf
        }),
        // Over-ceiling buffer (`MAX_CIPHER_SLICE_ENCODED_BYTES + 1`)
        Just({
            let mut over = vec![0_u8; MAX_CIPHER_SLICE_ENCODED_BYTES + 1];
            over[0] = CipherEncodingVersion::V1.wire_code();
            over
        }),
        // Unsupported encoding version (`0_u8` or `2_u8..=u8::MAX`)
        prop_oneof![Just(0_u8), 2_u8..=u8::MAX].prop_map({
            let base = base.clone();
            move |bad_ver| {
                let mut buf = base.clone();
                buf[0] = bad_ver;
                buf
            }
        }),
        // Unknown or mismatched form, payload_kind, or counter_layout wire codes
        prop_oneof![
            Just((0_u8, base[2], base[3])),
            Just((wrong_form_code, base[2], base[3])),
            Just((5_u8, base[2], base[3])),
            Just((base[1], 0_u8, base[3])),
            Just((base[1], wrong_kind_code, base[3])),
            Just((base[1], base[2], 0_u8)),
            Just((base[1], base[2], wrong_layout_code)),
        ]
        .prop_map({
            let base = base.clone();
            move |(b1, b2, b3)| {
                let mut buf = base.clone();
                buf[1] = b1;
                buf[2] = b2;
                buf[3] = b3;
                buf
            }
        }),
        // Non-canonical boolean flag at byte 88 (`2_u8..=u8::MAX`)
        (2_u8..=u8::MAX).prop_map({
            let base = base.clone();
            move |bad_flag| {
                let mut buf = base.clone();
                buf[88] = bad_flag;
                buf
            }
        }),
        // Declared payload length 0, > MAX_CIPHER_SLICE_BYTES, or trailing byte mismatch
        prop_oneof![Just(0_u32), Just(MAX_CIPHER_SLICE_BYTES + 1), Just(16_u32)].prop_map({
            let base = base.clone();
            move |bad_len| {
                let mut buf = base.clone();
                buf[89..93].copy_from_slice(&bad_len.to_be_bytes());
                if bad_len == 16_u32 {
                    buf.push(0xEE_u8);
                }
                buf
            }
        }),
        // All-zero DeploymentId (`bytes[4..68]`)
        Just({
            let mut buf = base.clone();
            buf[4..68].fill(0_u8);
            buf
        }),
        // Out-of-ceiling GroupIndex (`MAX_GROUP_INDEX + 1`)
        Just({
            let mut buf = base.clone();
            buf[68..76].copy_from_slice(&(MAX_GROUP_INDEX + 1).to_be_bytes());
            buf
        }),
        // Unaligned group_byte_offset (`1..=15`)
        (1_u32..16_u32).prop_map({
            let base = base.clone();
            move |unaligned_offset| {
                let mut buf = base.clone();
                buf[76..80].copy_from_slice(&unaligned_offset.to_be_bytes());
                buf
            }
        }),
        // Non-terminal partial block (`is_final = 0`, length `1..=15`)
        (1_u32..16_u32).prop_map({
            let base = base.clone();
            move |partial_len| {
                let mut buf = base[..CIPHER_SLICE_V1_PREFIX_BYTES].to_vec();
                buf[88] = 0_u8;
                buf[89..93].copy_from_slice(&partial_len.to_be_bytes());
                let count = usize::try_from(partial_len).expect("partial_len fits in usize");
                buf.extend(std::iter::repeat_n(0xAB_u8, count));
                buf
            }
        }),
        // Group-counter offset mismatch and group-boundary overrun
        prop_oneof![
            Just({
                let mut buf = base.clone();
                buf[68..76].copy_from_slice(&1_u64.to_be_bytes());
                buf[76..80].copy_from_slice(&0_u32.to_be_bytes());
                buf[80..88].copy_from_slice(&7_u64.to_be_bytes());
                buf
            }),
            Just({
                let mut buf = base.clone();
                buf[68..76].copy_from_slice(&0_u64.to_be_bytes());
                buf[76..80].copy_from_slice(&MAX_PIECE_GROUP_SIZE_BYTES.to_be_bytes());
                buf[80..88]
                    .copy_from_slice(&u64::from(MAX_PIECE_GROUP_SIZE_BYTES / 16).to_be_bytes());
                buf
            }),
        ],
        // Counter wraparound (`u64::MAX` on 64/64 or `u32::MAX` on 96/32 inside a 48 KiB 3-piece group with 17-byte 2-block final slice)
        Just({
            let mut buf = base[..CIPHER_SLICE_V1_PREFIX_BYTES].to_vec();
            match form_descriptor.counter_layout() {
                CounterLayout::SixtyFourIvSixtyFour => {
                    buf[68..76].copy_from_slice(&(MAX_GROUP_INDEX / 3).to_be_bytes());
                    buf[76..80].copy_from_slice(&16_368_u32.to_be_bytes());
                    buf[80..88].copy_from_slice(&u64::MAX.to_be_bytes());
                }
                CounterLayout::NinetySixIvThirtyTwo => {
                    buf[68..76].copy_from_slice(&1_398_101_u64.to_be_bytes());
                    buf[76..80].copy_from_slice(&16_368_u32.to_be_bytes());
                    buf[80..88]
                        .copy_from_slice(&u64::from(AES_CTR_96_32_MAX_COUNTER_VALUE).to_be_bytes());
                }
            }
            buf[88] = 1_u8;
            buf[89..93].copy_from_slice(&17_u32.to_be_bytes());
            buf.extend(std::iter::repeat_n(0xCC_u8, 17));
            buf
        }),
    ];

    raw_bytes_strategy
        .prop_map(move |encoding| CipherSliceProduct {
            form_descriptor,
            encoding,
        })
        .boxed()
}
