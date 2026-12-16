//! Coverage-guided `libfuzzer-sys` fuzz target for `cipher_port::declaration` untrusted boundary intakes (`CR-01`).

#![no_main]

use std::sync::Once;

use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use cipher_port::declaration::{
    CipherCounterBlock, CipherCounterBlockConstructorParams, CipherCounterWindow,
    CipherCrashRepetitionBehavior, CipherCrossSlotRelation, CipherDeclarationConformanceDeps,
    CipherDeclarationConformanceParams, CipherDeclarationConformancePayload,
    CipherDeclarationDomain, CipherDeclarationInvariantViolation, CipherEffectPosture,
    CipherEncodingVersion, CipherIdentifier, CipherInheritedProperty, CipherInnerSelectionPolicy,
    CipherInputSlot, CipherIvCustodyMode, CipherIvFormDescriptor, CipherIvProduct,
    CipherIvProductConstructorParams, CipherIvReceiptParams, CipherIvSlotFormDescriptor,
    CipherKeyCustodyMode, CipherKeySlotFormDescriptor, CipherOperation, CipherOutputSlot,
    CipherSliceFormDescriptor, CipherSlicePayloadKind, CipherSliceProduct,
    CipherSliceProductConstructorParams, CipherSliceReceiptParams,
    ResolveCipherCounterWindowParams, SingleUseCipherIvProductConstructorParams,
    arb_cipher_iv_product_for_form, arb_cipher_slice_product_for_form,
    arb_malformed_cipher_iv_product, arb_malformed_cipher_slice_product,
    arb_malformed_single_use_cipher_iv_product, arb_related_cipher_window_and_slice_sample,
    arb_single_use_cipher_iv_product_for_form, run_cipher_declaration_form_conformance,
};
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::compatibility_suite::{
    AES_CTR_64_IV_BYTES, AES_CTR_96_IV_BYTES, PayloadCipherIv, PayloadCipherIvConstructorParams,
};
use protocol_products::piece_geometry::{
    AddressableExtent, AddressableExtentConstructorParams, CounterLayout, GroupIndex,
    GroupIndexConstructorParams, PieceGeometry, PieceGeometryConstructorParams, PieceGroupSize,
    PieceGroupSizeConstructorParams, PieceSize, PieceSizeConstructorParams,
};

static CONFORMANCE_WARMUP: Once = Once::new();

fn verify_conformance_once() {
    CONFORMANCE_WARMUP.call_once(|| {
        let outcome = run_cipher_declaration_form_conformance(
            &CipherDeclarationConformanceDeps,
            CipherDeclarationConformanceParams {
                proptest_cases: 2,
                seed: [0xA7_u8; 32],
            },
            CipherDeclarationConformancePayload {
                regression_cases: Vec::new(),
            },
        );
        assert!(outcome.is_ok());
    });
}

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0x6D_u8; 32];
    for (idx, &byte) in data.iter().enumerate() {
        let slot = idx.checked_rem(32).unwrap_or(0);
        seed[slot] ^= byte.rotate_left(u32::try_from(slot).unwrap_or(0));
    }
    seed
}

fn select_from_slice<T: Copy>(all: &[T], selector: u8, fallback: T) -> T {
    let idx = usize::from(selector).checked_rem(all.len()).unwrap_or(0);
    all.get(idx).copied().unwrap_or(fallback)
}

fn read_fixed_array<const N: usize>(data: &[u8], offset: usize) -> [u8; N] {
    let mut out = [0_u8; N];
    if let Some(slice) = data.get(offset..) {
        let copy_len = slice.len().min(N);
        out[..copy_len].copy_from_slice(&slice[..copy_len]);
    }
    out
}

fn exercise_closed_identifiers_and_descriptors(data: &[u8]) {
    for &byte in data.iter().take(24) {
        let _ = CipherDeclarationDomain::try_from_wire_code(byte);
        let _ = CipherEncodingVersion::try_from_wire_code(byte);
        let _ = CipherIdentifier::try_from_wire_code(byte);
        let _ = CipherOperation::try_from_wire_code(byte);
        let _ = CipherIvCustodyMode::try_from_wire_code(byte);
        let _ = CipherKeyCustodyMode::try_from_wire_code(byte);
        let _ = CipherSlicePayloadKind::try_from_wire_code(byte);
        let _ = CipherInputSlot::try_from_wire_code(byte);
        let _ = CipherOutputSlot::try_from_wire_code(byte);
        let _ = CipherCrossSlotRelation::try_from_wire_code(byte);
        let _ = CipherInheritedProperty::try_from_wire_code(byte);
        let _ = CipherInnerSelectionPolicy::try_from_wire_code(byte);
        let _ = CipherEffectPosture::try_from_wire_code(byte);
        let _ = CipherCrashRepetitionBehavior::try_from_wire_code(byte);
        let _ = CipherDeclarationInvariantViolation::try_from_wire_code(byte);
        let _ = CipherIvFormDescriptor::try_from_wire_code(byte);
        let _ = CipherIvSlotFormDescriptor::try_from_wire_code(byte);
        let _ = CipherKeySlotFormDescriptor::try_from_wire_code(byte);
        let _ = CipherSliceFormDescriptor::try_from_wire_code(byte);
    }

    if let Ok(text) = std::str::from_utf8(data) {
        let _ = CipherDeclarationDomain::try_from_name(text);
        let _ = CipherEncodingVersion::try_from_name(text);
        let _ = CipherIdentifier::try_from_name(text);
        let _ = CipherOperation::try_from_name(text);
        let _ = CipherIvCustodyMode::try_from_name(text);
        let _ = CipherKeyCustodyMode::try_from_name(text);
        let _ = CipherSlicePayloadKind::try_from_name(text);
        let _ = CipherInputSlot::try_from_name(text);
        let _ = CipherOutputSlot::try_from_name(text);
        let _ = CipherCrossSlotRelation::try_from_name(text);
        let _ = CipherInheritedProperty::try_from_name(text);
        let _ = CipherInnerSelectionPolicy::try_from_name(text);
        let _ = CipherEffectPosture::try_from_name(text);
        let _ = CipherCrashRepetitionBehavior::try_from_name(text);
        let _ = CipherDeclarationInvariantViolation::try_from_name(text);
        let _ = CipherIvFormDescriptor::try_from_name(text);
        let _ = CipherIvSlotFormDescriptor::try_from_name(text);
        let _ = CipherKeySlotFormDescriptor::try_from_name(text);
        let _ = CipherSliceFormDescriptor::try_from_name(text);
    }
}

fn exercise_counter_blocks_and_windows(data: &[u8]) {
    let s0 = data.first().copied().unwrap_or(0);
    let s1 = data.get(1).copied().unwrap_or(0);
    let layout = select_from_slice(&CounterLayout::ALL, s0, CounterLayout::SixtyFourIvSixtyFour);
    let iv_bytes_12 = read_fixed_array::<AES_CTR_96_IV_BYTES>(data, 2);
    let iv_slice = match layout {
        CounterLayout::SixtyFourIvSixtyFour => &iv_bytes_12[..AES_CTR_64_IV_BYTES],
        CounterLayout::NinetySixIvThirtyTwo => &iv_bytes_12[..AES_CTR_96_IV_BYTES],
    };
    let raw_counter = u64::from_le_bytes(read_fixed_array::<8>(data, 14));
    let raw_advance = u64::from_le_bytes(read_fixed_array::<8>(data, 22));
    let raw_group_idx = u64::from_le_bytes(read_fixed_array::<8>(data, 30));
    let raw_group_off = u32::from_le_bytes(read_fixed_array::<4>(data, 38));
    let raw_slice_len = u32::from_le_bytes(read_fixed_array::<4>(data, 42));
    let raw_total_bytes = u128::from_le_bytes(read_fixed_array::<16>(data, 46));

    let Ok(iv) = PayloadCipherIv::try_new(PayloadCipherIvConstructorParams {
        counter_layout: layout,
        bytes: iv_slice,
    }) else {
        return;
    };

    if let Ok(block) = CipherCounterBlock::try_new(CipherCounterBlockConstructorParams {
        initialization_vector: iv,
        block_counter: raw_counter,
    }) {
        let _ = block.advance(raw_advance);
    }

    let shift = u32::from(s0)
        .checked_rem(18)
        .and_then(|v| v.checked_add(14))
        .unwrap_or(14);
    let piece_bytes = 1_u32.checked_shl(shift).unwrap_or(16_384);
    let mult = u32::from(s1.checked_rem(8).unwrap_or(0))
        .checked_add(1)
        .unwrap_or(1);
    let group_bytes = piece_bytes.checked_mul(mult).unwrap_or(piece_bytes);
    let bounded_total = raw_total_bytes
        .checked_rem(layout.max_addressable_bytes().saturating_add(1))
        .unwrap_or(0);

    if let (Ok(piece_size), Ok(piece_group_size), Ok(addressable_extent), Ok(group_index)) = (
        PieceSize::try_new(PieceSizeConstructorParams { bytes: piece_bytes }),
        PieceGroupSize::try_new(PieceGroupSizeConstructorParams { bytes: group_bytes }),
        AddressableExtent::try_new(AddressableExtentConstructorParams {
            counter_layout: layout,
            total_bytes: bounded_total,
        }),
        GroupIndex::try_new(GroupIndexConstructorParams {
            index: raw_group_idx,
        }),
    ) && let Ok(geometry) = PieceGeometry::try_new(PieceGeometryConstructorParams {
        piece_size,
        piece_group_size,
        addressable_extent,
    }) && let Ok(window) = CipherCounterWindow::resolve(ResolveCipherCounterWindowParams {
        geometry: &geometry,
        initialization_vector: iv,
        group_index,
        group_byte_offset: raw_group_off,
        slice_byte_length: raw_slice_len,
    }) {
        assert!(window.initial_counter_block().is_ok());
        let _ = window.counter_block_at(raw_slice_len);
    }
}

fn exercise_seeded_product_decoders(data: &[u8], seed: &[u8; 32]) {
    let s0 = data.first().copied().unwrap_or(0);
    let s1 = data.get(1).copied().unwrap_or(0);
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, seed),
    );

    let iv_form = select_from_slice(
        &CipherIvFormDescriptor::ALL,
        s0,
        CipherIvFormDescriptor::SixtyFourBit,
    );
    if let Ok(tree) = arb_malformed_cipher_iv_product(iv_form).new_tree(&mut runner) {
        assert!(
            tree.current()
                .decode_receipt(CipherIvReceiptParams {
                    accepted_form: iv_form,
                })
                .is_err()
        );
    }
    if let Ok(tree) = arb_cipher_iv_product_for_form(iv_form).new_tree(&mut runner) {
        let valid = tree.current();
        if let Ok(view) = valid.decode_receipt(CipherIvReceiptParams {
            accepted_form: iv_form,
        }) {
            assert_eq!(
                CipherIvProduct::try_new(CipherIvProductConstructorParams {
                    form_descriptor: iv_form,
                    view,
                }),
                Ok(valid)
            );
        }
    }

    if let Ok(tree) = arb_malformed_single_use_cipher_iv_product(iv_form).new_tree(&mut runner) {
        assert!(
            tree.current()
                .decode_receipt(CipherIvReceiptParams {
                    accepted_form: iv_form,
                })
                .is_err()
        );
    }
    if let Ok(tree) = arb_single_use_cipher_iv_product_for_form(iv_form).new_tree(&mut runner) {
        let valid_su = tree.current();
        if let Ok(view) = valid_su.decode_receipt(CipherIvReceiptParams {
            accepted_form: iv_form,
        }) {
            let _ = cipher_port::declaration::SingleUseCipherIvProduct::try_new(
                SingleUseCipherIvProductConstructorParams {
                    form_descriptor: iv_form,
                    view,
                },
            );
            assert!(
                valid_su
                    .commit(SingleUseCommitParams {
                        mode: SingleUseCommitMode::OutputEmission,
                    })
                    .is_ok()
            );
        }
    }

    let slice_form = select_from_slice(
        &CipherSliceFormDescriptor::ALL,
        s1,
        CipherSliceFormDescriptor::PlaintextSixtyFourIvSixtyFour,
    );
    if let Ok(tree) = arb_malformed_cipher_slice_product(slice_form).new_tree(&mut runner) {
        assert!(
            tree.current()
                .decode_receipt(CipherSliceReceiptParams {
                    accepted_form: slice_form,
                })
                .is_err()
        );
    }
    if let Ok(tree) = arb_cipher_slice_product_for_form(slice_form).new_tree(&mut runner) {
        let valid_slice = tree.current();
        if let Ok(view) = valid_slice.decode_receipt(CipherSliceReceiptParams {
            accepted_form: slice_form,
        }) {
            assert_eq!(
                CipherSliceProduct::try_new(CipherSliceProductConstructorParams {
                    form_descriptor: slice_form,
                    view,
                }),
                Ok(valid_slice)
            );
        }
    }

    if let Ok(tree) = arb_related_cipher_window_and_slice_sample().new_tree(&mut runner) {
        let sample = tree.current();
        if let Ok(view) = sample
            .slice_product
            .decode_receipt(CipherSliceReceiptParams {
                accepted_form: sample.slice_form,
            })
        {
            assert_eq!(
                view.validate_against_window(&sample.window),
                Ok(sample.window)
            );
        }
    }
}

fuzz_target!(|data: &[u8]| {
    verify_conformance_once();
    let seed = derive_seed_32(data);
    exercise_closed_identifiers_and_descriptors(data);
    exercise_counter_blocks_and_windows(data);
    exercise_seeded_product_decoders(data, &seed);
});
