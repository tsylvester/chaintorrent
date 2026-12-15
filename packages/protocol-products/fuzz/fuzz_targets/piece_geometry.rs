//! Coverage-guided `libfuzzer-sys` fuzz target for `protocol_products::piece_geometry` untrusted intakes (`CR-01@v2`, `CR-06@v2`, `XA-01@v2`).

#![no_main]

use std::sync::Once;

use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::piece_geometry::{
    AddressableExtent, AddressableExtentConstructorParams, CounterLayout,
    DecodeGroupIndexReceiptParams, DecodePieceGeometryReceiptParams, EncodeGroupIndexParams,
    EncodePieceGeometryParams, ExtentWireWidth, GroupIndex, GroupIndexConstructorParams,
    GroupIndexForm, GroupIndexProduct, GroupIndexView, MalformedGroupIndexStrategyParams,
    MalformedPieceGeometryStrategyParams, PieceGeometry, PieceGeometryConstructorParams,
    PieceGeometryEncodingVersion, PieceGeometryForm, PieceGeometryProduct, PieceGeometryView,
    PieceGeometryWireEncoding, PieceGroupSize, PieceGroupSizeConstructorParams, PieceIndex,
    PieceIndexConstructorParams, PieceSize, PieceSizeConstructorParams, ResolveGroupSpanParams,
    ResolvePieceSpanParams, arb_group_index_product, arb_malformed_group_index_product,
    arb_malformed_piece_geometry_product, arb_piece_geometry_product,
    malformed_group_index_regression_fixtures, malformed_piece_geometry_regression_fixtures,
};

static REGRESSION_FIXTURES_CHECK: Once = Once::new();

fn verify_regression_fixtures_once() {
    REGRESSION_FIXTURES_CHECK.call_once(|| {
        for form in GroupIndexForm::ALL {
            for fixture in malformed_group_index_regression_fixtures(form) {
                assert!(
                    fixture
                        .decode_receipt(DecodeGroupIndexReceiptParams {
                            accepted_form: form,
                        })
                        .is_err()
                );
            }
        }
        for form in PieceGeometryForm::ALL {
            for fixture in malformed_piece_geometry_regression_fixtures(form) {
                assert!(
                    fixture
                        .decode_receipt(DecodePieceGeometryReceiptParams {
                            accepted_form: form,
                        })
                        .is_err()
                );
            }
        }
    });
}

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0x9E_u8; 32];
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

fn exercise_closed_identifiers(data: &[u8]) {
    for &byte in data.iter().take(16) {
        if let Ok(version) = PieceGeometryEncodingVersion::try_from_wire_tag(byte) {
            assert_eq!(version.wire_tag(), byte);
        }
        if let Ok(layout) = CounterLayout::try_from_wire_code(byte) {
            assert_eq!(layout.wire_code(), byte);
        }
    }

    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(version) = PieceGeometryEncodingVersion::try_from_name(text) {
            assert_eq!(version.name(), text);
        }
        if let Ok(wire) = PieceGeometryWireEncoding::try_from_name(text) {
            assert_eq!(wire.name(), text);
        }
        if let Ok(layout) = CounterLayout::try_from_name(text) {
            assert_eq!(layout.name(), text);
        }
        if let Ok(width) = ExtentWireWidth::try_from_name(text) {
            assert_eq!(width.name(), text);
        }
        if let Ok(group_form) = GroupIndexForm::try_from_name(text) {
            assert_eq!(group_form.name(), text);
        }
        if let Ok(geom_form) = PieceGeometryForm::try_from_name(text) {
            assert_eq!(geom_form.name(), text);
        }
    }
}

fn exercise_geometry_and_spans(data: &[u8]) {
    let s0 = data.first().copied().unwrap_or(0);
    let s1 = data.get(1).copied().unwrap_or(0);
    let raw_piece_bytes = u32::from_le_bytes(read_fixed_array::<4>(data, 2));
    let raw_group_bytes = u32::from_le_bytes(read_fixed_array::<4>(data, 6));
    let raw_total_bytes = u128::from_le_bytes(read_fixed_array::<16>(data, 10));
    let raw_index = u64::from_le_bytes(read_fixed_array::<8>(data, 26));

    let _ = PieceSize::try_new(PieceSizeConstructorParams {
        bytes: raw_piece_bytes,
    });
    let _ = PieceGroupSize::try_new(PieceGroupSizeConstructorParams {
        bytes: raw_group_bytes,
    });

    let layout = select_from_slice(&CounterLayout::ALL, s0, CounterLayout::SixtyFourIvSixtyFour);
    let _ = AddressableExtent::try_new(AddressableExtentConstructorParams {
        counter_layout: layout,
        total_bytes: raw_total_bytes,
    });
    let candidate_piece_idx = PieceIndex::try_new(PieceIndexConstructorParams { index: raw_index });
    let candidate_group_idx = GroupIndex::try_new(GroupIndexConstructorParams { index: raw_index });

    if let Ok(group_index) = candidate_group_idx {
        let group_form = select_from_slice(&GroupIndexForm::ALL, s1, GroupIndexForm::FieldFrame);
        if let Ok(product) = GroupIndexProduct::encode(EncodeGroupIndexParams {
            form: group_form,
            view: GroupIndexView { group_index },
        }) {
            assert_eq!(
                product.decode_receipt(DecodeGroupIndexReceiptParams {
                    accepted_form: group_form,
                }),
                Ok(GroupIndexView { group_index })
            );
        }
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

    if let (Ok(piece_size), Ok(piece_group_size), Ok(addressable_extent)) = (
        PieceSize::try_new(PieceSizeConstructorParams { bytes: piece_bytes }),
        PieceGroupSize::try_new(PieceGroupSizeConstructorParams { bytes: group_bytes }),
        AddressableExtent::try_new(AddressableExtentConstructorParams {
            counter_layout: layout,
            total_bytes: bounded_total,
        }),
    ) && let Ok(geometry) = PieceGeometry::try_new(PieceGeometryConstructorParams {
        piece_size,
        piece_group_size,
        addressable_extent,
    }) {
        if let Ok(piece_index) = candidate_piece_idx {
            let _ = geometry.resolve_piece(ResolvePieceSpanParams { piece_index });
        }
        if let Ok(group_index) = candidate_group_idx {
            let _ = geometry.resolve_group(ResolveGroupSpanParams { group_index });
        }
        if geometry.piece_count() > 0 {
            let valid_p = raw_index.checked_rem(geometry.piece_count()).unwrap_or(0);
            if let Ok(piece_index) =
                PieceIndex::try_new(PieceIndexConstructorParams { index: valid_p })
                && let Ok(span) = geometry.resolve_piece(ResolvePieceSpanParams { piece_index })
            {
                assert!(span.byte_offset < addressable_extent.total_bytes());
                assert!(span.starting_block_index <= span.ending_block_index);
            }
        }
        if geometry.group_count() > 0 {
            let valid_g = raw_index.checked_rem(geometry.group_count()).unwrap_or(0);
            if let Ok(group_index) =
                GroupIndex::try_new(GroupIndexConstructorParams { index: valid_g })
                && let Ok(span) = geometry.resolve_group(ResolveGroupSpanParams { group_index })
            {
                assert!(span.byte_offset < addressable_extent.total_bytes());
                assert!(span.starting_block_index <= span.ending_block_index);
            }
        }

        let extent_width =
            if addressable_extent.total_bytes_u64().is_some() && s1.checked_rem(2) == Some(0) {
                ExtentWireWidth::SixtyFour
            } else {
                ExtentWireWidth::TwoFiftySix
            };
        let geom_form = if s0.checked_rem(2) == Some(0) {
            PieceGeometryForm::FieldFrame {
                counter_layout: layout,
                extent_width,
            }
        } else {
            PieceGeometryForm::EvmAbi {
                counter_layout: layout,
                extent_width,
            }
        };
        if let Ok(product) = PieceGeometryProduct::encode(EncodePieceGeometryParams {
            form: geom_form,
            view: PieceGeometryView { geometry },
        }) {
            assert_eq!(
                product.decode_receipt(DecodePieceGeometryReceiptParams {
                    accepted_form: geom_form,
                }),
                Ok(PieceGeometryView { geometry })
            );
        }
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

    let group_form = select_from_slice(&GroupIndexForm::ALL, s0, GroupIndexForm::FieldFrame);
    if let Ok(tree) =
        arb_malformed_group_index_product(MalformedGroupIndexStrategyParams { form: group_form })
            .new_tree(&mut runner)
    {
        assert!(
            tree.current()
                .decode_receipt(DecodeGroupIndexReceiptParams {
                    accepted_form: group_form,
                })
                .is_err()
        );
    }
    if let Ok(tree) = arb_group_index_product(group_form).new_tree(&mut runner) {
        let valid = tree.current();
        if let Ok(view) = valid.decode_receipt(DecodeGroupIndexReceiptParams {
            accepted_form: group_form,
        }) {
            assert_eq!(
                GroupIndexProduct::encode(EncodeGroupIndexParams {
                    form: group_form,
                    view,
                }),
                Ok(valid)
            );
        }
    }

    let geom_form = select_from_slice(
        &PieceGeometryForm::ALL,
        s1,
        PieceGeometryForm::FieldFrame {
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            extent_width: ExtentWireWidth::SixtyFour,
        },
    );
    if let Ok(tree) = arb_malformed_piece_geometry_product(MalformedPieceGeometryStrategyParams {
        form: geom_form,
    })
    .new_tree(&mut runner)
    {
        assert!(
            tree.current()
                .decode_receipt(DecodePieceGeometryReceiptParams {
                    accepted_form: geom_form,
                })
                .is_err()
        );
    }
    if let Ok(tree) = arb_piece_geometry_product(geom_form).new_tree(&mut runner) {
        let valid = tree.current();
        if let Ok(view) = valid.decode_receipt(DecodePieceGeometryReceiptParams {
            accepted_form: geom_form,
        }) {
            assert_eq!(
                PieceGeometryProduct::encode(EncodePieceGeometryParams {
                    form: geom_form,
                    view,
                }),
                Ok(valid)
            );
        }
    }
}

fuzz_target!(|data: &[u8]| {
    verify_regression_fixtures_once();
    let seed = derive_seed_32(data);
    exercise_closed_identifiers(data);
    exercise_geometry_and_spans(data);
    exercise_seeded_product_decoders(data, &seed);
});
