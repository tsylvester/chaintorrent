//! Test-support `proptest` multi-sample seeded form builders, persisted minimal regression fixtures, and shrinking
//! malformed-encoding generators for `PieceGeometryProduct`.

#![allow(clippy::expect_used)]

use canonical_codec::evm_abi::{MalformedEvmAbiStrategyParams, arb_malformed_evm_abi_bytes};
use canonical_codec::field_frame::{
    FieldValue, MalformedFrameStrategyParams, arb_malformed_frame_bytes,
};
use proptest::prelude::{BoxedStrategy, Just, Strategy};
use proptest::prop_oneof;
use proptest::sample::select;
use proptest::strategy::Union;

use super::interface::{
    AES_CTR_64_64_MAX_ADDRESSABLE_BYTES, AES_CTR_96_32_MAX_ADDRESSABLE_BYTES, AES_CTR_BLOCK_BYTES,
    AddressableExtent, AddressableExtentConstructorParams,
    CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES, CounterLayout, EncodePieceGeometryParams,
    ExtentWireWidth, MAX_PIECE_SIZE_BYTES, MIN_PIECE_SIZE_BYTES, PIECE_GEOMETRY_MAX_ENCODED_BYTES,
    PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES, PieceGeometry, PieceGeometryConstructorParams,
    PieceGeometryForm, PieceGeometryProduct, PieceGeometryView, PieceGeometryWireEncoding,
    PieceGroupSize, PieceGroupSizeConstructorParams, PieceSize, PieceSizeConstructorParams,
};
use super::mock_proptest_group::{encode_raw_frame, piece_geometry_schema};

const fn opposite_counter_layout(layout: CounterLayout) -> CounterLayout {
    match layout {
        CounterLayout::AesCtr64Iv64Block => CounterLayout::AesCtr96Iv32Block,
        CounterLayout::AesCtr96Iv32Block => CounterLayout::AesCtr64Iv64Block,
    }
}

fn form_max_encodable_bytes(form: PieceGeometryForm) -> u128 {
    match (form.counter_layout(), form.extent_width()) {
        (CounterLayout::AesCtr96Iv32Block, _) => AES_CTR_96_32_MAX_ADDRESSABLE_BYTES,
        (CounterLayout::AesCtr64Iv64Block, ExtentWireWidth::Uint64) => u128::from(u64::MAX),
        (CounterLayout::AesCtr64Iv64Block, ExtentWireWidth::Uint256) => {
            AES_CTR_64_64_MAX_ADDRESSABLE_BYTES
        }
    }
}

fn u128_to_uint256_be(value: u128) -> [u8; 32] {
    let mut raw = [0_u8; 32];
    raw[16..32].copy_from_slice(&value.to_be_bytes());
    raw
}

fn extent_field_for_width(extent_width: ExtentWireWidth, total_bytes: u128) -> FieldValue {
    match extent_width {
        ExtentWireWidth::Uint64 => FieldValue::Uint64(
            u64::try_from(total_bytes).expect("total_bytes fits in Uint64 wire slot"),
        ),
        ExtentWireWidth::Uint256 => FieldValue::Uint256(u128_to_uint256_be(total_bytes)),
    }
}

/// Strategy parameters for `arb_malformed_piece_geometry_product`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct MalformedPieceGeometryStrategyParams {
    /// Closed form descriptor attached to every emitted malformed `PieceGeometryProduct`.
    pub form: PieceGeometryForm,
}

/// Multi-sample seeded `proptest` builder emitting valid `PieceGeometryProduct` values for `form`.
pub fn arb_piece_geometry_product(form: PieceGeometryForm) -> BoxedStrategy<PieceGeometryProduct> {
    let form_max_bytes = form_max_encodable_bytes(form);
    let size_pair_strategy = prop_oneof![
        Just((
            MIN_PIECE_SIZE_BYTES,
            CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES
        )),
        Just((MIN_PIECE_SIZE_BYTES, PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES)),
        Just((MIN_PIECE_SIZE_BYTES, MIN_PIECE_SIZE_BYTES * 3)),
        Just((MIN_PIECE_SIZE_BYTES * 2, MIN_PIECE_SIZE_BYTES * 10)),
        Just((MAX_PIECE_SIZE_BYTES, MAX_PIECE_SIZE_BYTES)),
        (14_u32..=31_u32).prop_flat_map(|shift| {
            let piece_bytes = 1_u32 << shift;
            let max_multiple = (u32::MAX / piece_bytes).min(1_024);
            let mult_strategy = prop_oneof![
                Just(1_u32),
                Just(3_u32.min(max_multiple)),
                Just(256_u32.min(max_multiple)),
                1_u32..=max_multiple,
            ];
            mult_strategy.prop_map(move |mult| (piece_bytes, piece_bytes * mult))
        }),
    ];

    size_pair_strategy
        .prop_flat_map(move |(piece_bytes, group_bytes)| {
            let piece_u128 = u128::from(piece_bytes);
            let group_u128 = u128::from(group_bytes);
            let block_u128 = u128::from(AES_CTR_BLOCK_BYTES);
            let extent_strategy = prop_oneof![
                Just(0_u128),
                Just(1_u128),
                Just(block_u128),
                Just(piece_u128 - 1),
                Just(piece_u128),
                Just((group_u128 + 1).min(form_max_bytes)),
                Just(form_max_bytes - 1),
                Just(form_max_bytes),
                0_u128..=form_max_bytes,
            ];
            extent_strategy.prop_map(move |total_bytes| {
                let piece_size =
                    PieceSize::try_new(PieceSizeConstructorParams { bytes: piece_bytes })
                        .expect("power-of-two piece_bytes in 16 KiB..=2 GiB is valid");
                let piece_group_size =
                    PieceGroupSize::try_new(PieceGroupSizeConstructorParams { bytes: group_bytes })
                        .expect("multiple of piece_bytes is block-aligned and >= 16 KiB");
                let addressable_extent =
                    AddressableExtent::try_new(AddressableExtentConstructorParams {
                        counter_layout: form.counter_layout(),
                        total_bytes,
                    })
                    .expect("total_bytes <= form_max_bytes satisfies counter_layout ceiling");
                let geometry = PieceGeometry::try_new(PieceGeometryConstructorParams {
                    piece_size,
                    piece_group_size,
                    addressable_extent,
                })
                .expect("group_bytes is an exact positive multiple of piece_bytes");
                PieceGeometryProduct::encode(EncodePieceGeometryParams {
                    form,
                    view: PieceGeometryView { geometry },
                })
                .expect("valid PieceGeometryView encodes under matching PieceGeometryForm")
            })
        })
        .boxed()
}

/// Multi-sample seeded `proptest` builder sampling across all eight closed forms in `PieceGeometryForm::ALL`.
pub fn arb_any_piece_geometry_product() -> BoxedStrategy<PieceGeometryProduct> {
    Union::new(
        PieceGeometryForm::ALL
            .into_iter()
            .map(arb_piece_geometry_product),
    )
    .boxed()
}

/// Deterministic persisted minimal regression fixtures for `PieceGeometryProduct` under `form`, replayed ahead of
/// seeded `proptest` samples.
pub fn malformed_piece_geometry_regression_fixtures(
    form: PieceGeometryForm,
) -> Vec<PieceGeometryProduct> {
    let wire_encoding = form.wire_encoding();
    let layout = form.counter_layout();
    let extent_width = form.extent_width();
    let schema = piece_geometry_schema(extent_width);

    let canonical_valid = encode_raw_frame(
        wire_encoding,
        schema.clone(),
        vec![
            FieldValue::Uint8(layout.wire_code()),
            FieldValue::Uint32(MIN_PIECE_SIZE_BYTES),
            FieldValue::Uint32(MIN_PIECE_SIZE_BYTES * 2),
            extent_field_for_width(extent_width, 32_768),
            FieldValue::Uint64(2),
            FieldValue::Uint64(1),
        ],
    );

    let mut raw_encodings: Vec<Vec<u8>> =
        vec![Vec::new(), vec![0_u8; PIECE_GEOMETRY_MAX_ENCODED_BYTES + 1]];
    match wire_encoding {
        PieceGeometryWireEncoding::FieldFrame => {
            raw_encodings.push(vec![0x00]);
            raw_encodings.push(canonical_valid[..16].to_vec());
            let mut wrong_count = canonical_valid.clone();
            wrong_count[1] = 0x05;
            raw_encodings.push(wrong_count);
            let mut bad_tag = canonical_valid.clone();
            bad_tag[2] = 0xFF;
            raw_encodings.push(bad_tag);
            let mut trailing = canonical_valid;
            trailing.push(0x00);
            raw_encodings.push(trailing);
        }
        PieceGeometryWireEncoding::EvmAbi => {
            raw_encodings.push(vec![0_u8; 64]);
            raw_encodings.push(vec![0_u8; 191]);
            let mut dirty_slot0_pad = canonical_valid.clone();
            dirty_slot0_pad[30] = 0x01;
            raw_encodings.push(dirty_slot0_pad);
            let mut dirty_slot1_pad = canonical_valid;
            dirty_slot1_pad[32] = 0x01;
            raw_encodings.push(dirty_slot1_pad);
        }
    }

    let make_domain_frame = |wire_code: u8,
                             piece_bytes: u32,
                             group_bytes: u32,
                             extent_field: FieldValue,
                             piece_count: u64,
                             group_count: u64| {
        encode_raw_frame(
            wire_encoding,
            schema.clone(),
            vec![
                FieldValue::Uint8(wire_code),
                FieldValue::Uint32(piece_bytes),
                FieldValue::Uint32(group_bytes),
                extent_field,
                FieldValue::Uint64(piece_count),
                FieldValue::Uint64(group_count),
            ],
        )
    };

    let zero_extent = extent_field_for_width(extent_width, 0);
    let code = layout.wire_code();
    let other_code = opposite_counter_layout(layout).wire_code();
    for (c, piece_b, group_b) in [
        (0, MIN_PIECE_SIZE_BYTES, MIN_PIECE_SIZE_BYTES),
        (3, MIN_PIECE_SIZE_BYTES, MIN_PIECE_SIZE_BYTES),
        (other_code, MIN_PIECE_SIZE_BYTES, MIN_PIECE_SIZE_BYTES),
        (code, MIN_PIECE_SIZE_BYTES - 16, MIN_PIECE_SIZE_BYTES),
        (
            code,
            MIN_PIECE_SIZE_BYTES + 16,
            (MIN_PIECE_SIZE_BYTES + 16) * 2,
        ),
        (code, MIN_PIECE_SIZE_BYTES, MIN_PIECE_SIZE_BYTES - 16),
        (code, MIN_PIECE_SIZE_BYTES, MIN_PIECE_SIZE_BYTES + 1),
        (code, MIN_PIECE_SIZE_BYTES * 2, MIN_PIECE_SIZE_BYTES * 3),
    ] {
        raw_encodings.push(make_domain_frame(
            c,
            piece_b,
            group_b,
            zero_extent.clone(),
            0,
            0,
        ));
    }

    // Extent domain violations depending on wire width and counter layout.
    match (layout, extent_width) {
        (_, ExtentWireWidth::Uint256) => {
            let mut upper_overflow = [0_u8; 32];
            upper_overflow[15] = 0x01;
            raw_encodings.push(make_domain_frame(
                layout.wire_code(),
                MIN_PIECE_SIZE_BYTES,
                MIN_PIECE_SIZE_BYTES,
                FieldValue::Uint256(upper_overflow),
                0,
                0,
            ));
            let over_ceiling = layout.max_addressable_bytes() + 1;
            raw_encodings.push(make_domain_frame(
                layout.wire_code(),
                MIN_PIECE_SIZE_BYTES,
                MIN_PIECE_SIZE_BYTES,
                FieldValue::Uint256(u128_to_uint256_be(over_ceiling)),
                (1_u64 << 54) + 1,
                (1_u64 << 54) + 1,
            ));
        }
        (CounterLayout::AesCtr96Iv32Block, ExtentWireWidth::Uint64) => {
            let over_96_32 = (1_u64 << 36) + 1;
            raw_encodings.push(make_domain_frame(
                layout.wire_code(),
                MIN_PIECE_SIZE_BYTES,
                MIN_PIECE_SIZE_BYTES,
                FieldValue::Uint64(over_96_32),
                (1_u64 << 22) + 1,
                (1_u64 << 22) + 1,
            ));
        }
        (CounterLayout::AesCtr64Iv64Block, ExtentWireWidth::Uint64) => {}
    }

    // Mismatched piece_count and mismatched group_count.
    let extent_one_group =
        extent_field_for_width(extent_width, u128::from(MIN_PIECE_SIZE_BYTES * 2));
    raw_encodings.push(make_domain_frame(
        layout.wire_code(),
        MIN_PIECE_SIZE_BYTES,
        MIN_PIECE_SIZE_BYTES * 2,
        extent_one_group.clone(),
        3,
        1,
    ));
    raw_encodings.push(make_domain_frame(
        layout.wire_code(),
        MIN_PIECE_SIZE_BYTES,
        MIN_PIECE_SIZE_BYTES * 2,
        extent_one_group,
        2,
        2,
    ));

    raw_encodings
        .into_iter()
        .map(|encoding| PieceGeometryProduct { form, encoding })
        .collect()
}

/// Shrinking malformed-encoding `proptest` generator emitting wire-corrupt and domain-invalid `PieceGeometryProduct`
/// wrappers under `params.form`.
pub fn arb_malformed_piece_geometry_product(
    params: MalformedPieceGeometryStrategyParams,
) -> BoxedStrategy<PieceGeometryProduct> {
    let form = params.form;
    let wire_encoding = form.wire_encoding();
    let layout = form.counter_layout();
    let extent_width = form.extent_width();
    let schema = piece_geometry_schema(extent_width);

    let canonical_seed = encode_raw_frame(
        wire_encoding,
        schema.clone(),
        vec![
            FieldValue::Uint8(layout.wire_code()),
            FieldValue::Uint32(MIN_PIECE_SIZE_BYTES),
            FieldValue::Uint32(MIN_PIECE_SIZE_BYTES * 2),
            extent_field_for_width(extent_width, 32_768),
            FieldValue::Uint64(2),
            FieldValue::Uint64(1),
        ],
    );

    let mut arms: Vec<BoxedStrategy<PieceGeometryProduct>> = Vec::new();
    arms.push(select(malformed_piece_geometry_regression_fixtures(form)).boxed());

    let wire_arm = match wire_encoding {
        PieceGeometryWireEncoding::FieldFrame => {
            arb_malformed_frame_bytes(MalformedFrameStrategyParams {
                schema: schema.clone(),
                canonical_bytes: canonical_seed,
            })
        }
        PieceGeometryWireEncoding::EvmAbi => {
            arb_malformed_evm_abi_bytes(MalformedEvmAbiStrategyParams {
                schema: schema.clone(),
                canonical_bytes: canonical_seed,
            })
        }
    }
    .prop_map(move |encoding| PieceGeometryProduct { form, encoding })
    .boxed();
    arms.push(wire_arm);

    // 1. Unknown counter_layout wire code.
    let make_domain_product = move |code: u8,
                                    piece_bytes: u32,
                                    group_bytes: u32,
                                    extent_field: FieldValue,
                                    piece_count: u64,
                                    group_count: u64| {
        let encoding = encode_raw_frame(
            wire_encoding,
            piece_geometry_schema(extent_width),
            vec![
                FieldValue::Uint8(code),
                FieldValue::Uint32(piece_bytes),
                FieldValue::Uint32(group_bytes),
                extent_field,
                FieldValue::Uint64(piece_count),
                FieldValue::Uint64(group_count),
            ],
        );
        PieceGeometryProduct { form, encoding }
    };

    arms.push(
        prop_oneof![Just(0_u8), 3_u8..=u8::MAX]
            .prop_map(move |bad_wire_code| {
                make_domain_product(
                    bad_wire_code,
                    MIN_PIECE_SIZE_BYTES,
                    MIN_PIECE_SIZE_BYTES,
                    extent_field_for_width(extent_width, 0),
                    0,
                    0,
                )
            })
            .boxed(),
    );

    // 2. Form-mismatched counter_layout wire code.
    arms.push(
        Just(opposite_counter_layout(layout).wire_code())
            .prop_map(move |wrong_code| {
                make_domain_product(
                    wrong_code,
                    MIN_PIECE_SIZE_BYTES,
                    MIN_PIECE_SIZE_BYTES,
                    extent_field_for_width(extent_width, 0),
                    0,
                    0,
                )
            })
            .boxed(),
    );

    // 3. Sub-16 KiB piece_size.
    arms.push(
        (0_u32..MIN_PIECE_SIZE_BYTES)
            .prop_map(move |small_piece| {
                make_domain_product(
                    layout.wire_code(),
                    small_piece,
                    MIN_PIECE_SIZE_BYTES,
                    extent_field_for_width(extent_width, 0),
                    0,
                    0,
                )
            })
            .boxed(),
    );

    // 4. Non-power-of-two piece_size >= 16 KiB.
    arms.push(
        (14_u32..=30_u32, 1_u32..MIN_PIECE_SIZE_BYTES)
            .prop_map(move |(shift, delta)| {
                make_domain_product(
                    layout.wire_code(),
                    (1_u32 << shift) + delta,
                    MIN_PIECE_SIZE_BYTES * 4,
                    extent_field_for_width(extent_width, 0),
                    0,
                    0,
                )
            })
            .boxed(),
    );

    // 5. Sub-16 KiB piece_group_size.
    arms.push(
        (0_u32..MIN_PIECE_SIZE_BYTES)
            .prop_map(move |small_group| {
                make_domain_product(
                    layout.wire_code(),
                    MIN_PIECE_SIZE_BYTES,
                    small_group,
                    extent_field_for_width(extent_width, 0),
                    0,
                    0,
                )
            })
            .boxed(),
    );

    // 6. Non-16B-aligned piece_group_size >= 16 KiB.
    arms.push(
        (1_024_u32..=65_536_u32, 1_u32..AES_CTR_BLOCK_BYTES)
            .prop_map(move |(blocks, rem)| {
                make_domain_product(
                    layout.wire_code(),
                    MIN_PIECE_SIZE_BYTES,
                    blocks * AES_CTR_BLOCK_BYTES + rem,
                    extent_field_for_width(extent_width, 0),
                    0,
                    0,
                )
            })
            .boxed(),
    );

    // 7. Block-aligned piece_group_size >= 16 KiB that is not a multiple of piece_size.
    arms.push(
        (15_u32..=24_u32, 1_u32..=4_u32, 1_u32..2_048_u32)
            .prop_map(move |(shift, mult, rem_blocks)| {
                let piece_bytes = 1_u32 << shift;
                make_domain_product(
                    layout.wire_code(),
                    piece_bytes,
                    mult * piece_bytes + rem_blocks * AES_CTR_BLOCK_BYTES,
                    extent_field_for_width(extent_width, 0),
                    0,
                    0,
                )
            })
            .boxed(),
    );

    // 8. Uint256 upper-128-bit overflow and max_addressable_bytes overflow.
    match (layout, extent_width) {
        (_, ExtentWireWidth::Uint256) => {
            arms.push(
                (0_usize..16_usize, 1_u8..=u8::MAX, 0_u128..=u128::MAX)
                    .prop_map(move |(upper_idx, non_zero, lower)| {
                        let mut raw_32 = u128_to_uint256_be(lower);
                        raw_32[upper_idx] = non_zero;
                        make_domain_product(
                            layout.wire_code(),
                            MIN_PIECE_SIZE_BYTES,
                            MIN_PIECE_SIZE_BYTES,
                            FieldValue::Uint256(raw_32),
                            0,
                            0,
                        )
                    })
                    .boxed(),
            );
            let over_start = layout.max_addressable_bytes() + 1;
            arms.push(
                (over_start..=u128::MAX)
                    .prop_map(move |over_bytes| {
                        make_domain_product(
                            layout.wire_code(),
                            MIN_PIECE_SIZE_BYTES,
                            MIN_PIECE_SIZE_BYTES,
                            FieldValue::Uint256(u128_to_uint256_be(over_bytes)),
                            0,
                            0,
                        )
                    })
                    .boxed(),
            );
        }
        (CounterLayout::AesCtr96Iv32Block, ExtentWireWidth::Uint64) => {
            let over_start = (1_u64 << 36) + 1;
            arms.push(
                (over_start..=u64::MAX)
                    .prop_map(move |over_bytes| {
                        make_domain_product(
                            layout.wire_code(),
                            MIN_PIECE_SIZE_BYTES,
                            MIN_PIECE_SIZE_BYTES,
                            FieldValue::Uint64(over_bytes),
                            0,
                            0,
                        )
                    })
                    .boxed(),
            );
        }
        (CounterLayout::AesCtr64Iv64Block, ExtentWireWidth::Uint64) => {}
    }

    // 9. Mismatched piece_count and mismatched group_count.
    let max_sample_extent = form_max_encodable_bytes(form).min(1_073_741_824);
    arms.push(
        (0_u128..=max_sample_extent, 1_u64..=1_024_u64)
            .prop_map(move |(total_bytes, delta)| {
                let piece_u128 = u128::from(MIN_PIECE_SIZE_BYTES);
                let group_u128 = u128::from(MIN_PIECE_SIZE_BYTES * 2);
                let expected_pieces =
                    u64::try_from(total_bytes.div_ceil(piece_u128)).expect("fits u64");
                let expected_groups =
                    u64::try_from(total_bytes.div_ceil(group_u128)).expect("fits u64");
                make_domain_product(
                    layout.wire_code(),
                    MIN_PIECE_SIZE_BYTES,
                    MIN_PIECE_SIZE_BYTES * 2,
                    extent_field_for_width(extent_width, total_bytes),
                    expected_pieces.wrapping_add(delta),
                    expected_groups,
                )
            })
            .boxed(),
    );
    arms.push(
        (0_u128..=max_sample_extent, 1_u64..=1_024_u64)
            .prop_map(move |(total_bytes, delta)| {
                let piece_u128 = u128::from(MIN_PIECE_SIZE_BYTES);
                let group_u128 = u128::from(MIN_PIECE_SIZE_BYTES * 2);
                let expected_pieces =
                    u64::try_from(total_bytes.div_ceil(piece_u128)).expect("fits u64");
                let expected_groups =
                    u64::try_from(total_bytes.div_ceil(group_u128)).expect("fits u64");
                make_domain_product(
                    layout.wire_code(),
                    MIN_PIECE_SIZE_BYTES,
                    MIN_PIECE_SIZE_BYTES * 2,
                    extent_field_for_width(extent_width, total_bytes),
                    expected_pieces,
                    expected_groups.wrapping_add(delta),
                )
            })
            .boxed(),
    );

    Union::new(arms).boxed()
}
