//! Deterministic boundary-extreme and seeded interior `proptest` valid form and related window-and-slice generators (`CR-01`).

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use proptest::collection::vec;
use proptest::prelude::{Just, Strategy};
use proptest::prop_oneof;
use protocol_products::compatibility_suite::{
    AES_CTR_64_IV_BYTES, AES_CTR_96_IV_BYTES, PayloadCipherIvOverrides, build_payload_cipher_iv,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParamsOverrides,
    DeploymentIdViewOverrides, build_deployment_id, build_deployment_id_view,
};
use protocol_products::piece_geometry::{
    AES_CTR_64_64_MAX_ADDRESSABLE_BYTES, AES_CTR_96_32_MAX_ADDRESSABLE_BYTES,
    AddressableExtentConstructorParamsOverrides, CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES,
    CounterLayout, GroupIndexConstructorParamsOverrides, MAX_PIECE_SIZE_BYTES,
    MIN_PIECE_SIZE_BYTES, PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES, PieceGeometry,
    PieceGeometryConstructorParamsOverrides, PieceGroupSizeConstructorParamsOverrides,
    PieceSizeConstructorParamsOverrides, build_addressable_extent, build_group_index,
    build_piece_geometry, build_piece_group_size, build_piece_size,
};

use super::interface::{
    AES_CTR_64_64_MAX_COUNTER_VALUE, AES_CTR_96_32_MAX_COUNTER_VALUE, CIPHER_BLOCK_BYTES,
    CipherCounterWindow, CipherIvFormDescriptor, CipherIvProduct, CipherIvProductConstructorParams,
    CipherIvProductStrategy, CipherIvView, CipherSliceFormDescriptor, CipherSlicePayloadKind,
    CipherSliceProduct, CipherSliceProductConstructorParams, CipherSliceProductStrategy,
    CipherSliceView, RelatedCipherWindowAndSliceSample, RelatedCipherWindowAndSliceSampleStrategy,
    ResolveCipherCounterWindowParams, SingleUseCipherIvProduct,
    SingleUseCipherIvProductConstructorParams, SingleUseCipherIvProductStrategy,
};

fn arb_non_zero_deployment_id() -> proptest::prelude::BoxedStrategy<DeploymentId> {
    prop_oneof![
        Just(build_deployment_id(
            DeploymentIdConstructorParamsOverrides {
                form_descriptor: None,
                view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                    bytes: Some([0x01_u8; BYTES64_IDENTIFIER_BYTES]),
                })),
            }
        )),
        Just(build_deployment_id(
            DeploymentIdConstructorParamsOverrides {
                form_descriptor: None,
                view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                    bytes: Some([0xFF_u8; BYTES64_IDENTIFIER_BYTES]),
                })),
            }
        )),
        (1_u8..=u8::MAX, 0_usize..BYTES64_IDENTIFIER_BYTES).prop_map(|(lead, idx)| {
            let mut bytes = [0_u8; BYTES64_IDENTIFIER_BYTES];
            bytes[idx] = lead;
            build_deployment_id(DeploymentIdConstructorParamsOverrides {
                form_descriptor: None,
                view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                    bytes: Some(bytes),
                })),
            })
        }),
    ]
    .boxed()
}

fn arb_iv_view_for_form(
    form_descriptor: CipherIvFormDescriptor,
) -> proptest::prelude::BoxedStrategy<CipherIvView> {
    let layout = form_descriptor.counter_layout();
    let iv_len = match form_descriptor {
        CipherIvFormDescriptor::SixtyFourBit => AES_CTR_64_IV_BYTES,
        CipherIvFormDescriptor::NinetySixBit => AES_CTR_96_IV_BYTES,
    };
    let iv_bytes_strategy = prop_oneof![
        Just({
            let mut min_nonzero = vec![0_u8; iv_len];
            min_nonzero[iv_len - 1] = 1_u8;
            min_nonzero
        }),
        Just(vec![0xFF_u8; iv_len]),
        vec(0_u8..=u8::MAX, iv_len).prop_map(move |mut raw| {
            if raw.iter().all(|&b| b == 0) {
                raw[0] = 1_u8;
            }
            raw
        }),
    ];
    (arb_non_zero_deployment_id(), iv_bytes_strategy)
        .prop_map(move |(deployment_id, raw_iv)| {
            let initialization_vector = build_payload_cipher_iv(PayloadCipherIvOverrides {
                counter_layout: Some(layout),
                bytes: Some(raw_iv),
            });
            CipherIvView {
                deployment_id,
                initialization_vector,
            }
        })
        .boxed()
}

/// Emits valid [`CipherIvProduct`] instances for `form_descriptor` across boundary extremes and seeded interior values.
pub fn arb_cipher_iv_product_for_form(
    form_descriptor: CipherIvFormDescriptor,
) -> CipherIvProductStrategy {
    arb_iv_view_for_form(form_descriptor)
        .prop_map(move |view| {
            CipherIvProduct::try_new(CipherIvProductConstructorParams {
                form_descriptor,
                view,
            })
            .expect("valid CipherIvView encodes cleanly for form_descriptor")
        })
        .boxed()
}

/// Emits valid [`CipherIvProduct`] instances covering every [`CipherIvFormDescriptor`] variant.
pub fn arb_cipher_iv_product() -> CipherIvProductStrategy {
    prop_oneof![
        arb_cipher_iv_product_for_form(CipherIvFormDescriptor::SixtyFourBit),
        arb_cipher_iv_product_for_form(CipherIvFormDescriptor::NinetySixBit),
    ]
    .boxed()
}

/// Emits valid move-only [`SingleUseCipherIvProduct`] instances for `form_descriptor`.
pub fn arb_single_use_cipher_iv_product_for_form(
    form_descriptor: CipherIvFormDescriptor,
) -> SingleUseCipherIvProductStrategy {
    arb_iv_view_for_form(form_descriptor)
        .prop_map(move |view| {
            SingleUseCipherIvProduct::try_new(SingleUseCipherIvProductConstructorParams {
                form_descriptor,
                view,
            })
            .expect("valid CipherIvView encodes cleanly into SingleUseCipherIvProduct")
        })
        .boxed()
}

/// Emits valid move-only [`SingleUseCipherIvProduct`] instances covering every [`CipherIvFormDescriptor`] variant.
pub fn arb_single_use_cipher_iv_product() -> SingleUseCipherIvProductStrategy {
    prop_oneof![
        arb_single_use_cipher_iv_product_for_form(CipherIvFormDescriptor::SixtyFourBit),
        arb_single_use_cipher_iv_product_for_form(CipherIvFormDescriptor::NinetySixBit),
    ]
    .boxed()
}

fn make_geometry(
    counter_layout: CounterLayout,
    piece_bytes: u32,
    group_bytes: u32,
    total_bytes: u128,
) -> PieceGeometry {
    build_piece_geometry(PieceGeometryConstructorParamsOverrides {
        piece_size: Some(build_piece_size(PieceSizeConstructorParamsOverrides {
            bytes: Some(piece_bytes),
        })),
        piece_group_size: Some(build_piece_group_size(
            PieceGroupSizeConstructorParamsOverrides {
                bytes: Some(group_bytes),
            },
        )),
        addressable_extent: Some(build_addressable_extent(
            AddressableExtentConstructorParamsOverrides {
                counter_layout: Some(counter_layout),
                total_bytes: Some(total_bytes),
            },
        )),
    })
}

struct RelatedSampleSeedParts {
    geometry: PieceGeometry,
    deployment_id: DeploymentId,
    iv_fill: u8,
    group_index_raw: u64,
    group_byte_offset: u32,
    slice_byte_length: u32,
    payload_kind: CipherSlicePayloadKind,
    payload_fill: u8,
}

fn build_related_sample_from_parts(
    parts: RelatedSampleSeedParts,
) -> RelatedCipherWindowAndSliceSample {
    let layout = parts.geometry.counter_layout();
    let iv_len = match layout {
        CounterLayout::SixtyFourIvSixtyFour => AES_CTR_64_IV_BYTES,
        CounterLayout::NinetySixIvThirtyTwo => AES_CTR_96_IV_BYTES,
    };
    let initialization_vector = build_payload_cipher_iv(PayloadCipherIvOverrides {
        counter_layout: Some(layout),
        bytes: Some(vec![parts.iv_fill.max(1); iv_len]),
    });
    let group_index = build_group_index(GroupIndexConstructorParamsOverrides {
        index: Some(parts.group_index_raw),
    });
    let window = CipherCounterWindow::resolve(ResolveCipherCounterWindowParams {
        geometry: &parts.geometry,
        initialization_vector,
        group_index,
        group_byte_offset: parts.group_byte_offset,
        slice_byte_length: parts.slice_byte_length,
    })
    .expect("valid proptest window parameters resolve cleanly");
    let slice_form = CipherSliceFormDescriptor::resolve(parts.payload_kind, layout);
    let mut slice_bytes = vec![
        parts.payload_fill;
        usize::try_from(parts.slice_byte_length)
            .expect("slice_byte_length fits in usize")
    ];
    for (idx, byte) in slice_bytes.iter_mut().enumerate().take(64) {
        *byte = byte.wrapping_add(u8::try_from(idx).unwrap_or(0));
    }
    let slice_product = CipherSliceProduct::try_new(CipherSliceProductConstructorParams {
        form_descriptor: slice_form,
        view: CipherSliceView {
            payload_kind: parts.payload_kind,
            counter_layout: layout,
            deployment_id: parts.deployment_id.clone(),
            group_index,
            group_byte_offset: parts.group_byte_offset,
            starting_block_index: window.starting_block_index(),
            is_final_deployment_slice: window.is_final_deployment_slice(),
            slice_bytes,
        },
    })
    .expect("valid proptest slice parameters encode cleanly");
    RelatedCipherWindowAndSliceSample {
        geometry: parts.geometry,
        deployment_id: parts.deployment_id,
        initialization_vector,
        window,
        slice_form,
        slice_product,
    }
}

fn arb_related_sample_for_form(
    slice_form: CipherSliceFormDescriptor,
) -> RelatedCipherWindowAndSliceSampleStrategy {
    let layout = slice_form.counter_layout();
    let payload_kind = slice_form.payload_kind();

    // Boundary 1: single 16-byte block at group 0 offset 0 in a 16 KiB classical group.
    let single_block_case = (
        arb_non_zero_deployment_id(),
        1_u8..=u8::MAX,
        any_fill_byte(),
    )
        .prop_map(move |(deployment_id, iv_fill, payload_fill)| {
            let geometry = make_geometry(
                layout,
                MIN_PIECE_SIZE_BYTES,
                CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES,
                u128::from(CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES),
            );
            build_related_sample_from_parts(RelatedSampleSeedParts {
                geometry,
                deployment_id,
                iv_fill,
                group_index_raw: 0,
                group_byte_offset: 0,
                slice_byte_length: CIPHER_BLOCK_BYTES,
                payload_kind,
                payload_fill,
            })
        });

    // Boundary 2: full 16 KiB classical group boundary.
    let classical_group_case = (
        arb_non_zero_deployment_id(),
        1_u8..=u8::MAX,
        any_fill_byte(),
    )
        .prop_map(move |(deployment_id, iv_fill, payload_fill)| {
            let geometry = make_geometry(
                layout,
                MIN_PIECE_SIZE_BYTES,
                CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES,
                u128::from(CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES) * 2,
            );
            build_related_sample_from_parts(RelatedSampleSeedParts {
                geometry,
                deployment_id,
                iv_fill,
                group_index_raw: 1,
                group_byte_offset: 0,
                slice_byte_length: CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES,
                payload_kind,
                payload_fill,
            })
        });

    // Boundary 3: multi-piece post-quantum 4 MiB group boundary + 1..=15-byte keystream-truncated final slice.
    let pq_truncated_final_case = (
        arb_non_zero_deployment_id(),
        1_u8..=u8::MAX,
        1_u32..CIPHER_BLOCK_BYTES,
        0_u32..4_u32,
        any_fill_byte(),
    )
        .prop_map(
            move |(deployment_id, iv_fill, partial_rem, full_blocks, payload_fill)| {
                let slice_byte_length = full_blocks * CIPHER_BLOCK_BYTES + partial_rem;
                let total_bytes =
                    u128::from(PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES) + u128::from(slice_byte_length);
                let geometry = make_geometry(
                    layout,
                    MIN_PIECE_SIZE_BYTES * 4,
                    PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
                    total_bytes,
                );
                build_related_sample_from_parts(RelatedSampleSeedParts {
                    geometry,
                    deployment_id,
                    iv_fill,
                    group_index_raw: 1,
                    group_byte_offset: 0,
                    slice_byte_length,
                    payload_kind,
                    payload_fill,
                })
            },
        );

    // Boundary 4: maximum-valid block counter (`u64::MAX` at `2^68` bytes on 64/64; `u32::MAX` at `2^36` bytes on 96/32).
    let max_counter_case = (
        arb_non_zero_deployment_id(),
        1_u8..=u8::MAX,
        any_fill_byte(),
    )
        .prop_map(move |(deployment_id, iv_fill, payload_fill)| match layout {
            CounterLayout::SixtyFourIvSixtyFour => {
                let geometry = make_geometry(
                    CounterLayout::SixtyFourIvSixtyFour,
                    MAX_PIECE_SIZE_BYTES,
                    MAX_PIECE_SIZE_BYTES,
                    AES_CTR_64_64_MAX_ADDRESSABLE_BYTES,
                );
                let group_index_raw = geometry.group_count() - 1;
                let group_byte_offset = MAX_PIECE_SIZE_BYTES - CIPHER_BLOCK_BYTES;
                let sample = build_related_sample_from_parts(RelatedSampleSeedParts {
                    geometry,
                    deployment_id,
                    iv_fill,
                    group_index_raw,
                    group_byte_offset,
                    slice_byte_length: CIPHER_BLOCK_BYTES,
                    payload_kind,
                    payload_fill,
                });
                debug_assert_eq!(
                    sample.window.ending_block_index(),
                    AES_CTR_64_64_MAX_COUNTER_VALUE
                );
                sample
            }
            CounterLayout::NinetySixIvThirtyTwo => {
                let geometry = make_geometry(
                    CounterLayout::NinetySixIvThirtyTwo,
                    MAX_PIECE_SIZE_BYTES,
                    MAX_PIECE_SIZE_BYTES,
                    AES_CTR_96_32_MAX_ADDRESSABLE_BYTES,
                );
                let group_index_raw = geometry.group_count() - 1;
                let group_byte_offset = MAX_PIECE_SIZE_BYTES - CIPHER_BLOCK_BYTES;
                let sample = build_related_sample_from_parts(RelatedSampleSeedParts {
                    geometry,
                    deployment_id,
                    iv_fill,
                    group_index_raw,
                    group_byte_offset,
                    slice_byte_length: CIPHER_BLOCK_BYTES,
                    payload_kind,
                    payload_fill,
                });
                debug_assert_eq!(
                    sample.window.ending_block_index(),
                    u64::from(AES_CTR_96_32_MAX_COUNTER_VALUE)
                );
                sample
            }
        });

    // Seeded interior ranges across multi-group deployments.
    let interior_case = (
        arb_non_zero_deployment_id(),
        1_u8..=u8::MAX,
        1_u32..=4_u32,
        0_u64..4_u64,
        0_u32..16_u32,
        1_u32..=16_u32,
        any_fill_byte(),
    )
        .prop_map(
            move |(
                deployment_id,
                iv_fill,
                pieces_per_group,
                group_index_raw,
                offset_blocks,
                len_blocks,
                payload_fill,
            )| {
                let group_bytes = MIN_PIECE_SIZE_BYTES * pieces_per_group;
                let total_bytes = u128::from(group_bytes) * 5;
                let geometry =
                    make_geometry(layout, MIN_PIECE_SIZE_BYTES, group_bytes, total_bytes);
                let group_byte_offset = offset_blocks * CIPHER_BLOCK_BYTES;
                let slice_byte_length = len_blocks * CIPHER_BLOCK_BYTES;
                build_related_sample_from_parts(RelatedSampleSeedParts {
                    geometry,
                    deployment_id,
                    iv_fill,
                    group_index_raw,
                    group_byte_offset,
                    slice_byte_length,
                    payload_kind,
                    payload_fill,
                })
            },
        );

    prop_oneof![
        single_block_case,
        classical_group_case,
        pq_truncated_final_case,
        max_counter_case,
        interior_case,
    ]
    .boxed()
}

fn any_fill_byte() -> std::ops::RangeInclusive<u8> {
    0_u8..=u8::MAX
}

/// Emits valid [`CipherSliceProduct`] instances for `form_descriptor` across boundary extremes and seeded interior ranges.
pub fn arb_cipher_slice_product_for_form(
    form_descriptor: CipherSliceFormDescriptor,
) -> CipherSliceProductStrategy {
    arb_related_sample_for_form(form_descriptor)
        .prop_map(|sample| sample.slice_product)
        .boxed()
}

/// Emits valid [`CipherSliceProduct`] instances covering every [`CipherSliceFormDescriptor`] variant.
pub fn arb_cipher_slice_product() -> CipherSliceProductStrategy {
    prop_oneof![
        arb_cipher_slice_product_for_form(CipherSliceFormDescriptor::PlaintextSixtyFourIvSixtyFour),
        arb_cipher_slice_product_for_form(CipherSliceFormDescriptor::PlaintextNinetySixIvThirtyTwo),
        arb_cipher_slice_product_for_form(
            CipherSliceFormDescriptor::CiphertextSixtyFourIvSixtyFour
        ),
        arb_cipher_slice_product_for_form(
            CipherSliceFormDescriptor::CiphertextNinetySixIvThirtyTwo
        ),
    ]
    .boxed()
}

/// Emits cross-slot consistent [`RelatedCipherWindowAndSliceSample`] tuples across all four [`CipherSliceFormDescriptor`] variants and boundary extremes.
pub fn arb_related_cipher_window_and_slice_sample() -> RelatedCipherWindowAndSliceSampleStrategy {
    prop_oneof![
        arb_related_sample_for_form(CipherSliceFormDescriptor::PlaintextSixtyFourIvSixtyFour),
        arb_related_sample_for_form(CipherSliceFormDescriptor::PlaintextNinetySixIvThirtyTwo),
        arb_related_sample_for_form(CipherSliceFormDescriptor::CiphertextSixtyFourIvSixtyFour),
        arb_related_sample_for_form(CipherSliceFormDescriptor::CiphertextNinetySixIvThirtyTwo),
    ]
    .boxed()
}
