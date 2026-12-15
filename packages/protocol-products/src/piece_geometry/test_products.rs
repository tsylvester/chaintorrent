//! Unit tests for `GroupIndexProduct` and `PieceGeometryProduct` canonical encoders and receipt-decoder conformance
//! checks.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::error::Error;

use canonical_codec::evm_abi::{EvmAbiCodecConstructorParamsOverrides, build_evm_abi_codec};
use canonical_codec::field_frame::{
    CanonicalCodecError, EncodeFrameParamsOverrides, EncodeFramePayloadOverrides, FieldDescriptor,
    FieldFrameCodecConstructorParamsOverrides, FieldFrameConstructorParamsOverrides,
    FieldFrameSchemaConstructorParamsOverrides, FieldKind, FieldValue, ICanonicalWordCodec,
    build_encode_frame_params, build_encode_frame_payload, build_field_frame,
    build_field_frame_codec, build_field_frame_schema,
};

use super::mock_proptest_group::{prepend_v1_tag, prepend_wire_tag};
use super::{
    AES_CTR_64_64_MAX_ADDRESSABLE_BYTES, AES_CTR_96_32_MAX_ADDRESSABLE_BYTES,
    AddressableExtentConstructorParamsOverrides, CounterLayout,
    DecodeGroupIndexReceiptParamsOverrides, DecodePieceGeometryReceiptParamsOverrides,
    EncodeGroupIndexParamsOverrides, EncodePieceGeometryParamsOverrides, ExtentWireWidth,
    GROUP_INDEX_MAX_ENCODED_BYTES, GroupIndexConstructorParamsOverrides, GroupIndexForm,
    GroupIndexProduct, GroupIndexViewOverrides, MAX_GROUP_INDEX, PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
    PieceGeometryConstructorParamsOverrides, PieceGeometryError, PieceGeometryForm,
    PieceGeometryProduct, PieceGeometryViewOverrides, PieceGeometryWireEncoding,
    PieceGroupSizeConstructorParamsOverrides, build_addressable_extent,
    build_decode_group_index_receipt_params, build_decode_piece_geometry_receipt_params,
    build_encode_group_index_params, build_encode_piece_geometry_params, build_group_index,
    build_group_index_view, build_piece_geometry, build_piece_geometry_view,
    build_piece_group_size,
};

/// Covers: CR-01@v2, XA-01@v2, BRANCH-ENCODE-GROUP-INDEX-FIELD-FRAME@v2, BRANCH-ENCODE-GROUP-INDEX-EVM-ABI@v2, BRANCH-DECODE-GROUP-INDEX-VALID@v2
/// Contract: GroupIndexProduct::encode serializes 12-byte V1 FieldFrame and 33-byte V1 EVM ABI canonical payloads and decode_receipt recovers the exact GroupIndexView.
/// Arrange: table of 4 cases pairing boundary indices (0 and MAX_GROUP_INDEX) with GroupIndexForm::FieldFrame and GroupIndexForm::EvmAbi.
/// Act: encode each GroupIndexView twice and decode its receipt under the matching GroupIndexForm.
/// Assert: both encodings match byte-for-byte with expected lengths (12 and 33), product.form() matches, and decode_receipt returns the original GroupIndexView.
#[test]
fn group_index_product_encode_and_decode_receipt_round_trip_field_frame_and_evm_abi_forms() {
    // Arrange
    let cases = [
        // BRANCH-ENCODE-GROUP-INDEX-FIELD-FRAME@v2, BRANCH-DECODE-GROUP-INDEX-VALID@v2
        (
            "field_frame_zero",
            GroupIndexForm::FieldFrame,
            build_group_index_view(GroupIndexViewOverrides {
                group_index: Some(build_group_index(GroupIndexConstructorParamsOverrides {
                    index: Some(0),
                })),
            }),
            12_usize,
        ),
        // BRANCH-ENCODE-GROUP-INDEX-FIELD-FRAME@v2, BRANCH-DECODE-GROUP-INDEX-VALID@v2
        (
            "field_frame_max",
            GroupIndexForm::FieldFrame,
            build_group_index_view(GroupIndexViewOverrides {
                group_index: Some(build_group_index(GroupIndexConstructorParamsOverrides {
                    index: Some(MAX_GROUP_INDEX),
                })),
            }),
            12_usize,
        ),
        // BRANCH-ENCODE-GROUP-INDEX-EVM-ABI@v2, BRANCH-DECODE-GROUP-INDEX-VALID@v2
        (
            "evm_abi_zero",
            GroupIndexForm::EvmAbi,
            build_group_index_view(GroupIndexViewOverrides {
                group_index: Some(build_group_index(GroupIndexConstructorParamsOverrides {
                    index: Some(0),
                })),
            }),
            33_usize,
        ),
        // BRANCH-ENCODE-GROUP-INDEX-EVM-ABI@v2, BRANCH-DECODE-GROUP-INDEX-VALID@v2
        (
            "evm_abi_max",
            GroupIndexForm::EvmAbi,
            build_group_index_view(GroupIndexViewOverrides {
                group_index: Some(build_group_index(GroupIndexConstructorParamsOverrides {
                    index: Some(MAX_GROUP_INDEX),
                })),
            }),
            33_usize,
        ),
    ];

    for (case_name, form, view, expected_len) in cases {
        // Act
        let first = GroupIndexProduct::encode(build_encode_group_index_params(
            EncodeGroupIndexParamsOverrides {
                form: Some(form),
                view: Some(view),
            },
        ))
        .expect("valid GroupIndexView must encode");
        let second = GroupIndexProduct::encode(build_encode_group_index_params(
            EncodeGroupIndexParamsOverrides {
                form: Some(form),
                view: Some(view),
            },
        ))
        .expect("re-encoding must succeed");
        let decoded = first.decode_receipt(build_decode_group_index_receipt_params(
            DecodeGroupIndexReceiptParamsOverrides {
                accepted_form: Some(form),
            },
        ));

        // Assert
        assert_eq!(first.form(), form, "case {case_name}");
        assert_eq!(first.encoding.len(), expected_len, "case {case_name}");
        assert_eq!(first, second, "case {case_name}");
        assert_eq!(decoded, Ok(view), "case {case_name}");
    }
} // group_index_product_encode_and_decode_receipt_round_trip_field_frame_and_evm_abi_forms

/// Covers: CR-01@v2, CR-06@v2, XA-01@v2, BRANCH-DECODE-GROUP-INDEX-FORM-MISMATCH, BRANCH-DECODE-GROUP-INDEX-EMPTY-ENCODING, BRANCH-DECODE-GROUP-INDEX-UNSUPPORTED-VERSION, BRANCH-DECODE-GROUP-INDEX-CODEC-REFUSAL@v2, BRANCH-DECODE-GROUP-INDEX-CEILING-REFUSAL@v2
/// Contract: GroupIndexProduct::decode_receipt checks form equality ahead of wire decoding, refuses empty and unsupported-version encodings, propagates CanonicalCodecError unchanged on wire violations, and refuses indices > MAX_GROUP_INDEX.
/// Arrange: form-mismatched empty-wire product, empty product, unsupported-version product, V1 FieldFrame trailing-byte product, V1 EVM ABI dirty-upper-padding product, and V1 canonical FieldFrame/EvmAbi encodings of MAX_GROUP_INDEX + 1.
/// Act: invoke decode_receipt on each GroupIndexProduct under its target accepted_form.
/// Assert: mismatched form returns GroupIndexFormMismatch, empty/bad-version return EmptyProductEncoding/UnsupportedEncodingVersion, wire corruptions return CanonicalCodec with recoverable Error::source, and MAX_GROUP_INDEX + 1 returns GroupIndexExceedsAddressableCeiling.
#[test]
fn group_index_product_decode_receipt_refuses_form_mismatch_wire_corruption_and_unaddressable_index()
 {
    // Arrange
    let ff_codec = build_field_frame_codec(FieldFrameCodecConstructorParamsOverrides);
    let abi_codec = build_evm_abi_codec(EvmAbiCodecConstructorParamsOverrides);
    let group_schema = build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
        descriptors: Some(vec![FieldDescriptor::Uint64]),
        max_encoded_bytes: Some(GROUP_INDEX_MAX_ENCODED_BYTES - 1),
    });
    let seven_frame = build_field_frame(FieldFrameConstructorParamsOverrides {
        fields: Some(vec![FieldValue::Uint64(7)]),
    });
    let mismatched = GroupIndexProduct {
        form: GroupIndexForm::FieldFrame,
        encoding: Vec::new(),
    };
    let empty_ff = GroupIndexProduct {
        form: GroupIndexForm::FieldFrame,
        encoding: Vec::new(),
    };
    let bad_ver_ff = GroupIndexProduct {
        form: GroupIndexForm::FieldFrame,
        encoding: prepend_wire_tag(0_u8, &[0_u8; 11]),
    };
    let mut ff_trailing = ff_codec
        .encode_frame(
            build_encode_frame_params(EncodeFrameParamsOverrides {
                schema: Some(group_schema.clone()),
            }),
            build_encode_frame_payload(&seven_frame, EncodeFramePayloadOverrides),
        )
        .expect("FieldFrameCodec encodes test frame")
        .bytes;
    ff_trailing.push(0x00);
    let ff_trailing_product = GroupIndexProduct {
        form: GroupIndexForm::FieldFrame,
        encoding: prepend_v1_tag(ff_trailing),
    };

    let mut abi_dirty_pad = [0_u8; 32];
    abi_dirty_pad[23] = 0x01;
    let abi_dirty_product = GroupIndexProduct {
        form: GroupIndexForm::EvmAbi,
        encoding: prepend_v1_tag(abi_dirty_pad.to_vec()),
    };

    let unaddressable = MAX_GROUP_INDEX + 1;
    let unaddressable_frame = build_field_frame(FieldFrameConstructorParamsOverrides {
        fields: Some(vec![FieldValue::Uint64(unaddressable)]),
    });
    let ff_ceiling_product = GroupIndexProduct {
        form: GroupIndexForm::FieldFrame,
        encoding: prepend_v1_tag(
            ff_codec
                .encode_frame(
                    build_encode_frame_params(EncodeFrameParamsOverrides {
                        schema: Some(group_schema.clone()),
                    }),
                    build_encode_frame_payload(&unaddressable_frame, EncodeFramePayloadOverrides),
                )
                .expect("FieldFrameCodec encodes unaddressable Uint64 frame")
                .bytes,
        ),
    };
    let abi_ceiling_product = GroupIndexProduct {
        form: GroupIndexForm::EvmAbi,
        encoding: prepend_v1_tag(
            abi_codec
                .encode_frame(
                    build_encode_frame_params(EncodeFrameParamsOverrides {
                        schema: Some(group_schema),
                    }),
                    build_encode_frame_payload(&unaddressable_frame, EncodeFramePayloadOverrides),
                )
                .expect("EvmAbiCodec encodes unaddressable Uint64 frame")
                .bytes,
        ),
    };

    // Act
    let mismatch_out = mismatched.decode_receipt(build_decode_group_index_receipt_params(
        DecodeGroupIndexReceiptParamsOverrides {
            accepted_form: Some(GroupIndexForm::EvmAbi),
        },
    ));
    let empty_out = empty_ff.decode_receipt(build_decode_group_index_receipt_params(
        DecodeGroupIndexReceiptParamsOverrides {
            accepted_form: Some(GroupIndexForm::FieldFrame),
        },
    ));
    let bad_ver_out = bad_ver_ff.decode_receipt(build_decode_group_index_receipt_params(
        DecodeGroupIndexReceiptParamsOverrides {
            accepted_form: Some(GroupIndexForm::FieldFrame),
        },
    ));
    let ff_codec_out = ff_trailing_product.decode_receipt(build_decode_group_index_receipt_params(
        DecodeGroupIndexReceiptParamsOverrides {
            accepted_form: Some(GroupIndexForm::FieldFrame),
        },
    ));
    let abi_codec_out = abi_dirty_product.decode_receipt(build_decode_group_index_receipt_params(
        DecodeGroupIndexReceiptParamsOverrides {
            accepted_form: Some(GroupIndexForm::EvmAbi),
        },
    ));
    let ff_ceiling_out = ff_ceiling_product.decode_receipt(
        build_decode_group_index_receipt_params(DecodeGroupIndexReceiptParamsOverrides {
            accepted_form: Some(GroupIndexForm::FieldFrame),
        }),
    );
    let abi_ceiling_out = abi_ceiling_product.decode_receipt(
        build_decode_group_index_receipt_params(DecodeGroupIndexReceiptParamsOverrides {
            accepted_form: Some(GroupIndexForm::EvmAbi),
        }),
    );

    // Assert
    assert_eq!(
        mismatch_out,
        Err(PieceGeometryError::GroupIndexFormMismatch {
            expected_form: GroupIndexForm::EvmAbi,
            actual_form: GroupIndexForm::FieldFrame,
        })
    );
    assert_eq!(empty_out, Err(PieceGeometryError::EmptyProductEncoding));
    assert_eq!(
        bad_ver_out,
        Err(PieceGeometryError::UnsupportedEncodingVersion { wire_tag: 0 })
    );
    let expected_trailing = CanonicalCodecError::TrailingBytes { trailing_bytes: 1 };
    let ff_err = ff_codec_out.expect_err("trailing byte must fail decode_receipt");
    assert_eq!(
        ff_err,
        PieceGeometryError::CanonicalCodec(expected_trailing.clone())
    );
    assert_eq!(
        ff_err
            .source()
            .and_then(|s| s.downcast_ref::<CanonicalCodecError>()),
        Some(&expected_trailing)
    );
    let expected_non_canonical = CanonicalCodecError::NonCanonicalEncoding {
        index: 0,
        kind: FieldKind::Uint64,
    };
    assert_eq!(
        abi_codec_out,
        Err(PieceGeometryError::CanonicalCodec(expected_non_canonical))
    );
    let expected_ceiling_err = Err(PieceGeometryError::GroupIndexExceedsAddressableCeiling {
        max_index: MAX_GROUP_INDEX,
        actual_index: unaddressable,
    });
    assert_eq!(ff_ceiling_out, expected_ceiling_err);
    assert_eq!(abi_ceiling_out, expected_ceiling_err);
} // group_index_product_decode_receipt_refuses_form_mismatch_wire_corruption_and_unaddressable_index

/// Covers: CR-01@v2, CR-06@v2, XA-01@v2, BRANCH-ENCODE-GEOMETRY-FIELD-FRAME@v2, BRANCH-ENCODE-GEOMETRY-EVM-ABI@v2, BRANCH-DECODE-GEOMETRY-VALID@v2
/// Contract: PieceGeometryProduct::encode and decode_receipt round-trip all 8 closed PieceGeometryForm::ALL combinations deterministically at their maximum addressable extents.
/// Arrange: all 8 closed forms in PieceGeometryForm::ALL, pairing each form with its maximum encodable extent (2^36 for 96/32, u64::MAX for 64/64+SixtyFour, and 2^68 for 64/64+TwoFiftySix).
/// Act: encode each PieceGeometryView twice and decode its receipt under the matching PieceGeometryForm.
/// Assert: encoded byte lengths equal 42 (FieldFrame+SixtyFour), 66 (FieldFrame+TwoFiftySix), or 193 (EvmAbi), repeated encodings are byte-identical, and decode_receipt recovers the exact PieceGeometryView.
#[test]
fn piece_geometry_product_encode_and_decode_receipt_round_trip_all_eight_closed_forms() {
    // Arrange
    let cases = PieceGeometryForm::ALL.map(|form| {
        let max_bytes = match (form.counter_layout(), form.extent_width()) {
            (CounterLayout::NinetySixIvThirtyTwo, _) => AES_CTR_96_32_MAX_ADDRESSABLE_BYTES,
            (CounterLayout::SixtyFourIvSixtyFour, ExtentWireWidth::SixtyFour) => {
                u128::from(u64::MAX)
            }
            (CounterLayout::SixtyFourIvSixtyFour, ExtentWireWidth::TwoFiftySix) => {
                AES_CTR_64_64_MAX_ADDRESSABLE_BYTES
            }
        };
        let expected_wire_len = match (form.wire_encoding(), form.extent_width()) {
            (PieceGeometryWireEncoding::FieldFrame, ExtentWireWidth::SixtyFour) => 42_usize,
            (PieceGeometryWireEncoding::FieldFrame, ExtentWireWidth::TwoFiftySix) => 66_usize,
            (PieceGeometryWireEncoding::EvmAbi, _) => 193_usize,
        };
        let view = build_piece_geometry_view(PieceGeometryViewOverrides {
            geometry: Some(build_piece_geometry(
                PieceGeometryConstructorParamsOverrides {
                    piece_group_size: Some(build_piece_group_size(
                        PieceGroupSizeConstructorParamsOverrides {
                            bytes: Some(PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES),
                        },
                    )),
                    addressable_extent: Some(build_addressable_extent(
                        AddressableExtentConstructorParamsOverrides {
                            counter_layout: Some(form.counter_layout()),
                            total_bytes: Some(max_bytes),
                        },
                    )),
                    ..PieceGeometryConstructorParamsOverrides::default()
                },
            )),
        });
        (form, view, expected_wire_len)
    });

    for (form, view, expected_wire_len) in cases {
        // Act
        let first = PieceGeometryProduct::encode(build_encode_piece_geometry_params(
            EncodePieceGeometryParamsOverrides {
                form: Some(form),
                view: Some(view),
            },
        ))
        .expect("max-extent PieceGeometryView must encode under matching form");
        let second = PieceGeometryProduct::encode(build_encode_piece_geometry_params(
            EncodePieceGeometryParamsOverrides {
                form: Some(form),
                view: Some(view),
            },
        ))
        .expect("re-encoding must succeed");
        let decoded = first.decode_receipt(build_decode_piece_geometry_receipt_params(
            DecodePieceGeometryReceiptParamsOverrides {
                accepted_form: Some(form),
            },
        ));

        // Assert
        assert_eq!(first.form(), form, "form {}", form.name());
        assert_eq!(
            first.encoding.len(),
            expected_wire_len,
            "form {}",
            form.name()
        );
        assert_eq!(first, second, "form {}", form.name());
        assert_eq!(decoded, Ok(view), "form {}", form.name());
    }
} // piece_geometry_product_encode_and_decode_receipt_round_trip_all_eight_closed_forms

/// Covers: CR-06@v2, XA-01@v2, BRANCH-ENCODE-GEOMETRY-LAYOUT-MISMATCH, BRANCH-ENCODE-GEOMETRY-UINT64-WIDTH-OVERFLOW@v2
/// Contract: PieceGeometryProduct::encode refuses CounterLayout mismatches ahead of wire-width checks and refuses total_bytes > u64::MAX under ExtentWireWidth::SixtyFour.
/// Arrange: a 2^68-byte SixtyFourIvSixtyFour PieceGeometryView paired first with a NinetySixIvThirtyTwo+SixtyFour form and second with a SixtyFourIvSixtyFour+SixtyFour form.
/// Act: invoke PieceGeometryProduct::encode on both mismatched/overflowing parameter sets.
/// Assert: layout mismatch returns CounterLayoutMismatch and SixtyFour overflow returns ExtentExceedsUint64WireWidth.
#[test]
fn piece_geometry_product_encode_refuses_counter_layout_mismatch_and_uint64_extent_overflow() {
    // Arrange
    let view_2_68 = build_piece_geometry_view(PieceGeometryViewOverrides {
        geometry: Some(build_piece_geometry(
            PieceGeometryConstructorParamsOverrides {
                addressable_extent: Some(build_addressable_extent(
                    AddressableExtentConstructorParamsOverrides {
                        counter_layout: Some(CounterLayout::SixtyFourIvSixtyFour),
                        total_bytes: Some(AES_CTR_64_64_MAX_ADDRESSABLE_BYTES),
                    },
                )),
                ..PieceGeometryConstructorParamsOverrides::default()
            },
        )),
    });
    let form_96_u64 = PieceGeometryForm::FieldFrame {
        counter_layout: CounterLayout::NinetySixIvThirtyTwo,
        extent_width: ExtentWireWidth::SixtyFour,
    };
    let form_64_u64 = PieceGeometryForm::EvmAbi {
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        extent_width: ExtentWireWidth::SixtyFour,
    };

    // Act
    let layout_err = PieceGeometryProduct::encode(build_encode_piece_geometry_params(
        EncodePieceGeometryParamsOverrides {
            form: Some(form_96_u64),
            view: Some(view_2_68),
        },
    ));
    let width_err = PieceGeometryProduct::encode(build_encode_piece_geometry_params(
        EncodePieceGeometryParamsOverrides {
            form: Some(form_64_u64),
            view: Some(view_2_68),
        },
    ));

    // Assert
    assert_eq!(
        layout_err,
        Err(PieceGeometryError::CounterLayoutMismatch {
            expected_layout: CounterLayout::NinetySixIvThirtyTwo,
            actual_layout: CounterLayout::SixtyFourIvSixtyFour,
        })
    );
    assert_eq!(
        width_err,
        Err(PieceGeometryError::ExtentExceedsUint64WireWidth {
            total_bytes: AES_CTR_64_64_MAX_ADDRESSABLE_BYTES,
        })
    );
} // piece_geometry_product_encode_refuses_counter_layout_mismatch_and_uint64_extent_overflow
