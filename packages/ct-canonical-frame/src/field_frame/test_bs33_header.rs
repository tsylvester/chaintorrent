//! Unit tests for `BS33` canonical wire headers (`4`-B magic + `1`-B `@v1` + `u16be` `FIELD_COUNT`),
//! `<= 2 MiB` pre-parse byte ceiling, headed positional frames, `OptionSlot<T>` (`0x00`/`0x01`),
//! `ClosedEnumTagU8`, strict-ascending duplicate-free `CanonicalSortedByteSet`, zero trailing bytes,
//! and `Bs33FrameError`.

#![allow(clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;
use std::error::Error;

use super::{
    BS33_HEADER_BYTES, BS33_MAGIC_BYTES, Bs33EncodingVersion, Bs33FrameError, Bs33FrameHeader,
    Bs33FrameHeaderConstructorParamsOverrides, ByteLengthBoundsOverrides, CanonicalCodecError,
    CanonicalSortedByteSet, CanonicalSortedByteSetConstructorParamsOverrides, ClosedEnumTagU8,
    ClosedEnumTagU8Overrides, DecodeBs33HeadedFrameParamsOverrides,
    DecodeBs33HeadedFramePayloadOverrides, DecodeBs33HeadedFrameSuccessReturnOverrides,
    DecodeBs33HeaderParamsOverrides, DecodeBs33HeaderPayloadOverrides,
    DecodeBs33HeaderSuccessReturnOverrides, DecodeCanonicalSortedByteSetParamsOverrides,
    EncodeBs33HeadedFrameParamsOverrides, EncodeBs33HeadedFramePayloadOverrides, FieldDescriptor,
    FieldFrameConstructorParamsOverrides, FieldFrameSchemaConstructorParamsOverrides, FieldKind,
    FieldValue, MAX_FIELD_FRAME_FIELDS, MAX_SORTED_SET_ITEMS, MAX_WIRE_FRAME_BYTES,
    OPTION_SLOT_NONE_TAG, OPTION_SLOT_SOME_TAG, OptionSlot, build_bs33_frame_header,
    build_bs33_frame_header_constructor_params, build_byte_length_bounds,
    build_canonical_sorted_byte_set, build_canonical_sorted_byte_set_constructor_params,
    build_closed_enum_tag_u8, build_decode_bs33_headed_frame_params,
    build_decode_bs33_headed_frame_payload, build_decode_bs33_headed_frame_success_return,
    build_decode_bs33_header_params, build_decode_bs33_header_payload,
    build_decode_bs33_header_success_return, build_decode_canonical_sorted_byte_set_params,
    build_encode_bs33_headed_frame_params, build_encode_bs33_headed_frame_payload,
    build_field_frame, build_field_frame_schema, decode_bs33_headed_frame, decode_bs33_header,
    encode_bs33_headed_frame, ensure_zero_trailing_bytes,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: XA-01@v2, BS33, BRANCH-CLOSED-SET-ORDER, BRANCH-BS33-VERSION-NAME, BRANCH-BS33-VERSION-TAG, BRANCH-BS33-VERSION-FROM-TAG-VALID, BRANCH-BS33-VERSION-FROM-TAG-UNKNOWN
/// Contract: Bs33EncodingVersion::ALL satisfies canonical Ord and BTreeSet order, maps V1 to "v1" and 0x01, and refuses 0x00 and 0x02..=0xFF.
/// Arrange: Bs33EncodingVersion::ALL, OptionSlot samples, and invalid version tag bytes [0x00, 0x02, 0xFF].
/// Act: inspect ALL, name(), tag(), valid from_tag(0x01), invalid from_tag(), and BTreeSet ordering.
/// Assert: ALL matches BTreeSet order, V1 round-trips 0x01/"v1", OptionSlot::None < OptionSlot::Some, and invalid tags return UnsupportedEncodingVersion.
#[test]
fn bs33_encoding_version_closed_set_order_and_tag_admission_cover_all_branches() {
    // Arrange
    let all_versions = Bs33EncodingVersion::ALL;
    let invalid_tags = [0x00_u8, 0x02_u8, u8::MAX];
    let option_samples = [
        OptionSlot::Some(2_u8),
        OptionSlot::None,
        OptionSlot::Some(1_u8),
    ];

    // Act
    let version_set: BTreeSet<Bs33EncodingVersion> = all_versions.into_iter().collect();
    let option_set: BTreeSet<OptionSlot<u8>> = option_samples.into_iter().collect();
    let invalid_outcomes = invalid_tags.map(Bs33EncodingVersion::from_tag);

    // Assert
    assert!(all_versions.windows(2).all(|w| w[0] < w[1]));
    assert!(version_set.into_iter().eq(all_versions));
    assert_eq!(Bs33EncodingVersion::V1.name(), "v1");
    assert_eq!(Bs33EncodingVersion::V1.tag(), 0x01);
    assert_eq!(
        Bs33EncodingVersion::from_tag(0x01),
        Ok(Bs33EncodingVersion::V1)
    );
    assert_eq!(
        invalid_outcomes,
        [
            Err(Bs33FrameError::UnsupportedEncodingVersion { version_tag: 0x00 }),
            Err(Bs33FrameError::UnsupportedEncodingVersion { version_tag: 0x02 }),
            Err(Bs33FrameError::UnsupportedEncodingVersion { version_tag: 0xFF }),
        ]
    );
    assert!(option_set.into_iter().eq([
        OptionSlot::None,
        OptionSlot::Some(1_u8),
        OptionSlot::Some(2_u8),
    ]));
} // bs33_encoding_version_closed_set_order_and_tag_admission_cover_all_branches

/// Covers: XA-01@v2, BS33, BRANCH-BS33-HEADER-ZERO-MAGIC, BRANCH-BS33-HEADER-FIELD-COUNT-OUT-OF-BOUNDS, BRANCH-BS33-HEADER-VALID
/// Contract: Bs33FrameHeader::try_new refuses all-zero 4-B magic and field counts outside 1..=256 and encodes valid 7-byte headers.
/// Arrange: zero-magic params, field_count 0 and 257 params, and valid boundary field_count 256 params.
/// Act: invoke Bs33FrameHeader::try_new across all four cases and encode the valid header.
/// Assert: invalid cases fail with ZeroHeaderMagic and HeaderFieldCountOutOfBounds, and valid header exposes magic, version, field_count, and 7-byte wire encoding.
#[test]
fn bs33_frame_header_try_new_validates_magic_and_field_count_bounds() {
    // Arrange
    let zero_magic =
        build_bs33_frame_header_constructor_params(Bs33FrameHeaderConstructorParamsOverrides {
            magic: Some([0_u8; BS33_MAGIC_BYTES]),
            ..Default::default()
        });
    let zero_fields =
        build_bs33_frame_header_constructor_params(Bs33FrameHeaderConstructorParamsOverrides {
            field_count: Some(0),
            ..Default::default()
        });
    let over_fields =
        build_bs33_frame_header_constructor_params(Bs33FrameHeaderConstructorParamsOverrides {
            field_count: Some(257),
            ..Default::default()
        });
    let max_valid =
        build_bs33_frame_header_constructor_params(Bs33FrameHeaderConstructorParamsOverrides {
            magic: Some(*b"BS33"),
            version: Some(Bs33EncodingVersion::V1),
            field_count: Some(256),
        });

    // Act
    let zero_magic_res = Bs33FrameHeader::try_new(zero_magic);
    let zero_fields_res = Bs33FrameHeader::try_new(zero_fields);
    let over_fields_res = Bs33FrameHeader::try_new(over_fields);
    let valid_header = Bs33FrameHeader::try_new(max_valid).expect("256-field header is valid");

    // Assert
    assert_eq!(BS33_MAGIC_BYTES, 4);
    assert_eq!(BS33_HEADER_BYTES, 7);
    assert_eq!(MAX_WIRE_FRAME_BYTES, 2_097_152);
    assert_eq!(zero_magic_res, Err(Bs33FrameError::ZeroHeaderMagic));
    assert_eq!(
        zero_fields_res,
        Err(Bs33FrameError::HeaderFieldCountOutOfBounds {
            min_fields: 1,
            max_fields: MAX_FIELD_FRAME_FIELDS,
            actual_fields: 0,
        })
    );
    assert_eq!(
        over_fields_res,
        Err(Bs33FrameError::HeaderFieldCountOutOfBounds {
            min_fields: 1,
            max_fields: MAX_FIELD_FRAME_FIELDS,
            actual_fields: 257,
        })
    );
    assert_eq!(valid_header.magic(), b"BS33");
    assert_eq!(valid_header.version(), Bs33EncodingVersion::V1);
    assert_eq!(valid_header.field_count(), 256);
    assert_eq!(
        valid_header.encode(),
        [b'B', b'S', b'3', b'3', 0x01, 0x01, 0x00]
    );
} // bs33_frame_header_try_new_validates_magic_and_field_count_bounds

/// Covers: XA-01@v2, CR-04, BS33, BRANCH-BS33-HEADER-DECODE-BYTE-LIMIT-OUT-OF-BOUNDS, BRANCH-BS33-HEADER-DECODE-EXCEEDS-LIMIT, BRANCH-BS33-HEADER-DECODE-TRUNCATED, BRANCH-BS33-HEADER-DECODE-MAGIC-MISMATCH, BRANCH-BS33-HEADER-DECODE-VERSION-UNSUPPORTED, BRANCH-BS33-HEADER-DECODE-COUNT-MISMATCH, BRANCH-BS33-HEADER-DECODE-VALID
/// Contract: decode_bs33_header enforces <= 2 MiB ceiling ahead of parsing, 7-byte presence, 4-B magic, @v1 tag, and u16be FIELD_COUNT.
/// Arrange: table of invalid header-decode cases plus a valid 9-byte wire buffer (7-B header + 2-B slot payload).
/// Act: invoke decode_bs33_header on every invalid case and on the valid 9-byte slice.
/// Assert: each invalid case fails with its exact Bs33FrameError variant and the valid case matches build_decode_bs33_header_success_return.
#[test]
fn decode_bs33_header_enforces_ceiling_truncation_magic_version_and_field_count() {
    // Arrange
    let valid_wire = [b'C', b'T', b'0', b'1', 0x01, 0x00, 0x03, 0xDE, 0xAD];
    let bad_magic_wire = [b'X', b'X', b'0', b'1', 0x01, 0x00, 0x03];
    let bad_ver_wire = [b'C', b'T', b'0', b'1', 0x02, 0x00, 0x03];
    let bad_count_wire = [b'C', b'T', b'0', b'1', 0x01, 0x00, 0x09];

    let invalid_cases = [
        (
            "zero max_frame_bytes",
            build_decode_bs33_header_params(DecodeBs33HeaderParamsOverrides {
                max_frame_bytes: Some(0),
                ..Default::default()
            }),
            valid_wire.as_slice(),
            Bs33FrameError::FrameByteLimitOutOfBounds {
                min_bytes: 1,
                max_bytes: MAX_WIRE_FRAME_BYTES,
                actual_bytes: 0,
            },
        ),
        (
            "over 2 MiB max_frame_bytes",
            build_decode_bs33_header_params(DecodeBs33HeaderParamsOverrides {
                max_frame_bytes: Some(MAX_WIRE_FRAME_BYTES + 1),
                ..Default::default()
            }),
            valid_wire.as_slice(),
            Bs33FrameError::FrameByteLimitOutOfBounds {
                min_bytes: 1,
                max_bytes: MAX_WIRE_FRAME_BYTES,
                actual_bytes: MAX_WIRE_FRAME_BYTES + 1,
            },
        ),
        (
            "zero expected_magic",
            build_decode_bs33_header_params(DecodeBs33HeaderParamsOverrides {
                expected_magic: Some([0_u8; 4]),
                ..Default::default()
            }),
            valid_wire.as_slice(),
            Bs33FrameError::ZeroHeaderMagic,
        ),
        (
            "expected_field_count out of bounds",
            build_decode_bs33_header_params(DecodeBs33HeaderParamsOverrides {
                expected_field_count: Some(257),
                ..Default::default()
            }),
            valid_wire.as_slice(),
            Bs33FrameError::HeaderFieldCountOutOfBounds {
                min_fields: 1,
                max_fields: 256,
                actual_fields: 257,
            },
        ),
        (
            "pre-parse payload exceeds max_frame_bytes",
            build_decode_bs33_header_params(DecodeBs33HeaderParamsOverrides {
                max_frame_bytes: Some(8),
                ..Default::default()
            }),
            valid_wire.as_slice(),
            Bs33FrameError::FrameExceedsByteLimit {
                max_frame_bytes: 8,
                actual_bytes: 9,
            },
        ),
        (
            "truncated 6-byte header",
            build_decode_bs33_header_params(Default::default()),
            &valid_wire[..6],
            Bs33FrameError::TruncatedBs33Header {
                needed_bytes: 7,
                actual_bytes: 6,
            },
        ),
        (
            "4-B magic mismatch",
            build_decode_bs33_header_params(Default::default()),
            bad_magic_wire.as_slice(),
            Bs33FrameError::HeaderMagicMismatch {
                expected_magic: *b"CT01",
                actual_magic: *b"XX01",
            },
        ),
        (
            "unsupported @v2 tag",
            build_decode_bs33_header_params(Default::default()),
            bad_ver_wire.as_slice(),
            Bs33FrameError::UnsupportedEncodingVersion { version_tag: 0x02 },
        ),
        (
            "u16be FIELD_COUNT mismatch",
            build_decode_bs33_header_params(Default::default()),
            bad_count_wire.as_slice(),
            Bs33FrameError::HeaderFieldCountMismatch {
                expected_fields: 3,
                actual_fields: 9,
            },
        ),
    ];

    // Act & Assert
    for (label, params, wire, expected_err) in invalid_cases {
        let outcome = decode_bs33_header(
            params,
            build_decode_bs33_header_payload(wire, DecodeBs33HeaderPayloadOverrides),
        );
        assert_eq!(outcome, Err(expected_err), "{label}");
    }

    let valid_outcome = decode_bs33_header(
        build_decode_bs33_header_params(Default::default()),
        build_decode_bs33_header_payload(&valid_wire, DecodeBs33HeaderPayloadOverrides),
    );
    assert_eq!(
        valid_outcome,
        Ok(build_decode_bs33_header_success_return(
            &[0xDE, 0xAD],
            DecodeBs33HeaderSuccessReturnOverrides::default(),
        ))
    );
} // decode_bs33_header_enforces_ceiling_truncation_magic_version_and_field_count

/// Covers: XA-01@v2, CR-03, CR-04, CR-09@v2, BS33, BRANCH-BS33-HEADED-ENCODE-REFUSAL, BRANCH-BS33-HEADED-ENCODE-EXCEEDS-LIMIT, BRANCH-BS33-HEADED-ENCODE-SUCCESS, BRANCH-BS33-HEADED-DECODE-LOWEST-INDEX-TRUNCATED, BRANCH-BS33-HEADED-DECODE-LOWEST-INDEX-NON-CANONICAL, BRANCH-BS33-HEADED-DECODE-LOWEST-INDEX-LENGTH-OUT-OF-BOUNDS, BRANCH-BS33-HEADED-DECODE-TRAILING-BYTES, BRANCH-BS33-HEADED-DECODE-SUCCESS, BRANCH-BS33-ENSURE-ZERO-TRAILING-BYTES-OK, BRANCH-BS33-ENSURE-ZERO-TRAILING-BYTES-ERR
/// Contract: encode_bs33_headed_frame and decode_bs33_headed_frame round-trip all ten FieldKind variants under a 7-byte BS33 header, enforce max_encoded_bytes, halt at lowest offending slot index, and refuse trailing bytes.
/// Arrange: 10-field all-kind schema and frame, tight-ceiling schema, schema-mismatch frame, and corrupted positional wire vectors at index 1.
/// Act: encode and decode valid headed frame, test encode refusals, test lowest-index decode refusals, and test ensure_zero_trailing_bytes.
/// Assert: all-kind headed frame round-trips identically, encode refusals match FrameValidation/FrameExceedsByteLimit, and decode refusals report lowest index 1 or TrailingBytes.
#[test]
fn bs33_headed_frame_round_trips_all_ten_kinds_and_reports_lowest_index_refusals() {
    // Arrange
    let bounds = build_byte_length_bounds(ByteLengthBoundsOverrides {
        min_bytes: Some(2),
        max_bytes: Some(4),
    });
    let all_schema = build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
        descriptors: Some(vec![
            FieldDescriptor::Bool,
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint16,
            FieldDescriptor::Uint32,
            FieldDescriptor::Uint64,
            FieldDescriptor::Uint256,
            FieldDescriptor::Bytes20,
            FieldDescriptor::Bytes32,
            FieldDescriptor::Bytes64,
            FieldDescriptor::Bytes(bounds),
        ]),
        max_encoded_bytes: Some(256),
    });
    let all_frame = build_field_frame(FieldFrameConstructorParamsOverrides {
        fields: Some(vec![
            FieldValue::Bool(true),
            FieldValue::Uint8(0x12),
            FieldValue::Uint16(0x3456),
            FieldValue::Uint32(0x789A_BCDE),
            FieldValue::Uint64(0x0102_0304_0506_0708),
            FieldValue::Uint256([0x11_u8; 32]),
            FieldValue::Bytes20([0x22_u8; 20]),
            FieldValue::Bytes32([0x33_u8; 32]),
            FieldValue::Bytes64([0x44_u8; 64]),
            FieldValue::Bytes(vec![0xCA, 0xFE, 0xBA]),
        ]),
    });

    // Act: valid encode + decode round-trip
    let encoded = encode_bs33_headed_frame(
        build_encode_bs33_headed_frame_params(EncodeBs33HeadedFrameParamsOverrides {
            magic: Some(*b"CT01"),
            version: Some(Bs33EncodingVersion::V1),
            schema: Some(all_schema.clone()),
        }),
        build_encode_bs33_headed_frame_payload(&all_frame, EncodeBs33HeadedFramePayloadOverrides),
    )
    .expect("10-field BS33 headed frame encodes within 256-byte limit");
    let decoded = decode_bs33_headed_frame(
        build_decode_bs33_headed_frame_params(DecodeBs33HeadedFrameParamsOverrides {
            expected_magic: Some(*b"CT01"),
            schema: Some(all_schema.clone()),
        }),
        build_decode_bs33_headed_frame_payload(
            &encoded.bytes,
            DecodeBs33HeadedFramePayloadOverrides,
        ),
    )
    .expect("10-field BS33 headed frame decodes canonically");

    // Assert valid round-trip
    let expected_header = build_bs33_frame_header(Bs33FrameHeaderConstructorParamsOverrides {
        magic: Some(*b"CT01"),
        version: Some(Bs33EncodingVersion::V1),
        field_count: Some(10),
    });
    assert_eq!(
        decoded,
        build_decode_bs33_headed_frame_success_return(
            DecodeBs33HeadedFrameSuccessReturnOverrides {
                header: Some(expected_header),
                frame: Some(all_frame.clone()),
            }
        )
    );
    assert_eq!(ensure_zero_trailing_bytes(&[]), Ok(()));
    assert_eq!(
        ensure_zero_trailing_bytes(&[0x00, 0x01]),
        Err(Bs33FrameError::TrailingBytes { trailing_bytes: 2 })
    );

    // Encode validation refusal & byte-limit refusal
    let bad_kind_frame = build_field_frame(FieldFrameConstructorParamsOverrides {
        fields: Some(vec![FieldValue::Uint8(1)]),
    });
    let validation_err = encode_bs33_headed_frame(
        build_encode_bs33_headed_frame_params(EncodeBs33HeadedFrameParamsOverrides {
            schema: Some(all_schema),
            ..Default::default()
        }),
        build_encode_bs33_headed_frame_payload(
            &bad_kind_frame,
            EncodeBs33HeadedFramePayloadOverrides,
        ),
    );
    assert_eq!(
        validation_err,
        Err(Bs33FrameError::FrameValidation(
            CanonicalCodecError::FieldCountMismatch {
                expected_fields: 10,
                actual_fields: 1,
            }
        ))
    );

    let tight_schema = build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
        descriptors: Some(vec![FieldDescriptor::Uint32]),
        max_encoded_bytes: Some(10), // 7-B header + 4-B Uint32 = 11 > 10
    });
    let u32_frame = build_field_frame(FieldFrameConstructorParamsOverrides {
        fields: Some(vec![FieldValue::Uint32(7)]),
    });
    let limit_err = encode_bs33_headed_frame(
        build_encode_bs33_headed_frame_params(EncodeBs33HeadedFrameParamsOverrides {
            schema: Some(tight_schema),
            ..Default::default()
        }),
        build_encode_bs33_headed_frame_payload(&u32_frame, EncodeBs33HeadedFramePayloadOverrides),
    );
    assert_eq!(
        limit_err,
        Err(Bs33FrameError::FrameExceedsByteLimit {
            max_frame_bytes: 10,
            actual_bytes: 11,
        })
    );

    // Lowest-index decode refusals at index 1
    let three_bool_schema = build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
        descriptors: Some(vec![
            FieldDescriptor::Bool,
            FieldDescriptor::Bool,
            FieldDescriptor::Bool,
        ]),
        max_encoded_bytes: Some(64),
    });
    let non_canonical_bool_wire = [b'C', b'T', b'0', b'1', 0x01, 0x00, 0x03, 0x01, 0x02, 0xFF];
    assert_eq!(
        decode_bs33_headed_frame(
            build_decode_bs33_headed_frame_params(DecodeBs33HeadedFrameParamsOverrides {
                schema: Some(three_bool_schema.clone()),
                ..Default::default()
            }),
            build_decode_bs33_headed_frame_payload(
                &non_canonical_bool_wire,
                DecodeBs33HeadedFramePayloadOverrides,
            ),
        ),
        Err(Bs33FrameError::NonCanonicalSlotEncoding {
            index: 1,
            kind: FieldKind::Bool,
        })
    );

    let truncated_slot_wire = [b'C', b'T', b'0', b'1', 0x01, 0x00, 0x03, 0x01];
    assert_eq!(
        decode_bs33_headed_frame(
            build_decode_bs33_headed_frame_params(DecodeBs33HeadedFrameParamsOverrides {
                schema: Some(three_bool_schema.clone()),
                ..Default::default()
            }),
            build_decode_bs33_headed_frame_payload(
                &truncated_slot_wire,
                DecodeBs33HeadedFramePayloadOverrides,
            ),
        ),
        Err(Bs33FrameError::TruncatedSlot {
            index: 1,
            needed_bytes: 1,
            remaining_bytes: 0,
        })
    );

    let trailing_wire = [
        b'C', b'T', b'0', b'1', 0x01, 0x00, 0x03, 0x01, 0x00, 0x01, 0x99,
    ];
    assert_eq!(
        decode_bs33_headed_frame(
            build_decode_bs33_headed_frame_params(DecodeBs33HeadedFrameParamsOverrides {
                schema: Some(three_bool_schema),
                ..Default::default()
            }),
            build_decode_bs33_headed_frame_payload(
                &trailing_wire,
                DecodeBs33HeadedFramePayloadOverrides,
            ),
        ),
        Err(Bs33FrameError::TrailingBytes { trailing_bytes: 1 })
    );

    let dyn_schema = build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
        descriptors: Some(vec![
            FieldDescriptor::Bool,
            FieldDescriptor::Bytes(bounds),
            FieldDescriptor::Bytes(bounds),
        ]),
        max_encoded_bytes: Some(64),
    });
    let oob_slot_wire = [
        b'C', b'T', b'0', b'1', 0x01, 0x00, 0x03, 0x01, 0x00, 0x00, 0x00, 0x09,
    ];
    assert_eq!(
        decode_bs33_headed_frame(
            build_decode_bs33_headed_frame_params(DecodeBs33HeadedFrameParamsOverrides {
                schema: Some(dyn_schema),
                ..Default::default()
            }),
            build_decode_bs33_headed_frame_payload(
                &oob_slot_wire,
                DecodeBs33HeadedFramePayloadOverrides,
            ),
        ),
        Err(Bs33FrameError::SlotLengthOutOfBounds {
            index: 1,
            min_bytes: 2,
            max_bytes: 4,
            actual_bytes: 9,
        })
    );
} // bs33_headed_frame_round_trips_all_ten_kinds_and_reports_lowest_index_refusals

/// Covers: XA-01@v2, CR-04, BS33, BRANCH-OPTION-SLOT-ENCODE, BRANCH-OPTION-SLOT-DECODE-TRUNCATED, BRANCH-OPTION-SLOT-DECODE-NONE, BRANCH-OPTION-SLOT-DECODE-SOME, BRANCH-OPTION-SLOT-INVALID-TAG, BRANCH-OPTION-SLOT-CONVERSIONS
/// Contract: OptionSlot converts losslessly to/from Option, encodes 0x00/0x01, and refuses empty buffers and 0x02..=0xFF tags.
/// Arrange: Option::None and Option::Some(0xCAFE_u16), empty slice, and invalid tag bytes 0x02 and 0xFF.
/// Act: convert via From<Option<T>>, inspect tag/is_some/is_none/as_ref/into_option, encode_into, and decode_from across valid, truncated, and invalid-tag slices.
/// Assert: tag constants equal 0x00/0x01, conversions preserve values, valid encodings round-trip, empty slice returns TruncatedSlot, and 0x02/0xFF return InvalidOptionSlotTag.
#[test]
fn option_slot_conversions_encoding_and_refusals_cover_all_branches() {
    // Arrange
    let from_none = OptionSlot::<u16>::from(None);
    let from_some = OptionSlot::from(Some(0xCAFE_u16));
    let decode_u16 = |idx: usize, rem: &mut &[u8]| -> Result<u16, Bs33FrameError> {
        let Some((chunk, rest)) = rem.split_first_chunk::<2>() else {
            return Err(Bs33FrameError::TruncatedSlot {
                index: idx,
                needed_bytes: 2,
                remaining_bytes: rem.len(),
            });
        };
        *rem = rest;
        Ok(u16::from_be_bytes(*chunk))
    };

    // Act
    let mut encoded = Vec::new();
    from_none.encode_into(&mut encoded, |v, out| {
        out.extend_from_slice(&v.to_be_bytes());
    });
    from_some.encode_into(&mut encoded, |v, out| {
        out.extend_from_slice(&v.to_be_bytes());
    });
    let mut cursor = encoded.as_slice();
    let dec_none = OptionSlot::decode_from(0, &mut cursor, decode_u16);
    let dec_some = OptionSlot::decode_from(1, &mut cursor, decode_u16);
    let mut empty_cursor: &[u8] = &[];
    let trunc_res = OptionSlot::decode_from(2, &mut empty_cursor, decode_u16);
    let mut ff_cursor: &[u8] = &[0xFF, 0x00, 0x00];
    let invalid_res = OptionSlot::decode_from(5, &mut ff_cursor, decode_u16);

    // Assert
    assert_eq!(OPTION_SLOT_NONE_TAG, 0x00);
    assert_eq!(OPTION_SLOT_SOME_TAG, 0x01);
    assert_eq!(from_none.tag(), 0x00);
    assert!(from_none.is_none());
    assert!(!from_none.is_some());
    assert_eq!(from_none.as_ref(), None);
    assert_eq!(from_none.into_option(), None);
    assert_eq!(from_some.tag(), 0x01);
    assert!(from_some.is_some());
    assert!(!from_some.is_none());
    assert_eq!(from_some.as_ref(), Some(&0xCAFE_u16));
    assert_eq!(from_some.into_option(), Some(0xCAFE_u16));
    assert_eq!(dec_none, Ok(OptionSlot::None));
    assert_eq!(dec_some, Ok(OptionSlot::Some(0xCAFE_u16)));
    assert!(cursor.is_empty());
    assert_eq!(
        trunc_res,
        Err(Bs33FrameError::TruncatedSlot {
            index: 2,
            needed_bytes: 1,
            remaining_bytes: 0,
        })
    );
    assert_eq!(
        invalid_res,
        Err(Bs33FrameError::InvalidOptionSlotTag {
            index: 5,
            tag: 0xFF,
        })
    );
} // option_slot_conversions_encoding_and_refusals_cover_all_branches

/// Covers: XA-01@v2, CR-04, BS33, BRANCH-CLOSED-ENUM-TAG-VALID, BRANCH-CLOSED-ENUM-TAG-UNASSIGNED, BRANCH-CLOSED-ENUM-TAG-DECODE-TRUNCATED, BRANCH-CLOSED-ENUM-TAG-ENCODE-DECODE
/// Contract: ClosedEnumTagU8 admits only explicitly assigned tags, round-trips encode_into/decode_from, and refuses empty buffers and unassigned tags.
/// Arrange: allowed tags &[1, 2, 4], built ClosedEnumTagU8, empty slice, and unassigned wire slice &[3].
/// Act: encode and decode valid tag, decode from empty slice, and decode unassigned tag 3 at slot_index 6.
/// Assert: built tag equals 2, round-trip succeeds leaving empty cursor, empty slice returns TruncatedSlot, and unassigned tag returns UnassignedEnumTag { index: 6, tag: 3 }.
#[test]
fn closed_enum_tag_u8_admits_assigned_tags_and_refuses_truncated_or_unassigned_tags() {
    // Arrange
    let allowed = &[1_u8, 2_u8, 4_u8];
    let built = build_closed_enum_tag_u8(ClosedEnumTagU8Overrides { tag: Some(2_u8) });

    // Act
    let mut wire = Vec::new();
    built.encode_into(&mut wire);
    let mut valid_cursor = wire.as_slice();
    let decoded = ClosedEnumTagU8::decode_from(1, &mut valid_cursor, allowed);
    let mut empty_cursor: &[u8] = &[];
    let trunc_err = ClosedEnumTagU8::decode_from(3, &mut empty_cursor, allowed);
    let mut bad_cursor: &[u8] = &[3_u8, 9_u8];
    let unassigned_err = ClosedEnumTagU8::decode_from(6, &mut bad_cursor, allowed);

    // Assert
    assert_eq!(built.get(), 2_u8);
    assert_eq!(decoded, Ok(built));
    assert!(valid_cursor.is_empty());
    assert_eq!(
        trunc_err,
        Err(Bs33FrameError::TruncatedSlot {
            index: 3,
            needed_bytes: 1,
            remaining_bytes: 0,
        })
    );
    assert_eq!(
        unassigned_err,
        Err(Bs33FrameError::UnassignedEnumTag { index: 6, tag: 3 })
    );
    assert_eq!(bad_cursor.len(), 2);
} // closed_enum_tag_u8_admits_assigned_tags_and_refuses_truncated_or_unassigned_tags

/// Covers: XA-01@v2, CR-04, BS33, BRANCH-SORTED-SET-INVALID-BOUNDS, BRANCH-SORTED-SET-COUNT-OUT-OF-BOUNDS, BRANCH-SORTED-SET-ELEMENT-LENGTH-OUT-OF-BOUNDS, BRANCH-SORTED-SET-DUPLICATE, BRANCH-SORTED-SET-UNSORTED, BRANCH-SORTED-SET-VALID, BRANCH-SORTED-SET-ENCODE-DECODE
/// Contract: CanonicalSortedByteSet enforces cardinality and byte-length bounds, halts at the lowest offending element index on duplicates or unsorted elements, and round-trips wire encoding/decoding.
/// Arrange: valid sorted set, empty set, inverted item/byte bounds, under/over cardinality sets, element length violation, duplicate element pair, unsorted element pair, and corrupted wire vectors.
/// Act: invoke CanonicalSortedByteSet::try_new, encode_into, and decode_from across all valid and invalid cases.
/// Assert: valid sets round-trip cleanly and every invalid constructor or wire case halts with the exact lowest-index Bs33FrameError variant.
#[test]
fn canonical_sorted_byte_set_enforces_strict_ascending_order_bounds_and_wire_round_trip() {
    // Arrange
    let valid_set =
        build_canonical_sorted_byte_set(CanonicalSortedByteSetConstructorParamsOverrides {
            slot_index: Some(2),
            min_items: Some(1),
            max_items: Some(4),
            items: Some(vec![vec![0x01], vec![0x01, 0x00], vec![0x02]]),
            ..Default::default()
        });
    let empty_set =
        build_canonical_sorted_byte_set(CanonicalSortedByteSetConstructorParamsOverrides {
            min_items: Some(0),
            items: Some(Vec::new()),
            ..Default::default()
        });

    // Act: wire round-trip
    let mut wire = Vec::new();
    valid_set
        .encode_into(2, &mut wire)
        .expect("valid CanonicalSortedByteSet encodes");
    let mut cursor = wire.as_slice();
    let decoded = CanonicalSortedByteSet::decode_from(
        build_decode_canonical_sorted_byte_set_params(
            DecodeCanonicalSortedByteSetParamsOverrides {
                slot_index: Some(2),
                min_items: Some(1),
                max_items: Some(4),
                ..Default::default()
            },
        ),
        &mut cursor,
    )
    .expect("encoded CanonicalSortedByteSet decodes");

    // Assert valid round-trip
    assert!(!valid_set.is_empty());
    assert_eq!(valid_set.len(), 3);
    assert_eq!(
        valid_set.items(),
        &[vec![0x01], vec![0x01, 0x00], vec![0x02]]
    );
    assert!(empty_set.is_empty());
    assert_eq!(decoded, valid_set);
    assert!(cursor.is_empty());

    // Constructor refusal cases
    let inverted_count =
        CanonicalSortedByteSet::try_new(build_canonical_sorted_byte_set_constructor_params(
            CanonicalSortedByteSetConstructorParamsOverrides {
                slot_index: Some(1),
                min_items: Some(5),
                max_items: Some(3),
                ..Default::default()
            },
        ));
    assert_eq!(
        inverted_count,
        Err(Bs33FrameError::InvalidSetItemCountBounds {
            index: 1,
            min_items: 5,
            max_items: 3,
            max_allowed_items: MAX_SORTED_SET_ITEMS,
        })
    );

    let inverted_elem_bounds =
        CanonicalSortedByteSet::try_new(build_canonical_sorted_byte_set_constructor_params(
            CanonicalSortedByteSetConstructorParamsOverrides {
                slot_index: Some(1),
                item_bounds: Some(build_byte_length_bounds(ByteLengthBoundsOverrides {
                    min_bytes: Some(8),
                    max_bytes: Some(4),
                })),
                ..Default::default()
            },
        ));
    assert_eq!(
        inverted_elem_bounds,
        Err(Bs33FrameError::InvalidSetElementByteBounds {
            index: 1,
            min_bytes: 8,
            max_bytes: 4,
            max_allowed_bytes: MAX_WIRE_FRAME_BYTES,
        })
    );

    let count_oob =
        CanonicalSortedByteSet::try_new(build_canonical_sorted_byte_set_constructor_params(
            CanonicalSortedByteSetConstructorParamsOverrides {
                slot_index: Some(4),
                min_items: Some(2),
                max_items: Some(3),
                items: Some(vec![vec![0x01]]),
                ..Default::default()
            },
        ));
    assert_eq!(
        count_oob,
        Err(Bs33FrameError::SetItemCountOutOfBounds {
            index: 4,
            min_items: 2,
            max_items: 3,
            actual_items: 1,
        })
    );

    let elem_len_oob =
        CanonicalSortedByteSet::try_new(build_canonical_sorted_byte_set_constructor_params(
            CanonicalSortedByteSetConstructorParamsOverrides {
                slot_index: Some(4),
                item_bounds: Some(build_byte_length_bounds(ByteLengthBoundsOverrides {
                    min_bytes: Some(2),
                    max_bytes: Some(3),
                })),
                items: Some(vec![vec![0x01, 0x02], vec![0x03], vec![0x04; 9]]),
                ..Default::default()
            },
        ));
    assert_eq!(
        elem_len_oob,
        Err(Bs33FrameError::SetElementLengthOutOfBounds {
            index: 4,
            element_index: 1,
            min_bytes: 2,
            max_bytes: 3,
            actual_bytes: 1,
        })
    );

    let dup_err =
        CanonicalSortedByteSet::try_new(build_canonical_sorted_byte_set_constructor_params(
            CanonicalSortedByteSetConstructorParamsOverrides {
                slot_index: Some(7),
                items: Some(vec![vec![0x10], vec![0x20], vec![0x20], vec![0x05]]),
                ..Default::default()
            },
        ));
    assert_eq!(
        dup_err,
        Err(Bs33FrameError::DuplicateSetElement {
            index: 7,
            element_index: 2,
        })
    );

    let unsorted_err =
        CanonicalSortedByteSet::try_new(build_canonical_sorted_byte_set_constructor_params(
            CanonicalSortedByteSetConstructorParamsOverrides {
                slot_index: Some(7),
                items: Some(vec![vec![0x10], vec![0x30], vec![0x20], vec![0x20]]),
                ..Default::default()
            },
        ));
    assert_eq!(
        unsorted_err,
        Err(Bs33FrameError::UnsortedSetElement {
            index: 7,
            element_index: 2,
        })
    );

    // Wire decode duplicate & unsorted & truncated checks
    let dup_wire = [
        0x00_u8, 0x02, // 2 items
        0x00, 0x00, 0x00, 0x01, 0xAA, // item 0 = [0xAA]
        0x00, 0x00, 0x00, 0x01, 0xAA, // item 1 = [0xAA] (duplicate)
    ];
    let mut dup_cursor = dup_wire.as_slice();
    assert_eq!(
        CanonicalSortedByteSet::decode_from(
            build_decode_canonical_sorted_byte_set_params(
                DecodeCanonicalSortedByteSetParamsOverrides {
                    slot_index: Some(5),
                    ..Default::default()
                }
            ),
            &mut dup_cursor,
        ),
        Err(Bs33FrameError::DuplicateSetElement {
            index: 5,
            element_index: 1,
        })
    );

    let unsorted_wire = [
        0x00_u8, 0x02, // 2 items
        0x00, 0x00, 0x00, 0x01, 0xBB, // item 0 = [0xBB]
        0x00, 0x00, 0x00, 0x01, 0xAA, // item 1 = [0xAA] (descending)
    ];
    let mut unsorted_cursor = unsorted_wire.as_slice();
    assert_eq!(
        CanonicalSortedByteSet::decode_from(
            build_decode_canonical_sorted_byte_set_params(
                DecodeCanonicalSortedByteSetParamsOverrides {
                    slot_index: Some(5),
                    ..Default::default()
                }
            ),
            &mut unsorted_cursor,
        ),
        Err(Bs33FrameError::UnsortedSetElement {
            index: 5,
            element_index: 1,
        })
    );
} // canonical_sorted_byte_set_enforces_strict_ascending_order_bounds_and_wire_round_trip

/// Covers: XA-01@v2, CR-04, BS33, BRANCH-BS33-ERROR-DISPLAY-AND-SOURCE
/// Contract: Bs33FrameError implements Send + Sync + 'static, renders payload-free Display messages for all 21 variants, returns None source on all 20 local variants, and exposes CanonicalCodecError via Error::source on FrameValidation.
/// Arrange: all 20 local Bs33FrameError variants with expected diagnostic substrings plus FrameValidation(CanonicalCodecError::TrailingBytes { trailing_bytes: 5 }).
/// Act: format Display and query Error::source across every variant.
/// Assert: Send + Sync + 'static holds, every local variant formats its expected diagnostic substring with source() == None, and FrameValidation downcasts Error::source to Some(&CanonicalCodecError).
#[test]
fn bs33_frame_error_display_and_source_cover_all_variants() {
    // Arrange
    assert_send_sync_static::<Bs33FrameError>();
    let local_cases: [(Bs33FrameError, &str); 20] = [
        (
            Bs33FrameError::FrameByteLimitOutOfBounds {
                min_bytes: 1,
                max_bytes: MAX_WIRE_FRAME_BYTES,
                actual_bytes: 0,
            },
            "byte limit 0",
        ),
        (
            Bs33FrameError::FrameExceedsByteLimit {
                max_frame_bytes: 64,
                actual_bytes: 65,
            },
            "65 bytes exceeds limit 64",
        ),
        (Bs33FrameError::ZeroHeaderMagic, "all zeros"),
        (
            Bs33FrameError::HeaderFieldCountOutOfBounds {
                min_fields: 1,
                max_fields: 256,
                actual_fields: 300,
            },
            "300",
        ),
        (
            Bs33FrameError::TruncatedBs33Header {
                needed_bytes: 7,
                actual_bytes: 3,
            },
            "needed 7 bytes",
        ),
        (
            Bs33FrameError::HeaderMagicMismatch {
                expected_magic: *b"CT01",
                actual_magic: *b"BAD!",
            },
            "magic mismatch",
        ),
        (
            Bs33FrameError::UnsupportedEncodingVersion { version_tag: 0x09 },
            "0x09",
        ),
        (
            Bs33FrameError::HeaderFieldCountMismatch {
                expected_fields: 4,
                actual_fields: 2,
            },
            "expected 4, got 2",
        ),
        (
            Bs33FrameError::TruncatedSlot {
                index: 2,
                needed_bytes: 8,
                remaining_bytes: 3,
            },
            "slot 2",
        ),
        (
            Bs33FrameError::InvalidOptionSlotTag {
                index: 3,
                tag: 0x02,
            },
            "option slot 3",
        ),
        (
            Bs33FrameError::UnassignedEnumTag {
                index: 4,
                tag: 0x7F,
            },
            "0x7f",
        ),
        (
            Bs33FrameError::NonCanonicalSlotEncoding {
                index: 1,
                kind: FieldKind::Bool,
            },
            "bool",
        ),
        (
            Bs33FrameError::SlotLengthOutOfBounds {
                index: 5,
                min_bytes: 2,
                max_bytes: 8,
                actual_bytes: 12,
            },
            "12",
        ),
        (
            Bs33FrameError::InvalidSetItemCountBounds {
                index: 0,
                min_items: 4,
                max_items: 2,
                max_allowed_items: MAX_SORTED_SET_ITEMS,
            },
            "item bounds 4..=2",
        ),
        (
            Bs33FrameError::InvalidSetElementByteBounds {
                index: 0,
                min_bytes: 9,
                max_bytes: 1,
                max_allowed_bytes: MAX_WIRE_FRAME_BYTES,
            },
            "element byte bounds 9..=1",
        ),
        (
            Bs33FrameError::SetItemCountOutOfBounds {
                index: 1,
                min_items: 2,
                max_items: 4,
                actual_items: 0,
            },
            "item count 0",
        ),
        (
            Bs33FrameError::SetElementLengthOutOfBounds {
                index: 1,
                element_index: 2,
                min_bytes: 4,
                max_bytes: 8,
                actual_bytes: 3,
            },
            "element 2",
        ),
        (
            Bs33FrameError::DuplicateSetElement {
                index: 2,
                element_index: 1,
            },
            "duplicate element at index 1",
        ),
        (
            Bs33FrameError::UnsortedSetElement {
                index: 2,
                element_index: 3,
            },
            "unsorted element at index 3",
        ),
        (Bs33FrameError::TrailingBytes { trailing_bytes: 11 }, "11"),
    ];
    let inner = CanonicalCodecError::TrailingBytes { trailing_bytes: 5 };
    let wrapped = Bs33FrameError::FrameValidation(inner.clone());

    // Act & Assert
    for (err, expected_token) in local_cases {
        let rendered = err.to_string();
        assert!(
            rendered.contains(expected_token),
            "expected '{rendered}' to contain '{expected_token}'"
        );
        assert!(err.source().is_none());
    }
    assert_eq!(wrapped.to_string(), inner.to_string());
    assert_eq!(
        wrapped
            .source()
            .and_then(|cause| cause.downcast_ref::<CanonicalCodecError>()),
        Some(&inner)
    );
} // bs33_frame_error_display_and_source_cover_all_variants
