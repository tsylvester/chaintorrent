//! Unit tests for `FieldKind`, `FieldDescriptor`, `FieldValue`, `FieldFrameSchema`, and `FieldFrame`.

#![allow(clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;

use super::{
    ByteLengthBounds, ByteLengthBoundsOverrides, CanonicalCodecError, CodecConformanceRefusalCheck,
    FieldDescriptor, FieldFrame, FieldFrameConstructorParamsOverrides, FieldFrameSchema,
    FieldFrameSchemaConstructorParamsOverrides, FieldKind, FieldValue, MAX_FIELD_FRAME_BYTES,
    MAX_FIELD_FRAME_FIELDS, build_byte_length_bounds, build_field_frame_constructor_params,
    build_field_frame_schema_constructor_params,
};

/// Covers: XA-01@v2, CR-03, BRANCH-FIELD-KIND-NAME
/// Contract: every closed FieldKind variant in FieldKind::ALL maps to its unique canonical lowercase ASCII spelling.
/// Arrange: the closed FieldKind::ALL array of all ten variants.
/// Act: collect FieldKind::name for every variant in FieldKind::ALL.
/// Assert: exact ordered spellings match all ten canonical names and all ten spellings are distinct.
#[test]
fn field_kind_name_maps_all_ten_variants_to_distinct_canonical_spellings() {
    // Arrange
    let kinds = FieldKind::ALL;

    // Act
    let spellings: Vec<&'static str> = kinds.iter().copied().map(FieldKind::name).collect();
    let unique: BTreeSet<&'static str> = spellings.iter().copied().collect();

    // Assert
    assert_eq!(
        spellings,
        vec![
            "bool", "uint8", "uint16", "uint32", "uint64", "uint256", "bytes20", "bytes32",
            "bytes64", "bytes",
        ]
    );
    assert_eq!(unique.len(), 10);
} // field_kind_name_maps_all_ten_variants_to_distinct_canonical_spellings

/// Covers: XA-01@v2, CR-03, BRANCH-FIELD-KIND-ADMIT-KNOWN
/// Contract: FieldKind::try_from_name and TryFrom<&str> admit every canonical spelling in FieldKind::ALL back to its owning variant.
/// Arrange: the ten canonical boundary strings paired with their expected FieldKind variants.
/// Act: invoke FieldKind::try_from_name and FieldKind::try_from on each canonical spelling.
/// Assert: every call returns Ok with the exact expected FieldKind variant.
#[test]
fn field_kind_try_from_name_and_try_from_str_admit_every_closed_spelling() {
    // Arrange
    let pairs = [
        ("bool", FieldKind::Bool),
        ("uint8", FieldKind::Uint8),
        ("uint16", FieldKind::Uint16),
        ("uint32", FieldKind::Uint32),
        ("uint64", FieldKind::Uint64),
        ("uint256", FieldKind::Uint256),
        ("bytes20", FieldKind::Bytes20),
        ("bytes32", FieldKind::Bytes32),
        ("bytes64", FieldKind::Bytes64),
        ("bytes", FieldKind::Bytes),
    ];

    // Act
    let results: Vec<(
        Result<FieldKind, CanonicalCodecError>,
        Result<FieldKind, CanonicalCodecError>,
    )> = pairs
        .iter()
        .map(|(raw, _)| (FieldKind::try_from_name(raw), FieldKind::try_from(*raw)))
        .collect();

    // Assert
    for ((admitted, converted), (_, expected)) in results.into_iter().zip(pairs) {
        assert_eq!(admitted, Ok(expected));
        assert_eq!(converted, Ok(expected));
    }
} // field_kind_try_from_name_and_try_from_str_admit_every_closed_spelling

/// Covers: CR-03, CR-04, BRANCH-FIELD-KIND-ADMIT-UNKNOWN
/// Contract: FieldKind::try_from_name and TryFrom<&str> refuse boundary text outside FieldKind::ALL with UnknownFieldKindName.
/// Arrange: uppercase "Bool", unsupported width "uint128", and empty string "".
/// Act: invoke FieldKind::try_from_name and FieldKind::try_from on each unrecognized spelling.
/// Assert: each call returns Err(CanonicalCodecError::UnknownFieldKindName) carrying the exact unrecognized text.
#[test]
fn field_kind_try_from_name_refuses_unrecognized_boundary_text() {
    // Arrange
    let invalid_inputs = ["Bool", "uint128", ""];

    // Act
    let outcomes: Vec<(
        Result<FieldKind, CanonicalCodecError>,
        Result<FieldKind, CanonicalCodecError>,
    )> = invalid_inputs
        .iter()
        .map(|raw| (FieldKind::try_from_name(raw), FieldKind::try_from(*raw)))
        .collect();

    // Assert
    for ((by_method, by_trait), raw) in outcomes.into_iter().zip(invalid_inputs) {
        let expected = Err(CanonicalCodecError::UnknownFieldKindName {
            unrecognized_name: String::from(raw),
        });
        assert_eq!(by_method, expected);
        assert_eq!(by_trait, expected);
    }
} // field_kind_try_from_name_refuses_unrecognized_boundary_text

/// Covers: XA-01@v2, CR-03, BRANCH-DESCRIPTOR-KIND
/// Contract: FieldDescriptor::kind projects every FieldDescriptor variant onto its matching FieldKind identifier.
/// Arrange: all ten FieldDescriptor variants including FieldDescriptor::Bytes with built ByteLengthBounds.
/// Act: project each descriptor via FieldDescriptor::kind.
/// Assert: projected kinds equal FieldKind::ALL in exact variant order.
#[test]
fn field_descriptor_kind_projects_every_descriptor_variant_to_matching_field_kind() {
    // Arrange
    let descriptors = [
        FieldDescriptor::Bool,
        FieldDescriptor::Uint8,
        FieldDescriptor::Uint16,
        FieldDescriptor::Uint32,
        FieldDescriptor::Uint64,
        FieldDescriptor::Uint256,
        FieldDescriptor::Bytes20,
        FieldDescriptor::Bytes32,
        FieldDescriptor::Bytes64,
        FieldDescriptor::Bytes(build_byte_length_bounds(
            ByteLengthBoundsOverrides::default(),
        )),
    ];

    // Act
    let projected: Vec<FieldKind> = descriptors.iter().map(FieldDescriptor::kind).collect();

    // Assert
    assert_eq!(projected, FieldKind::ALL.to_vec());
} // field_descriptor_kind_projects_every_descriptor_variant_to_matching_field_kind

/// Covers: XA-01@v2, CR-03, BRANCH-VALUE-KIND
/// Contract: FieldValue::kind projects every FieldValue variant onto its matching FieldKind identifier.
/// Arrange: all ten FieldValue variants carrying sample values.
/// Act: project each value via FieldValue::kind.
/// Assert: projected kinds equal FieldKind::ALL in exact variant order.
#[test]
fn field_value_kind_projects_every_value_variant_to_matching_field_kind() {
    // Arrange
    let values = [
        FieldValue::Bool(false),
        FieldValue::Uint8(1),
        FieldValue::Uint16(2),
        FieldValue::Uint32(3),
        FieldValue::Uint64(4),
        FieldValue::Uint256([5_u8; 32]),
        FieldValue::Bytes20([6_u8; 20]),
        FieldValue::Bytes32([7_u8; 32]),
        FieldValue::Bytes64([8_u8; 64]),
        FieldValue::Bytes(vec![9_u8; 3]),
    ];

    // Act
    let projected: Vec<FieldKind> = values.iter().map(FieldValue::kind).collect();

    // Assert
    assert_eq!(projected, FieldKind::ALL.to_vec());
} // field_value_kind_projects_every_value_variant_to_matching_field_kind

/// Covers: CR-03, CR-04, BRANCH-SCHEMA-FIELD-COUNT-OUT-OF-BOUNDS
/// Contract: FieldFrameSchema::try_new refuses 0 or 257 descriptors ahead of max_encoded_bytes and per-index descriptor checks.
/// Arrange: empty descriptor params with max_encoded_bytes 0, and 257-descriptor params with inverted Bytes bounds and max_encoded_bytes 0.
/// Act: call FieldFrameSchema::try_new on both parameter objects.
/// Assert: both return Err(CanonicalCodecError::SchemaFieldCountOutOfBounds) reporting actual_fields 0 and 257.
#[test]
fn schema_try_new_refuses_empty_and_over_max_descriptor_counts_ahead_of_other_checks() {
    // Arrange
    let inverted = build_byte_length_bounds(ByteLengthBoundsOverrides {
        min_bytes: Some(10),
        max_bytes: Some(2),
    });
    let empty_params =
        build_field_frame_schema_constructor_params(FieldFrameSchemaConstructorParamsOverrides {
            descriptors: Some(Vec::new()),
            max_encoded_bytes: Some(0),
        });
    let over_max_params =
        build_field_frame_schema_constructor_params(FieldFrameSchemaConstructorParamsOverrides {
            descriptors: Some(vec![
                FieldDescriptor::Bytes(inverted);
                MAX_FIELD_FRAME_FIELDS + 1
            ]),
            max_encoded_bytes: Some(0),
        });

    // Act
    let empty_outcome = FieldFrameSchema::try_new(empty_params);
    let over_max_outcome = FieldFrameSchema::try_new(over_max_params);

    // Assert
    assert_eq!(
        empty_outcome,
        Err(CanonicalCodecError::SchemaFieldCountOutOfBounds {
            min_fields: 1,
            max_fields: 256,
            actual_fields: 0,
        })
    );
    assert_eq!(
        over_max_outcome,
        Err(CanonicalCodecError::SchemaFieldCountOutOfBounds {
            min_fields: 1,
            max_fields: 256,
            actual_fields: 257,
        })
    );
} // schema_try_new_refuses_empty_and_over_max_descriptor_counts_ahead_of_other_checks

/// Covers: CR-03, CR-04, BRANCH-SCHEMA-BYTE-LIMIT-OUT-OF-BOUNDS
/// Contract: FieldFrameSchema::try_new refuses max_encoded_bytes of 0 or MAX_FIELD_FRAME_BYTES + 1 ahead of per-index descriptor checks.
/// Arrange: in-bounds descriptor lists containing inverted Bytes bounds paired with max_encoded_bytes 0 and 2_097_153.
/// Act: call FieldFrameSchema::try_new on both parameter objects.
/// Assert: both return Err(CanonicalCodecError::SchemaByteLimitOutOfBounds) ahead of SchemaDescriptorBounds.
#[test]
fn schema_try_new_refuses_zero_and_over_max_encoded_byte_limits_ahead_of_descriptor_bounds() {
    // Arrange
    let inverted = build_byte_length_bounds(ByteLengthBoundsOverrides {
        min_bytes: Some(8),
        max_bytes: Some(1),
    });
    let zero_limit =
        build_field_frame_schema_constructor_params(FieldFrameSchemaConstructorParamsOverrides {
            descriptors: Some(vec![FieldDescriptor::Bytes(inverted)]),
            max_encoded_bytes: Some(0),
        });
    let over_limit =
        build_field_frame_schema_constructor_params(FieldFrameSchemaConstructorParamsOverrides {
            descriptors: Some(vec![FieldDescriptor::Bytes(inverted)]),
            max_encoded_bytes: Some(MAX_FIELD_FRAME_BYTES + 1),
        });

    // Act
    let zero_outcome = FieldFrameSchema::try_new(zero_limit);
    let over_outcome = FieldFrameSchema::try_new(over_limit);

    // Assert
    assert_eq!(
        zero_outcome,
        Err(CanonicalCodecError::SchemaByteLimitOutOfBounds {
            min_bytes: 1,
            max_bytes: 2_097_152,
            actual_bytes: 0,
        })
    );
    assert_eq!(
        over_outcome,
        Err(CanonicalCodecError::SchemaByteLimitOutOfBounds {
            min_bytes: 1,
            max_bytes: 2_097_152,
            actual_bytes: 2_097_153,
        })
    );
} // schema_try_new_refuses_zero_and_over_max_encoded_byte_limits_ahead_of_descriptor_bounds

/// Covers: CR-03, CR-04, BRANCH-SCHEMA-LOWEST-INDEX-DESCRIPTOR-BOUNDS
/// Contract: FieldFrameSchema::try_new halts at the lowest offending descriptor index when Bytes bounds are inverted or exceed MAX_FIELD_FRAME_BYTES.
/// Arrange: two 3-field schemas where index 0 is valid and both indices 1 and 2 have invalid Bytes bounds (inverted at 1 in first; over-max at 1 in second).
/// Act: call FieldFrameSchema::try_new on both schemas.
/// Assert: both return Err(CanonicalCodecError::SchemaDescriptorBounds) naming lowest offending index 1.
#[test]
fn schema_try_new_halts_at_lowest_index_with_inverted_or_over_max_descriptor_byte_bounds() {
    // Arrange
    let valid_bounds = build_byte_length_bounds(ByteLengthBoundsOverrides {
        min_bytes: Some(4),
        max_bytes: Some(4),
    });
    let inverted_at_one = build_byte_length_bounds(ByteLengthBoundsOverrides {
        min_bytes: Some(9),
        max_bytes: Some(8),
    });
    let over_max_at_two = build_byte_length_bounds(ByteLengthBoundsOverrides {
        min_bytes: Some(0),
        max_bytes: Some(MAX_FIELD_FRAME_BYTES + 5),
    });
    let first_params =
        build_field_frame_schema_constructor_params(FieldFrameSchemaConstructorParamsOverrides {
            descriptors: Some(vec![
                FieldDescriptor::Bytes(valid_bounds),
                FieldDescriptor::Bytes(inverted_at_one),
                FieldDescriptor::Bytes(over_max_at_two),
            ]),
            max_encoded_bytes: Some(1024),
        });
    let second_params =
        build_field_frame_schema_constructor_params(FieldFrameSchemaConstructorParamsOverrides {
            descriptors: Some(vec![
                FieldDescriptor::Bool,
                FieldDescriptor::Bytes(over_max_at_two),
                FieldDescriptor::Bytes(inverted_at_one),
            ]),
            max_encoded_bytes: Some(1024),
        });

    // Act
    let first_outcome = FieldFrameSchema::try_new(first_params);
    let second_outcome = FieldFrameSchema::try_new(second_params);

    // Assert
    assert_eq!(
        first_outcome,
        Err(CanonicalCodecError::SchemaDescriptorBounds {
            index: 1,
            min_bytes: 9,
            max_bytes: 8,
            max_allowed_bytes: 2_097_152,
        })
    );
    assert_eq!(
        second_outcome,
        Err(CanonicalCodecError::SchemaDescriptorBounds {
            index: 1,
            min_bytes: 0,
            max_bytes: 2_097_157,
            max_allowed_bytes: 2_097_152,
        })
    );
} // schema_try_new_halts_at_lowest_index_with_inverted_or_over_max_descriptor_byte_bounds

/// Covers: CR-03, BRANCH-SCHEMA-VALID
/// Contract: FieldFrameSchema::try_new accepts boundary descriptor counts (1 and 256) and byte limits (1 and MAX_FIELD_FRAME_BYTES).
/// Arrange: a 1-field schema at min byte ceiling 1 and a 256-field schema at max byte ceiling MAX_FIELD_FRAME_BYTES.
/// Act: construct both schemas with FieldFrameSchema::try_new.
/// Assert: both return Ok preserving exact descriptors, field_count, and max_encoded_bytes.
#[test]
fn schema_try_new_accepts_boundary_field_counts_and_byte_ceilings() {
    // Arrange
    let max_bounds = build_byte_length_bounds(ByteLengthBoundsOverrides {
        min_bytes: Some(MAX_FIELD_FRAME_BYTES),
        max_bytes: Some(MAX_FIELD_FRAME_BYTES),
    });
    let min_params =
        build_field_frame_schema_constructor_params(FieldFrameSchemaConstructorParamsOverrides {
            descriptors: Some(vec![FieldDescriptor::Bytes(max_bounds)]),
            max_encoded_bytes: Some(1),
        });
    let max_params =
        build_field_frame_schema_constructor_params(FieldFrameSchemaConstructorParamsOverrides {
            descriptors: Some(vec![FieldDescriptor::Uint8; MAX_FIELD_FRAME_FIELDS]),
            max_encoded_bytes: Some(MAX_FIELD_FRAME_BYTES),
        });

    // Act
    let min_schema =
        FieldFrameSchema::try_new(min_params).expect("1-field boundary schema is valid");
    let max_schema =
        FieldFrameSchema::try_new(max_params).expect("256-field boundary schema is valid");

    // Assert
    assert_eq!(min_schema.field_count(), 1);
    assert_eq!(min_schema.max_encoded_bytes(), 1);
    assert_eq!(
        min_schema.descriptors(),
        &[FieldDescriptor::Bytes(max_bounds)]
    );
    assert_eq!(max_schema.field_count(), 256);
    assert_eq!(max_schema.max_encoded_bytes(), 2_097_152);
    assert_eq!(
        max_schema.descriptors(),
        vec![FieldDescriptor::Uint8; 256].as_slice()
    );
} // schema_try_new_accepts_boundary_field_counts_and_byte_ceilings

/// Covers: CR-03, CR-04, BRANCH-FRAME-FIELD-COUNT-OUT-OF-BOUNDS
/// Contract: FieldFrame::try_new refuses 0 or 257 fields ahead of per-index payload byte-ceiling checks.
/// Arrange: empty fields params and 257-field params carrying an oversized Bytes entry at index 0.
/// Act: call FieldFrame::try_new on both parameter objects.
/// Assert: both return Err(CanonicalCodecError::FrameFieldCountOutOfBounds) reporting actual_fields 0 and 257.
#[test]
fn frame_try_new_refuses_empty_and_over_max_field_counts_ahead_of_payload_ceilings() {
    // Arrange
    let empty_params = build_field_frame_constructor_params(FieldFrameConstructorParamsOverrides {
        fields: Some(Vec::new()),
    });
    let mut over_fields = vec![FieldValue::Bool(true); MAX_FIELD_FRAME_FIELDS + 1];
    over_fields[0] = FieldValue::Bytes(vec![0_u8; MAX_FIELD_FRAME_BYTES + 1]);
    let over_params = build_field_frame_constructor_params(FieldFrameConstructorParamsOverrides {
        fields: Some(over_fields),
    });

    // Act
    let empty_outcome = FieldFrame::try_new(empty_params);
    let over_outcome = FieldFrame::try_new(over_params);

    // Assert
    assert_eq!(
        empty_outcome,
        Err(CanonicalCodecError::FrameFieldCountOutOfBounds {
            min_fields: 1,
            max_fields: 256,
            actual_fields: 0,
        })
    );
    assert_eq!(
        over_outcome,
        Err(CanonicalCodecError::FrameFieldCountOutOfBounds {
            min_fields: 1,
            max_fields: 256,
            actual_fields: 257,
        })
    );
} // frame_try_new_refuses_empty_and_over_max_field_counts_ahead_of_payload_ceilings

/// Covers: CR-03, CR-04, BRANCH-FRAME-LOWEST-INDEX-BYTES-EXCEED-MAX
/// Contract: FieldFrame::try_new halts at the lowest index where a FieldValue::Bytes slice exceeds MAX_FIELD_FRAME_BYTES.
/// Arrange: 3-field params with in-bounds index 0 and oversized Bytes payloads at both index 1 (+1) and index 2 (+2).
/// Act: call FieldFrame::try_new.
/// Assert: returns Err(CanonicalCodecError::FrameFieldBytesExceedMax) reporting lowest index 1 and actual_bytes 2_097_153.
#[test]
fn frame_try_new_halts_at_lowest_index_whose_bytes_exceed_max_field_frame_bytes() {
    // Arrange
    let params = build_field_frame_constructor_params(FieldFrameConstructorParamsOverrides {
        fields: Some(vec![
            FieldValue::Bytes(vec![0x11_u8; 4]),
            FieldValue::Bytes(vec![0x22_u8; MAX_FIELD_FRAME_BYTES + 1]),
            FieldValue::Bytes(vec![0x33_u8; MAX_FIELD_FRAME_BYTES + 2]),
        ]),
    });

    // Act
    let outcome = FieldFrame::try_new(params);

    // Assert
    assert_eq!(
        outcome,
        Err(CanonicalCodecError::FrameFieldBytesExceedMax {
            index: 1,
            max_bytes: 2_097_152,
            actual_bytes: 2_097_153,
        })
    );
} // frame_try_new_halts_at_lowest_index_whose_bytes_exceed_max_field_frame_bytes

/// Covers: CR-03, BRANCH-FRAME-VALID
/// Contract: FieldFrame::try_new accepts field counts within 1..=256 and FieldValue::Bytes up to MAX_FIELD_FRAME_BYTES.
/// Arrange: a 1-field frame carrying MAX_FIELD_FRAME_BYTES bytes and a 256-field frame of Uint16 values.
/// Act: construct both frames with FieldFrame::try_new.
/// Assert: both succeed preserving exact field_count and field payloads.
#[test]
fn frame_try_new_accepts_boundary_field_counts_and_max_length_bytes_payload() {
    // Arrange
    let max_bytes_params =
        build_field_frame_constructor_params(FieldFrameConstructorParamsOverrides {
            fields: Some(vec![FieldValue::Bytes(vec![
                0x7A_u8;
                MAX_FIELD_FRAME_BYTES
            ])]),
        });
    let max_count_params =
        build_field_frame_constructor_params(FieldFrameConstructorParamsOverrides {
            fields: Some(vec![FieldValue::Uint16(9); MAX_FIELD_FRAME_FIELDS]),
        });

    // Act
    let max_bytes_frame = FieldFrame::try_new(max_bytes_params).expect("max-byte frame is valid");
    let max_count_frame = FieldFrame::try_new(max_count_params).expect("256-field frame is valid");

    // Assert
    assert_eq!(max_bytes_frame.field_count(), 1);
    assert_eq!(
        max_bytes_frame.fields(),
        &[FieldValue::Bytes(vec![0x7A_u8; 2_097_152])]
    );
    assert_eq!(max_count_frame.field_count(), 256);
    assert_eq!(
        max_count_frame.fields(),
        vec![FieldValue::Uint16(9); 256].as_slice()
    );
} // frame_try_new_accepts_boundary_field_counts_and_max_length_bytes_payload

/// Covers: XA-01@v2, CR-03, BRANCH-CLOSED-SET-ORDER
/// Contract: FieldKind::ALL and CodecConformanceRefusalCheck::ALL satisfy strictly ascending Ord and preserve sequence in BTreeSet, and FieldDescriptor compares deterministically across variants and ByteLengthBounds.
/// Arrange: FieldKind::ALL, CodecConformanceRefusalCheck::ALL, and four out-of-order FieldDescriptor values varying variant and ByteLengthBounds.
/// Act: verify pairwise Ord monotonicity across ALL, collect ALL into BTreeSet, and collect FieldDescriptor samples into BTreeSet.
/// Assert: both ALL arrays are strictly ascending and match BTreeSet iteration order, and FieldDescriptor iterates in deterministic variant-then-bounds order.
#[test]
fn closed_sets_satisfy_canonical_ord_and_btreeset_ordering() {
    // Arrange
    let descriptors = [
        FieldDescriptor::Bytes(ByteLengthBounds {
            min_bytes: 4,
            max_bytes: 32,
        }),
        FieldDescriptor::Bytes(ByteLengthBounds {
            min_bytes: 1,
            max_bytes: 64,
        }),
        FieldDescriptor::Bytes32,
        FieldDescriptor::Bool,
    ];

    // Act
    let kind_set: BTreeSet<FieldKind> = FieldKind::ALL.into_iter().collect();
    let refusal_set: BTreeSet<CodecConformanceRefusalCheck> =
        CodecConformanceRefusalCheck::ALL.into_iter().collect();
    let descriptor_set: BTreeSet<FieldDescriptor> = descriptors.into_iter().collect();

    // Assert
    assert!(FieldKind::ALL.windows(2).all(|w| w[0] < w[1]));
    assert_eq!(kind_set.len(), FieldKind::ALL.len());
    assert!(kind_set.into_iter().eq(FieldKind::ALL));

    assert!(
        CodecConformanceRefusalCheck::ALL
            .windows(2)
            .all(|w| w[0] < w[1])
    );
    assert_eq!(refusal_set.len(), CodecConformanceRefusalCheck::ALL.len());
    assert!(
        refusal_set
            .into_iter()
            .eq(CodecConformanceRefusalCheck::ALL)
    );

    let ordered_descriptors: Vec<FieldDescriptor> = descriptor_set.into_iter().collect();
    assert_eq!(
        ordered_descriptors,
        vec![
            FieldDescriptor::Bool,
            FieldDescriptor::Bytes32,
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: 1,
                max_bytes: 64,
            }),
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: 4,
                max_bytes: 32,
            }),
        ]
    );
} // closed_sets_satisfy_canonical_ord_and_btreeset_ordering
