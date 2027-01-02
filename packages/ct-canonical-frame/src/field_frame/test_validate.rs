//! Unit tests for `validate_field_frame` and `mock_validate_field_frame`.

#![allow(clippy::expect_used, clippy::panic)]

use super::{
    ByteLengthBoundsOverrides, CanonicalCodecError, FieldDescriptor,
    FieldFrameConstructorParamsOverrides, FieldFrameSchemaConstructorParamsOverrides, FieldKind,
    FieldValue, ValidateFieldFrameDepsOverrides, ValidateFieldFrameFn,
    ValidateFieldFrameParamsOverrides, ValidateFieldFramePayloadOverrides,
    ValidateFieldFrameSuccessReturn, build_byte_length_bounds, build_field_frame,
    build_field_frame_schema, build_validate_field_frame_deps, build_validate_field_frame_params,
    build_validate_field_frame_payload, mock_validate_field_frame, validate_field_frame,
};

/// Covers: CR-03, CR-04, BRANCH-VALIDATE-FIELD-COUNT-MISMATCH
/// Contract: validate_field_frame rejects mismatched field counts ahead of per-index kind and length checks.
/// Arrange: 3-field default schema and a 2-field frame whose index 0 kind also mismatches the schema.
/// Act: invoke validate_field_frame.
/// Assert: returns Err(CanonicalCodecError::FieldCountMismatch { expected_fields: 3, actual_fields: 2 }).
#[test]
fn validate_field_frame_refuses_mismatched_arity_ahead_of_per_index_checks() {
    // Arrange
    let deps = build_validate_field_frame_deps(ValidateFieldFrameDepsOverrides);
    let params = build_validate_field_frame_params(ValidateFieldFrameParamsOverrides::default());
    let frame = build_field_frame(FieldFrameConstructorParamsOverrides {
        fields: Some(vec![FieldValue::Uint32(1), FieldValue::Uint32(2)]),
    });
    let payload = build_validate_field_frame_payload(&frame, ValidateFieldFramePayloadOverrides);

    // Act
    let outcome = validate_field_frame(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(CanonicalCodecError::FieldCountMismatch {
            expected_fields: 3,
            actual_fields: 2,
        })
    );
} // validate_field_frame_refuses_mismatched_arity_ahead_of_per_index_checks

/// Covers: CR-03, CR-04, BRANCH-VALIDATE-LOWEST-INDEX-KIND-MISMATCH
/// Contract: validate_field_frame halts at the lowest offending index with FieldKindMismatch ahead of higher-index kind or length errors.
/// Arrange: 4-field schema [Bool, Bytes(2..=4), Uint64, Bytes20] and frame [Bool, Uint8, Bool, Bytes(10B)] offending at indices 1, 2, and 3.
/// Act: invoke validate_field_frame.
/// Assert: returns Err(CanonicalCodecError::FieldKindMismatch) naming index 1, expected Bytes, actual Uint8.
#[test]
fn validate_field_frame_halts_at_lowest_index_kind_mismatch_ahead_of_later_violations() {
    // Arrange
    let deps = build_validate_field_frame_deps(ValidateFieldFrameDepsOverrides);
    let b2_4 = build_byte_length_bounds(ByteLengthBoundsOverrides {
        min_bytes: Some(2),
        max_bytes: Some(4),
    });
    let schema = build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
        descriptors: Some(vec![
            FieldDescriptor::Bool,
            FieldDescriptor::Bytes(b2_4),
            FieldDescriptor::Uint64,
            FieldDescriptor::Bytes20,
        ]),
        max_encoded_bytes: Some(512),
    });
    let params = build_validate_field_frame_params(ValidateFieldFrameParamsOverrides {
        schema: Some(schema),
    });
    let frame = build_field_frame(FieldFrameConstructorParamsOverrides {
        fields: Some(vec![
            FieldValue::Bool(true),
            FieldValue::Uint8(7),
            FieldValue::Bool(false),
            FieldValue::Bytes(vec![0_u8; 10]),
        ]),
    });
    let payload = build_validate_field_frame_payload(&frame, ValidateFieldFramePayloadOverrides);

    // Act
    let outcome = validate_field_frame(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(CanonicalCodecError::FieldKindMismatch {
            index: 1,
            expected_kind: FieldKind::Bytes,
            actual_kind: FieldKind::Uint8,
        })
    );
} // validate_field_frame_halts_at_lowest_index_kind_mismatch_ahead_of_later_violations

/// Covers: CR-03, CR-04, BRANCH-VALIDATE-LOWEST-INDEX-LENGTH-OUT-OF-BOUNDS
/// Contract: validate_field_frame halts at the lowest offending Bytes index violating min_bytes or max_bytes.
/// Arrange: 3-field schema [Bytes(2..=4), Bytes(2..=4), Bytes(2..=4)] with under-min frame at indices 1 and 2 and over-max frame at indices 1 and 2.
/// Act: invoke validate_field_frame on both frames.
/// Assert: both return Err(CanonicalCodecError::FieldLengthOutOfBounds) naming lowest index 1 with actual_bytes 1 and 5.
#[test]
fn validate_field_frame_halts_at_lowest_index_bytes_length_out_of_bounds() {
    // Arrange
    let deps = build_validate_field_frame_deps(ValidateFieldFrameDepsOverrides);
    let b2_4 = build_byte_length_bounds(ByteLengthBoundsOverrides {
        min_bytes: Some(2),
        max_bytes: Some(4),
    });
    let schema = build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
        descriptors: Some(vec![
            FieldDescriptor::Bytes(b2_4),
            FieldDescriptor::Bytes(b2_4),
            FieldDescriptor::Bytes(b2_4),
        ]),
        max_encoded_bytes: Some(512),
    });
    let under_frame = build_field_frame(FieldFrameConstructorParamsOverrides {
        fields: Some(vec![
            FieldValue::Bytes(vec![1, 2]),
            FieldValue::Bytes(vec![3]),
            FieldValue::Bytes(Vec::new()),
        ]),
    });
    let over_frame = build_field_frame(FieldFrameConstructorParamsOverrides {
        fields: Some(vec![
            FieldValue::Bytes(vec![1, 2, 3, 4]),
            FieldValue::Bytes(vec![5; 5]),
            FieldValue::Bytes(vec![6; 9]),
        ]),
    });

    // Act
    let under_outcome = validate_field_frame(
        &deps,
        build_validate_field_frame_params(ValidateFieldFrameParamsOverrides {
            schema: Some(schema.clone()),
        }),
        build_validate_field_frame_payload(&under_frame, ValidateFieldFramePayloadOverrides),
    );
    let over_outcome = validate_field_frame(
        &deps,
        build_validate_field_frame_params(ValidateFieldFrameParamsOverrides {
            schema: Some(schema),
        }),
        build_validate_field_frame_payload(&over_frame, ValidateFieldFramePayloadOverrides),
    );

    // Assert
    assert_eq!(
        under_outcome,
        Err(CanonicalCodecError::FieldLengthOutOfBounds {
            index: 1,
            min_bytes: 2,
            max_bytes: 4,
            actual_bytes: 1,
        })
    );
    assert_eq!(
        over_outcome,
        Err(CanonicalCodecError::FieldLengthOutOfBounds {
            index: 1,
            min_bytes: 2,
            max_bytes: 4,
            actual_bytes: 5,
        })
    );
} // validate_field_frame_halts_at_lowest_index_bytes_length_out_of_bounds

/// Covers: XA-01@v2, CR-03, BRANCH-VALIDATE-SUCCESS
/// Contract: validate_field_frame succeeds on a 10-field all-kind frame within ByteLengthBounds and matches ValidateFieldFrameFn.
/// Arrange: 10-field schema covering every FieldDescriptor variant, matching 10-field frame, and ValidateFieldFrameFn pointers.
/// Act: invoke validate_field_frame and mock_validate_field_frame through ValidateFieldFrameFn bindings.
/// Assert: validate_field_frame returns Ok with validated_field_count 10 and mock_validate_field_frame returns Ok with validated_field_count 3.
#[test]
fn validate_field_frame_accepts_matching_all_kind_frame_and_reports_count() {
    // Arrange
    let deps = build_validate_field_frame_deps(ValidateFieldFrameDepsOverrides);
    let b3_5 = build_byte_length_bounds(ByteLengthBoundsOverrides {
        min_bytes: Some(3),
        max_bytes: Some(5),
    });
    let schema = build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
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
            FieldDescriptor::Bytes(b3_5),
        ]),
        max_encoded_bytes: Some(512),
    });
    let frame = build_field_frame(FieldFrameConstructorParamsOverrides {
        fields: Some(vec![
            FieldValue::Bool(true),
            FieldValue::Uint8(8),
            FieldValue::Uint16(16),
            FieldValue::Uint32(32),
            FieldValue::Uint64(64),
            FieldValue::Uint256([0xAA_u8; 32]),
            FieldValue::Bytes20([0xBB_u8; 20]),
            FieldValue::Bytes32([0xCC_u8; 32]),
            FieldValue::Bytes64([0xDD_u8; 64]),
            FieldValue::Bytes(vec![1, 2, 3, 4]),
        ]),
    });
    let validator_fn: ValidateFieldFrameFn = validate_field_frame;
    let mock_fn: ValidateFieldFrameFn = mock_validate_field_frame;

    // Act
    let real_outcome = validator_fn(
        &deps,
        build_validate_field_frame_params(ValidateFieldFrameParamsOverrides {
            schema: Some(schema),
        }),
        build_validate_field_frame_payload(&frame, ValidateFieldFramePayloadOverrides),
    );
    let mock_outcome = mock_fn(
        &deps,
        build_validate_field_frame_params(ValidateFieldFrameParamsOverrides::default()),
        build_validate_field_frame_payload(&frame, ValidateFieldFramePayloadOverrides),
    );

    // Assert
    assert_eq!(
        real_outcome,
        Ok(ValidateFieldFrameSuccessReturn {
            validated_field_count: 10
        })
    );
    assert_eq!(
        mock_outcome,
        Ok(ValidateFieldFrameSuccessReturn {
            validated_field_count: 3
        })
    );
} // validate_field_frame_accepts_matching_all_kind_frame_and_reports_count
