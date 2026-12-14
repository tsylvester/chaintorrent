//! Unit tests for `encode_domain_tagged_payload` and `mock_encode_domain_tagged_payload`.

#![allow(clippy::expect_used, clippy::panic)]

use std::error::Error;

use canonical_codec::field_frame::{
    ByteLengthBoundsOverrides, CanonicalCodecError, FieldDescriptor,
    FieldFrameConstructorParamsOverrides, FieldFrameSchemaConstructorParamsOverrides, FieldKind,
    FieldValue, build_byte_length_bounds, build_field_frame, build_field_frame_schema,
};

use super::{
    EncodeDomainTaggedPayload, EncodeDomainTaggedPayloadDepsOverrides, EncodeDomainTaggedPayloadFn,
    EncodeDomainTaggedPayloadParams, EncodeDomainTaggedPayloadParamsOverrides,
    EncodeDomainTaggedPayloadReturn, EncodeDomainTaggedPayloadSuccessReturn,
    RawBytesDomainPayloadOverrides, ScalarHashDomainTagConstructorParamsOverrides, ScalarHashError,
    StructuredFrameDomainPayloadOverrides, build_encode_domain_tagged_payload_deps,
    build_encode_domain_tagged_payload_params, build_raw_bytes_domain_payload,
    build_scalar_hash_domain_tag, build_structured_frame_domain_payload,
    encode_domain_tagged_payload, mock_encode_domain_tagged_payload,
};

/// Covers: CR-08, CR-10, BRANCH-ENCODE-RAW-BYTES-EXCEED-MAX
/// Contract: encode_domain_tagged_payload refuses RawBytes slices whose byte length exceeds MAX_SCALAR_HASH_PAYLOAD_BYTES ahead of outer frame serialization.
/// Arrange: built EncodeDomainTaggedPayloadDeps, default built EncodeDomainTaggedPayloadParams, and an oversized 1_048_577-byte RawBytesDomainPayload fixture.
/// Act: invoke encode_domain_tagged_payload with the oversized RawBytes payload.
/// Assert: returns Err(ScalarHashError::PayloadBytesExceedMax { max_bytes: 1_048_576, actual_bytes: 1_048_577 }).
#[test]
fn encode_domain_tagged_payload_refuses_raw_bytes_exceeding_max_payload_bytes() {
    // Arrange
    let deps = build_encode_domain_tagged_payload_deps(EncodeDomainTaggedPayloadDepsOverrides);
    let params = build_encode_domain_tagged_payload_params(
        EncodeDomainTaggedPayloadParamsOverrides::default(),
    );
    let oversized_buf = vec![0xAB_u8; 1_048_577];
    let payload = EncodeDomainTaggedPayload::RawBytes(build_raw_bytes_domain_payload(
        &oversized_buf,
        RawBytesDomainPayloadOverrides,
    ));

    // Act
    let outcome = encode_domain_tagged_payload(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(ScalarHashError::PayloadBytesExceedMax {
            max_bytes: 1_048_576,
            actual_bytes: 1_048_577,
        })
    );
} // encode_domain_tagged_payload_refuses_raw_bytes_exceeding_max_payload_bytes

/// Covers: CR-08, CR-10, BRANCH-ENCODE-RAW-BYTES-SUCCESS
/// Contract: encode_domain_tagged_payload deterministically serializes [Uint8(0x00), Bytes(domain_tag), Bytes(raw.bytes)] through FieldFrameCodec up to MAX_SCALAR_HASH_PAYLOAD_BYTES.
/// Arrange: table of built EncodeDomainTaggedPayloadParams ("ct/v1") and RawBytesDomainPayload fixtures for [0xAA, 0xBB], empty 0-byte boundary, and 1_048_576-byte max boundary; plus mock_encode_domain_tagged_payload typed as EncodeDomainTaggedPayloadFn with built default params and empty payload.
/// Act: invoke encode_domain_tagged_payload across each table row and invoke mock_encode_domain_tagged_payload.
/// Assert: each row equals its exact independent EncodeDomainTaggedPayloadSuccessReturn literal (21, 19, and 1_048_595 bytes under mode 0x00), and mock_encode_domain_tagged_payload equals its exact independent 60-byte literal.
#[test]
fn encode_domain_tagged_payload_frames_raw_bytes_deterministically_across_boundaries() {
    // Arrange
    struct Case<'a> {
        case_name: &'static str,
        branch_tag: &'static str,
        params: EncodeDomainTaggedPayloadParams,
        payload: EncodeDomainTaggedPayload<'a>,
        expected: EncodeDomainTaggedPayloadSuccessReturn,
    }
    let deps = build_encode_domain_tagged_payload_deps(EncodeDomainTaggedPayloadDepsOverrides);
    let max_raw_buf = vec![0x7E_u8; 1_048_576];
    let mut expected_max_bytes = vec![
        0x00, 0x03, 0x02, 0x00, 0x0A, 0x00, 0x00, 0x00, 0x05, b'c', b't', b'/', b'v', b'1', 0x0A,
        0x00, 0x10, 0x00, 0x00,
    ];
    expected_max_bytes.extend(std::iter::repeat_n(0x7E_u8, 1_048_576));

    let cases = [
        Case {
            case_name: "short_two_byte_raw_payload",
            branch_tag: "BRANCH-ENCODE-RAW-BYTES-SUCCESS",
            params: build_encode_domain_tagged_payload_params(
                EncodeDomainTaggedPayloadParamsOverrides {
                    domain_tag: Some(build_scalar_hash_domain_tag(
                        ScalarHashDomainTagConstructorParamsOverrides {
                            tag: Some(String::from("ct/v1")),
                        },
                    )),
                },
            ),
            payload: EncodeDomainTaggedPayload::RawBytes(build_raw_bytes_domain_payload(
                &[0xAA_u8, 0xBB_u8],
                RawBytesDomainPayloadOverrides,
            )),
            expected: EncodeDomainTaggedPayloadSuccessReturn {
                framed_bytes: vec![
                    0x00, 0x03, 0x02, 0x00, 0x0A, 0x00, 0x00, 0x00, 0x05, b'c', b't', b'/', b'v',
                    b'1', 0x0A, 0x00, 0x00, 0x00, 0x02, 0xAA, 0xBB,
                ],
            },
        },
        Case {
            case_name: "empty_zero_byte_raw_boundary",
            branch_tag: "BRANCH-ENCODE-RAW-BYTES-SUCCESS",
            params: build_encode_domain_tagged_payload_params(
                EncodeDomainTaggedPayloadParamsOverrides {
                    domain_tag: Some(build_scalar_hash_domain_tag(
                        ScalarHashDomainTagConstructorParamsOverrides {
                            tag: Some(String::from("ct/v1")),
                        },
                    )),
                },
            ),
            payload: EncodeDomainTaggedPayload::RawBytes(build_raw_bytes_domain_payload(
                &[],
                RawBytesDomainPayloadOverrides,
            )),
            expected: EncodeDomainTaggedPayloadSuccessReturn {
                framed_bytes: vec![
                    0x00, 0x03, 0x02, 0x00, 0x0A, 0x00, 0x00, 0x00, 0x05, b'c', b't', b'/', b'v',
                    b'1', 0x0A, 0x00, 0x00, 0x00, 0x00,
                ],
            },
        },
        Case {
            case_name: "exact_max_1_048_576_byte_raw_boundary",
            branch_tag: "BRANCH-ENCODE-RAW-BYTES-SUCCESS",
            params: build_encode_domain_tagged_payload_params(
                EncodeDomainTaggedPayloadParamsOverrides {
                    domain_tag: Some(build_scalar_hash_domain_tag(
                        ScalarHashDomainTagConstructorParamsOverrides {
                            tag: Some(String::from("ct/v1")),
                        },
                    )),
                },
            ),
            payload: EncodeDomainTaggedPayload::RawBytes(build_raw_bytes_domain_payload(
                &max_raw_buf,
                RawBytesDomainPayloadOverrides,
            )),
            expected: EncodeDomainTaggedPayloadSuccessReturn {
                framed_bytes: expected_max_bytes,
            },
        },
    ];
    let mock_fn: EncodeDomainTaggedPayloadFn = mock_encode_domain_tagged_payload;
    let mock_params = build_encode_domain_tagged_payload_params(
        EncodeDomainTaggedPayloadParamsOverrides::default(),
    );
    let mock_payload = EncodeDomainTaggedPayload::RawBytes(build_raw_bytes_domain_payload(
        &[],
        RawBytesDomainPayloadOverrides,
    ));
    let mut expected_mock_bytes = vec![0x00, 0x03, 0x02, 0x00, 0x0A, 0x00, 0x00, 0x00, 0x2A];
    expected_mock_bytes.extend_from_slice(b"chaintorrent/scalar-hash/default-domain/v1");
    expected_mock_bytes.extend_from_slice(&[0x0A, 0x00, 0x00, 0x00, 0x04, 0xCA, 0xFE, 0xBA, 0xBE]);

    // Act
    let outcomes: Vec<(
        &'static str,
        &'static str,
        EncodeDomainTaggedPayloadReturn,
        EncodeDomainTaggedPayloadSuccessReturn,
    )> = cases
        .into_iter()
        .map(|case| {
            let outcome = encode_domain_tagged_payload(&deps, case.params, case.payload);
            (case.case_name, case.branch_tag, outcome, case.expected)
        })
        .collect();
    let mock_outcome = mock_fn(&deps, mock_params, mock_payload);

    // Assert
    for (case_name, branch_tag, outcome, expected) in outcomes {
        assert_eq!(outcome, Ok(expected), "{case_name} ({branch_tag})");
    }
    assert_eq!(
        mock_outcome,
        Ok(EncodeDomainTaggedPayloadSuccessReturn {
            framed_bytes: expected_mock_bytes,
        })
    );
} // encode_domain_tagged_payload_frames_raw_bytes_deterministically_across_boundaries

/// Covers: CR-08, CR-10, BRANCH-ENCODE-STRUCTURED-FRAME-SCHEMA-REFUSAL
/// Contract: encode_domain_tagged_payload propagates inner FieldFrameCodec::encode_frame schema refusals unchanged inside ScalarHashError::CanonicalCodec with recoverable Error::source.
/// Arrange: table of built EncodeDomainTaggedPayloadParams and StructuredFrameDomainPayload fixtures covering field-count mismatch, lowest-index FieldKind mismatch, lowest-index ByteLengthBounds violation, and inner schema max_encoded_bytes overflow.
/// Act: invoke encode_domain_tagged_payload with each row's built StructuredFrame payload.
/// Assert: each row returns Err(ScalarHashError::CanonicalCodec(expected_codec_error)) and Error::source downcasts by reference to the exact CanonicalCodecError.
#[test]
fn encode_domain_tagged_payload_propagates_structured_frame_schema_refusals_unchanged() {
    // Arrange
    struct Case<'a> {
        case_name: &'static str,
        branch_tag: &'static str,
        params: EncodeDomainTaggedPayloadParams,
        payload: EncodeDomainTaggedPayload<'a>,
        expected_codec_error: CanonicalCodecError,
    }
    let deps = build_encode_domain_tagged_payload_deps(EncodeDomainTaggedPayloadDepsOverrides);
    let b2_4 = build_byte_length_bounds(ByteLengthBoundsOverrides {
        min_bytes: Some(2),
        max_bytes: Some(4),
    });
    let count_mismatch_schema =
        build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
            descriptors: Some(vec![FieldDescriptor::Bool, FieldDescriptor::Uint64]),
            max_encoded_bytes: Some(128),
        });
    let count_mismatch_frame = build_field_frame(FieldFrameConstructorParamsOverrides {
        fields: Some(vec![FieldValue::Bool(true)]),
    });
    let kind_mismatch_schema =
        build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
            descriptors: Some(vec![
                FieldDescriptor::Bool,
                FieldDescriptor::Uint32,
                FieldDescriptor::Uint64,
            ]),
            max_encoded_bytes: Some(128),
        });
    let kind_mismatch_frame = build_field_frame(FieldFrameConstructorParamsOverrides {
        fields: Some(vec![
            FieldValue::Bool(false),
            FieldValue::Bool(true),
            FieldValue::Bool(false),
        ]),
    });
    let bounds_violation_schema =
        build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
            descriptors: Some(vec![
                FieldDescriptor::Bool,
                FieldDescriptor::Bytes(b2_4),
                FieldDescriptor::Bytes(b2_4),
            ]),
            max_encoded_bytes: Some(128),
        });
    let bounds_violation_frame = build_field_frame(FieldFrameConstructorParamsOverrides {
        fields: Some(vec![
            FieldValue::Bool(true),
            FieldValue::Bytes(vec![0x01_u8]),
            FieldValue::Bytes(vec![0x02_u8; 9]),
        ]),
    });
    let limit_exceeded_schema =
        build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
            descriptors: Some(vec![FieldDescriptor::Bytes32]),
            max_encoded_bytes: Some(16),
        });
    let limit_exceeded_frame = build_field_frame(FieldFrameConstructorParamsOverrides {
        fields: Some(vec![FieldValue::Bytes32([0x44_u8; 32])]),
    });

    let cases = [
        Case {
            case_name: "inner_field_count_mismatch",
            branch_tag: "BRANCH-ENCODE-STRUCTURED-FRAME-SCHEMA-REFUSAL",
            params: build_encode_domain_tagged_payload_params(
                EncodeDomainTaggedPayloadParamsOverrides::default(),
            ),
            payload: EncodeDomainTaggedPayload::StructuredFrame(
                build_structured_frame_domain_payload(
                    &count_mismatch_schema,
                    &count_mismatch_frame,
                    StructuredFrameDomainPayloadOverrides,
                ),
            ),
            expected_codec_error: CanonicalCodecError::FieldCountMismatch {
                expected_fields: 2,
                actual_fields: 1,
            },
        },
        Case {
            case_name: "inner_lowest_index_kind_mismatch",
            branch_tag: "BRANCH-ENCODE-STRUCTURED-FRAME-SCHEMA-REFUSAL",
            params: build_encode_domain_tagged_payload_params(
                EncodeDomainTaggedPayloadParamsOverrides::default(),
            ),
            payload: EncodeDomainTaggedPayload::StructuredFrame(
                build_structured_frame_domain_payload(
                    &kind_mismatch_schema,
                    &kind_mismatch_frame,
                    StructuredFrameDomainPayloadOverrides,
                ),
            ),
            expected_codec_error: CanonicalCodecError::FieldKindMismatch {
                index: 1,
                expected_kind: FieldKind::Uint32,
                actual_kind: FieldKind::Bool,
            },
        },
        Case {
            case_name: "inner_lowest_index_byte_bounds_violation",
            branch_tag: "BRANCH-ENCODE-STRUCTURED-FRAME-SCHEMA-REFUSAL",
            params: build_encode_domain_tagged_payload_params(
                EncodeDomainTaggedPayloadParamsOverrides::default(),
            ),
            payload: EncodeDomainTaggedPayload::StructuredFrame(
                build_structured_frame_domain_payload(
                    &bounds_violation_schema,
                    &bounds_violation_frame,
                    StructuredFrameDomainPayloadOverrides,
                ),
            ),
            expected_codec_error: CanonicalCodecError::FieldLengthOutOfBounds {
                index: 1,
                min_bytes: 2,
                max_bytes: 4,
                actual_bytes: 1,
            },
        },
        Case {
            case_name: "inner_encoded_byte_limit_exceeded",
            branch_tag: "BRANCH-ENCODE-STRUCTURED-FRAME-SCHEMA-REFUSAL",
            params: build_encode_domain_tagged_payload_params(
                EncodeDomainTaggedPayloadParamsOverrides::default(),
            ),
            payload: EncodeDomainTaggedPayload::StructuredFrame(
                build_structured_frame_domain_payload(
                    &limit_exceeded_schema,
                    &limit_exceeded_frame,
                    StructuredFrameDomainPayloadOverrides,
                ),
            ),
            expected_codec_error: CanonicalCodecError::EncodedFrameExceedsLimit {
                max_encoded_bytes: 16,
                actual_bytes: 35,
            },
        },
    ];

    // Act
    let outcomes: Vec<(
        &'static str,
        &'static str,
        EncodeDomainTaggedPayloadReturn,
        CanonicalCodecError,
    )> = cases
        .into_iter()
        .map(|case| {
            let outcome = encode_domain_tagged_payload(&deps, case.params, case.payload);
            (
                case.case_name,
                case.branch_tag,
                outcome,
                case.expected_codec_error,
            )
        })
        .collect();

    // Assert
    for (case_name, branch_tag, outcome, expected_codec_error) in outcomes {
        let err = outcome.expect_err("non-conforming structured frame must fail");
        let downcast = err
            .source()
            .and_then(|src| src.downcast_ref::<CanonicalCodecError>());
        assert_eq!(
            downcast,
            Some(&expected_codec_error),
            "{case_name} ({branch_tag})"
        );
        assert_eq!(
            err,
            ScalarHashError::CanonicalCodec(expected_codec_error),
            "{case_name} ({branch_tag})"
        );
    }
} // encode_domain_tagged_payload_propagates_structured_frame_schema_refusals_unchanged

/// Covers: CR-08, CR-10, BRANCH-ENCODE-STRUCTURED-FRAME-EXCEEDS-MAX
/// Contract: encode_domain_tagged_payload refuses a schema-valid structured frame whose serialized inner FieldFrameCodec byte length exceeds MAX_SCALAR_HASH_PAYLOAD_BYTES.
/// Arrange: 1-field Bytes schema with max_encoded_bytes 2_097_152 and a built StructuredFrameDomainPayload carrying 1_048_570 bytes (inner serialized length 2 + 1 + 4 + 1_048_570 = 1_048_577).
/// Act: invoke encode_domain_tagged_payload with the oversized StructuredFrame payload.
/// Assert: returns Err(ScalarHashError::PayloadBytesExceedMax { max_bytes: 1_048_576, actual_bytes: 1_048_577 }).
#[test]
fn encode_domain_tagged_payload_refuses_structured_frame_whose_serialized_bytes_exceed_max() {
    // Arrange
    let deps = build_encode_domain_tagged_payload_deps(EncodeDomainTaggedPayloadDepsOverrides);
    let params = build_encode_domain_tagged_payload_params(
        EncodeDomainTaggedPayloadParamsOverrides::default(),
    );
    let schema = build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
        descriptors: Some(vec![FieldDescriptor::Bytes(build_byte_length_bounds(
            ByteLengthBoundsOverrides {
                min_bytes: Some(0),
                max_bytes: Some(1_048_576),
            },
        ))]),
        max_encoded_bytes: Some(2_097_152),
    });
    let frame = build_field_frame(FieldFrameConstructorParamsOverrides {
        fields: Some(vec![FieldValue::Bytes(vec![0x55_u8; 1_048_570])]),
    });
    let payload =
        EncodeDomainTaggedPayload::StructuredFrame(build_structured_frame_domain_payload(
            &schema,
            &frame,
            StructuredFrameDomainPayloadOverrides,
        ));

    // Act
    let outcome = encode_domain_tagged_payload(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(ScalarHashError::PayloadBytesExceedMax {
            max_bytes: 1_048_576,
            actual_bytes: 1_048_577,
        })
    );
} // encode_domain_tagged_payload_refuses_structured_frame_whose_serialized_bytes_exceed_max

/// Covers: CR-08, CR-10, BRANCH-ENCODE-STRUCTURED-FRAME-SUCCESS
/// Contract: encode_domain_tagged_payload wraps serialized inner FieldFrame bytes under DOMAIN_PAYLOAD_MODE_STRUCTURED_FRAME (0x01), accepts exact 1_048_576-byte inner serialized frames, and separates structured frames from raw bytes equal to the inner encoding.
/// Arrange: built StructuredFrameDomainPayload over 2-field schema [Bool, Uint16] with frame [Bool(true), Uint16(0x1234)] under domain "ct/v1", built RawBytesDomainPayload over [0x00, 0x02, 0x01, 0x01, 0x03, 0x12, 0x34] identical to that inner encoding, and a max-boundary StructuredFrameDomainPayload serializing to 1_048_576 inner bytes.
/// Act: invoke encode_domain_tagged_payload on the 2-field structured frame, the identical raw inner bytes, and the 1_048_576-byte boundary structured frame.
/// Assert: structured encoding equals exact independent 26-byte wire literal with mode 0x01, raw encoding carries mode 0x00 and differs from structured encoding, and exact 1_048_576-byte inner serialization succeeds with 1_048_595 outer bytes.
#[test]
fn encode_domain_tagged_payload_frames_structured_frames_and_separates_from_identical_raw_bytes() {
    // Arrange
    let deps = build_encode_domain_tagged_payload_deps(EncodeDomainTaggedPayloadDepsOverrides);
    let schema = build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
        descriptors: Some(vec![FieldDescriptor::Bool, FieldDescriptor::Uint16]),
        max_encoded_bytes: Some(64),
    });
    let frame = build_field_frame(FieldFrameConstructorParamsOverrides {
        fields: Some(vec![FieldValue::Bool(true), FieldValue::Uint16(0x1234)]),
    });
    let identical_inner_raw: [u8; 7] = [0x00, 0x02, 0x01, 0x01, 0x03, 0x12, 0x34];
    let structured_params =
        build_encode_domain_tagged_payload_params(EncodeDomainTaggedPayloadParamsOverrides {
            domain_tag: Some(build_scalar_hash_domain_tag(
                ScalarHashDomainTagConstructorParamsOverrides {
                    tag: Some(String::from("ct/v1")),
                },
            )),
        });
    let structured_payload =
        EncodeDomainTaggedPayload::StructuredFrame(build_structured_frame_domain_payload(
            &schema,
            &frame,
            StructuredFrameDomainPayloadOverrides,
        ));
    let raw_params =
        build_encode_domain_tagged_payload_params(EncodeDomainTaggedPayloadParamsOverrides {
            domain_tag: Some(build_scalar_hash_domain_tag(
                ScalarHashDomainTagConstructorParamsOverrides {
                    tag: Some(String::from("ct/v1")),
                },
            )),
        });
    let raw_payload = EncodeDomainTaggedPayload::RawBytes(build_raw_bytes_domain_payload(
        &identical_inner_raw,
        RawBytesDomainPayloadOverrides,
    ));

    let boundary_schema = build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
        descriptors: Some(vec![FieldDescriptor::Bytes(build_byte_length_bounds(
            ByteLengthBoundsOverrides {
                min_bytes: Some(0),
                max_bytes: Some(1_048_576),
            },
        ))]),
        max_encoded_bytes: Some(2_097_152),
    });
    let boundary_frame = build_field_frame(FieldFrameConstructorParamsOverrides {
        fields: Some(vec![FieldValue::Bytes(vec![0x3C_u8; 1_048_569])]),
    });
    let boundary_params =
        build_encode_domain_tagged_payload_params(EncodeDomainTaggedPayloadParamsOverrides {
            domain_tag: Some(build_scalar_hash_domain_tag(
                ScalarHashDomainTagConstructorParamsOverrides {
                    tag: Some(String::from("ct/v1")),
                },
            )),
        });
    let boundary_payload =
        EncodeDomainTaggedPayload::StructuredFrame(build_structured_frame_domain_payload(
            &boundary_schema,
            &boundary_frame,
            StructuredFrameDomainPayloadOverrides,
        ));

    // Act
    let structured_outcome =
        encode_domain_tagged_payload(&deps, structured_params, structured_payload);
    let raw_outcome = encode_domain_tagged_payload(&deps, raw_params, raw_payload);
    let boundary_outcome = encode_domain_tagged_payload(&deps, boundary_params, boundary_payload);

    // Assert
    let expected_structured_bytes = vec![
        0x00, 0x03, 0x02, 0x01, 0x0A, 0x00, 0x00, 0x00, 0x05, b'c', b't', b'/', b'v', b'1', 0x0A,
        0x00, 0x00, 0x00, 0x07, 0x00, 0x02, 0x01, 0x01, 0x03, 0x12, 0x34,
    ];
    let raw_encoded = raw_outcome.expect("raw bytes identical to inner frame must encode");
    let boundary_encoded =
        boundary_outcome.expect("exact 1_048_576-byte serialized inner frame must succeed");
    assert_eq!(
        structured_outcome,
        Ok(EncodeDomainTaggedPayloadSuccessReturn {
            framed_bytes: expected_structured_bytes.clone(),
        })
    );
    assert_eq!(raw_encoded.framed_bytes[3], 0x00_u8);
    assert_ne!(expected_structured_bytes, raw_encoded.framed_bytes);
    assert_eq!(boundary_encoded.framed_bytes.len(), 1_048_595);
} // encode_domain_tagged_payload_frames_structured_frames_and_separates_from_identical_raw_bytes
