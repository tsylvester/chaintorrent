//! Unit and contract-runner tests for `arb_field_frame_for_schema`, `arb_malformed_frame_bytes`, and
//! `run_canonical_word_codec_conformance`.

#![allow(clippy::expect_used, clippy::panic)]

use std::sync::atomic::{AtomicU8, Ordering};

use proptest::test_runner::{Config, RngAlgorithm, TestCaseError, TestRng, TestRunner};

use super::{
    ByteLengthBoundsOverrides, CodecConformanceDepsOverrides, CodecConformanceError,
    CodecConformanceParamsOverrides, CodecConformancePayloadOverrides,
    CodecConformanceRefusalCheck, CodecConformanceRegressionCaseOverrides,
    CodecConformanceSuccessReturn, DecodeFrameParams, DecodeFrameParamsOverrides,
    DecodeFramePayload, DecodeFramePayloadOverrides, DecodeFrameReturn,
    DecodeFrameSuccessReturnOverrides, EncodeFrameParams, EncodeFramePayload, EncodeFrameReturn,
    EncodeFrameSuccessReturn, FieldDescriptor, FieldFrameCodec,
    FieldFrameCodecConstructorParamsOverrides, FieldFrameConstructorParamsOverrides,
    FieldFrameSchemaConstructorParamsOverrides, FieldValue, ICanonicalWordCodec,
    MalformedFrameStrategyParamsOverrides, ValidateFieldFrameDepsOverrides,
    ValidateFieldFrameParamsOverrides, ValidateFieldFramePayloadOverrides,
    ValidateFieldFrameSuccessReturn, arb_field_frame_for_schema, arb_malformed_frame_bytes,
    build_byte_length_bounds, build_codec_conformance_deps, build_codec_conformance_params,
    build_codec_conformance_payload, build_codec_conformance_regression_case,
    build_decode_frame_params, build_decode_frame_payload, build_decode_frame_success_return,
    build_field_frame, build_field_frame_codec, build_field_frame_schema,
    build_malformed_frame_strategy_params, build_validate_field_frame_deps,
    build_validate_field_frame_params, build_validate_field_frame_payload,
    run_canonical_word_codec_conformance, validate_field_frame,
};

const TEST_PROPTEST_SEED: [u8; 32] = [0x37_u8; 32];

struct NonDeterministicCodec {
    inner: FieldFrameCodec,
    counter: AtomicU8,
}

impl ICanonicalWordCodec for NonDeterministicCodec {
    fn encode_frame(
        &self,
        params: EncodeFrameParams,
        payload: EncodeFramePayload<'_>,
    ) -> EncodeFrameReturn {
        let mut out = self.inner.encode_frame(params, payload)?;
        if self.counter.fetch_add(1, Ordering::SeqCst) % 2 == 1 {
            out.bytes.push(0x00);
        }
        Ok(EncodeFrameSuccessReturn { bytes: out.bytes })
    }

    fn decode_frame(
        &self,
        params: DecodeFrameParams,
        payload: DecodeFramePayload<'_>,
    ) -> DecodeFrameReturn {
        self.inner.decode_frame(params, payload)
    }
}

struct LaxTrailingBytesCodec {
    inner: FieldFrameCodec,
}

impl ICanonicalWordCodec for LaxTrailingBytesCodec {
    fn encode_frame(
        &self,
        params: EncodeFrameParams,
        payload: EncodeFramePayload<'_>,
    ) -> EncodeFrameReturn {
        self.inner.encode_frame(params, payload)
    }

    fn decode_frame(
        &self,
        params: DecodeFrameParams,
        payload: DecodeFramePayload<'_>,
    ) -> DecodeFrameReturn {
        if payload.bytes.len() == 36 && payload.bytes.ends_with(&[0_u8; 32]) {
            return Ok(build_decode_frame_success_return(
                DecodeFrameSuccessReturnOverrides {
                    frame: Some(
                        self.inner
                            .decode_frame(
                                params,
                                DecodeFramePayload {
                                    bytes: &payload.bytes[..4],
                                },
                            )?
                            .frame,
                    ),
                },
            ));
        }
        self.inner.decode_frame(params, payload)
    }
}

/// Covers: XA-01, CR-03, CR-09, BRANCH-PROPTEST-VALID-FRAME-STRATEGY
/// Contract: arb_field_frame_for_schema emits valid FieldFrame samples across all ten FieldDescriptor variants that pass validate_field_frame.
/// Arrange: 10-field schema covering every FieldDescriptor variant with Bytes bounded to 2..=12, and a seeded TestRunner with failure_persistence None.
/// Act: draw 48 proptest samples from arb_field_frame_for_schema(&schema) and run validate_field_frame on each.
/// Assert: runner completes Ok(()) with every sample returning Ok(ValidateFieldFrameSuccessReturn { validated_field_count: 10 }) and index 9 carrying FieldValue::Bytes within 2..=12.
#[test]
fn arb_field_frame_for_schema_emits_valid_schema_conforming_frames_across_all_ten_kinds() {
    // Arrange
    let bounds = build_byte_length_bounds(ByteLengthBoundsOverrides {
        min_bytes: Some(2),
        max_bytes: Some(12),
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
            FieldDescriptor::Bytes(bounds),
        ]),
        max_encoded_bytes: Some(1024),
    });
    let deps = build_validate_field_frame_deps(ValidateFieldFrameDepsOverrides);
    let strategy = arb_field_frame_for_schema(&schema);
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 48,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &TEST_PROPTEST_SEED),
    );

    // Act
    let run_outcome = runner.run(&strategy, |frame| {
        let validation = validate_field_frame(
            &deps,
            build_validate_field_frame_params(ValidateFieldFrameParamsOverrides {
                schema: Some(schema.clone()),
            }),
            build_validate_field_frame_payload(&frame, ValidateFieldFramePayloadOverrides),
        );
        if validation
            != Ok(ValidateFieldFrameSuccessReturn {
                validated_field_count: 10,
            })
        {
            return Err(TestCaseError::fail(
                "generated frame did not validate with validated_field_count 10",
            ));
        }
        if let FieldValue::Bytes(bytes) = &frame.fields()[9] {
            if bytes.len() < 2 || bytes.len() > 12 {
                return Err(TestCaseError::fail(
                    "generated Bytes length fell outside 2..=12",
                ));
            }
        } else {
            return Err(TestCaseError::fail(
                "index 9 did not carry FieldValue::Bytes",
            ));
        }
        Ok(())
    });

    // Assert
    assert_eq!(run_outcome, Ok(()));
} // arb_field_frame_for_schema_emits_valid_schema_conforming_frames_across_all_ten_kinds

/// Covers: CR-04, CR-09, BRANCH-PROPTEST-MALFORMED-BYTES-STRATEGY
/// Contract: arb_malformed_frame_bytes emits shrinking corrupt wire vectors that are always refused by FieldFrameCodec::decode_frame.
/// Arrange: default MalformedFrameStrategyParams (3-field Bool, Uint64, Bytes schema + canonical bytes) and FieldFrameCodec.
/// Act: draw 96 proptest samples from arb_malformed_frame_bytes and pass each to FieldFrameCodec::decode_frame.
/// Assert: every generated malformed byte vector is refused with Err(CanonicalCodecError).
#[test]
fn arb_malformed_frame_bytes_emits_shrinking_corrupt_vectors_always_refused_by_decode_frame() {
    // Arrange
    let codec = build_field_frame_codec(FieldFrameCodecConstructorParamsOverrides);
    let strategy_params =
        build_malformed_frame_strategy_params(MalformedFrameStrategyParamsOverrides::default());
    let schema = strategy_params.schema.clone();
    let strategy = arb_malformed_frame_bytes(strategy_params);
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 96,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &TEST_PROPTEST_SEED),
    );

    // Act
    let run_outcome = runner.run(&strategy, |corrupt_bytes| {
        let decoded = codec.decode_frame(
            build_decode_frame_params(DecodeFrameParamsOverrides {
                schema: Some(schema.clone()),
            }),
            build_decode_frame_payload(&corrupt_bytes, DecodeFramePayloadOverrides),
        );
        if decoded.is_ok() {
            return Err(TestCaseError::fail(
                "malformed wire bytes unexpectedly decoded Ok",
            ));
        }
        Ok(())
    });

    // Assert
    assert!(run_outcome.is_ok());
} // arb_malformed_frame_bytes_emits_shrinking_corrupt_vectors_always_refused_by_decode_frame

/// Covers: XA-01, CR-04, CR-09, BRANCH-CONFORMANCE-VIOLATION
/// Contract: run_canonical_word_codec_conformance halts with Err(CodecConformanceError) when a codec violates determinism or refusal checks.
/// Arrange: NonDeterministicCodec over a 1-field Bool(false) regression case and LaxTrailingBytesCodec (accepting 32 trailing zero bytes).
/// Act: invoke run_canonical_word_codec_conformance on both defective codecs.
/// Assert: NonDeterministicCodec fails with exact NonDeterministicReencode bytes and LaxTrailingBytesCodec fails with RefusalContractViolated(DecodeTrailingBytes32).
#[test]
fn run_canonical_word_codec_conformance_detects_round_trip_determinism_and_refusal_violations() {
    // Arrange
    let non_det = NonDeterministicCodec {
        inner: build_field_frame_codec(FieldFrameCodecConstructorParamsOverrides),
        counter: AtomicU8::new(0),
    };
    let bool_schema = build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
        descriptors: Some(vec![FieldDescriptor::Bool]),
        max_encoded_bytes: Some(64),
    });
    let bool_regression =
        build_codec_conformance_regression_case(CodecConformanceRegressionCaseOverrides {
            schema: Some(bool_schema.clone()),
            frame: Some(build_field_frame(FieldFrameConstructorParamsOverrides {
                fields: Some(vec![FieldValue::Bool(false)]),
            })),
        });
    let non_det_payload = build_codec_conformance_payload(CodecConformancePayloadOverrides {
        schemas: Some(vec![bool_schema]),
        regression_cases: Some(vec![bool_regression]),
    });
    let lax_trailing = LaxTrailingBytesCodec {
        inner: build_field_frame_codec(FieldFrameCodecConstructorParamsOverrides),
    };
    let params = build_codec_conformance_params(CodecConformanceParamsOverrides {
        proptest_cases: Some(8),
        seed: None,
    });

    // Act
    let non_det_outcome = run_canonical_word_codec_conformance(
        &build_codec_conformance_deps(&non_det, CodecConformanceDepsOverrides),
        params,
        non_det_payload,
    );
    let lax_outcome = run_canonical_word_codec_conformance(
        &build_codec_conformance_deps(&lax_trailing, CodecConformanceDepsOverrides),
        params,
        build_codec_conformance_payload(CodecConformancePayloadOverrides::default()),
    );

    // Assert
    assert_eq!(
        non_det_outcome,
        Err(CodecConformanceError::NonDeterministicReencode {
            first_bytes: vec![0x00, 0x01, 0x01, 0x00],
            second_bytes: vec![0x00, 0x01, 0x01, 0x00, 0x00],
        })
    );
    assert_eq!(
        lax_outcome,
        Err(CodecConformanceError::RefusalContractViolated {
            check: CodecConformanceRefusalCheck::DecodeTrailingBytes32,
            actual_error: None,
        })
    );
} // run_canonical_word_codec_conformance_detects_round_trip_determinism_and_refusal_violations

/// Covers: XA-01, CR-03, CR-04, CR-09, BRANCH-CONFORMANCE-SUCCESS
/// Contract: run_canonical_word_codec_conformance succeeds on FieldFrameCodec across persisted regressions, boundary extremes, refusals, and proptest samples.
/// Arrange: FieldFrameCodec, default CodecConformancePayload (2 schemas + 4 persisted regressions), and proptest_cases 24.
/// Act: invoke run_canonical_word_codec_conformance.
/// Assert: returns Ok(CodecConformanceSuccessReturn { cases_verified: 65 }) (4 regressions + 4 boundary extremes + 9 refusals + 48 proptest samples).
#[test]
fn run_canonical_word_codec_conformance_verifies_field_frame_codec_with_persisted_regressions() {
    // Arrange
    let codec = build_field_frame_codec(FieldFrameCodecConstructorParamsOverrides);
    let deps = build_codec_conformance_deps(&codec, CodecConformanceDepsOverrides);
    let params = build_codec_conformance_params(CodecConformanceParamsOverrides {
        proptest_cases: Some(24),
        seed: None,
    });
    let payload = build_codec_conformance_payload(CodecConformancePayloadOverrides::default());

    // Act
    let outcome = run_canonical_word_codec_conformance(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Ok(CodecConformanceSuccessReturn { cases_verified: 65 })
    );
} // run_canonical_word_codec_conformance_verifies_field_frame_codec_with_persisted_regressions
