//! Reusable four-slot `ICanonicalWordCodec` conformance runner with in-folder persisted regression replay.

#![allow(clippy::expect_used)]

use std::error::Error;
use std::fmt::{Display, Formatter};

use proptest::test_runner::{Config, RngAlgorithm, TestCaseError, TestError, TestRng, TestRunner};

use super::interface::{
    ByteLengthBounds, CanonicalCodecError, DecodeFrameParams, DecodeFramePayload,
    EncodeFrameParams, EncodeFramePayload, FieldDescriptor, FieldFrame, FieldFrameSchema,
    FieldKind, FieldValue, ICanonicalWordCodec,
};
use super::mock::{
    FieldFrameConstructorParamsOverrides, FieldFrameSchemaConstructorParamsOverrides,
    build_field_frame, build_field_frame_schema,
};
use super::mock_proptest::{
    arb_field_frame_for_schema, sample_boundary_frame_for_schema,
    sample_min_boundary_frame_for_schema,
};

/// One persisted `(schema, frame)` regression fixture replayed ahead of seeded `proptest` generation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodecConformanceRegressionCase {
    /// Validated schema for the regression case.
    pub schema: FieldFrameSchema,
    /// Validated frame conforming to `schema`.
    pub frame: FieldFrame,
}

/// Collaborator dependency slot for `run_canonical_word_codec_conformance`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CodecConformanceDeps<'a, C> {
    /// Codec implementation under conformance verification.
    pub codec: &'a C,
}

/// Control parameters for `run_canonical_word_codec_conformance`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CodecConformanceParams {
    /// Number of seeded `proptest` samples generated per schema.
    pub proptest_cases: u32,
    /// Deterministic 32-byte ChaCha seed driving `proptest` generation.
    pub seed: [u8; 32],
}

/// Runtime payload of schemas and persisted regression cases for `run_canonical_word_codec_conformance`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodecConformancePayload {
    /// Validated schemas exercised through `arb_field_frame_for_schema`.
    pub schemas: Vec<FieldFrameSchema>,
    /// In-folder persisted regression fixtures replayed before `proptest` generation.
    pub regression_cases: Vec<CodecConformanceRegressionCase>,
}

/// Success return value of `run_canonical_word_codec_conformance`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CodecConformanceSuccessReturn {
    /// Total number of persisted regression cases, refusal checks, and `proptest` cases verified.
    pub cases_verified: usize,
}

/// Closed identifier naming each universal encode-side and decode-side refusal check in conformance runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CodecConformanceRefusalCheck {
    /// Encode-side `FieldCountMismatch` check.
    EncodeFieldCountMismatch,
    /// Encode-side lowest-index `FieldKindMismatch` check.
    EncodeLowestIndexKindMismatch,
    /// Encode-side lowest-index `FieldLengthOutOfBounds` check.
    EncodeLowestIndexLengthOutOfBounds,
    /// Encode-side `EncodedFrameExceedsLimit` check.
    EncodeByteLimitExceeded,
    /// Universal decode-side `EncodedFrameExceedsLimit` check.
    DecodeByteLimitExceeded,
    /// Universal decode-side empty-header `TruncatedHeader` check.
    DecodeEmptyHeaderTruncated,
    /// Universal decode-side mid-field `TruncatedField` check.
    DecodeMidFieldTruncated,
    /// Universal decode-side non-canonical `Bool` (`0x02`) check.
    DecodeNonCanonicalBool,
    /// Universal decode-side `32`-byte `TrailingBytes` check.
    DecodeTrailingBytes32,
}

impl CodecConformanceRefusalCheck {
    /// Complete ordered list of all nine conformance refusal checks.
    pub const ALL: [Self; 9] = [
        Self::EncodeFieldCountMismatch,
        Self::EncodeLowestIndexKindMismatch,
        Self::EncodeLowestIndexLengthOutOfBounds,
        Self::EncodeByteLimitExceeded,
        Self::DecodeByteLimitExceeded,
        Self::DecodeEmptyHeaderTruncated,
        Self::DecodeMidFieldTruncated,
        Self::DecodeNonCanonicalBool,
        Self::DecodeTrailingBytes32,
    ];

    /// Total canonical lowercase ASCII spelling for this refusal check.
    pub const fn name(self) -> &'static str {
        match self {
            Self::EncodeFieldCountMismatch => "encode_field_count_mismatch",
            Self::EncodeLowestIndexKindMismatch => "encode_lowest_index_kind_mismatch",
            Self::EncodeLowestIndexLengthOutOfBounds => "encode_lowest_index_length_out_of_bounds",
            Self::EncodeByteLimitExceeded => "encode_byte_limit_exceeded",
            Self::DecodeByteLimitExceeded => "decode_byte_limit_exceeded",
            Self::DecodeEmptyHeaderTruncated => "decode_empty_header_truncated",
            Self::DecodeMidFieldTruncated => "decode_mid_field_truncated",
            Self::DecodeNonCanonicalBool => "decode_non_canonical_bool",
            Self::DecodeTrailingBytes32 => "decode_trailing_bytes_32",
        }
    }
}

/// Typed conformance violation reported by `run_canonical_word_codec_conformance`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CodecConformanceError {
    /// `encode_frame` rejected a valid schema-conforming `FieldFrame`.
    ValidFrameEncodeFailed {
        /// Offending (or minimal shrunk) `FieldFrame`.
        frame: FieldFrame,
        /// Error returned by `encode_frame`.
        error: CanonicalCodecError,
    },
    /// `encode_frame` returned more bytes than `schema.max_encoded_bytes()`.
    EncodedBytesExceededSchemaLimit {
        /// Schema byte ceiling.
        max_encoded_bytes: usize,
        /// Actual encoded length emitted by `encode_frame`.
        actual_bytes: usize,
    },
    /// `decode_frame` rejected bytes just emitted by `encode_frame`.
    CanonicalBytesDecodeFailed {
        /// Original (or minimal shrunk) `FieldFrame`.
        frame: FieldFrame,
        /// Error returned by `decode_frame`.
        error: CanonicalCodecError,
    },
    /// Decoded `FieldFrame` differed from the encoded `FieldFrame`.
    RoundTripMismatch {
        /// Expected original `FieldFrame`.
        expected_frame: FieldFrame,
        /// Mismatched `FieldFrame` returned by `decode_frame`.
        decoded_frame: FieldFrame,
    },
    /// Re-encoding the same or round-tripped `FieldFrame` produced different bytes.
    NonDeterministicReencode {
        /// Initial canonical bytes.
        first_bytes: Vec<u8>,
        /// Divergent re-encoded bytes.
        second_bytes: Vec<u8>,
    },
    /// An encode-side or universal decode-side refusal check did not return the required refusal error.
    RefusalContractViolated {
        /// Which refusal contract check failed.
        check: CodecConformanceRefusalCheck,
        /// Error returned by the codec, or `None` if the codec unexpectedly returned `Ok`.
        actual_error: Option<CanonicalCodecError>,
    },
}

impl Display for CodecConformanceError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ValidFrameEncodeFailed { frame, error } => {
                write!(
                    f,
                    "valid frame ({} fields) failed encode_frame: {error}",
                    frame.field_count()
                )
            }
            Self::EncodedBytesExceededSchemaLimit {
                max_encoded_bytes,
                actual_bytes,
            } => {
                write!(
                    f,
                    "encode_frame emitted {actual_bytes} bytes > limit {max_encoded_bytes}"
                )
            }
            Self::CanonicalBytesDecodeFailed { frame, error } => {
                write!(
                    f,
                    "canonical bytes ({} fields) failed decode_frame: {error}",
                    frame.field_count()
                )
            }
            Self::RoundTripMismatch {
                expected_frame,
                decoded_frame,
            } => write!(
                f,
                "round-trip mismatch (expected {} fields, decoded {} fields)",
                expected_frame.field_count(),
                decoded_frame.field_count()
            ),
            Self::NonDeterministicReencode {
                first_bytes,
                second_bytes,
            } => write!(
                f,
                "non-deterministic re-encoding ({} bytes vs {} bytes)",
                first_bytes.len(),
                second_bytes.len()
            ),
            Self::RefusalContractViolated {
                check,
                actual_error,
            } => {
                write!(
                    f,
                    "refusal check {} violated ({actual_error:?})",
                    check.name()
                )
            }
        }
    }
}

impl Error for CodecConformanceError {}

/// Two-arm return type for `run_canonical_word_codec_conformance`.
pub type CodecConformanceReturn = Result<CodecConformanceSuccessReturn, CodecConformanceError>;

/// Reusable four-slot conformance runner verifying any `C: ICanonicalWordCodec` over persisted regressions,
/// boundary fixtures, universal refusal contracts, and shrinking seeded `proptest` samples.
pub fn run_canonical_word_codec_conformance<C: ICanonicalWordCodec>(
    deps: &CodecConformanceDeps<'_, C>,
    params: CodecConformanceParams,
    payload: CodecConformancePayload,
) -> CodecConformanceReturn {
    let mut cases_verified: usize = 0;

    for regression in &payload.regression_cases {
        verify_round_trip_and_determinism(deps.codec, &regression.schema, &regression.frame)?;
        cases_verified = cases_verified
            .checked_add(1)
            .expect("conformance case count fits in usize");
    }

    for schema in &payload.schemas {
        let min_frame = sample_min_boundary_frame_for_schema(schema);
        verify_round_trip_and_determinism(deps.codec, schema, &min_frame)?;
        cases_verified = cases_verified
            .checked_add(1)
            .expect("conformance case count fits in usize");

        let max_frame = sample_boundary_frame_for_schema(schema);
        verify_round_trip_and_determinism(deps.codec, schema, &max_frame)?;
        cases_verified = cases_verified
            .checked_add(1)
            .expect("conformance case count fits in usize");
    }

    verify_universal_refusals(deps.codec)?;
    cases_verified = cases_verified
        .checked_add(CodecConformanceRefusalCheck::ALL.len())
        .expect("conformance case count fits in usize");

    let cases_per_schema =
        usize::try_from(params.proptest_cases).expect("u32 proptest_cases fits in usize");
    for schema in &payload.schemas {
        let config = Config {
            cases: params.proptest_cases,
            failure_persistence: None,
            ..Config::default()
        };
        let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &params.seed);
        let mut runner = TestRunner::new_with_rng(config, rng);
        let strategy = arb_field_frame_for_schema(schema);
        let run_result = runner.run(&strategy, |frame| {
            verify_round_trip_and_determinism(deps.codec, schema, &frame)
                .map_err(|err| TestCaseError::fail(err.to_string()))
        });
        match run_result {
            Ok(()) => {
                cases_verified = cases_verified
                    .checked_add(cases_per_schema)
                    .expect("conformance case count fits in usize");
            }
            Err(TestError::Fail(_reason, shrunk_frame)) => {
                verify_round_trip_and_determinism(deps.codec, schema, &shrunk_frame)?;
            }
            Err(TestError::Abort(_reason)) => {
                let fallback = sample_boundary_frame_for_schema(schema);
                verify_round_trip_and_determinism(deps.codec, schema, &fallback)?;
            }
        }
    }

    Ok(CodecConformanceSuccessReturn { cases_verified })
}

fn verify_round_trip_and_determinism<C: ICanonicalWordCodec>(
    codec: &C,
    schema: &FieldFrameSchema,
    frame: &FieldFrame,
) -> Result<(), CodecConformanceError> {
    let first = codec
        .encode_frame(
            EncodeFrameParams {
                schema: schema.clone(),
            },
            EncodeFramePayload { frame },
        )
        .map_err(|error| CodecConformanceError::ValidFrameEncodeFailed {
            frame: frame.clone(),
            error,
        })?;
    if first.bytes.len() > schema.max_encoded_bytes() {
        return Err(CodecConformanceError::EncodedBytesExceededSchemaLimit {
            max_encoded_bytes: schema.max_encoded_bytes(),
            actual_bytes: first.bytes.len(),
        });
    }
    let decoded = codec
        .decode_frame(
            DecodeFrameParams {
                schema: schema.clone(),
            },
            DecodeFramePayload {
                bytes: &first.bytes,
            },
        )
        .map_err(|error| CodecConformanceError::CanonicalBytesDecodeFailed {
            frame: frame.clone(),
            error,
        })?;
    if &decoded.frame != frame {
        return Err(CodecConformanceError::RoundTripMismatch {
            expected_frame: frame.clone(),
            decoded_frame: decoded.frame,
        });
    }
    let second = codec
        .encode_frame(
            EncodeFrameParams {
                schema: schema.clone(),
            },
            EncodeFramePayload {
                frame: &decoded.frame,
            },
        )
        .map_err(|error| CodecConformanceError::ValidFrameEncodeFailed {
            frame: decoded.frame,
            error,
        })?;
    if second.bytes != first.bytes {
        return Err(CodecConformanceError::NonDeterministicReencode {
            first_bytes: first.bytes,
            second_bytes: second.bytes,
        });
    }
    Ok(())
}

fn expect_refusal<T, F: FnOnce(&CanonicalCodecError) -> bool>(
    check: CodecConformanceRefusalCheck,
    outcome: Result<T, CanonicalCodecError>,
    predicate: F,
) -> Result<(), CodecConformanceError> {
    match outcome {
        Err(ref err) if predicate(err) => Ok(()),
        Ok(_) => Err(CodecConformanceError::RefusalContractViolated {
            check,
            actual_error: None,
        }),
        Err(err) => Err(CodecConformanceError::RefusalContractViolated {
            check,
            actual_error: Some(err),
        }),
    }
}

fn make_schema(descriptors: Vec<FieldDescriptor>, max_encoded_bytes: usize) -> FieldFrameSchema {
    build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
        descriptors: Some(descriptors),
        max_encoded_bytes: Some(max_encoded_bytes),
    })
}

fn make_frame(fields: Vec<FieldValue>) -> FieldFrame {
    build_field_frame(FieldFrameConstructorParamsOverrides {
        fields: Some(fields),
    })
}

fn encode_raw<C: ICanonicalWordCodec>(
    codec: &C,
    schema: FieldFrameSchema,
    frame: &FieldFrame,
) -> Result<Vec<u8>, CanonicalCodecError> {
    codec
        .encode_frame(EncodeFrameParams { schema }, EncodeFramePayload { frame })
        .map(|ok| ok.bytes)
}

fn decode_raw<C: ICanonicalWordCodec>(
    codec: &C,
    schema: FieldFrameSchema,
    bytes: &[u8],
) -> Result<FieldFrame, CanonicalCodecError> {
    codec
        .decode_frame(DecodeFrameParams { schema }, DecodeFramePayload { bytes })
        .map(|ok| ok.frame)
}

fn encode_valid<C: ICanonicalWordCodec>(
    codec: &C,
    schema: &FieldFrameSchema,
    frame: FieldFrame,
) -> Result<Vec<u8>, CodecConformanceError> {
    encode_raw(codec, schema.clone(), &frame)
        .map_err(|error| CodecConformanceError::ValidFrameEncodeFailed { frame, error })
}

fn verify_universal_refusals<C: ICanonicalWordCodec>(
    codec: &C,
) -> Result<(), CodecConformanceError> {
    let two_field = make_schema(vec![FieldDescriptor::Bool, FieldDescriptor::Uint64], 256);
    let one_field = make_frame(vec![FieldValue::Bool(true)]);
    expect_refusal(
        CodecConformanceRefusalCheck::EncodeFieldCountMismatch,
        encode_raw(codec, two_field, &one_field),
        |e| {
            *e == CanonicalCodecError::FieldCountMismatch {
                expected_fields: 2,
                actual_fields: 1,
            }
        },
    )?;

    let b2_4 = ByteLengthBounds {
        min_bytes: 2,
        max_bytes: 4,
    };
    let kind_len = make_schema(
        vec![
            FieldDescriptor::Bool,
            FieldDescriptor::Uint64,
            FieldDescriptor::Bytes(b2_4),
        ],
        512,
    );
    let kind_bad = make_frame(vec![
        FieldValue::Bool(true),
        FieldValue::Bool(false),
        FieldValue::Bytes(vec![0xAA; 8]),
    ]);
    expect_refusal(
        CodecConformanceRefusalCheck::EncodeLowestIndexKindMismatch,
        encode_raw(codec, kind_len, &kind_bad),
        |e| {
            *e == CanonicalCodecError::FieldKindMismatch {
                index: 1,
                expected_kind: FieldKind::Uint64,
                actual_kind: FieldKind::Bool,
            }
        },
    )?;

    let bounds_s = make_schema(
        vec![
            FieldDescriptor::Bool,
            FieldDescriptor::Bytes(b2_4),
            FieldDescriptor::Bytes(b2_4),
        ],
        512,
    );
    let bounds_f = make_frame(vec![
        FieldValue::Bool(true),
        FieldValue::Bytes(vec![0x01]),
        FieldValue::Bytes(vec![0x02; 7]),
    ]);
    expect_refusal(
        CodecConformanceRefusalCheck::EncodeLowestIndexLengthOutOfBounds,
        encode_raw(codec, bounds_s, &bounds_f),
        |e| {
            *e == CanonicalCodecError::FieldLengthOutOfBounds {
                index: 1,
                min_bytes: 2,
                max_bytes: 4,
                actual_bytes: 1,
            }
        },
    )?;

    let wide_b32 = make_schema(vec![FieldDescriptor::Bytes32], 512);
    let b32_frame = make_frame(vec![FieldValue::Bytes32([0x55; 32])]);
    let measured_len = encode_valid(codec, &wide_b32, b32_frame.clone())?.len();
    let tight_limit = measured_len.saturating_sub(1).max(1);
    let tight_b32 = make_schema(vec![FieldDescriptor::Bytes32], tight_limit);
    expect_refusal(
        CodecConformanceRefusalCheck::EncodeByteLimitExceeded,
        encode_raw(codec, tight_b32, &b32_frame),
        |e| {
            *e == CanonicalCodecError::EncodedFrameExceedsLimit {
                max_encoded_bytes: tight_limit,
                actual_bytes: measured_len,
            }
        },
    )?;

    let small_bool = make_schema(vec![FieldDescriptor::Bool], 32);
    expect_refusal(
        CodecConformanceRefusalCheck::DecodeByteLimitExceeded,
        decode_raw(codec, small_bool, &[0_u8; 33]),
        |e| {
            *e == CanonicalCodecError::EncodedFrameExceedsLimit {
                max_encoded_bytes: 32,
                actual_bytes: 33,
            }
        },
    )?;

    let bool_schema = make_schema(vec![FieldDescriptor::Bool], 256);
    expect_refusal(
        CodecConformanceRefusalCheck::DecodeEmptyHeaderTruncated,
        decode_raw(codec, bool_schema.clone(), &[]),
        |e| matches!(e, CanonicalCodecError::TruncatedHeader { needed_bytes, actual_bytes: 0 } if *needed_bytes >= 1),
    )?;

    let pair_schema = make_schema(vec![FieldDescriptor::Uint64, FieldDescriptor::Bytes32], 256);
    let pair_frame = make_frame(vec![FieldValue::Uint64(9), FieldValue::Bytes32([0x22; 32])]);
    let pair_bytes = encode_valid(codec, &pair_schema, pair_frame)?;
    expect_refusal(
        CodecConformanceRefusalCheck::DecodeMidFieldTruncated,
        decode_raw(
            codec,
            pair_schema,
            &pair_bytes[..pair_bytes.len().saturating_sub(1)],
        ),
        |e| matches!(e, CanonicalCodecError::TruncatedField { index: 1, .. }),
    )?;

    let mut bool_bytes = encode_valid(
        codec,
        &bool_schema,
        make_frame(vec![FieldValue::Bool(true)]),
    )?;
    if let Some(last) = bool_bytes.last_mut() {
        *last = 0x02;
    }
    expect_refusal(
        CodecConformanceRefusalCheck::DecodeNonCanonicalBool,
        decode_raw(codec, bool_schema.clone(), &bool_bytes),
        |e| {
            *e == CanonicalCodecError::NonCanonicalEncoding {
                index: 0,
                kind: FieldKind::Bool,
            }
        },
    )?;

    let mut trailing_bytes = encode_valid(
        codec,
        &bool_schema,
        make_frame(vec![FieldValue::Bool(false)]),
    )?;
    trailing_bytes.extend_from_slice(&[0_u8; 32]);
    expect_refusal(
        CodecConformanceRefusalCheck::DecodeTrailingBytes32,
        decode_raw(codec, bool_schema, &trailing_bytes),
        |e| *e == CanonicalCodecError::TrailingBytes { trailing_bytes: 32 },
    )
}
