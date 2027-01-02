//! Test-support owned-object `Overrides`, `build_*` builders, and standalone `mock_validate_field_frame`.

#![allow(clippy::expect_used)]

use super::interface::{
    ByteLengthBounds, DecodeFrameParams, DecodeFramePayload, DecodeFrameSuccessReturn,
    EncodeFrameParams, EncodeFramePayload, EncodeFrameSuccessReturn, FieldDescriptor, FieldFrame,
    FieldFrameCodec, FieldFrameCodecConstructorParams, FieldFrameConstructorParams,
    FieldFrameSchema, FieldFrameSchemaConstructorParams, FieldValue, ICanonicalWordCodec,
    ValidateFieldFrameDeps, ValidateFieldFrameParams, ValidateFieldFramePayload,
    ValidateFieldFrameReturn, ValidateFieldFrameSuccessReturn,
};

/// Override fields for `build_byte_length_bounds`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ByteLengthBoundsOverrides {
    /// Optional replacement for `min_bytes`.
    pub min_bytes: Option<usize>,
    /// Optional replacement for `max_bytes`.
    pub max_bytes: Option<usize>,
}

/// Builds a valid `ByteLengthBounds` (`0..=64` by default).
pub fn build_byte_length_bounds(overrides: ByteLengthBoundsOverrides) -> ByteLengthBounds {
    ByteLengthBounds {
        min_bytes: overrides.min_bytes.unwrap_or(0),
        max_bytes: overrides.max_bytes.unwrap_or(64),
    }
}

/// Override fields for `build_field_frame_schema_constructor_params` and `build_field_frame_schema`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FieldFrameSchemaConstructorParamsOverrides {
    /// Optional replacement for `descriptors`.
    pub descriptors: Option<Vec<FieldDescriptor>>,
    /// Optional replacement for `max_encoded_bytes`.
    pub max_encoded_bytes: Option<usize>,
}

/// Builds valid `FieldFrameSchemaConstructorParams` matching the default `build_field_frame` shape.
pub fn build_field_frame_schema_constructor_params(
    overrides: FieldFrameSchemaConstructorParamsOverrides,
) -> FieldFrameSchemaConstructorParams {
    FieldFrameSchemaConstructorParams {
        descriptors: overrides.descriptors.unwrap_or_else(|| {
            vec![
                FieldDescriptor::Bool,
                FieldDescriptor::Uint64,
                FieldDescriptor::Bytes(build_byte_length_bounds(
                    ByteLengthBoundsOverrides::default(),
                )),
            ]
        }),
        max_encoded_bytes: overrides.max_encoded_bytes.unwrap_or(1024),
    }
}

/// Builds a real validated `FieldFrameSchema` instance via `FieldFrameSchema::try_new`.
pub fn build_field_frame_schema(
    overrides: FieldFrameSchemaConstructorParamsOverrides,
) -> FieldFrameSchema {
    FieldFrameSchema::try_new(build_field_frame_schema_constructor_params(overrides))
        .expect("built FieldFrameSchemaConstructorParams satisfy FieldFrameSchema invariants")
}

/// Override fields for `build_field_frame_constructor_params` and `build_field_frame`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FieldFrameConstructorParamsOverrides {
    /// Optional replacement for `fields`.
    pub fields: Option<Vec<FieldValue>>,
}

/// Builds valid `FieldFrameConstructorParams` conforming to the default `build_field_frame_schema`.
pub fn build_field_frame_constructor_params(
    overrides: FieldFrameConstructorParamsOverrides,
) -> FieldFrameConstructorParams {
    FieldFrameConstructorParams {
        fields: overrides.fields.unwrap_or_else(|| {
            vec![
                FieldValue::Bool(true),
                FieldValue::Uint64(42),
                FieldValue::Bytes(vec![0xAA, 0xBB, 0xCC, 0xDD]),
            ]
        }),
    }
}

/// Builds a real validated `FieldFrame` instance via `FieldFrame::try_new`.
pub fn build_field_frame(overrides: FieldFrameConstructorParamsOverrides) -> FieldFrame {
    FieldFrame::try_new(build_field_frame_constructor_params(overrides))
        .expect("built FieldFrameConstructorParams satisfy FieldFrame invariants")
}

/// Override fields for `build_validate_field_frame_deps`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ValidateFieldFrameDepsOverrides;

/// Builds `ValidateFieldFrameDeps`.
pub fn build_validate_field_frame_deps(
    _overrides: ValidateFieldFrameDepsOverrides,
) -> ValidateFieldFrameDeps {
    ValidateFieldFrameDeps
}

/// Override fields for `build_validate_field_frame_params`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ValidateFieldFrameParamsOverrides {
    /// Optional replacement for `schema`.
    pub schema: Option<FieldFrameSchema>,
}

/// Builds `ValidateFieldFrameParams`.
pub fn build_validate_field_frame_params(
    overrides: ValidateFieldFrameParamsOverrides,
) -> ValidateFieldFrameParams {
    ValidateFieldFrameParams {
        schema: overrides.schema.unwrap_or_else(|| {
            build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides::default())
        }),
    }
}

/// Override fields for `build_validate_field_frame_payload`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ValidateFieldFramePayloadOverrides;

/// Builds `ValidateFieldFramePayload`, taking the borrowed `frame` ahead of `overrides`.
pub fn build_validate_field_frame_payload<'a>(
    frame: &'a FieldFrame,
    _overrides: ValidateFieldFramePayloadOverrides,
) -> ValidateFieldFramePayload<'a> {
    ValidateFieldFramePayload { frame }
}

/// Override fields for `build_validate_field_frame_success_return`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ValidateFieldFrameSuccessReturnOverrides {
    /// Optional replacement for `validated_field_count`.
    pub validated_field_count: Option<usize>,
}

/// Builds `ValidateFieldFrameSuccessReturn`.
pub fn build_validate_field_frame_success_return(
    overrides: ValidateFieldFrameSuccessReturnOverrides,
) -> ValidateFieldFrameSuccessReturn {
    ValidateFieldFrameSuccessReturn {
        validated_field_count: overrides.validated_field_count.unwrap_or(3),
    }
}

/// Stateless function mock matching `ValidateFieldFrameFn`.
pub fn mock_validate_field_frame(
    _deps: &ValidateFieldFrameDeps,
    _params: ValidateFieldFrameParams,
    _payload: ValidateFieldFramePayload<'_>,
) -> ValidateFieldFrameReturn {
    Ok(build_validate_field_frame_success_return(
        ValidateFieldFrameSuccessReturnOverrides::default(),
    ))
}

/// Override fields for `build_encode_frame_params`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EncodeFrameParamsOverrides {
    /// Optional replacement for `schema`.
    pub schema: Option<FieldFrameSchema>,
}

/// Builds `EncodeFrameParams`.
pub fn build_encode_frame_params(overrides: EncodeFrameParamsOverrides) -> EncodeFrameParams {
    EncodeFrameParams {
        schema: overrides.schema.unwrap_or_else(|| {
            build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides::default())
        }),
    }
}

/// Override fields for `build_encode_frame_payload`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EncodeFramePayloadOverrides;

/// Builds `EncodeFramePayload`, taking the borrowed `frame` ahead of `overrides`.
pub fn build_encode_frame_payload<'a>(
    frame: &'a FieldFrame,
    _overrides: EncodeFramePayloadOverrides,
) -> EncodeFramePayload<'a> {
    EncodeFramePayload { frame }
}

/// Override fields for `build_encode_frame_success_return`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EncodeFrameSuccessReturnOverrides {
    /// Optional replacement for `bytes`.
    pub bytes: Option<Vec<u8>>,
}

/// Builds `EncodeFrameSuccessReturn` using canonical `FieldFrameCodec` bytes by default.
pub fn build_encode_frame_success_return(
    overrides: EncodeFrameSuccessReturnOverrides,
) -> EncodeFrameSuccessReturn {
    EncodeFrameSuccessReturn {
        bytes: overrides.bytes.unwrap_or_else(|| {
            let schema =
                build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides::default());
            let frame = build_field_frame(FieldFrameConstructorParamsOverrides::default());
            let codec = build_field_frame_codec(FieldFrameCodecConstructorParamsOverrides);
            codec
                .encode_frame(
                    EncodeFrameParams { schema },
                    EncodeFramePayload { frame: &frame },
                )
                .expect("default schema and frame encode canonically")
                .bytes
        }),
    }
}

/// Override fields for `build_decode_frame_params`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DecodeFrameParamsOverrides {
    /// Optional replacement for `schema`.
    pub schema: Option<FieldFrameSchema>,
}

/// Builds `DecodeFrameParams`.
pub fn build_decode_frame_params(overrides: DecodeFrameParamsOverrides) -> DecodeFrameParams {
    DecodeFrameParams {
        schema: overrides.schema.unwrap_or_else(|| {
            build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides::default())
        }),
    }
}

/// Override fields for `build_decode_frame_payload`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DecodeFramePayloadOverrides;

/// Builds `DecodeFramePayload`, taking the borrowed `bytes` slice ahead of `overrides`.
pub fn build_decode_frame_payload<'a>(
    bytes: &'a [u8],
    _overrides: DecodeFramePayloadOverrides,
) -> DecodeFramePayload<'a> {
    DecodeFramePayload { bytes }
}

/// Override fields for `build_decode_frame_success_return`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DecodeFrameSuccessReturnOverrides {
    /// Optional replacement for `frame`.
    pub frame: Option<FieldFrame>,
}

/// Builds `DecodeFrameSuccessReturn`.
pub fn build_decode_frame_success_return(
    overrides: DecodeFrameSuccessReturnOverrides,
) -> DecodeFrameSuccessReturn {
    DecodeFrameSuccessReturn {
        frame: overrides
            .frame
            .unwrap_or_else(|| build_field_frame(FieldFrameConstructorParamsOverrides::default())),
    }
}

/// Override fields for `build_field_frame_codec_constructor_params` and `build_field_frame_codec`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FieldFrameCodecConstructorParamsOverrides;

/// Builds `FieldFrameCodecConstructorParams`.
pub fn build_field_frame_codec_constructor_params(
    _overrides: FieldFrameCodecConstructorParamsOverrides,
) -> FieldFrameCodecConstructorParams {
    FieldFrameCodecConstructorParams
}

/// Builds a real `FieldFrameCodec` instance via `FieldFrameCodec::new`.
pub fn build_field_frame_codec(
    overrides: FieldFrameCodecConstructorParamsOverrides,
) -> FieldFrameCodec {
    FieldFrameCodec::new(build_field_frame_codec_constructor_params(overrides))
}

const DEFAULT_CONFORMANCE_SEED: [u8; 32] = [
    0x43, 0x68, 0x61, 0x69, 0x6E, 0x54, 0x6F, 0x72, 0x72, 0x65, 0x6E, 0x74, 0x46, 0x69, 0x65, 0x6C,
    0x64, 0x46, 0x72, 0x61, 0x6D, 0x65, 0x53, 0x65, 0x65, 0x64, 0x56, 0x31, 0x00, 0x01, 0x02, 0x03,
];

/// Override fields for `build_codec_conformance_regression_case`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CodecConformanceRegressionCaseOverrides {
    /// Optional replacement for `schema`.
    pub schema: Option<FieldFrameSchema>,
    /// Optional replacement for `frame`.
    pub frame: Option<FieldFrame>,
}

/// Builds a `CodecConformanceRegressionCase`.
pub fn build_codec_conformance_regression_case(
    overrides: CodecConformanceRegressionCaseOverrides,
) -> super::mock_conformance::CodecConformanceRegressionCase {
    super::mock_conformance::CodecConformanceRegressionCase {
        schema: overrides.schema.unwrap_or_else(|| {
            build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides::default())
        }),
        frame: overrides
            .frame
            .unwrap_or_else(|| build_field_frame(FieldFrameConstructorParamsOverrides::default())),
    }
}

/// Override fields for `build_codec_conformance_deps`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CodecConformanceDepsOverrides;

/// Builds `CodecConformanceDeps`, taking the borrowed `codec` ahead of `overrides`.
pub fn build_codec_conformance_deps<'a, C: ICanonicalWordCodec>(
    codec: &'a C,
    _overrides: CodecConformanceDepsOverrides,
) -> super::mock_conformance::CodecConformanceDeps<'a, C> {
    super::mock_conformance::CodecConformanceDeps { codec }
}

/// Override fields for `build_codec_conformance_params`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CodecConformanceParamsOverrides {
    /// Optional replacement for `proptest_cases`.
    pub proptest_cases: Option<u32>,
    /// Optional replacement for `seed`.
    pub seed: Option<[u8; 32]>,
}

/// Builds `CodecConformanceParams` (`32` deterministic samples per schema by default).
pub fn build_codec_conformance_params(
    overrides: CodecConformanceParamsOverrides,
) -> super::mock_conformance::CodecConformanceParams {
    super::mock_conformance::CodecConformanceParams {
        proptest_cases: overrides.proptest_cases.unwrap_or(32),
        seed: overrides.seed.unwrap_or(DEFAULT_CONFORMANCE_SEED),
    }
}

/// Override fields for `build_codec_conformance_payload`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CodecConformancePayloadOverrides {
    /// Optional replacement for `schemas`.
    pub schemas: Option<Vec<FieldFrameSchema>>,
    /// Optional replacement for `regression_cases`.
    pub regression_cases: Option<Vec<super::mock_conformance::CodecConformanceRegressionCase>>,
}

/// Builds `CodecConformancePayload` populated with all-kind schemas and in-folder persisted regression cases.
pub fn build_codec_conformance_payload(
    overrides: CodecConformancePayloadOverrides,
) -> super::mock_conformance::CodecConformancePayload {
    super::mock_conformance::CodecConformancePayload {
        schemas: overrides
            .schemas
            .unwrap_or_else(super::mock_proptest::default_conformance_schemas),
        regression_cases: overrides
            .regression_cases
            .unwrap_or_else(super::mock_proptest::in_folder_persisted_regression_cases),
    }
}

/// Override fields for `build_codec_conformance_success_return`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CodecConformanceSuccessReturnOverrides {
    /// Optional replacement for `cases_verified`.
    pub cases_verified: Option<usize>,
}

/// Builds `CodecConformanceSuccessReturn`.
pub fn build_codec_conformance_success_return(
    overrides: CodecConformanceSuccessReturnOverrides,
) -> super::mock_conformance::CodecConformanceSuccessReturn {
    super::mock_conformance::CodecConformanceSuccessReturn {
        cases_verified: overrides.cases_verified.unwrap_or(1),
    }
}
