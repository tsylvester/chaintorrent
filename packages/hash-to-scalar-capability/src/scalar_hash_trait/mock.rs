//! Test-support owned-object `Overrides`, `build_*` builders, and standalone `mock_encode_domain_tagged_payload`.

#![allow(clippy::expect_used)]

use canonical_codec::field_frame::{
    FieldDescriptor, FieldFrame, FieldFrameConstructorParamsOverrides, FieldFrameSchema,
    FieldFrameSchemaConstructorParamsOverrides, FieldValue, build_field_frame,
    build_field_frame_schema,
};

use super::encode_domain_tagged_payload;
use super::interface::{
    AlgorithmIdParams, AlgorithmIdPayload, EncodeDomainTaggedPayload,
    EncodeDomainTaggedPayloadDeps, EncodeDomainTaggedPayloadParams,
    EncodeDomainTaggedPayloadReturn, EncodeDomainTaggedPayloadSuccessReturn,
    HashBytesToScalarParams, HashBytesToScalarPayload, HashBytesToScalarSuccessReturn,
    HashFrameToScalarParams, HashFrameToScalarPayload, HashFrameToScalarSuccessReturn,
    HashToScalarAlgorithmId, IHashToScalarCapability, RawBytesDomainPayload,
    SCALAR_FIELD_BYTE_LENGTH, ScalarFieldElement, ScalarFieldElementConstructorParams,
    ScalarFieldModulusId, ScalarHashDomainTag, ScalarHashDomainTagConstructorParams,
    StructuredFrameDomainPayload,
};
use super::mock_conformance::{
    ScalarHashConformanceCheck, ScalarHashConformanceDeps, ScalarHashConformanceError,
    ScalarHashConformanceParams, ScalarHashConformancePayload, ScalarHashConformanceRegressionCase,
    ScalarHashConformanceSuccessReturn, ScalarHashKnownAnswerVector,
};
use super::mock_proptest::{
    default_scalar_hash_conformance_schemas, in_folder_scalar_hash_regression_cases,
    sample_min_frame_for_schema,
};

const DEFAULT_DOMAIN_TAG_TEXT: &str = "chaintorrent/scalar-hash/default-domain/v1";
const DEFAULT_RAW_PAYLOAD_BYTES: [u8; 4] = [0xCA, 0xFE, 0xBA, 0xBE];
const DEFAULT_SCALAR_LOW_BYTE: u8 = 0x2A;
const DEFAULT_SCALAR_HASH_CONFORMANCE_SEED: [u8; 32] = [
    0x43, 0x68, 0x61, 0x69, 0x6E, 0x54, 0x6F, 0x72, 0x72, 0x65, 0x6E, 0x74, 0x53, 0x63, 0x61, 0x6C,
    0x61, 0x72, 0x48, 0x61, 0x73, 0x68, 0x53, 0x65, 0x65, 0x64, 0x56, 0x31, 0x10, 0x20, 0x30, 0x40,
];

fn default_canonical_scalar_bytes() -> [u8; SCALAR_FIELD_BYTE_LENGTH] {
    let mut bytes = [0_u8; SCALAR_FIELD_BYTE_LENGTH];
    bytes[SCALAR_FIELD_BYTE_LENGTH.saturating_sub(1)] = DEFAULT_SCALAR_LOW_BYTE;
    bytes
}

/// Override fields for `build_scalar_hash_domain_tag_constructor_params` and `build_scalar_hash_domain_tag`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScalarHashDomainTagConstructorParamsOverrides {
    /// Optional replacement for `tag`.
    pub tag: Option<String>,
}

/// Builds valid `ScalarHashDomainTagConstructorParams`.
pub fn build_scalar_hash_domain_tag_constructor_params(
    overrides: ScalarHashDomainTagConstructorParamsOverrides,
) -> ScalarHashDomainTagConstructorParams {
    ScalarHashDomainTagConstructorParams {
        tag: overrides
            .tag
            .unwrap_or_else(|| String::from(DEFAULT_DOMAIN_TAG_TEXT)),
    }
}

/// Builds a real validated `ScalarHashDomainTag` via `ScalarHashDomainTag::try_new`.
pub fn build_scalar_hash_domain_tag(
    overrides: ScalarHashDomainTagConstructorParamsOverrides,
) -> ScalarHashDomainTag {
    ScalarHashDomainTag::try_new(build_scalar_hash_domain_tag_constructor_params(overrides))
        .expect("built ScalarHashDomainTagConstructorParams satisfy ScalarHashDomainTag invariants")
}

/// Override fields for `build_scalar_field_element_constructor_params` and `build_scalar_field_element`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScalarFieldElementConstructorParamsOverrides {
    /// Optional replacement for `modulus_id`.
    pub modulus_id: Option<ScalarFieldModulusId>,
    /// Optional replacement for `canonical_be_bytes`.
    pub canonical_be_bytes: Option<[u8; SCALAR_FIELD_BYTE_LENGTH]>,
}

/// Builds valid `ScalarFieldElementConstructorParams` reduced under both `Bn254` and `Bls12381` by default.
pub fn build_scalar_field_element_constructor_params(
    overrides: ScalarFieldElementConstructorParamsOverrides,
) -> ScalarFieldElementConstructorParams {
    ScalarFieldElementConstructorParams {
        modulus_id: overrides.modulus_id.unwrap_or(ScalarFieldModulusId::Bn254),
        canonical_be_bytes: overrides
            .canonical_be_bytes
            .unwrap_or_else(default_canonical_scalar_bytes),
    }
}

/// Builds a real validated `ScalarFieldElement` via `ScalarFieldElement::try_new`.
pub fn build_scalar_field_element(
    overrides: ScalarFieldElementConstructorParamsOverrides,
) -> ScalarFieldElement {
    ScalarFieldElement::try_new(build_scalar_field_element_constructor_params(overrides))
        .expect("built ScalarFieldElementConstructorParams satisfy ScalarFieldElement invariants")
}

/// Override fields for `build_encode_domain_tagged_payload_deps`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EncodeDomainTaggedPayloadDepsOverrides;

/// Builds `EncodeDomainTaggedPayloadDeps`.
pub fn build_encode_domain_tagged_payload_deps(
    _overrides: EncodeDomainTaggedPayloadDepsOverrides,
) -> EncodeDomainTaggedPayloadDeps {
    EncodeDomainTaggedPayloadDeps
}

/// Override fields for `build_encode_domain_tagged_payload_params`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EncodeDomainTaggedPayloadParamsOverrides {
    /// Optional replacement for `domain_tag`.
    pub domain_tag: Option<ScalarHashDomainTag>,
}

/// Builds `EncodeDomainTaggedPayloadParams`.
pub fn build_encode_domain_tagged_payload_params(
    overrides: EncodeDomainTaggedPayloadParamsOverrides,
) -> EncodeDomainTaggedPayloadParams {
    EncodeDomainTaggedPayloadParams {
        domain_tag: overrides.domain_tag.unwrap_or_else(|| {
            build_scalar_hash_domain_tag(ScalarHashDomainTagConstructorParamsOverrides::default())
        }),
    }
}

/// Override fields for `build_raw_bytes_domain_payload`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RawBytesDomainPayloadOverrides;

/// Builds `RawBytesDomainPayload`, taking the borrowed `bytes` slice ahead of `overrides`.
pub fn build_raw_bytes_domain_payload<'a>(
    bytes: &'a [u8],
    _overrides: RawBytesDomainPayloadOverrides,
) -> RawBytesDomainPayload<'a> {
    RawBytesDomainPayload { bytes }
}

/// Override fields for `build_structured_frame_domain_payload`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StructuredFrameDomainPayloadOverrides;

/// Builds `StructuredFrameDomainPayload`, taking borrowed `schema` and `frame` ahead of `overrides`.
pub fn build_structured_frame_domain_payload<'a>(
    schema: &'a FieldFrameSchema,
    frame: &'a FieldFrame,
    _overrides: StructuredFrameDomainPayloadOverrides,
) -> StructuredFrameDomainPayload<'a> {
    StructuredFrameDomainPayload { schema, frame }
}

/// Override fields for `build_encode_domain_tagged_payload_success_return`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EncodeDomainTaggedPayloadSuccessReturnOverrides {
    /// Optional replacement for `framed_bytes`.
    pub framed_bytes: Option<Vec<u8>>,
}

/// Builds `EncodeDomainTaggedPayloadSuccessReturn` using canonical `encode_domain_tagged_payload` bytes by default.
pub fn build_encode_domain_tagged_payload_success_return(
    overrides: EncodeDomainTaggedPayloadSuccessReturnOverrides,
) -> EncodeDomainTaggedPayloadSuccessReturn {
    EncodeDomainTaggedPayloadSuccessReturn {
        framed_bytes: overrides.framed_bytes.unwrap_or_else(|| {
            let deps =
                build_encode_domain_tagged_payload_deps(EncodeDomainTaggedPayloadDepsOverrides);
            let params = build_encode_domain_tagged_payload_params(
                EncodeDomainTaggedPayloadParamsOverrides::default(),
            );
            let raw = build_raw_bytes_domain_payload(
                &DEFAULT_RAW_PAYLOAD_BYTES,
                RawBytesDomainPayloadOverrides,
            );
            encode_domain_tagged_payload(&deps, params, EncodeDomainTaggedPayload::RawBytes(raw))
                .expect("default domain tag and raw bytes encode canonically")
                .framed_bytes
        }),
    }
}

/// Stateless function mock matching `EncodeDomainTaggedPayloadFn`.
pub fn mock_encode_domain_tagged_payload(
    _deps: &EncodeDomainTaggedPayloadDeps,
    _params: EncodeDomainTaggedPayloadParams,
    _payload: EncodeDomainTaggedPayload<'_>,
) -> EncodeDomainTaggedPayloadReturn {
    Ok(build_encode_domain_tagged_payload_success_return(
        EncodeDomainTaggedPayloadSuccessReturnOverrides::default(),
    ))
}

/// Override fields for `build_algorithm_id_params`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AlgorithmIdParamsOverrides;

/// Builds `AlgorithmIdParams`.
pub fn build_algorithm_id_params(_overrides: AlgorithmIdParamsOverrides) -> AlgorithmIdParams {
    AlgorithmIdParams
}

/// Override fields for `build_algorithm_id_payload`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AlgorithmIdPayloadOverrides;

/// Builds `AlgorithmIdPayload`.
pub fn build_algorithm_id_payload(_overrides: AlgorithmIdPayloadOverrides) -> AlgorithmIdPayload {
    AlgorithmIdPayload
}

/// Override fields for `build_hash_bytes_to_scalar_params`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HashBytesToScalarParamsOverrides {
    /// Optional replacement for `modulus_id`.
    pub modulus_id: Option<ScalarFieldModulusId>,
    /// Optional replacement for `domain_tag`.
    pub domain_tag: Option<ScalarHashDomainTag>,
}

/// Builds `HashBytesToScalarParams`.
pub fn build_hash_bytes_to_scalar_params(
    overrides: HashBytesToScalarParamsOverrides,
) -> HashBytesToScalarParams {
    HashBytesToScalarParams {
        modulus_id: overrides.modulus_id.unwrap_or(ScalarFieldModulusId::Bn254),
        domain_tag: overrides.domain_tag.unwrap_or_else(|| {
            build_scalar_hash_domain_tag(ScalarHashDomainTagConstructorParamsOverrides::default())
        }),
    }
}

/// Override fields for `build_hash_bytes_to_scalar_payload`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HashBytesToScalarPayloadOverrides;

/// Builds `HashBytesToScalarPayload`, taking the borrowed `bytes` slice ahead of `overrides`.
pub fn build_hash_bytes_to_scalar_payload<'a>(
    bytes: &'a [u8],
    _overrides: HashBytesToScalarPayloadOverrides,
) -> HashBytesToScalarPayload<'a> {
    HashBytesToScalarPayload { bytes }
}

/// Override fields for `build_hash_bytes_to_scalar_success_return`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HashBytesToScalarSuccessReturnOverrides {
    /// Optional replacement for `scalar`.
    pub scalar: Option<ScalarFieldElement>,
}

/// Builds `HashBytesToScalarSuccessReturn`.
pub fn build_hash_bytes_to_scalar_success_return(
    overrides: HashBytesToScalarSuccessReturnOverrides,
) -> HashBytesToScalarSuccessReturn {
    HashBytesToScalarSuccessReturn {
        scalar: overrides.scalar.unwrap_or_else(|| {
            build_scalar_field_element(ScalarFieldElementConstructorParamsOverrides::default())
        }),
    }
}

/// Override fields for `build_hash_frame_to_scalar_params`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HashFrameToScalarParamsOverrides {
    /// Optional replacement for `modulus_id`.
    pub modulus_id: Option<ScalarFieldModulusId>,
    /// Optional replacement for `domain_tag`.
    pub domain_tag: Option<ScalarHashDomainTag>,
}

/// Builds `HashFrameToScalarParams`.
pub fn build_hash_frame_to_scalar_params(
    overrides: HashFrameToScalarParamsOverrides,
) -> HashFrameToScalarParams {
    HashFrameToScalarParams {
        modulus_id: overrides.modulus_id.unwrap_or(ScalarFieldModulusId::Bn254),
        domain_tag: overrides.domain_tag.unwrap_or_else(|| {
            build_scalar_hash_domain_tag(ScalarHashDomainTagConstructorParamsOverrides::default())
        }),
    }
}

/// Override fields for `build_hash_frame_to_scalar_payload`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HashFrameToScalarPayloadOverrides;

/// Builds `HashFrameToScalarPayload`, taking borrowed `schema` and `frame` ahead of `overrides`.
pub fn build_hash_frame_to_scalar_payload<'a>(
    schema: &'a FieldFrameSchema,
    frame: &'a FieldFrame,
    _overrides: HashFrameToScalarPayloadOverrides,
) -> HashFrameToScalarPayload<'a> {
    HashFrameToScalarPayload { schema, frame }
}

/// Override fields for `build_hash_frame_to_scalar_success_return`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HashFrameToScalarSuccessReturnOverrides {
    /// Optional replacement for `scalar`.
    pub scalar: Option<ScalarFieldElement>,
}

/// Builds `HashFrameToScalarSuccessReturn`.
pub fn build_hash_frame_to_scalar_success_return(
    overrides: HashFrameToScalarSuccessReturnOverrides,
) -> HashFrameToScalarSuccessReturn {
    HashFrameToScalarSuccessReturn {
        scalar: overrides.scalar.unwrap_or_else(|| {
            build_scalar_field_element(ScalarFieldElementConstructorParamsOverrides::default())
        }),
    }
}

/// Override fields for `build_scalar_hash_conformance_deps`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScalarHashConformanceDepsOverrides;

/// Builds `ScalarHashConformanceDeps`, taking the generic `capability` instance ahead of `overrides`.
pub fn build_scalar_hash_conformance_deps<H: IHashToScalarCapability>(
    capability: H,
    _overrides: ScalarHashConformanceDepsOverrides,
) -> ScalarHashConformanceDeps<H> {
    ScalarHashConformanceDeps { capability }
}

/// Override fields for `build_scalar_hash_conformance_params`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScalarHashConformanceParamsOverrides {
    /// Optional replacement for `expected_algorithm_id`.
    pub expected_algorithm_id: Option<HashToScalarAlgorithmId>,
    /// Optional replacement for `proptest_cases`.
    pub proptest_cases: Option<u32>,
    /// Optional replacement for `seed`.
    pub seed: Option<[u8; 32]>,
}

/// Builds `ScalarHashConformanceParams` (`16` deterministic samples per schema/modulus by default).
pub fn build_scalar_hash_conformance_params(
    overrides: ScalarHashConformanceParamsOverrides,
) -> ScalarHashConformanceParams {
    ScalarHashConformanceParams {
        expected_algorithm_id: overrides
            .expected_algorithm_id
            .unwrap_or(HashToScalarAlgorithmId::Keccak256),
        proptest_cases: overrides.proptest_cases.unwrap_or(16),
        seed: overrides
            .seed
            .unwrap_or(DEFAULT_SCALAR_HASH_CONFORMANCE_SEED),
    }
}

/// Override fields for `build_scalar_hash_conformance_regression_case`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScalarHashConformanceRegressionCaseOverrides {
    /// Optional replacement for `modulus_id`.
    pub modulus_id: Option<ScalarFieldModulusId>,
    /// Optional replacement for `domain_tag`.
    pub domain_tag: Option<ScalarHashDomainTag>,
    /// Optional replacement for `raw_bytes`.
    pub raw_bytes: Option<Vec<u8>>,
    /// Optional replacement for `schema`.
    pub schema: Option<FieldFrameSchema>,
    /// Optional replacement for `frame`.
    pub frame: Option<FieldFrame>,
}

/// Builds a schema-conforming `ScalarHashConformanceRegressionCase`.
pub fn build_scalar_hash_conformance_regression_case(
    overrides: ScalarHashConformanceRegressionCaseOverrides,
) -> ScalarHashConformanceRegressionCase {
    let custom_schema = overrides.schema.is_some();
    let schema = overrides.schema.unwrap_or_else(|| {
        build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides::default())
    });
    let frame = overrides.frame.unwrap_or_else(|| {
        if custom_schema {
            sample_min_frame_for_schema(&schema)
        } else {
            build_field_frame(FieldFrameConstructorParamsOverrides {
                fields: Some(vec![
                    FieldValue::Bool(true),
                    FieldValue::Uint64(42),
                    FieldValue::Bytes(DEFAULT_RAW_PAYLOAD_BYTES.to_vec()),
                ]),
            })
        }
    });
    debug_assert_eq!(
        schema.descriptors().first().map(FieldDescriptor::kind),
        frame.fields().first().map(FieldValue::kind)
    );
    ScalarHashConformanceRegressionCase {
        modulus_id: overrides.modulus_id.unwrap_or(ScalarFieldModulusId::Bn254),
        domain_tag: overrides.domain_tag.unwrap_or_else(|| {
            build_scalar_hash_domain_tag(ScalarHashDomainTagConstructorParamsOverrides::default())
        }),
        raw_bytes: overrides
            .raw_bytes
            .unwrap_or_else(|| DEFAULT_RAW_PAYLOAD_BYTES.to_vec()),
        schema,
        frame,
    }
}

/// Override fields for `build_scalar_hash_known_answer_vector`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScalarHashKnownAnswerVectorOverrides {
    /// Optional replacement for `modulus_id`.
    pub modulus_id: Option<ScalarFieldModulusId>,
    /// Optional replacement for `domain_tag`.
    pub domain_tag: Option<ScalarHashDomainTag>,
    /// Optional replacement for `bytes`.
    pub bytes: Option<Vec<u8>>,
    /// Optional replacement for `expected_scalar`.
    pub expected_scalar: Option<ScalarFieldElement>,
}

/// Builds a `ScalarHashKnownAnswerVector` whose default `expected_scalar` is scoped to `modulus_id`.
pub fn build_scalar_hash_known_answer_vector(
    overrides: ScalarHashKnownAnswerVectorOverrides,
) -> ScalarHashKnownAnswerVector {
    let modulus_id = overrides.modulus_id.unwrap_or(ScalarFieldModulusId::Bn254);
    let expected_scalar = overrides.expected_scalar.unwrap_or_else(|| {
        build_scalar_field_element(ScalarFieldElementConstructorParamsOverrides {
            modulus_id: Some(modulus_id),
            canonical_be_bytes: None,
        })
    });
    ScalarHashKnownAnswerVector {
        modulus_id,
        domain_tag: overrides.domain_tag.unwrap_or_else(|| {
            build_scalar_hash_domain_tag(ScalarHashDomainTagConstructorParamsOverrides::default())
        }),
        bytes: overrides
            .bytes
            .unwrap_or_else(|| DEFAULT_RAW_PAYLOAD_BYTES.to_vec()),
        expected_scalar,
    }
}

/// Override fields for `build_scalar_hash_conformance_payload`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScalarHashConformancePayloadOverrides {
    /// Optional replacement for `schemas`.
    pub schemas: Option<Vec<FieldFrameSchema>>,
    /// Optional replacement for `regression_cases`.
    pub regression_cases: Option<Vec<ScalarHashConformanceRegressionCase>>,
    /// Optional replacement for `known_answer_vectors`.
    pub known_answer_vectors: Option<Vec<ScalarHashKnownAnswerVector>>,
}

/// Builds `ScalarHashConformancePayload` populated with multi-kind schemas and in-folder persisted regression cases.
pub fn build_scalar_hash_conformance_payload(
    overrides: ScalarHashConformancePayloadOverrides,
) -> ScalarHashConformancePayload {
    ScalarHashConformancePayload {
        schemas: overrides
            .schemas
            .unwrap_or_else(default_scalar_hash_conformance_schemas),
        regression_cases: overrides
            .regression_cases
            .unwrap_or_else(in_folder_scalar_hash_regression_cases),
        known_answer_vectors: overrides.known_answer_vectors.unwrap_or_default(),
    }
}

/// Override fields for `build_scalar_hash_conformance_success_return`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScalarHashConformanceSuccessReturnOverrides {
    /// Optional replacement for `cases_verified`.
    pub cases_verified: Option<usize>,
}

/// Builds `ScalarHashConformanceSuccessReturn`.
pub fn build_scalar_hash_conformance_success_return(
    overrides: ScalarHashConformanceSuccessReturnOverrides,
) -> ScalarHashConformanceSuccessReturn {
    ScalarHashConformanceSuccessReturn {
        cases_verified: overrides.cases_verified.unwrap_or(1),
    }
}

/// Override fields for `build_scalar_hash_conformance_error`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScalarHashConformanceErrorOverrides {
    /// Optional replacement for `failed_check`.
    pub failed_check: Option<ScalarHashConformanceCheck>,
    /// Optional replacement for `modulus_id`.
    pub modulus_id: Option<ScalarFieldModulusId>,
    /// Optional replacement for `detail`.
    pub detail: Option<String>,
}

/// Builds `ScalarHashConformanceError`.
pub fn build_scalar_hash_conformance_error(
    overrides: ScalarHashConformanceErrorOverrides,
) -> ScalarHashConformanceError {
    ScalarHashConformanceError {
        failed_check: overrides
            .failed_check
            .unwrap_or(ScalarHashConformanceCheck::AlgorithmIdMatch),
        modulus_id: overrides.modulus_id.unwrap_or(ScalarFieldModulusId::Bn254),
        detail: overrides
            .detail
            .unwrap_or_else(|| String::from("conformance check mismatch")),
    }
}
