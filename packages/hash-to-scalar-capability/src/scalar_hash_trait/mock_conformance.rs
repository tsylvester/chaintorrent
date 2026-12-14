//! Four-slot conformance types, `ScalarHashConformanceCheck`, and `ScalarHashConformanceError` for
//! `IHashToScalarCapability` conformance verification.

use std::error::Error;
use std::fmt::{Display, Formatter};

use canonical_codec::field_frame::{FieldFrame, FieldFrameSchema};

use super::interface::{
    HashToScalarAlgorithmId, ScalarFieldElement, ScalarFieldModulusId, ScalarHashDomainTag,
};

/// Closed identifier naming each contract check enforced by `run_hash_to_scalar_conformance`.
///
/// # Examples
///
/// ```
/// // Covers: CR-08, CR-10, BRANCH-CONFORMANCE-CHECK-NAME
/// // Contract: ScalarHashConformanceCheck::name maps each closed check variant to its canonical lowercase spelling.
/// // Arrange: ScalarHashConformanceCheck::RawBytesVsStructuredFrameSeparation alongside ScalarHashConformanceCheck::ALL.
/// // Act: query name() on the variant and inspect ScalarHashConformanceCheck::ALL.
/// // Assert: ALL has 10 variants and name() equals "raw_bytes_vs_structured_frame_separation".
/// use hash_to_scalar_capability::scalar_hash_trait::ScalarHashConformanceCheck;
///
/// // Arrange
/// let check = ScalarHashConformanceCheck::RawBytesVsStructuredFrameSeparation;
///
/// // Act
/// let spelling = check.name();
///
/// // Assert
/// assert_eq!(ScalarHashConformanceCheck::ALL.len(), 10);
/// assert_eq!(spelling, "raw_bytes_vs_structured_frame_separation");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ScalarHashConformanceCheck {
    /// `IHashToScalarCapability::algorithm_id` matches `params.expected_algorithm_id`.
    AlgorithmIdMatch,
    /// Returned `ScalarFieldElement` bytes lie strictly below `modulus_id.modulus_be_bytes()`.
    CanonicalModulusBounds,
    /// Identical `(modulus_id, domain_tag, payload)` inputs map deterministically to equal `ScalarFieldElement`s.
    DeterministicRepeatability,
    /// Distinct `ScalarHashDomainTag` labels map identical payloads to distinct `ScalarFieldElement`s.
    DomainTagSeparation,
    /// Distinct raw byte slices or distinct structured frames map to distinct `ScalarFieldElement`s.
    PayloadSensitivity,
    /// Raw bytes equal to `FieldFrameCodec::encode_frame(frame)` never collide with `hash_frame_to_scalar(frame)`.
    RawBytesVsStructuredFrameSeparation,
    /// Output binds `scalar.modulus_id()` to `params.modulus_id` and varies `as_be_bytes()` across moduli over a sweep.
    ModulusParameterSensitivity,
    /// Raw bytes or serialized inner frames exceeding `MAX_SCALAR_HASH_PAYLOAD_BYTES` fail with `PayloadBytesExceedMax`.
    OversizedPayloadRefusal,
    /// Structured frames violating `payload.schema` fail with `ScalarHashError::CanonicalCodec`.
    FrameSchemaMismatchRefusal,
    /// Every supplied `ScalarHashKnownAnswerVector` reproduces its exact `expected_scalar`.
    KnownAnswerVectorParity,
}

impl ScalarHashConformanceCheck {
    /// Complete ordered list of all ten closed `ScalarHashConformanceCheck` variants.
    pub const ALL: [Self; 10] = [
        Self::AlgorithmIdMatch,
        Self::CanonicalModulusBounds,
        Self::DeterministicRepeatability,
        Self::DomainTagSeparation,
        Self::PayloadSensitivity,
        Self::RawBytesVsStructuredFrameSeparation,
        Self::ModulusParameterSensitivity,
        Self::OversizedPayloadRefusal,
        Self::FrameSchemaMismatchRefusal,
        Self::KnownAnswerVectorParity,
    ];

    /// Total canonical lowercase ASCII spelling for this conformance check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AlgorithmIdMatch => "algorithm_id_match",
            Self::CanonicalModulusBounds => "canonical_modulus_bounds",
            Self::DeterministicRepeatability => "deterministic_repeatability",
            Self::DomainTagSeparation => "domain_tag_separation",
            Self::PayloadSensitivity => "payload_sensitivity",
            Self::RawBytesVsStructuredFrameSeparation => "raw_bytes_vs_structured_frame_separation",
            Self::ModulusParameterSensitivity => "modulus_parameter_sensitivity",
            Self::OversizedPayloadRefusal => "oversized_payload_refusal",
            Self::FrameSchemaMismatchRefusal => "frame_schema_mismatch_refusal",
            Self::KnownAnswerVectorParity => "known_answer_vector_parity",
        }
    }
}

/// Collaborator dependency slot for `run_hash_to_scalar_conformance`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScalarHashConformanceDeps<H> {
    /// Capability implementation under conformance verification.
    pub capability: H,
}

/// Control parameters slot for `run_hash_to_scalar_conformance`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScalarHashConformanceParams {
    /// Expected closed algorithm identifier returned by `IHashToScalarCapability::algorithm_id`.
    pub expected_algorithm_id: HashToScalarAlgorithmId,
    /// Number of seeded `proptest` samples generated per `(modulus_id, schema)` pair.
    pub proptest_cases: u32,
    /// Deterministic `32`-byte ChaCha seed driving `proptest` sample generation.
    pub seed: [u8; 32],
}

/// One persisted `(modulus_id, domain_tag, raw_bytes, schema, frame)` regression fixture replayed ahead of `proptest`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScalarHashConformanceRegressionCase {
    /// Target scalar-field modulus exercised by this regression case.
    pub modulus_id: ScalarFieldModulusId,
    /// Validated domain-separation tag exercised by this regression case.
    pub domain_tag: ScalarHashDomainTag,
    /// Raw byte vector exercised through `hash_bytes_to_scalar`.
    pub raw_bytes: Vec<u8>,
    /// Validated schema exercised through `hash_frame_to_scalar`.
    pub schema: FieldFrameSchema,
    /// Validated structured frame conforming to `schema`.
    pub frame: FieldFrame,
}

/// Pinned known-answer vector checked for exact output parity in `run_hash_to_scalar_conformance`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScalarHashKnownAnswerVector {
    /// Target scalar-field modulus for this known-answer vector.
    pub modulus_id: ScalarFieldModulusId,
    /// Validated domain-separation tag for this known-answer vector.
    pub domain_tag: ScalarHashDomainTag,
    /// Raw input bytes passed to `IHashToScalarCapability::hash_bytes_to_scalar`.
    pub bytes: Vec<u8>,
    /// Exact canonical `ScalarFieldElement` expected for `(modulus_id, domain_tag, bytes)`.
    pub expected_scalar: ScalarFieldElement,
}

/// Runtime payload of schemas, persisted regressions, and known-answer vectors for `run_hash_to_scalar_conformance`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScalarHashConformancePayload {
    /// Validated schemas exercised through boundary fixtures and `arb_field_frame_for_schema`.
    pub schemas: Vec<FieldFrameSchema>,
    /// Persisted regression fixtures replayed before `proptest` generation.
    pub regression_cases: Vec<ScalarHashConformanceRegressionCase>,
    /// Known-answer vectors checked for exact `ScalarFieldElement` parity.
    pub known_answer_vectors: Vec<ScalarHashKnownAnswerVector>,
}

/// Success return value of `run_hash_to_scalar_conformance`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScalarHashConformanceSuccessReturn {
    /// Total number of persisted regressions, boundary/refusal checks, known-answer vectors, and `proptest` samples verified.
    pub cases_verified: usize,
}

/// Typed conformance violation reported by `run_hash_to_scalar_conformance`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScalarHashConformanceError {
    /// Closed `ScalarHashConformanceCheck` contract check that failed.
    pub failed_check: ScalarHashConformanceCheck,
    /// Target `ScalarFieldModulusId` under verification when the check failed.
    pub modulus_id: ScalarFieldModulusId,
    /// Secret-free diagnostic message describing the contract discrepancy.
    pub detail: String,
}

impl Display for ScalarHashConformanceError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "scalar-hash conformance check {} failed for {}: {}",
            self.failed_check.name(),
            self.modulus_id.name(),
            self.detail
        )
    }
}

impl Error for ScalarHashConformanceError {}

/// Two-arm return type for `run_hash_to_scalar_conformance`.
pub type ScalarHashConformanceReturn =
    Result<ScalarHashConformanceSuccessReturn, ScalarHashConformanceError>;
