//! Conformance and cross-library parity types, builders, and `run_cross_library_pairing_parity` for [`super`].

#![allow(clippy::expect_used)]

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface::{
    BN254_TARGET_GROUP_BYTES, PairingCapabilityDeclaration, PairingCapabilityError,
    PairingCurveIdentifier, SCALAR_CANONICAL_BYTES, SourceGroupEncodingFormat,
    WIDE_SCALAR_REDUCTION_BYTES,
};
use super::mock::{
    PairingCapabilityDeclarationConstructorParamsOverrides, build_pairing_capability_declaration,
};

/// Closed identifier naming each conformance or cross-library parity obligation verified by `test-support` runners.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PairingConformanceCheck {
    /// `IPairingCapability::declaration` matches `expected_declaration`.
    DeclarationEquality,
    /// `admit_pairing_collaborator` accepts matching parameters and refuses curve, verifier-form, encoding, and modulus mismatches.
    CollaboratorAdmission,
    /// `Fr` constants, constant-time zero detection, limb-redacting `Debug`, and ring identities hold.
    ScalarFieldLaws,
    /// `Fr` multiplicative inversion refuses `0` and satisfies `a * a^{-1} == 1` for nonzero `a`.
    ScalarInversion,
    /// `decode_scalar`, `decode_secret_scalar`, and `encode_scalar` enforce `32`-byte width, `< r` canonicality, and `ScalarZeroPolicy`.
    ScalarCanonicalCodec,
    /// `encode_secret_scalar` and `64`-byte `reduce_wide_scalar` / `reduce_secret_wide_scalar` agree across public and `SecretWrapper` paths.
    ScalarSecretCustodyAndWideReduction,
    /// `G1` and `G2` identity, generator, negation, addition, and scalar-multiplication group laws hold.
    SourceGroupLaws,
    /// `g1_msm` and `g2_msm` enforce `1..=MAX_MSM_TERMS` bounds and match sequential scalar-mul accumulation.
    MsmBoundsAndEquivalence,
    /// `EvmPrecompile` (`EVM_ABI_WORD_BYTES`-aligned) and `Compressed` `G1`/`G2` encodings round-trip and pass subgroup checks.
    SourceGroupWireAlignmentAndRoundTrip,
    /// Point codecs and subgroup checks reject wrong lengths, malformed flags/padding, `>= p` coordinates, off-curve points, disallowed identity, and cofactor cosets.
    SourceGroupMalformedAndSubgroupRefusals,
    /// `pairing_product_is_one` and `encode_pairing_product` enforce `1..=MAX_PAIRING_PRODUCT_PAIRS` bounds, custody descriptors, and bilinearity.
    PairingArityAndBilinearity,
    /// `encode_pairing_product` on `(G1_generator, G2_generator)` matches `expected_generator_pairing_gt_bytes`.
    GeneratorTargetGroupVector,
    /// Every supplied `PairingKnownAnswerVector` decodes cleanly and matches `expected_product_is_one` and `expected_gt_bytes`.
    KnownAnswerVector,
    /// `left` and `right` curve backends report identical [`PairingCapabilityDeclaration`] descriptors.
    CrossLibraryDeclaration,
    /// `left` and `right` curve backends emit identical canonical `32`-byte `Scalar` encodings across operations.
    CrossLibraryScalarEncoding,
    /// `left` and `right` curve backends emit identical `EvmPrecompile` and `Compressed` `G1` and `G2` encodings (including MSM).
    CrossLibrarySourceGroupEncoding,
    /// `left` and `right` curve backends emit identical `pairing_product_is_one` boolean verdicts.
    CrossLibraryPairingVerdict,
    /// `left` and `right` curve backends emit identical exact `(p^12 - 1) / r` `SecretWrapper` target-group bytes.
    CrossLibraryTargetGroupEncoding,
}

impl PairingConformanceCheck {
    /// Complete ordered list of all `18` conformance and cross-library parity obligations.
    pub const ALL: [Self; 18] = [
        Self::DeclarationEquality,
        Self::CollaboratorAdmission,
        Self::ScalarFieldLaws,
        Self::ScalarInversion,
        Self::ScalarCanonicalCodec,
        Self::ScalarSecretCustodyAndWideReduction,
        Self::SourceGroupLaws,
        Self::MsmBoundsAndEquivalence,
        Self::SourceGroupWireAlignmentAndRoundTrip,
        Self::SourceGroupMalformedAndSubgroupRefusals,
        Self::PairingArityAndBilinearity,
        Self::GeneratorTargetGroupVector,
        Self::KnownAnswerVector,
        Self::CrossLibraryDeclaration,
        Self::CrossLibraryScalarEncoding,
        Self::CrossLibrarySourceGroupEncoding,
        Self::CrossLibraryPairingVerdict,
        Self::CrossLibraryTargetGroupEncoding,
    ];

    /// Total canonical snake-case spelling for this conformance obligation.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DeclarationEquality => "declaration_equality",
            Self::CollaboratorAdmission => "collaborator_admission",
            Self::ScalarFieldLaws => "scalar_field_laws",
            Self::ScalarInversion => "scalar_inversion",
            Self::ScalarCanonicalCodec => "scalar_canonical_codec",
            Self::ScalarSecretCustodyAndWideReduction => "scalar_secret_custody_and_wide_reduction",
            Self::SourceGroupLaws => "source_group_laws",
            Self::MsmBoundsAndEquivalence => "msm_bounds_and_equivalence",
            Self::SourceGroupWireAlignmentAndRoundTrip => {
                "source_group_wire_alignment_and_round_trip"
            }
            Self::SourceGroupMalformedAndSubgroupRefusals => {
                "source_group_malformed_and_subgroup_refusals"
            }
            Self::PairingArityAndBilinearity => "pairing_arity_and_bilinearity",
            Self::GeneratorTargetGroupVector => "generator_target_group_vector",
            Self::KnownAnswerVector => "known_answer_vector",
            Self::CrossLibraryDeclaration => "cross_library_declaration",
            Self::CrossLibraryScalarEncoding => "cross_library_scalar_encoding",
            Self::CrossLibrarySourceGroupEncoding => "cross_library_source_group_encoding",
            Self::CrossLibraryPairingVerdict => "cross_library_pairing_verdict",
            Self::CrossLibraryTargetGroupEncoding => "cross_library_target_group_encoding",
        }
    }
}

/// One encoded source-group point sample paired with its [`SourceGroupEncodingFormat`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PairingPointFixture<'a> {
    /// Wire encoding format of `bytes`.
    pub format: SourceGroupEncodingFormat,
    /// Encoded point wire bytes (such as an on-curve/on-twist cofactor-coset sample outside the `r`-torsion subgroup).
    pub bytes: &'a [u8],
}

/// One encoded `(G1, G2)` pair entry inside a [`PairingKnownAnswerVector`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PairingKnownAnswerPair<'a> {
    /// Encoded `G1` point bytes in the enclosing vector's `format`.
    pub g1_bytes: &'a [u8],
    /// Encoded `G2` point bytes in the enclosing vector's `format`.
    pub g2_bytes: &'a [u8],
}

/// Standards (`EIP-197`, `EIP-2537`, CFRG) or exact `(p^12 - 1) / r` Miller-loop pairing test vector.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PairingKnownAnswerVector<'a> {
    /// Non-secret diagnostic vector label.
    pub label: &'a str,
    /// Wire encoding format used by every entry in `pairs`.
    pub format: SourceGroupEncodingFormat,
    /// Non-empty `(G1, G2)` encoded pairs (`1..=MAX_PAIRING_PRODUCT_PAIRS`).
    pub pairs: &'a [PairingKnownAnswerPair<'a>],
    /// Expected boolean verdict of `pairing_product_is_one` over `pairs`.
    pub expected_product_is_one: bool,
    /// Optional exact `(p^12 - 1) / r` `12`-coefficient `Fp12` target-group bytes (`384`B or `576`B).
    pub expected_gt_bytes: Option<&'a [u8]>,
}

/// Collaborator dependency slot for `run_pairing_capability_conformance`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PairingConformanceDeps<'a, P> {
    /// Pairing capability backend under conformance verification.
    pub capability: &'a P,
}

/// Expected declaration parameters for `run_pairing_capability_conformance`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PairingConformanceParams {
    /// Expected curve-consistent [`PairingCapabilityDeclaration`] of `deps.capability`.
    pub expected_declaration: PairingCapabilityDeclaration,
}

/// Curve-specific generator `GT` bytes, cofactor-coset subgroup fixtures, and known-answer vectors for `run_pairing_capability_conformance`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PairingConformanceFixtures<'a> {
    /// Expected exact `(p^12 - 1) / r` target-group encoding of `e(g1_generator, g2_generator)`.
    pub expected_generator_pairing_gt_bytes: &'a [u8],
    /// Standards and exact `(p^12 - 1) / r` Miller-loop pairing vectors.
    pub known_answer_vectors: &'a [PairingKnownAnswerVector<'a>],
    /// Valid on-curve `G1` points lying outside the prime-order `r`-torsion subgroup (empty on cofactor-`1` `BN254` `G1`).
    pub g1_outside_subgroup_samples: &'a [PairingPointFixture<'a>],
    /// Valid on-twist `G2` points lying in a nontrivial cofactor coset outside the prime-order `r`-torsion subgroup.
    pub g2_outside_subgroup_samples: &'a [PairingPointFixture<'a>],
}

/// Summary returned when `run_pairing_capability_conformance` passes every obligation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PairingConformanceSuccessReturn {
    /// Confirmed curve identifier of the conformant backend.
    pub curve: PairingCurveIdentifier,
    /// Number of conformance check groups and known-answer vectors verified.
    pub checks_verified: usize,
}

/// Collaborator dependency slot for `run_cross_library_pairing_parity`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CrossLibraryPairingParityDeps<'a, L, R> {
    /// Left curve backend under cross-library parity comparison.
    pub left: &'a L,
    /// Right curve backend under cross-library parity comparison.
    pub right: &'a R,
}

/// Control parameters for `run_cross_library_pairing_parity`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CrossLibraryPairingParityParams;

/// Seeded sample payload for `run_cross_library_pairing_parity`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CrossLibraryPairingParityPayload<'a> {
    /// Deterministic `u64` scalar seeds exercised across single-element, MSM, and multi-pair products.
    pub scalar_seeds: &'a [u64],
}

/// Summary returned when `run_cross_library_pairing_parity` confirms bit-for-bit parity across `left` and `right`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CrossLibraryPairingParitySuccessReturn {
    /// Shared curve identifier reported by both `left` and `right`.
    pub curve: PairingCurveIdentifier,
    /// Number of seeded samples and multi-pair parity checks verified.
    pub samples_verified: usize,
}

/// Secret-free typed conformance or cross-library parity violation returned by `run_pairing_capability_conformance` and `run_cross_library_pairing_parity`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PairingConformanceError {
    /// `capability.declaration(...)` disagreed with `expected_declaration` or `right.declaration(...)`.
    DeclarationMismatch {
        /// Expected [`PairingCapabilityDeclaration`].
        expected: PairingCapabilityDeclaration,
        /// Actual [`PairingCapabilityDeclaration`] reported by the offending backend.
        actual: PairingCapabilityDeclaration,
    },
    /// A valid operation returned an unexpected [`PairingCapabilityError`].
    UnexpectedCapabilityError {
        /// Conformance obligation during which the error occurred.
        check: PairingConformanceCheck,
        /// Underlying [`PairingCapabilityError`] surfaced unchanged.
        error: PairingCapabilityError,
    },
    /// An algebraic law, codec round trip, arity/subgroup refusal, or generator `GT` check failed.
    ObligationViolated {
        /// Conformance obligation that failed.
        check: PairingConformanceCheck,
        /// Secret-free static diagnostic identifying the violated sub-check.
        detail: &'static str,
    },
    /// A [`PairingKnownAnswerVector`] failed decode, boolean product verdict, or exact `GT` byte comparison.
    KnownAnswerFailed {
        /// Conformance obligation (`PairingConformanceCheck::KnownAnswerVector`).
        check: PairingConformanceCheck,
        /// Vector `label` identifying the failed standards or Miller-loop vector.
        label: String,
        /// Secret-free static diagnostic identifying the mismatch.
        detail: &'static str,
    },
    /// `left` and `right` curve backends diverged on canonical encodings, verdicts, or `GT` bytes.
    CrossLibraryDivergence {
        /// Cross-library parity obligation that diverged.
        check: PairingConformanceCheck,
        /// Optional `u64` seed at which divergence was detected.
        seed: Option<u64>,
        /// Secret-free static diagnostic identifying the diverging output.
        detail: &'static str,
    },
}

impl Display for PairingConformanceError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DeclarationMismatch { expected, actual } => write!(
                f,
                "pairing capability declaration mismatch (expected curve {}, actual curve {})",
                expected.curve().name(),
                actual.curve().name()
            ),
            Self::UnexpectedCapabilityError { check, error } => write!(
                f,
                "pairing conformance check {} encountered unexpected capability error: {error}",
                check.name()
            ),
            Self::ObligationViolated { check, detail } => write!(
                f,
                "pairing conformance check {} violated: {detail}",
                check.name()
            ),
            Self::KnownAnswerFailed {
                check,
                label,
                detail,
            } => write!(
                f,
                "pairing conformance check {} failed on vector {label}: {detail}",
                check.name()
            ),
            Self::CrossLibraryDivergence {
                check,
                seed,
                detail,
            } => write!(
                f,
                "cross-library pairing parity check {} diverged (seed {seed:?}): {detail}",
                check.name()
            ),
        }
    }
}

impl Error for PairingConformanceError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::UnexpectedCapabilityError { error, .. } => Some(error),
            Self::DeclarationMismatch { .. }
            | Self::ObligationViolated { .. }
            | Self::KnownAnswerFailed { .. }
            | Self::CrossLibraryDivergence { .. } => None,
        }
    }
}

/// Named two-arm outcome of `run_pairing_capability_conformance`.
pub type PairingConformanceReturn =
    Result<PairingConformanceSuccessReturn, PairingConformanceError>;

/// Named two-arm outcome of `run_cross_library_pairing_parity`.
pub type CrossLibraryPairingParityReturn =
    Result<CrossLibraryPairingParitySuccessReturn, PairingConformanceError>;

const DEFAULT_FIXTURE_POINT_BYTES: [u8; SCALAR_CANONICAL_BYTES] = [
    0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0,
];
const DEFAULT_FIXTURE_G2_COMPRESSED_BYTES: [u8; WIDE_SCALAR_REDUCTION_BYTES] = [
    0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0,
];
const DEFAULT_KNOWN_ANSWER_PAIR: [PairingKnownAnswerPair<'static>; 1] = [PairingKnownAnswerPair {
    g1_bytes: &DEFAULT_FIXTURE_POINT_BYTES,
    g2_bytes: &DEFAULT_FIXTURE_G2_COMPRESSED_BYTES,
}];
const DEFAULT_GENERATOR_GT_BYTES: [u8; BN254_TARGET_GROUP_BYTES] = [0_u8; BN254_TARGET_GROUP_BYTES];
const DEFAULT_PARITY_SCALAR_SEEDS: [u64; 4] = [1, 2, 7, 19];

/// Optional field overrides for [`build_pairing_point_fixture`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PairingPointFixtureOverrides<'a> {
    /// Optional replacement [`SourceGroupEncodingFormat`].
    pub format: Option<SourceGroupEncodingFormat>,
    /// Optional replacement wire byte slice.
    pub bytes: Option<&'a [u8]>,
}

/// Builds a [`PairingPointFixture`].
#[must_use]
pub fn build_pairing_point_fixture<'a>(
    overrides: PairingPointFixtureOverrides<'a>,
) -> PairingPointFixture<'a> {
    PairingPointFixture {
        format: overrides
            .format
            .unwrap_or(SourceGroupEncodingFormat::Compressed),
        bytes: overrides.bytes.unwrap_or(&DEFAULT_FIXTURE_POINT_BYTES),
    }
}

/// Optional field overrides for [`build_pairing_known_answer_pair`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PairingKnownAnswerPairOverrides<'a> {
    /// Optional replacement `G1` encoded bytes.
    pub g1_bytes: Option<&'a [u8]>,
    /// Optional replacement `G2` encoded bytes.
    pub g2_bytes: Option<&'a [u8]>,
}

/// Builds a [`PairingKnownAnswerPair`].
#[must_use]
pub fn build_pairing_known_answer_pair<'a>(
    overrides: PairingKnownAnswerPairOverrides<'a>,
) -> PairingKnownAnswerPair<'a> {
    PairingKnownAnswerPair {
        g1_bytes: overrides.g1_bytes.unwrap_or(&DEFAULT_FIXTURE_POINT_BYTES),
        g2_bytes: overrides
            .g2_bytes
            .unwrap_or(&DEFAULT_FIXTURE_G2_COMPRESSED_BYTES),
    }
}

/// Optional field overrides for [`build_pairing_known_answer_vector`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PairingKnownAnswerVectorOverrides<'a> {
    /// Optional replacement diagnostic vector label.
    pub label: Option<&'a str>,
    /// Optional replacement [`SourceGroupEncodingFormat`].
    pub format: Option<SourceGroupEncodingFormat>,
    /// Optional replacement `(G1, G2)` pair slice.
    pub pairs: Option<&'a [PairingKnownAnswerPair<'a>]>,
    /// Optional replacement `expected_product_is_one` verdict.
    pub expected_product_is_one: Option<bool>,
    /// Optional replacement `expected_gt_bytes` option.
    pub expected_gt_bytes: Option<Option<&'a [u8]>>,
}

/// Builds a [`PairingKnownAnswerVector`].
#[must_use]
pub fn build_pairing_known_answer_vector<'a>(
    overrides: PairingKnownAnswerVectorOverrides<'a>,
) -> PairingKnownAnswerVector<'a> {
    PairingKnownAnswerVector {
        label: overrides.label.unwrap_or("identity_compressed_pair"),
        format: overrides
            .format
            .unwrap_or(SourceGroupEncodingFormat::Compressed),
        pairs: overrides.pairs.unwrap_or(&DEFAULT_KNOWN_ANSWER_PAIR),
        expected_product_is_one: overrides.expected_product_is_one.unwrap_or(true),
        expected_gt_bytes: overrides.expected_gt_bytes.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_pairing_conformance_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PairingConformanceDepsOverrides;

/// Builds [`PairingConformanceDeps`] over a handed `capability` reference.
#[must_use]
pub const fn build_pairing_conformance_deps<'a, P>(
    capability: &'a P,
    _overrides: PairingConformanceDepsOverrides,
) -> PairingConformanceDeps<'a, P> {
    PairingConformanceDeps { capability }
}

/// Optional field overrides for [`build_pairing_conformance_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PairingConformanceParamsOverrides {
    /// Optional replacement `expected_declaration`.
    pub expected_declaration: Option<PairingCapabilityDeclaration>,
}

/// Builds [`PairingConformanceParams`] (`BN254` declaration by default).
#[must_use]
pub fn build_pairing_conformance_params(
    overrides: PairingConformanceParamsOverrides,
) -> PairingConformanceParams {
    PairingConformanceParams {
        expected_declaration: overrides.expected_declaration.unwrap_or_else(|| {
            build_pairing_capability_declaration(
                PairingCapabilityDeclarationConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_pairing_conformance_fixtures`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PairingConformanceFixturesOverrides<'a> {
    /// Optional replacement `expected_generator_pairing_gt_bytes`.
    pub expected_generator_pairing_gt_bytes: Option<&'a [u8]>,
    /// Optional replacement `known_answer_vectors`.
    pub known_answer_vectors: Option<&'a [PairingKnownAnswerVector<'a>]>,
    /// Optional replacement `g1_outside_subgroup_samples`.
    pub g1_outside_subgroup_samples: Option<&'a [PairingPointFixture<'a>]>,
    /// Optional replacement `g2_outside_subgroup_samples`.
    pub g2_outside_subgroup_samples: Option<&'a [PairingPointFixture<'a>]>,
}

/// Builds [`PairingConformanceFixtures`].
#[must_use]
pub fn build_pairing_conformance_fixtures<'a>(
    overrides: PairingConformanceFixturesOverrides<'a>,
) -> PairingConformanceFixtures<'a> {
    PairingConformanceFixtures {
        expected_generator_pairing_gt_bytes: overrides
            .expected_generator_pairing_gt_bytes
            .unwrap_or(&DEFAULT_GENERATOR_GT_BYTES),
        known_answer_vectors: overrides.known_answer_vectors.unwrap_or(&[]),
        g1_outside_subgroup_samples: overrides.g1_outside_subgroup_samples.unwrap_or(&[]),
        g2_outside_subgroup_samples: overrides.g2_outside_subgroup_samples.unwrap_or(&[]),
    }
}

/// Optional field overrides for [`build_pairing_conformance_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PairingConformanceSuccessReturnOverrides {
    /// Optional replacement `curve`.
    pub curve: Option<PairingCurveIdentifier>,
    /// Optional replacement `checks_verified`.
    pub checks_verified: Option<usize>,
}

/// Builds [`PairingConformanceSuccessReturn`].
#[must_use]
pub fn build_pairing_conformance_success_return(
    overrides: PairingConformanceSuccessReturnOverrides,
) -> PairingConformanceSuccessReturn {
    PairingConformanceSuccessReturn {
        curve: overrides.curve.unwrap_or(PairingCurveIdentifier::Bn254),
        checks_verified: overrides.checks_verified.unwrap_or(13),
    }
}

/// Optional field overrides for [`build_cross_library_pairing_parity_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CrossLibraryPairingParityDepsOverrides;

/// Builds [`CrossLibraryPairingParityDeps`] over handed `left` and `right` capability references.
#[must_use]
pub const fn build_cross_library_pairing_parity_deps<'a, L, R>(
    left: &'a L,
    right: &'a R,
    _overrides: CrossLibraryPairingParityDepsOverrides,
) -> CrossLibraryPairingParityDeps<'a, L, R> {
    CrossLibraryPairingParityDeps { left, right }
}

/// Optional field overrides for [`build_cross_library_pairing_parity_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CrossLibraryPairingParityParamsOverrides;

/// Builds [`CrossLibraryPairingParityParams`].
#[must_use]
pub const fn build_cross_library_pairing_parity_params(
    _overrides: CrossLibraryPairingParityParamsOverrides,
) -> CrossLibraryPairingParityParams {
    CrossLibraryPairingParityParams
}

/// Optional field overrides for [`build_cross_library_pairing_parity_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CrossLibraryPairingParityPayloadOverrides<'a> {
    /// Optional replacement `scalar_seeds`.
    pub scalar_seeds: Option<&'a [u64]>,
}

/// Builds [`CrossLibraryPairingParityPayload`].
#[must_use]
pub fn build_cross_library_pairing_parity_payload<'a>(
    overrides: CrossLibraryPairingParityPayloadOverrides<'a>,
) -> CrossLibraryPairingParityPayload<'a> {
    CrossLibraryPairingParityPayload {
        scalar_seeds: overrides
            .scalar_seeds
            .unwrap_or(&DEFAULT_PARITY_SCALAR_SEEDS),
    }
}

/// Optional field overrides for [`build_cross_library_pairing_parity_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CrossLibraryPairingParitySuccessReturnOverrides {
    /// Optional replacement `curve`.
    pub curve: Option<PairingCurveIdentifier>,
    /// Optional replacement `samples_verified`.
    pub samples_verified: Option<usize>,
}

/// Builds [`CrossLibraryPairingParitySuccessReturn`].
#[must_use]
pub fn build_cross_library_pairing_parity_success_return(
    overrides: CrossLibraryPairingParitySuccessReturnOverrides,
) -> CrossLibraryPairingParitySuccessReturn {
    CrossLibraryPairingParitySuccessReturn {
        curve: overrides.curve.unwrap_or(PairingCurveIdentifier::Bn254),
        samples_verified: overrides
            .samples_verified
            .unwrap_or(DEFAULT_PARITY_SCALAR_SEEDS.len()),
    }
}
