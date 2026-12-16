//! `ElGamalEnvelopeConformanceCheck` identifier methods, `ElGamalEnvelopeConformanceError` formatting, and `test-support` builders for conformance and cross-library parity structs.

#![allow(clippy::expect_used)]

use std::error::Error;
use std::fmt::{Display, Formatter};

use hash_to_scalar_capability::scalar_hash_trait::{
    AlgorithmIdParams, AlgorithmIdPayload, HashToScalarAlgorithmId, IHashToScalarCapability,
};
use pairing_capability::pairing_trait::{
    DeclarationParams, DeclarationPayload, IPairingCapability, PairingCurveIdentifier,
    SCALAR_CANONICAL_BYTES,
};

use super::interface::{BYTES64_DIGEST_LENGTH, ElGamalEnvelopeIdentifierDomain};
use super::interface_error::{
    CrossLibraryElGamalEnvelopeParityDeps, CrossLibraryElGamalEnvelopeParityParams,
    CrossLibraryElGamalEnvelopeParityPayload, CrossLibraryElGamalEnvelopeParitySuccessReturn,
    ElGamalEnvelopeConformanceCheck, ElGamalEnvelopeConformanceCheckAdmissionReturn,
    ElGamalEnvelopeConformanceDeps, ElGamalEnvelopeConformanceError,
    ElGamalEnvelopeConformanceParams, ElGamalEnvelopeConformancePayload,
    ElGamalEnvelopeConformanceSuccessReturn, ElGamalEnvelopeError, ElGamalEnvelopeRegressionCase,
};
use super::interface_material::ElGamalEnvelopeCapability;
use super::mock::{
    DEFAULT_PUBLIC_KEY_DIGEST_BYTE, DEFAULT_SUITE_ID_BYTE,
    ElGamalEnvelopeCapabilityConstructorParamsOverrides, build_elgamal_envelope_capability,
};
pub use super::mock_conformance_runner::run_elgamal_envelope_conformance;
pub use super::mock_parity_runner::run_cross_library_elgamal_envelope_parity;

const DEFAULT_CONFORMANCE_CASES: u32 = 8;
const DEFAULT_CONFORMANCE_SEED_BYTE: u8 = 0x6A;

impl ElGamalEnvelopeConformanceCheck {
    /// Complete ordered array of all nine closed [`ElGamalEnvelopeConformanceCheck`] variants.
    pub const ALL: [Self; 9] = [
        Self::SuiteDeclarationAdmission,
        Self::DualSecretKeygenHygiene,
        Self::PublicKeyAndPopSubgroupRejection,
        Self::SchnorrPopCompletenessAndSoundness,
        Self::AlternativeDDualPairingHalfParity,
        Self::IndependentWrapCoinsAndMaterialRoundTrip,
        Self::ClassicalProductRoundTripAndSingleUsePreservation,
        Self::CrossAlgebraAndCrossCurveIsolation,
        Self::CrossLibraryByteParity,
    ];

    /// Total canonical lowercase snake-case spelling for this conformance obligation.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SuiteDeclarationAdmission => "suite_declaration_admission",
            Self::DualSecretKeygenHygiene => "dual_secret_keygen_hygiene",
            Self::PublicKeyAndPopSubgroupRejection => "public_key_and_pop_subgroup_rejection",
            Self::SchnorrPopCompletenessAndSoundness => "schnorr_pop_completeness_and_soundness",
            Self::AlternativeDDualPairingHalfParity => "alternative_d_dual_pairing_half_parity",
            Self::IndependentWrapCoinsAndMaterialRoundTrip => {
                "independent_wrap_coins_and_material_round_trip"
            }
            Self::ClassicalProductRoundTripAndSingleUsePreservation => {
                "classical_product_round_trip_and_single_use_preservation"
            }
            Self::CrossAlgebraAndCrossCurveIsolation => "cross_algebra_and_cross_curve_isolation",
            Self::CrossLibraryByteParity => "cross_library_byte_parity",
        }
    }

    /// Admits boundary text matching a declared [`ElGamalEnvelopeConformanceCheck`] spelling.
    pub fn try_from_name(name: &str) -> ElGamalEnvelopeConformanceCheckAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(ElGamalEnvelopeError::UnknownIdentifierName {
            domain: ElGamalEnvelopeIdentifierDomain::ConformanceCheck,
            unrecognized_name: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for ElGamalEnvelopeConformanceCheck {
    type Error = ElGamalEnvelopeError;

    fn try_from(value: &str) -> ElGamalEnvelopeConformanceCheckAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl Display for ElGamalEnvelopeConformanceError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "elgamal_envelope conformance check {} failed: {}",
            self.failed_check.name(),
            self.detail
        )
    }
}

impl Error for ElGamalEnvelopeConformanceError {}

fn seed32_with_low_byte(low_byte: u8) -> [u8; SCALAR_CANONICAL_BYTES] {
    let mut out = [0_u8; SCALAR_CANONICAL_BYTES];
    out[SCALAR_CANONICAL_BYTES.saturating_sub(1)] = low_byte;
    out
}

/// Optional field overrides for [`build_elgamal_envelope_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ElGamalEnvelopeRegressionCaseOverrides {
    /// Optional replacement `label`.
    pub label: Option<String>,
    /// Optional replacement `scalar_x_seed`.
    pub scalar_x_seed: Option<[u8; SCALAR_CANONICAL_BYTES]>,
    /// Optional replacement `scalar_y_seed`.
    pub scalar_y_seed: Option<[u8; SCALAR_CANONICAL_BYTES]>,
    /// Optional replacement `nonce_k1_seed`.
    pub nonce_k1_seed: Option<[u8; SCALAR_CANONICAL_BYTES]>,
    /// Optional replacement `nonce_k2_seed`.
    pub nonce_k2_seed: Option<[u8; SCALAR_CANONICAL_BYTES]>,
    /// Optional replacement `coin_rho_seed`.
    pub coin_rho_seed: Option<[u8; SCALAR_CANONICAL_BYTES]>,
    /// Optional replacement `coin_sigma_seed`.
    pub coin_sigma_seed: Option<[u8; SCALAR_CANONICAL_BYTES]>,
    /// Optional replacement `credential_a_seed`.
    pub credential_a_seed: Option<[u8; SCALAR_CANONICAL_BYTES]>,
    /// Optional replacement `credential_b_seed`.
    pub credential_b_seed: Option<[u8; SCALAR_CANONICAL_BYTES]>,
    /// Optional replacement `suite_id_bytes`.
    pub suite_id_bytes: Option<[u8; BYTES64_DIGEST_LENGTH]>,
    /// Optional replacement `public_key_digest`.
    pub public_key_digest: Option<[u8; BYTES64_DIGEST_LENGTH]>,
}

/// Builds a valid [`ElGamalEnvelopeRegressionCase`] with pairwise-distinct nonzero seeds.
#[must_use]
pub fn build_elgamal_envelope_regression_case(
    overrides: ElGamalEnvelopeRegressionCaseOverrides,
) -> ElGamalEnvelopeRegressionCase {
    ElGamalEnvelopeRegressionCase {
        label: overrides
            .label
            .unwrap_or_else(|| String::from("default_elgamal_envelope_regression")),
        scalar_x_seed: overrides
            .scalar_x_seed
            .unwrap_or_else(|| seed32_with_low_byte(7)),
        scalar_y_seed: overrides
            .scalar_y_seed
            .unwrap_or_else(|| seed32_with_low_byte(11)),
        nonce_k1_seed: overrides
            .nonce_k1_seed
            .unwrap_or_else(|| seed32_with_low_byte(13)),
        nonce_k2_seed: overrides
            .nonce_k2_seed
            .unwrap_or_else(|| seed32_with_low_byte(17)),
        coin_rho_seed: overrides
            .coin_rho_seed
            .unwrap_or_else(|| seed32_with_low_byte(19)),
        coin_sigma_seed: overrides
            .coin_sigma_seed
            .unwrap_or_else(|| seed32_with_low_byte(23)),
        credential_a_seed: overrides
            .credential_a_seed
            .unwrap_or_else(|| seed32_with_low_byte(29)),
        credential_b_seed: overrides
            .credential_b_seed
            .unwrap_or_else(|| seed32_with_low_byte(31)),
        suite_id_bytes: overrides
            .suite_id_bytes
            .unwrap_or([DEFAULT_SUITE_ID_BYTE; BYTES64_DIGEST_LENGTH]),
        public_key_digest: overrides
            .public_key_digest
            .unwrap_or([DEFAULT_PUBLIC_KEY_DIGEST_BYTE; BYTES64_DIGEST_LENGTH]),
    }
}

/// Optional field overrides for [`build_elgamal_envelope_conformance_deps`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ElGamalEnvelopeConformanceDepsOverrides<P, H> {
    /// Optional replacement [`ElGamalEnvelopeCapability`].
    pub capability: Option<ElGamalEnvelopeCapability<P, H>>,
}

impl<P, H> Default for ElGamalEnvelopeConformanceDepsOverrides<P, H> {
    fn default() -> Self {
        Self { capability: None }
    }
}

/// Builds [`ElGamalEnvelopeConformanceDeps`] from handed `pairing` and `scalar_hash` collaborators.
#[must_use]
pub fn build_elgamal_envelope_conformance_deps<
    P: IPairingCapability,
    H: IHashToScalarCapability,
>(
    pairing: P,
    scalar_hash: H,
    overrides: ElGamalEnvelopeConformanceDepsOverrides<P, H>,
) -> ElGamalEnvelopeConformanceDeps<P, H> {
    let capability = overrides.capability.unwrap_or_else(|| {
        build_elgamal_envelope_capability(
            pairing,
            scalar_hash,
            ElGamalEnvelopeCapabilityConstructorParamsOverrides::default(),
        )
    });
    ElGamalEnvelopeConformanceDeps { capability }
}

/// Optional field overrides for [`build_elgamal_envelope_conformance_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ElGamalEnvelopeConformanceParamsOverrides {
    /// Optional replacement `expected_curve`.
    pub expected_curve: Option<PairingCurveIdentifier>,
    /// Optional replacement `expected_scalar_hash_algorithm`.
    pub expected_scalar_hash_algorithm: Option<HashToScalarAlgorithmId>,
    /// Optional replacement `proptest_cases`.
    pub proptest_cases: Option<u32>,
    /// Optional replacement `32`-byte `seed`.
    pub seed: Option<[u8; 32]>,
}

/// Builds [`ElGamalEnvelopeConformanceParams`] (`Bn254` + `CShake256Wide` by default).
#[must_use]
pub fn build_elgamal_envelope_conformance_params(
    overrides: ElGamalEnvelopeConformanceParamsOverrides,
) -> ElGamalEnvelopeConformanceParams {
    ElGamalEnvelopeConformanceParams {
        expected_curve: overrides
            .expected_curve
            .unwrap_or(PairingCurveIdentifier::Bn254),
        expected_scalar_hash_algorithm: overrides
            .expected_scalar_hash_algorithm
            .unwrap_or(HashToScalarAlgorithmId::CShake256Wide),
        proptest_cases: overrides
            .proptest_cases
            .unwrap_or(DEFAULT_CONFORMANCE_CASES),
        seed: overrides
            .seed
            .unwrap_or([DEFAULT_CONFORMANCE_SEED_BYTE; 32]),
    }
}

/// Optional field overrides for [`build_elgamal_envelope_conformance_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ElGamalEnvelopeConformancePayloadOverrides {
    /// Optional replacement `regression_cases`.
    pub regression_cases: Option<Vec<ElGamalEnvelopeRegressionCase>>,
}

/// Builds [`ElGamalEnvelopeConformancePayload`] carrying one valid default regression fixture.
#[must_use]
pub fn build_elgamal_envelope_conformance_payload(
    overrides: ElGamalEnvelopeConformancePayloadOverrides,
) -> ElGamalEnvelopeConformancePayload {
    ElGamalEnvelopeConformancePayload {
        regression_cases: overrides.regression_cases.unwrap_or_else(|| {
            vec![build_elgamal_envelope_regression_case(
                ElGamalEnvelopeRegressionCaseOverrides::default(),
            )]
        }),
    }
}

/// Optional field overrides for [`build_elgamal_envelope_conformance_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ElGamalEnvelopeConformanceSuccessReturnOverrides {
    /// Optional replacement `cases_verified`.
    pub cases_verified: Option<usize>,
}

/// Builds [`ElGamalEnvelopeConformanceSuccessReturn`].
#[must_use]
pub fn build_elgamal_envelope_conformance_success_return(
    overrides: ElGamalEnvelopeConformanceSuccessReturnOverrides,
) -> ElGamalEnvelopeConformanceSuccessReturn {
    ElGamalEnvelopeConformanceSuccessReturn {
        cases_verified: overrides.cases_verified.unwrap_or(1),
    }
}

/// Optional field overrides for [`build_elgamal_envelope_conformance_error`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ElGamalEnvelopeConformanceErrorOverrides {
    /// Optional replacement `failed_check`.
    pub failed_check: Option<ElGamalEnvelopeConformanceCheck>,
    /// Optional replacement `detail`.
    pub detail: Option<String>,
    /// Optional replacement `minimized_regression`.
    pub minimized_regression: Option<Option<Box<ElGamalEnvelopeRegressionCase>>>,
}

/// Builds [`ElGamalEnvelopeConformanceError`].
#[must_use]
pub fn build_elgamal_envelope_conformance_error(
    overrides: ElGamalEnvelopeConformanceErrorOverrides,
) -> ElGamalEnvelopeConformanceError {
    ElGamalEnvelopeConformanceError {
        failed_check: overrides
            .failed_check
            .unwrap_or(ElGamalEnvelopeConformanceCheck::SuiteDeclarationAdmission),
        detail: overrides
            .detail
            .unwrap_or_else(|| String::from("synthetic conformance discrepancy")),
        minimized_regression: overrides.minimized_regression.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_cross_library_elgamal_envelope_parity_deps`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CrossLibraryElGamalEnvelopeParityDepsOverrides<PL, HL, PR, HR> {
    /// Optional replacement `left` capability.
    pub left: Option<ElGamalEnvelopeCapability<PL, HL>>,
    /// Optional replacement `right` capability.
    pub right: Option<ElGamalEnvelopeCapability<PR, HR>>,
}

impl<PL, HL, PR, HR> Default for CrossLibraryElGamalEnvelopeParityDepsOverrides<PL, HL, PR, HR> {
    fn default() -> Self {
        Self {
            left: None,
            right: None,
        }
    }
}

/// Builds [`CrossLibraryElGamalEnvelopeParityDeps`] from handed left and right collaborators.
#[must_use]
pub fn build_cross_library_elgamal_envelope_parity_deps<
    PL: IPairingCapability,
    HL: IHashToScalarCapability,
    PR: IPairingCapability,
    HR: IHashToScalarCapability,
>(
    left_pairing: PL,
    left_scalar_hash: HL,
    right_pairing: PR,
    right_scalar_hash: HR,
    overrides: CrossLibraryElGamalEnvelopeParityDepsOverrides<PL, HL, PR, HR>,
) -> CrossLibraryElGamalEnvelopeParityDeps<PL, HL, PR, HR> {
    let left = overrides.left.unwrap_or_else(|| {
        build_elgamal_envelope_capability(
            left_pairing,
            left_scalar_hash,
            ElGamalEnvelopeCapabilityConstructorParamsOverrides::default(),
        )
    });
    let right = overrides.right.unwrap_or_else(|| {
        let target_curve = left
            .pairing
            .declaration(DeclarationParams, DeclarationPayload)
            .curve();
        let target_alg = left
            .scalar_hash
            .algorithm_id(AlgorithmIdParams, AlgorithmIdPayload);
        build_elgamal_envelope_capability(
            right_pairing,
            right_scalar_hash,
            ElGamalEnvelopeCapabilityConstructorParamsOverrides {
                expected_curve: Some(target_curve),
                expected_scalar_hash_algorithm: Some(target_alg),
            },
        )
    });
    CrossLibraryElGamalEnvelopeParityDeps { left, right }
}

/// Optional field overrides for [`build_cross_library_elgamal_envelope_parity_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CrossLibraryElGamalEnvelopeParityParamsOverrides {
    /// Optional replacement `expected_curve`.
    pub expected_curve: Option<PairingCurveIdentifier>,
}

/// Builds [`CrossLibraryElGamalEnvelopeParityParams`] (`Bn254` by default).
#[must_use]
pub fn build_cross_library_elgamal_envelope_parity_params(
    overrides: CrossLibraryElGamalEnvelopeParityParamsOverrides,
) -> CrossLibraryElGamalEnvelopeParityParams {
    CrossLibraryElGamalEnvelopeParityParams {
        expected_curve: overrides
            .expected_curve
            .unwrap_or(PairingCurveIdentifier::Bn254),
    }
}

/// Optional field overrides for [`build_cross_library_elgamal_envelope_parity_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CrossLibraryElGamalEnvelopeParityPayloadOverrides {
    /// Optional replacement `fixtures`.
    pub fixtures: Option<Vec<ElGamalEnvelopeRegressionCase>>,
}

/// Builds [`CrossLibraryElGamalEnvelopeParityPayload`] carrying two distinct deterministic seed fixtures.
#[must_use]
pub fn build_cross_library_elgamal_envelope_parity_payload(
    overrides: CrossLibraryElGamalEnvelopeParityPayloadOverrides,
) -> CrossLibraryElGamalEnvelopeParityPayload {
    CrossLibraryElGamalEnvelopeParityPayload {
        fixtures: overrides.fixtures.unwrap_or_else(|| {
            vec![
                build_elgamal_envelope_regression_case(
                    ElGamalEnvelopeRegressionCaseOverrides::default(),
                ),
                build_elgamal_envelope_regression_case(ElGamalEnvelopeRegressionCaseOverrides {
                    label: Some(String::from("second_cross_library_fixture")),
                    scalar_x_seed: Some(seed32_with_low_byte(43)),
                    scalar_y_seed: Some(seed32_with_low_byte(47)),
                    nonce_k1_seed: Some(seed32_with_low_byte(53)),
                    nonce_k2_seed: Some(seed32_with_low_byte(59)),
                    coin_rho_seed: Some(seed32_with_low_byte(61)),
                    coin_sigma_seed: Some(seed32_with_low_byte(67)),
                    credential_a_seed: Some(seed32_with_low_byte(71)),
                    credential_b_seed: Some(seed32_with_low_byte(73)),
                    ..ElGamalEnvelopeRegressionCaseOverrides::default()
                }),
            ]
        }),
    }
}

/// Optional field overrides for [`build_cross_library_elgamal_envelope_parity_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CrossLibraryElGamalEnvelopeParitySuccessReturnOverrides {
    /// Optional replacement `cases_verified`.
    pub cases_verified: Option<usize>,
}

/// Builds [`CrossLibraryElGamalEnvelopeParitySuccessReturn`].
#[must_use]
pub fn build_cross_library_elgamal_envelope_parity_success_return(
    overrides: CrossLibraryElGamalEnvelopeParitySuccessReturnOverrides,
) -> CrossLibraryElGamalEnvelopeParitySuccessReturn {
    CrossLibraryElGamalEnvelopeParitySuccessReturn {
        cases_verified: overrides.cases_verified.unwrap_or(2),
    }
}
