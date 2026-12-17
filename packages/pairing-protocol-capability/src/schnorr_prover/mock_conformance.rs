//! [`SchnorrProverConformanceCheck`] identifier methods, [`SchnorrProverConformanceError`] formatting, `test-support` conformance/parity builders, and production-typed function mocks (`mock_run_schnorr_prover_conformance`, `mock_run_cross_library_schnorr_prover_parity`).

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

use super::interface::SchnorrProverIdentifierDomain;
use super::interface_error::{
    CrossLibrarySchnorrProverParityDeps, CrossLibrarySchnorrProverParityParams,
    CrossLibrarySchnorrProverParityPayload, CrossLibrarySchnorrProverParityReturn,
    CrossLibrarySchnorrProverParitySuccessReturn, SchnorrProverConformanceCheck,
    SchnorrProverConformanceCheckAdmissionReturn, SchnorrProverConformanceDeps,
    SchnorrProverConformanceError, SchnorrProverConformanceParams, SchnorrProverConformancePayload,
    SchnorrProverConformanceReturn, SchnorrProverConformanceSuccessReturn, SchnorrProverError,
    SchnorrProverRegressionCase,
};
use super::interface_material::SchnorrProverCapability;
use super::mock::{
    SchnorrProverCapabilityConstructorParamsOverrides, build_schnorr_prover_capability,
};
use super::mock_fixtures::seed_bytes32;

const DEFAULT_PROPTEST_CASES: u32 = 6;
const DEFAULT_CONFORMANCE_SEED_BYTE: u8 = 0x5C;

impl SchnorrProverConformanceCheck {
    /// Complete ordered array of all eight closed [`SchnorrProverConformanceCheck`] variants.
    pub const ALL: [Self; 8] = [
        Self::CollaboratorAndSuiteAdmission,
        Self::VerificationAnchorIdentityBinding,
        Self::ChallengeTranscriptDeterminismAndSensitivity,
        Self::MintAndReplacementRelationEnforcement,
        Self::ChainedResaleAndAssetGrantEnforcement,
        Self::EntitlementGrantRefusalAndSingleUseRecovery,
        Self::AlternativeDConjunctivePairingHalfBorrowProving,
        Self::CrossLibraryByteParity,
    ];

    /// Total canonical lowercase snake-case spelling for this conformance obligation.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::CollaboratorAndSuiteAdmission => "collaborator_and_suite_admission",
            Self::VerificationAnchorIdentityBinding => "verification_anchor_identity_binding",
            Self::ChallengeTranscriptDeterminismAndSensitivity => {
                "challenge_transcript_determinism_and_sensitivity"
            }
            Self::MintAndReplacementRelationEnforcement => {
                "mint_and_replacement_relation_enforcement"
            }
            Self::ChainedResaleAndAssetGrantEnforcement => {
                "chained_resale_and_asset_grant_enforcement"
            }
            Self::EntitlementGrantRefusalAndSingleUseRecovery => {
                "entitlement_grant_refusal_and_single_use_recovery"
            }
            Self::AlternativeDConjunctivePairingHalfBorrowProving => {
                "alternative_d_conjunctive_pairing_half_borrow_proving"
            }
            Self::CrossLibraryByteParity => "cross_library_byte_parity",
        }
    }

    /// Distinct nonzero `u8` tag (`1_u8..=8_u8`, `0_u8` reserved).
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::CollaboratorAndSuiteAdmission => 1_u8,
            Self::VerificationAnchorIdentityBinding => 2_u8,
            Self::ChallengeTranscriptDeterminismAndSensitivity => 3_u8,
            Self::MintAndReplacementRelationEnforcement => 4_u8,
            Self::ChainedResaleAndAssetGrantEnforcement => 5_u8,
            Self::EntitlementGrantRefusalAndSingleUseRecovery => 6_u8,
            Self::AlternativeDConjunctivePairingHalfBorrowProving => 7_u8,
            Self::CrossLibraryByteParity => 8_u8,
        }
    }

    /// Admits boundary text matching a declared [`SchnorrProverConformanceCheck`] spelling.
    pub fn try_from_name(name: &str) -> SchnorrProverConformanceCheckAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(SchnorrProverError::UnknownIdentifierName {
            domain: SchnorrProverIdentifierDomain::ConformanceCheck,
            unrecognized_name: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for SchnorrProverConformanceCheck {
    type Error = SchnorrProverError;

    fn try_from(value: &str) -> SchnorrProverConformanceCheckAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl Display for SchnorrProverConformanceError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "schnorr_prover conformance check {} failed: {}",
            self.failed_check.name(),
            self.detail
        )
    }
}

impl Error for SchnorrProverConformanceError {}

/// Optional field overrides for [`build_schnorr_prover_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SchnorrProverRegressionCaseOverrides {
    /// Optional replacement `label`.
    pub label: Option<String>,
    /// Optional replacement `master_alpha_seed`.
    pub master_alpha_seed: Option<[u8; SCALAR_CANONICAL_BYTES]>,
    /// Optional replacement `issuance_r_seed`.
    pub issuance_r_seed: Option<[u8; SCALAR_CANONICAL_BYTES]>,
    /// Optional replacement `author_x_seed`.
    pub author_x_seed: Option<[u8; SCALAR_CANONICAL_BYTES]>,
    /// Optional replacement `author_y_seed`.
    pub author_y_seed: Option<[u8; SCALAR_CANONICAL_BYTES]>,
    /// Optional replacement `recipient_x_seed`.
    pub recipient_x_seed: Option<[u8; SCALAR_CANONICAL_BYTES]>,
    /// Optional replacement `recipient_y_seed`.
    pub recipient_y_seed: Option<[u8; SCALAR_CANONICAL_BYTES]>,
    /// Optional replacement `rerandomization_s_seed`.
    pub rerandomization_s_seed: Option<[u8; SCALAR_CANONICAL_BYTES]>,
    /// Optional replacement `coin_rho_seed`.
    pub coin_rho_seed: Option<[u8; SCALAR_CANONICAL_BYTES]>,
    /// Optional replacement `coin_sigma_seed`.
    pub coin_sigma_seed: Option<[u8; SCALAR_CANONICAL_BYTES]>,
    /// Optional replacement `nonce_seeds`.
    pub nonce_seeds: Option<[[u8; SCALAR_CANONICAL_BYTES]; 5]>,
}

/// Builds a valid [`SchnorrProverRegressionCase`] with pairwise-distinct nonzero seeds.
#[must_use]
pub fn build_schnorr_prover_regression_case(
    overrides: SchnorrProverRegressionCaseOverrides,
) -> SchnorrProverRegressionCase {
    SchnorrProverRegressionCase {
        label: overrides
            .label
            .unwrap_or_else(|| String::from("default_schnorr_prover_regression")),
        master_alpha_seed: overrides
            .master_alpha_seed
            .unwrap_or_else(|| seed_bytes32(3)),
        issuance_r_seed: overrides.issuance_r_seed.unwrap_or_else(|| seed_bytes32(5)),
        author_x_seed: overrides.author_x_seed.unwrap_or_else(|| seed_bytes32(7)),
        author_y_seed: overrides.author_y_seed.unwrap_or_else(|| seed_bytes32(11)),
        recipient_x_seed: overrides
            .recipient_x_seed
            .unwrap_or_else(|| seed_bytes32(13)),
        recipient_y_seed: overrides
            .recipient_y_seed
            .unwrap_or_else(|| seed_bytes32(17)),
        rerandomization_s_seed: overrides
            .rerandomization_s_seed
            .unwrap_or_else(|| seed_bytes32(19)),
        coin_rho_seed: overrides.coin_rho_seed.unwrap_or_else(|| seed_bytes32(23)),
        coin_sigma_seed: overrides
            .coin_sigma_seed
            .unwrap_or_else(|| seed_bytes32(29)),
        nonce_seeds: overrides.nonce_seeds.unwrap_or_else(|| {
            [
                seed_bytes32(31),
                seed_bytes32(37),
                seed_bytes32(41),
                seed_bytes32(43),
                seed_bytes32(47),
            ]
        }),
    }
}

/// Generic optional field overrides for [`build_schnorr_prover_conformance_deps`] without `Default` bounds on `P` or `H`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SchnorrProverConformanceDepsOverrides<P, H> {
    /// Optional replacement [`SchnorrProverCapability`].
    pub capability: Option<SchnorrProverCapability<P, H>>,
}

impl<P, H> Default for SchnorrProverConformanceDepsOverrides<P, H> {
    fn default() -> Self {
        Self { capability: None }
    }
}

/// Builds [`SchnorrProverConformanceDeps`] from handed `pairing` and `scalar_hash` collaborators.
#[must_use]
pub fn build_schnorr_prover_conformance_deps<
    P: IPairingCapability,
    H: IHashToScalarCapability + 'static,
>(
    pairing: P,
    scalar_hash: H,
    overrides: SchnorrProverConformanceDepsOverrides<P, H>,
) -> SchnorrProverConformanceDeps<P, H> {
    SchnorrProverConformanceDeps {
        capability: overrides.capability.unwrap_or_else(|| {
            build_schnorr_prover_capability(
                pairing,
                scalar_hash,
                SchnorrProverCapabilityConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_schnorr_prover_conformance_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SchnorrProverConformanceParamsOverrides {
    /// Optional replacement `expected_curve`.
    pub expected_curve: Option<PairingCurveIdentifier>,
    /// Optional replacement `expected_scalar_hash_algorithm`.
    pub expected_scalar_hash_algorithm: Option<HashToScalarAlgorithmId>,
    /// Optional replacement `proptest_cases`.
    pub proptest_cases: Option<u32>,
    /// Optional replacement `seed`.
    pub seed: Option<[u8; 32]>,
}

/// Builds [`SchnorrProverConformanceParams`].
#[must_use]
pub fn build_schnorr_prover_conformance_params(
    overrides: SchnorrProverConformanceParamsOverrides,
) -> SchnorrProverConformanceParams {
    SchnorrProverConformanceParams {
        expected_curve: overrides
            .expected_curve
            .unwrap_or(PairingCurveIdentifier::Bn254),
        expected_scalar_hash_algorithm: overrides
            .expected_scalar_hash_algorithm
            .unwrap_or(HashToScalarAlgorithmId::CShake256Wide),
        proptest_cases: overrides.proptest_cases.unwrap_or(DEFAULT_PROPTEST_CASES),
        seed: overrides
            .seed
            .unwrap_or([DEFAULT_CONFORMANCE_SEED_BYTE; 32]),
    }
}

/// Optional field overrides for [`build_schnorr_prover_conformance_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SchnorrProverConformancePayloadOverrides {
    /// Optional replacement `regression_cases`.
    pub regression_cases: Option<Vec<SchnorrProverRegressionCase>>,
}

/// Builds [`SchnorrProverConformancePayload`] with one default persisted regression case.
#[must_use]
pub fn build_schnorr_prover_conformance_payload(
    overrides: SchnorrProverConformancePayloadOverrides,
) -> SchnorrProverConformancePayload {
    SchnorrProverConformancePayload {
        regression_cases: overrides.regression_cases.unwrap_or_else(|| {
            vec![build_schnorr_prover_regression_case(
                SchnorrProverRegressionCaseOverrides::default(),
            )]
        }),
    }
}

/// Optional field overrides for [`build_schnorr_prover_conformance_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SchnorrProverConformanceSuccessReturnOverrides {
    /// Optional replacement `cases_verified`.
    pub cases_verified: Option<usize>,
}

/// Builds [`SchnorrProverConformanceSuccessReturn`].
#[must_use]
pub fn build_schnorr_prover_conformance_success_return(
    overrides: SchnorrProverConformanceSuccessReturnOverrides,
) -> SchnorrProverConformanceSuccessReturn {
    SchnorrProverConformanceSuccessReturn {
        cases_verified: overrides
            .cases_verified
            .unwrap_or(SchnorrProverConformanceCheck::ALL.len()),
    }
}

/// Optional field overrides for [`build_schnorr_prover_conformance_error`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SchnorrProverConformanceErrorOverrides {
    /// Optional replacement `failed_check`.
    pub failed_check: Option<SchnorrProverConformanceCheck>,
    /// Optional replacement `detail`.
    pub detail: Option<String>,
    /// Optional explicit override for `minimized_regression`.
    pub minimized_regression: Option<Option<Box<SchnorrProverRegressionCase>>>,
}

/// Builds [`SchnorrProverConformanceError`].
#[must_use]
pub fn build_schnorr_prover_conformance_error(
    overrides: SchnorrProverConformanceErrorOverrides,
) -> SchnorrProverConformanceError {
    SchnorrProverConformanceError {
        failed_check: overrides
            .failed_check
            .unwrap_or(SchnorrProverConformanceCheck::CollaboratorAndSuiteAdmission),
        detail: overrides
            .detail
            .unwrap_or_else(|| String::from("conformance check failed")),
        minimized_regression: overrides.minimized_regression.unwrap_or(None),
    }
}

/// Production-typed four-slot function mock matching [`super::SchnorrProverConformanceFn`].
pub fn mock_run_schnorr_prover_conformance<
    P: IPairingCapability,
    H: IHashToScalarCapability + 'static,
>(
    _deps: &SchnorrProverConformanceDeps<P, H>,
    _params: SchnorrProverConformanceParams,
    _payload: SchnorrProverConformancePayload,
) -> SchnorrProverConformanceReturn {
    Ok(build_schnorr_prover_conformance_success_return(
        SchnorrProverConformanceSuccessReturnOverrides::default(),
    ))
}

/// Generic optional field overrides for [`build_cross_library_schnorr_prover_parity_deps`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CrossLibrarySchnorrProverParityDepsOverrides<PL, HL, PR, HR> {
    /// Optional replacement `left`.
    pub left: Option<SchnorrProverCapability<PL, HL>>,
    /// Optional replacement `right`.
    pub right: Option<SchnorrProverCapability<PR, HR>>,
}

impl<PL, HL, PR, HR> Default for CrossLibrarySchnorrProverParityDepsOverrides<PL, HL, PR, HR> {
    fn default() -> Self {
        Self {
            left: None,
            right: None,
        }
    }
}

/// Builds [`CrossLibrarySchnorrProverParityDeps`] from handed left and right collaborator pairs.
#[must_use]
pub fn build_cross_library_schnorr_prover_parity_deps<
    PL: IPairingCapability,
    HL: IHashToScalarCapability + 'static,
    PR: IPairingCapability,
    HR: IHashToScalarCapability + 'static,
>(
    left_pairing: PL,
    left_hash: HL,
    right_pairing: PR,
    right_hash: HR,
    overrides: CrossLibrarySchnorrProverParityDepsOverrides<PL, HL, PR, HR>,
) -> CrossLibrarySchnorrProverParityDeps<PL, HL, PR, HR> {
    let left_curve = left_pairing
        .declaration(DeclarationParams, DeclarationPayload)
        .curve();
    let left_alg = left_hash.algorithm_id(AlgorithmIdParams, AlgorithmIdPayload);
    let right_curve = right_pairing
        .declaration(DeclarationParams, DeclarationPayload)
        .curve();
    let right_alg = right_hash.algorithm_id(AlgorithmIdParams, AlgorithmIdPayload);
    CrossLibrarySchnorrProverParityDeps {
        left: overrides.left.unwrap_or_else(|| {
            build_schnorr_prover_capability(
                left_pairing,
                left_hash,
                SchnorrProverCapabilityConstructorParamsOverrides {
                    expected_curve: Some(left_curve),
                    expected_scalar_hash_algorithm: Some(left_alg),
                },
            )
        }),
        right: overrides.right.unwrap_or_else(|| {
            build_schnorr_prover_capability(
                right_pairing,
                right_hash,
                SchnorrProverCapabilityConstructorParamsOverrides {
                    expected_curve: Some(right_curve),
                    expected_scalar_hash_algorithm: Some(right_alg),
                },
            )
        }),
    }
}

/// Optional field overrides for [`build_cross_library_schnorr_prover_parity_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CrossLibrarySchnorrProverParityParamsOverrides {
    /// Optional replacement `expected_curve`.
    pub expected_curve: Option<PairingCurveIdentifier>,
}

/// Builds [`CrossLibrarySchnorrProverParityParams`].
#[must_use]
pub fn build_cross_library_schnorr_prover_parity_params(
    overrides: CrossLibrarySchnorrProverParityParamsOverrides,
) -> CrossLibrarySchnorrProverParityParams {
    CrossLibrarySchnorrProverParityParams {
        expected_curve: overrides
            .expected_curve
            .unwrap_or(PairingCurveIdentifier::Bn254),
    }
}

/// Optional field overrides for [`build_cross_library_schnorr_prover_parity_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CrossLibrarySchnorrProverParityPayloadOverrides {
    /// Optional replacement `fixtures`.
    pub fixtures: Option<Vec<SchnorrProverRegressionCase>>,
}

/// Builds [`CrossLibrarySchnorrProverParityPayload`] with one default parity fixture.
#[must_use]
pub fn build_cross_library_schnorr_prover_parity_payload(
    overrides: CrossLibrarySchnorrProverParityPayloadOverrides,
) -> CrossLibrarySchnorrProverParityPayload {
    CrossLibrarySchnorrProverParityPayload {
        fixtures: overrides.fixtures.unwrap_or_else(|| {
            vec![build_schnorr_prover_regression_case(
                SchnorrProverRegressionCaseOverrides::default(),
            )]
        }),
    }
}

/// Optional field overrides for [`build_cross_library_schnorr_prover_parity_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CrossLibrarySchnorrProverParitySuccessReturnOverrides {
    /// Optional replacement `cases_verified`.
    pub cases_verified: Option<usize>,
}

/// Builds [`CrossLibrarySchnorrProverParitySuccessReturn`].
#[must_use]
pub fn build_cross_library_schnorr_prover_parity_success_return(
    overrides: CrossLibrarySchnorrProverParitySuccessReturnOverrides,
) -> CrossLibrarySchnorrProverParitySuccessReturn {
    CrossLibrarySchnorrProverParitySuccessReturn {
        cases_verified: overrides.cases_verified.unwrap_or(4),
    }
}

/// Production-typed four-slot function mock matching [`super::CrossLibrarySchnorrProverParityFn`].
pub fn mock_run_cross_library_schnorr_prover_parity<
    PL: IPairingCapability,
    HL: IHashToScalarCapability + 'static,
    PR: IPairingCapability,
    HR: IHashToScalarCapability + 'static,
>(
    _deps: &CrossLibrarySchnorrProverParityDeps<PL, HL, PR, HR>,
    _params: CrossLibrarySchnorrProverParityParams,
    _payload: CrossLibrarySchnorrProverParityPayload,
) -> CrossLibrarySchnorrProverParityReturn {
    Ok(build_cross_library_schnorr_prover_parity_success_return(
        CrossLibrarySchnorrProverParitySuccessReturnOverrides::default(),
    ))
}
